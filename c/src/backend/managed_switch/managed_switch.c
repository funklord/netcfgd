/*
 * managed_switch.c -- one managed switch read and set over SNMP (project.md
 * 10.1117; ncfg/managed_switch.h says what and why).
 *
 * THE ORDER IS THE POINT
 *   A switch checks each SetRequest against what it holds at that moment: a
 *   port may be untagged in one VLAN only, its PVID must name a VLAN it is a
 *   member of, a VLAN that is a PVID may not lose that port or be destroyed.
 *   A wanted table that is consistent can still be refused when it is sent
 *   in the wrong order, so the move is made in steps that each leave a
 *   consistent switch -- the order the research of 10.1117 gives -- with the
 *   state read again after every one, because some switches change what a
 *   step did (Netgear's smart switches untag a port added as egress).
 */
#include "ncfg/managed_switch.h"

#include "ncfg/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG "switch"

/* The OIDs, from the MIBs named in the header. */
#define OID_SYS_OBJECT_ID  "1.3.6.1.2.1.1.2.0"
#define OID_SYS_CONTACT    "1.3.6.1.2.1.1.4.0"
#define OID_SYS_NAME       "1.3.6.1.2.1.1.5.0"
#define OID_SYS_LOCATION   "1.3.6.1.2.1.1.6.0"
#define OID_IF_ADMIN       "1.3.6.1.2.1.2.2.1.7"
#define OID_IF_OPER        "1.3.6.1.2.1.2.2.1.8"
#define OID_IF_NAME        "1.3.6.1.2.1.31.1.1.1.1"
#define OID_IF_ALIAS       "1.3.6.1.2.1.31.1.1.1.18"
#define OID_BASE_PORT      "1.3.6.1.2.1.17.1.4.1.2"
#define OID_VLAN_STATIC    "1.3.6.1.2.1.17.7.1.4.3.1"
#define OID_PVID           "1.3.6.1.2.1.17.7.1.4.5.1.1"
#define OID_PETH_ADMIN     "1.3.6.1.2.1.105.1.1.1.3"

/* dot1qVlanStaticEntry's columns. */
#define COLUMN_NAME     1u
#define COLUMN_EGRESS   2u
#define COLUMN_UNTAGGED 4u
#define COLUMN_STATUS   5u

/* RowStatus (RFC 2579). */
#define ROW_ACTIVE           1
#define ROW_CREATE_AND_GO    4
#define ROW_CREATE_AND_WAIT  5
#define ROW_DESTROY          6

/* ------------------------------------------------------------------------ *
 * PortLists
 * ------------------------------------------------------------------------ */

int ncfg_msw_bit(const uint8_t *list, uint32_t port)
{
	if (port == 0u || port > NCFG_MSW_PORTLIST_MAX * 8u) {
		return 0;
	}
	return (list[(port - 1u) / 8u] & (0x80u >> ((port - 1u) % 8u))) != 0;
}

void ncfg_msw_bit_set(uint8_t *list, uint32_t port, int on)
{
	uint8_t mask;

	if (port == 0u || port > NCFG_MSW_PORTLIST_MAX * 8u) {
		return;
	}
	mask = (uint8_t)(0x80u >> ((port - 1u) % 8u));
	if (on) {
		list[(port - 1u) / 8u] |= mask;
	} else {
		list[(port - 1u) / 8u] &= (uint8_t)~mask;
	}
}

/* ------------------------------------------------------------------------ *
 * Reading
 * ------------------------------------------------------------------------ */

static int oid_of(const char *text, ncfg_snmp_oid_t *out)
{
	char why[NCFG_ERROR_MAX];

	return ncfg_snmp_oid_parse(text, out, why, sizeof(why));
}

/* The last sub-identifier below ROOT, where NAME is exactly one below it. */
static int index_below(const ncfg_snmp_oid_t *name, const ncfg_snmp_oid_t *root, uint32_t *out)
{
	if (name->length != root->length + 1u || !ncfg_snmp_oid_under(name, root)) {
		return 0;
	}
	*out = name->sub[root->length];
	return 1;
}

static ncfg_msw_port_t *port_by_index(ncfg_msw_state_t *state, uint32_t if_index, int make)
{
	size_t           at;
	ncfg_msw_port_t *grown;

	for (at = 0; at < state->port_count; at++) {
		if (state->ports[at].if_index == if_index) {
			return &state->ports[at];
		}
	}
	if (!make || state->port_count >= NCFG_MSW_PORTS_MAX) {
		return NULL;
	}
	grown = realloc(state->ports, (state->port_count + 1u) * sizeof(*grown));
	if (!grown) {
		return NULL;
	}
	state->ports = grown;
	memset(&state->ports[state->port_count], 0, sizeof(*grown));
	state->ports[state->port_count].if_index = if_index;
	state->ports[state->port_count].enabled = -1;
	state->ports[state->port_count].poe = -1;
	state->ports[state->port_count].link = -1;
	return &state->ports[state->port_count++];
}

static ncfg_msw_vlan_t *vlan_by_vid(ncfg_msw_state_t *state, uint32_t vid, int make)
{
	size_t           at;
	ncfg_msw_vlan_t *grown;

	for (at = 0; at < state->vlan_count; at++) {
		if (state->vlans[at].vid == vid) {
			return &state->vlans[at];
		}
	}
	if (!make || vid == 0u || vid > 4094u || state->vlan_count >= NCFG_MSW_VLANS_MAX) {
		return NULL;
	}
	grown = realloc(state->vlans, (state->vlan_count + 1u) * sizeof(*grown));
	if (!grown) {
		return NULL;
	}
	state->vlans = grown;
	memset(&state->vlans[state->vlan_count], 0, sizeof(*grown));
	state->vlans[state->vlan_count].vid = vid;
	return &state->vlans[state->vlan_count++];
}

static void copy_text(char *out, size_t cap, const ncfg_snmp_varbind_t *varbind)
{
	size_t length = varbind->bytes_length < cap - 1u ? varbind->bytes_length : cap - 1u;
	size_t at;

	if (varbind->type != NCFG_SNMP_OCTET_STRING) {
		out[0] = '\0';
		return;
	}
	memcpy(out, varbind->bytes, length);
	out[length] = '\0';
	/* A name or alias is shown and compared as text: what is not printable
	 * ASCII is a '?', and the name stays one token. */
	for (at = 0; at < length; at++) {
		if ((unsigned char)out[at] < 0x20u || (unsigned char)out[at] > 0x7eu) {
			out[at] = '?';
		}
	}
}

typedef struct {
	ncfg_msw_state_t *state;
	ncfg_snmp_oid_t   root;
	int               kind;
	int               failed;
} read_t;

enum { READ_NAME, READ_ALIAS, READ_ADMIN, READ_OPER, READ_BASE, READ_STATIC, READ_PVID, READ_PETH };

static int each(void *context, const ncfg_snmp_varbind_t *varbind)
{
	read_t          *read = context;
	uint32_t         index = 0;
	ncfg_msw_port_t *port;

	if (varbind->type == NCFG_SNMP_NO_SUCH_OBJECT || varbind->type == NCFG_SNMP_NO_SUCH_INSTANCE ||
	    varbind->type == NCFG_SNMP_END_OF_MIB_VIEW) {
		return 1;
	}
	switch (read->kind) {
	case READ_NAME:
	case READ_ALIAS:
	case READ_ADMIN:
	case READ_OPER:
		if (!index_below(&varbind->name, &read->root, &index)) {
			return 1;
		}
		port = port_by_index(read->state, index, read->kind == READ_NAME);
		if (!port) {
			read->failed = read->kind == READ_NAME;
			return read->kind != READ_NAME;
		}
		if (read->kind == READ_NAME) {
			copy_text(port->name, sizeof(port->name), varbind);
			/* A name with a space cannot be written in a VLAN's list. */
			for (char *c = port->name; *c; c++) {
				if (*c == ' ') {
					*c = '_';
				}
			}
		} else if (read->kind == READ_ALIAS) {
			copy_text(port->alias, sizeof(port->alias), varbind);
		} else if (varbind->type != NCFG_SNMP_INTEGER) {
			return 1;
		} else if (read->kind == READ_ADMIN) {
			port->enabled = varbind->integer == 1 ? 1 : varbind->integer == 2 ? 0 : -1;
		} else {
			/* ifOperStatus: up is 1; down, lowerLayerDown, notPresent and
			 * dormant are no link; testing and unknown say nothing. */
			port->link = varbind->integer == 1 ? 1 : varbind->integer == 3 || varbind->integer == 4 ? -1 : 0;
		}
		return 1;
	case READ_BASE:
		if (!index_below(&varbind->name, &read->root, &index) || varbind->type != NCFG_SNMP_INTEGER) {
			return 1;
		}
		port = port_by_index(read->state, (uint32_t)varbind->integer, 0);
		if (port) {
			port->bridge_port = index;
		}
		return 1;
	case READ_PVID:
		if (!index_below(&varbind->name, &read->root, &index)) {
			return 1;
		}
		for (size_t at = 0; at < read->state->port_count; at++) {
			if (read->state->ports[at].bridge_port == index) {
				read->state->ports[at].pvid = (uint32_t)(varbind->type == NCFG_SNMP_INTEGER ?
				    (uint64_t)varbind->integer : varbind->counter);
			}
		}
		return 1;
	case READ_PETH: {
		/* pethPsePortAdminEnable.GROUP.INDEX. The index is the front-panel
		 * number on the switches the research read of; matched here to the
		 * bridge port of that number (10.1117). */
		uint32_t group;

		if (varbind->name.length != read->root.length + 2u ||
		    !ncfg_snmp_oid_under(&varbind->name, &read->root) || varbind->type != NCFG_SNMP_INTEGER) {
			return 1;
		}
		group = varbind->name.sub[read->root.length];
		index = varbind->name.sub[read->root.length + 1u];
		for (size_t at = 0; at < read->state->port_count; at++) {
			ncfg_msw_port_t *candidate = &read->state->ports[at];

			if (candidate->bridge_port == index) {
				candidate->poe = varbind->integer == 1 ? 1 : 0;
				candidate->poe_group = group;
				candidate->poe_index = index;
			}
		}
		return 1;
	}
	case READ_STATIC: {
		uint32_t         column;
		uint32_t         vid;
		ncfg_msw_vlan_t *vlan;

		if (varbind->name.length != read->root.length + 2u ||
		    !ncfg_snmp_oid_under(&varbind->name, &read->root)) {
			return 1;
		}
		column = varbind->name.sub[read->root.length];
		vid = varbind->name.sub[read->root.length + 1u];
		vlan = vlan_by_vid(read->state, vid, 1);
		if (!vlan) {
			read->failed = 1;
			return 0;
		}
		read->state->standard_vlans = 1;
		if (column == COLUMN_NAME) {
			copy_text(vlan->name, sizeof(vlan->name), varbind);
		} else if ((column == COLUMN_EGRESS || column == COLUMN_UNTAGGED) &&
		           varbind->type == NCFG_SNMP_OCTET_STRING) {
			size_t length = varbind->bytes_length < NCFG_MSW_PORTLIST_MAX ? varbind->bytes_length :
			                                                                NCFG_MSW_PORTLIST_MAX;

			memcpy(column == COLUMN_EGRESS ? vlan->egress : vlan->untagged, varbind->bytes, length);
			if (length > read->state->list_length) {
				read->state->list_length = length;
			}
		} else if (column == COLUMN_STATUS && varbind->type == NCFG_SNMP_INTEGER) {
			vlan->row_status = (int)varbind->integer;
		}
		return 1;
	}
	}
	return 1;
}

static int walk(ncfg_snmp_session_t *session, const char *root, int kind, ncfg_msw_state_t *state,
    char *err, size_t err_size)
{
	read_t read;

	memset(&read, 0, sizeof(read));
	read.state = state;
	read.kind = kind;
	if (!oid_of(root, &read.root)) {
		ncfg_error_set(err, err_size, "the OID %s does not parse", root);
		return 0;
	}
	if (!ncfg_snmp_walk(session, &read.root, each, &read, err, err_size)) {
		return 0;
	}
	if (read.failed) {
		ncfg_error_set(err, err_size, "walking %s: more than this keeps, or out of memory", root);
		return 0;
	}
	return 1;
}

static int compare_vlans(const void *left, const void *right)
{
	const ncfg_msw_vlan_t *a = left;
	const ncfg_msw_vlan_t *b = right;

	return a->vid < b->vid ? -1 : a->vid > b->vid ? 1 : 0;
}

void ncfg_msw_state_free(ncfg_msw_state_t *state)
{
	if (!state) {
		return;
	}
	free(state->ports);
	free(state->vlans);
	memset(state, 0, sizeof(*state));
}

int ncfg_msw_read(ncfg_snmp_session_t *session, const char *name, ncfg_msw_state_t *out, char *err,
    size_t err_size)
{
	ncfg_msw_state_t state;
	ncfg_snmp_oid_t  system[4];
	ncfg_snmp_pdu_t *response;
	size_t           at;

	memset(&state, 0, sizeof(state));
	response = calloc(1, sizeof(*response));
	if (!response) {
		ncfg_error_set(err, err_size, "out of memory reading switch `%s`", name);
		return 0;
	}
	if (!oid_of(OID_SYS_OBJECT_ID, &system[0]) || !oid_of(OID_SYS_NAME, &system[1]) ||
	    !oid_of(OID_SYS_LOCATION, &system[2]) || !oid_of(OID_SYS_CONTACT, &system[3]) ||
	    !ncfg_snmp_get(session, system, 4u, response, err, err_size)) {
		free(response);
		return 0;
	}
	if (ncfg_snmp_response_error(response, err, err_size)) {
		free(response);
		return 0;
	}
	for (at = 0; at < response->varbind_count && at < 4u; at++) {
		const ncfg_snmp_varbind_t *varbind = &response->varbinds[at];

		if (at == 0u && varbind->type == NCFG_SNMP_OBJECT_ID) {
			ncfg_snmp_oid_format(&varbind->oid, state.object_id, sizeof(state.object_id));
		} else if (at == 1u) {
			copy_text(state.system_name, sizeof(state.system_name), varbind);
		} else if (at == 2u) {
			copy_text(state.location, sizeof(state.location), varbind);
		} else if (at == 3u) {
			copy_text(state.contact, sizeof(state.contact), varbind);
		}
	}
	free(response);
	if (!walk(session, OID_IF_NAME, READ_NAME, &state, err, err_size) ||
	    !walk(session, OID_IF_ALIAS, READ_ALIAS, &state, err, err_size) ||
	    !walk(session, OID_IF_ADMIN, READ_ADMIN, &state, err, err_size) ||
	    !walk(session, OID_IF_OPER, READ_OPER, &state, err, err_size) ||
	    !walk(session, OID_BASE_PORT, READ_BASE, &state, err, err_size) ||
	    !walk(session, OID_VLAN_STATIC, READ_STATIC, &state, err, err_size) ||
	    !walk(session, OID_PVID, READ_PVID, &state, err, err_size) ||
	    !walk(session, OID_PETH_ADMIN, READ_PETH, &state, err, err_size)) {
		ncfg_msw_state_free(&state);
		return 0;
	}
	if (state.vlan_count > 1u) {
		qsort(state.vlans, state.vlan_count, sizeof(*state.vlans), compare_vlans);
	}
	if (state.list_length == 0u) {
		uint32_t highest = 0;

		for (at = 0; at < state.port_count; at++) {
			highest = state.ports[at].bridge_port > highest ? state.ports[at].bridge_port : highest;
		}
		state.list_length = (highest + 7u) / 8u;
	}
	ncfg_log_emitf(LOG, NCFG_LOG_VERBOSE, "switch `%s` read: sysObjectID %s, %zu interfaces, %zu "
	    "VLANs%s", name, state.object_id[0] ? state.object_id : "none", state.port_count,
	    state.vlan_count, state.standard_vlans ? "" : ", no dot1qVlanStaticTable");
	*out = state;
	return 1;
}

const ncfg_msw_port_t *ncfg_msw_port_named(const ncfg_msw_state_t *state, const char *name)
{
	size_t at;

	for (at = 0; state && name && at < state->port_count; at++) {
		if (strcmp(state->ports[at].name, name) == 0) {
			return &state->ports[at];
		}
	}
	return NULL;
}

const ncfg_msw_vlan_t *ncfg_msw_vlan(const ncfg_msw_state_t *state, uint32_t vid)
{
	size_t at;

	for (at = 0; state && at < state->vlan_count; at++) {
		if (state->vlans[at].vid == vid) {
			return &state->vlans[at];
		}
	}
	return NULL;
}

static const ncfg_msw_port_t *port_by_bridge(const ncfg_msw_state_t *state, uint32_t bridge_port)
{
	size_t at;

	for (at = 0; at < state->port_count; at++) {
		if (state->ports[at].bridge_port == bridge_port) {
			return &state->ports[at];
		}
	}
	return NULL;
}

void ncfg_msw_vlan_text(const ncfg_msw_state_t *state, const ncfg_msw_vlan_t *vlan, ncfg_buf_t *out)
{
	uint32_t bridge_port;

	ncfg_buf_addf(out, "%u:", vlan->vid);
	for (bridge_port = 1; bridge_port <= state->list_length * 8u; bridge_port++) {
		const ncfg_msw_port_t *port;

		if (!ncfg_msw_bit(vlan->egress, bridge_port)) {
			continue;
		}
		port = port_by_bridge(state, bridge_port);
		if (port && port->name[0]) {
			ncfg_buf_addf(out, " %s%s", port->name, ncfg_msw_bit(vlan->untagged, bridge_port) ? "" : "t");
		} else {
			ncfg_buf_addf(out, " #%u%s", bridge_port, ncfg_msw_bit(vlan->untagged, bridge_port) ? "" : "t");
		}
	}
}

/* ------------------------------------------------------------------------ *
 * Lines
 * ------------------------------------------------------------------------ */

int ncfg_msw_parse_vlan(const char *line, uint32_t *vid, int *absent, char (*names)[NCFG_MSW_NAME_MAX],
    int *tagged, size_t cap, size_t *count, char *err, size_t err_size)
{
	const char   *at = line;
	char         *end = NULL;
	unsigned long number;

	*count = 0;
	*absent = 0;
	while (*at == ' ' || *at == '\t') {
		at++;
	}
	number = strtoul(at, &end, 10);
	if (end == at || number < 1u || number > 4094u) {
		ncfg_error_set(err, err_size, "`%s` is not a VLAN: a VID from 1 to 4094, a colon, then its "
		    "ports, as \"10: 1 2 24t\"", line);
		return 0;
	}
	while (*end == ' ' || *end == '\t') {
		end++;
	}
	if (*end != ':') {
		ncfg_error_set(err, err_size, "`%s` is not a VLAN: its VID is followed by a colon", line);
		return 0;
	}
	*vid = (uint32_t)number;
	at = end + 1;
	for (;;) {
		size_t length;

		while (*at == ' ' || *at == '\t') {
			at++;
		}
		if (!*at) {
			break;
		}
		length = strcspn(at, " \t");
		if (*count >= cap) {
			ncfg_error_set(err, err_size, "VLAN %lu names more than %zu ports", number, cap);
			return 0;
		}
		if (length + 1u > NCFG_MSW_NAME_MAX) {
			ncfg_error_set(err, err_size, "VLAN %lu: a port name longer than %u", number,
			    NCFG_MSW_NAME_MAX - 1u);
			return 0;
		}
		/* `t` after a tagged port, as swconfig writes it (10.1094). */
		tagged[*count] = length > 1u && at[length - 1u] == 't';
		memcpy(names[*count], at, length - (tagged[*count] ? 1u : 0u));
		names[*count][length - (tagged[*count] ? 1u : 0u)] = '\0';
		(*count)++;
		at += length;
	}
	*absent = *count == 0u;
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Setting
 * ------------------------------------------------------------------------ */

typedef struct {
	ncfg_snmp_session_t *session;
	const char          *name;
	ncfg_snmp_varbind_t *bindings; /* NCFG_SNMP_VARBINDS_MAX */
	size_t               count;
	ncfg_snmp_pdu_t     *response;
	char                *err;
	size_t               err_size;
} setter_t;

static int add_text_oid(setter_t *setter, const char *base, const uint32_t *index, size_t index_count,
    uint8_t type)
{
	ncfg_snmp_varbind_t *binding;
	size_t               at;

	if (setter->count >= NCFG_SNMP_VARBINDS_MAX) {
		ncfg_error_set(setter->err, setter->err_size, "too many values for one SetRequest");
		return 0;
	}
	binding = &setter->bindings[setter->count];
	memset(binding, 0, sizeof(*binding));
	if (!oid_of(base, &binding->name) || binding->name.length + index_count > NCFG_SNMP_OID_MAX) {
		ncfg_error_set(setter->err, setter->err_size, "the OID %s does not parse", base);
		return 0;
	}
	for (at = 0; at < index_count; at++) {
		binding->name.sub[binding->name.length++] = index[at];
	}
	binding->type = type;
	setter->count++;
	return 1;
}

static int add_integer(setter_t *setter, const char *base, const uint32_t *index, size_t index_count,
    int64_t value)
{
	if (!add_text_oid(setter, base, index, index_count, NCFG_SNMP_INTEGER)) {
		return 0;
	}
	setter->bindings[setter->count - 1u].integer = value;
	return 1;
}

static int add_unsigned(setter_t *setter, const char *base, const uint32_t *index, size_t index_count,
    uint64_t value)
{
	if (!add_text_oid(setter, base, index, index_count, NCFG_SNMP_GAUGE32)) {
		return 0;
	}
	setter->bindings[setter->count - 1u].counter = value;
	return 1;
}

static int add_bytes(setter_t *setter, const char *base, const uint32_t *index, size_t index_count,
    const void *bytes, size_t length)
{
	if (length > NCFG_SNMP_VALUE_MAX || !add_text_oid(setter, base, index, index_count,
	        NCFG_SNMP_OCTET_STRING)) {
		return 0;
	}
	memcpy(setter->bindings[setter->count - 1u].bytes, bytes, length);
	setter->bindings[setter->count - 1u].bytes_length = length;
	return 1;
}

/* The SetRequest collected, sent; STEP says what it was for. */
static int send_set(setter_t *setter, const char *step)
{
	char said[NCFG_ERROR_MAX];

	if (setter->count == 0u) {
		return 1;
	}
	if (!ncfg_snmp_set(setter->session, setter->bindings, setter->count, setter->response, said,
	        sizeof(said))) {
		ncfg_error_set(setter->err, setter->err_size, "switch `%s`: %s: %s", setter->name, step, said);
		setter->count = 0;
		return 0;
	}
	if (ncfg_snmp_response_error(setter->response, said, sizeof(said))) {
		ncfg_log_emitf(LOG, NCFG_LOG_WARNING, "switch `%s` refused %s: %s", setter->name, step, said);
		ncfg_error_set(setter->err, setter->err_size, "switch `%s` refused %s: %s", setter->name, step,
		    said);
		setter->count = 0;
		return 0;
	}
	ncfg_log_emitf(LOG, NCFG_LOG_INFO, "switch `%s`: %s (%zu value%s set)", setter->name, step,
	    setter->count, setter->count == 1u ? "" : "s");
	setter->count = 0;
	return 1;
}

/* What one VLAN is wanted as. */
typedef struct {
	uint32_t vid;
	int      absent;
	uint8_t  egress[NCFG_MSW_PORTLIST_MAX];
	uint8_t  untagged[NCFG_MSW_PORTLIST_MAX];
	const char *name; /* NULL: as it is */
	size_t      name_length;
} wanted_vlan_t;

static int reread(setter_t *setter, ncfg_msw_state_t *state)
{
	ncfg_msw_state_t fresh;

	if (!ncfg_msw_read(setter->session, setter->name, &fresh, setter->err, setter->err_size)) {
		return 0;
	}
	ncfg_msw_state_free(state);
	*state = fresh;
	return 1;
}

static int refuse_unsupported(setter_t *setter, const ncfg_msw_state_t *state)
{
	ncfg_error_set(setter->err, setter->err_size, "switch `%s` does not take VLAN configuration "
	    "over SNMP's standard MIB: it answered no dot1qVlanStaticTable (sysObjectID %s)", setter->name,
	    state->object_id[0] ? state->object_id : "unknown");
	return 0;
}

/* The wanted VLANs, resolved against the switch's port names. */
static int resolve(setter_t *setter, const ncfg_msw_state_t *state, const ncfg_msw_want_t *want,
    wanted_vlan_t **out, size_t *out_count)
{
	wanted_vlan_t *vlans = calloc(want->vlan_count ? want->vlan_count : 1u, sizeof(*vlans));
	char         (*names)[NCFG_MSW_NAME_MAX] = calloc(NCFG_MSW_PORTS_MAX, sizeof(*names));
	int           *tagged = calloc(NCFG_MSW_PORTS_MAX, sizeof(*tagged));
	size_t         at;
	int            ok = vlans && names && tagged;

	if (!ok) {
		ncfg_error_set(setter->err, setter->err_size, "out of memory");
	}
	for (at = 0; ok && at < want->vlan_count; at++) {
		size_t count = 0;
		size_t one;

		ok = ncfg_msw_parse_vlan(want->vlans[at], &vlans[at].vid, &vlans[at].absent, names, tagged,
		    NCFG_MSW_PORTS_MAX, &count, setter->err, setter->err_size);
		for (one = 0; ok && one < count; one++) {
			const ncfg_msw_port_t *port = ncfg_msw_port_named(state, names[one]);

			if (!port && tagged[one]) {
				/* "mgmt" read as "mgm" tagged: say what is there. */
				char whole[NCFG_MSW_NAME_MAX + 1];

				snprintf(whole, sizeof(whole), "%st", names[one]);
				if (ncfg_msw_port_named(state, whole)) {
					ncfg_error_set(setter->err, setter->err_size, "switch `%s` has a port named `%s`, "
					    "which a VLAN's list reads as `%s` tagged: a port whose name ends in `t` "
					    "cannot be written there", setter->name, whole, names[one]);
					ok = 0;
					break;
				}
			}
			if (!port || port->bridge_port == 0u) {
				ncfg_error_set(setter->err, setter->err_size, "switch `%s` has no bridge port named "
				    "`%s` (VLAN %u)", setter->name, names[one], vlans[at].vid);
				ok = 0;
				break;
			}
			ncfg_msw_bit_set(vlans[at].egress, port->bridge_port, 1);
			ncfg_msw_bit_set(vlans[at].untagged, port->bridge_port, !tagged[one]);
		}
	}
	for (at = 0; ok && at < want->vlan_name_count; at++) {
		const char   *line = want->vlan_names[at];
		char         *end = NULL;
		unsigned long vid = strtoul(line, &end, 10);
		size_t        one;

		while (end && *end == ' ') {
			end++;
		}
		if (!end || *end != ':') {
			continue;
		}
		end++;
		while (*end == ' ') {
			end++;
		}
		for (one = 0; one < want->vlan_count; one++) {
			if (vlans[one].vid == vid) {
				vlans[one].name = end;
				vlans[one].name_length = strlen(end);
			}
		}
	}
	free(names);
	free(tagged);
	if (!ok) {
		free(vlans);
		return 0;
	}
	*out = vlans;
	*out_count = want->vlan_count;
	return 1;
}

/* The VLAN a port is wanted untagged in, or 0. */
static uint32_t wanted_untagged(const wanted_vlan_t *vlans, size_t count, uint32_t bridge_port)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (!vlans[at].absent && ncfg_msw_bit(vlans[at].untagged, bridge_port)) {
			return vlans[at].vid;
		}
	}
	return 0;
}

static const wanted_vlan_t *wanted_for(const wanted_vlan_t *vlans, size_t count, uint32_t vid)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (vlans[at].vid == vid) {
			return &vlans[at];
		}
	}
	return NULL;
}

static int set_lists(setter_t *setter, const ncfg_msw_state_t *state, uint32_t vid, const uint8_t *egress,
    const uint8_t *untagged, const char *step)
{
	uint32_t index[2];

	index[1] = vid;
	if (egress) {
		index[0] = COLUMN_EGRESS;
		if (!add_bytes(setter, OID_VLAN_STATIC, index, 2u, egress, state->list_length)) {
			return 0;
		}
	}
	if (untagged) {
		index[0] = COLUMN_UNTAGGED;
		if (!add_bytes(setter, OID_VLAN_STATIC, index, 2u, untagged, state->list_length)) {
			return 0;
		}
	}
	return send_set(setter, step);
}

static int converge_vlans(setter_t *setter, ncfg_msw_state_t *state, const wanted_vlan_t *wanted,
    size_t wanted_count)
{
	char     step[160];
	uint32_t index[2];
	size_t   at;
	size_t   port;

	/* 1. VLANs created: createAndWait, the name, active; createAndGo where
	 * the switch has no createAndWait. */
	for (at = 0; at < wanted_count; at++) {
		const wanted_vlan_t *want = &wanted[at];

		if (want->absent || ncfg_msw_vlan(state, want->vid)) {
			continue;
		}
		index[0] = COLUMN_STATUS;
		index[1] = want->vid;
		snprintf(step, sizeof(step), "VLAN %u created", want->vid);
		if (!add_integer(setter, OID_VLAN_STATIC, index, 2u, ROW_CREATE_AND_WAIT)) {
			return 0;
		}
		if (!send_set(setter, step)) {
			ncfg_log_emitf(LOG, NCFG_LOG_NOTE, "switch `%s`: createAndWait refused for VLAN %u, "
			    "trying createAndGo", setter->name, want->vid);
			if (!add_integer(setter, OID_VLAN_STATIC, index, 2u, ROW_CREATE_AND_GO) ||
			    !send_set(setter, step)) {
				return 0;
			}
		}
		if (want->name) {
			index[0] = COLUMN_NAME;
			snprintf(step, sizeof(step), "VLAN %u named", want->vid);
			if (!add_bytes(setter, OID_VLAN_STATIC, index, 2u, want->name, want->name_length) ||
			    !send_set(setter, step)) {
				return 0;
			}
		}
		if (!reread(setter, state)) {
			return 0;
		}
		if (ncfg_msw_vlan(state, want->vid) && ncfg_msw_vlan(state, want->vid)->row_status != ROW_ACTIVE) {
			index[0] = COLUMN_STATUS;
			snprintf(step, sizeof(step), "VLAN %u made active", want->vid);
			if (!add_integer(setter, OID_VLAN_STATIC, index, 2u, ROW_ACTIVE) || !send_set(setter, step) ||
			    !reread(setter, state)) {
				return 0;
			}
		}
	}
	/* 2. Names. */
	for (at = 0; at < wanted_count; at++) {
		const ncfg_msw_vlan_t *have = ncfg_msw_vlan(state, wanted[at].vid);

		if (wanted[at].absent || !wanted[at].name || !have ||
		    (strlen(have->name) == wanted[at].name_length &&
		     memcmp(have->name, wanted[at].name, wanted[at].name_length) == 0)) {
			continue;
		}
		index[0] = COLUMN_NAME;
		index[1] = wanted[at].vid;
		snprintf(step, sizeof(step), "VLAN %u named", wanted[at].vid);
		if (!add_bytes(setter, OID_VLAN_STATIC, index, 2u, wanted[at].name, wanted[at].name_length) ||
		    !send_set(setter, step)) {
			return 0;
		}
	}
	/* 3. Members added, tagged: egress gains them, untagged is as it was. */
	for (at = 0; at < wanted_count; at++) {
		const ncfg_msw_vlan_t *have = ncfg_msw_vlan(state, wanted[at].vid);
		uint8_t                egress[NCFG_MSW_PORTLIST_MAX];
		int                    more = 0;

		if (wanted[at].absent || !have) {
			continue;
		}
		memcpy(egress, have->egress, sizeof(egress));
		for (port = 0; port < state->port_count; port++) {
			uint32_t bridge_port = state->ports[port].bridge_port;

			if (bridge_port && ncfg_msw_bit(wanted[at].egress, bridge_port) &&
			    !ncfg_msw_bit(egress, bridge_port)) {
				ncfg_msw_bit_set(egress, bridge_port, 1);
				more = 1;
			}
		}
		if (more) {
			snprintf(step, sizeof(step), "VLAN %u's new ports added tagged", wanted[at].vid);
			if (!set_lists(setter, state, wanted[at].vid, egress, NULL, step)) {
				return 0;
			}
		}
	}
	if (!reread(setter, state)) {
		return 0;
	}
	/* 4. PVIDs: each port's untagged VLAN, which it is a member of now. */
	for (port = 0; port < state->port_count; port++) {
		const ncfg_msw_port_t *have = &state->ports[port];
		uint32_t               vid = have->bridge_port ? wanted_untagged(wanted, wanted_count,
		                                                                 have->bridge_port) : 0u;

		if (vid == 0u || have->pvid == vid) {
			continue;
		}
		snprintf(step, sizeof(step), "port %s's PVID set to %u", have->name, vid);
		if (!add_unsigned(setter, OID_PVID, &have->bridge_port, 1u, vid) || !send_set(setter, step)) {
			return 0;
		}
	}
	if (!reread(setter, state)) {
		return 0;
	}
	/* 5. Old untagged memberships left: a port wanted untagged in one VLAN
	 * leaves every other VLAN it is untagged in -- tagged on where a managed
	 * VLAN lists it tagged, out of it otherwise. */
	for (at = 0; at < state->vlan_count; at++) {
		ncfg_msw_vlan_t     *have = &state->vlans[at];
		const wanted_vlan_t *managed = wanted_for(wanted, wanted_count, have->vid);
		uint8_t              egress[NCFG_MSW_PORTLIST_MAX];
		uint8_t              untagged[NCFG_MSW_PORTLIST_MAX];
		int                  changed = 0;

		memcpy(egress, have->egress, sizeof(egress));
		memcpy(untagged, have->untagged, sizeof(untagged));
		for (port = 0; port < state->port_count; port++) {
			uint32_t bridge_port = state->ports[port].bridge_port;
			uint32_t vid = bridge_port ? wanted_untagged(wanted, wanted_count, bridge_port) : 0u;

			if (vid == 0u || vid == have->vid || !ncfg_msw_bit(untagged, bridge_port)) {
				continue;
			}
			ncfg_msw_bit_set(untagged, bridge_port, 0);
			if (!managed || !ncfg_msw_bit(managed->egress, bridge_port)) {
				ncfg_msw_bit_set(egress, bridge_port, 0);
			}
			changed = 1;
		}
		if (changed) {
			snprintf(step, sizeof(step), "VLAN %u's ports moved to their new untagged VLAN left", have->vid);
			if (!set_lists(setter, state, have->vid, egress, untagged, step)) {
				return 0;
			}
		}
	}
	if (!reread(setter, state)) {
		return 0;
	}
	/* 6. Untagged set: egress and untagged together, the wanted members. */
	for (at = 0; at < wanted_count; at++) {
		const ncfg_msw_vlan_t *have = ncfg_msw_vlan(state, wanted[at].vid);
		uint8_t                egress[NCFG_MSW_PORTLIST_MAX];
		uint8_t                untagged[NCFG_MSW_PORTLIST_MAX];
		int                    changed = 0;

		if (wanted[at].absent || !have) {
			continue;
		}
		memcpy(egress, have->egress, sizeof(egress));
		memcpy(untagged, have->untagged, sizeof(untagged));
		for (port = 0; port < state->port_count; port++) {
			uint32_t bridge_port = state->ports[port].bridge_port;

			if (bridge_port && ncfg_msw_bit(wanted[at].egress, bridge_port) &&
			    ncfg_msw_bit(wanted[at].untagged, bridge_port) != ncfg_msw_bit(untagged, bridge_port)) {
				ncfg_msw_bit_set(egress, bridge_port, 1);
				ncfg_msw_bit_set(untagged, bridge_port, ncfg_msw_bit(wanted[at].untagged, bridge_port));
				changed = 1;
			}
		}
		if (changed) {
			snprintf(step, sizeof(step), "VLAN %u's untagged ports set", wanted[at].vid);
			if (!set_lists(setter, state, wanted[at].vid, egress, untagged, step)) {
				return 0;
			}
		}
	}
	if (!reread(setter, state)) {
		return 0;
	}
	/* 7. Members not wanted removed: the VLAN's list is the whole truth. */
	for (at = 0; at < wanted_count; at++) {
		const ncfg_msw_vlan_t *have = ncfg_msw_vlan(state, wanted[at].vid);
		size_t                 octet;
		int                    differs = 0;

		if (wanted[at].absent || !have) {
			continue;
		}
		for (octet = 0; octet < state->list_length; octet++) {
			differs = differs || have->egress[octet] != wanted[at].egress[octet] ||
			          have->untagged[octet] != wanted[at].untagged[octet];
		}
		if (differs) {
			snprintf(step, sizeof(step), "VLAN %u's ports not wanted removed", wanted[at].vid);
			if (!set_lists(setter, state, wanted[at].vid, wanted[at].egress, wanted[at].untagged, step)) {
				return 0;
			}
		}
	}
	/* 8. VLANs destroyed, never VLAN 1. */
	for (at = 0; at < wanted_count; at++) {
		if (!wanted[at].absent || !ncfg_msw_vlan(state, wanted[at].vid)) {
			continue;
		}
		if (wanted[at].vid == 1u) {
			ncfg_error_set(setter->err, setter->err_size, "switch `%s`: VLAN 1 is not destroyed",
			    setter->name);
			return 0;
		}
		index[0] = COLUMN_STATUS;
		index[1] = wanted[at].vid;
		snprintf(step, sizeof(step), "VLAN %u destroyed", wanted[at].vid);
		if (!add_integer(setter, OID_VLAN_STATIC, index, 2u, ROW_DESTROY) || !send_set(setter, step)) {
			return 0;
		}
	}
	return reread(setter, state);
}

/* "NAME\tE\tP\tA": the port's admin state, PoE and alias. */
static int converge_port(setter_t *setter, const ncfg_msw_state_t *state, const char *line)
{
	char                   name[NCFG_MSW_NAME_MAX];
	char                   step[160];
	const char            *fields[4];
	const ncfg_msw_port_t *port;
	const char            *at = line;
	size_t                 count = 0;
	size_t                 length;

	while (count < 4u) {
		fields[count++] = at;
		if (count == 4u) {
			break;
		}
		at = strchr(at, '\t');
		if (!at) {
			ncfg_error_set(setter->err, setter->err_size, "a port line `%s` with fewer than four fields",
			    line);
			return 0;
		}
		at++;
	}
	length = (size_t)(fields[1] - fields[0] - 1);
	if (length == 0u || length >= sizeof(name)) {
		ncfg_error_set(setter->err, setter->err_size, "a port line with no name");
		return 0;
	}
	memcpy(name, fields[0], length);
	name[length] = '\0';
	port = ncfg_msw_port_named(state, name);
	if (!port) {
		ncfg_error_set(setter->err, setter->err_size, "switch `%s` has no port named `%s`", setter->name,
		    name);
		return 0;
	}
	if (fields[3][0] == '=' && strcmp(fields[3] + 1, port->alias) != 0) {
		snprintf(step, sizeof(step), "port %s's alias set", name);
		if (!add_bytes(setter, OID_IF_ALIAS, &port->if_index, 1u, fields[3] + 1, strlen(fields[3] + 1)) ||
		    !send_set(setter, step)) {
			return 0;
		}
	}
	if (fields[2][0] == '0' || fields[2][0] == '1') {
		int      on = fields[2][0] == '1';
		uint32_t index[2];

		if (port->poe < 0) {
			ncfg_error_set(setter->err, setter->err_size, "switch `%s`: port %s has no PoE row "
			    "(pethPsePortAdminEnable)", setter->name, name);
			return 0;
		}
		if (port->poe != on) {
			index[0] = port->poe_group;
			index[1] = port->poe_index;
			snprintf(step, sizeof(step), "port %s's PoE %s", name, on ? "on" : "off");
			if (!add_integer(setter, OID_PETH_ADMIN, index, 2u, on ? 1 : 2) || !send_set(setter, step)) {
				return 0;
			}
		}
	}
	if ((fields[1][0] == '0' || fields[1][0] == '1') && port->enabled != (fields[1][0] == '1')) {
		snprintf(step, sizeof(step), "port %s %s", name, fields[1][0] == '1' ? "enabled" : "disabled");
		if (!add_integer(setter, OID_IF_ADMIN, &port->if_index, 1u, fields[1][0] == '1' ? 1 : 2) ||
		    !send_set(setter, step)) {
			return 0;
		}
	}
	return 1;
}

static int set_system(setter_t *setter, const char *oid, const char *wanted, const char *have,
    const char *what)
{
	char step[96];

	if (!wanted || strcmp(wanted, have) == 0) {
		return 1;
	}
	snprintf(step, sizeof(step), "%s set", what);
	return add_bytes(setter, oid, NULL, 0u, wanted, strlen(wanted)) && send_set(setter, step);
}

/* ------------------------------------------------------------------------ *
 * Saving: by vendor, from vendor documents, untested on hardware (10.1117)
 * ------------------------------------------------------------------------ */

#define ENTERPRISE "1.3.6.1.4.1."

static int enterprise_is(const char *object_id, const char *number)
{
	size_t prefix = strlen(ENTERPRISE);
	size_t length = strlen(number);

	return object_id && strncmp(object_id, ENTERPRISE, prefix) == 0 &&
	       strncmp(object_id + prefix, number, length) == 0 &&
	       (object_id[prefix + length] == '.' || object_id[prefix + length] == '\0');
}

const char *ncfg_msw_save_known(const char *object_id)
{
	if (enterprise_is(object_id, "4526")) {
		return "agentSaveConfig (Netgear FASTPATH)";
	}
	if (enterprise_is(object_id, "171")) {
		return "agentSaveCfg (D-Link)";
	}
	if (enterprise_is(object_id, "9")) {
		return "ccCopyTable running to startup (Cisco IOS)";
	}
	return NULL;
}

static int save(setter_t *setter, const ncfg_msw_state_t *state)
{
	uint32_t row[1];

	if (enterprise_is(state->object_id, "4526")) {
		/* FASTPATH agentSaveConfig.0 = 1 (from observium's MIB notes). */
		return add_integer(setter, "1.3.6.1.4.1.4526.10.1.3.1.0", NULL, 0u, 1) &&
		       send_set(setter, "the configuration saved (agentSaveConfig)");
	}
	if (enterprise_is(state->object_id, "171")) {
		/* D-Link agentSaveCfg.0 = 3, "cfg" (from D-Link's MIB). */
		return add_integer(setter, "1.3.6.1.4.1.171.12.1.2.6.0", NULL, 0u, 3) &&
		       send_set(setter, "the configuration saved (agentSaveCfg)");
	}
	if (enterprise_is(state->object_id, "9")) {
		/* CISCO-CONFIG-COPY-MIB ccCopyTable row 1: source runningConfig
		 * (4), destination startupConfig (3), createAndGo. The copy's state
		 * is not waited for. */
		row[0] = 1u;
		return add_integer(setter, "1.3.6.1.4.1.9.9.96.1.1.1.1.3", row, 1u, 4) &&
		       add_integer(setter, "1.3.6.1.4.1.9.9.96.1.1.1.1.4", row, 1u, 3) &&
		       add_integer(setter, "1.3.6.1.4.1.9.9.96.1.1.1.1.14", row, 1u, ROW_CREATE_AND_GO) &&
		       send_set(setter, "the configuration copied to startup (ccCopyTable)");
	}
	ncfg_error_set(setter->err, setter->err_size, "switch `%s`: no save is known for sysObjectID %s",
	    setter->name, state->object_id[0] ? state->object_id : "unknown");
	return 0;
}

int ncfg_msw_converge(ncfg_snmp_session_t *session, const char *name, ncfg_msw_state_t *state,
    const ncfg_msw_want_t *want, char *err, size_t err_size)
{
	setter_t       setter;
	wanted_vlan_t *wanted = NULL;
	size_t         wanted_count = 0;
	size_t         at;
	int            ok = 0;

	memset(&setter, 0, sizeof(setter));
	setter.session = session;
	setter.name = name;
	setter.err = err;
	setter.err_size = err_size;
	setter.bindings = calloc(NCFG_SNMP_VARBINDS_MAX, sizeof(*setter.bindings));
	setter.response = calloc(1, sizeof(*setter.response));
	if (!setter.bindings || !setter.response) {
		ncfg_error_set(err, err_size, "out of memory setting switch `%s`", name);
		goto done;
	}
	if (want->vlan_count && !state->standard_vlans) {
		refuse_unsupported(&setter, state);
		goto done;
	}
	if (want->vlan_count) {
		if (!resolve(&setter, state, want, &wanted, &wanted_count) ||
		    !converge_vlans(&setter, state, wanted, wanted_count)) {
			goto done;
		}
	}
	for (at = 0; at < want->port_count; at++) {
		if (!converge_port(&setter, state, want->ports[at])) {
			goto done;
		}
	}
	if (!set_system(&setter, OID_SYS_NAME, want->system_name, state->system_name, "sysName") ||
	    !set_system(&setter, OID_SYS_LOCATION, want->location, state->location, "sysLocation") ||
	    !set_system(&setter, OID_SYS_CONTACT, want->contact, state->contact, "sysContact")) {
		goto done;
	}
	if (want->save && !save(&setter, state)) {
		goto done;
	}
	ok = reread(&setter, state);
done:
	free(wanted);
	free(setter.bindings);
	free(setter.response);
	return ok;
}

ncfg_snmp_session_t *ncfg_msw_open(const ncfg_msw_target_t *target, char *err, size_t err_size)
{
	ncfg_snmp_config_t   config;
	ncfg_snmp_session_t *session;
	char                 said[NCFG_ERROR_MAX];

	memset(&config, 0, sizeof(config));
	config.host = target->address;
	config.port = target->port;
	config.version = target->version;
	config.community = target->community;
	config.community_length = target->community_length;
	config.user = target->user;
	config.auth = target->auth;
	config.auth_password = target->auth_password;
	config.auth_password_length = target->auth_password_length;
	config.priv = target->priv;
	config.priv_password = target->priv_password;
	config.priv_password_length = target->priv_password_length;
	config.timeout_ms = target->timeout_ms ? target->timeout_ms : 1000;
	config.retries = target->retries ? target->retries : 1;
	session = ncfg_snmp_open(&config, said, sizeof(said));
	if (!session) {
		ncfg_error_set(err, err_size, "switch `%s` at %s: %s", target->name, target->address, said);
		ncfg_log_emitf(LOG, NCFG_LOG_WARNING, "switch `%s` at %s could not be reached: %s",
		    target->name, target->address, said);
	}
	return session;
}
