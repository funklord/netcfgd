/*
 * lldp.c -- what a managed switch hears on its ports, read over SNMP from its
 * LLDP agent (project.md 10.1118). Read only: nothing here sets anything.
 *
 * THE OIDS ARE THE IEEE'S
 *   From the MIB texts IEEE 802.1 publishes, read 2026-12-24:
 *   LLDP-MIB-200505060000Z (lldpMIB 1.0.8802.1.1.2) and
 *   LLDP-V2-MIB-200906080000Z (lldpV2MIB 1.3.111.2.802.1.1.13). In both,
 *   the local port table is {LocalSystemData 7} and the remote table
 *   {RemoteSystemsData 1}. LLDP-MIB's remote rows are indexed (TimeMark,
 *   LocalPortNum, RemIndex) with ChassisIdSubtype..SysName in columns 4..9;
 *   LLDP-V2-MIB's (TimeMark, LocalIfIndex, LocalDestMACAddress, RemIndex),
 *   columns 5..10. LLDP-MIB says a LocalPortNum "will have the same value as
 *   the dot1dBasePort" where the port is a bridge port; LLDP-V2-MIB names the
 *   interface by its ifIndex outright.
 *
 * LLDP-MIB FIRST
 *   Most switches serve it; some newer ones serve only V2. V2 is asked only
 *   where LLDP-MIB answers nothing at all, neither neighbours nor local ports.
 */
#include "ncfg/managed_switch.h"

#include "ncfg/log.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG "switch"

#define OID_V1_LOC_PORT "1.0.8802.1.1.2.1.3.7.1"
#define OID_V1_REMOTE   "1.0.8802.1.1.2.1.4.1.1"
#define OID_V2_LOC_PORT "1.3.111.2.802.1.1.13.1.3.7.1"
#define OID_V2_REMOTE   "1.3.111.2.802.1.1.13.1.4.1.1"

/* An LLDP ID is 1..255 octets (LldpChassisId, LldpPortId). */
#define ID_OCTETS_MAX 255u
/* The local port table's rows kept: one per LLDP port. */
#define LOCAL_PORTS_MAX NCFG_MSW_PORTS_MAX

/* LldpChassisIdSubtype and LldpPortIdSubtype, as LLDP-MIB numbers them. */
enum {
	CHASSIS_COMPONENT = 1, CHASSIS_ALIAS, CHASSIS_PORT_COMPONENT, CHASSIS_MAC, CHASSIS_NETWORK,
	CHASSIS_NAME, CHASSIS_LOCAL
};
enum {
	PORT_ALIAS = 1, PORT_COMPONENT, PORT_MAC, PORT_NETWORK, PORT_NAME, PORT_CIRCUIT, PORT_LOCAL
};

typedef struct {
	int64_t subtype;
	int     has_subtype;
	uint8_t bytes[ID_OCTETS_MAX];
	size_t  length;
	int     has_bytes;
} lldp_id_t;

typedef struct {
	uint32_t  key[4];
	lldp_id_t chassis;
	lldp_id_t port;
	char      port_description[NCFG_MSW_TEXT_MAX];
	char      system_name[NCFG_MSW_TEXT_MAX];
} row_t;

typedef struct {
	uint32_t  number;
	lldp_id_t id;
	char      description[NCFG_MSW_TEXT_MAX];
} local_t;

typedef struct {
	ncfg_snmp_oid_t root;
	size_t          index_count;  /* the sub-identifiers after the column */
	int             version;
	row_t          *rows;
	size_t          row_count;
	local_t        *locals;
	size_t          local_count;
	size_t          seen;         /* bindings under the root, kept or not */
	int             failed;       /* more than this keeps, or out of memory */
} walk_t;

/* ------------------------------------------------------------------------ *
 * IDs as text
 * ------------------------------------------------------------------------ */

static void printable(char *out, size_t out_size, const uint8_t *bytes, size_t length)
{
	size_t at;
	size_t room = out_size - 1u;

	if (length > room) {
		length = room;
	}
	for (at = 0; at < length; at++) {
		out[at] = bytes[at] >= 0x20u && bytes[at] <= 0x7eu ? (char)bytes[at] : '?';
	}
	out[length] = '\0';
}

/* "aa:bb:..", shortened with "..." where OUT cannot hold it all. */
static void colon_hex(char *out, size_t out_size, const uint8_t *bytes, size_t length)
{
	size_t used = 0;
	size_t at;

	out[0] = '\0';
	for (at = 0; at < length; at++) {
		if (used + 3u + 4u > out_size) {
			(void)snprintf(out + used, out_size - used, "...");
			return;
		}
		used += (size_t)snprintf(out + used, out_size - used, at ? ":%02x" : "%02x", bytes[at]);
	}
}

/* WORD, a space and the octets as hex, all in OUT: the hex is written after
 * the word rather than beside it, so a shortened one keeps its "...". */
static void word_hex(char *out, size_t out_size, const char *word, const uint8_t *bytes, size_t length)
{
	int used = snprintf(out, out_size, "%s ", word);

	if (used < 0 || (size_t)used >= out_size) {
		return;
	}
	if (length == 0u) {
		(void)snprintf(out + used, out_size - (size_t)used, "(empty)");
		return;
	}
	colon_hex(out + used, out_size - (size_t)used, bytes, length);
}

/* A network address: the IANA AddressFamilyNumbers octet, then the address.
 * IPv4 (1) and IPv6 (2) as their text; anything else as hex. */
static void network_text(char *out, size_t out_size, const uint8_t *bytes, size_t length)
{
	char text[INET6_ADDRSTRLEN];

	if (length == 5u && bytes[0] == 1u && inet_ntop(AF_INET, bytes + 1, text, sizeof(text))) {
		(void)snprintf(out, out_size, "ip %s", text);
		return;
	}
	if (length == 17u && bytes[0] == 2u && inet_ntop(AF_INET6, bytes + 1, text, sizeof(text))) {
		(void)snprintf(out, out_size, "ip %s", text);
		return;
	}
	word_hex(out, out_size, "address", bytes, length);
}

void ncfg_msw_lldp_id_text(int chassis, int64_t subtype, const uint8_t *bytes, size_t length, char *out,
    size_t out_size)
{
	char        body[NCFG_MSW_LLDP_ID_MAX];
	const char *word = NULL;
	int         mac = chassis ? subtype == CHASSIS_MAC : subtype == PORT_MAC;
	int         network = chassis ? subtype == CHASSIS_NETWORK : subtype == PORT_NETWORK;

	if (!out || out_size == 0u) {
		return;
	}
	if (!bytes) {
		length = 0;
	}
	if (mac && length == 6u) {
		word_hex(out, out_size, "mac", bytes, length);
		return;
	}
	if (network) {
		network_text(out, out_size, bytes, length);
		return;
	}
	if (chassis) {
		switch (subtype) {
		case CHASSIS_COMPONENT:      word = "component"; break;
		case CHASSIS_ALIAS:          word = "alias"; break;
		case CHASSIS_PORT_COMPONENT: word = "port-component"; break;
		case CHASSIS_NAME:           word = "name"; break;
		case CHASSIS_LOCAL:          word = "local"; break;
		default:                     break;
		}
	} else {
		switch (subtype) {
		case PORT_ALIAS:     word = "alias"; break;
		case PORT_COMPONENT: word = "component"; break;
		case PORT_NAME:      word = "name"; break;
		case PORT_LOCAL:     word = "local"; break;
		default:             break; /* agentCircuitId (6) is octets, shown as hex */
		}
	}
	if (word) {
		printable(body, sizeof(body), bytes, length);
		(void)snprintf(out, out_size, "%s %s", word, body);
		return;
	}
	word_hex(out, out_size, "hex", bytes, length);
}

/* ------------------------------------------------------------------------ *
 * Walking
 * ------------------------------------------------------------------------ */

static row_t *row_by_key(walk_t *walk, const uint32_t *key)
{
	size_t at;
	row_t *grown;

	for (at = walk->row_count; at > 0u; at--) {
		if (memcmp(walk->rows[at - 1u].key, key, walk->index_count * sizeof(*key)) == 0) {
			return &walk->rows[at - 1u];
		}
	}
	if (walk->row_count >= NCFG_MSW_NEIGHBOURS_MAX) {
		return NULL;
	}
	grown = realloc(walk->rows, (walk->row_count + 1u) * sizeof(*grown));
	if (!grown) {
		return NULL;
	}
	walk->rows = grown;
	memset(&walk->rows[walk->row_count], 0, sizeof(*grown));
	memcpy(walk->rows[walk->row_count].key, key, walk->index_count * sizeof(*key));
	return &walk->rows[walk->row_count++];
}

static local_t *local_by_number(walk_t *walk, uint32_t number)
{
	size_t   at;
	local_t *grown;

	for (at = 0; at < walk->local_count; at++) {
		if (walk->locals[at].number == number) {
			return &walk->locals[at];
		}
	}
	if (walk->local_count >= LOCAL_PORTS_MAX) {
		return NULL;
	}
	grown = realloc(walk->locals, (walk->local_count + 1u) * sizeof(*grown));
	if (!grown) {
		return NULL;
	}
	walk->locals = grown;
	memset(&walk->locals[walk->local_count], 0, sizeof(*grown));
	walk->locals[walk->local_count].number = number;
	return &walk->locals[walk->local_count++];
}

static void take_subtype(lldp_id_t *id, const ncfg_snmp_varbind_t *varbind)
{
	if (varbind->type == NCFG_SNMP_INTEGER) {
		id->subtype = varbind->integer;
		id->has_subtype = 1;
	}
}

static void take_bytes(lldp_id_t *id, const ncfg_snmp_varbind_t *varbind)
{
	size_t length = varbind->bytes_length < ID_OCTETS_MAX ? varbind->bytes_length : ID_OCTETS_MAX;

	if (varbind->type != NCFG_SNMP_OCTET_STRING) {
		return;
	}
	memcpy(id->bytes, varbind->bytes, length);
	id->length = length;
	id->has_bytes = 1;
}

static void take_text(char *out, size_t out_size, const ncfg_snmp_varbind_t *varbind)
{
	if (varbind->type != NCFG_SNMP_OCTET_STRING) {
		return;
	}
	printable(out, out_size, varbind->bytes, varbind->bytes_length);
}

/* One binding of the remote table: column, then the index. A name of the
 * wrong length for its table is not this table's and is passed over. */
static int each_remote(void *context, const ncfg_snmp_varbind_t *varbind)
{
	walk_t  *walk = context;
	size_t   base = walk->root.length;
	uint32_t key[4];
	uint32_t column;
	uint32_t first;  /* the first data column: 4 in LLDP-MIB, 5 in V2 */
	row_t   *row;
	size_t   at;

	if (!ncfg_snmp_oid_under(&varbind->name, &walk->root)) {
		return 1;
	}
	walk->seen++;
	if (varbind->name.length != base + 1u + walk->index_count) {
		return 1;
	}
	column = varbind->name.sub[base];
	for (at = 0; at < walk->index_count; at++) {
		key[at] = varbind->name.sub[base + 1u + at];
	}
	first = walk->version == 1 ? 4u : 5u;
	if (column < first || column > first + 5u) {
		return 1;
	}
	row = row_by_key(walk, key);
	if (!row) {
		walk->failed = 1;
		return 0;
	}
	switch (column - first) {
	case 0: take_subtype(&row->chassis, varbind); break;
	case 1: take_bytes(&row->chassis, varbind); break;
	case 2: take_subtype(&row->port, varbind); break;
	case 3: take_bytes(&row->port, varbind); break;
	case 4: take_text(row->port_description, sizeof(row->port_description), varbind); break;
	case 5: take_text(row->system_name, sizeof(row->system_name), varbind); break;
	default: break;
	}
	return 1;
}

/* One binding of the local port table: column (2 subtype, 3 ID, 4
 * description, the same in both MIBs), then the port's number. */
static int each_local(void *context, const ncfg_snmp_varbind_t *varbind)
{
	walk_t  *walk = context;
	size_t   base = walk->root.length;
	uint32_t column;
	local_t *local;

	if (!ncfg_snmp_oid_under(&varbind->name, &walk->root)) {
		return 1;
	}
	walk->seen++;
	if (varbind->name.length != base + 2u) {
		return 1;
	}
	column = varbind->name.sub[base];
	if (column < 2u || column > 4u) {
		return 1;
	}
	local = local_by_number(walk, varbind->name.sub[base + 1u]);
	if (!local) {
		walk->failed = 1;
		return 0;
	}
	if (column == 2u) {
		take_subtype(&local->id, varbind);
	} else if (column == 3u) {
		take_bytes(&local->id, varbind);
	} else {
		take_text(local->description, sizeof(local->description), varbind);
	}
	return 1;
}

static int walk_table(ncfg_snmp_session_t *session, const char *root, ncfg_snmp_each_t each, walk_t *walk,
    char *err, size_t err_size)
{
	char why[NCFG_ERROR_MAX];

	if (!ncfg_snmp_oid_parse(root, &walk->root, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "the OID %s does not parse: %s", root, why);
		return 0;
	}
	if (!ncfg_snmp_walk(session, &walk->root, each, walk, err, err_size)) {
		return 0;
	}
	if (walk->failed) {
		ncfg_error_set(err, err_size, "walking %s: more than %u rows, or out of memory", root,
		    NCFG_MSW_NEIGHBOURS_MAX);
		return 0;
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Naming the local port
 * ------------------------------------------------------------------------ */

static const ncfg_msw_port_t *port_by_name(const ncfg_msw_state_t *state, const char *name)
{
	return state && name[0] ? ncfg_msw_port_named(state, name) : NULL;
}

/*
 * Which of the switch's interfaces LLDP-MIB's port NUMBER is: the one its own
 * local port row names (an interfaceName or local ID, or a description, equal
 * to an ifName); else the bridge port of that number, as LLDP-MIB says it is;
 * else the interface of that ifIndex, which some agents (lldpd among them)
 * use; else none.
 */
static const char *local_name_v1(const walk_t *walk, const ncfg_msw_state_t *state, uint32_t number)
{
	char                   text[NCFG_MSW_NAME_MAX];
	const ncfg_msw_port_t *port = NULL;
	size_t                 at;

	for (at = 0; at < walk->local_count && !port; at++) {
		const local_t *local = &walk->locals[at];

		if (local->number != number) {
			continue;
		}
		if (local->id.has_bytes && local->id.has_subtype &&
		    (local->id.subtype == PORT_NAME || local->id.subtype == PORT_LOCAL)) {
			printable(text, sizeof(text), local->id.bytes, local->id.length);
			port = port_by_name(state, text);
		}
		if (!port) {
			port = port_by_name(state, local->description);
		}
	}
	for (at = 0; state && !port && at < state->port_count; at++) {
		if (state->ports[at].bridge_port == number) {
			port = &state->ports[at];
		}
	}
	for (at = 0; state && !port && at < state->port_count; at++) {
		if (state->ports[at].if_index == number) {
			port = &state->ports[at];
		}
	}
	return port ? port->name : NULL;
}

static const char *local_name_v2(const ncfg_msw_state_t *state, uint32_t if_index)
{
	size_t at;

	for (at = 0; state && at < state->port_count; at++) {
		if (state->ports[at].if_index == if_index) {
			return state->ports[at].name;
		}
	}
	return NULL;
}

static int by_port(const void *left, const void *right)
{
	const ncfg_msw_neighbour_t *a = left;
	const ncfg_msw_neighbour_t *b = right;

	if (a->local_number != b->local_number) {
		return a->local_number < b->local_number ? -1 : 1;
	}
	return a->remote_index < b->remote_index ? -1 : a->remote_index > b->remote_index;
}

/* ------------------------------------------------------------------------ *
 * The neighbours
 * ------------------------------------------------------------------------ */

static void walk_free(walk_t *walk)
{
	free(walk->rows);
	free(walk->locals);
	memset(walk, 0, sizeof(*walk));
}

/* Both tables of one MIB. *ANSWERED: whether anything at all lay under them. */
static int read_mib(ncfg_snmp_session_t *session, int version, walk_t *walk, int *answered, char *err,
    size_t err_size)
{
	size_t seen;

	memset(walk, 0, sizeof(*walk));
	walk->version = version;
	walk->index_count = version == 1 ? 3u : 4u;
	if (!walk_table(session, version == 1 ? OID_V1_REMOTE : OID_V2_REMOTE, each_remote, walk, err,
	        err_size)) {
		return 0;
	}
	seen = walk->seen;
	walk->seen = 0;
	if (!walk_table(session, version == 1 ? OID_V1_LOC_PORT : OID_V2_LOC_PORT, each_local, walk, err,
	        err_size)) {
		return 0;
	}
	*answered = seen > 0u || walk->seen > 0u;
	return 1;
}

int ncfg_msw_neighbours(ncfg_snmp_session_t *session, const char *name, const ncfg_msw_state_t *state,
    ncfg_msw_neighbour_t **out, size_t *count, char *note, size_t note_size, char *err, size_t err_size)
{
	walk_t                walk;
	ncfg_msw_neighbour_t *list;
	int                   answered = 0;
	size_t                at;

	if (!session || !out || !count) {
		ncfg_error_set(err, err_size, "LLDP neighbours were asked of no switch");
		return 0;
	}
	*out = NULL;
	*count = 0;
	if (note && note_size) {
		note[0] = '\0';
	}
	if (!read_mib(session, 1, &walk, &answered, err, err_size)) {
		walk_free(&walk);
		return 0;
	}
	if (!answered) {
		walk_free(&walk);
		ncfg_log_emitf(LOG, NCFG_LOG_VERBOSE, "switch `%s` answers nothing under LLDP-MIB; asking "
		    "LLDP-V2-MIB", name ? name : "");
		if (!read_mib(session, 2, &walk, &answered, err, err_size)) {
			walk_free(&walk);
			return 0;
		}
	}
	if (!answered) {
		walk_free(&walk);
		if (note && note_size) {
			(void)snprintf(note, note_size, "the switch serves neither LLDP-MIB nor LLDP-V2-MIB");
		}
		ncfg_log_emitf(LOG, NCFG_LOG_INFO, "switch `%s` serves neither LLDP-MIB nor LLDP-V2-MIB, so its "
		    "neighbours are not known", name ? name : "");
		return 1;
	}
	if (walk.row_count == 0u) {
		if (note && note_size) {
			(void)snprintf(note, note_size, "LLDP-%sMIB is served and no port has heard a neighbour",
			    walk.version == 1 ? "" : "V2-");
		}
		walk_free(&walk);
		return 1;
	}
	list = calloc(walk.row_count, sizeof(*list));
	if (!list) {
		walk_free(&walk);
		ncfg_error_set(err, err_size, "out of memory for %zu LLDP neighbours", walk.row_count);
		return 0;
	}
	for (at = 0; at < walk.row_count; at++) {
		const row_t          *row = &walk.rows[at];
		ncfg_msw_neighbour_t *neighbour = &list[at];
		const char           *local;

		neighbour->version = walk.version;
		neighbour->local_number = row->key[1];
		neighbour->remote_index = row->key[walk.index_count - 1u];
		local = walk.version == 1 ? local_name_v1(&walk, state, neighbour->local_number)
		                          : local_name_v2(state, neighbour->local_number);
		if (local) {
			(void)snprintf(neighbour->local_port, sizeof(neighbour->local_port), "%s", local);
		} else {
			(void)snprintf(neighbour->local_port, sizeof(neighbour->local_port), "lldp port %u",
			    neighbour->local_number);
		}
		ncfg_msw_lldp_id_text(1, row->chassis.has_subtype ? row->chassis.subtype : 0, row->chassis.bytes,
		    row->chassis.length, neighbour->chassis, sizeof(neighbour->chassis));
		ncfg_msw_lldp_id_text(0, row->port.has_subtype ? row->port.subtype : 0, row->port.bytes,
		    row->port.length, neighbour->port_id, sizeof(neighbour->port_id));
		(void)snprintf(neighbour->port_description, sizeof(neighbour->port_description), "%s",
		    row->port_description);
		(void)snprintf(neighbour->system_name, sizeof(neighbour->system_name), "%s", row->system_name);
	}
	qsort(list, walk.row_count, sizeof(*list), by_port);
	*out = list;
	*count = walk.row_count;
	ncfg_log_emitf(LOG, NCFG_LOG_VERBOSE, "switch `%s`: %zu LLDP neighbour%s, from LLDP-%sMIB",
	    name ? name : "", walk.row_count, walk.row_count == 1u ? "" : "s", walk.version == 1 ? "" : "V2-");
	walk_free(&walk);
	return 1;
}
