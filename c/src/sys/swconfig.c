/*
 * swconfig.c -- the requests and replies described in swconfig.h.
 *
 * The replies are the kernel's and are read as hostile all the same, for
 * `wire.c`'s reason: a length in them is a length nobody here chose, and a
 * port number in them indexes nothing here until it has been checked.
 */
#include "ncfg/swconfig.h"

#include "ncfg/wire.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include <linux/netlink.h>

/* The family's version, which the kernel's switch_fam declares as 1. */
#define SWCONFIG_VERSION 1u

static int request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq, int command,
    uint16_t flags, const ncfg_buf_t *attrs, const char *what, char *err, size_t err_size)
{
	ncfg_genl_header_t header;

	if (!family) {
		ncfg_error_set(err, err_size, "a swconfig %s needs the family resolved", what);
		return 0;
	}
	header.cmd = (uint8_t)command;
	header.version = SWCONFIG_VERSION;
	return ncfg_genl_build_request(out, family->id, &header, flags, seq, attrs, err, err_size);
}

int ncfg_swconfig_switches_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    uint32_t seq, char *err, size_t err_size)
{
	/* No attributes and a dump: every switch, which is what the kernel's
	 * GET_SWITCH answers only as a dump. */
	return request(out, family, seq, NCFG_SWCONFIG_CMD_GET_SWITCH, NLM_F_DUMP, NULL,
	    "switch list", err, err_size);
}

/* A string attribute into a fixed buffer, or empty where it is absent. */
static int text_of(const ncfg_wire_attrs_t *attrs, uint16_t kind, char *out, size_t out_size,
    char *err, size_t err_size)
{
	ncfg_wire_attr_t attr;
	ncfg_wire_step_t step;

	out[0] = '\0';
	step = ncfg_wire_attrs_find(attrs, kind, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK) {
		return 1;
	}
	return ncfg_wire_attr_string(&attr, out, out_size, err, err_size);
}

/* A u32 attribute, and whether it was there. */
static int u32_of(const ncfg_wire_attrs_t *attrs, uint16_t kind, uint32_t *out, int *present,
    char *err, size_t err_size)
{
	ncfg_wire_attr_t attr;
	ncfg_wire_step_t step;

	*present = 0;
	*out = 0;
	step = ncfg_wire_attrs_find(attrs, kind, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK) {
		return 1;
	}
	*present = 1;
	return ncfg_wire_attr_u32(&attr, out, err, err_size);
}

int ncfg_swconfig_switch_parse(const void *payload, size_t length, ncfg_swconfig_switch_t *out,
    char *err, size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	int               has_id = 0;
	int               has_ports = 0;
	int               present = 0;

	if (!out) {
		ncfg_error_set(err, err_size, "a switch needs somewhere to be written");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size) ||
	    !u32_of(&attrs, NCFG_SWCONFIG_ATTR_ID, &out->id, &has_id, err, err_size) ||
	    !text_of(&attrs, NCFG_SWCONFIG_ATTR_DEV_NAME, out->device, sizeof(out->device), err,
	    err_size) ||
	    !text_of(&attrs, NCFG_SWCONFIG_ATTR_ALIAS, out->alias, sizeof(out->alias), err,
	    err_size) ||
	    !text_of(&attrs, NCFG_SWCONFIG_ATTR_NAME, out->driver, sizeof(out->driver), err,
	    err_size) ||
	    !u32_of(&attrs, NCFG_SWCONFIG_ATTR_VLANS, &out->vlans, &present, err, err_size) ||
	    !u32_of(&attrs, NCFG_SWCONFIG_ATTR_PORTS, &out->ports, &has_ports, err, err_size) ||
	    !u32_of(&attrs, NCFG_SWCONFIG_ATTR_CPU_PORT, &out->cpu_port, &present, err, err_size)) {
		return 0;
	}
	/* A switch with no number cannot be asked anything, and one with no
	 * name cannot be named in a configuration: neither is one to keep. */
	if (!has_id || out->device[0] == '\0') {
		ncfg_error_set(err, err_size, "a switch reply names %s",
		    has_id ? "no switch by name" : "no switch number");
		return 0;
	}
	if (!has_ports || out->ports == 0u || out->ports > NCFG_SWCONFIG_PORTS_MAX) {
		ncfg_error_set(err, err_size, "switch %s says it has %u ports, which is not a count "
		    "this reads (1 to %u)", out->device, (unsigned)out->ports,
		    (unsigned)NCFG_SWCONFIG_PORTS_MAX);
		return 0;
	}
	return 1;
}

int ncfg_swconfig_list_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    uint32_t switch_id, int command, char *err, size_t err_size)
{
	ncfg_buf_t attrs;
	int        ok;

	if (command != NCFG_SWCONFIG_CMD_LIST_GLOBAL && command != NCFG_SWCONFIG_CMD_LIST_VLAN &&
	    command != NCFG_SWCONFIG_CMD_LIST_PORT) {
		ncfg_error_set(err, err_size, "command %d is not one of swconfig's lists", command);
		return 0;
	}
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_u32(&attrs, NCFG_SWCONFIG_ATTR_ID, switch_id);
	/* Not a dump, which the kernel refuses (EOPNOTSUPP on the LinkIt's): the
	 * list is a plain request whose answer is a message per attribute in one
	 * datagram, each marked NLM_F_MULTI and none ending it, so the reply is
	 * complete when that datagram has been read. More attributes than fit
	 * one would come in a second; no switch swconfig drives has that many. */
	ok = request(out, family, seq, command, 0, &attrs, "attribute list", err, err_size);
	ncfg_buf_free(&attrs);
	return ok;
}

int ncfg_swconfig_attr_parse(const void *payload, size_t length, ncfg_swconfig_attr_t *out,
    char *err, size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	uint32_t          type = 0;
	int               has_id = 0;
	int               has_type = 0;

	if (!out) {
		ncfg_error_set(err, err_size, "a switch attribute needs somewhere to be written");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size) ||
	    !u32_of(&attrs, NCFG_SWCONFIG_ATTR_OP_ID, &out->id, &has_id, err, err_size) ||
	    !u32_of(&attrs, NCFG_SWCONFIG_ATTR_OP_TYPE, &type, &has_type, err, err_size) ||
	    !text_of(&attrs, NCFG_SWCONFIG_ATTR_OP_NAME, out->name, sizeof(out->name), err,
	    err_size)) {
		return 0;
	}
	if (!has_id || !has_type || out->name[0] == '\0') {
		ncfg_error_set(err, err_size, "a switch attribute is listed without its %s",
		    !has_id ? "number" : !has_type ? "type" : "name");
		return 0;
	}
	if (type > (uint32_t)NCFG_SWCONFIG_TYPE_NOVAL) {
		ncfg_error_set(err, err_size, "switch attribute `%s` has type %u, which this does "
		    "not know", out->name, (unsigned)type);
		return 0;
	}
	out->type = (ncfg_swconfig_type_t)type;
	return 1;
}

/* The attributes every operation on one attribute carries. */
static void operation(ncfg_buf_t *attrs, uint32_t switch_id, int command, uint32_t vlan,
    uint32_t attr_id)
{
	ncfg_wire_attr_put_u32(attrs, NCFG_SWCONFIG_ATTR_ID, switch_id);
	ncfg_wire_attr_put_u32(attrs, NCFG_SWCONFIG_ATTR_OP_ID, attr_id);
	if (command == NCFG_SWCONFIG_CMD_GET_VLAN || command == NCFG_SWCONFIG_CMD_SET_VLAN) {
		ncfg_wire_attr_put_u32(attrs, NCFG_SWCONFIG_ATTR_OP_VLAN, vlan);
	}
}

int ncfg_swconfig_get_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    uint32_t switch_id, int command, uint32_t vlan, uint32_t attr_id, char *err, size_t err_size)
{
	ncfg_buf_t attrs;
	int        ok;

	if (command != NCFG_SWCONFIG_CMD_GET_GLOBAL && command != NCFG_SWCONFIG_CMD_GET_VLAN) {
		ncfg_error_set(err, err_size, "command %d is not a swconfig read this makes", command);
		return 0;
	}
	ncfg_buf_init(&attrs, 0);
	operation(&attrs, switch_id, command, vlan, attr_id);
	ok = request(out, family, seq, command, 0, &attrs, "read", err, err_size);
	ncfg_buf_free(&attrs);
	return ok;
}

/* One port of a list, a nest of its id and perhaps the tagged flag. */
static int port_parse(const ncfg_wire_attr_t *nest, ncfg_swconfig_port_t *out, char *err,
    size_t err_size)
{
	ncfg_wire_attrs_t inner;
	ncfg_wire_attr_t  attr;
	ncfg_wire_step_t  step;
	int               has_id = 0;

	ncfg_wire_attrs_start(&inner, nest->value, nest->length);
	if (!u32_of(&inner, NCFG_SWCONFIG_PORT_ID, &out->id, &has_id, err, err_size)) {
		return 0;
	}
	if (!has_id) {
		ncfg_error_set(err, err_size, "a port in a switch's list has no number");
		return 0;
	}
	if (out->id >= NCFG_SWCONFIG_PORTS_MAX) {
		ncfg_error_set(err, err_size, "a switch's list names port %u, past any switch this "
		    "reads", (unsigned)out->id);
		return 0;
	}
	step = ncfg_wire_attrs_find(&inner, NCFG_SWCONFIG_PORT_TAGGED, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	out->tagged = step == NCFG_WIRE_OK;
	return 1;
}

static int has_port(const ncfg_swconfig_ports_t *ports, uint32_t id)
{
	size_t i;

	for (i = 0; i < ports->count; i++) {
		if (ports->ports[i].id == id) {
			return 1;
		}
	}
	return 0;
}

int ncfg_swconfig_value_parse(const void *payload, size_t length, uint32_t *integer,
    ncfg_swconfig_ports_t *ports, int *is_ports, char *err, size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attrs_t list;
	ncfg_wire_attr_t  attr;
	ncfg_wire_step_t  step;
	int               present = 0;

	if (!integer || !ports || !is_ports) {
		ncfg_error_set(err, err_size, "a switch value needs somewhere to be written");
		return 0;
	}
	*integer = 0;
	*is_ports = 0;
	memset(ports, 0, sizeof(*ports));
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size) ||
	    !u32_of(&attrs, NCFG_SWCONFIG_ATTR_OP_VALUE_INT, integer, &present, err, err_size)) {
		return 0;
	}
	if (present) {
		return 1;
	}
	step = ncfg_wire_attrs_find(&attrs, NCFG_SWCONFIG_ATTR_OP_VALUE_PORTS, &attr, err,
	    err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK) {
		ncfg_error_set(err, err_size, "a switch's answer holds neither a number nor a list "
		    "of ports");
		return 0;
	}
	*is_ports = 1;
	ncfg_wire_attrs_start(&list, attr.value, attr.length);
	for (;;) {
		ncfg_wire_attr_t     nest;
		ncfg_swconfig_port_t port;

		step = ncfg_wire_attrs_next(&list, &nest, err, err_size);
		if (step == NCFG_WIRE_BAD) {
			return 0;
		}
		if (step != NCFG_WIRE_OK) {
			break;
		}
		if (nest.kind != NCFG_SWCONFIG_ATTR_PORT) {
			continue;
		}
		memset(&port, 0, sizeof(port));
		if (!port_parse(&nest, &port, err, err_size)) {
			return 0;
		}
		/* Each port once: a list naming one twice is not a list the switch
		 * could hold, and the count below is bounded by the ports' range. */
		if (has_port(ports, port.id)) {
			ncfg_error_set(err, err_size, "a switch's list names port %u twice",
			    (unsigned)port.id);
			return 0;
		}
		ports->ports[ports->count++] = port;
	}
	return 1;
}

int ncfg_swconfig_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    uint32_t switch_id, int command, uint32_t vlan, uint32_t attr_id, const uint32_t *integer,
    const ncfg_swconfig_ports_t *ports, char *err, size_t err_size)
{
	ncfg_buf_t attrs;
	int        ok;

	if (command != NCFG_SWCONFIG_CMD_SET_GLOBAL && command != NCFG_SWCONFIG_CMD_SET_VLAN) {
		ncfg_error_set(err, err_size, "command %d is not a swconfig change this makes",
		    command);
		return 0;
	}
	if (integer && ports) {
		ncfg_error_set(err, err_size, "a switch attribute is set to a number or to ports, "
		    "not both");
		return 0;
	}
	ncfg_buf_init(&attrs, 0);
	operation(&attrs, switch_id, command, vlan, attr_id);
	if (integer) {
		ncfg_wire_attr_put_u32(&attrs, NCFG_SWCONFIG_ATTR_OP_VALUE_INT, *integer);
	}
	if (ports) {
		ncfg_buf_t list;
		size_t     i;

		ncfg_buf_init(&list, 0);
		for (i = 0; i < ports->count; i++) {
			ncfg_buf_t port;

			ncfg_buf_init(&port, 0);
			ncfg_wire_attr_put_u32(&port, NCFG_SWCONFIG_PORT_ID, ports->ports[i].id);
			if (ports->ports[i].tagged) {
				ncfg_wire_attr_put(&port, NCFG_SWCONFIG_PORT_TAGGED, NULL, 0);
			}
			ncfg_wire_attr_put_nested(&list, NCFG_SWCONFIG_ATTR_PORT, &port);
			ncfg_buf_free(&port);
		}
		ncfg_wire_attr_put_nested(&attrs, NCFG_SWCONFIG_ATTR_OP_VALUE_PORTS, &list);
		ncfg_buf_free(&list);
	}
	ok = request(out, family, seq, command, NLM_F_ACK, &attrs, "change", err, err_size);
	ncfg_buf_free(&attrs);
	return ok;
}

int ncfg_swconfig_ports_parse(const char *text, ncfg_swconfig_ports_t *out, char *err,
    size_t err_size)
{
	const char *at = text;

	if (!out) {
		ncfg_error_set(err, err_size, "a port list needs somewhere to be written");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!text) {
		return 1;
	}
	for (;;) {
		unsigned long id = 0;
		int           digits = 0;
		int           tagged = 0;

		while (*at == ' ' || *at == '\t') {
			at++;
		}
		if (*at == '\0') {
			return 1;
		}
		while (isdigit((unsigned char)*at) && digits < 3) {
			id = id * 10u + (unsigned long)(*at - '0');
			at++;
			digits++;
		}
		if (*at == 't') {
			tagged = 1;
			at++;
		}
		if (digits == 0 || (*at != '\0' && *at != ' ' && *at != '\t')) {
			ncfg_error_set(err, err_size, "`%s` is not a list of switch ports: each is a "
			    "number, `t` after one that is tagged, apart by spaces, as \"0 2 3 4 6t\"",
			    text);
			return 0;
		}
		if (id >= NCFG_SWCONFIG_PORTS_MAX) {
			ncfg_error_set(err, err_size, "port %lu in `%s` is past any switch this drives "
			    "(below %u)", id, text, (unsigned)NCFG_SWCONFIG_PORTS_MAX);
			return 0;
		}
		if (has_port(out, (uint32_t)id)) {
			ncfg_error_set(err, err_size, "port %lu is named twice in `%s`", id, text);
			return 0;
		}
		out->ports[out->count].id = (uint32_t)id;
		out->ports[out->count].tagged = tagged;
		out->count++;
	}
}

void ncfg_swconfig_ports_format(const ncfg_swconfig_ports_t *ports, char *out, size_t out_size)
{
	size_t used = 0;
	size_t i;

	if (!out || out_size == 0u) {
		return;
	}
	out[0] = '\0';
	for (i = 0; ports && i < ports->count; i++) {
		int wrote = snprintf(out + used, out_size - used, "%s%u%s", i ? " " : "",
		    (unsigned)ports->ports[i].id, ports->ports[i].tagged ? "t" : "");

		if (wrote < 0 || (size_t)wrote >= out_size - used) {
			return;
		}
		used += (size_t)wrote;
	}
}

int ncfg_swconfig_ports_equal(const ncfg_swconfig_ports_t *a, const ncfg_swconfig_ports_t *b)
{
	size_t i;
	size_t j;

	if (a->count != b->count) {
		return 0;
	}
	for (i = 0; i < a->count; i++) {
		for (j = 0; j < b->count; j++) {
			if (a->ports[i].id == b->ports[j].id) {
				break;
			}
		}
		if (j == b->count || !a->ports[i].tagged != !b->ports[j].tagged) {
			return 0;
		}
	}
	return 1;
}

int ncfg_swconfig_applied_path(const char *run_dir, const char *name, char *out, size_t out_size)
{
	int written;

	if (!run_dir || !name || !name[0] || strchr(name, '/') || strcmp(name, ".") == 0 ||
	    strcmp(name, "..") == 0 || !out || out_size == 0u) {
		return 0;
	}
	written = snprintf(out, out_size, "%s/swconfig/%s", run_dir, name);
	return written > 0 && (size_t)written < out_size;
}
