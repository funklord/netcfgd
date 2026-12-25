/*
 * swconfig_test.c -- a switch's replies and netcfgd's requests, against bytes
 * rather than against a switch.
 *
 * WHAT IS CHECKED
 *   That a switch is kept only when it can be addressed and named, an
 *   attribute only with its number, type and name, and a port list only when
 *   each port is in range and named once -- the kernel's numbers index nothing
 *   here until they have been checked. That a port list set is the list read:
 *   the `SET_VLAN` request is taken apart by the same parser as a `GET_VLAN`
 *   answer. And OpenWrt's text for a list, "0 2 3 4 6t", both ways, with each
 *   refusal. tests/hull/linkit/switch.sh is the same against a switch.
 */
#include "ncfg/swconfig.h"
#include "ncfg/swconfig_ports.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/genl.h"
#include "ncfg/wire.h"

#include <stdio.h>
#include <string.h>

#include <linux/netlink.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static void detail(const char *what, const char *value)
{
	printf("  %s: %s\n", what, value ? value : "(none)");
}

static void header(ncfg_buf_t *out, int command)
{
	ncfg_genl_header_t genl = { (uint8_t)command, 1 };

	ncfg_buf_init(out, 0);
	ncfg_genl_header_encode(&genl, out);
}

/* A GET_SWITCH answer; `device` NULL leaves it unnamed, `ports` 0 out. */
static void a_switch(ncfg_buf_t *out, int with_id, const char *device, uint32_t ports)
{
	header(out, NCFG_SWCONFIG_CMD_GET_SWITCH);
	if (with_id) {
		ncfg_wire_attr_put_u32(out, NCFG_SWCONFIG_ATTR_ID, 0u);
	}
	if (device) {
		ncfg_wire_attr_put_str(out, NCFG_SWCONFIG_ATTR_DEV_NAME, device);
	}
	ncfg_wire_attr_put_str(out, NCFG_SWCONFIG_ATTR_ALIAS, "rt305x");
	ncfg_wire_attr_put_str(out, NCFG_SWCONFIG_ATTR_NAME, "rt305x-esw");
	ncfg_wire_attr_put_u32(out, NCFG_SWCONFIG_ATTR_VLANS, 16u);
	if (ports) {
		ncfg_wire_attr_put_u32(out, NCFG_SWCONFIG_ATTR_PORTS, ports);
	}
	ncfg_wire_attr_put_u32(out, NCFG_SWCONFIG_ATTR_CPU_PORT, 6u);
}

static void a_switch_is_kept_only_when_it_can_be_asked_and_named(void)
{
	ncfg_swconfig_switch_t sw;
	ncfg_buf_t             reply;
	char                   err[NCFG_ERROR_MAX];

	a_switch(&reply, 1, "switch0", 7u);
	check(ncfg_swconfig_switch_parse(reply.data, reply.length, &sw, err, sizeof(err)) &&
	    sw.id == 0u && strcmp(sw.device, "switch0") == 0 && strcmp(sw.alias, "rt305x") == 0 &&
	    strcmp(sw.driver, "rt305x-esw") == 0 && sw.ports == 7u && sw.cpu_port == 6u &&
	    sw.vlans == 16u, "a switch is read: switch0, rt305x, 7 ports, the CPU's the 6th");
	ncfg_buf_free(&reply);

	a_switch(&reply, 0, "switch0", 7u);
	check(!ncfg_swconfig_switch_parse(reply.data, reply.length, &sw, err, sizeof(err)),
	    "  one with no number is refused");
	detail("said", err);
	ncfg_buf_free(&reply);
	a_switch(&reply, 1, NULL, 7u);
	check(!ncfg_swconfig_switch_parse(reply.data, reply.length, &sw, err, sizeof(err)),
	    "  one with no name is refused");
	ncfg_buf_free(&reply);
	a_switch(&reply, 1, "switch0", 0u);
	check(!ncfg_swconfig_switch_parse(reply.data, reply.length, &sw, err, sizeof(err)),
	    "  one that gives no port count is refused");
	ncfg_buf_free(&reply);
	a_switch(&reply, 1, "switch0", 99u);
	check(!ncfg_swconfig_switch_parse(reply.data, reply.length, &sw, err, sizeof(err)),
	    "  one claiming 99 ports is refused");
	detail("said", err);
	ncfg_buf_free(&reply);
}

static void an_attribute(ncfg_buf_t *out, uint32_t id, int type, const char *name)
{
	header(out, NCFG_SWCONFIG_CMD_LIST_GLOBAL);
	ncfg_wire_attr_put_u32(out, NCFG_SWCONFIG_ATTR_OP_ID, id);
	if (type >= 0) {
		ncfg_wire_attr_put_u32(out, NCFG_SWCONFIG_ATTR_OP_TYPE, (uint32_t)type);
	}
	if (name) {
		ncfg_wire_attr_put_str(out, NCFG_SWCONFIG_ATTR_OP_NAME, name);
	}
	ncfg_wire_attr_put_str(out, NCFG_SWCONFIG_ATTR_OP_DESCRIPTION, "Enable VLAN mode");
}

static void an_attribute_is_found_by_name_with_its_number_and_type(void)
{
	ncfg_swconfig_attr_t attr;
	ncfg_buf_t           reply;
	char                 err[NCFG_ERROR_MAX];

	an_attribute(&reply, 0u, NCFG_SWCONFIG_TYPE_INT, "enable_vlan");
	check(ncfg_swconfig_attr_parse(reply.data, reply.length, &attr, err, sizeof(err)) &&
	    attr.id == 0u && attr.type == NCFG_SWCONFIG_TYPE_INT &&
	    strcmp(attr.name, "enable_vlan") == 0, "a driver's attribute is read: enable_vlan, 0, int");
	ncfg_buf_free(&reply);
	an_attribute(&reply, NCFG_SWCONFIG_GLOBAL_APPLY, NCFG_SWCONFIG_TYPE_NOVAL, "apply");
	check(ncfg_swconfig_attr_parse(reply.data, reply.length, &attr, err, sizeof(err)) &&
	    attr.id == NCFG_SWCONFIG_GLOBAL_APPLY && attr.type == NCFG_SWCONFIG_TYPE_NOVAL,
	    "  and the core's, apply at 0x1000 with no value");
	ncfg_buf_free(&reply);
	an_attribute(&reply, 1u, NCFG_SWCONFIG_TYPE_INT, NULL);
	check(!ncfg_swconfig_attr_parse(reply.data, reply.length, &attr, err, sizeof(err)),
	    "  one with no name is refused");
	ncfg_buf_free(&reply);
	an_attribute(&reply, 1u, -1, "enable_vlan");
	check(!ncfg_swconfig_attr_parse(reply.data, reply.length, &attr, err, sizeof(err)),
	    "  one with no type is refused");
	ncfg_buf_free(&reply);
	an_attribute(&reply, 1u, 9, "enable_vlan");
	check(!ncfg_swconfig_attr_parse(reply.data, reply.length, &attr, err, sizeof(err)),
	    "  one of a type this does not know is refused");
	detail("said", err);
	ncfg_buf_free(&reply);
}

/* A GET_VLAN answer holding these ports. */
static void ports_reply(ncfg_buf_t *out, const uint32_t *ids, const int *tagged, size_t count)
{
	ncfg_buf_t list;
	size_t     i;

	header(out, NCFG_SWCONFIG_CMD_GET_VLAN);
	ncfg_buf_init(&list, 0);
	for (i = 0; i < count; i++) {
		ncfg_buf_t port;

		ncfg_buf_init(&port, 0);
		ncfg_wire_attr_put_u32(&port, NCFG_SWCONFIG_PORT_ID, ids[i]);
		if (tagged[i]) {
			ncfg_wire_attr_put(&port, NCFG_SWCONFIG_PORT_TAGGED, NULL, 0);
		}
		ncfg_wire_attr_put_nested(&list, NCFG_SWCONFIG_ATTR_PORT, &port);
		ncfg_buf_free(&port);
	}
	ncfg_wire_attr_put_nested(out, NCFG_SWCONFIG_ATTR_OP_VALUE_PORTS, &list);
	ncfg_buf_free(&list);
}

static void a_value_is_a_number_or_a_list_of_ports_each_once_in_range(void)
{
	static const uint32_t lan[] = { 0u, 2u, 3u, 4u, 6u };
	static const int      lan_tagged[] = { 0, 0, 0, 0, 1 };
	static const uint32_t twice[] = { 1u, 1u };
	static const uint32_t far[] = { 40u };
	static const int      none[] = { 0, 0 };
	ncfg_swconfig_ports_t ports;
	ncfg_buf_t            reply;
	uint32_t              integer = 0;
	int                   is_ports = 0;
	char                  text[64];
	char                  err[NCFG_ERROR_MAX];

	header(&reply, NCFG_SWCONFIG_CMD_GET_GLOBAL);
	ncfg_wire_attr_put_u32(&reply, NCFG_SWCONFIG_ATTR_OP_VALUE_INT, 1u);
	check(ncfg_swconfig_value_parse(reply.data, reply.length, &integer, &ports, &is_ports, err,
	    sizeof(err)) && integer == 1u && !is_ports, "a number is read: enable_vlan 1");
	ncfg_buf_free(&reply);

	ports_reply(&reply, lan, lan_tagged, 5u);
	check(ncfg_swconfig_value_parse(reply.data, reply.length, &integer, &ports, &is_ports, err,
	    sizeof(err)) && is_ports && ports.count == 5u, "a list of ports is read");
	ncfg_swconfig_ports_format(&ports, text, sizeof(text));
	check(strcmp(text, "0 2 3 4 6t") == 0, "  and written as OpenWrt does: 0 2 3 4 6t");
	detail("written", text);
	ncfg_buf_free(&reply);

	ports_reply(&reply, twice, none, 2u);
	check(!ncfg_swconfig_value_parse(reply.data, reply.length, &integer, &ports, &is_ports, err,
	    sizeof(err)), "  a list naming a port twice is refused");
	ncfg_buf_free(&reply);
	ports_reply(&reply, far, none, 1u);
	check(!ncfg_swconfig_value_parse(reply.data, reply.length, &integer, &ports, &is_ports, err,
	    sizeof(err)), "  a list naming port 40 is refused");
	detail("said", err);
	ncfg_buf_free(&reply);
	header(&reply, NCFG_SWCONFIG_CMD_GET_VLAN);
	ncfg_wire_attr_put_str(&reply, NCFG_SWCONFIG_ATTR_OP_VALUE_STR, "words");
	check(!ncfg_swconfig_value_parse(reply.data, reply.length, &integer, &ports, &is_ports, err,
	    sizeof(err)), "  an answer holding neither is refused");
	ncfg_buf_free(&reply);
}

/* The genl payload of a request this built: the netlink header off. */
static int payload_of(const ncfg_buf_t *message, const uint8_t **payload, size_t *length)
{
	if (message->length <= NLMSG_HDRLEN) {
		return 0;
	}
	*payload = (const uint8_t *)message->data + NLMSG_HDRLEN;
	*length = message->length - NLMSG_HDRLEN;
	return 1;
}

static void the_ports_set_are_the_ports_read(void)
{
	ncfg_genl_family_t    family;
	ncfg_swconfig_ports_t want;
	ncfg_swconfig_ports_t got;
	ncfg_buf_t            message;
	const uint8_t        *payload = NULL;
	size_t                length = 0;
	uint32_t              integer = 0;
	uint32_t              one = 1u;
	int                   is_ports = 0;
	char                  err[NCFG_ERROR_MAX];

	memset(&family, 0, sizeof(family));
	family.id = 0x20;
	ncfg_swconfig_ports_parse("1 6t", &want, err, sizeof(err));
	ncfg_buf_init(&message, 0);
	check(ncfg_swconfig_set_request(&message, &family, 7u, 0u, NCFG_SWCONFIG_CMD_SET_VLAN, 2u,
	    NCFG_SWCONFIG_VLAN_PORTS, NULL, &want, err, sizeof(err)) &&
	    payload_of(&message, &payload, &length) &&
	    ncfg_swconfig_value_parse(payload, length, &integer, &got, &is_ports, err,
	    sizeof(err)) && is_ports && ncfg_swconfig_ports_equal(&want, &got),
	    "vlan 2's ports set to 1 6t are read back as 1 6t");
	ncfg_buf_free(&message);

	ncfg_buf_init(&message, 0);
	check(!ncfg_swconfig_set_request(&message, &family, 8u, 0u, NCFG_SWCONFIG_CMD_SET_GLOBAL,
	    0u, 0u, &one, &want, err, sizeof(err)), "  a number and ports at once is refused");
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(!ncfg_swconfig_set_request(&message, NULL, 8u, 0u, NCFG_SWCONFIG_CMD_SET_GLOBAL, 0u,
	    NCFG_SWCONFIG_GLOBAL_APPLY, NULL, NULL, err, sizeof(err)),
	    "  and a request with no family resolved");
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(ncfg_swconfig_set_request(&message, &family, 9u, 0u, NCFG_SWCONFIG_CMD_SET_GLOBAL, 0u,
	    NCFG_SWCONFIG_GLOBAL_APPLY, NULL, NULL, err, sizeof(err)) &&
	    payload_of(&message, &payload, &length) &&
	    !ncfg_swconfig_value_parse(payload, length, &integer, &got, &is_ports, err, sizeof(err)),
	    "  apply carries no value at all");
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(ncfg_swconfig_list_request(&message, &family, 10u, 0u, NCFG_SWCONFIG_CMD_LIST_GLOBAL,
	    err, sizeof(err)) && message.length > NLMSG_HDRLEN &&
	    (((const struct nlmsghdr *)(const void *)message.data)->nlmsg_flags & NLM_F_DUMP) == 0,
	    "a list of attributes is asked plainly: the kernel refuses a dump");
	ncfg_buf_free(&message);
}

static void the_text_of_a_port_list_both_ways(void)
{
	static const char *const refused[] = { "6x", "0 0", "40", "1234", "t", "0,1", "0 2t3" };
	ncfg_swconfig_ports_t ports;
	ncfg_swconfig_ports_t other;
	char                  text[64];
	char                  err[NCFG_ERROR_MAX];
	char                  what[96];
	size_t                i;

	check(ncfg_swconfig_ports_parse("0 2 3 4 6t", &ports, err, sizeof(err)) &&
	    ports.count == 5u && ports.ports[4].id == 6u && ports.ports[4].tagged &&
	    !ports.ports[0].tagged, "\"0 2 3 4 6t\" is five ports, the CPU's tagged");
	ncfg_swconfig_ports_format(&ports, text, sizeof(text));
	check(strcmp(text, "0 2 3 4 6t") == 0, "  and is written back the same");
	check(ncfg_swconfig_ports_parse("  6t   0 ", &other, err, sizeof(err)) && other.count == 2u,
	    "spaces around and between are nothing");
	check(ncfg_swconfig_ports_parse("", &other, err, sizeof(err)) && other.count == 0u,
	    "an empty list is a vlan with no port");
	check(ncfg_swconfig_ports_parse("6t 4 3 2 0", &other, err, sizeof(err)) &&
	    ncfg_swconfig_ports_equal(&ports, &other), "the same ports in another order are equal");
	check(ncfg_swconfig_ports_parse("0 2 3 4 6", &other, err, sizeof(err)) &&
	    !ncfg_swconfig_ports_equal(&ports, &other), "  and with the CPU untagged are not");
	for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
		snprintf(what, sizeof(what), "\"%s\" is refused", refused[i]);
		check(!ncfg_swconfig_ports_parse(refused[i], &other, err, sizeof(err)), what);
	}
	detail("said", err);
}

int main(void)
{
	a_switch_is_kept_only_when_it_can_be_asked_and_named();
	an_attribute_is_found_by_name_with_its_number_and_type();
	a_value_is_a_number_or_a_list_of_ports_each_once_in_range();
	the_ports_set_are_the_ports_read();
	the_text_of_a_port_list_both_ways();
	if (failures) {
		printf("swconfig_test: %d check(s) failed\n", failures);
		return 1;
	}
	printf("swconfig_test: all checks passed\n");
	return 0;
}
