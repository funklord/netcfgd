/*
 * wds_test.c -- four-address mode's requests and reply, against bytes rather
 * than against a radio.
 *
 * WHAT IS CHECKED
 *   That the dump asks every interface, that the set names the interface,
 *   says it is a station's -- which `SET_INTERFACE` requires -- and carries the
 *   mode, and that a reply is read only when it names an interface by index
 *   and by name. A reply with no `4ADDR` says nothing either way, which is
 *   kept apart from "off" (10.587 item 4).
 */
#include "ncfg/wds.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/genl.h"
#include "ncfg/wire.h"

#include <stdio.h>
#include <string.h>

#include <linux/netlink.h>
#include <linux/nl80211.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

/* A `GET_INTERFACE` reply. `four` of -1 leaves `4ADDR` out. */
static void reply(ncfg_buf_t *out, uint32_t index, const char *name, int four)
{
	ncfg_genl_header_t header = { NL80211_CMD_NEW_INTERFACE, 1 };

	ncfg_buf_init(out, 0);
	ncfg_genl_header_encode(&header, out);
	if (index) {
		ncfg_wire_attr_put_u32(out, NL80211_ATTR_IFINDEX, index);
	}
	if (name) {
		ncfg_wire_attr_put_str(out, NL80211_ATTR_IFNAME, name);
	}
	ncfg_wire_attr_put_u32(out, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION);
	if (four >= 0) {
		ncfg_wire_attr_put_u8(out, NL80211_ATTR_4ADDR, (uint8_t)four);
	}
}

static void the_requests(void)
{
	ncfg_genl_family_t family;
	ncfg_buf_t         message;
	ncfg_buf_t         body;
	ncfg_wire_attrs_t  attrs;
	ncfg_wire_attr_t   attr;
	uint16_t           kind = 0;
	uint16_t           flags = 0;
	uint32_t           value = 0;
	uint8_t            flag = 0;
	char               err[NCFG_ERROR_MAX];

	memset(&family, 0, sizeof(family));
	family.id = 38;
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	check(ncfg_wds_interfaces_request(&message, &family, 1, err, sizeof(err)) &&
	        ncfg_wire_request_parts(&message, "nl80211", &kind, &flags, &body, err,
	        sizeof(err)) &&
	        (flags & NLM_F_DUMP) == NLM_F_DUMP &&
	        (unsigned char)body.data[0] == NL80211_CMD_GET_INTERFACE,
	    "the interface request is a GET_INTERFACE dump");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);

	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	check(ncfg_wds_set_request(&message, &family, 7u, 1, 2, err, sizeof(err)) &&
	        ncfg_wire_request_parts(&message, "nl80211", &kind, &flags, &body, err,
	        sizeof(err)) &&
	        (unsigned char)body.data[0] == NL80211_CMD_SET_INTERFACE,
	    "turning it on is a SET_INTERFACE");
	check(ncfg_genl_payload_attrs(body.data, body.length, &attrs, err, sizeof(err)) &&
	        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFINDEX, &attr, err, sizeof(err)) ==
	        NCFG_WIRE_OK && ncfg_wire_attr_u32(&attr, &value, err, sizeof(err)) && value == 7u,
	    "  naming the interface by its index");
	check(ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFTYPE, &attr, err, sizeof(err)) ==
	        NCFG_WIRE_OK && ncfg_wire_attr_u32(&attr, &value, err, sizeof(err)) &&
	        value == NL80211_IFTYPE_STATION,
	    "  as a station, which SET_INTERFACE requires");
	check(ncfg_wire_attrs_find(&attrs, NL80211_ATTR_4ADDR, &attr, err, sizeof(err)) ==
	        NCFG_WIRE_OK && ncfg_wire_attr_u8(&attr, &flag, err, sizeof(err)) && flag == 1u,
	    "  and carrying the mode");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	ncfg_buf_init(&message, 0);
	check(!ncfg_wds_set_request(&message, &family, 0u, 1, 2, err, sizeof(err)),
	    "a set with no interface index is refused");
	ncfg_buf_free(&message);

	/* netcfgd's own station (0348): a join is a CONNECT with the SSID and open
	 * system authentication, and nothing that is a key. */
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	check(ncfg_wds_join_request(&message, &family, 7u, (const uint8_t *)"Hall", 4u, 3, err,
	          sizeof(err)) &&
	        ncfg_wire_request_parts(&message, "nl80211", &kind, &flags, &body, err, sizeof(err)) &&
	        (unsigned char)body.data[0] == NL80211_CMD_CONNECT &&
	        ncfg_genl_payload_attrs(body.data, body.length, &attrs, err, sizeof(err)) &&
	        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_SSID, &attr, err, sizeof(err)) ==
	            NCFG_WIRE_OK && attr.length == 4u && memcmp(attr.value, "Hall", 4u) == 0,
	    "joining an open network is a CONNECT naming its SSID");
	check(ncfg_wire_attrs_find(&attrs, NL80211_ATTR_AUTH_TYPE, &attr, err, sizeof(err)) ==
	            NCFG_WIRE_OK && ncfg_wire_attr_u32(&attr, &value, err, sizeof(err)) &&
	        value == NL80211_AUTHTYPE_OPEN_SYSTEM &&
	        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_CIPHER_SUITES_PAIRWISE, &attr, err,
	            sizeof(err)) == NCFG_WIRE_END &&
	        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_PMK, &attr, err, sizeof(err)) ==
	            NCFG_WIRE_END,
	    "  by open system authentication, and with no key");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	check(ncfg_wds_join_request(&message, &family, 7u, NULL, 0u, 4, err, sizeof(err)) &&
	        ncfg_wire_request_parts(&message, "nl80211", &kind, &flags, &body, err, sizeof(err)) &&
	        (unsigned char)body.data[0] == NL80211_CMD_DISCONNECT,
	    "and leaving one is a DISCONNECT");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	check(ncfg_wds_scan_request(&message, &family, 7u, 5, err, sizeof(err)) &&
	        ncfg_wire_request_parts(&message, "nl80211", &kind, &flags, &body, err, sizeof(err)) &&
	        (unsigned char)body.data[0] == NL80211_CMD_TRIGGER_SCAN,
	    "a look for networks is a TRIGGER_SCAN");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	ncfg_buf_init(&message, 0);
	check(!ncfg_wds_join_request(&message, &family, 7u, (const uint8_t *)"x", 33u, 4, err,
	          sizeof(err)),
	    "an SSID longer than 32 bytes is refused");
	ncfg_buf_free(&message);
}

static void the_reply(void)
{
	ncfg_buf_t           payload;
	ncfg_wds_interface_t radio;
	char                 err[NCFG_ERROR_MAX];

	reply(&payload, 4u, "wlan1", 1);
	check(ncfg_wds_interface_parse(payload.data, payload.length, &radio, err, sizeof(err)) &&
	        radio.index == 4u && strcmp(radio.name, "wlan1") == 0 && radio.has_four_address &&
	        radio.four_address,
	    "a radio in four-address mode reads as on");
	ncfg_buf_free(&payload);
	reply(&payload, 4u, "wlan1", -1);
	check(ncfg_wds_interface_parse(payload.data, payload.length, &radio, err, sizeof(err)) &&
	        !radio.has_four_address,
	    "one whose reply carries no 4ADDR says nothing, which is not the same as off");
	ncfg_buf_free(&payload);
	reply(&payload, 4u, "wlan1", 0);
	ncfg_wire_attr_put(&payload, NL80211_ATTR_SSID, "Hall", 4u);
	check(ncfg_wds_interface_parse(payload.data, payload.length, &radio, err, sizeof(err)) &&
	        radio.ssid_length == 4u && memcmp(radio.ssid, "Hall", 4u) == 0,
	    "a station joined to a network says which");
	ncfg_buf_free(&payload);
	reply(&payload, 4u, "wlan1", 0);
	ncfg_wire_attr_put(&payload, NL80211_ATTR_SSID, "", 0u);
	check(!ncfg_wds_interface_parse(payload.data, payload.length, &radio, err, sizeof(err)),
	    "  and an empty SSID is refused, as no network is called that");
	ncfg_buf_free(&payload);
	reply(&payload, 0u, "wlan1", 0);
	check(!ncfg_wds_interface_parse(payload.data, payload.length, &radio, err, sizeof(err)),
	    "a reply with no index is refused");
	ncfg_buf_free(&payload);
	reply(&payload, 4u, NULL, 0);
	check(!ncfg_wds_interface_parse(payload.data, payload.length, &radio, err, sizeof(err)),
	    "and so is one with no name");
	ncfg_buf_free(&payload);
}

/* A GET_SCAN reply: one BSS with these information elements. */
static void heard(ncfg_buf_t *out, const uint8_t *elements, size_t length)
{
	ncfg_genl_header_t header = { NL80211_CMD_NEW_SCAN_RESULTS, 1 };
	ncfg_buf_t         bss;

	ncfg_buf_init(out, 0);
	ncfg_buf_init(&bss, 0);
	ncfg_genl_header_encode(&header, out);
	ncfg_wire_attr_put(&bss, NL80211_BSS_INFORMATION_ELEMENTS, elements, length);
	ncfg_wire_attr_put_nested(out, NL80211_ATTR_BSS, &bss);
	ncfg_buf_free(&bss);
}

static void what_is_heard(void)
{
	static const uint8_t named[] = { 1, 2, 0x82, 0x84, 0, 4, 'H', 'a', 'l', 'l', 3, 1, 1 };
	static const uint8_t hidden[] = { 0, 0, 3, 1, 1 };
	static const uint8_t past_end[] = { 0, 9, 'H', 'a' };
	static const uint8_t too_long[] = { 0, 33, 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x',
		'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x',
		'x', 'x', 'x', 'x', 'x' };
	ncfg_buf_t payload;
	uint8_t    ssid[32];
	size_t     length;
	char       err[NCFG_ERROR_MAX];

	heard(&payload, named, sizeof(named));
	check(ncfg_wds_heard_parse(payload.data, payload.length, ssid, &length, err, sizeof(err)) &&
	        length == 4u && memcmp(ssid, "Hall", 4u) == 0,
	    "a network heard is read by its SSID element, among others");
	ncfg_buf_free(&payload);
	heard(&payload, hidden, sizeof(hidden));
	check(ncfg_wds_heard_parse(payload.data, payload.length, ssid, &length, err, sizeof(err)) &&
	        length == 0u,
	    "  and one that keeps its name to itself reads as none");
	ncfg_buf_free(&payload);
	heard(&payload, past_end, sizeof(past_end));
	check(!ncfg_wds_heard_parse(payload.data, payload.length, ssid, &length, err, sizeof(err)),
	    "an element longer than what carries it is refused");
	ncfg_buf_free(&payload);
	heard(&payload, too_long, sizeof(too_long));
	check(!ncfg_wds_heard_parse(payload.data, payload.length, ssid, &length, err, sizeof(err)),
	    "  and an SSID longer than 32 bytes");
	ncfg_buf_free(&payload);
}

/* 10.1184: a radio's power saving, asked of one interface, read, and set. */
static void power_saving(void)
{
	ncfg_genl_family_t family;
	ncfg_buf_t         message;
	ncfg_buf_t         body;
	ncfg_genl_header_t header = { NL80211_CMD_GET_POWER_SAVE, 1 };
	char               err[NCFG_ERROR_MAX];
	int                on = 1;

	printf("\n-- power saving\n");
	memset(&family, 0, sizeof(family));
	family.id = 0x1cu;
	ncfg_buf_init(&message, 0);
	check(!ncfg_wds_power_save_request(&message, &family, 0u, 1u, err, sizeof(err)) &&
	    !ncfg_wds_set_power_save_request(&message, &family, 0u, 1, 1u, err, sizeof(err)),
	    "nothing is asked or set without an interface");
	check(ncfg_wds_set_power_save_request(&message, &family, 4u, 0, 1u, err, sizeof(err)) &&
	    !ncfg_buf_failed(&message), "it is set by the interface's index");
	ncfg_buf_free(&message);

	ncfg_buf_init(&body, 0);
	ncfg_genl_header_encode(&header, &body);
	check(!ncfg_wds_power_save_parse(body.data, body.length, &on, err, sizeof(err)),
	    "a reply that does not say is not \"off\"");
	ncfg_wire_attr_put_u32(&body, NL80211_ATTR_PS_STATE, NL80211_PS_DISABLED);
	check(ncfg_wds_power_save_parse(body.data, body.length, &on, err, sizeof(err)) && !on,
	    "  and one that says off is");
	ncfg_buf_free(&body);
	ncfg_buf_init(&body, 0);
	ncfg_genl_header_encode(&header, &body);
	ncfg_wire_attr_put_u32(&body, NL80211_ATTR_PS_STATE, NL80211_PS_ENABLED);
	check(ncfg_wds_power_save_parse(body.data, body.length, &on, err, sizeof(err)) && on,
	    "  as one that says on is on");
	ncfg_buf_free(&body);
}

int main(void)
{
	power_saving();
	the_requests();
	the_reply();
	what_is_heard();
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("wds_test: all checks passed\n");
	return 0;
}
