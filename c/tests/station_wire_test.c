/*
 * station_wire_test.c -- the messages netcfgd's own station joins a WPA2 network by,
 * as bytes; and that `station.h` fails in words where there is no radio. What a kernel
 * and an access point make of them is `tests/hull/station`.
 */
#include "ncfg/station_wire.h"

#include "ncfg/base.h"
#include "ncfg/station.h"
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

static char               err[NCFG_ERROR_MAX];
static ncfg_genl_family_t family;

/* MESSAGE taken apart: whether it is CMD, its attributes in ATTRS. Frees nothing of BODY. */
static int is(ncfg_buf_t *message, int built, uint8_t cmd, ncfg_buf_t *body, ncfg_wire_attrs_t *attrs)
{
	uint16_t kind = 0;
	uint16_t flags = 0;

	ncfg_buf_init(body, 0);
	return built && ncfg_wire_request_parts(message, "nl80211", &kind, &flags, body, err, sizeof(err)) &&
	    (flags & NLM_F_ACK) && (uint8_t)body->data[0] == cmd &&
	    ncfg_genl_payload_attrs(body->data, body->length, attrs, err, sizeof(err));
}

static int has(const ncfg_wire_attrs_t *attrs, uint16_t kind, const void *value, size_t length)
{
	ncfg_wire_attr_t attr;

	return ncfg_wire_attrs_find(attrs, kind, &attr, err, sizeof(err)) == NCFG_WIRE_OK &&
	    attr.length == length && (length == 0u || memcmp(attr.value, value, length) == 0);
}

static int has_number(const ncfg_wire_attrs_t *attrs, uint16_t kind, uint32_t value)
{
	return has(attrs, kind, &value, sizeof(value));
}

static int lacks(const ncfg_wire_attrs_t *attrs, uint16_t kind)
{
	ncfg_wire_attr_t attr;

	return ncfg_wire_attrs_find(attrs, kind, &attr, err, sizeof(err)) == NCFG_WIRE_END;
}

static void requests(void)
{
	static const uint8_t key[16] = "a key of sixteen";
	static const uint8_t rsc[6] = { 9, 0, 0, 0, 0, 0 };
	ncfg_station_point_t point;
	uint8_t              element[NCFG_WPA_ELEMENT_MAX];
	const size_t         length = ncfg_wpa_element(element);
	ncfg_buf_t           message;
	ncfg_buf_t           body;
	ncfg_wire_attrs_t    attrs;
	struct nl80211_sta_flag_update authorized;

	memset(&point, 0, sizeof(point));
	memset(point.bssid, 2, sizeof(point.bssid));
	point.frequency = 2412;
	memcpy(point.ssid, "Hall", 4);
	point.ssid_length = 4;
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_connect_request(&message, &family, 7, &point, element, length, 3, err,
	          sizeof(err)), NL80211_CMD_CONNECT, &body, &attrs) &&
	        has_number(&attrs, NL80211_ATTR_IFINDEX, 7) && has(&attrs, NL80211_ATTR_SSID, "Hall", 4) &&
	        has(&attrs, NL80211_ATTR_MAC, point.bssid, 6) &&
	        has_number(&attrs, NL80211_ATTR_WIPHY_FREQ, 2412) && has(&attrs, NL80211_ATTR_IE, element, length),
	    "joining is a CONNECT to that access point, asking with this element");
	check(has_number(&attrs, NL80211_ATTR_CIPHER_SUITES_PAIRWISE, 0x000fac04) &&
	        has_number(&attrs, NL80211_ATTR_CIPHER_SUITE_GROUP, 0x000fac04) &&
	        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac02) && lacks(&attrs, NL80211_ATTR_PMK),
	    "  by CCMP and a passphrase's key, which is not in it");
	check(has(&attrs, NL80211_ATTR_CONTROL_PORT, "", 0) && has(&attrs, NL80211_ATTR_SOCKET_OWNER, "", 0),
	    "  its port shut until it is opened, and gone with its socket");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);

	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_key_request(&message, &family, 7, point.bssid, key, 0, NULL, 4, err,
	          sizeof(err)), NL80211_CMD_NEW_KEY, &body, &attrs) &&
	        has(&attrs, NL80211_ATTR_KEY_DATA, key, 16) && has(&attrs, NL80211_ATTR_MAC, point.bssid, 6) &&
	        has(&attrs, NL80211_ATTR_KEY_IDX, "\0", 1) && lacks(&attrs, NL80211_ATTR_KEY_SEQ),
	    "a pairwise key is the access point's, and begins at nothing");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_key_request(&message, &family, 7, NULL, key, 2, rsc, 5, err,
	          sizeof(err)), NL80211_CMD_NEW_KEY, &body, &attrs) &&
	        lacks(&attrs, NL80211_ATTR_MAC) && has(&attrs, NL80211_ATTR_KEY_IDX, "\2", 1) &&
	        has(&attrs, NL80211_ATTR_KEY_SEQ, rsc, 6),
	    "a group key is nobody's, and goes on from where its numbers have got to");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	/* Two native u32s, so built here as the kernel reads them: the bytes
	 * written out were a little-endian machine's, and failed on MIPS. */
	memset(&authorized, 0, sizeof(authorized));
	authorized.mask = 1u << NL80211_STA_FLAG_AUTHORIZED;
	authorized.set = 1u << NL80211_STA_FLAG_AUTHORIZED;
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_open_request(&message, &family, 7, point.bssid, 6, err, sizeof(err)),
	          NL80211_CMD_SET_STATION, &body, &attrs) &&
	        has(&attrs, NL80211_ATTR_STA_FLAGS2, &authorized, sizeof(authorized)),
	    "opening the port says the access point is authorized, and nothing else");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_look_request(&message, &family, 7, point.ssid, 4, 7, err, sizeof(err)),
	          NL80211_CMD_TRIGGER_SCAN, &body, &attrs) && !lacks(&attrs, NL80211_ATTR_SCAN_SSIDS),
	    "a look asks for the network by name");
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	{
		static const uint8_t one[] = "home";
		static const uint8_t two[] = "work";
		const uint8_t *const names[5] = { one, two, one, two, one };
		const size_t         lengths[5] = { 4, 4, 4, 4, 4 };
		ncfg_wire_attr_t     ssids;
		ncfg_wire_attrs_t    inner;

		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_look_for_request(&message, &family, 7, names, lengths, 2, 8, err,
		          sizeof(err)), NL80211_CMD_TRIGGER_SCAN, &body, &attrs) &&
		        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_SCAN_SSIDS, &ssids, err, sizeof(err)) == NCFG_WIRE_OK &&
		        (ncfg_wire_attrs_start(&inner, ssids.value, ssids.length), has(&inner, 1, "home", 4)) &&
		        has(&inner, 2, "work", 4) && has(&inner, 3, "", 0) && lacks(&inner, 4),
		    "a look for several asks for each by name, and for whoever else is there");
		ncfg_buf_free(&message);
		ncfg_buf_free(&body);
		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_look_for_request(&message, &family, 7, names, lengths, 5, 9, err,
		          sizeof(err)), NL80211_CMD_TRIGGER_SCAN, &body, &attrs) &&
		        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_SCAN_SSIDS, &ssids, err, sizeof(err)) == NCFG_WIRE_OK &&
		        (ncfg_wire_attrs_start(&inner, ssids.value, ssids.length), has(&inner, 3, "home", 4)) &&
		        has(&inner, 4, "", 0) && lacks(&inner, 5),
		    "  three at most, which the least radio takes with the one for everybody");
		ncfg_buf_free(&message);
		ncfg_buf_free(&body);
	}
}

/* A scan's reply, one access point with ELEMENTS, its BSSID left out for NAMED 0, and for
 * NAMED 2 last heard 1234 ms before. */
static void heard(ncfg_buf_t *out, int named, const uint8_t *elements, size_t length)
{
	ncfg_genl_header_t header = { NL80211_CMD_NEW_SCAN_RESULTS, 1 };
	ncfg_buf_t         bss;

	ncfg_buf_init(out, 0);
	ncfg_buf_init(&bss, 0);
	ncfg_genl_header_encode(&header, out);
	if (named) {
		ncfg_wire_attr_put(&bss, NL80211_BSS_BSSID, "\2\2\2\2\2\2", 6);
	}
	ncfg_wire_attr_put_u32(&bss, NL80211_BSS_FREQUENCY, 5180);
	ncfg_wire_attr_put_u32(&bss, NL80211_BSS_SIGNAL_MBM, (uint32_t)-4200);
	if (named == 2) {
		ncfg_wire_attr_put_u32(&bss, NL80211_BSS_SEEN_MS_AGO, 1234);
	}
	ncfg_wire_attr_put(&bss, NL80211_BSS_INFORMATION_ELEMENTS, elements, length);
	ncfg_wire_attr_put_nested(out, NL80211_ATTR_BSS, &bss);
	ncfg_buf_free(&bss);
}

static void replies(void)
{
	static const uint8_t elements[] = { 0, 4, 'H', 'a', 'l', 'l', 1, 1, 0x82, 0x30, 3, 1, 0, 7, 0x30, 1, 9 };
	ncfg_station_point_t point;
	ncfg_buf_t           payload;

	heard(&payload, 1, elements, sizeof(elements));
	check(ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)) &&
	        point.frequency == 5180u && point.signal == -4200 && point.ssid_length == 4u &&
	        memcmp(point.ssid, "Hall", 4) == 0 && point.bssid[5] == 2,
	    "an access point heard says its name, its channel and how loud it is");
	check(point.security_length == 5u && memcmp(point.security, elements + 9, 5) == 0,
	    "  and its security, whole and the first of two");
	check(!point.seen, "  and where the kernel does not say when it was last heard, that is unknown");
	ncfg_buf_free(&payload);
	heard(&payload, 2, elements, sizeof(elements));
	check(ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)) && point.seen &&
	        point.seen_ms_ago == 1234u,
	    "  and where it does, how long ago, so an older look's answer is told from this one's");
	ncfg_buf_free(&payload);
	heard(&payload, 1, elements, sizeof(elements) - 1u);
	check(!ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)),
	    "one whose element runs past the end is refused");
	ncfg_buf_free(&payload);
	heard(&payload, 0, elements, sizeof(elements));
	check(!ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)),
	    "and so is one that does not say who it is");
	ncfg_buf_free(&payload);
	{
		/* An open "Cafe" naming its OWE twin, 02:00:00:00:00:09 "Cafe-owe" (10.1107). */
		static const uint8_t transition[] = { 0, 4, 'C', 'a', 'f', 'e', 221, 19, 0x50, 0x6f, 0x9a, 0x1c,
			2, 0, 0, 0, 0, 9, 8, 'C', 'a', 'f', 'e', '-', 'o', 'w', 'e' };
		/* The same, its SSID said to be longer than the element holds. */
		static const uint8_t short_one[] = { 0, 4, 'C', 'a', 'f', 'e', 221, 19, 0x50, 0x6f, 0x9a, 0x1c,
			2, 0, 0, 0, 0, 9, 9, 'C', 'a', 'f', 'e', '-', 'o', 'w', 'e' };

		heard(&payload, 1, transition, sizeof(transition));
		check(ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)) &&
		        point.owe_twin && point.owe_twin_bssid[5] == 9u && point.owe_twin_ssid_length == 8u &&
		        memcmp(point.owe_twin_ssid, "Cafe-owe", 8) == 0,
		    "an open access point names its OWE twin, by BSSID and hidden SSID");
		ncfg_buf_free(&payload);
		heard(&payload, 1, short_one, sizeof(short_one));
		check(ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)) &&
		        !point.owe_twin,
		    "  and a twin whose SSID runs past its element is no twin");
		ncfg_buf_free(&payload);
	}
	{
		/* A mobility domain, 01ff, fast transition over the air (10.1112); and one of four
		 * bytes, which is none. */
		static const uint8_t domain[] = { 0, 4, 'H', 'a', 'l', 'l', 54, 3, 0x01, 0xff, 0x00 };
		static const uint8_t long_one[] = { 0, 4, 'H', 'a', 'l', 'l', 54, 4, 0x01, 0xff, 0x00, 0x00 };

		heard(&payload, 1, domain, sizeof(domain));
		check(ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)) &&
		        point.has_mobility && memcmp(point.mobility, domain + 6, 5) == 0,
		    "an access point heard says its mobility domain, the element whole");
		ncfg_buf_free(&payload);
		heard(&payload, 1, long_one, sizeof(long_one));
		check(ncfg_station_point_parse(payload.data, payload.length, &point, err, sizeof(err)) &&
		        !point.has_mobility,
		    "  and an element of another length than three is none");
		ncfg_buf_free(&payload);
	}
}

/* News CMD about interface INDEX, with STATUS or REASON where not -1. */
static ncfg_station_news_t news(uint8_t cmd, uint32_t index, int status, int reason, int timed_out,
    ncfg_station_event_t *event)
{
	ncfg_genl_header_t header = { 0, 1 };
	ncfg_buf_t         out;
	uint16_t           code;

	header.cmd = cmd;
	ncfg_buf_init(&out, 0);
	ncfg_genl_header_encode(&header, &out);
	ncfg_wire_attr_put_u32(&out, NL80211_ATTR_IFINDEX, index);
	ncfg_wire_attr_put(&out, NL80211_ATTR_MAC, "\2\2\2\2\2\2", 6);
	if (status >= 0) {
		code = (uint16_t)status;
		ncfg_wire_attr_put(&out, NL80211_ATTR_STATUS_CODE, &code, sizeof(code));
	}
	if (reason >= 0) {
		code = (uint16_t)reason;
		ncfg_wire_attr_put(&out, NL80211_ATTR_REASON_CODE, &code, sizeof(code));
	}
	if (timed_out) {
		ncfg_wire_attr_put(&out, NL80211_ATTR_TIMED_OUT, "", 0);
	}
	(void)ncfg_station_event_parse(out.data, out.length, 7, event, err, sizeof(err));
	ncfg_buf_free(&out);
	return event->news;
}

/* An SME's event (10.1099): CMD about interface 7 carrying FRAME whole. */
static ncfg_station_news_t frame_news(uint8_t cmd, const uint8_t *frame, size_t length,
    ncfg_station_event_t *event)
{
	ncfg_genl_header_t header = { 0, 1 };
	ncfg_buf_t         out;

	header.cmd = cmd;
	ncfg_buf_init(&out, 0);
	ncfg_genl_header_encode(&header, &out);
	ncfg_wire_attr_put_u32(&out, NL80211_ATTR_IFINDEX, 7);
	if (frame) {
		ncfg_wire_attr_put(&out, NL80211_ATTR_FRAME, frame, length);
	} else {
		ncfg_wire_attr_put(&out, NL80211_ATTR_TIMED_OUT, "", 0);
	}
	(void)ncfg_station_event_parse(out.data, out.length, 7, event, err, sizeof(err));
	ncfg_buf_free(&out);
	return event->news;
}

/* SAE's messages and the SME's events (10.1099). */
static void sae_messages(void)
{
	static const uint8_t key[16] = "a key of sixteen";
	static const uint8_t pn[6] = { 1, 2, 3, 4, 5, 6 };
	static const uint8_t commit[4] = { 19, 0, 0xaa, 0xbb };
	ncfg_station_point_t point;
	uint8_t              element[NCFG_WPA_ELEMENT_MAX];
	const size_t         length = ncfg_wpa_element_sae(element);
	ncfg_buf_t           message;
	ncfg_buf_t           body;
	ncfg_wire_attrs_t    attrs;
	ncfg_station_event_t event;
	uint8_t              frame[24 + 6 + 98];
	const uint8_t        sae_data[8] = { 1, 0, 126, 0, 19, 0, 0xaa, 0xbb };
	uint32_t             cipher = 0x000fac06u;

	memset(&point, 0, sizeof(point));
	memcpy(point.bssid, "\2\0\0\0\0\2", 6);
	memcpy(point.ssid, "house", 5);
	point.ssid_length = 5;
	point.frequency = 2412;
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_authenticate_request(&message, &family, 7, &point, 1, 126, commit,
	          sizeof(commit), 9, err, sizeof(err)), NL80211_CMD_AUTHENTICATE, &body, &attrs) &&
	        has_number(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_SAE) &&
	        has(&attrs, NL80211_ATTR_SAE_DATA, sae_data, sizeof(sae_data)) &&
	        has(&attrs, NL80211_ATTR_MAC, point.bssid, 6) && has(&attrs, NL80211_ATTR_SSID, "house", 5) &&
	        has_number(&attrs, NL80211_ATTR_WIPHY_FREQ, 2412),
	    "SAE's commit goes in AUTHENTICATE, from its sequence number and status on");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_associate_request(&message, &family, 7, &point, element, length, 10, err,
	          sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
	        has_number(&attrs, NL80211_ATTR_USE_MFP, NL80211_MFP_REQUIRED) &&
	        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac08u) && has(&attrs, NL80211_ATTR_IE, element, length) &&
	        has(&attrs, NL80211_ATTR_CONTROL_PORT, "", 0),
	    "  and the association requires protected management frames, AKM 8");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_management_key_request(&message, &family, 7, key, 4, pn, 11, err,
	          sizeof(err)), NL80211_CMD_NEW_KEY, &body, &attrs) &&
	        has(&attrs, NL80211_ATTR_KEY_CIPHER, &cipher, 4) && has(&attrs, NL80211_ATTR_KEY_SEQ, pn, 6) &&
	        lacks(&attrs, NL80211_ATTR_MAC),
	    "the management group key is BIP-CMAC-128's, with its packet number");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(!ncfg_station_management_key_request(&message, &family, 7, key, 1, pn, 12, err, sizeof(err)),
	    "  and one numbered 1 is refused");
	ncfg_buf_free(&message);

	/* OWE's (10.1102): open system authentication, and an association by AKM 18. */
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_authenticate_open_request(&message, &family, 7, &point, 13, err, sizeof(err)),
	          NL80211_CMD_AUTHENTICATE, &body, &attrs) &&
	        has_number(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_OPEN_SYSTEM) && lacks(&attrs, NL80211_ATTR_SAE_DATA),
	    "OWE authenticates by open system, with no SAE data");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_associate_akm_request(&message, &family, 7, &point, element, length, 18u, 14, err,
	          sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
	        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac12u) &&
	        has_number(&attrs, NL80211_ATTR_USE_MFP, NL80211_MFP_REQUIRED),
	    "  and associates by AKM 18, protected management frames required");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);

	/* Fast transition's (10.1112): the first association by AKM 4, management frames as
	 * they come; an authentication of algorithm 2 with the elements; a reassociation. */
	{
		static const uint8_t ies[] = { 54, 3, 0x01, 0xff, 0x00, 55, 2, 0, 0 };
		static const uint8_t previous[6] = { 2, 0, 0, 0, 0, 1 };

		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_associate_akm_request(&message, &family, 7, &point, element, length, 4u, 15,
		          err, sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
		        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac04u) && lacks(&attrs, NL80211_ATTR_USE_MFP) &&
		        has_number(&attrs, NL80211_ATTR_WPA_VERSIONS, NL80211_WPA_VERSION_2) &&
		        lacks(&attrs, NL80211_ATTR_PREV_BSSID),
		    "FT's first association is by AKM 4, WPA2's, management frames as they come");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);
		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_authenticate_ft_request(&message, &family, 7, &point, ies, sizeof(ies), 16,
		          err, sizeof(err)), NL80211_CMD_AUTHENTICATE, &body, &attrs) &&
		        has_number(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_FT) &&
		        has(&attrs, NL80211_ATTR_IE, ies, sizeof(ies)) && lacks(&attrs, NL80211_ATTR_SAE_DATA) &&
		        has(&attrs, NL80211_ATTR_MAC, point.bssid, 6),
		    "  the transition authenticates by algorithm 2 with its elements");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);
		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_reassociate_ft_request(&message, &family, 7, &point, previous, ies,
		          sizeof(ies), 4u, 0, 17, err, sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
		        has(&attrs, NL80211_ATTR_PREV_BSSID, previous, 6) &&
		        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac04u) && has(&attrs, NL80211_ATTR_IE, ies, sizeof(ies)) &&
		        lacks(&attrs, NL80211_ATTR_USE_MFP),
		    "  and reassociates from the access point it leaves, by AKM 4");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);
		/* 10.1113: FT-PSK where the access point requires protected management frames,
		 * and FT-SAE, which always has them. */
		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_associate_ft_request(&message, &family, 7, &point, element, length, 4u, 1,
		          18, err, sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
		        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac04u) &&
		        has_number(&attrs, NL80211_ATTR_USE_MFP, NL80211_MFP_REQUIRED) &&
		        has_number(&attrs, NL80211_ATTR_WPA_VERSIONS, NL80211_WPA_VERSION_2),
		    "FT-PSK's first association, management frames protected where asked, is WPA2's");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);
		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_associate_ft_request(&message, &family, 7, &point, element, length, 3u, 0,
		          18, err, sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
		        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac03u) &&
		        lacks(&attrs, NL80211_ATTR_USE_MFP) &&
		        has_number(&attrs, NL80211_ATTR_WPA_VERSIONS, NL80211_WPA_VERSION_2),
		    "FT-EAP's is by AKM 3, WPA2's");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);
		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_associate_ft_request(&message, &family, 7, &point, element, length, 9u, 0,
		          19, err, sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
		        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac09u) &&
		        has_number(&attrs, NL80211_ATTR_USE_MFP, NL80211_MFP_REQUIRED) &&
		        has_number(&attrs, NL80211_ATTR_WPA_VERSIONS, NL80211_WPA_VERSION_3) &&
		        lacks(&attrs, NL80211_ATTR_PREV_BSSID),
		    "FT-SAE's first association is by AKM 9, WPA3's, protected management frames even unasked");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);
		ncfg_buf_init(&message, 0);
		check(is(&message, ncfg_station_reassociate_ft_request(&message, &family, 7, &point, previous, ies,
		          sizeof(ies), 9u, 1, 20, err, sizeof(err)), NL80211_CMD_ASSOCIATE, &body, &attrs) &&
		        has(&attrs, NL80211_ATTR_PREV_BSSID, previous, 6) &&
		        has_number(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac09u) &&
		        has_number(&attrs, NL80211_ATTR_USE_MFP, NL80211_MFP_REQUIRED),
		    "  and its reassociation by AKM 9, protected");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);
	}

	/* The access point's commit: a management header, SAE (3), sequence 1, status 126. */
	memset(frame, 0, sizeof(frame));
	frame[0] = 0xb0;
	memcpy(frame + 16, "\2\0\0\0\0\2", 6);
	frame[24] = 3;
	frame[26] = 1;
	frame[28] = 126;
	frame[30] = 19;
	check(frame_news(NL80211_CMD_AUTHENTICATE, frame, sizeof(frame), &event) == NCFG_STATION_AUTHENTICATION &&
	        event.auth_algorithm == 3u && event.auth_seq == 1u && event.code == 126u && event.body_length == 98u &&
	        event.body[0] == 19 && event.bssid[5] == 2,
	    "an authentication frame is handed up: algorithm, sequence, status, body and sender");
	check(frame_news(NL80211_CMD_AUTHENTICATE, frame, 29, &event) == NCFG_STATION_OTHER,
	    "  one shorter than its fixed fields is none");
	check(frame_news(NL80211_CMD_AUTHENTICATE, NULL, 0, &event) == NCFG_STATION_REFUSED && event.code == 0u,
	    "  and one that never came is a refusal by nobody");
	memset(frame, 0, sizeof(frame));
	frame[0] = 0x10;
	memcpy(frame + 16, "\2\0\0\0\0\2", 6);
	frame[30] = 255;
	frame[31] = 35;
	frame[32] = 32;
	check(frame_news(NL80211_CMD_ASSOCIATE, frame, 30 + 37, &event) == NCFG_STATION_JOINED && event.bssid[5] == 2 &&
	        event.body_length == 37u && event.body[2] == 32,
	    "an association response of status 0 is joined, its elements handed up (OWE's key among them)");
	frame[26] = 53;
	check(frame_news(NL80211_CMD_ASSOCIATE, frame, 30, &event) == NCFG_STATION_REFUSED && event.code == 53u,
	    "  and of another, refused with it");
}

/* A message of a station dump: the access point's address and, where `signal` is
 * not 1, its last frame's signal in the info nest, and where `average` is not 1
 * the kernel's average after it. */
static void station_message(ncfg_buf_t *out, const uint8_t mac[6], int signal, int average)
{
	ncfg_genl_header_t header = { NL80211_CMD_NEW_STATION, 0 };
	ncfg_buf_t         info;

	ncfg_buf_init(out, 0);
	ncfg_genl_header_encode(&header, out);
	ncfg_wire_attr_put(out, NL80211_ATTR_MAC, mac, 6);
	ncfg_buf_init(&info, 0);
	if (signal != 1) {
		ncfg_wire_attr_put_u8(&info, NL80211_STA_INFO_SIGNAL, (uint8_t)(int8_t)signal);
	}
	if (average != 1) {
		ncfg_wire_attr_put_u8(&info, NL80211_STA_INFO_SIGNAL_AVG, (uint8_t)(int8_t)average);
	}
	ncfg_wire_attr_put_u32(&info, NL80211_STA_INFO_INACTIVE_TIME, 10u);
	ncfg_wire_attr_put_nested(out, NL80211_ATTR_STA_INFO, &info);
	ncfg_buf_free(&info);
}

/* The link's signal, which the station roams by (10.1091). */
static void the_link_signal(void)
{
	static const uint8_t ap[6] = { 2, 0, 0, 0, 1, 0 };
	static const uint8_t other[6] = { 2, 0, 0, 0, 2, 0 };
	ncfg_buf_t           message;
	int                  dbm = 0;
	int                  average = 0;

	station_message(&message, ap, -72, 1);
	check(ncfg_station_link_signal(message.data, message.length, ap, &dbm, &average, err, sizeof(err)) == 1 &&
	        dbm == -72 && average == -72, "the link's signal is read as a signed dBm: -72, and its own average");
	check(ncfg_station_link_signal(message.data, message.length, other, &dbm, &average, err, sizeof(err)) == 0,
	    "  and another access point's message is not this link's");
	ncfg_buf_free(&message);
	station_message(&message, ap, -79, -68);
	check(ncfg_station_link_signal(message.data, message.length, ap, &dbm, &average, err, sizeof(err)) == 1 &&
	        dbm == -79 && average == -68, "  the last frame's, faded to -79, and the kernel's average beside it");
	ncfg_buf_free(&message);
	station_message(&message, ap, 1, -68);
	check(ncfg_station_link_signal(message.data, message.length, ap, &dbm, &average, err, sizeof(err)) == 0,
	    "  and an average with no last frame is none");
	ncfg_buf_free(&message);
	station_message(&message, ap, 1, 1);
	check(ncfg_station_link_signal(message.data, message.length, ap, &dbm, &average, err, sizeof(err)) == 0,
	    "  and one without a signal says none");
	ncfg_buf_free(&message);
}

/* A look read when the kernel says it ended (10.1127): the `scan` group's news, and what the
 * station makes of them. */
static void looks(void)
{
	ncfg_station_look_t  look;
	ncfg_station_event_t event;

	check(news(NL80211_CMD_TRIGGER_SCAN, 7, -1, -1, 0, &event) == NCFG_STATION_LOOK_BEGUN &&
	        news(NL80211_CMD_NEW_SCAN_RESULTS, 7, -1, -1, 0, &event) == NCFG_STATION_LOOK_ENDED &&
	        news(NL80211_CMD_SCAN_ABORTED, 7, -1, -1, 0, &event) == NCFG_STATION_LOOK_ABORTED,
	    "a look's start, end and abort are read from the scan group");
	check(news(NL80211_CMD_NEW_SCAN_RESULTS, 8, -1, -1, 0, &event) == NCFG_STATION_OTHER &&
	        news(NL80211_CMD_SCAN_ABORTED, 8, -1, -1, 0, &event) == NCFG_STATION_OTHER,
	    "  and another radio's are none of this one's");

	memset(&look, 0, sizeof(look));
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ENDED) == NCFG_STATION_LOOK_WAIT &&
	        ncfg_station_look_due(&look, 99999) == NCFG_STATION_LOOK_WAIT &&
	        ncfg_station_look_wait(&look, 0) == -1,
	    "with no look asked for, an end means nothing and nothing is due");
	ncfg_station_look_asked(&look, 1000, 0);
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ENDED) == NCFG_STATION_LOOK_WAIT,
	    "an end heard before the look began is an older scan's, not read");
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_BEGUN) == NCFG_STATION_LOOK_WAIT &&
	        ncfg_station_look_due(&look, 1000 + 5000) == NCFG_STATION_LOOK_WAIT,
	    "  begun, and five seconds on it is still waited for, where a fixed wait read it");
	check(ncfg_station_look_wait(&look, 1000 + 5000) == NCFG_STATION_LOOK_CEILING_MS - 5000,
	    "  until the ceiling at most");
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ENDED) == NCFG_STATION_LOOK_READ &&
	        look.state == NCFG_STATION_LOOK_IDLE,
	    "  and its end is read at once, the look done");
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ENDED) == NCFG_STATION_LOOK_WAIT,
	    "  another end after it is nothing");

	ncfg_station_look_asked(&look, 1000, 0);
	(void)ncfg_station_look_news(&look, NCFG_STATION_LOOK_BEGUN);
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ABORTED) == NCFG_STATION_LOOK_NOTHING &&
	        look.state == NCFG_STATION_LOOK_IDLE,
	    "a look the kernel gave up is no look");
	ncfg_station_look_asked(&look, 1000, 0);
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ABORTED) == NCFG_STATION_LOOK_WAIT,
	    "  but an abort before it began is an older scan's");

	ncfg_station_look_asked(&look, 1000, 1);
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ENDED) == NCFG_STATION_LOOK_READ,
	    "a look refused for one under way reads that one's end");

	ncfg_station_look_asked(&look, 1000, 0);
	(void)ncfg_station_look_news(&look, NCFG_STATION_LOOK_BEGUN);
	check(ncfg_station_look_due(&look, 1000 + NCFG_STATION_LOOK_CEILING_MS - 1) == NCFG_STATION_LOOK_WAIT &&
	        ncfg_station_look_due(&look, 1000 + NCFG_STATION_LOOK_CEILING_MS) == NCFG_STATION_LOOK_LATE &&
	        look.state == NCFG_STATION_LOOK_IDLE && ncfg_station_look_wait(&look, 0) == -1,
	    "a look whose end is never heard is read at the ceiling, and is done");
	check(ncfg_station_look_news(&look, NCFG_STATION_LOOK_ENDED) == NCFG_STATION_LOOK_WAIT,
	    "  and its end coming after is nothing");
}

/* A join's look (10.1134): the loudest heard so far is taken before the end only where
 * nothing could better it. */
static void joins(void)
{
	check(!ncfg_station_join_now(-6800, 0) && !ncfg_station_join_now(-5900, 0),
	    "a join does not take the first heard at -68 or -59 dBm while its look runs");
	check(ncfg_station_join_now(-6800, 1) && ncfg_station_join_now(-9000, 1),
	    "  and takes the loudest at the look's end, however quiet");
	check(ncfg_station_join_now(NCFG_STATION_JOIN_SURE_DBM * 100, 0) && ncfg_station_join_now(-3000, 0) &&
	        !ncfg_station_join_now(NCFG_STATION_JOIN_SURE_DBM * 100 - 1, 0),
	    "  but one heard at -50 dBm or above at once, and not a hundredth of a dB below");
	check(!ncfg_station_join_now(0, 0) && ncfg_station_join_now(0, 1),
	    "  and none early where the driver has no measure of the signal");
}

/* 802.11v's pieces of the wire (10.1130): asking for the access point's requests to move,
 * one read from the news, the answer sent, a look on named channels, and leaving. */
static void advice(void)
{
	static const uint8_t match[2] = { 10, 7 };
	static const uint8_t to[6] = { 2, 0, 0, 0, 0, 1 };
	static const uint8_t from[6] = { 2, 0, 0, 0, 0, 2 };
	static const uint8_t answer[5] = { 10, 8, 3, 7, 0 };
	static const uint32_t channels[2] = { 2412, 2437 };
	static const uint8_t ssid[4] = { 'H', 'a', 'l', 'l' };
	/* An action frame from 02:..:01: BTM request token 3 with no list. */
	static const uint8_t frame[31] = { 0xd0, 0, 0, 0, 2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 1, 0, 0,
		10, 7, 3, 0, 0, 0, 1 };
	static const uint8_t extended[] = { 0, 4, 'H', 'a', 'l', 'l', 127, 3, 0, 0, 0x08 };
	static const uint8_t without[] = { 0, 4, 'H', 'a', 'l', 'l', 127, 3, 0, 0, 0x04 };
	const uint16_t         type = 0x00d0;
	const uint16_t         reason = 3;
	ncfg_station_event_t   event;
	ncfg_station_point_t   point;
	ncfg_buf_t             message;
	ncfg_buf_t             body;
	ncfg_wire_attrs_t      attrs;
	ncfg_wire_attr_t       attr;
	ncfg_wire_attrs_t      inner;
	uint32_t               first = 0;
	uint32_t               second = 0;

	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_frames_request(&message, &family, 7, match, sizeof(match), 30, err,
	          sizeof(err)), NL80211_CMD_REGISTER_FRAME, &body, &attrs) &&
	        has(&attrs, NL80211_ATTR_FRAME_TYPE, &type, sizeof(type)) &&
	        has(&attrs, NL80211_ATTR_FRAME_MATCH, match, sizeof(match)),
	    "the access point's requests to move are asked for: action frames of WNM's action 7");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_action_request(&message, &family, 7, to, from, answer, sizeof(answer), 31, err,
	          sizeof(err)), NL80211_CMD_FRAME, &body, &attrs) &&
	        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_FRAME, &attr, err, sizeof(err)) == NCFG_WIRE_OK &&
	        attr.length == 24u + sizeof(answer) && attr.value[0] == 0xd0 && memcmp(attr.value + 4, to, 6) == 0 &&
	        memcmp(attr.value + 10, from, 6) == 0 && memcmp(attr.value + 16, to, 6) == 0 &&
	        memcmp(attr.value + 24, answer, sizeof(answer)) == 0 && has(&attrs, NL80211_ATTR_DONT_WAIT_FOR_ACK, "", 0),
	    "  the answer goes as an action frame to the access point, from this side, behind its header");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(!ncfg_station_action_request(&message, &family, 7, to, from, answer, NCFG_STATION_AUTH_BODY_MAX + 1u, 32,
	          err, sizeof(err)),
	    "  and one longer than this side sends is refused");
	ncfg_buf_free(&message);
	check(frame_news(NL80211_CMD_FRAME, frame, sizeof(frame), &event) == NCFG_STATION_ACTION &&
	        memcmp(event.bssid, to, 6) == 0 && event.body_length == 7u && event.body[0] == 10 && event.body[1] == 7,
	    "an action frame handed up is news: from whom, and its body from the category on");
	check(frame_news(NL80211_CMD_FRAME, frame, 24, &event) == NCFG_STATION_OTHER,
	    "  and one with nothing after its header is nothing");
	{
		uint8_t beacon[sizeof(frame)];

		memcpy(beacon, frame, sizeof(frame));
		beacon[0] = 0x80;
		check(frame_news(NL80211_CMD_FRAME, beacon, sizeof(beacon), &event) == NCFG_STATION_OTHER,
		    "  nor is a frame of another kind");
	}
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_look_on_request(&message, &family, 7, ssid, sizeof(ssid), channels, 2u, 33, err,
	          sizeof(err)), NL80211_CMD_TRIGGER_SCAN, &body, &attrs) &&
	        ncfg_wire_attrs_find(&attrs, NL80211_ATTR_SCAN_FREQUENCIES, &attr, err, sizeof(err)) == NCFG_WIRE_OK,
	    "a look on two channels names them");
	ncfg_wire_attrs_start(&inner, attr.value, attr.length);
	check(ncfg_wire_attrs_find(&inner, 1, &attr, err, sizeof(err)) == NCFG_WIRE_OK &&
	        ncfg_wire_attr_u32(&attr, &first, err, sizeof(err)) && first == 2412u &&
	        ncfg_wire_attrs_find(&inner, 2, &attr, err, sizeof(err)) == NCFG_WIRE_OK &&
	        ncfg_wire_attr_u32(&attr, &second, err, sizeof(err)) && second == 2437u,
	    "  2412 and 2437 MHz, in order");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_look_on_request(&message, &family, 7, ssid, sizeof(ssid), NULL, 0u, 34, err,
	          sizeof(err)), NL80211_CMD_TRIGGER_SCAN, &body, &attrs) &&
	        lacks(&attrs, NL80211_ATTR_SCAN_FREQUENCIES),
	    "  and one on none is on every channel");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(!ncfg_station_look_on_request(&message, &family, 7, ssid, sizeof(ssid), channels,
	          NCFG_STATION_LOOK_FREQUENCIES_MAX + 1u, 35, err, sizeof(err)),
	    "  and one on more channels than it takes is refused");
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_leave_request(&message, &family, 7, 3, 36, err, sizeof(err)),
	          NL80211_CMD_DISCONNECT, &body, &attrs) &&
	        has(&attrs, NL80211_ATTR_REASON_CODE, &reason, sizeof(reason)),
	    "leaving says reason 3, leaving the network's BSS");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	ncfg_buf_init(&message, 0);
	check(is(&message, ncfg_station_look_abort_request(&message, &family, 7, 37, err, sizeof(err)),
	          NL80211_CMD_ABORT_SCAN, &body, &attrs) &&
	        has_number(&attrs, NL80211_ATTR_IFINDEX, 7u) && lacks(&attrs, NL80211_ATTR_SCAN_SSIDS) &&
	        lacks(&attrs, NL80211_ATTR_SCAN_FREQUENCIES),
	    "a roam gives up its look by the interface's ABORT_SCAN, which names nothing else (10.1141)");
	ncfg_buf_free(&body);
	ncfg_buf_free(&message);
	heard(&message, 1, extended, sizeof(extended));
	check(ncfg_station_point_parse(message.data, message.length, &point, err, sizeof(err)) && point.transition,
	    "an access point whose extended capabilities say bit 19 offers BSS transition");
	ncfg_buf_free(&message);
	heard(&message, 1, without, sizeof(without));
	check(ncfg_station_point_parse(message.data, message.length, &point, err, sizeof(err)) && !point.transition,
	    "  and one that does not, does not");
	ncfg_buf_free(&message);
	{
		/* 10.1131: RM Enabled Capabilities saying neighbour report, bit 1, and one saying
		 * only link measurement, bit 0. */
		static const uint8_t reports[] = { 0, 4, 'H', 'a', 'l', 'l', 70, 5, 0x02, 0, 0, 0, 0 };
		static const uint8_t link_only[] = { 0, 4, 'H', 'a', 'l', 'l', 70, 5, 0x01, 0, 0, 0, 0 };

		heard(&message, 1, reports, sizeof(reports));
		check(ncfg_station_point_parse(message.data, message.length, &point, err, sizeof(err)) &&
		        point.neighbour_reports,
		    "an access point whose RM capabilities say bit 1 answers for its neighbours");
		ncfg_buf_free(&message);
		heard(&message, 1, link_only, sizeof(link_only));
		check(ncfg_station_point_parse(message.data, message.length, &point, err, sizeof(err)) &&
		        !point.neighbour_reports,
		    "  and one whose say only bit 0 does not");
		ncfg_buf_free(&message);
	}
}

int main(void)
{
	static const ncfg_wpa_crypto_t none;
	ncfg_station_t                 station;
	ncfg_station_event_t           event;

	family.id = 38;
	requests();
	replies();
	the_link_signal();
	sae_messages();
	looks();
	joins();
	advice();
	check(news(NL80211_CMD_CONNECT, 7, 0, -1, 0, &event) == NCFG_STATION_JOINED && event.bssid[0] == 2,
	    "a CONNECT with status 0 is joined, and to whom");
	check(news(NL80211_CMD_CONNECT, 7, 17, -1, 0, &event) == NCFG_STATION_REFUSED && event.code == 17,
	    "with another it is refused, and why");
	check(news(NL80211_CMD_CONNECT, 7, 0, -1, 1, &event) == NCFG_STATION_REFUSED,
	    "and one that timed out is not joined, whatever its status");
	check(news(NL80211_CMD_CONNECT, 7, -1, -1, 0, &event) == NCFG_STATION_REFUSED,
	    "nor one that gives no status");
	check(news(NL80211_CMD_DISCONNECT, 7, -1, 15, 0, &event) == NCFG_STATION_LEFT && event.code == 15,
	    "a DISCONNECT is left, and for what reason");
	check(news(NL80211_CMD_DISCONNECT, 8, -1, 15, 0, &event) == NCFG_STATION_OTHER &&
	        news(NL80211_CMD_NEW_STATION, 7, -1, -1, 0, &event) == NCFG_STATION_OTHER,
	    "another radio's, and news of something else, are none of this one's");

	memset(&station, 0, sizeof(station));
	station.interface = "no-such-radio";
	err[0] = '\0';
	check(ncfg_station_hold(&station, &none, -1, NULL, NULL, err, sizeof(err)) == NCFG_STATION_BROKEN &&
	        strstr(err, "no-such-radio") != NULL,
	    "a station on a radio that is not there says so");

	if (failures) {
		printf("station_wire_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("station_wire_test: all checks passed\n");
	return 0;
}
