/*
 * station_wire.c -- the messages `station_wire.h` describes.
 *
 * The replies are the kernel's, and what they carry of an access point is the
 * air's: read as hostile either way, for `wire.c`'s reason.
 */
#include "ncfg/station_wire.h"

#include "ncfg/base.h"
#include "ncfg/wire.h"

#include <string.h>

#include <linux/netlink.h>
#include <linux/nl80211.h>

/* 00-0F-AC:4 and 00-0F-AC:2, as nl80211 writes a suite. */
#define SUITE_CCMP 0x000fac04u
#define SUITE_PSK 0x000fac02u

/* The SSID and the RSN element of a run of elements. */
static int read_elements(const ncfg_wire_attr_t *elements, ncfg_station_point_t *out, char *err,
    size_t err_size)
{
	size_t at = 0;

	while (at + 2u <= elements->length) {
		const uint8_t *element = elements->value + at;
		const size_t   size = element[1];

		if (size > elements->length - at - 2u || (element[0] == 0u && size > sizeof(out->ssid))) {
			ncfg_error_set(err, err_size, "a network heard has an element that cannot be");
			return 0;
		}
		if (element[0] == 0u) {
			memcpy(out->ssid, element + 2, size);
			out->ssid_length = size;
		} else if (element[0] == 0x30u && out->security_length == 0u) {
			memcpy(out->security, element, size + 2u);
			out->security_length = size + 2u;
		}
		at += size + 2u;
	}
	return 1;
}

int ncfg_station_point_parse(const void *payload, size_t length, ncfg_station_point_t *out, char *err,
    size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attrs_t bss;
	ncfg_wire_attr_t  attr;
	uint32_t          signal;
	int               named = 0;

	memset(out, 0, sizeof(*out));
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_BSS, &attr, err, err_size) != NCFG_WIRE_OK) {
		ncfg_error_set(err, err_size, "nl80211 described a network heard without it");
		return 0;
	}
	ncfg_wire_attrs_start(&bss, attr.value, attr.length);
	if (ncfg_wire_attrs_find(&bss, NL80211_BSS_BSSID, &attr, err, err_size) == NCFG_WIRE_OK &&
	    attr.length == sizeof(out->bssid)) {
		memcpy(out->bssid, attr.value, sizeof(out->bssid));
		named = 1;
	}
	if (!named ||
	    ncfg_wire_attrs_find(&bss, NL80211_BSS_FREQUENCY, &attr, err, err_size) != NCFG_WIRE_OK ||
	    !ncfg_wire_attr_u32(&attr, &out->frequency, err, err_size)) {
		ncfg_error_set(err, err_size, "a network heard says neither where nor from whom");
		return 0;
	}
	if (ncfg_wire_attrs_find(&bss, NL80211_BSS_SIGNAL_MBM, &attr, err, err_size) == NCFG_WIRE_OK &&
	    ncfg_wire_attr_u32(&attr, &signal, err, err_size)) {
		memcpy(&out->signal, &signal, sizeof(out->signal));
	}
	return ncfg_wire_attrs_find(&bss, NL80211_BSS_INFORMATION_ELEMENTS, &attr, err, err_size) !=
	    NCFG_WIRE_OK || read_elements(&attr, out, err, err_size);
}

/* ATTRS behind a header for CMD and INDEX, into OUT. */
static int finish(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint8_t cmd, uint32_t index,
    ncfg_buf_t *attrs, uint32_t seq, char *err, size_t err_size)
{
	ncfg_genl_header_t header;
	int                ok;

	header.cmd = cmd;
	header.version = 0;
	ncfg_wire_attr_put_u32(attrs, NL80211_ATTR_IFINDEX, index);
	ok = ncfg_genl_build_request(out, family->id, &header, NLM_F_ACK, seq, attrs, err, err_size);
	ncfg_buf_free(attrs);
	return ok;
}

int ncfg_station_look_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *ssid, size_t ssid_length, uint32_t seq, char *err, size_t err_size)
{
	return ncfg_station_look_for_request(out, family, index, &ssid, &ssid_length, 1u, seq, err, err_size);
}

int ncfg_station_look_for_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *const *ssids, const size_t *lengths, size_t count, uint32_t seq, char *err, size_t err_size)
{
	ncfg_buf_t attrs;
	ncfg_buf_t names;
	size_t     at;

	if (count > NCFG_STATION_LOOK_NAMES_MAX) {
		count = NCFG_STATION_LOOK_NAMES_MAX;
	}
	ncfg_buf_init(&attrs, 0);
	ncfg_buf_init(&names, 0);
	for (at = 0; at < count; at++) {
		ncfg_wire_attr_put(&names, (uint16_t)(at + 1u), ssids[at], lengths[at]);
	}
	ncfg_wire_attr_put(&names, (uint16_t)(count + 1u), "", 0); /* and whoever else is there */
	ncfg_wire_attr_put_nested(&attrs, NL80211_ATTR_SCAN_SSIDS, &names);
	ncfg_buf_free(&names);
	return finish(out, family, NL80211_CMD_TRIGGER_SCAN, index, &attrs, seq, err, err_size);
}

int ncfg_station_connect_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t seq,
    char *err, size_t err_size)
{
	ncfg_buf_t attrs;

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SSID, point->ssid, point->ssid_length);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_MAC, point->bssid, sizeof(point->bssid));
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_WIPHY_FREQ, point->frequency);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_OPEN_SYSTEM);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_IE, element, element_length);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_PRIVACY, "", 0);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_WPA_VERSIONS, NL80211_WPA_VERSION_2);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_CIPHER_SUITES_PAIRWISE, SUITE_CCMP);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_CIPHER_SUITE_GROUP, SUITE_CCMP);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_AKM_SUITES, SUITE_PSK);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_CONTROL_PORT, "", 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SOCKET_OWNER, "", 0);
	return finish(out, family, NL80211_CMD_CONNECT, index, &attrs, seq, err, err_size);
}

int ncfg_station_key_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *bssid, const uint8_t key[16], uint8_t key_index, const uint8_t *rsc, uint32_t seq,
    char *err, size_t err_size)
{
	ncfg_buf_t attrs;
	int        ok;

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_KEY_DATA, key, 16);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_KEY_CIPHER, SUITE_CCMP);
	ncfg_wire_attr_put_u8(&attrs, NL80211_ATTR_KEY_IDX, key_index);
	if (bssid) {
		ncfg_wire_attr_put(&attrs, NL80211_ATTR_MAC, bssid, 6);
	}
	if (rsc) {
		ncfg_wire_attr_put(&attrs, NL80211_ATTR_KEY_SEQ, rsc, 6);
	}
	ok = finish(out, family, NL80211_CMD_NEW_KEY, index, &attrs, seq, err, err_size);
	return ok;
}

int ncfg_station_open_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t bssid[6], uint32_t seq, char *err, size_t err_size)
{
	struct nl80211_sta_flag_update flags;
	ncfg_buf_t                     attrs;

	memset(&flags, 0, sizeof(flags));
	flags.mask = 1u << NL80211_STA_FLAG_AUTHORIZED;
	flags.set = 1u << NL80211_STA_FLAG_AUTHORIZED;
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_MAC, bssid, 6);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_STA_FLAGS2, &flags, sizeof(flags));
	return finish(out, family, NL80211_CMD_SET_STATION, index, &attrs, seq, err, err_size);
}

int ncfg_station_event_parse(const void *payload, size_t length, uint32_t index,
    ncfg_station_event_t *out, char *err, size_t err_size)
{
	ncfg_genl_header_t header;
	ncfg_wire_attrs_t  attrs;
	ncfg_wire_attr_t   attr;
	uint32_t           about = 0;

	memset(out, 0, sizeof(*out));
	if (!ncfg_genl_header_decode(payload, length, &header, err, err_size) ||
	    !ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	if ((header.cmd != NL80211_CMD_CONNECT && header.cmd != NL80211_CMD_DISCONNECT) ||
	    ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFINDEX, &attr, err, err_size) != NCFG_WIRE_OK ||
	    !ncfg_wire_attr_u32(&attr, &about, err, err_size) || about != index) {
		return 1;
	}
	if (header.cmd == NL80211_CMD_DISCONNECT) {
		out->news = NCFG_STATION_LEFT;
		if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_REASON_CODE, &attr, err, err_size) ==
		    NCFG_WIRE_OK && attr.length == sizeof(out->code)) {
			memcpy(&out->code, attr.value, sizeof(out->code));
		}
		return 1;
	}
	if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_MAC, &attr, err, err_size) == NCFG_WIRE_OK &&
	    attr.length == sizeof(out->bssid)) {
		memcpy(out->bssid, attr.value, sizeof(out->bssid));
	}
	out->news = NCFG_STATION_REFUSED;
	if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_STATUS_CODE, &attr, err, err_size) == NCFG_WIRE_OK &&
	    attr.length == sizeof(out->code)) {
		memcpy(&out->code, attr.value, sizeof(out->code));
		if (out->code == 0u &&
		    ncfg_wire_attrs_find(&attrs, NL80211_ATTR_TIMED_OUT, &attr, err, err_size) != NCFG_WIRE_OK) {
			out->news = NCFG_STATION_JOINED;
		}
	}
	return 1;
}

int ncfg_station_link_signal(const void *payload, size_t length, const uint8_t bssid[6], int *dbm,
    char *err, size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attrs_t info;
	ncfg_wire_attr_t  attr;
	ncfg_wire_step_t  step;
	uint8_t           value;

	if (!dbm || !bssid) {
		ncfg_error_set(err, err_size, "a link's signal needs its access point and somewhere to go");
		return 0;
	}
	*dbm = 0;
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_MAC, &attr, err, err_size);
	if (step != NCFG_WIRE_OK || attr.length != 6u || memcmp(attr.value, bssid, 6) != 0) {
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_STA_INFO, &attr, err, err_size);
	if (step != NCFG_WIRE_OK) {
		return 0;
	}
	ncfg_wire_attrs_start(&info, attr.value, attr.length);
	step = ncfg_wire_attrs_find(&info, NL80211_STA_INFO_SIGNAL, &attr, err, err_size);
	if (step != NCFG_WIRE_OK || !ncfg_wire_attr_u8(&attr, &value, err, err_size)) {
		return 0;
	}
	/* A u8 holding a signed dBm, as nl80211 sends it. */
	*dbm = (int)(int8_t)value;
	return 1;
}
