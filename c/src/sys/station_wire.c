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
#define SUITE_SAE 0x000fac08u
#define SUITE_BIP_CMAC 0x000fac06u
/* 802.11's authentication frame: a management header of 24 bytes, then the
 * algorithm, the transaction sequence number and the status, two bytes each. */
#define AUTH_HEADER 24u
#define AUTH_FIXED  6u
/* An action frame's frame control, type management and subtype 13, as nl80211 names a
 * frame type: and its category, the first byte after the header (10.1130). */
#define ACTION_FRAME 0x00d0u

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
		} else if (element[0] == 54u && size == 3u && !out->has_mobility) {
			memcpy(out->mobility, element, 5u);
			out->has_mobility = 1;
		} else if (element[0] == 70u && size >= 1u) {
			/* RM Enabled Capabilities (9.4.2.44): neighbour report, bit 1 (10.1131). */
			out->neighbour_reports = (element[2] & 0x02u) != 0u;
		} else if (element[0] == 127u && size >= 3u) {
			/* Extended Capabilities (9.4.2.26): bit 19, BSS transition (10.1130). */
			out->transition = (element[4] & 0x08u) != 0u;
		} else if (element[0] == 244u && size >= 1u) {
			/* The RSNXE (9.4.2.241): its first byte's low four bits its length less
			 * one, then capabilities; bit 5, SAE hash to element (10.1099). */
			out->h2e = (element[2] & 0x20u) != 0u;
		} else if (element[0] == 221u && size >= 11u && element[2] == 0x50u && element[3] == 0x6fu &&
		           element[4] == 0x9au && element[5] == 0x1cu) {
			/* OWE Transition Mode: WFA's OUI, type 28, the twin's BSSID, its SSID's
			 * length and the SSID; a band and channel may follow, unread. */
			const size_t named = element[12];

			if (named <= sizeof(out->owe_twin_ssid) && size >= 11u + named) {
				memcpy(out->owe_twin_bssid, element + 6, 6u);
				memcpy(out->owe_twin_ssid, element + 13, named);
				out->owe_twin_ssid_length = named;
				out->owe_twin = 1;
			}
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
	if (ncfg_wire_attrs_find(&bss, NL80211_BSS_SEEN_MS_AGO, &attr, err, err_size) == NCFG_WIRE_OK &&
	    ncfg_wire_attr_u32(&attr, &out->seen_ms_ago, err, err_size)) {
		out->seen = 1;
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

int ncfg_station_look_on_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *ssid, size_t ssid_length, const uint32_t *frequencies, size_t count, uint32_t seq, char *err,
    size_t err_size)
{
	ncfg_buf_t attrs;
	ncfg_buf_t names;
	ncfg_buf_t channels;
	size_t     at;

	if (count > NCFG_STATION_LOOK_FREQUENCIES_MAX) {
		ncfg_error_set(err, err_size, "a look on %zu channels is more than %u", count,
		    NCFG_STATION_LOOK_FREQUENCIES_MAX);
		return 0;
	}
	ncfg_buf_init(&attrs, 0);
	ncfg_buf_init(&names, 0);
	ncfg_buf_init(&channels, 0);
	ncfg_wire_attr_put(&names, 1u, ssid, ssid_length);
	ncfg_wire_attr_put(&names, 2u, "", 0);
	ncfg_wire_attr_put_nested(&attrs, NL80211_ATTR_SCAN_SSIDS, &names);
	for (at = 0; at < count; at++) {
		ncfg_wire_attr_put_u32(&channels, (uint16_t)(at + 1u), frequencies[at]);
	}
	if (count) {
		ncfg_wire_attr_put_nested(&attrs, NL80211_ATTR_SCAN_FREQUENCIES, &channels);
	}
	ncfg_buf_free(&names);
	ncfg_buf_free(&channels);
	return finish(out, family, NL80211_CMD_TRIGGER_SCAN, index, &attrs, seq, err, err_size);
}

int ncfg_station_frames_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *match, size_t match_length, uint32_t seq, char *err, size_t err_size)
{
	const uint16_t type = ACTION_FRAME;
	ncfg_buf_t     attrs;

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_FRAME_TYPE, &type, sizeof(type));
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_FRAME_MATCH, match, match_length);
	return finish(out, family, NL80211_CMD_REGISTER_FRAME, index, &attrs, seq, err, err_size);
}

int ncfg_station_action_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t to[6], const uint8_t from[6], const uint8_t *body, size_t length, uint32_t seq, char *err,
    size_t err_size)
{
	uint8_t    frame[AUTH_HEADER + NCFG_STATION_AUTH_BODY_MAX];
	ncfg_buf_t attrs;

	if (length > NCFG_STATION_AUTH_BODY_MAX || (!body && length)) {
		ncfg_error_set(err, err_size, "an action frame of %zu bytes is more than this side sends", length);
		return 0;
	}
	/* Frame control, an action frame's; duration; the access point as receiver and BSSID,
	 * this side as transmitter; the sequence number is the kernel's to fill. */
	memset(frame, 0, AUTH_HEADER);
	frame[0] = (uint8_t)(ACTION_FRAME & 0xffu);
	memcpy(frame + 4, to, 6u);
	memcpy(frame + 10, from, 6u);
	memcpy(frame + 16, to, 6u);
	if (length) {
		memcpy(frame + AUTH_HEADER, body, length);
	}
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_FRAME, frame, AUTH_HEADER + length);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_DONT_WAIT_FOR_ACK, "", 0);
	return finish(out, family, NL80211_CMD_FRAME, index, &attrs, seq, err, err_size);
}

int ncfg_station_look_abort_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size)
{
	ncfg_buf_t attrs;

	ncfg_buf_init(&attrs, 0);
	return finish(out, family, NL80211_CMD_ABORT_SCAN, index, &attrs, seq, err, err_size);
}

int ncfg_station_leave_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint16_t reason, uint32_t seq, char *err, size_t err_size)
{
	ncfg_buf_t attrs;

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_REASON_CODE, &reason, sizeof(reason));
	return finish(out, family, NL80211_CMD_DISCONNECT, index, &attrs, seq, err, err_size);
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

int ncfg_station_authenticate_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, uint16_t auth_seq, uint16_t status, const uint8_t *body,
    size_t body_length, uint32_t seq, char *err, size_t err_size)
{
	uint8_t    data[4u + NCFG_STATION_AUTH_BODY_MAX];
	ncfg_buf_t attrs;

	if (body_length > NCFG_STATION_AUTH_BODY_MAX || (!body && body_length)) {
		ncfg_error_set(err, err_size, "an authentication frame of %zu bytes is more than SAE's",
		    body_length);
		return 0;
	}
	/* SAE data begins at the transaction sequence number, little-endian. */
	data[0] = (uint8_t)(auth_seq & 0xffu);
	data[1] = (uint8_t)(auth_seq >> 8);
	data[2] = (uint8_t)(status & 0xffu);
	data[3] = (uint8_t)(status >> 8);
	if (body_length) {
		memcpy(data + 4, body, body_length);
	}
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_MAC, point->bssid, sizeof(point->bssid));
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SSID, point->ssid, point->ssid_length);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_WIPHY_FREQ, point->frequency);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_SAE);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SAE_DATA, data, 4u + body_length);
	return finish(out, family, NL80211_CMD_AUTHENTICATE, index, &attrs, seq, err, err_size);
}

int ncfg_station_associate_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t seq,
    char *err, size_t err_size)
{
	return ncfg_station_associate_akm_request(out, family, index, point, element, element_length, 8u, seq, err,
	    err_size);
}

int ncfg_station_authenticate_open_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, uint32_t seq, char *err, size_t err_size)
{
	ncfg_buf_t attrs;

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_MAC, point->bssid, sizeof(point->bssid));
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SSID, point->ssid, point->ssid_length);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_WIPHY_FREQ, point->frequency);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_OPEN_SYSTEM);
	return finish(out, family, NL80211_CMD_AUTHENTICATE, index, &attrs, seq, err, err_size);
}

int ncfg_station_authenticate_ft_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t seq, char *err,
    size_t err_size)
{
	ncfg_buf_t attrs;

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_MAC, point->bssid, sizeof(point->bssid));
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SSID, point->ssid, point->ssid_length);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_WIPHY_FREQ, point->frequency);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_FT);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_IE, element, element_length);
	return finish(out, family, NL80211_CMD_AUTHENTICATE, index, &attrs, seq, err, err_size);
}

/* The association, from PREVIOUS where it is not NULL, which makes it a reassociation;
 * its management frames protected where MANAGEMENT says. */
static int associate_from(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *previous, const uint8_t *element, size_t element_length,
    uint32_t akm, int management, uint32_t seq, char *err, size_t err_size);

int ncfg_station_associate_ft_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t akm,
    int management, uint32_t seq, char *err, size_t err_size)
{
	return associate_from(out, family, index, point, NULL, element, element_length, akm,
	    management || akm == 9u, seq, err, err_size);
}

int ncfg_station_reassociate_ft_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t previous[6], const uint8_t *element, size_t element_length,
    uint32_t akm, int management, uint32_t seq, char *err, size_t err_size)
{
	return associate_from(out, family, index, point, previous, element, element_length, akm,
	    management || akm == 9u, seq, err, err_size);
}

int ncfg_station_associate_akm_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t akm, uint32_t seq,
    char *err, size_t err_size)
{
	/* 802.1X's AKM 1 (10.1105) and FT-PSK's AKM 4 (10.1112) are WPA2's, management frames
	 * as they come; 802.1X's AKM 5 is WPA2's with them protected; SAE's and OWE's are
	 * WPA3's, protected. */
	return associate_from(out, family, index, point, NULL, element, element_length, akm, akm != 1u && akm != 4u,
	    seq, err, err_size);
}

static int associate_from(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *previous, const uint8_t *element, size_t element_length,
    uint32_t akm, int management, uint32_t seq, char *err, size_t err_size)
{
	ncfg_buf_t attrs;

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_MAC, point->bssid, sizeof(point->bssid));
	if (previous) {
		ncfg_wire_attr_put(&attrs, NL80211_ATTR_PREV_BSSID, previous, 6);
	}
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SSID, point->ssid, point->ssid_length);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_WIPHY_FREQ, point->frequency);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_IE, element, element_length);
	if (management) {
		ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_USE_MFP, NL80211_MFP_REQUIRED);
	}
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_WPA_VERSIONS,
	    akm == 1u || akm == 3u || akm == 4u || akm == 5u ? NL80211_WPA_VERSION_2 : NL80211_WPA_VERSION_3);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_CIPHER_SUITES_PAIRWISE, SUITE_CCMP);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_CIPHER_SUITE_GROUP, SUITE_CCMP);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_AKM_SUITES, 0x000fac00u | (akm & 0xffu));
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_CONTROL_PORT, "", 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SOCKET_OWNER, "", 0);
	return finish(out, family, NL80211_CMD_ASSOCIATE, index, &attrs, seq, err, err_size);
}

int ncfg_station_management_key_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t key[16], uint8_t key_index, const uint8_t pn[6], uint32_t seq, char *err, size_t err_size)
{
	ncfg_buf_t attrs;

	if (key_index != 4u && key_index != 5u) {
		ncfg_error_set(err, err_size, "a management group key is numbered 4 or 5, not %u", (unsigned)key_index);
		return 0;
	}
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_KEY_DATA, key, 16);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_KEY_CIPHER, SUITE_BIP_CMAC);
	ncfg_wire_attr_put_u8(&attrs, NL80211_ATTR_KEY_IDX, key_index);
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_KEY_SEQ, pn, 6);
	return finish(out, family, NL80211_CMD_NEW_KEY, index, &attrs, seq, err, err_size);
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
	if ((header.cmd != NL80211_CMD_CONNECT && header.cmd != NL80211_CMD_DISCONNECT &&
	        header.cmd != NL80211_CMD_AUTHENTICATE && header.cmd != NL80211_CMD_ASSOCIATE &&
	        header.cmd != NL80211_CMD_TRIGGER_SCAN && header.cmd != NL80211_CMD_NEW_SCAN_RESULTS &&
	        header.cmd != NL80211_CMD_SCAN_ABORTED && header.cmd != NL80211_CMD_FRAME) ||
	    ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFINDEX, &attr, err, err_size) != NCFG_WIRE_OK ||
	    !ncfg_wire_attr_u32(&attr, &about, err, err_size) || about != index) {
		return 1;
	}
	if (header.cmd == NL80211_CMD_TRIGGER_SCAN) {
		out->news = NCFG_STATION_LOOK_BEGUN;
		return 1;
	}
	if (header.cmd == NL80211_CMD_NEW_SCAN_RESULTS) {
		out->news = NCFG_STATION_LOOK_ENDED;
		return 1;
	}
	if (header.cmd == NL80211_CMD_SCAN_ABORTED) {
		out->news = NCFG_STATION_LOOK_ABORTED;
		return 1;
	}
	/* An action frame asked for (10.1130): from its transmitter, its body from the
	 * category on. One that is not an action frame, or longer than is kept, is nothing. */
	if (header.cmd == NL80211_CMD_FRAME) {
		const uint8_t *frame;

		if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_FRAME, &attr, err, err_size) != NCFG_WIRE_OK ||
		    attr.length < AUTH_HEADER + 1u || attr.length - AUTH_HEADER > sizeof(out->body)) {
			return 1;
		}
		frame = attr.value;
		if ((frame[0] & 0xfcu) != (ACTION_FRAME & 0xfcu)) {
			return 1;
		}
		memcpy(out->bssid, frame + 10, sizeof(out->bssid));
		out->body_length = attr.length - AUTH_HEADER;
		memcpy(out->body, frame + AUTH_HEADER, out->body_length);
		out->news = NCFG_STATION_ACTION;
		return 1;
	}
	/*
	 * The SME's two (10.1099): a frame the access point sent, whole, or the
	 * kernel's word that none came. An authentication frame is handed up as it
	 * is; an association response says yes or no by its status, after the
	 * capabilities, and a yes is JOINED as CONNECT's is.
	 */
	if (header.cmd == NL80211_CMD_AUTHENTICATE || header.cmd == NL80211_CMD_ASSOCIATE) {
		const uint8_t *frame;

		if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_FRAME, &attr, err, err_size) != NCFG_WIRE_OK) {
			if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_TIMED_OUT, &attr, err, err_size) == NCFG_WIRE_OK) {
				out->news = NCFG_STATION_REFUSED; /* code 0: never answered */
			}
			return 1;
		}
		frame = attr.value;
		if (attr.length < AUTH_HEADER + AUTH_FIXED) {
			return 1;
		}
		memcpy(out->bssid, frame + 16, sizeof(out->bssid));
		if (header.cmd == NL80211_CMD_ASSOCIATE) {
			out->code = (uint16_t)(frame[AUTH_HEADER + 2u] | frame[AUTH_HEADER + 3u] << 8);
			out->news = out->code == 0u ? NCFG_STATION_JOINED : NCFG_STATION_REFUSED;
			/* The response's elements after its capabilities, status and AID: OWE's
			 * Diffie-Hellman element is among them (10.1102). */
			if (attr.length - AUTH_HEADER - AUTH_FIXED <= sizeof(out->body)) {
				out->body_length = attr.length - AUTH_HEADER - AUTH_FIXED;
				memcpy(out->body, frame + AUTH_HEADER + AUTH_FIXED, out->body_length);
			}
			return 1;
		}
		if ((frame[0] & 0xfcu) != 0xb0u || attr.length - AUTH_HEADER - AUTH_FIXED > sizeof(out->body)) {
			return 1; /* no authentication frame, or more than SAE's */
		}
		out->auth_algorithm = (uint16_t)(frame[AUTH_HEADER] | frame[AUTH_HEADER + 1u] << 8);
		out->auth_seq = (uint16_t)(frame[AUTH_HEADER + 2u] | frame[AUTH_HEADER + 3u] << 8);
		out->code = (uint16_t)(frame[AUTH_HEADER + 4u] | frame[AUTH_HEADER + 5u] << 8);
		out->body_length = attr.length - AUTH_HEADER - AUTH_FIXED;
		memcpy(out->body, frame + AUTH_HEADER + AUTH_FIXED, out->body_length);
		out->news = NCFG_STATION_AUTHENTICATION;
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
    int *average, char *err, size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attrs_t info;
	ncfg_wire_attr_t  attr;
	ncfg_wire_step_t  step;
	uint8_t           value;

	if (!dbm || !average || !bssid) {
		ncfg_error_set(err, err_size, "a link's signal needs its access point and somewhere to go");
		return 0;
	}
	*dbm = 0;
	*average = 0;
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
	*average = *dbm;
	if (ncfg_wire_attrs_find(&info, NL80211_STA_INFO_SIGNAL_AVG, &attr, err, err_size) == NCFG_WIRE_OK &&
	    ncfg_wire_attr_u8(&attr, &value, err, err_size)) {
		*average = (int)(int8_t)value;
	}
	return 1;
}

void ncfg_station_look_asked(ncfg_station_look_t *look, long now, int running)
{
	look->state = running ? NCFG_STATION_LOOK_RUNNING : NCFG_STATION_LOOK_ASKED;
	look->asked_at = now;
}

ncfg_station_look_verdict_t ncfg_station_look_news(ncfg_station_look_t *look, ncfg_station_news_t news)
{
	if (look->state == NCFG_STATION_LOOK_IDLE) {
		return NCFG_STATION_LOOK_WAIT;
	}
	if (news == NCFG_STATION_LOOK_BEGUN) {
		look->state = NCFG_STATION_LOOK_RUNNING;
		return NCFG_STATION_LOOK_WAIT;
	}
	/* An end or an abort before ours began is an older scan's. */
	if (look->state != NCFG_STATION_LOOK_RUNNING ||
	    (news != NCFG_STATION_LOOK_ENDED && news != NCFG_STATION_LOOK_ABORTED)) {
		return NCFG_STATION_LOOK_WAIT;
	}
	look->state = NCFG_STATION_LOOK_IDLE;
	return news == NCFG_STATION_LOOK_ENDED ? NCFG_STATION_LOOK_READ : NCFG_STATION_LOOK_NOTHING;
}

ncfg_station_look_verdict_t ncfg_station_look_due(ncfg_station_look_t *look, long now)
{
	if (look->state == NCFG_STATION_LOOK_IDLE || now - look->asked_at < NCFG_STATION_LOOK_CEILING_MS) {
		return NCFG_STATION_LOOK_WAIT;
	}
	look->state = NCFG_STATION_LOOK_IDLE;
	return NCFG_STATION_LOOK_LATE;
}

long ncfg_station_look_wait(const ncfg_station_look_t *look, long now)
{
	long left;

	if (look->state == NCFG_STATION_LOOK_IDLE) {
		return -1;
	}
	left = look->asked_at + NCFG_STATION_LOOK_CEILING_MS - now;
	return left < 0 ? 0 : left;
}

int ncfg_station_join_now(int32_t signal, int ended)
{
	/* Without a measure there is nothing to choose by, and the end is waited for all the same. */
	return ended || (signal != 0 && signal >= NCFG_STATION_JOIN_SURE_DBM * 100);
}
