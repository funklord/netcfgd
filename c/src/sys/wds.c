/*
 * wds.c -- the requests and the reply described in wds.h.
 *
 * The reply is the kernel's and read as hostile all the same, for `wire.c`'s
 * reason.
 */
#include "ncfg/wds.h"

#include "ncfg/wire.h"

#include <string.h>

#include <linux/netlink.h>
#include <linux/nl80211.h>

int ncfg_wds_interfaces_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    char *err, size_t err_size)
{
	ncfg_genl_header_t header;

	if (!family) {
		ncfg_error_set(err, err_size, "an interface dump needs nl80211 resolved");
		return 0;
	}
	header.cmd = NL80211_CMD_GET_INTERFACE;
	header.version = 0;
	return ncfg_genl_build_request(out, family->id, &header, NLM_F_DUMP, seq, NULL, err,
	    err_size);
}

int ncfg_wds_interface_parse(const void *payload, size_t length, ncfg_wds_interface_t *out,
    char *err, size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attr_t  attr;
	ncfg_wire_step_t  step;
	uint8_t           flag = 0;

	if (!out) {
		ncfg_error_set(err, err_size, "an interface needs somewhere to be written");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFINDEX, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK || !ncfg_wire_attr_u32(&attr, &out->index, err, err_size)) {
		ncfg_error_set(err, err_size, "nl80211 described an interface without its index");
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFNAME, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK ||
	    !ncfg_wire_attr_string(&attr, out->name, sizeof(out->name), err, err_size) ||
	    out->name[0] == '\0') {
		ncfg_error_set(err, err_size, "nl80211 described interface %u without its name",
		    (unsigned)out->index);
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_WIPHY, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step == NCFG_WIRE_OK) {
		if (!ncfg_wire_attr_u32(&attr, &out->wiphy, err, err_size)) {
			return 0;
		}
		out->has_wiphy = 1;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFTYPE, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step == NCFG_WIRE_OK) {
		if (!ncfg_wire_attr_u32(&attr, &out->iftype, err, err_size)) {
			return 0;
		}
		out->has_iftype = 1;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_4ADDR, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step == NCFG_WIRE_OK) {
		if (!ncfg_wire_attr_u8(&attr, &flag, err, err_size)) {
			return 0;
		}
		out->has_four_address = 1;
		out->four_address = flag != 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_SSID, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step == NCFG_WIRE_OK) {
		if (attr.length == 0u || attr.length > sizeof(out->ssid)) {
			ncfg_error_set(err, err_size, "nl80211 said %s is joined to an SSID of %u bytes",
			    out->name, (unsigned)attr.length);
			return 0;
		}
		memcpy(out->ssid, attr.value, attr.length);
		out->ssid_length = attr.length;
	}
	return 1;
}

static int index_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint8_t cmd, uint16_t flags, uint32_t seq, char *err, size_t err_size)
{
	ncfg_genl_header_t header;
	ncfg_buf_t         attrs;
	int                ok;

	if (!family || index == 0u) {
		ncfg_error_set(err, err_size, "a question about a radio needs nl80211 and an interface");
		return 0;
	}
	header.cmd = cmd;
	header.version = 0;
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_IFINDEX, index);
	ok = ncfg_genl_build_request(out, family->id, &header, flags, seq, &attrs, err, err_size);
	ncfg_buf_free(&attrs);
	return ok;
}

int ncfg_wds_heard_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size)
{
	return index_request(out, family, index, NL80211_CMD_GET_SCAN, NLM_F_DUMP, seq, err,
	    err_size);
}

int ncfg_wds_scan_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size)
{
	return index_request(out, family, index, NL80211_CMD_TRIGGER_SCAN, NLM_F_ACK, seq, err,
	    err_size);
}

int ncfg_wds_heard_parse(const void *payload, size_t length, uint8_t ssid[32],
    size_t *ssid_length, char *err, size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attrs_t bss;
	ncfg_wire_attr_t  attr;
	ncfg_wire_attr_t  elements;
	ncfg_wire_step_t  step;
	size_t            at = 0;

	*ssid_length = 0;
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_BSS, &attr, err, err_size);
	if (step != NCFG_WIRE_OK) {
		if (step == NCFG_WIRE_END) {
			ncfg_error_set(err, err_size, "nl80211 described a network heard without it");
		}
		return 0;
	}
	ncfg_wire_attrs_start(&bss, attr.value, attr.length);
	step = ncfg_wire_attrs_find(&bss, NL80211_BSS_INFORMATION_ELEMENTS, &elements, err,
	    err_size);
	if (step != NCFG_WIRE_OK) {
		if (step == NCFG_WIRE_END) {
			ncfg_error_set(err, err_size, "a network heard carried no elements");
		}
		return 0;
	}
	/* Elements are an id, a length and that many bytes; the SSID's id is 0. A
	 * length that runs past the end is the air's, and refused. */
	while (at + 2u <= elements.length) {
		const size_t size = elements.value[at + 1u];

		if (at + 2u + size > elements.length) {
			ncfg_error_set(err, err_size, "a network heard has an element running past its end");
			return 0;
		}
		if (elements.value[at] == 0u) {
			if (size > 32u) {
				ncfg_error_set(err, err_size, "a network heard names an SSID of %u bytes",
				    (unsigned)size);
				return 0;
			}
			memcpy(ssid, elements.value + at + 2u, size);
			*ssid_length = size;
			return 1;
		}
		at += 2u + size;
	}
	ncfg_error_set(err, err_size, "a network heard has no SSID element");
	return 0;
}

int ncfg_wds_join_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *ssid, size_t ssid_length, uint32_t seq, char *err, size_t err_size)
{
	ncfg_genl_header_t header;
	ncfg_buf_t         attrs;
	int                ok;

	if (!family || index == 0u || ssid_length > 32u || (ssid_length && !ssid)) {
		ncfg_error_set(err, err_size, "joining a network needs nl80211, an index and an SSID "
		    "of at most 32 bytes");
		return 0;
	}
	header.cmd = ssid_length ? NL80211_CMD_CONNECT : NL80211_CMD_DISCONNECT;
	header.version = 0;
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_IFINDEX, index);
	if (ssid_length) {
		ncfg_wire_attr_put(&attrs, NL80211_ATTR_SSID, ssid, ssid_length);
		ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_AUTH_TYPE, NL80211_AUTHTYPE_OPEN_SYSTEM);
	} else {
		/* 3: leaving, as the station chose to (IEEE 802.11 reason codes). */
		const uint16_t reason = 3u;

		ncfg_wire_attr_put(&attrs, NL80211_ATTR_REASON_CODE, &reason, sizeof(reason));
	}
	ok = ncfg_genl_build_request(out, family->id, &header, NLM_F_ACK, seq, &attrs, err,
	    err_size);
	ncfg_buf_free(&attrs);
	return ok;
}

int ncfg_wds_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    int on, uint32_t seq, char *err, size_t err_size)
{
	ncfg_genl_header_t header;
	ncfg_buf_t         attrs;
	int                ok;

	if (!family || index == 0u) {
		ncfg_error_set(err, err_size, "setting four-address mode needs nl80211 and an index");
		return 0;
	}
	header.cmd = NL80211_CMD_SET_INTERFACE;
	header.version = 0;
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_IFINDEX, index);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION);
	ncfg_wire_attr_put_u8(&attrs, NL80211_ATTR_4ADDR, on ? 1u : 0u);
	ok = ncfg_genl_build_request(out, family->id, &header, NLM_F_ACK, seq, &attrs, err,
	    err_size);
	ncfg_buf_free(&attrs);
	return ok;
}

int ncfg_wds_power_save_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size)
{
	return index_request(out, family, index, NL80211_CMD_GET_POWER_SAVE, 0, seq, err, err_size);
}

int ncfg_wds_power_save_parse(const void *payload, size_t length, int *on, char *err,
    size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attr_t  attr;
	uint32_t          state = 0;

	if (!on || !ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	if (ncfg_wire_attrs_find(&attrs, NL80211_ATTR_PS_STATE, &attr, err, err_size) !=
	        NCFG_WIRE_OK || !ncfg_wire_attr_u32(&attr, &state, err, err_size)) {
		ncfg_error_set(err, err_size, "nl80211 did not say whether the radio saves power");
		return 0;
	}
	*on = state != NL80211_PS_DISABLED;
	return 1;
}

int ncfg_wds_set_power_save_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    uint32_t index, int on, uint32_t seq, char *err, size_t err_size)
{
	ncfg_genl_header_t header;
	ncfg_buf_t         attrs;
	int                ok;

	if (!family || index == 0u) {
		ncfg_error_set(err, err_size, "setting power saving needs nl80211 and an index");
		return 0;
	}
	header.cmd = NL80211_CMD_SET_POWER_SAVE;
	header.version = 0;
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_IFINDEX, index);
	ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_PS_STATE,
	    on ? NL80211_PS_ENABLED : NL80211_PS_DISABLED);
	ok = ncfg_genl_build_request(out, family->id, &header, NLM_F_ACK, seq, &attrs, err,
	    err_size);
	ncfg_buf_free(&attrs);
	return ok;
}
