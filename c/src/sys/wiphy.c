/*
 * wiphy.c -- the request and the reply described in wiphy.h.
 *
 * The reply is the kernel's and read as hostile all the same, for `wire.c`'s
 * reason.
 */
#include "ncfg/wiphy.h"

#include "ncfg/wire.h"

#include <string.h>

#include <linux/netlink.h>
#include <linux/nl80211.h>

/* A split dump, of the radio of interface INDEX alone where it is not 0. */
static int dump(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index, uint32_t seq, char *err,
    size_t err_size)
{
	ncfg_genl_header_t header;
	ncfg_buf_t         attrs;
	int                ok;

	if (!family) {
		ncfg_error_set(err, err_size, "a radio dump needs nl80211 resolved");
		return 0;
	}
	header.cmd = NL80211_CMD_GET_WIPHY;
	header.version = 0;
	ncfg_buf_init(&attrs, 0);
	/* A flag: present and empty. */
	ncfg_wire_attr_put(&attrs, NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0u);
	if (index) {
		ncfg_wire_attr_put_u32(&attrs, NL80211_ATTR_IFINDEX, index);
	}
	ok = ncfg_genl_build_request(out, family->id, &header, NLM_F_DUMP, seq, &attrs, err,
	    err_size);
	ncfg_buf_free(&attrs);
	return ok;
}

int ncfg_wiphy_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    char *err, size_t err_size)
{
	return dump(out, family, 0u, seq, err, err_size);
}

int ncfg_wiphy_of_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index, uint32_t seq,
    char *err, size_t err_size)
{
	return dump(out, family, index, seq, err, err_size);
}

/* Whether a band's interface-type data has HE for an access point. -1 for
 * a malformed area. */
static int band_has_he_for_ap(const ncfg_wire_attr_t *data, unsigned char *widths, char *err,
    size_t err_size)
{
	ncfg_wire_attrs_t entries;
	ncfg_wire_attr_t  entry;
	ncfg_wire_step_t  step;

	ncfg_wire_attrs_start(&entries, data->value, data->length);
	while ((step = ncfg_wire_attrs_next(&entries, &entry, err, err_size)) == NCFG_WIRE_OK) {
		ncfg_wire_attrs_t inside;
		ncfg_wire_attr_t  types;
		ncfg_wire_attr_t  phy;
		ncfg_wire_attr_t  ap;
		ncfg_wire_attrs_t type_list;
		ncfg_wire_step_t  found;

		ncfg_wire_attrs_start(&inside, entry.value, entry.length);
		found = ncfg_wire_attrs_find(&inside, NL80211_BAND_IFTYPE_ATTR_IFTYPES, &types, err,
		    err_size);
		if (found == NCFG_WIRE_BAD) {
			return -1;
		}
		if (found != NCFG_WIRE_OK) {
			continue;
		}
		ncfg_wire_attrs_start(&type_list, types.value, types.length);
		found = ncfg_wire_attrs_find(&type_list, NL80211_IFTYPE_AP, &ap, err, err_size);
		if (found == NCFG_WIRE_BAD) {
			return -1;
		}
		if (found != NCFG_WIRE_OK) {
			continue;
		}
		found = ncfg_wire_attrs_find(&inside, NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY, &phy, err,
		    err_size);
		if (found == NCFG_WIRE_BAD) {
			return -1;
		}
		if (found == NCFG_WIRE_OK && phy.length > 0u) {
			*widths = phy.value[0];
			return 1;
		}
	}
	return step == NCFG_WIRE_BAD ? -1 : 0;
}

int ncfg_wiphy_parse(const void *payload, size_t length, ncfg_wiphy_t *out, char *err,
    size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attrs_t bands;
	ncfg_wire_attr_t  attr;
	ncfg_wire_attr_t  band;
	ncfg_wire_step_t  step;

	if (!out) {
		ncfg_error_set(err, err_size, "a radio needs somewhere to be written");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_WIPHY, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK || !ncfg_wire_attr_u32(&attr, &out->index, err, err_size)) {
		ncfg_error_set(err, err_size, "nl80211 described a radio without its index");
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_EXT_CAPA, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step == NCFG_WIRE_OK && attr.length <= sizeof(out->extended)) {
		memcpy(out->extended, attr.value, attr.length);
		out->extended_length = attr.length;
	}
	/* A nest of flags, each one's kind the mode it stands for. */
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_SUPPORTED_IFTYPES, &attr, err, err_size);
	if (step == NCFG_WIRE_OK) {
		ncfg_wire_attrs_t modes;
		ncfg_wire_attr_t  mode;

		out->has_modes = 1;
		ncfg_wire_attrs_start(&modes, attr.value, attr.length);
		while ((step = ncfg_wire_attrs_next(&modes, &mode, err, err_size)) == NCFG_WIRE_OK) {
			out->access_point |= mode.kind == NL80211_IFTYPE_AP;
		}
	}
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_WIPHY_BANDS, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK) {
		/* A part about something else: the split dump sends many. */
		return 1;
	}
	ncfg_wire_attrs_start(&bands, attr.value, attr.length);
	while ((step = ncfg_wire_attrs_next(&bands, &band, err, err_size)) == NCFG_WIRE_OK) {
		ncfg_wire_attrs_t inside;
		ncfg_wire_attr_t  capability;
		ncfg_wire_step_t  found;

		ncfg_wire_attrs_start(&inside, band.value, band.length);
		found = ncfg_wire_attrs_find(&inside, NL80211_BAND_ATTR_IFTYPE_DATA, &capability, err,
		    err_size);
		if (found == NCFG_WIRE_BAD) {
			return 0;
		}
		if (found == NCFG_WIRE_OK) {
			unsigned char widths = 0;
			int           he = band_has_he_for_ap(&capability, &widths, err, err_size);

			if (he < 0) {
				return 0;
			}
			if (he && band.kind == NL80211_BAND_2GHZ) {
				out->he_24 = 1;
			}
			if (he && band.kind == NL80211_BAND_5GHZ) {
				out->he_5 = 1;
			}
			/* Which widths, for the band with nothing but this to say it: bit
			 * 2 of the first octet is 40 and 80 MHz, bit 3 is 160. */
			if (he && band.kind == NL80211_BAND_6GHZ && (widths & 0x04u) != 0u) {
				out->he_6 = 1;
				out->he160_6 = (widths & 0x08u) != 0u;
			}
		}
		found = ncfg_wire_attrs_find(&inside, NL80211_BAND_ATTR_VHT_CAPA, &capability, err,
		    err_size);
		if (found == NCFG_WIRE_BAD) {
			return 0;
		}
		if (found == NCFG_WIRE_OK && band.kind == NL80211_BAND_5GHZ) {
			uint32_t bits = 0;

			if (!ncfg_wire_attr_u32(&capability, &bits, err, err_size)) {
				return 0;
			}
			out->vht_5 = 1;
			out->vht160_5 = (bits & 0x0000000cu) != 0u;
		}
		found = ncfg_wire_attrs_find(&inside, NL80211_BAND_ATTR_HT_CAPA, &capability, err,
		    err_size);
		if (found == NCFG_WIRE_BAD) {
			return 0;
		}
		if (found == NCFG_WIRE_OK) {
			uint16_t bits = 0;

			out->high_throughput = 1;
			if (!ncfg_wire_attr_u16(&capability, &bits, err, err_size)) {
				return 0;
			}
			if ((bits & 0x0002u) != 0u && band.kind == NL80211_BAND_2GHZ) {
				out->forty_mhz_24 = 1;
			}
			if ((bits & 0x0002u) != 0u && band.kind == NL80211_BAND_5GHZ) {
				out->forty_mhz_5 = 1;
			}
		}
	}
	return step != NCFG_WIRE_BAD;
}
