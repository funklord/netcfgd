/*
 * A body sent to a UniFi controller, written over what the controller
 * answered for the object (`ncfg_unifi_vlan_body`,
 * `ncfg_unifi_access_point_body`, project.md 10.1114): the controller's JSON
 * is whatever it sent, and the body built from it goes back to it as a PUT.
 * The invariants: a body said to be written is one JSON object; one refused,
 * where the controller's object was an object, is refused only for nesting
 * or bytes the writer cannot send back; and nothing is leaked on either
 * path.
 *
 * Input: one octet of choices -- bit 0 a network, else a WiFi network; bits
 * 1..2 the security (open, WPA2, WPA3, both); bit 3 whether the block names
 * fast roaming, bit 4 its value; bit 5 whether a passphrase is given; bit 6
 * whether `enabled` is named; bit 7 bands named -- then the controller's
 * object as it answered.
 */
#include "fuzz.h"

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/unifi.h"
#include "ncfg_json.h"

#include <stdlib.h>
#include <string.h>

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static char             two_four[] = "2.4";
	static char             five[] = "5";
	static char             staff[] = "staff";
	static char             office[] = "Office";
	char                    *bands[2];
	ncfg_buf_t               out;
	char                     err[256];
	char                    *current;
	unsigned                 choice;
	int                      wrote;

	if (length == 0u) {
		return 0;
	}
	choice = data[0];
	current = ncfg_fuzz_text(data + 1, length - 1u);
	if (!current) {
		return 0;
	}
	ncfg_buf_init(&out, NCFG_HTTP_BODY_MAX);
	if (choice & 1u) {
		ncfg_unifi_vlan_t vlan;

		memset(&vlan, 0, sizeof(vlan));
		vlan.name = staff;
		vlan.id = 10;
		vlan.enabled.has = (choice & 0x40u) != 0;
		vlan.enabled.value = (choice & 0x10u) != 0;
		wrote = ncfg_unifi_vlan_body(&vlan, current, &out, err, sizeof(err));
	} else {
		ncfg_unifi_access_point_t point;
		const unsigned            security = (choice >> 1) & 3u;

		memset(&point, 0, sizeof(point));
		point.name = office;
		point.security.kind = security == 0u ? NCFG_SECURITY_OPEN : NCFG_SECURITY_PSK;
		point.security.psk.proto = security == 1u ? NCFG_PSK_PROTO_WPA2 :
		                           security == 2u ? NCFG_PSK_PROTO_WPA3 : NCFG_PSK_PROTO_WPA2_WPA3;
		point.fast_roaming.has = (choice & 0x08u) != 0;
		point.fast_roaming.value = (choice & 0x10u) != 0;
		point.enabled.has = (choice & 0x40u) != 0;
		point.enabled.value = 1;
		if (choice & 0x80u) {
			bands[0] = two_four;
			bands[1] = five;
			point.bands = bands;
			point.band_count = 2u;
		}
		wrote = ncfg_unifi_access_point_body(&point, (choice & 0x40u) ? "net-1" : NULL,
		    (choice & 0x20u) ? "correct horse" : NULL, 11, 1, current, &out, err, sizeof(err));
	}
	if (wrote) {
		ncfg_json_doc_t *doc = ncfg_json_parse(out.data ? out.data : "", out.length, NULL, 0);

		if (!doc || ncfg_json_type(doc, ncfg_json_root(doc)) != NCFG_JSON_OBJECT) {
			abort(); /* a body said to be written that is not a JSON object */
		}
		ncfg_json_free(doc);
	} else {
		ncfg_json_doc_t *doc = ncfg_json_parse(current, strlen(current), NULL, 0);

		/* Refused, where the controller's object was one: only for what it
		 * holds that cannot be sent back as it is. Any other refusal is the
		 * body's own writing going wrong. */
		if (doc && ncfg_json_type(doc, ncfg_json_root(doc)) == NCFG_JSON_OBJECT &&
		    !strstr(err, "nesting deeper") && !strstr(err, "not UTF-8")) {
			abort();
		}
		ncfg_json_free(doc);
	}
	ncfg_buf_free(&out);
	free(current);
	return 0;
}
