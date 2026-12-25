/*
 * A UniFi controller's private API answers, read into rows
 * (`ncfg/unifi_private.h`, project.md 10.1115): `stat/device`,
 * `rest/networkconf` and `rest/portconf` as whatever bytes a controller of
 * any version sends.
 * The invariants are what "not given, never misread" promises: a refusal
 * leaves no row, no kind past its ceiling, every number either -1 or inside
 * the range its field allows, a band only for a radio word it stands for,
 * a port's networks only with where they came from, a tagging word only
 * one of the three, and every row freed by the observation's own release.
 *
 * Input: the devices answer, then a NUL and the networks answer, then a NUL
 * and the port profiles' answer; without a NUL there is no answer after.
 */
#include "fuzz.h"

#include "ncfg/observed.h"
#include "ncfg/unifi_private.h"

#include <stdlib.h>
#include <string.h>

static void in_range(int64_t value, int64_t high)
{
	if (value < -1 || value > high) {
		abort(); /* a number its field does not allow */
	}
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	const unsigned char  *split = memchr(data, '\0', length);
	const size_t          devices = split ? (size_t)(split - data) : length;
	const unsigned char  *networks = split ? split + 1 : NULL;
	const unsigned char  *second = networks ? memchr(networks, '\0', length - devices - 1u)
	                                        : NULL;
	const size_t          networks_length = second ? (size_t)(second - networks)
	                                      : networks ? length - devices - 1u : 0u;
	const unsigned char  *profiles = second ? second + 1 : NULL;
	const size_t          profiles_length = profiles ? length - (size_t)(profiles - data) : 0u;
	ncfg_observed_unifi_t seen;
	char                  err[256];
	size_t                at;
	int                   got;

	memset(&seen, 0, sizeof(seen));
	got = ncfg_unifi_private_parse((const char *)data, devices, (const char *)networks,
	    networks_length, (const char *)profiles, profiles_length, &seen, err, sizeof(err));
	if (got == 0 && (seen.radio_count || seen.bssid_count || seen.port_count)) {
		abort(); /* rows from an answer it refused */
	}
	if (seen.radio_count > NCFG_UNIFI_PRIVATE_ROWS_MAX ||
	    seen.bssid_count > NCFG_UNIFI_PRIVATE_ROWS_MAX ||
	    seen.port_count > NCFG_UNIFI_PRIVATE_ROWS_MAX) {
		abort(); /* past the ceiling */
	}
	for (at = 0; at < seen.radio_count; at++) {
		in_range(seen.radios[at].channel, 1000);
		in_range(seen.radios[at].clients, 100000);
		in_range(seen.radios[at].utilisation, 100);
		if (seen.radios[at].band && !seen.radios[at].radio) {
			abort(); /* a band from no radio word */
		}
	}
	for (at = 0; at < seen.bssid_count; at++) {
		in_range(seen.bssids[at].channel, 1000);
		in_range(seen.bssids[at].clients, 100000);
	}
	for (at = 0; at < seen.port_count; at++) {
		in_range(seen.ports[at].port, 1000);
		in_range(seen.ports[at].link, 1);
		in_range(seen.ports[at].speed, 1000000);
		in_range(seen.ports[at].poe_capable, 1);
		if ((seen.ports[at].poe_mode || seen.ports[at].poe_watts) &&
		    seen.ports[at].poe_capable != 1) {
			abort(); /* PoE read for a port not said to have it */
		}
		if (!seen.ports[at].networks_from &&
		    (seen.ports[at].native || seen.ports[at].tagging || seen.ports[at].tagged_count ||
		        seen.ports[at].excluded_count)) {
			abort(); /* networks from neither an override nor a profile */
		}
		if (seen.ports[at].tagging && strcmp(seen.ports[at].tagging, "auto") != 0 &&
		    strcmp(seen.ports[at].tagging, "block_all") != 0 &&
		    strcmp(seen.ports[at].tagging, "custom") != 0) {
			abort(); /* a tagging word this does not know */
		}
	}
	ncfg_observed_unifi_release(&seen);
	return 0;
}
