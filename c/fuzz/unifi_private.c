/*
 * A UniFi controller's private API answers, read into rows
 * (`ncfg/unifi_private.h`, project.md 10.1115): `stat/device` and
 * `rest/networkconf` as whatever bytes a controller of any version sends.
 * The invariants are what "not given, never misread" promises: a refusal
 * leaves no row, no kind past its ceiling, every number either -1 or inside
 * the range its field allows, a band only for a radio word it stands for,
 * and every row freed by the observation's own release.
 *
 * Input: the devices answer, then a NUL and the networks answer; without a
 * NUL there are no networks.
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
	ncfg_observed_unifi_t seen;
	char                  err[256];
	size_t                at;
	int                   got;

	memset(&seen, 0, sizeof(seen));
	got = ncfg_unifi_private_parse((const char *)data, devices,
	    split ? (const char *)split + 1 : NULL, split ? length - devices - 1u : 0u, &seen, err,
	    sizeof(err));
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
	}
	ncfg_observed_unifi_release(&seen);
	return 0;
}
