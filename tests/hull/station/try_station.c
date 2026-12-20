/*
 * try_station.c -- netcfgd's own station on a radio, with no netcfgd round it.
 *
 *     try_station INTERFACE SSID PASSPHRASE SECONDS
 *
 * Holds one association (`ncfg/station.h`) and prints `up` when traffic passes and
 * `end KIND: WHY` when it is over. Ends by itself after SECONDS, by an alarm's end of a
 * pipe. The cryptography is `c/tests/libcrypto.h`'s, until netcfgd has some.
 */
#include "libcrypto.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/station.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

static int ends[2];

static void over(int signal_number)
{
	(void)signal_number;
	(void)!write(ends[1], "x", 1);
}

static int drawn(void *context, uint8_t *out, size_t length)
{
	(void)context;
	return getrandom(out, length, 0) == (ssize_t)length;
}

static void up(void *context, const uint8_t bssid[6])
{
	(void)context;
	printf("up %02x:%02x:%02x:%02x:%02x:%02x\n", bssid[0], bssid[1], bssid[2], bssid[3], bssid[4],
	    bssid[5]);
	(void)fflush(stdout);
}

int main(int argc, char **argv)
{
	static const char *const      names[] = { "stopped", "not-heard", "unfit", "turned-away", "no-keys",
		"lost", "broken" };
	static const ncfg_wpa_crypto_t crypto = { use_hmac, use_unwrap, use_pbkdf2, drawn, NULL };
	ncfg_station_t                 station;
	ncfg_station_end_t             end;
	char                           err[NCFG_ERROR_MAX] = "";

	if (argc != 5 || strlen(argv[2]) > sizeof(station.ssid) || !crypto_open() || pipe(ends) != 0) {
		(void)fprintf(stderr, "try_station: INTERFACE SSID PASSPHRASE SECONDS, and a libcrypto\n");
		return 2;
	}
	memset(&station, 0, sizeof(station));
	station.interface = argv[1];
	station.ssid_length = strlen(argv[2]);
	memcpy(station.ssid, argv[2], station.ssid_length);
	if (!ncfg_wpa_pmk(&crypto, argv[3], station.ssid, station.ssid_length, station.pmk, err, sizeof(err))) {
		(void)fprintf(stderr, "try_station: %s\n", err);
		return 2;
	}
	ncfg_log_accept_from_env();
	(void)signal(SIGALRM, over);
	(void)signal(SIGTERM, over);
	(void)alarm((unsigned)atoi(argv[4]));
	end = ncfg_station_hold(&station, &crypto, ends[0], up, NULL, err, sizeof(err));
	printf("end %s: %s\n", names[end], err);
	return end == NCFG_STATION_STOPPED ? 0 : 1;
}
