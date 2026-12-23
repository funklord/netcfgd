/*
 * try_station.c -- netcfgd's own station on a radio, with no netcfgd round it.
 *
 *     try_station INTERFACE SSID PASSPHRASE SECONDS
 *
 * Holds one association (`ncfg/station.h`) and prints `up` when traffic passes and
 * `end KIND: WHY` when it is over. Ends by itself after SECONDS, by an alarm's end of a
 * pipe. The cryptography is the program's own, Mbed TLS's (`ncfg_wpa_crypto`).
 */

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/station.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int ends[2];

static void over(int signal_number)
{
	(void)signal_number;
	(void)!write(ends[1], "x", 1);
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
	const ncfg_wpa_crypto_t       *crypto = ncfg_wpa_crypto();
	ncfg_station_t                 station;
	ncfg_station_end_t             end;
	char                           err[NCFG_ERROR_MAX] = "";

	if ((argc != 5 && argc != 6) || strlen(argv[2]) > sizeof(station.ssid) || pipe(ends) != 0) {
		(void)fprintf(stderr, "try_station: INTERFACE SSID PASSPHRASE SECONDS [wpa2|wpa3|both|owe]\n");
		return 2;
	}
	memset(&station, 0, sizeof(station));
	station.interface = argv[1];
	station.ssid_length = strlen(argv[2]);
	memcpy(station.ssid, argv[2], station.ssid_length);
	/* The ways in (10.1099): a passphrase's PMK, SAE's PT by hash to element, or both,
	 * as the daemon makes them for the station's file. */
	station.ways = argc == 6 && strcmp(argv[5], "owe") == 0    ? NCFG_STATION_WAY_OWE
	             : argc == 6 && strcmp(argv[5], "wpa3") == 0 ? NCFG_STATION_WAY_SAE
	             : argc == 6 && strcmp(argv[5], "both") == 0 ? (NCFG_STATION_WAY_SAE | NCFG_STATION_WAY_PSK)
	                                                         : NCFG_STATION_WAY_PSK;
	if ((station.ways & NCFG_STATION_WAY_PSK) &&
	    !ncfg_wpa_pmk(crypto, argv[3], station.ssid, station.ssid_length, station.pmk, err, sizeof(err))) {
		(void)fprintf(stderr, "try_station: %s\n", err);
		return 2;
	}
	if ((station.ways & NCFG_STATION_WAY_SAE) &&
	    !ncfg_sae_pt(station.ssid, station.ssid_length, argv[3], strlen(argv[3]), station.pt)) {
		(void)fprintf(stderr, "try_station: no SAE key from that passphrase\n");
		return 2;
	}
	/* The passphrase as the daemon keeps it, a file of 0600 in a directory of 0700, and
	 * the station told where -- so hunting and pecking reads it as netcfgd's would. */
	if (station.ways & NCFG_STATION_WAY_SAE) {
		static char                   dir[] = "/tmp/try-station-XXXXXX";
		static ncfg_secret_resolver_t resolver;
		char                          file[64];
		FILE                         *out;

		if (!mkdtemp(dir)) {
			return 2;
		}
		(void)snprintf(file, sizeof(file), "%s/wifi", dir);
		(void)umask(077);
		out = fopen(file, "w");
		if (!out || fputs(argv[3], out) < 0 || fclose(out) != 0) {
			return 2;
		}
		resolver.secrets_dir = dir;
		station.secret_provider = NCFG_SECRET_PROVIDER_FILE;
		(void)snprintf(station.secret_name, sizeof(station.secret_name), "wifi");
		station.secrets = &resolver;
	}
	ncfg_log_accept_from_env();
	(void)signal(SIGALRM, over);
	(void)signal(SIGTERM, over);
	(void)alarm((unsigned)atoi(argv[4]));
	end = ncfg_station_hold(&station, crypto, ends[0], up, NULL, err, sizeof(err));
	printf("end %s: %s\n", names[end], err);
	return end == NCFG_STATION_STOPPED ? 0 : 1;
}
