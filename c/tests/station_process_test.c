/*
 * station_process_test.c -- netcfgd's own station as a backend (10.1091): its
 * configuration written and read back, a damaged one refused, and the program started,
 * heard from, and stopped with nothing left running. There is no radio here, so the
 * station says the kernel refused it and tries again; what it does with one is
 * `tests/live/hwsim.sh`'s.
 *
 * HOW IT STOPS: every wait is a count of 25 ms looks inside the station module, and the
 * program is stopped at the end of the run whatever came before; the directory is
 * mkdtemp's and removed.
 */
#include "ncfg/base.h"
#include "ncfg/station.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

/*
 * Whether `pid` is gone, as the station's stop means it: no such process, or
 * a zombie its parent has not reaped yet. `kill(pid, 0)` alone still succeeds
 * on a zombie, so this check failed now and then (1 in about 30 runs on the
 * NAS, 2026-12-24) while the stop had done its job; sys/process.c counts a
 * zombie as gone for the same reason.
 */
static int gone(pid_t pid)
{
	char   path[64];
	char   text[512];
	char  *at;
	FILE  *in;
	size_t got;

	if (kill(pid, 0) != 0) {
		return 1;
	}
	(void)snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
	in = fopen(path, "r");
	if (!in) {
		return 1;
	}
	got = fread(text, 1, sizeof(text) - 1, in);
	(void)fclose(in);
	text[got] = '\0';
	at = strrchr(text, ')');
	return at && at[1] == ' ' && (at[2] == 'Z' || at[2] == 'X' || at[2] == 'x');
}

static char run[] = "/tmp/ncfg-station.XXXXXX";

static void remove_run(void)
{
	static const char *const names[] = { "nosuch0.conf", "nosuch0.pid", "nosuch0.state", "nosuch0.log",
		"nosuch0.state.part", "bad0.conf" };
	char                     path[600];
	size_t                   at;

	for (at = 0; at < sizeof(names) / sizeof(names[0]); at++) {
		(void)snprintf(path, sizeof(path), "%s/station/%s", run, names[at]);
		(void)unlink(path);
	}
	(void)snprintf(path, sizeof(path), "%s/station", run);
	(void)rmdir(path);
	(void)rmdir(run);
}

int main(int argc, char **argv)
{
	static const char digest[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
	ncfg_station_set_t station;
	ncfg_station_set_t back;
	char              program[600];
	char              path[600];
	char              state[256] = "";
	char              err[NCFG_ERROR_MAX] = "";
	struct stat       about;
	pid_t             pid;
	int               looks;
	FILE             *out;

	(void)argc;
	if (!mkdtemp(run) || !realpath("netcfgd", program)) {
		printf("station_process_test: no scratch directory, or no ./netcfgd to start (run from c/)\n");
		return 1;
	}
	(void)argv;
	memset(&station, 0, sizeof(station));
	memcpy(station.interface, "nosuch0", 8);
	memcpy(station.networks[0].ssid, "Office Wi-Fi", 12);
	station.networks[0].ssid_length = 12;
	memset(station.networks[0].pmk, 0xa5, sizeof(station.networks[0].pmk));
	memcpy(station.networks[1].ssid, "Home", 4);
	station.networks[1].ssid_length = 4;
	memset(station.networks[1].pmk, 0x5a, sizeof(station.networks[1].pmk));
	memcpy(station.digests[0], digest, sizeof(digest));
	memcpy(station.digests[1], digest, sizeof(digest));
	station.digests[1][0] = 'f';
	station.count = 2;
	check(ncfg_station_write_config(run, &station, err, sizeof(err)), "a station's configuration is written");
	(void)snprintf(path, sizeof(path), "%s/station/nosuch0.conf", run);
	check(stat(path, &about) == 0 && (about.st_mode & 077) == 0, "  for root's eyes alone");
	check(ncfg_station_read_config(path, &back, err, sizeof(err)) && back.count == 2 &&
	        back.networks[0].ssid_length == 12 && memcmp(back.networks[0].ssid, "Office Wi-Fi", 12) == 0 &&
	        memcmp(back.networks[0].pmk, station.networks[0].pmk, sizeof(back.networks[0].pmk)) == 0 &&
	        back.networks[1].ssid_length == 4 && memcmp(back.networks[1].pmk, station.networks[1].pmk, 32) == 0 &&
	        strcmp(back.interface, "nosuch0") == 0 && strcmp(back.digests[0], digest) == 0 &&
	        back.digests[1][0] == 'f',
	    "  and read back as it was, both networks in their order");
	/* WPA3 (10.1099): a network of SAE's alone has no PMK, `-`, and its PT after the
	 * digest; one of both ways has the two. */
	station.networks[0].ways = NCFG_STATION_WAY_SAE;
	memset(station.networks[0].pt, 0x3c, sizeof(station.networks[0].pt));
	station.networks[1].ways = NCFG_STATION_WAY_SAE | NCFG_STATION_WAY_PSK;
	memset(station.networks[1].pt, 0xc3, sizeof(station.networks[1].pt));
	(void)snprintf(path, sizeof(path), "%s/station/nosuch0.conf", run);
	check(ncfg_station_write_config(run, &station, err, sizeof(err)) &&
	        ncfg_station_read_config(path, &back, err, sizeof(err)) && back.count == 2 &&
	        back.networks[0].ways == NCFG_STATION_WAY_SAE && back.networks[0].pt[63] == 0x3c &&
	        back.networks[0].pmk[0] == 0 &&
	        back.networks[1].ways == (NCFG_STATION_WAY_SAE | NCFG_STATION_WAY_PSK) &&
	        back.networks[1].pt[0] == 0xc3 && memcmp(back.networks[1].pmk, station.networks[1].pmk, 32) == 0,
	    "a WPA3 network's SAE key goes in it too, with or without a passphrase's beside it");
	/* And for hunting and pecking (10.1099's 3b): where the passphrase is, never what. */
	station.networks[0].secret_provider = NCFG_SECRET_PROVIDER_FILE;
	(void)snprintf(station.networks[0].secret_name, sizeof(station.networks[0].secret_name), "office wifi");
	(void)snprintf(station.secrets_dir, sizeof(station.secrets_dir), "/etc/netcfgd/secrets");
	check(ncfg_station_write_config(run, &station, err, sizeof(err)) &&
	        ncfg_station_read_config(path, &back, err, sizeof(err)) && back.count == 2 &&
	        strcmp(back.networks[0].secret_name, "office wifi") == 0 &&
	        back.networks[0].secret_provider == NCFG_SECRET_PROVIDER_FILE && !back.networks[1].secret_name[0] &&
	        strcmp(back.secrets_dir, "/etc/netcfgd/secrets") == 0,
	    "  and where its passphrase is kept, for hunting and pecking, by name and never by value");
	station.networks[0].secret_name[0] = '\0';
	station.secrets_dir[0] = '\0';
	/* OWE's (10.1102): no key at all, marked `owe`. */
	station.networks[1].ways = NCFG_STATION_WAY_OWE;
	check(ncfg_station_write_config(run, &station, err, sizeof(err)) &&
	        ncfg_station_read_config(path, &back, err, sizeof(err)) && back.count == 2 &&
	        back.networks[1].ways == NCFG_STATION_WAY_OWE,
	    "  and an open network encrypted by OWE, which needs no key");
	/* 802.1X's (10.1105): its settings on `eap` lines after it, each secret by where it is
	 * kept -- the password a reference, the CA a path, EAP-TLS's certificate and key stored. */
	{
		ncfg_station_eap_t *ttls = &station.networks[0].eap;
		ncfg_station_eap_t *tls = &station.networks[1].eap;
		char                text[4096] = "";
		FILE               *in;

		station.networks[0].ways = NCFG_STATION_WAY_EAP;
		ttls->method = NCFG_EAP_TYPE_TTLS;
		(void)snprintf(ttls->identity, sizeof(ttls->identity), "alice smith");
		(void)snprintf(ttls->anonymous_identity, sizeof(ttls->anonymous_identity), "anonymous@example.test");
		ttls->password_provider = NCFG_SECRET_PROVIDER_FILE;
		(void)snprintf(ttls->password_name, sizeof(ttls->password_name), "office-password");
		(void)snprintf(ttls->domain_suffix_match, sizeof(ttls->domain_suffix_match), "radius.example.test");
		ttls->ca.has = 1;
		(void)snprintf(ttls->ca.where, sizeof(ttls->ca.where), "/etc/ssl/office ca.pem");
		station.networks[1].ways = NCFG_STATION_WAY_EAP;
		tls->method = NCFG_EAP_TYPE_TLS;
		(void)snprintf(tls->identity, sizeof(tls->identity), "carol");
		tls->ca.has = 1;
		(void)snprintf(tls->ca.where, sizeof(tls->ca.where), "/etc/ssl/ca.pem");
		tls->client_cert.has = 1;
		tls->client_cert.stored = 1;
		tls->client_cert.provider = NCFG_SECRET_PROVIDER_FILE;
		(void)snprintf(tls->client_cert.where, sizeof(tls->client_cert.where), "carol-cert");
		tls->private_key.has = 1;
		tls->private_key.stored = 1;
		tls->private_key.provider = NCFG_SECRET_PROVIDER_PASS;
		(void)snprintf(tls->private_key.where, sizeof(tls->private_key.where), "wifi/carol-key");
		(void)snprintf(path, sizeof(path), "%s/station/nosuch0.conf", run);
		check(ncfg_station_write_config(run, &station, err, sizeof(err)) &&
		        ncfg_station_read_config(path, &back, err, sizeof(err)) && back.count == 2 &&
		        back.networks[0].ways == NCFG_STATION_WAY_EAP && back.networks[1].ways == NCFG_STATION_WAY_EAP,
		    "an 802.1X network goes in it too, two of them");
		check(back.networks[0].eap.method == NCFG_EAP_TYPE_TTLS &&
		        strcmp(back.networks[0].eap.identity, "alice smith") == 0 &&
		        strcmp(back.networks[0].eap.anonymous_identity, "anonymous@example.test") == 0 &&
		        back.networks[0].eap.password_provider == NCFG_SECRET_PROVIDER_FILE &&
		        strcmp(back.networks[0].eap.password_name, "office-password") == 0 &&
		        strcmp(back.networks[0].eap.domain_suffix_match, "radius.example.test") == 0 &&
		        back.networks[0].eap.ca.has && !back.networks[0].eap.ca.stored &&
		        strcmp(back.networks[0].eap.ca.where, "/etc/ssl/office ca.pem") == 0 &&
		        !back.networks[0].eap.client_cert.has && !back.networks[0].eap.private_key.has,
		    "  TTLS's read back as it was: identities, the password's place, the name, the CA's path");
		check(back.networks[1].eap.method == NCFG_EAP_TYPE_TLS && back.networks[1].eap.client_cert.stored &&
		        strcmp(back.networks[1].eap.client_cert.where, "carol-cert") == 0 &&
		        back.networks[1].eap.private_key.provider == NCFG_SECRET_PROVIDER_PASS &&
		        strcmp(back.networks[1].eap.private_key.where, "wifi/carol-key") == 0 &&
		        !back.networks[1].eap.password_name[0] && !back.networks[1].eap.anonymous_identity[0],
		    "  and EAP-TLS's, its certificate and key stored secrets, by name");
		in = fopen(path, "r");
		if (in) {
			(void)!fread(text, 1, sizeof(text) - 1u, in);
			(void)fclose(in);
		}
		check(strstr(text, " eap\neap method ttls\n") && !strstr(text, "office-password") &&
		        !strstr(text, "radius.example.test"),
		    "  every value in hex, the file saying of the password where and never what");
		(void)snprintf(path, sizeof(path), "%s/station/bad0.conf", run);
		out = fopen(path, "w");
		if (out) {
			(void)fprintf(out, "interface bad0\nnetwork 4142 - %s eap\neap method ttls\neap identity 61\n"
			    "eap password 0 70\n", digest);
			(void)fclose(out);
		}
		check(!ncfg_station_read_config(path, &back, err, sizeof(err)),
		    "  one with no CA to check the server by is no configuration");
		out = fopen(path, "w");
		if (out) {
			(void)fprintf(out, "interface bad0\nnetwork 4142 - %s\neap method ttls\n", digest);
			(void)fclose(out);
		}
		check(!ncfg_station_read_config(path, &back, err, sizeof(err)),
		    "  nor an `eap` line after a network of a passphrase");
		out = fopen(path, "w");
		if (out) {
			(void)fprintf(out, "interface bad0\nnetwork 4142 - %s eap\neap method pwd\neap identity 61\n"
			    "eap password 0 70\neap ca path 2f61\n", digest);
			(void)fclose(out);
		}
		check(!ncfg_station_read_config(path, &back, err, sizeof(err)), "  nor one of a method it does not do");
		out = fopen(path, "w");
		if (out) {
			(void)fprintf(out, "interface bad0\nnetwork 4142 - %s eap\neap method ttls\neap identity 61\n"
			    "eap password 0 70\neap ca path 2f61\n", digest);
			(void)fclose(out);
		}
		check(ncfg_station_read_config(path, &back, err, sizeof(err)) && back.networks[0].eap.ca.has &&
		        strcmp(back.networks[0].eap.ca.where, "/a") == 0,
		    "  and the least that is enough is read");
		memset(&station.networks[0].eap, 0, sizeof(station.networks[0].eap));
		memset(&station.networks[1].eap, 0, sizeof(station.networks[1].eap));
	}
	station.networks[0].ways = 0u;
	station.networks[1].ways = 0u;
	(void)snprintf(path, sizeof(path), "%s/station/bad0.conf", run);
	out = fopen(path, "w");
	if (out) {
		(void)fprintf(out, "interface bad0\nnetwork 4142 1234 %s\n", digest);
		(void)fclose(out);
	}
	check(!ncfg_station_read_config(path, &back, err, sizeof(err)) &&
	        strstr(err, "no station's configuration"),
	    "one with a key too short is no configuration");

	check(ncfg_station_running_pid(run, "nosuch0") == 0, "nothing runs before it is started");
	check(ncfg_station_start(run, "nosuch0", program, err, sizeof(err)), "the station starts");
	pid = ncfg_station_running_pid(run, "nosuch0");
	check(pid > 0, "  and is found by its pid file and its configuration");
	for (looks = 0; looks < 200 && !(ncfg_station_state(run, "nosuch0", state, sizeof(state)) &&
	                                    strncmp(state, "ended", 5) == 0); looks++) {
		struct timespec step = { 0, 25000000L };

		(void)nanosleep(&step, NULL);
	}
	check(strncmp(state, "ended broken", 12) == 0 || strncmp(state, "ended not-heard", 15) == 0,
	    "  says why it is not up, with no such radio");
	printf("    %s\n", state);
	check(ncfg_station_start(run, "nosuch0", program, err, sizeof(err)) &&
	        ncfg_station_running_pid(run, "nosuch0") == pid,
	    "  and stays one: starting it again starts no second");
	check(kill(pid, 0) == 0, "  and goes on trying");
	check(ncfg_station_stop(run, "nosuch0", err, sizeof(err)) && ncfg_station_running_pid(run, "nosuch0") == 0 &&
	        gone(pid),
	    "stopped, it is gone");
	check(ncfg_station_state(run, "nosuch0", state, sizeof(state)) && strcmp(state, "stopped") == 0,
	    "  having said so");
	check(ncfg_station_stop(run, "nosuch0", err, sizeof(err)), "and stopping none is done");
	if (ncfg_station_running_pid(run, "nosuch0") > 0) {
		(void)kill(ncfg_station_running_pid(run, "nosuch0"), SIGKILL);
	}
	remove_run();
	if (failures) {
		printf("station_process_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("station_process_test: all checks passed\n");
	return 0;
}
