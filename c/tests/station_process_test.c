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
	ncfg_station_t    station;
	ncfg_station_t    back;
	char              program[600];
	char              path[600];
	char              interface[32];
	char              read_digest[NCFG_STATION_DIGEST_HEX];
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
	memcpy(station.ssid, "Office Wi-Fi", 12);
	station.ssid_length = 12;
	memset(station.pmk, 0xa5, sizeof(station.pmk));
	check(ncfg_station_write_config(run, "nosuch0", &station, digest, err, sizeof(err)),
	    "a station's configuration is written");
	(void)snprintf(path, sizeof(path), "%s/station/nosuch0.conf", run);
	check(stat(path, &about) == 0 && (about.st_mode & 077) == 0, "  for root's eyes alone");
	check(ncfg_station_read_config(path, &back, interface, sizeof(interface), read_digest, err, sizeof(err)) &&
	        back.ssid_length == 12 && memcmp(back.ssid, station.ssid, 12) == 0 &&
	        memcmp(back.pmk, station.pmk, sizeof(back.pmk)) == 0 && strcmp(interface, "nosuch0") == 0 &&
	        strcmp(read_digest, digest) == 0,
	    "  and read back as it was");
	(void)snprintf(path, sizeof(path), "%s/station/bad0.conf", run);
	out = fopen(path, "w");
	if (out) {
		(void)fprintf(out, "interface bad0\nssid 4142\npmk 1234\nsecret %s\n", digest);
		(void)fclose(out);
	}
	check(!ncfg_station_read_config(path, &back, interface, sizeof(interface), read_digest, err, sizeof(err)) &&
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
	        kill(pid, 0) != 0,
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
