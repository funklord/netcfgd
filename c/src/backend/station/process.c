/*
 * process.c -- netcfgd's own station as a backend: its files, its start and stop, and
 * the program that holds the network (10.1091, `station.h`).
 *
 * WHY A PROCESS
 *   A network with a passphrase is held, not joined: its access point changes the group
 *   key and puts out whoever does not answer. A process per radio does that, as
 *   wpa_supplicant does, and the daemon's loop is left alone. The association belongs
 *   to its socket, so however the process ends the radio is in no network.
 *
 * WHAT IT IS GIVEN
 *   The key, PBKDF2 of the passphrase, which the daemon makes; never the passphrase.
 *   Beside it the passphrase's SHA-256, by which the observation tells that the
 *   passphrase was changed and the station has to start over with another key.
 */
#include "../backend_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/process.h"
#include "ncfg/station.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* How long a start waits for the pid file, and a stop for the process to go. */
#define STATION_PATIENCE_MS 3000
#define STATION_STEP_MS 25
/* A config is four short lines. */
#define STATION_CONFIG_MAX 1024u

static void nap(int milliseconds)
{
	struct timespec step = { 0, (long)milliseconds * 1000000L };

	(void)nanosleep(&step, NULL);
}

int ncfg_station_path(const char *run, const char *iface, const char *suffix, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "station", iface, suffix, err, err_size);
}

static void hex_of(const uint8_t *bytes, size_t length, char *out)
{
	static const char digits[] = "0123456789abcdef";
	size_t            at;

	for (at = 0; at < length; at++) {
		out[2u * at] = digits[bytes[at] >> 4];
		out[2u * at + 1u] = digits[bytes[at] & 15u];
	}
	out[2u * length] = '\0';
}

static int nibble(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* LENGTH bytes of hex, exactly; 0 for anything else. */
static int bytes_of(const char *hex, size_t hex_length, uint8_t *out, size_t length)
{
	size_t at;

	if (hex_length != 2u * length) {
		return 0;
	}
	for (at = 0; at < length; at++) {
		const int high = nibble(hex[2u * at]);
		const int low = nibble(hex[2u * at + 1u]);

		if (high < 0 || low < 0) {
			return 0;
		}
		out[at] = (uint8_t)(high * 16 + low);
	}
	return 1;
}

int ncfg_station_write_config(const char *run, const char *iface, const ncfg_station_t *station,
    const char *digest, char *err, size_t err_size)
{
	char dir[NCFG_STATION_PATH_MAX];
	char path[NCFG_STATION_PATH_MAX];
	char ssid[2u * 32u + 1u];
	char pmk[2u * NCFG_WPA_PMK_LEN + 1u];
	char text[STATION_CONFIG_MAX];
	int  length;
	int  ok;

	if (!iface || !station || station->ssid_length == 0u || station->ssid_length > 32u || !digest ||
	    strlen(digest) != NCFG_STATION_DIGEST_HEX - 1u) {
		ncfg_error_set(err, err_size, "a station's configuration was written without a network");
		return 0;
	}
	if (!ncfg_backend_join(dir, sizeof(dir), run, "station", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0700, err, err_size) ||
	    !ncfg_station_path(run, iface, ".conf", path, sizeof(path), err, err_size)) {
		return 0;
	}
	hex_of(station->ssid, station->ssid_length, ssid);
	hex_of(station->pmk, NCFG_WPA_PMK_LEN, pmk);
	length = snprintf(text, sizeof(text), "interface %s\nssid %s\npmk %s\nsecret %s\n", iface, ssid, pmk,
	    digest);
	ok = length > 0 && (size_t)length < sizeof(text) &&
	    ncfg_backend_write_file(path, text, (size_t)length, 0600, err, err_size);
	explicit_bzero(text, sizeof(text));
	explicit_bzero(pmk, sizeof(pmk));
	return ok;
}

int ncfg_station_read_config(const char *path, ncfg_station_t *station, char *interface_out,
    size_t interface_size, char *digest, char *err, size_t err_size)
{
	size_t length = 0;
	char  *text = ncfg_backend_read_file(path, &length, STATION_CONFIG_MAX);
	char  *line;
	char  *rest = NULL;
	int    seen = 0;

	if (!text) {
		ncfg_error_set(err, err_size, "cannot read %s: %s", path, strerror(errno));
		return 0;
	}
	memset(station, 0, sizeof(*station));
	for (line = strtok_r(text, "\n", &rest); line; line = strtok_r(NULL, "\n", &rest)) {
		char *value = strchr(line, ' ');

		if (!value) {
			continue;
		}
		*value++ = '\0';
		if (strcmp(line, "interface") == 0 && strlen(value) < interface_size && strlen(value) < IFNAMSIZ &&
		    value[0]) {
			memcpy(interface_out, value, strlen(value) + 1u);
			seen |= 1;
		} else if (strcmp(line, "ssid") == 0 && strlen(value) % 2u == 0u && strlen(value) <= 64u &&
		           strlen(value) > 0u && bytes_of(value, strlen(value), station->ssid, strlen(value) / 2u)) {
			station->ssid_length = strlen(value) / 2u;
			seen |= 2;
		} else if (strcmp(line, "pmk") == 0 && bytes_of(value, strlen(value), station->pmk, NCFG_WPA_PMK_LEN)) {
			seen |= 4;
		} else if (strcmp(line, "secret") == 0 && strlen(value) == NCFG_STATION_DIGEST_HEX - 1u) {
			memcpy(digest, value, NCFG_STATION_DIGEST_HEX);
			seen |= 8;
		}
	}
	explicit_bzero(text, length);
	free(text);
	if (seen != 15) {
		explicit_bzero(station, sizeof(*station));
		ncfg_error_set(err, err_size, "%s is no station's configuration", path);
		return 0;
	}
	return 1;
}

const ncfg_wifi_network_t *ncfg_station_network(const ncfg_document_t *desired)
{
	const ncfg_wifi_network_t *chosen = NULL;
	size_t                     at;

	for (at = 0; desired && at < desired->network_count; at++) {
		const ncfg_wifi_network_t *network = &desired->networks[at];

		/* WPA3 alone is SAE, which this station does not do yet (0348's third step). */
		if (!network->ssid.has || !network->autoconnect || network->security.kind != NCFG_SECURITY_PSK ||
		    network->security.psk.proto == NCFG_PSK_PROTO_WPA3 || !network->security.psk.passphrase.name) {
			continue;
		}
		if (!chosen || (network->metric.has && (!chosen->metric.has || network->metric.value < chosen->metric.value))) {
			chosen = network;
		}
	}
	return chosen;
}

pid_t ncfg_station_running_pid(const char *run, const char *iface)
{
	char config[NCFG_STATION_PATH_MAX];
	char pid_file[NCFG_STATION_PATH_MAX];

	/* The configuration is the marker: a path netcfgd chose, in the station's argv. */
	if (!ncfg_station_path(run, iface, ".conf", config, sizeof(config), NULL, 0) ||
	    !ncfg_station_path(run, iface, ".pid", pid_file, sizeof(pid_file), NULL, 0)) {
		return 0;
	}
	return ncfg_process_pid_of(pid_file, config);
}

int ncfg_station_start(const char *run, const char *iface, const char *program, char *err,
    size_t err_size)
{
	char        config[NCFG_STATION_PATH_MAX];
	char        pid[NCFG_STATION_PATH_MAX];
	char        state[NCFG_STATION_PATH_MAX];
	char        log[NCFG_STATION_PATH_MAX];
	const char *argv[5];
	int         exited_ok = 0;
	int         status = 0;
	int         waited;

	if (!ncfg_station_path(run, iface, ".conf", config, sizeof(config), err, err_size) ||
	    !ncfg_station_path(run, iface, ".pid", pid, sizeof(pid), err, err_size) ||
	    !ncfg_station_path(run, iface, ".state", state, sizeof(state), err, err_size) ||
	    !ncfg_station_path(run, iface, ".log", log, sizeof(log), err, err_size)) {
		return 0;
	}
	if (ncfg_station_running_pid(run, iface) > 0) {
		return 1;
	}
	(void)unlink(pid);
	argv[0] = NCFG_STATION_PROGRAM_NAME;
	argv[1] = config;
	argv[2] = pid;
	argv[3] = state;
	argv[4] = NULL;
	if (!ncfg_backend_run(program ? program : "/proc/self/exe", argv, log, &exited_ok, &status, err,
	        err_size)) {
		return 0;
	}
	if (!exited_ok) {
		ncfg_error_set(err, err_size, "netcfgd's station would not start on %s (it ended %d); what it "
		    "said is in %s", iface, status, log);
		return 0;
	}
	for (waited = 0; waited < STATION_PATIENCE_MS; waited += STATION_STEP_MS) {
		if (ncfg_station_running_pid(run, iface) > 0) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "netcfgd's station started on %s", iface);
			return 1;
		}
		nap(STATION_STEP_MS);
	}
	ncfg_error_set(err, err_size, "netcfgd's station on %s wrote no pid file within %d ms; what it "
	    "said is in %s", iface, STATION_PATIENCE_MS, log);
	return 0;
}

int ncfg_station_stop(const char *run, const char *iface, char *err, size_t err_size)
{
	char  config[NCFG_STATION_PATH_MAX];
	char  pid_file[NCFG_STATION_PATH_MAX];
	pid_t pid = ncfg_station_running_pid(run, iface);
	int   waited;

	if (pid <= 0) {
		return 1;
	}
	if (!ncfg_station_path(run, iface, ".conf", config, sizeof(config), err, err_size) ||
	    !ncfg_process_terminate(pid, err, err_size)) {
		return 0;
	}
	for (waited = 0; ncfg_process_still(pid, config); waited += STATION_STEP_MS) {
		if (waited >= STATION_PATIENCE_MS) {
			ncfg_error_set(err, err_size, "netcfgd's station on %s is still running %d ms after "
			    "SIGTERM; its pid file is left, so a start after this sees it", iface, STATION_PATIENCE_MS);
			return 0;
		}
		nap(STATION_STEP_MS);
	}
	if (ncfg_station_path(run, iface, ".pid", pid_file, sizeof(pid_file), NULL, 0)) {
		(void)unlink(pid_file);
	}
	ncfg_log_emitf("station", NCFG_LOG_INFO, "netcfgd's station on %s stopped", iface);
	return 1;
}

int ncfg_station_state(const char *run, const char *iface, char *out, size_t out_size)
{
	char   path[NCFG_STATION_PATH_MAX];
	size_t length = 0;
	char  *text;

	if (!out || out_size == 0u || !ncfg_station_path(run, iface, ".state", path, sizeof(path), NULL, 0) ||
	    !(text = ncfg_backend_read_file(path, &length, 512u))) {
		return 0;
	}
	text[strcspn(text, "\n")] = '\0';
	(void)snprintf(out, out_size, "%s", text);
	free(text);
	return out[0] != '\0';
}

/* ---- the program ---------------------------------------------------------- */

static int stop_pipe[2] = { -1, -1 };
static const char *state_file;

static void asked_to_stop(int signal_number)
{
	(void)signal_number;
	(void)!write(stop_pipe[1], "x", 1);
}

/* What it is doing, for the daemon to read: one line, replaced whole. */
static void say_state(const char *line)
{
	char   part[NCFG_STATION_PATH_MAX + 8u];
	int    fd;
	size_t length = strlen(line);

	if (snprintf(part, sizeof(part), "%s.part", state_file) >= (int)sizeof(part)) {
		return;
	}
	fd = open(part, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0) {
		return;
	}
	if (write(fd, line, length) == (ssize_t)length && write(fd, "\n", 1) == 1) {
		(void)close(fd);
		(void)rename(part, state_file);
		return;
	}
	(void)close(fd);
	(void)unlink(part);
}

static void up(void *context, const uint8_t bssid[6])
{
	char line[64];

	*(time_t *)context = time(NULL);
	(void)snprintf(line, sizeof(line), "up %02x:%02x:%02x:%02x:%02x:%02x", bssid[0], bssid[1], bssid[2],
	    bssid[3], bssid[4], bssid[5]);
	say_state(line);
	ncfg_log_emitf("station", NCFG_LOG_NOTE, "joined, by the access point %s", line + 3);
}

/* Waits SECONDS, or until it is asked to stop: 1 where it was asked. */
static int wait_or_stop(int seconds)
{
	struct pollfd one = { stop_pipe[0], POLLIN, 0 };

	return poll(&one, 1, seconds * 1000) > 0;
}

static int hold_until_stopped(const ncfg_station_t *station)
{
	static const char *const words[] = { "stopped", "not-heard", "unfit", "turned-away", "no-keys", "lost",
		"broken" };
	int                      pause = 2;

	for (;;) {
		char               err[NCFG_ERROR_MAX] = "";
		char               line[NCFG_ERROR_MAX + 32u];
		time_t             since = 0;
		ncfg_station_end_t end;
		int                wait;

		say_state("joining");
		end = ncfg_station_hold(station, ncfg_wpa_crypto(), stop_pipe[0], up, &since, err, sizeof(err));
		if (end == NCFG_STATION_STOPPED) {
			return 0;
		}
		(void)snprintf(line, sizeof(line), "ended %s: %s", words[end], err);
		say_state(line);
		/* **A network that was up a while is tried again at once; one that keeps failing
		 * is tried less often**, up to half a minute, and a refused key at once only
		 * once: another passphrase does not become right by asking again. */
		if (since && time(NULL) - since > 60) {
			pause = 2;
		}
		wait = end == NCFG_STATION_NO_KEYS ? 30 : end == NCFG_STATION_UNFIT ? 60 : pause;
		ncfg_log_emitf("station", end == NCFG_STATION_LOST || end == NCFG_STATION_NOT_HEARD ? NCFG_LOG_NOTE
		                                                                                     : NCFG_LOG_WARNING,
		    "%s; trying again in %d s", line + 6, wait);
		if (wait_or_stop(wait)) {
			return 0;
		}
		pause = pause * 2 > 30 ? 30 : pause * 2;
	}
}

int ncfg_station_main(int argc, char **argv)
{
	ncfg_station_t   station;
	char             interface[IFNAMSIZ];
	char             digest[NCFG_STATION_DIGEST_HEX];
	char             err[NCFG_ERROR_MAX] = "";
	char             line[32];
	struct sigaction stops;
	pid_t            child;
	int              fd;
	int              length;
	int              waited;

	if (argc != 4) {
		(void)fprintf(stderr, NCFG_STATION_PROGRAM_NAME ": CONFIG PID STATE, as netcfgd starts it\n");
		return 2;
	}
	ncfg_log_accept_from_env();
	if (!ncfg_station_read_config(argv[1], &station, interface, sizeof(interface), digest, err, sizeof(err))) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "not started: %s", err);
		return 1;
	}
	station.interface = interface;
	state_file = argv[3];
	/* Detached, as every backend the daemon starts: the parent waits for nothing more. */
	child = fork();
	if (child < 0) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "not started: fork: %s", strerror(errno));
		return 1;
	}
	if (child > 0) {
		for (waited = 0; waited < STATION_PATIENCE_MS; waited += STATION_STEP_MS) {
			if (access(argv[2], F_OK) == 0) {
				return 0;
			}
			if (waitpid(child, NULL, WNOHANG) == child) {
				return 1;
			}
			nap(STATION_STEP_MS);
		}
		return 1;
	}
	(void)setsid();
	if (pipe(stop_pipe) != 0) {
		_exit(1);
	}
	memset(&stops, 0, sizeof(stops));
	stops.sa_handler = asked_to_stop;
	(void)sigaction(SIGTERM, &stops, NULL);
	(void)sigaction(SIGINT, &stops, NULL);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	length = snprintf(line, sizeof(line), "%ld\n", (long)getpid());
	fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0 || length <= 0 || write(fd, line, (size_t)length) != length) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "not started: cannot write %s", argv[2]);
		_exit(1);
	}
	(void)close(fd);
	ncfg_log_emitf("station", NCFG_LOG_INFO, "holding %.*s on %s", (int)station.ssid_length,
	    (const char *)station.ssid, interface);
	(void)hold_until_stopped(&station);
	explicit_bzero(&station, sizeof(station));
	say_state("stopped");
	(void)unlink(argv[2]);
	ncfg_log_emitf("station", NCFG_LOG_INFO, "stopped on %s, as asked", interface);
	_exit(0);
}
