/*
 * carrier.c -- what carrier.h says: the files of a carrier, its start and stop, and the
 * half of its program that is the same for each kind.
 */
#include "../backend_internal.h"

#include "ncfg/base.h"
#include "ncfg/carrier.h"
#include "ncfg/clat.h"
#include "ncfg/iptv.h"
#include "ncfg/ipv6_relay.h"
#include "ncfg/log.h"
#include "ncfg/mdns.h"
#include "ncfg/observed.h"
#include "ncfg/process.h"

#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PATIENCE_MS 3000
#define STEP_MS     25

static const ncfg_carrier_t carriers[] = {
	{ NCFG_BACKEND_MDNS, NCFG_MDNS_PROGRAM_NAME, "mdns_between", "mDNS" },
	{ NCFG_BACKEND_IPTV, NCFG_IPTV_PROGRAM_NAME, "iptv", "television" },
	{ NCFG_BACKEND_IPV6_RELAY, NCFG_IPV6_RELAY_PROGRAM_NAME, "ipv6_relay", "IPv6" },
	{ NCFG_BACKEND_CLAT, NCFG_CLAT_PROGRAM_NAME, "464xlat", "IPv4 over IPv6" },
};
#define CARRIERS (sizeof(carriers) / sizeof(carriers[0]))

const ncfg_carrier_t *ncfg_carrier_at(size_t at)
{
	return at < CARRIERS ? &carriers[at] : NULL;
}

const ncfg_carrier_t *ncfg_carrier_of(int backend)
{
	size_t at;

	for (at = 0; at < CARRIERS; at++) {
		if (carriers[at].backend == backend) {
			return &carriers[at];
		}
	}
	return NULL;
}

/* ---- its files ------------------------------------------------------------ */

int ncfg_carrier_config_path(const ncfg_carrier_t *carrier, const char *run, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, ncfg_backend_kind_name(carrier->backend), "between", ".conf",
	    err, err_size);
}

int ncfg_carrier_pid_path(const ncfg_carrier_t *carrier, const char *run, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, ncfg_backend_kind_name(carrier->backend), "between", ".pid",
	    err, err_size);
}

int ncfg_carrier_line(char *const *links, size_t count, char *out, size_t out_size)
{
	size_t used = 0;
	size_t at;

	if (!links || count < 2u || count > NCFG_CARRIER_LINKS_MAX || !out || out_size == 0u) {
		return 0;
	}
	for (at = 0; at < count; at++) {
		const size_t length = links[at] ? strlen(links[at]) : 0u;

		if (length == 0u || length >= IF_NAMESIZE || strpbrk(links[at], " \n") ||
		    used + length + 2u > out_size) {
			return 0;
		}
		if (used) {
			out[used++] = ' ';
		}
		memcpy(out + used, links[at], length);
		used += length;
	}
	out[used] = '\0';
	return 1;
}

/* The uplink's name before the others', which is how a carrier that has one is told it. */
static int uplink_first(char *uplink, char *const *lan, size_t count, char *out, size_t out_size)
{
	char *links[NCFG_CARRIER_LINKS_MAX];

	if (count == 0u || count >= NCFG_CARRIER_LINKS_MAX) {
		return 0;
	}
	links[0] = uplink;
	memcpy(&links[1], lan, count * sizeof(*lan));
	return ncfg_carrier_line(links, count + 1u, out, out_size);
}

/* The device made for 464XLAT, of which the compiler lets in one. */
static int clat_line(const ncfg_document_t *document, char *out, size_t out_size)
{
	size_t at;

	for (at = 0; at < document->device_count; at++) {
		const ncfg_device_t *device = &document->devices[at];

		if (device->kind.kind == NCFG_KIND_TUN && device->kind.tun.clat_uplink) {
			return uplink_first(device->kind.tun.clat_uplink, &device->name, 1u, out, out_size);
		}
	}
	return 0;
}

int ncfg_carrier_wanted(const ncfg_carrier_t *carrier, const ncfg_document_t *document, char *out,
    size_t out_size)
{
	const ncfg_globals_t *globals = document ? &document->globals : NULL;

	switch (document ? carrier->backend : -1) {
	case NCFG_BACKEND_CLAT:
		return clat_line(document, out, out_size);
	case NCFG_BACKEND_MDNS:
		return ncfg_carrier_line(globals->mdns_between, globals->mdns_between_count, out, out_size);
	case NCFG_BACKEND_IPTV:
		return globals->iptv && uplink_first(globals->iptv->uplink, globals->iptv->lan,
		    globals->iptv->lan_count, out, out_size);
	case NCFG_BACKEND_IPV6_RELAY:
		return globals->ipv6_relay && uplink_first(globals->ipv6_relay->uplink, globals->ipv6_relay->lan,
		    globals->ipv6_relay->lan_count, out, out_size);
	default:
		return 0;
	}
}

static int read_line(const char *path, char *out, size_t out_size)
{
	size_t length = 0;
	char  *text = ncfg_backend_read_file(path, &length, NCFG_CARRIER_LINE_MAX + 2u);
	int    ok = 0;

	if (text) {
		text[strcspn(text, "\n")] = '\0';
		ok = text[0] && strlen(text) < out_size;
		if (ok) {
			memcpy(out, text, strlen(text) + 1u);
		}
	}
	free(text);
	return ok;
}

int ncfg_carrier_recorded(const ncfg_carrier_t *carrier, const char *run, char *out, size_t out_size)
{
	char path[NCFG_CARRIER_PATH_MAX];

	return ncfg_carrier_config_path(carrier, run, path, sizeof(path), NULL, 0) &&
	    read_line(path, out, out_size);
}

/* ---- its start and stop --------------------------------------------------- */

static void nap(int milliseconds)
{
	struct timespec step = { 0, (long)milliseconds * 1000000L };

	(void)nanosleep(&step, NULL);
}

pid_t ncfg_carrier_running_pid(const ncfg_carrier_t *carrier, const char *run)
{
	char  config[NCFG_CARRIER_PATH_MAX];
	char  pid_file[NCFG_CARRIER_PATH_MAX];
	pid_t pid;

	/* The configuration is the marker: a path netcfgd chose, in its argv. */
	if (!ncfg_carrier_config_path(carrier, run, config, sizeof(config), NULL, 0) ||
	    !ncfg_carrier_pid_path(carrier, run, pid_file, sizeof(pid_file), NULL, 0)) {
		return 0;
	}
	/* Root's or the asker's until it has given root up, and after it the id it became,
	 * as dnsmasq's is asked for (dhcp_server.c): the pid file is root's own. Where that
	 * went with the run directory, by the configuration in its argv. */
	pid = ncfg_process_pid_of(pid_file, config);
	if (pid <= 0) {
		pid = ncfg_process_pid_of_as(pid_file, config, ncfg_privilege_unprivileged_id());
	}
	return pid > 0 ? pid : ncfg_process_pid_by_marker_as(config, ncfg_privilege_unprivileged_id());
}

int ncfg_carrier_start(const ncfg_carrier_t *carrier, const char *run, const char *line,
    const char *program, char *err, size_t err_size)
{
	const char *directory = ncfg_backend_kind_name(carrier->backend);
	char        dir[NCFG_CARRIER_PATH_MAX];
	char        config[NCFG_CARRIER_PATH_MAX];
	char        pid[NCFG_CARRIER_PATH_MAX];
	char        log[NCFG_CARRIER_PATH_MAX];
	char        text[NCFG_CARRIER_LINE_MAX + 2u];
	const char *argv[4];
	int         exited_ok = 0;
	int         status = 0;
	int         waited;

	if (ncfg_carrier_running_pid(carrier, run) > 0) {
		return 1;
	}
	(void)snprintf(text, sizeof(text), "%s\n", line);
	if (!ncfg_backend_join(dir, sizeof(dir), run, directory, err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size) ||
	    !ncfg_carrier_config_path(carrier, run, config, sizeof(config), err, err_size) ||
	    !ncfg_carrier_pid_path(carrier, run, pid, sizeof(pid), err, err_size) ||
	    !ncfg_backend_path(log, sizeof(log), run, directory, "between", ".log", err, err_size) ||
	    !ncfg_backend_write_file(config, text, strlen(text), 0644, err, err_size)) {
		return 0;
	}
	(void)unlink(pid);
	argv[0] = carrier->program;
	argv[1] = config;
	argv[2] = pid;
	argv[3] = NULL;
	if (!ncfg_backend_run(program ? program : "/proc/self/exe", argv, log, &exited_ok, &status, err,
	        err_size)) {
		return 0;
	}
	for (waited = 0; exited_ok && waited < PATIENCE_MS; waited += STEP_MS) {
		if (ncfg_carrier_running_pid(carrier, run) > 0) {
			ncfg_log_emitf(directory, NCFG_LOG_INFO, "carrying %s between %s", carrier->what, line);
			return 1;
		}
		nap(STEP_MS);
	}
	ncfg_error_set(err, err_size, "what carries %s between networks would not start (status %d); what "
	    "it said is in %s", carrier->what, status, log);
	return 0;
}

int ncfg_carrier_stop(const ncfg_carrier_t *carrier, const char *run, char *err, size_t err_size)
{
	char        config[NCFG_CARRIER_PATH_MAX];
	char        pid_file[NCFG_CARRIER_PATH_MAX];
	const pid_t pid = ncfg_carrier_running_pid(carrier, run);
	int         waited;

	if (pid <= 0) {
		return 1;
	}
	if (!ncfg_carrier_config_path(carrier, run, config, sizeof(config), err, err_size) ||
	    !ncfg_process_terminate(pid, err, err_size)) {
		return 0;
	}
	for (waited = 0; ncfg_process_still(pid, config); waited += STEP_MS) {
		if (waited >= PATIENCE_MS) {
			ncfg_error_set(err, err_size, "what carries %s is still running %d ms after SIGTERM",
			    carrier->what, PATIENCE_MS);
			return 0;
		}
		nap(STEP_MS);
	}
	if (ncfg_carrier_pid_path(carrier, run, pid_file, sizeof(pid_file), NULL, 0)) {
		(void)unlink(pid_file);
	}
	(void)unlink(config);
	return 1;
}

/* ---- the program ---------------------------------------------------------- */

static int stop_pipe[2] = { -1, -1 };

static void asked_to_stop(int signal_number)
{
	(void)signal_number;
	(void)!write(stop_pipe[1], "x", 1);
}

uint64_t ncfg_carrier_now_ms(void)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

int ncfg_carrier_main(int argc, char **argv,
    int (*prepare)(char names[][IF_NAMESIZE], size_t count, char *err, size_t err_size),
    int (*carry)(int stop))
{
	char             names[NCFG_CARRIER_LINKS_MAX][IF_NAMESIZE];
	size_t           count = 0;
	char             line[NCFG_CARRIER_LINE_MAX + 1u];
	char             text[32];
	char             err[NCFG_ERROR_MAX] = "";
	char            *rest = NULL;
	char            *name;
	struct sigaction stops;
	pid_t            child;
	int              length;

	if (argc != 3) {
		(void)fprintf(stderr, "%s: CONFIG PID, as netcfgd starts it\n", argc > 0 ? argv[0] : "netcfgd");
		return 2;
	}
	ncfg_log_accept_from_env();
	if (!read_line(argv[1], line, sizeof(line))) {
		ncfg_log_emitf("carrier", NCFG_LOG_ERROR, "%s not started: %s names no networks", argv[0], argv[1]);
		return 1;
	}
	for (name = strtok_r(line, " ", &rest); name && count < NCFG_CARRIER_LINKS_MAX;
	     name = strtok_r(NULL, " ", &rest)) {
		(void)snprintf(names[count++], sizeof(names[0]), "%s", name);
	}
	/* Detached, as every backend the daemon starts: the parent waits for nothing more. */
	child = fork();
	if (child != 0) {
		return child < 0;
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
	length = snprintf(text, sizeof(text), "%ld\n", (long)getpid());
	if (!prepare(names, count, err, sizeof(err)) ||
	    !ncfg_backend_write_file(argv[2], text, (size_t)length, 0644, err, sizeof(err)) ||
	    !ncfg_privilege_shed(NULL, err, sizeof(err))) {
		ncfg_log_emitf("carrier", NCFG_LOG_ERROR, "%s not started: %s", argv[0], err);
		(void)unlink(argv[2]);
		_exit(1);
	}
	_exit(carry(stop_pipe[0]));
}
