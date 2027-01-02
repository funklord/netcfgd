/*
 * openconnect.c -- a workplace VPN's files, its start and stop, and the script that
 * reports what it negotiated. `holder.c` is the process that keeps it up.
 *
 * See `openconnect.h` for what runs, what is written where, and why there is a holder.
 */
#include "ncfg/openconnect.h"

#include "../backend_internal.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/log.h"
#include "ncfg/process.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define CONFIG_MAX        (16u * 1024u)
#define SCRIPT_MAX        (16u * 1024u)
#define PASSWORD_MAX      4096u
/* A stop logs off the server, which a dead network makes it wait for. */
#define START_PATIENCE_MS 3000
#define STOP_PATIENCE_MS  5000
#define STEP_MS           50

int ncfg_openconnect_path(const char *run, const char *iface, const char *suffix, char *out,
    size_t out_size, char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "openconnect", iface, suffix, err, err_size);
}

static void nap(int milliseconds)
{
	struct timespec step = { 0, (long)milliseconds * 1000000L };

	(void)nanosleep(&step, NULL);
}

/* ---- what it is started from ---------------------------------------------- */

static int plain(const char *value)
{
	const char *walk;

	for (walk = value; *walk; walk++) {
		if ((unsigned char)*walk < ' ' || *walk == 0x7f) {
			return 0;
		}
	}
	return 1;
}

/* ---- a person's sign-in ------------------------------------------------------- */

/* The session kept for IFACE: 1 with SERVER and COOKIE, 0 where there is none. */
static int session_of(const char *run, const char *iface, char *server, size_t server_size, char *cookie,
    size_t cookie_size)
{
	char   path[NCFG_OPENCONNECT_PATH_MAX];
	size_t length = 0;
	char  *text;
	char  *line;
	int    ok = 0;

	if (!ncfg_openconnect_path(run, iface, ".session", path, sizeof(path), NULL, 0)) {
		return 0;
	}
	text = ncfg_backend_read_file(path, &length, PASSWORD_MAX + NCFG_OPENCONNECT_PATH_MAX);
	line = text ? strchr(text, '\n') : NULL;
	if (line) {
		*line++ = '\0';
		ok = strlen(text) < server_size && strlen(line) < cookie_size;
		if (ok) {
			(void)snprintf(server, server_size, "%s", text);
			if (cookie) {
				(void)snprintf(cookie, cookie_size, "%s", line);
			}
		}
	}
	if (text) {
		explicit_bzero(text, length);
	}
	free(text);
	return ok;
}

/* The name of SERVER alone in OUT: no scheme, port or path. */
static int host_of(const char *server, char *out, size_t out_size)
{
	const char *from = strstr(server, "://") ? strstr(server, "://") + 3 : server;
	size_t      length = from[0] == '[' ? strcspn(from, "]") + 1u : strcspn(from, ":/?#");

	if (length == 0u || length >= out_size || memchr(from, '@', length)) {
		return 0;
	}
	memcpy(out, from, length);
	out[length] = '\0';
	return 1;
}

/* Whether ONE and OTHER are names in one domain: what follows their first labels, of two
 * labels at least, and no address, whose parts are no domains. */
static int beside_each_other(const char *one, const char *other)
{
	/* Below these, in a country's domain, names are sold to anybody: `.co.uk` is no more
	 * one owner's than `.com`. */
	static const char *const sold[] = { "co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go",
		"gob", "gouv", "ltd", "plc" };
	const char *of_one = strchr(one, '.');
	const char *of_other = strchr(other, '.');
	const char *rest = of_one ? strchr(of_one + 1, '.') : NULL;
	size_t      at;

	if (!rest || !of_other || strcasecmp(of_one, of_other) != 0 || strspn(one, "0123456789.") == strlen(one)) {
		return 0;
	}
	for (at = 0; strlen(rest) == 3u && at < sizeof(sold) / sizeof(sold[0]); at++) {
		if (strlen(sold[at]) == (size_t)(rest - of_one - 1) &&
		    strncasecmp(of_one + 1, sold[at], strlen(sold[at])) == 0) {
			return 0;
		}
	}
	return 1;
}

int ncfg_openconnect_session_put(const char *run, const char *iface, const ncfg_openconnect_config_t *config,
    const char *server, const char *cookie, char *err, size_t err_size)
{
	char  asked[256];
	char  given[256];
	char  path[NCFG_OPENCONNECT_PATH_MAX];
	char  dir[NCFG_OPENCONNECT_PATH_MAX];
	char *text;
	int   ok;

	if (!server || !cookie || !cookie[0] || !plain(server) || !plain(cookie) ||
	    strlen(cookie) >= PASSWORD_MAX || strlen(server) >= sizeof(given) || strncmp(server, "https://", 8u) != 0) {
		ncfg_error_set(err, err_size, "that is no sign-in to the VPN on %s: it takes the https address of "
		    "the server and the cookie openconnect ended with", iface);
		return 0;
	}
	if (!host_of(config->server, asked, sizeof(asked)) || !host_of(server, given, sizeof(given)) ||
	    (strcasecmp(asked, given) != 0 && !beside_each_other(asked, given))) {
		ncfg_error_set(err, err_size, "the sign-in to the VPN on %s is for %s, and its `server` is %s: a "
		    "workplace whose VPN is at another name than it hands out has to be written by that one",
		    iface, server, config->server);
		return 0;
	}
	text = malloc(strlen(server) + strlen(cookie) + 2u);
	if (!text) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	(void)sprintf(text, "%s\n%s", server, cookie);
	ok = ncfg_backend_join(dir, sizeof(dir), run, "openconnect", err, err_size) &&
	    ncfg_backend_make_dir(dir, 0755, err, err_size) &&
	    ncfg_openconnect_path(run, iface, ".session", path, sizeof(path), err, err_size) &&
	    ncfg_backend_write_file(path, text, strlen(text), 0600, err, err_size);
	explicit_bzero(text, strlen(text));
	free(text);
	return ok;
}

char *ncfg_openconnect_config_text(const char *run, const char *iface,
    const ncfg_openconnect_config_t *config, char *err, size_t err_size)
{
	struct {
		const char *option;
		const char *value;
	} options[9];
	char       script[NCFG_OPENCONNECT_PATH_MAX];
	char       server[256] = "";
	int        by_cookie;
	ncfg_buf_t buf;
	char      *out;
	size_t     at;
	size_t     count = 0;

	if (!iface || !config || !config->server || !config->server[0]) {
		ncfg_error_set(err, err_size, "a VPN was to be started with no server named");
		return NULL;
	}
	if (!ncfg_openconnect_path(run, iface, ".report", script, sizeof(script), err, err_size)) {
		return NULL;
	}
	by_cookie = session_of(run, iface, server, sizeof(server), NULL, PASSWORD_MAX) ||
	    ncfg_openconnect_by_person(config);
	options[count].option = "protocol";
	options[count++].value = config->protocol;
	options[count].option = "interface";
	options[count++].value = iface;
	options[count].option = "script";
	options[count++].value = script;
	options[count].option = "user";
	options[count++].value = by_cookie ? NULL : config->username;
	options[count].option = "authgroup";
	options[count++].value = by_cookie ? NULL : config->group;
	options[count].option = "servercert";
	options[count++].value = config->server_pin;
	options[count].option = "cafile";
	options[count++].value = config->ca_cert;
	options[count].option = "certificate";
	options[count++].value = config->client_cert;
	options[count].option = "sslkey";
	options[count++].value = config->private_key;

	ncfg_buf_init(&buf, CONFIG_MAX);
	/* `non-inter`: a question nobody is there to answer ends the try, and is said. */
	ncfg_buf_addf(&buf, "# Written by netcfgd for %s; rewritten on every start.\nnon-inter\n", iface);
	if (by_cookie) {
		ncfg_buf_add_text(&buf, "cookie-on-stdin\n");
	} else if (config->password) {
		ncfg_buf_add_text(&buf, "passwd-on-stdin\n");
	}
	for (at = 0; at < count; at++) {
		if (!options[at].value) {
			continue;
		}
		if (!plain(options[at].value)) {
			ncfg_error_set(err, err_size, "the VPN on %s has a control character in its `%s`, which "
			    "openconnect would read as another option", iface, options[at].option);
			ncfg_buf_free(&buf);
			return NULL;
		}
		ncfg_buf_addf(&buf, "%s=%s\n", options[at].option, options[at].value);
	}
	if (!plain(config->server)) {
		ncfg_error_set(err, err_size, "the VPN on %s has a control character in its server", iface);
		ncfg_buf_free(&buf);
		return NULL;
	}
	ncfg_buf_addf(&buf, "server=%s\n", server[0] ? server : config->server);
	out = ncfg_buf_failed(&buf) ? NULL : ncfg_buf_take(&buf, NULL);
	ncfg_buf_free(&buf);
	if (!out) {
		ncfg_error_set(err, err_size, "what the VPN on %s is started from could not be written out", iface);
	}
	return out;
}

char *ncfg_openconnect_report_script(const char *iface, const char *report, const char *state,
    char *err, size_t err_size)
{
	ncfg_buf_t buf;
	char      *out;

	if (!iface || !report || !state) {
		ncfg_error_set(err, err_size, "a VPN's report script was asked for with no report");
		return NULL;
	}
	ncfg_buf_init(&buf, SCRIPT_MAX);
	ncfg_buf_addf(&buf,
	    "#!/bin/sh\n"
	    "# Written by netcfgd for %s. Do not edit; it is rewritten on every start, and\n"
	    "# openconnect is the only thing that runs it. doc/interface-report.md is the format.\n"
	    "set -uf\n"
	    "\n"
	    "iface='%s'\n"
	    "target='%s'\n"
	    "state='%s'\n",
	    iface, iface, report, state);
	/* A dotted name, which netcfgd takes for a file being written (openvpn.c). */
	ncfg_buf_add_text(&buf,
	    "dir=$(dirname \"$target\")\n"
	    "tmp=\"$dir/.$(basename \"$target\")\"\n"
	    "mkdir -p \"$dir\" || exit 1\n"
	    "\n"
	    "case \"${reason:-}\" in\n"
	    "connect|reconnect) ;;\n"
	    "disconnect)\n"
	    "\t: > \"$tmp\" && mv \"$tmp\" \"$target\"\n"
	    "\texit 0\n"
	    "\t;;\n"
	    "*) exit 0 ;;\n"
	    "esac\n"
	    "\n"
	    "# The networks of one family the server names, NAME being what lists them.\n"
	    "networks()\n"
	    "{\n"
	    "\teval \"count=\\${$1:-0}\"\n"
	    "\tcase \"$count\" in ''|*[!0-9]*) count=0 ;; esac\n"
	    "\tat=0\n"
	    "\twhile [ \"$at\" -lt \"$count\" ]; do\n"
	    "\t\teval \"to=\\${$1_${at}_ADDR:-}\"\n"
	    "\t\teval \"length=\\${$1_${at}_MASKLEN:-}\"\n"
	    "\t\t[ -n \"$to\" ] && [ -n \"$length\" ] && printf '%s%s/%s\\n' \"$2\" \"$to\" \"$length\"\n"
	    "\t\tat=$((at + 1))\n"
	    "\tdone\n"
	    "}\n"
	    "\n"
	    "{\n"
	    "\tprintf '# %s, written by netcfgd from openconnect\\n' \"$iface\"\n");
	/* The addresses; the VPN server, which is reached outside the tunnel; then the networks
	 * the server names, or everything where it names none. An IPv6 default goes as its two
	 * halves, since a report's `default` with no gateway is IPv4's. */
	ncfg_buf_add_text(&buf,
	    "\t[ -n \"${INTERNAL_IP4_ADDRESS:-}\" ] && printf 'address=%s/32\\n' \"$INTERNAL_IP4_ADDRESS\"\n"
	    "\tif [ -n \"${INTERNAL_IP6_NETMASK:-}\" ]; then\n"
	    "\t\tprintf 'address=%s\\n' \"$INTERNAL_IP6_NETMASK\"\n"
	    "\telif [ -n \"${INTERNAL_IP6_ADDRESS:-}\" ]; then\n"
	    "\t\tprintf 'address=%s/128\\n' \"$INTERNAL_IP6_ADDRESS\"\n"
	    "\tfi\n"
	    "\t[ -n \"${VPNGATEWAY:-}\" ] && printf 'peer=%s\\n' \"$VPNGATEWAY\"\n"
	    "\tif [ -n \"${CISCO_SPLIT_INC:-}\" ]; then\n"
	    "\t\tnetworks CISCO_SPLIT_INC route=\n"
	    "\telif [ -n \"${INTERNAL_IP4_ADDRESS:-}\" ]; then\n"
	    "\t\tprintf 'route=default\\n'\n"
	    "\tfi\n"
	    "\tif [ -n \"${CISCO_IPV6_SPLIT_INC:-}\" ]; then\n"
	    "\t\tnetworks CISCO_IPV6_SPLIT_INC route=\n"
	    "\telif [ -n \"${INTERNAL_IP6_ADDRESS:-}${INTERNAL_IP6_NETMASK:-}\" ]; then\n"
	    "\t\tprintf 'route=::/1\\nroute=8000::/1\\n'\n"
	    "\tfi\n"
	    "\tnetworks CISCO_SPLIT_EXC '# the server would leave out of the tunnel: '\n"
	    "\tnetworks CISCO_IPV6_SPLIT_EXC '# the server would leave out of the tunnel: '\n");
	/* A name server of the VPN's is inside it, where the networks named may not say so. */
	ncfg_buf_add_text(&buf,
	    "\tfor server in ${INTERNAL_IP4_DNS:-}; do\n"
	    "\t\tprintf 'dns=%s\\n' \"$server\"\n"
	    "\t\t[ -n \"${CISCO_SPLIT_INC:-}\" ] && printf 'route=%s/32\\n' \"$server\"\n"
	    "\tdone\n"
	    "\tfor server in ${INTERNAL_IP6_DNS:-}; do\n"
	    "\t\tprintf 'dns=%s\\n' \"$server\"\n"
	    "\t\t[ -n \"${CISCO_IPV6_SPLIT_INC:-}\" ] && printf 'route=%s/128\\n' \"$server\"\n"
	    "\tdone\n"
	    "\tfor suffix in $(printf '%s' \"${CISCO_DEF_DOMAIN:-}\" | tr ',' ' '); do\n"
	    "\t\tprintf 'search=%s\\n' \"$suffix\"\n"
	    "\tdone\n"
	    "} > \"$tmp\" || exit 1\n"
	    "\n"
	    "# The tunnel's own packet size: a full one of the link's default would not fit.\n"
	    "size=${INTERNAL_IP4_MTU:-}\n"
	    "case \"$size\" in\n"
	    "''|*[!0-9]*) ;;\n"
	    "*)\n"
	    "\tif [ -w \"/sys/class/net/$iface/mtu\" ]; then\n"
	    "\t\techo \"$size\" > \"/sys/class/net/$iface/mtu\"\n"
	    "\telse\n"
	    "\t\tip link set dev \"$iface\" mtu \"$size\"\n"
	    "\tfi\n"
	    "\t;;\n"
	    "esac\n"
	    "mv \"$tmp\" \"$target\" && echo up > \"$state\"\n"
	    "exit 0\n");
	out = ncfg_buf_failed(&buf) ? NULL : ncfg_buf_take(&buf, NULL);
	ncfg_buf_free(&buf);
	if (!out) {
		ncfg_error_set(err, err_size, "the report script of the VPN on %s could not be written out", iface);
	}
	return out;
}

/* ---- what the observation asks --------------------------------------------- */

pid_t ncfg_openconnect_running_pid(const char *run, const char *iface)
{
	char  config[NCFG_OPENCONNECT_PATH_MAX];
	char  pid_file[NCFG_OPENCONNECT_PATH_MAX];
	pid_t pid;

	/* The configuration's path is the mark, an argument of the holder's alone: openconnect
	 * has it too, but as part of `--config=`. */
	if (!ncfg_openconnect_path(run, iface, ".conf", config, sizeof(config), NULL, 0) ||
	    !ncfg_openconnect_path(run, iface, ".pid", pid_file, sizeof(pid_file), NULL, 0)) {
		return 0;
	}
	pid = ncfg_process_pid_of(pid_file, config);
	return pid > 0 ? pid : ncfg_process_pid_by_marker(config);
}

int ncfg_openconnect_state(const char *run, const char *iface, char *out, size_t out_size)
{
	char   path[NCFG_OPENCONNECT_PATH_MAX];
	size_t length = 0;
	char  *text;

	if (!out || out_size == 0u ||
	    !ncfg_openconnect_path(run, iface, ".state", path, sizeof(path), NULL, 0)) {
		return 0;
	}
	text = ncfg_backend_read_file(path, &length, NCFG_OPENCONNECT_SAID_MAX + 64u);
	if (!text) {
		return 0;
	}
	text[strcspn(text, "\n")] = '\0';
	(void)snprintf(out, out_size, "%s", text);
	free(text);
	return out[0] != '\0';
}

int ncfg_openconnect_config_current(const char *run, const char *iface,
    const ncfg_openconnect_config_t *config)
{
	char   path[NCFG_OPENCONNECT_PATH_MAX];
	size_t length = 0;
	char  *started;
	char  *wanted;
	int    same = -1;

	if (!ncfg_openconnect_path(run, iface, ".conf", path, sizeof(path), NULL, 0)) {
		return -1;
	}
	started = ncfg_backend_read_file(path, &length, CONFIG_MAX);
	wanted = ncfg_openconnect_config_text(run, iface, config, NULL, 0);
	if (started && wanted) {
		same = strcmp(started, wanted) == 0;
	}
	free(started);
	free(wanted);
	return same;
}

int ncfg_openconnect_password_current(const char *run, const char *iface, const char *password)
{
	char   path[NCFG_OPENCONNECT_PATH_MAX];
	size_t length = 0;
	char  *given;
	int    same;

	/* A person's sign-in is not by the password, which then has nothing to differ from. */
	if (!password || session_of(run, iface, path, sizeof(path), NULL, PASSWORD_MAX) ||
	    !ncfg_openconnect_path(run, iface, ".auth", path, sizeof(path), NULL, 0)) {
		return -1;
	}
	given = ncfg_backend_read_file(path, &length, PASSWORD_MAX);
	if (!given) {
		return -1;
	}
	same = strcmp(given, password) == 0;
	explicit_bzero(given, length);
	free(given);
	return same;
}

/* ---- its start and stop ----------------------------------------------------- */

static void forget(const char *run, const char *iface)
{
	static const char *const suffixes[] = { ".auth", ".pid", ".state", ".conf" };
	char                     path[NCFG_OPENCONNECT_PATH_MAX];
	size_t                   at;

	for (at = 0; at < sizeof(suffixes) / sizeof(suffixes[0]); at++) {
		if (ncfg_openconnect_path(run, iface, suffixes[at], path, sizeof(path), NULL, 0)) {
			(void)unlink(path);
		}
	}
}

/* TEXT to IFACE's file with SUFFIX, whose path is left in PATH. */
static int put(const char *run, const char *iface, const char *suffix, const char *text, mode_t mode,
    char *path, char *err, size_t err_size)
{
	return ncfg_openconnect_path(run, iface, suffix, path, NCFG_OPENCONNECT_PATH_MAX, err, err_size) &&
	    ncfg_backend_write_file(path, text, strlen(text), mode, err, err_size);
}

static int write_files(const char *run, const char *iface, const ncfg_openconnect_config_t *config,
    const char *password, const char *report, char *config_path, char *err, size_t err_size)
{
	char  dir[NCFG_OPENCONNECT_PATH_MAX];
	char  path[NCFG_OPENCONNECT_PATH_MAX];
	char  state[NCFG_OPENCONNECT_PATH_MAX];
	char  cookie[PASSWORD_MAX];
	char *text = NULL;
	char *script = NULL;
	int   ok = 0;

	if (session_of(run, iface, path, sizeof(path), cookie, sizeof(cookie))) {
		password = cookie;
	}

	if (ncfg_backend_join(dir, sizeof(dir), run, "openconnect", err, err_size) &&
	    ncfg_backend_make_dir(dir, 0755, err, err_size) &&
	    ncfg_openconnect_path(run, iface, ".state", state, sizeof(state), err, err_size)) {
		text = ncfg_openconnect_config_text(run, iface, config, err, err_size);
		script = text ? ncfg_openconnect_report_script(iface, report, state, err, err_size) : NULL;
		ok = script && put(run, iface, ".report", script, 0755, path, err, err_size) &&
		    (!password || put(run, iface, ".auth", password, 0600, path, err, err_size)) &&
		    put(run, iface, ".conf", text, 0644, config_path, err, err_size);
	}
	explicit_bzero(cookie, sizeof(cookie));
	free(text);
	free(script);
	return ok;
}

int ncfg_openconnect_start(const char *run, const char *iface, const ncfg_openconnect_config_t *config,
    const char *password, const char *report, const char *self, const char *program, char *err,
    size_t err_size)
{
	char        config_path[NCFG_OPENCONNECT_PATH_MAX];
	char        pid_path[NCFG_OPENCONNECT_PATH_MAX];
	char        log[NCFG_OPENCONNECT_PATH_MAX];
	const char *argv[5];
	char       *found = NULL;
	int         exited_ok = 0;
	int         status = 0;
	int         waited;

	if (!iface || !config || !report) {
		ncfg_error_set(err, err_size, "a VPN was started without an interface, a server or a report");
		return 0;
	}
	if (ncfg_openconnect_running_pid(run, iface) > 0) {
		return 1;
	}
	if ((config->password != NULL) != (password != NULL) ||
	    (password && (strlen(password) >= PASSWORD_MAX || strpbrk(password, "\r\n")))) {
		ncfg_error_set(err, err_size, "the password of the VPN on %s could not be had, is over %u "
		    "bytes, or has a line break in it, so openconnect is not started", iface, PASSWORD_MAX);
		return 0;
	}
	if (!program) {
		found = ncfg_backend_find_program("openconnect");
		if (!found) {
			ncfg_error_set(err, err_size, "no openconnect found for %s: this VPN needs the "
			    "openconnect package", iface);
			return 0;
		}
		program = found;
	}
	forget(run, iface);
	(void)unlink(report);
	if (!write_files(run, iface, config, password, report, config_path, err, err_size) ||
	    !ncfg_openconnect_path(run, iface, ".pid", pid_path, sizeof(pid_path), err, err_size) ||
	    !ncfg_openconnect_path(run, iface, ".holder.log", log, sizeof(log), err, err_size)) {
		forget(run, iface);
		free(found);
		return 0;
	}
	argv[0] = NCFG_OPENCONNECT_PROGRAM_NAME;
	argv[1] = config_path;
	argv[2] = pid_path;
	argv[3] = program;
	argv[4] = NULL;
	if (!ncfg_backend_run(self ? self : "/proc/self/exe", argv, log, &exited_ok, &status, err, err_size)) {
		forget(run, iface);
		free(found);
		return 0;
	}
	free(found);
	for (waited = 0; exited_ok && waited < START_PATIENCE_MS; waited += STEP_MS) {
		if (ncfg_openconnect_running_pid(run, iface) > 0) {
			ncfg_log_emitf("openconnect", NCFG_LOG_INFO, "the VPN on %s is being signed in to, at %s by "
			    "%s", iface, config->server, config->protocol ? config->protocol : "anyconnect");
			return 1;
		}
		nap(STEP_MS);
	}
	forget(run, iface);
	ncfg_error_set(err, err_size, "what holds the VPN on %s would not start (status %d); what it said is "
	    "in %s", iface, status, log);
	return 0;
}

int ncfg_openconnect_stop(const char *run, const char *iface, const char *report, char *err,
    size_t err_size)
{
	char        config[NCFG_OPENCONNECT_PATH_MAX];
	const pid_t pid = ncfg_openconnect_running_pid(run, iface);
	int         waited;

	/* First, as openvpn's: a report says there are routes, and the tunnel goes either way. */
	if (report) {
		(void)unlink(report);
	}
	/* Signing out ends the session, so its cookie opens nothing after this. */
	if (ncfg_openconnect_path(run, iface, ".session", config, sizeof(config), NULL, 0)) {
		(void)unlink(config);
	}
	if (pid > 0) {
		char why[NCFG_ERROR_MAX] = "";

		if (!ncfg_openconnect_path(run, iface, ".conf", config, sizeof(config), err, err_size)) {
			return 0;
		}
		if (!ncfg_process_terminate(pid, why, sizeof(why))) {
			ncfg_error_set(err, err_size, "could not stop the VPN on %s (pid %ld): %s", iface, (long)pid,
			    why);
			return 0;
		}
		for (waited = 0; ncfg_process_still(pid, config); waited += STEP_MS) {
			if (waited >= STOP_PATIENCE_MS) {
				ncfg_error_set(err, err_size, "the VPN on %s (pid %ld) was told to stop and is still "
				    "there after %d ms, so its files are kept", iface, (long)pid, STOP_PATIENCE_MS);
				return 0;
			}
			nap(STEP_MS);
		}
		/* openconnect's last call of its script empties the report it finds. */
		if (report) {
			(void)unlink(report);
		}
		ncfg_log_emitf("openconnect", NCFG_LOG_INFO, "the VPN on %s is signed out of and stopped", iface);
	}
	forget(run, iface);
	return 1;
}
