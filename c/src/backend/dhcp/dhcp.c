/*
 * dhcp.c -- which DHCP client to run, what to run it with, and whose the one
 * already running is.
 *
 * `dhcp.h` carries the reasoning: why netcfgd does not speak DHCP, where each
 * client keeps the mark that says it is netcfgd's, and why adoption is the
 * ordinary case rather than the exceptional one. What is here is the paths,
 * the two argument vectors, the ownership question and the two verbs around
 * them.
 */
#include "ncfg/dhcp.h"

#include "ncfg/state.h"

#include "../backend_internal.h"
#include "ncfg/apply.h"
#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/process.h"

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/*
 * A client's vocabulary for a start that failed.
 *
 * Both clients announce the reason and then say very little else, so unlike
 * radvd's the tail is usually right too -- but dhcpcd's `-b` returns the
 * moment it has forked, so what is in the log at that point is the parse and
 * nothing after it. Matched case-insensitively, one line at a time.
 */
static const char *const DHCP_MARKERS[] = { "error", "cannot", "could not", "failed", "no such",
	"unknown option", "invalid", "not permitted", "usage:" };

/* How long a confirm waits between looks. Short enough that a stop that
 * worked returns promptly, long enough not to be a spin. */
#define CONFIRM_STEP_MILLISECONDS 100

/* ------------------------------------------------------------------------ *
 * The machine
 * ------------------------------------------------------------------------ */

void ncfg_dhcp_machine(ncfg_dhcp_machine_t *out)
{
	if (!out) {
		return;
	}
	const char *set;

	memset(out, 0, sizeof(*out));
	/* The three programs stay NULL: "find the conventional name" is what a
	 * daemon means, and a path is what a test passes. */
	out->hook = NCFG_DHCP_HOOK_DEFAULT;
	out->dhcpcd_run_dir = NCFG_DHCPCD_RUN_DIR_DEFAULT;
	out->dhcpcd_config = NCFG_DHCPCD_CONFIG_DEFAULT;
	/* An empty value is the variable not being set, which is
	 * `ncfg_supplicant_ctrl_dir`'s rule: a hook of "" would be handed to
	 * dhcpcd's `-c` and a run directory of "" would make every control
	 * socket relative to the working directory. */
	set = getenv(NCFG_DHCPCD_HOOK_ENV);
	if (set && set[0] != '\0') {
		out->hook = set;
	}
	set = getenv(NCFG_DHCPCD_RUN_DIR_ENV);
	if (set && set[0] != '\0') {
		out->dhcpcd_run_dir = set;
	}
}

/* ------------------------------------------------------------------------ *
 * The paths
 * ------------------------------------------------------------------------ */

int ncfg_dhcp_client_dir(const char *run, const char *program, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_join(out, out_size, run, program, err, err_size);
}

int ncfg_dhcp_pid_path(const char *run, const char *program, const char *iface, char *out,
    size_t out_size, char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, program, iface, ".pid", err, err_size);
}

int ncfg_dhcp_script_path(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "udhcpc", iface, ".script", err, err_size);
}

int ncfg_dhcp_address_path(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "udhcpc", iface, ".address", err, err_size);
}

/* `-<family>.conf` and `-<family>.log`, which is dhcpcd's own naming: a client
 * started with `-4` writes `<iface>-4.pid`, and everything netcfgd names
 * beside it carries the family for the same reason (0070). */
static int with_family(const char *family, const char *extension, char *out, size_t out_size)
{
	int written;

	if (!family || (strcmp(family, NCFG_DHCP_FAMILY_V4) != 0 &&
	    strcmp(family, NCFG_DHCP_FAMILY_V6) != 0)) {
		return 0;
	}
	written = snprintf(out, out_size, "-%s%s", family, extension);
	return written > 0 && (size_t)written < out_size;
}

int ncfg_dhcp_config_path(const char *run, const char *iface, const char *family, char *out,
    size_t out_size, char *err, size_t err_size)
{
	char suffix[16];

	if (!with_family(family, ".conf", suffix, sizeof(suffix))) {
		if (out && out_size > 0u) {
			out[0] = '\0';
		}
		ncfg_error_set(err, err_size,
		    "a dhcp client's configuration was asked for in the family `%s`, and dhcpcd "
		    "knows `4` and `6`", family ? family : "");
		return 0;
	}
	return ncfg_backend_path(out, out_size, run, "dhcpcd", iface, suffix, err, err_size);
}

int ncfg_dhcp_metric_path(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "dhcpcd", iface, ".metric", err, err_size);
}

int ncfg_dhcp_log_path(const char *run, const char *iface, const char *family, char *out,
    size_t out_size, char *err, size_t err_size)
{
	char suffix[16];

	if (!with_family(family, ".log", suffix, sizeof(suffix))) {
		if (out && out_size > 0u) {
			out[0] = '\0';
		}
		ncfg_error_set(err, err_size,
		    "a dhcp client's log was asked for in the family `%s`, and dhcpcd knows `4` "
		    "and `6`", family ? family : "");
		return 0;
	}
	return ncfg_backend_path(out, out_size, run, "dhcp", iface, suffix, err, err_size);
}

/* `state.h`'s, now that a tunnel's `--route-up` writes the same file for the
 * same reader. Kept as a name here because this module's callers ask it as a
 * DHCP question, and because the reader -- `ncfg_state_read_reports` -- and
 * every writer must compose one path rather than two. */
int ncfg_dhcp_report_path(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_state_report_path(run, iface, out, out_size, err, err_size);
}

/* ------------------------------------------------------------------------ *
 * The argument vectors
 * ------------------------------------------------------------------------ */

/* Append one, refusing to overrun rather than truncating: a command line that
 * lost its last argument is a different command. */
static int push(ncfg_dhcp_args_t *args, const char *one)
{
	if (!one || args->count + 2u > NCFG_DHCP_ARGV_MAX) {
		return 0;
	}
	args->argv[args->count++] = one;
	args->argv[args->count] = NULL;
	return 1;
}

static int too_long(const char *program, char *err, size_t err_size)
{
	ncfg_error_set(err, err_size, "the command line for %s is longer than this build will build",
	    program ? program : "a dhcp client");
	return 0;
}

int ncfg_dhcp_prefix_request(const ncfg_pd_request_t *request, char *out, size_t out_size)
{
	int written;

	if (!out || out_size == 0u) {
		return 0;
	}
	out[0] = '\0';
	if (!request) {
		return 0;
	}
	/*
	 * `-P 0` asks for a prefix of whatever length the server offers, which is
	 * what an absent length means. A hint is a prefix the client would like,
	 * and odhcp6c takes the pair as `<hint>/<length>`.
	 */
	if (request->hint) {
		written = snprintf(out, out_size, "%s/%lld", request->hint,
		    request->length.has ? (long long)request->length.value : 0LL);
	} else {
		written = snprintf(out, out_size, "%lld",
		    request->length.has ? (long long)request->length.value : 0LL);
	}
	if (written < 0 || (size_t)written >= out_size) {
		out[0] = '\0';
		return 0;
	}
	return 1;
}

const char *ncfg_dhcp6_client(int delegating, int has_odhcp6c, const char *iface, char *err,
    size_t err_size)
{
	if (has_odhcp6c) {
		return "odhcp6c";
	}
	if (!delegating) {
		return "dhcpcd";
	}
	ncfg_error_set(err, err_size,
	    "`%s` asks for a delegated prefix and only dhcpcd is installed. dhcpcd never "
	    "reports the prefix itself to a script -- it reports the addresses it derived "
	    "from one, and netcfgd does that deriving -- so the lease would arrive and "
	    "nothing would come of it. Install odhcp6c, or drop the delegation from this "
	    "interface. See doc/decision/0050", iface ? iface : "this interface");
	return NULL;
}

int ncfg_dhcp_odhcp6c_args(const char *program, const char *iface, const char *script,
    const char *pid_path, const char *request, ncfg_dhcp_args_t *out, char *err,
    size_t err_size)
{
	if (!out) {
		ncfg_error_set(err, err_size, "a command line was asked for with nowhere to put it");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->argv[0] = NULL;
	if (!program || !iface || !script || !pid_path) {
		ncfg_error_set(err, err_size,
		    "odhcp6c was asked for without a program, an interface, a script or a pid "
		    "file");
		return 0;
	}
	if (!push(out, program) || !push(out, "-d") ||
	    /* Where it will write its pid, which is the only handle there is:
	     * odhcp6c has no control socket and no `-k`, so a client netcfgd
	     * cannot find is a client netcfgd cannot stop. It writes the file only
	     * when it daemonises and removes it on the way out, both read out of
	     * its `odhcp6c.c`. Decision 0071. */
	    !push(out, "-p") || !push(out, pid_path)) {
		return too_long(program, err, err_size);
	}
	/*
	 * **Only where the document asked for one.** The Rust records what an
	 * unconditional `-P` cost: every `config = "dhcp6"` solicited a delegation
	 * nobody had written down, and an ISP handed one out that nothing would
	 * ever use.
	 */
	if (request && request[0]) {
		if (!push(out, "-P") || !push(out, request)) {
			return too_long(program, err, err_size);
		}
	}
	/* The script as an argument, which is the shape this wants: no global hook
	 * directory to share with other clients. */
	if (!push(out, "-s") || !push(out, script) || !push(out, iface)) {
		return too_long(program, err, err_size);
	}
	return 1;
}

int ncfg_dhcp_udhcpc_args(const char *program, const char *applet, const char *iface,
    const char *script, const char *pid_path, ncfg_dhcp_args_t *out, char *err, size_t err_size)
{
	if (!out) {
		ncfg_error_set(err, err_size, "a command line was asked for with nowhere to put it");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->argv[0] = NULL;
	if (!program || !iface || !script || !pid_path) {
		ncfg_error_set(err, err_size,
		    "udhcpc was asked for without a program, an interface, a script or a pid file");
		return 0;
	}
	if (!push(out, program)) {
		return too_long(program, err, err_size);
	}
	/* busybox is one binary with the applet named first. Debian ships no
	 * `udhcpc` symlink beside it, so a machine that has the client at all
	 * often cannot be found by that name -- which made the fallback
	 * unreachable exactly where it was most likely to be wanted. */
	if (applet && !push(out, applet)) {
		return too_long(program, err, err_size);
	}
	if (!push(out, "-b") || !push(out, "-i") || !push(out, iface) || !push(out, "-s") ||
	    !push(out, script) || !push(out, "-p") || !push(out, pid_path) ||
	    /* Release the lease on the way out, which is also what makes the
	     * script run `deconfig` on a `SIGTERM`. Without it a stopped client
	     * leaves its address on the interface -- measured -- where `dhcpcd -k`
	     * takes it away, and two clients that disagree about what stopping
	     * means is two behaviours for one `backend.stop`. */
	    !push(out, "-R") ||
	    /* **udhcpc does not request option 119 unless it is asked to**: its
	     * default list is 1, 3, 6, 12, 15, 28, 42, so a server that honours the
	     * request list never sends a search list at all. See `dhcp.h`. */
	    !push(out, "-O") || !push(out, "search") ||
	    /* Where the network's captive portal API is (RFC 8910, 10.1168), by its
	     * number: busybox has no name for it. */
	    !push(out, "-O") || !push(out, "114") || !push(out, "-O") || !push(out, "43")) {
		return too_long(program, err, err_size);
	}
	return 1;
}

int ncfg_dhcp_dhcpcd_args(const char *program, const char *family, const char *iface,
    const ncfg_optint_t *metric, const char *hook, const char *config, ncfg_dhcp_args_t *out,
    char *err, size_t err_size)
{
	char family_flag[4];

	if (!out) {
		ncfg_error_set(err, err_size, "a command line was asked for with nowhere to put it");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->argv[0] = NULL;
	if (!program || !iface || !hook || !config) {
		ncfg_error_set(err, err_size,
		    "dhcpcd was asked for without a program, an interface, a hook or a config");
		return 0;
	}
	if (!family || (strcmp(family, NCFG_DHCP_FAMILY_V4) != 0 &&
	    strcmp(family, NCFG_DHCP_FAMILY_V6) != 0)) {
		ncfg_error_set(err, err_size,
		    "dhcpcd was asked to run in the family `%s`, and it knows `4` and `6`; one "
		    "family at a time is netcfgd's decision rather than dhcpcd's, because a "
		    "client left to itself does DHCPv4, DHCPv6 and SLAAC on one interface",
		    family ? family : "");
		return 0;
	}
	(void)snprintf(family_flag, sizeof(family_flag), "-%s", family);
	/* The flag is formatted into the caller's struct, beside the metric, so
	 * `argv` does not point at a local that has gone. */
	if (strlen(family_flag) + 1u > sizeof(out->metric)) {
		return too_long(program, err, err_size);
	}

	/* `-c` and `-f` before the interface, because dhcpcd parses options first
	 * -- and `-f` is netcfgd's only handle on this client after a restart
	 * (0143). */
	if (!push(out, program) || !push(out, "-c") || !push(out, hook) || !push(out, "-f") ||
	    !push(out, config) || !push(out, "-b")) {
		return too_long(program, err, err_size);
	}
	memcpy(out->metric, family_flag, strlen(family_flag) + 1u);
	if (!push(out, out->metric)) {
		return too_long(program, err, err_size);
	}
	/* **What netcfgd reads out of a lease is asked for here**, beside whatever
	 * the operator's dhcpcd.conf asks for. A server sends only what it is asked
	 * for, and dhcpcd with no configuration asks for no nameserver: a package
	 * run that configured netcfgd before dhcpcd-base took a lease without one
	 * and kept it, on a machine told to use the lease's (10.966). */
	if (!push(out, "-o") || !push(out, strcmp(family, NCFG_DHCP_FAMILY_V4) == 0 ?
	    NCFG_DHCPCD_OPTIONS_V4 : NCFG_DHCPCD_OPTIONS_V6)) {
		return too_long(program, err, err_size);
	}
	/*
	 * **The hardware address is who this client says it is** (10.995): an
	 * empty `-I` is dhcpcd's `01:<mac>`, the identifier NetworkManager sends
	 * and the address a server keys dhclient's lease on. A DUID -- Debian's
	 * dhcpcd.conf says `duid` -- met the server as a client it had never
	 * seen, and a takeover from either was offered another address. dhcpcd
	 * applies its command line after its file and `-I` clears the DUID, so
	 * this wins over the file's `duid` and `clientid` alike. DHCPv6 keeps
	 * its DUID, which that protocol requires.
	 */
	if (strcmp(family, NCFG_DHCP_FAMILY_V4) == 0 && (!push(out, "-I") || !push(out, ""))) {
		return too_long(program, err, err_size);
	}
	if (metric && metric->has) {
		size_t at = strlen(out->metric) + 1u;
		int    written;

		/* **The metric matters as much as the address on a machine with two
		 * uplinks**: the lease's default route has to lose to the wired one or
		 * win over the wifi, and the client is what installs it. busybox
		 * udhcpc has no metric option -- its script does the routing -- so
		 * this is the one thing the two clients cannot do the same way. */
		written = snprintf(out->metric + at, sizeof(out->metric) - at, "%lld",
		    (long long)metric->value);
		if (written <= 0 || (size_t)written >= sizeof(out->metric) - at) {
			return too_long(program, err, err_size);
		}
		if (!push(out, "-m") || !push(out, out->metric + at)) {
			return too_long(program, err, err_size);
		}
	}
	if (!push(out, iface)) {
		return too_long(program, err, err_size);
	}
	return 1;
}

int ncfg_dhcp_dhcpcd_stop_args(const char *program, const char *family, const char *iface,
    ncfg_dhcp_args_t *out, char *err, size_t err_size)
{
	if (!out) {
		ncfg_error_set(err, err_size, "a command line was asked for with nowhere to put it");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->argv[0] = NULL;
	if (!program || !iface) {
		ncfg_error_set(err, err_size, "dhcpcd was asked to stop without a program or an "
		                  "interface");
		return 0;
	}
	if (!family || (strcmp(family, NCFG_DHCP_FAMILY_V4) != 0 &&
	    strcmp(family, NCFG_DHCP_FAMILY_V6) != 0)) {
		ncfg_error_set(err, err_size,
		    "dhcpcd was asked to stop in the family `%s`, and it knows `4` and `6`; the "
		    "family is not optional here, because its pid file carries it (0070)",
		    family ? family : "");
		return 0;
	}
	(void)snprintf(out->metric, sizeof(out->metric), "-%s", family);
	if (!push(out, program) || !push(out, out->metric) || !push(out, "-k") ||
	    !push(out, iface)) {
		return too_long(program, err, err_size);
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Whose client is this
 * ------------------------------------------------------------------------ */

ncfg_dhcpcd_whose_t ncfg_dhcpcd_whose(const char *run, const char *iface, const char *family,
    const ncfg_dhcp_machine_t *machine, char *recited, size_t recited_size)
{
	char                mine[NCFG_DHCP_PATH_MAX];
	char               *seen;
	ncfg_dhcpcd_whose_t answer;

	if (recited && recited_size > 0u) {
		recited[0] = '\0';
	}
	if (!machine || !machine->dhcpcd_run_dir || machine->dhcpcd_run_dir[0] == '\0') {
		/* Nowhere to ask. Not "no client": `NCFG_DHCPCD_SILENT` is exactly the
		 * answer "netcfgd could not tell", and the callers act on that
		 * differently from "somebody else's". */
		return NCFG_DHCPCD_SILENT;
	}
	if (!ncfg_dhcp_config_path(run, iface, family, mine, sizeof(mine), NULL, 0)) {
		return NCFG_DHCPCD_SILENT;
	}
	seen = ncfg_dhcpcd_config_file_of(machine->dhcpcd_run_dir, iface, family);
	if (!seen) {
		return NCFG_DHCPCD_SILENT;
	}
	if (recited && recited_size > 0u) {
		(void)snprintf(recited, recited_size, "%s", seen);
	}
	answer = strcmp(seen, mine) == 0 ? NCFG_DHCPCD_OURS : NCFG_DHCPCD_THEIRS;
	free(seen);
	return answer;
}

/* Whether `text` holds WORD with nothing of an interface's name beside it. */
static int names_word(const char *text, const char *word)
{
	static const char in_a_name[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@:";
	const size_t      length = strlen(word);
	const char       *at;

	for (at = strstr(text, word); at; at = strstr(at + 1, word)) {
		if ((at == text || !strchr(in_a_name, at[-1])) &&
		    (at[length] == '\0' || !strchr(in_a_name, at[length]))) {
			return 1;
		}
	}
	return 0;
}

/* What PID calls itself, its arguments a space apart: 1, 0 where it has gone, and
 * -1 where that is not to be read. */
static int title_of(pid_t pid, char *title, size_t size)
{
	char   path[64];
	FILE  *file;
	size_t got, byte;

	(void)snprintf(path, sizeof(path), "/proc/%ld/cmdline", (long)pid);
	file = fopen(path, "re");
	if (!file) {
		return errno == ENOENT || errno == ESRCH ? 0 : -1;
	}
	got = fread(title, 1, size - 1u, file);
	(void)fclose(file);
	title[got] = '\0';
	for (byte = 0; byte < got; byte++) {
		if (title[byte] == '\0') {
			title[byte] = ' ';
		}
	}
	return 1;
}

/* Whether the title names an interface that has netcfgd's mark. */
static int names_one_marked(const char *run, const char *title)
{
	char           dir[NCFG_DHCP_PATH_MAX];
	DIR           *marks;
	struct dirent *entry;
	int            found = 0;

	if (!ncfg_dhcp_client_dir(run, "dhcpcd", dir, sizeof(dir), NULL, 0) ||
	    !(marks = opendir(dir))) {
		return 0;
	}
	while (!found && (entry = readdir(marks)) != NULL) {
		char        iface[64];
		const char *end = strstr(entry->d_name, "-4.conf");

		end = end ? end : strstr(entry->d_name, "-6.conf");
		if (end && end[7] == '\0' && (size_t)(end - entry->d_name) < sizeof(iface)) {
			(void)snprintf(iface, sizeof(iface), "%.*s", (int)(end - entry->d_name), entry->d_name);
			found = names_word(title, iface);
		}
	}
	(void)closedir(marks);
	return found;
}

int ncfg_dhcpcd_is_ours(const char *run, pid_t pid)
{
	int up;

	/* Its helpers are two deep at the most, and one that serves an address and
	 * not an interface is named for that address. */
	for (up = 0; up < 4 && pid > 1; up++) {
		char title[512];
		char program[NCFG_PROGRAM_MAX];

		if (!ncfg_process_program_of(pid, program, sizeof(program)) ||
		    strcmp(program, "dhcpcd") != 0 || title_of(pid, title, sizeof(title)) <= 0) {
			return 0;
		}
		if (names_one_marked(run, title)) {
			return 1;
		}
		pid = ncfg_process_parent_of(pid);
	}
	return 0;
}

int ncfg_dhcpcd_gone(const char *run, const char *iface, const char *family)
{
	static const char *const program[] = { "dhcpcd" };
	ncfg_process_ref_t       running[256];
	const char *other = strcmp(family, NCFG_DHCP_FAMILY_V4) == 0 ? "[ip6]" : "[ip4]";
	struct stat mark;
	char        path[NCFG_DHCP_PATH_MAX];
	size_t      count, at;

	/* `/proc` mounted to hide other users' processes shows none of them, which
	 * is not knowing. */
	if (!ncfg_dhcp_config_path(run, iface, family, path, sizeof(path), NULL, 0) ||
	    lstat(path, &mark) != 0 || access("/proc/1/cmdline", R_OK) != 0) {
		return 0;
	}
	count = ncfg_process_pids_of_programs(program, 1u, running,
	    sizeof(running) / sizeof(running[0]));
	if (count > sizeof(running) / sizeof(running[0])) {
		return 0;
	}
	for (at = 0; at < count; at++) {
		char      title[512];
		const int read_it = title_of(running[at].pid, title, sizeof(title));

		if (read_it < 0) {
			return 0;
		}
		if (read_it == 0) {
			continue; /* it went while we looked */
		}
		/* One for this interface whose namespace this caller may not read
		 * is not known to be gone either (10.1015). */
		if (names_word(title, iface) && !strstr(title, other) &&
		    ncfg_process_network_namespace_same(running[at].pid) != 0) {
			return 0;
		}
	}
	return 1;
}

pid_t ncfg_dhcp_running_pid(const char *run, const char *program, const char *iface)
{
	char pid_path[NCFG_DHCP_PATH_MAX];

	if (!ncfg_dhcp_pid_path(run, program, iface, pid_path, sizeof(pid_path), NULL, 0)) {
		return 0;
	}
	/* **The pid file's own path is the marker**, which is the strongest kind:
	 * netcfgd chose it, it names the interface, and `-p` puts it in the
	 * client's command line. The same arrangement the supplicant's `-P` has
	 * (0080), and the reason `ncfg_ra_running_pid` uses a generated
	 * configuration rather than the interface name. */
	return ncfg_process_pid_of(pid_path, pid_path);
}

int ncfg_dhcp_adopt(const char *run, const char *program, const char *iface, pid_t *pid_out,
    char *err, size_t err_size)
{
	char  pid_path[NCFG_DHCP_PATH_MAX];
	char  dir[NCFG_DHCP_PATH_MAX];
	char  text[32];
	pid_t pid;

	if (pid_out) {
		*pid_out = 0;
	}
	if (!ncfg_dhcp_pid_path(run, program, iface, pid_path, sizeof(pid_path), err, err_size)) {
		return 0;
	}
	/* Already recorded and alive is not an adoption and is not a failure: the
	 * caller's own "is one running" question has already answered it. */
	if (ncfg_process_pid_of(pid_path, pid_path) > 0) {
		return 1;
	}
	pid = ncfg_process_pid_by_marker(pid_path);
	if (pid <= 0) {
		return 1;
	}
	if (!ncfg_dhcp_client_dir(run, program, dir, sizeof(dir), err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
		return 0;
	}
	(void)snprintf(text, sizeof(text), "%d\n", (int)pid);
	if (!ncfg_backend_write_file(pid_path, text, strlen(text), 0644, err, err_size)) {
		/* The client is running and netcfgd cannot write down which one. That
		 * is a failure rather than a shrug: the next pass would find no
		 * record, adopt again, and go on adopting for ever -- or start a
		 * second client the moment the marker scan misses. */
		return 0;
	}
	if (pid_out) {
		*pid_out = pid;
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * The metric netcfgd started a client with
 * ------------------------------------------------------------------------ */

int ncfg_dhcp_record_metric(const char *run, const char *iface, const ncfg_optint_t *metric,
    char *err, size_t err_size)
{
	char path[NCFG_DHCP_PATH_MAX];
	char dir[NCFG_DHCP_PATH_MAX];
	char text[24];
	int  written;

	if (!ncfg_dhcp_metric_path(run, iface, path, sizeof(path), err, err_size)) {
		return 0;
	}
	if (!metric || !metric->has) {
		/* **Removed rather than left.** A record from the previous network
		 * would say the running client carries a metric it was never given. */
		if (unlink(path) != 0 && errno != ENOENT) {
			ncfg_error_set(err, err_size, "cannot clear %s: %s", path, strerror(errno));
			return 0;
		}
		return 1;
	}
	written = snprintf(text, sizeof(text), "%lld", (long long)metric->value);
	if (written <= 0 || (size_t)written >= sizeof(text)) {
		ncfg_error_set(err, err_size, "the metric for %s does not fit a record", iface);
		return 0;
	}
	if (!ncfg_backend_join(dir, sizeof(dir), run, "dhcpcd", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
		return 0;
	}
	return ncfg_backend_write_file(path, text, strlen(text), 0644, err, err_size);
}

ncfg_optint_t ncfg_dhcp_started_metric(const char *run, const char *iface)
{
	ncfg_optint_t answer;
	char          path[NCFG_DHCP_PATH_MAX];
	char         *text;
	char         *end;
	long long     value;

	answer.has = 0;
	answer.value = 0;
	if (!ncfg_dhcp_metric_path(run, iface, path, sizeof(path), NULL, 0)) {
		return answer;
	}
	text = ncfg_backend_read_file(path, NULL, 64u);
	if (!text) {
		return answer;
	}
	errno = 0;
	value = strtoll(text, &end, 10);
	/* Trailing space is what a shell's `echo` leaves; anything else is not a
	 * number netcfgd wrote, and reading it as one would be a confident wrong
	 * answer where "cannot tell" is available and correct. */
	while (end && (*end == '\n' || *end == '\r' || *end == ' ' || *end == '\t')) {
		end++;
	}
	if (end != text && end && *end == '\0' && errno == 0) {
		answer.has = 1;
		answer.value = (int64_t)value;
	}
	free(text);
	return answer;
}

/* ------------------------------------------------------------------------ *
 * Starting
 * ------------------------------------------------------------------------ */

char *ncfg_dhcp_binary(const char *name)
{
	/* **`PATH` alone**, unlike the four daemons: the Rust runs
	 * `Command::new("dhcpcd")` here, and a client an operator put in front of
	 * the packaged one on `PATH` is a choice netcfgd honours rather than
	 * overrules. `backend_internal.h` has the whole of the difference. */
	return ncfg_backend_find_on_path(name);
}

/*
 * Why one candidate was not the client, accumulated for the message at the end.
 *
 * **Three candidates and one sentence used to mean three facts lost.** The loop
 * below tried dhcpcd, udhcpc and busybox, dropped whichever did not answer, and
 * said "no DHCPv4 client found" -- so a dhcpcd that was there and not
 * executable read as a machine with no dhcpcd, and an operator was told to
 * install what they already had. 0182 is the audit that asked for this and
 * `tests/live/exec_refused.sh` is what holds it: ten checks on which fault is
 * named.
 */
static void why_not(char *text, size_t text_size, const char *fmt, ...)
{
	size_t at = strlen(text);
	va_list args;

	if (at + 2u >= text_size) {
		return;
	}
	if (at > 0u) {
		text[at++] = ';';
		text[at++] = ' ';
		text[at] = '\0';
	}
	va_start(args, fmt);
	(void)vsnprintf(text + at, text_size - at, fmt, args);
	va_end(args);
}

/*
 * The names that were simply absent, as a sentence: "udhcpc and busybox are not
 * installed". Spelled out because that is the half an operator acts on, and
 * "install dhcpcd, udhcpc or busybox" does not say which of the three they
 * already have.
 */
static void say_absent(char *text, size_t text_size, const char *const *names, size_t count)
{
	char list[128];
	size_t at = 0u;
	size_t i;

	if (count == 0u) {
		return;
	}
	list[0] = '\0';
	for (i = 0u; i < count; i++) {
		const char *join = i == 0u ? "" : (i + 1u == count ? " and " : ", ");
		int         put = snprintf(list + at, sizeof(list) - at, "%s%s", join, names[i]);

		if (put < 0 || (size_t)put >= sizeof(list) - at) {
			break;
		}
		at += (size_t)put;
	}
	why_not(text, text_size, "%s %s not installed", list, count == 1u ? "is" : "are");
}

/*
 * Which program to run for one candidate, or NULL where it is not installed.
 *
 * **An explicit path that is not there reads as "not installed"**, which is
 * what lets a check say "this machine has no dhcpcd" by naming a path in its
 * own directory rather than by having no dhcpcd. The same test
 * `ncfg_backend_find_program` applies -- a regular file -- so the two answers
 * cannot disagree about what counts as installed.
 *
 * `*owned` is set where the answer was allocated and the caller must free it.
 */
static const char *program_for(const char *named, const char *name, char **owned)
{
	struct stat about;

	*owned = NULL;
	if (named) {
		if (stat(named, &about) == 0 && S_ISREG(about.st_mode)) {
			return named;
		}
		return NULL;
	}
	*owned = ncfg_dhcp_binary(name);
	return *owned;
}

/* The `-f` symlink, which is the mark a running dhcpcd recites.
 *
 * Replaced rather than left: the operator's file may have moved, and a symlink
 * netcfgd wrote is netcfgd's to rewrite. A dangling one is not a failure --
 * dhcpcd prints `read_config: ...: No such file or directory`, takes a normal
 * lease and applies its defaults. */
static int write_mark(const char *run, const char *iface, const char *family,
    const ncfg_dhcp_machine_t *machine, char *path, size_t path_size, char *err, size_t err_size)
{
	char        dir[NCFG_DHCP_PATH_MAX];
	const char *target = machine->dhcpcd_config ? machine->dhcpcd_config :
	    NCFG_DHCPCD_CONFIG_DEFAULT;

	if (!ncfg_backend_join(dir, sizeof(dir), run, "dhcpcd", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size) ||
	    !ncfg_dhcp_config_path(run, iface, family, path, path_size, err, err_size)) {
		return 0;
	}
	(void)unlink(path);
	if (symlink(target, path) != 0) {
		ncfg_error_set(err, err_size, "cannot point %s at the operator's config: %s", path,
		    strerror(errno));
		return 0;
	}
	return 1;
}

/* The script udhcpc runs, and the two paths it needs. */
static int write_script(const char *run, const char *iface, char *script, size_t script_size,
    char *err, size_t err_size)
{
	char  dir[NCFG_DHCP_PATH_MAX];
	char  state[NCFG_DHCP_PATH_MAX];
	char  report[NCFG_DHCP_PATH_MAX];
	char *text;
	int   ok;

	if (!ncfg_dhcp_client_dir(run, "udhcpc", dir, sizeof(dir), err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size) ||
	    !ncfg_dhcp_script_path(run, iface, script, script_size, err, err_size) ||
	    !ncfg_dhcp_address_path(run, iface, state, sizeof(state), err, err_size) ||
	    !ncfg_dhcp_report_path(run, iface, report, sizeof(report), err, err_size)) {
		return 0;
	}
	/* The report directory is made here because the hook no longer makes it: a
	 * generated script was written into a directory netcfgd had just created,
	 * and a shipped one arrives with nothing around it. */
	if (!ncfg_backend_join(dir, sizeof(dir), run, "reported", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
		return 0;
	}
	text = ncfg_dhcp_udhcpc_script(iface, state, report, err, err_size);
	if (!text) {
		return 0;
	}
	/* **0755 and under `/run`, which systemd mounts `noexec` by default.** The
	 * mode is netcfgd's half of that and the mount is not: this is the script
	 * udhcpc execs, and 0178 is what an unexecutable one costs. udhcpc is not
	 * dhcpcd, whose hook moved out of `/run` for exactly that reason -- busybox
	 * runs this through `/bin/sh` rather than execing it, so a `noexec` `/run`
	 * does not stop it. Recorded here because the two clients differ. */
	ok = ncfg_backend_write_file(script, text, strlen(text), 0755, err, err_size);
	free(text);
	return ok;
}

/*
 * The same command for a dhcpcd built small (`--enable-small`), which has no name for a
 * sign-in page's address or a DS-Lite gateway and will not start for a word it does not
 * know: a lease without either is a lease. 0 where nothing of the kind was asked.
 */
static int asked_for_less(const ncfg_dhcp_args_t *args, ncfg_dhcp_args_t *out)
{
	size_t at;
	int    less = 0;

	memset(out, 0, sizeof(*out));
	for (at = 0; at < args->count; at++) {
		if (at + 1u < args->count && strcmp(args->argv[at], "-o") == 0) {
			if (strcmp(args->argv[at + 1u], NCFG_DHCPCD_OPTIONS_V6) == 0) {
				less = 1;
				at++;
				continue;
			}
			if (strcmp(args->argv[at + 1u], NCFG_DHCPCD_OPTIONS_V4) == 0) {
				less = 1;
				out->argv[out->count++] = args->argv[at++];
				out->argv[out->count++] = NCFG_DHCPCD_OPTIONS_V4_SMALL;
				continue;
			}
		}
		out->argv[out->count++] = args->argv[at];
	}
	return less;
}

/* Run one candidate. 1 where it started, 0 with a sentence where it refused. */
static int run_client(const char *program, const ncfg_dhcp_args_t *args, const char *log,
    const char *iface, char *err, size_t err_size)
{
	ncfg_dhcp_args_t less;
	char             said[NCFG_ERROR_MAX];
	int              exited_ok = 0;
	int              status = 0;

	if (!ncfg_backend_run(program, args->argv, log, &exited_ok, &status, err, err_size)) {
		return 0;
	}
	if (exited_ok) {
		return 1;
	}
	if (ncfg_backend_complaints(log, DHCP_MARKERS,
	    sizeof(DHCP_MARKERS) / sizeof(DHCP_MARKERS[0]), NULL, 0u, 2u, said, sizeof(said))) {
		if (strstr(said, "unknown option") && asked_for_less(args, &less)) {
			ncfg_log_emitf("dhcp", NCFG_LOG_NOTE, "%s on %s knows fewer options than it was asked for (%s): "
			    "started again without the sign-in page's or the DS-Lite gateway's", program, iface, said);
			return run_client(program, &less, log, iface, err, err_size);
		}
		/*
		 * **The status as well as the words.** The daemon's own complaint is
		 * the better half and this used to carry it alone -- so a client that
		 * ran and failed was reported without the one fact a script can
		 * branch on, which is what `tests/live/exec_refused.sh` asks for. The
		 * Rust carries the status and not the words; carrying both loses
		 * nothing (doc/journal.md 10.298).
		 */
		ncfg_error_set(err, err_size,
		    "%s on %s exited with status %d: %s. Its output is in %s", program, iface,
		    WIFEXITED(status) ? WEXITSTATUS(status) : status, said, log);
	} else {
		ncfg_error_set(err, err_size,
		    "%s would not start on %s: it exited with status %d. Its output is in %s",
		    program, iface, status, log);
	}
	return 0;
}

/*
 * The hook odhcp6c is started with, and the two directories it needs.
 *
 * `<run>/hooks/pd-<iface>` runs; `<run>/prefixes/` is what it writes into and
 * what `ncfg_state_read_reports` walks. Both are made here rather than by the
 * script, for `write_script`'s reason: a generated script that made its own
 * directory left a shipped one arriving with nothing around it.
 */
static int write_pd_hook(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size)
{
	char  dir[NCFG_DHCP_PATH_MAX];
	char  target[NCFG_DHCP_PATH_MAX];
	char  report[NCFG_DHCP_PATH_MAX];
	char  fragments[NCFG_DHCP_PATH_MAX];
	char *text;
	int   ok;

	/* The fragment's directory too, made here for the same reason: what the
	 * lease named as resolvers goes to `reported.d/<iface>/odhcp6c` (0086). */
	if (!ncfg_backend_join(fragments, sizeof(fragments), run, "reported.d", err, err_size) ||
	    !ncfg_backend_make_dir(fragments, 0755, err, err_size) ||
	    !ncfg_backend_join(dir, sizeof(dir), fragments, iface, err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size) ||
	    !ncfg_backend_join(report, sizeof(report), dir, "odhcp6c", err, err_size)) {
		return 0;
	}
	if (!ncfg_backend_join(dir, sizeof(dir), run, "prefixes", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
		return 0;
	}
	if (!ncfg_backend_join(target, sizeof(target), dir, iface, err, err_size)) {
		return 0;
	}
	if (!ncfg_backend_join(dir, sizeof(dir), run, "hooks", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
		return 0;
	}
	{
		int written = snprintf(out, out_size, "%s/pd-%s", dir, iface);

		if (written < 0 || (size_t)written >= out_size) {
			out[0] = '\0';
			ncfg_error_set(err, err_size,
			    "the prefix hook's path for %s is longer than this build composes one in",
			    iface);
			return 0;
		}
	}
	text = ncfg_dhcp_pd_script(iface, target, report, err, err_size);
	if (!text) {
		return 0;
	}
	/* 0755 for `write_script`'s reason and with its caveat: odhcp6c execs this,
	 * so a `/run` mounted `noexec` stops it where busybox's `/bin/sh` would
	 * not. The mode is netcfgd's half of that and the mount is not (0178). */
	ok = ncfg_backend_write_file(out, text, strlen(text), 0755, err, err_size);
	free(text);
	return ok;
}

int ncfg_dhcp6_start(const char *run, const char *iface, const char *request,
    const ncfg_dhcp_machine_t *machine, char *err, size_t err_size)
{
	char             hook[NCFG_DHCP_PATH_MAX];
	char             pid_path[NCFG_DHCP_PATH_MAX];
	char             config[NCFG_DHCP_PATH_MAX];
	char             log[NCFG_DHCP_PATH_MAX];
	char             dir[NCFG_DHCP_PATH_MAX];
	char             recited[NCFG_DHCP_PATH_MAX];
	ncfg_dhcp_args_t args;
	const char      *chosen;
	char            *owned = NULL;
	const char      *program;
	pid_t            adopted = 0;
	int              has_odhcp6c;
	int              ok;

	if (!machine) {
		ncfg_error_set(err, err_size,
		    "a dhcp6 client was started with no machine: this build has no default for "
		    "the programs, because a default is how a check comes to start a client on "
		    "the machine it is running on");
		return 0;
	}
	if (!run || run[0] == '\0' || !iface || iface[0] == '\0') {
		ncfg_error_set(err, err_size,
		    "a dhcp6 client was started without a run directory or an interface");
		return 0;
	}

	/* Already netcfgd's, which is what a converged machine is on every
	 * reconcile. `ncfg_dhcp_start`'s first question, for its reason. */
	if (ncfg_dhcp_running_pid(run, "odhcp6c", iface) > 0) {
		return 1;
	}

	/*
	 * **Which client, before anything is written.** This is a refusal rather
	 * than a fallback, so asking it first means a machine that cannot serve
	 * the document is told so without a hook and a symlink being laid down
	 * for a client that will never run.
	 */
	program = program_for(machine->odhcp6c_program, "odhcp6c", &owned);
	has_odhcp6c = program != NULL;
	free(owned);
	owned = NULL;
	chosen = ncfg_dhcp6_client(request && request[0] ? 1 : 0, has_odhcp6c, iface, err,
	    err_size);
	if (!chosen) {
		return 0;
	}

	if (!ncfg_dhcp_pid_path(run, chosen, iface, pid_path, sizeof(pid_path), err, err_size) ||
	    !ncfg_dhcp_log_path(run, iface, NCFG_DHCP_FAMILY_V6, log, sizeof(log), err,
	    err_size)) {
		return 0;
	}
	if (!ncfg_backend_join(dir, sizeof(dir), run, "dhcp", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
		return 0;
	}

	if (strcmp(chosen, "odhcp6c") == 0) {
		if (!write_pd_hook(run, iface, hook, sizeof(hook), err, err_size)) {
			return 0;
		}
		/* An odhcp6c whose pid file went with the run directory. */
		if (!ncfg_dhcp_adopt(run, "odhcp6c", iface, &adopted, err, err_size)) {
			return 0;
		}
		if (adopted > 0) {
			ncfg_log_aboutf("dhcp", iface, NCFG_LOG_INFO,
			    "adopted the dhcp6 client already running on %s (pid %d); it is "
			    "netcfgd's, by the `-p %s` it was started with and the privilege it "
			    "runs with", iface, (int)adopted, pid_path);
			return 1;
		}
		/* **Its pid file's directory is ours to make.** odhcp6c says nothing when
		 * it cannot write the file and carries on, and that file is the only
		 * handle there is, so a client started without this could not be stopped. */
		if (!ncfg_dhcp_client_dir(run, "odhcp6c", dir, sizeof(dir), err, err_size) ||
		    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
			return 0;
		}
		program = program_for(machine->odhcp6c_program, "odhcp6c", &owned);
		if (!program) {
			/* Between the two asks above something took it away, which is a
			 * fault to report rather than a second client to try. */
			ncfg_error_set(err, err_size,
			    "odhcp6c was there when %s was planned and is not there now", iface);
			return 0;
		}
		ok = ncfg_dhcp_odhcp6c_args(program, iface, hook, pid_path, request, &args, err,
		    err_size);
	} else {
		/*
		 * dhcpcd, in its v6 family, with netcfgd's own mark. The same three
		 * answers the v4 half gets from `ncfg_dhcpcd_whose`, and the same
		 * refusal for somebody else's: a second `dhcpcd -b` against a running
		 * one exits 0 having started nothing (0141).
		 */
		if (!write_mark(run, iface, NCFG_DHCP_FAMILY_V6, machine, config, sizeof(config),
		    err, err_size)) {
			return 0;
		}
		recited[0] = '\0';
		switch (ncfg_dhcpcd_whose(run, iface, NCFG_DHCP_FAMILY_V6, machine, recited,
		    sizeof(recited))) {
		case NCFG_DHCPCD_OURS:
			ncfg_log_aboutf("dhcp", iface, NCFG_LOG_INFO,
			    "adopted the dhcp6 client already running on %s; it is netcfgd's, by "
			    "the `-f %s` it recites", iface, config);
			return 1;
		case NCFG_DHCPCD_THEIRS:
			ncfg_error_set(err, err_size,
			    "a dhcpcd is already running on %s and it is not netcfgd's: it recites "
			    "`-f %s` where netcfgd's would recite `%s`. Starting a second would be "
			    "a silent no-op -- dhcpcd refuses a second instance and exits 0 -- so "
			    "netcfgd is not doing it. Stop that client, or take %s out of "
			    "netcfgd's configuration", iface, recited, config, iface);
			return 0;
		case NCFG_DHCPCD_SILENT:
		default:
			break;
		}
		program = program_for(machine->dhcpcd_program, "dhcpcd", &owned);
		if (!program) {
			ncfg_error_set(err, err_size,
			    "no DHCPv6 client is installed for %s; install odhcp6c or dhcpcd",
			    iface);
			return 0;
		}
		ok = ncfg_dhcp_dhcpcd_args(program, NCFG_DHCP_FAMILY_V6, iface, NULL,
		    machine->hook, config, &args, err, err_size);
	}
	if (!ok || !run_client(program, &args, log, iface, err, err_size)) {
		free(owned);
		return 0;
	}
	free(owned);
	return 1;
}

int ncfg_dhcp_start(const char *run, const char *iface, const ncfg_optint_t *metric,
    const ncfg_dhcp_machine_t *machine, char *err, size_t err_size)
{
	char             script[NCFG_DHCP_PATH_MAX];
	char             pid_path[NCFG_DHCP_PATH_MAX];
	char             config[NCFG_DHCP_PATH_MAX];
	char             log[NCFG_DHCP_PATH_MAX];
	char             dir[NCFG_DHCP_PATH_MAX];
	char             recited[NCFG_DHCP_PATH_MAX];
	char             said[NCFG_ERROR_MAX];
	char             why[NCFG_ERROR_MAX];
	const char      *absent[3];
	size_t           absent_count = 0u;
	struct stat      hook_about;
	int              found_any = 0;
	int              hook_ok;
	ncfg_dhcp_args_t args;
	pid_t            adopted = 0;
	size_t           at;

	if (!machine) {
		ncfg_error_set(err, err_size,
		    "a dhcp client was started with no machine: this build has no default for the "
		    "hook, dhcpcd's run directory or the programs, because a default is how a "
		    "check comes to start a client on the machine it is running on");
		return 0;
	}
	if (!run || run[0] == '\0' || !iface || iface[0] == '\0') {
		ncfg_error_set(err, err_size,
		    "a dhcp client was started without a run directory or an interface");
		return 0;
	}
	/* What every candidate that was not the answer said, accumulated by
	 * `why_not` and reported together at the end. */
	why[0] = '\0';

	/*
	 * **A client netcfgd's own record already names is already running**, and
	 * starting a second is the thing this exists to prevent. Asked first
	 * because it is the case a converged machine is in on every reconcile.
	 */
	if (ncfg_dhcp_running_pid(run, "udhcpc", iface) > 0) {
		return 1;
	}

	/* Both marks are rewritten before anything is adopted or started: each
	 * carries the interface name, and an adopted client is still using the one
	 * it was started with. dhcpcd's in particular must not be left dangling --
	 * the `-f` string in its memory survives a wipe of `/run/netcfgd`, and a
	 * later `dhcpcd -n` would read a path that is not there and silently drop
	 * the operator's options. */
	if (!write_script(run, iface, script, sizeof(script), err, err_size) ||
	    !write_mark(run, iface, NCFG_DHCP_FAMILY_V4, machine, config, sizeof(config), err,
	    err_size) ||
	    !ncfg_dhcp_pid_path(run, "udhcpc", iface, pid_path, sizeof(pid_path), err, err_size) ||
	    !ncfg_dhcp_log_path(run, iface, NCFG_DHCP_FAMILY_V4, log, sizeof(log), err,
	    err_size)) {
		return 0;
	}
	if (!ncfg_backend_join(dir, sizeof(dir), run, "dhcp", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0755, err, err_size)) {
		return 0;
	}

	/* A udhcpc whose pid file went with the run directory. */
	if (!ncfg_dhcp_adopt(run, "udhcpc", iface, &adopted, err, err_size)) {
		return 0;
	}
	if (adopted > 0) {
		ncfg_log_aboutf("dhcp", iface, NCFG_LOG_INFO,
		    "adopted the dhcp client already running on %s (pid %d); it is netcfgd's, by "
		    "the `-p %s` it was started with and the privilege it runs with", iface,
		    (int)adopted, pid_path);
		return 1;
	}

	/* And a dhcpcd, which keeps its mark nowhere but its own memory. */
	recited[0] = '\0';
	switch (ncfg_dhcpcd_whose(run, iface, NCFG_DHCP_FAMILY_V4, machine, recited,
	    sizeof(recited))) {
	case NCFG_DHCPCD_OURS:
		ncfg_log_aboutf("dhcp", iface, NCFG_LOG_INFO,
		    "adopted the dhcp client already running on %s; it is netcfgd's, by the `-f "
		    "%s` it recites", iface, config);
		return 1;
	case NCFG_DHCPCD_THEIRS:
		/*
		 * **Refused rather than spawned beside**, which is this port's
		 * divergence and 0141's rule. A second `dhcpcd -b` against a running
		 * one is a silent no-op: it prints "sending commands to dhcpcd
		 * process" and exits 0 having started nothing. So going on would
		 * record a start netcfgd did not make, on a client it cannot stop,
		 * and report a converged machine.
		 */
		ncfg_error_set(err, err_size,
		    "a dhcpcd is already running on %s and it is not netcfgd's: it recites `-f "
		    "%s` where netcfgd's would recite `%s`. Starting a second would be a silent "
		    "no-op -- dhcpcd refuses a second instance and exits 0 -- so netcfgd is not "
		    "doing it. Stop that client, or take %s out of netcfgd's configuration",
		    iface, recited, config, iface);
		return 0;
	case NCFG_DHCPCD_SILENT:
	default:
		break;
	}

	/*
	 * Three candidates, in order. The first that is installed and runs is the
	 * answer; one that is installed and refuses the configuration fails the
	 * start rather than falling through, because a machine with a dhcpcd that
	 * will not take this configuration has a fault to report and not a second
	 * client to try.
	 *
	 * **Everything short of that is recorded and fallen through**, and `why`
	 * is what carries it. A candidate can fail to be the answer in three
	 * ways that are not the same fault -- it is not installed, it is
	 * installed and cannot be executed, or it is dhcpcd and its hook is
	 * missing -- and the first version of this loop discarded all three with
	 * a bare `continue`, reaching the tail with one sentence naming none of
	 * them. An operator holding `no DHCPv4 client found` cannot tell a
	 * machine with nothing installed from one whose dhcpcd is mode 0644.
	 */
	/*
	 * **The hook is asked once here, and it disqualifies dhcpcd rather than
	 * refusing the start.** It is dhcpcd's alone -- udhcpc never runs it -- so
	 * a machine whose only client is busybox was being refused its lease over
	 * a file that would not have been used, and 0178's audit script read back
	 * a message about the hook in place of every message it was written for,
	 * because the refusal happened before a client was even looked for.
	 *
	 * Asked before the loop and not at `at == 0u` inside it, which is the
	 * difference between the two: a dhcpcd-only machine with no hook must be
	 * told the hook is why, and inside the loop that sentence is unreachable
	 * when dhcpcd is also not installed -- which is the state an uninstalled
	 * tree is in, and the state an operator who has just removed the package
	 * is in. The absent list then names the other two only, so nobody is told
	 * to install a dhcpcd they have.
	 */
	if (!machine->hook || machine->hook[0] == '\0' || stat(machine->hook, &hook_about) != 0) {
		hook_ok = 0;
		why_not(why, sizeof(why),
		    "the dhcpcd hook is not installed at %s, so a lease's nameservers would "
		    "never reach netcfgd and the resolver would be written empty. It ships "
		    "with netcfgd; `make install` places it",
		    machine->hook && machine->hook[0] != '\0' ? machine->hook :
		    NCFG_DHCP_HOOK_DEFAULT);
	} else {
		hook_ok = 1;
	}

	for (at = 0u; at < 3u; at++) {
		const char *named = at == 0u ? machine->dhcpcd_program :
		    at == 1u ? machine->udhcpc_program : machine->busybox_program;
		const char *name = at == 0u ? "dhcpcd" : at == 1u ? "udhcpc" : "busybox";
		char       *owned = NULL;
		const char *program = program_for(named, name, &owned);
		char        refusal[NCFG_ERROR_MAX];
		int         ok;

		if (at == 0u && !hook_ok) {
			free(owned);
			continue;
		}
		if (!program) {
			/*
			 * **Installed and not on `PATH` is a fourth fault, and it was
			 * being reported as the first.** The search above is `PATH`
			 * alone and deliberately so -- `backend_internal.h` has the
			 * reason -- so a machine whose `/usr/sbin/dhcpcd` is not on the
			 * `PATH` netcfgd inherited was told "dhcpcd is not installed",
			 * and an operator reading that goes to `apt` for a package they
			 * have. Met in a guest whose PATH had no sbins at all (10.527),
			 * which is any init-less environment.
			 *
			 * Asked with the sbins-first search, which is the one every
			 * daemon here uses: `PATH` has already answered no, so an answer
			 * now is an sbin's. The choice is unchanged -- this does not run
			 * it -- and `found_any` suppresses the install line, because the
			 * action is not an installation.
			 *
			 * Only where no explicit path was given: a path that is not there
			 * is a machine without that client, which is `program_for`'s rule
			 * and what lets a test say so.
			 */
			char *elsewhere = named ? NULL : ncfg_backend_find_program(name);

			if (elsewhere) {
				/* Short, because the three clients' reasons share one
				 * 512-byte error and this one, at its first length, left no
				 * room for the third: a long hook path pushed udhcpc's out
				 * of the sentence (10.811). Why PATH alone is searched is
				 * `backend_internal.h`'s to say, not every failure's. */
				why_not(why, sizeof(why),
				    "%s is installed at %s and is not on PATH; an init's PATH, "
				    "with the sbins, would find it", name, elsewhere);
				found_any = 1;
				free(elsewhere);
			} else {
				absent[absent_count++] = name;
			}
			continue;
		}
		found_any = 1;
		/*
		 * **There and not runnable is a different fact from absent**, and the
		 * one 0182 is about: `access` refuses a file with no executable bit
		 * and a file on a `noexec` mount with the same `EACCES`, and
		 * `ncfg_process_exec_refusal` tells them apart by reading the mode.
		 * Falling through to the next candidate rather than failing here: a
		 * machine whose dhcpcd cannot run still has a lease to get from
		 * udhcpc, and the reason is kept for the message either way.
		 */
		if (access(program, X_OK) != 0) {
			refusal[0] = '\0';
			if (ncfg_process_exec_refusal(program, errno, refusal, sizeof(refusal))) {
				why_not(why, sizeof(why), "could not run %s: %s", name, refusal);
			} else {
				why_not(why, sizeof(why), "could not run %s at %s: %s", name,
				    program, strerror(errno));
			}
			free(owned);
			continue;
		}
		if (at == 0u) {
			ok = ncfg_dhcp_dhcpcd_args(program, NCFG_DHCP_FAMILY_V4, iface, metric,
			    machine->hook, config, &args, err, err_size);
		} else {
			ok = ncfg_dhcp_udhcpc_args(program, at == 2u ? "udhcpc" : NULL, iface, script,
			    pid_path, &args, err, err_size);
		}
		if (!ok || !run_client(program, &args, log, iface, err, err_size)) {
			free(owned);
			return 0;
		}
		free(owned);
		/*
		 * **The record is written after the client is up, and only for the
		 * client that was given a metric.** busybox udhcpc has no `-m`, so
		 * writing the document's number down after starting one would have the
		 * planner believe a metric had been applied that the client never
		 * heard -- and that record is read *instead of* the route comparison
		 * that would have caught it. See 0263; the Rust writes it for
		 * whichever of the three ran.
		 *
		 * Reported and not returned: the client is up, and a record that could
		 * not be kept must not turn a working start into a failure. The
		 * planner then reads "cannot tell", which is what it read before this
		 * record existed.
		 */
		said[0] = '\0';
		if (!ncfg_dhcp_record_metric(run, iface, at == 0u ? metric : NULL, said,
		    sizeof(said))) {
			ncfg_log_emitf("dhcp", NCFG_LOG_WARNING, "%s", said);
		}
		return 1;
	}
	/*
	 * **The install line is only for a machine that had nothing to run.**
	 * Telling an operator whose dhcpcd is mode 0644 to install dhcpcd sends
	 * them to `apt` for a fault a `chmod` fixes, and it is the sentence they
	 * will read first because it is the one that names an action.
	 */
	say_absent(why, sizeof(why), absent, absent_count);
	ncfg_error_set(err, err_size, "no DHCPv4 client found for %s: %s%s", iface,
	    why[0] ? why : "none of the three answered",
	    found_any ? "" : "; install dhcpcd, udhcpc or busybox");
	return 0;
}

/* ------------------------------------------------------------------------ *
 * Stopping
 * ------------------------------------------------------------------------ */

/* Wait for the `dhcpcd -k` just sent to take effect. */
static int confirm_stopped(const char *run, const char *iface, const char *family,
    const ncfg_dhcp_machine_t *machine, char *err, size_t err_size)
{
	char mine[NCFG_DHCP_PATH_MAX];
	int  patience = machine->patience_ms > 0 ? machine->patience_ms :
	    NCFG_DHCP_STOP_PATIENCE_MS;
	int  waited = 0;

	for (;;) {
		struct timespec step;

		if (ncfg_dhcpcd_whose(run, iface, family, machine, NULL, 0) != NCFG_DHCPCD_OURS) {
			/*
			 * Gone, or somebody else's, or netcfgd could not tell. **The last
			 * of those is deliberately not a failure**: on a udhcpc machine
			 * there is no dhcpcd socket at all and never was, so reading
			 * silence as a client that would not die would fail every stop on
			 * every such machine.
			 */
			return 1;
		}
		if (waited >= patience) {
			break;
		}
		step.tv_sec = 0;
		step.tv_nsec = (long)CONFIRM_STEP_MILLISECONDS * 1000000L;
		(void)nanosleep(&step, NULL);
		waited += CONFIRM_STEP_MILLISECONDS;
	}
	mine[0] = '\0';
	(void)ncfg_dhcp_config_path(run, iface, family, mine, sizeof(mine), NULL, 0);
	ncfg_error_set(err, err_size,
	    "the dhcp client on %s is still running after `dhcpcd -%s -k`: it answers its "
	    "control socket and still recites `-f %s`. dhcpcd runs as its own user, so "
	    "stopping it needs CAP_KILL -- being root is not enough", iface, family, mine);
	return 0;
}

/*
 * Stop a client by the pid it was told to record.
 *
 * The pid is checked against `/proc/<pid>/cmdline` before anything is
 * signalled, for `ncfg_process_pid_of`'s reason: a pid file outlives the
 * process it names and pids are recycled. A stale file is removed and nothing
 * is signalled, which is the whole of the correct action.
 *
 * `SIGTERM` rather than a control socket because neither client has one.
 * odhcp6c answers it by sending a RELEASE, calling its script one last time
 * with no prefixes -- which is what empties the report -- and exiting; read out
 * of its `odhcp6c.c` rather than assumed, because "does it release?" decides
 * whether an ISP still believes the prefix is ours.
 */
static int stop_recorded(const char *run, const char *program, const char *iface, int patience,
    char *err, size_t err_size)
{
	char  pid_path[NCFG_DHCP_PATH_MAX];
	char  detail[NCFG_ERROR_MAX];
	pid_t pid;

	if (!ncfg_dhcp_pid_path(run, program, iface, pid_path, sizeof(pid_path), err, err_size)) {
		return 0;
	}
	pid = ncfg_process_pid_of(pid_path, pid_path);
	if (pid <= 0) {
		(void)unlink(pid_path);
		return 1;
	}
	detail[0] = '\0';
	if (!ncfg_process_terminate(pid, detail, sizeof(detail))) {
		ncfg_error_set(err, err_size, "could not stop %s on %s (pid %d): %s", program, iface,
		    (int)pid, detail);
		return 0;
	}
	/*
	 * **Wait for it to go before forgetting it, which `confirm_stopped` does
	 * not do for these two clients.** That function reads dhcpcd's control
	 * socket and `ncfg_dhcp_stop` calls it only in the dhcpcd branch, so
	 * udhcpc and odhcp6c -- the two with no control socket -- reach here
	 * unconfirmed. Its own comment says a machine with no dhcpcd socket must
	 * not be read as a client that would not die, which is correct there and
	 * is exactly why it cannot answer for this path.
	 *
	 * **odhcp6c is why it matters most**, as the comment above this function
	 * already says without drawing the conclusion: it answers `SIGTERM` by
	 * sending a RELEASE and calling its script one last time with no prefixes,
	 * which is what empties the report. Return before that happens and the
	 * emptying lands after netcfgd has recorded the stop as done -- so the
	 * report is rewritten under a plan that has moved on, and a start that
	 * follows can meet a client still releasing while an ISP still believes
	 * the prefix is ours.
	 *
	 * Same shape as `autoip`, the RA daemon and openvpn (10.565, 10.566,
	 * 10.571), and the same patience as the dhcpcd path above.
	 */
	{
		int waited = 0;

		/* The pid signalled rather than the file re-read: the file asked
		 * the command line alone, which goes empty part way through an
		 * exit, before the client has finished it (10.772). */
		while (ncfg_process_still(pid, pid_path)) {
			struct timespec step;

			if (waited >= patience) {
				ncfg_error_set(err, err_size,
				    "%s on %s was signalled (pid %d) and is still running after %d ms, "
				    "so its pid file is kept: a start that follows cannot meet the "
				    "client it replaced",
				    program, iface, (int)pid, patience);
				return 0;
			}
			step.tv_sec = 0;
			step.tv_nsec = (long)CONFIRM_STEP_MILLISECONDS * 1000000L;
			(void)nanosleep(&step, NULL);
			waited += CONFIRM_STEP_MILLISECONDS;
		}
	}
	(void)unlink(pid_path);
	return 1;
}

int ncfg_dhcp_renew(const char *run, const char *iface, const char *family,
    const ncfg_dhcp_machine_t *machine, int *asked, char *err, size_t err_size)
{
	char                log[NCFG_DHCP_PATH_MAX];
	char                said[NCFG_ERROR_MAX];
	char                dir[NCFG_DHCP_PATH_MAX];
	ncfg_dhcp_args_t    args;
	pid_t               pid;
	int                 is_v4;

	if (asked) {
		*asked = 0;
	}
	if (!machine || !run || run[0] == '\0' || !iface || iface[0] == '\0' || !family ||
	    (strcmp(family, NCFG_DHCP_FAMILY_V4) != 0 &&
	    strcmp(family, NCFG_DHCP_FAMILY_V6) != 0)) {
		ncfg_error_set(err, err_size,
		    "a dhcp client was asked to renew without a machine, a run directory, an "
		    "interface or a family of `4` or `6`");
		return 0;
	}
	is_v4 = strcmp(family, NCFG_DHCP_FAMILY_V4) == 0;

	/*
	 * **dhcpcd only where its control socket says the client is netcfgd's.**
	 * `-N` starts a dhcpcd where none is running, which would make a renew a
	 * start; and one reciting another `-f` is somebody else's, 0141's rule.
	 * So SILENT and THEIRS are both left alone.
	 */
	if (ncfg_dhcpcd_whose(run, iface, family, machine, NULL, 0) == NCFG_DHCPCD_OURS) {
		char       *owned = NULL;
		const char *program = program_for(machine->dhcpcd_program, "dhcpcd", &owned);

		if (program) {
			if (!ncfg_backend_join(dir, sizeof(dir), run, "dhcp", err, err_size) ||
			    !ncfg_backend_make_dir(dir, 0755, err, err_size) ||
			    !ncfg_dhcp_log_path(run, iface, family, log, sizeof(log), err, err_size) ||
			    !ncfg_dhcp_dhcpcd_stop_args(program, family, iface, &args, err,
			    err_size)) {
				free(owned);
				return 0;
			}
			/*
			 * The stop's vector with `-k` made `-n`: the same program, family
			 * and interface, which is the part that has to agree.
			 *
			 * **`-n`, rebind, not `-N`, renew** (10.810). Measured on the lid:
			 * `-N` sent its REQUEST and the server, the lease gone, answered
			 * NAK five times -- and dhcpcd, renewing, never saw one, retrying
			 * the same request until its own clock ended the lease 111 s
			 * after the wake. `-n` starts the interface again from its
			 * saved lease, listening as a start does.
			 */
			args.argv[2] = "-n";
			said[0] = '\0';
			(void)ncfg_backend_run(program, args.argv, log, NULL, NULL, said, sizeof(said));
			if (asked) {
				*asked = 1;
			}
		}
		free(owned);
		return 1;
	}

	/* udhcpc and odhcp6c both renew on SIGUSR1, and each records a pid whose
	 * process carries the pid file's path -- so the signal reaches netcfgd's
	 * client and no other (`ncfg_dhcp_running_pid`). */
	pid = ncfg_dhcp_running_pid(run, is_v4 ? "udhcpc" : "odhcp6c", iface);
	if (pid > 0) {
		if (kill(pid, SIGUSR1) != 0) {
			ncfg_error_set(err, err_size, "could not ask %s on %s to renew: %s",
			    is_v4 ? "udhcpc" : "odhcp6c", iface, strerror(errno));
			return 0;
		}
		if (asked) {
			*asked = 1;
		}
	}
	return 1;
}

int ncfg_dhcp_stop(const char *run, const char *iface, const char *family,
    const ncfg_dhcp_machine_t *machine, char *err, size_t err_size)
{
	char                recited[NCFG_DHCP_PATH_MAX];
	char                log[NCFG_DHCP_PATH_MAX];
	char                said[NCFG_ERROR_MAX];
	ncfg_dhcp_args_t    args;
	ncfg_dhcpcd_whose_t whose;
	int                 is_v4;

	if (!machine) {
		ncfg_error_set(err, err_size,
		    "a dhcp client was stopped with no machine: without dhcpcd's own run "
		    "directory netcfgd cannot tell whose client it is about to signal");
		return 0;
	}
	if (!run || run[0] == '\0' || !iface || iface[0] == '\0') {
		ncfg_error_set(err, err_size,
		    "a dhcp client was stopped without a run directory or an interface");
		return 0;
	}
	if (!family || (strcmp(family, NCFG_DHCP_FAMILY_V4) != 0 &&
	    strcmp(family, NCFG_DHCP_FAMILY_V6) != 0)) {
		ncfg_error_set(err, err_size,
		    "a dhcp client was stopped in the family `%s`, and there are two: `4` and "
		    "`6`. The family is not optional, because dhcpcd's pid file carries it and a "
		    "`-k` without one reports a client stopped that is still renewing (0070)",
		    family ? family : "");
		return 0;
	}
	is_v4 = strcmp(family, NCFG_DHCP_FAMILY_V4) == 0;

	recited[0] = '\0';
	whose = ncfg_dhcpcd_whose(run, iface, family, machine, recited, sizeof(recited));
	if (whose == NCFG_DHCPCD_THEIRS) {
		/*
		 * **Asked before the signal rather than after it**, which is this
		 * port's divergence and 0014's rule where the Rust does not apply it:
		 * `dhcpcd -k <iface>` finds a client by convention, so sending it
		 * first and checking ownership afterwards signals a stranger's client
		 * and then reports that the stop "neither reached nor disturbed" it.
		 * What netcfgd was asked for is that *its* client is not running here,
		 * and a client that was never netcfgd's satisfies that -- so this is
		 * success with a note naming the daemon, which is 0141 keeping a
		 * stranger's process a person's decision rather than this function's.
		 */
		ncfg_log_aboutf("dhcp", iface, NCFG_LOG_NOTE,
		    "not stopping the dhcpcd on %s: it recites `-f %s`, which is not netcfgd's, "
		    "so netcfgd has no client of its own to stop there", iface, recited);
	} else {
		char       *owned = NULL;
		const char *program = program_for(machine->dhcpcd_program, "dhcpcd", &owned);

		if (program) {
			char dir[NCFG_DHCP_PATH_MAX];

			if (!ncfg_backend_join(dir, sizeof(dir), run, "dhcp", err, err_size) ||
			    !ncfg_backend_make_dir(dir, 0755, err, err_size) ||
			    !ncfg_dhcp_log_path(run, iface, family, log, sizeof(log), err, err_size) ||
			    !ncfg_dhcp_dhcpcd_stop_args(program, family, iface, &args, err,
			    err_size)) {
				free(owned);
				return 0;
			}
			/*
			 * **The exit status is deliberately not read.** "dhcpcd is not
			 * running" is exit 1, and that is the ordinary answer on every
			 * machine whose client is udhcpc -- which is why the missing `-4`
			 * went unnoticed for a milestone (0070). What answers whether the
			 * stop worked is the control socket, below.
			 */
			said[0] = '\0';
			(void)ncfg_backend_run(program, args.argv, log, NULL, NULL, said,
			    sizeof(said));
			free(owned);
			if (!confirm_stopped(run, iface, family, machine, err, err_size)) {
				return 0;
			}
		} else {
			free(owned);
		}
	}

	/* The machine's patience where it sets one, which is the same figure the
	 * dhcpcd branch above uses -- one question, one knob. */
	if (!stop_recorded(run, is_v4 ? "udhcpc" : "odhcp6c", iface,
	    machine->patience_ms > 0 ? machine->patience_ms : NCFG_DHCP_STOP_PATIENCE_MS,
	    err, err_size)) {
		return 0;
	}
	/*
	 * The metric record is netcfgd's account of a *running* client, so it goes
	 * with the client. Best effort and not a failure: a stale one is caught by
	 * the route comparison, which is still there for exactly that reason.
	 */
	if (is_v4) {
		(void)ncfg_dhcp_record_metric(run, iface, NULL, NULL, 0);
	}
	return 1;
}
