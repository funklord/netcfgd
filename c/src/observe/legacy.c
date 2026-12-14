/*
 * legacy.c -- the firewall legacy iptables holds, read for a person to see
 * (project.md 10.1034).
 *
 * netcfgd reads firewalls through nftables, its own table and the base chains
 * of others at the hooks it uses. A machine whose filtering is legacy
 * iptables -- x_tables, as `iptables -V` says `(legacy)`, the ml350's -- holds
 * none of that in nftables, so the window's firewall view showed an empty
 * `inet filter` and policies of `accept` on a machine whose INPUT drops. The
 * holder: "doesn't show anything from iptables".
 *
 * **Read by `iptables-legacy-save`, the one place observation runs a
 * program.** The kernel's own answer (`IPT_SO_GET_ENTRIES`) is a blob of
 * per-match structures, every match type a decoder of its own and an unknown
 * one a bare name; the save program prints all of them as the operator wrote
 * them, which is what is to be shown. So it is bounded instead:
 *
 *   - run only where a legacy table is loaded at all (`/proc/net/
 *     ip_tables_names`, which root reads and the save program reads too), so
 *     on every other machine nothing runs;
 *   - at most every 30 s, the last answer kept between;
 *   - 5 s and 256 KiB at most, its own process group ended past either;
 *   - counters and the save program's dated comments taken out, so an
 *     unchanged firewall is an unchanged observation.
 *
 * What it reads is shown and nothing else: no plan reads these lines.
 */
#include "ncfg/observe.h"

#include "ncfg/observed.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LEGACY_EVERY_S     30
#define LEGACY_DEADLINE_MS 5000
#define LEGACY_MAX         (256u * 1024u)

typedef struct {
	const char *tables;        /* under /proc */
	const char *programs[3];
} family_t;

static family_t families[2] = {
	{ "net/ip_tables_names",
	    { "/usr/sbin/iptables-legacy-save", "/sbin/iptables-legacy-save", NULL } },
	{ "net/ip6_tables_names",
	    { "/usr/sbin/ip6tables-legacy-save", "/sbin/ip6tables-legacy-save", NULL } },
};

typedef struct {
	char   **lines;
	size_t   count;
	int64_t  at;           /* monotonic seconds of the last read; 0 never */
} kept_t;

static void lines_free(char **lines, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		free(lines[at]);
	}
	free(lines);
}

static kept_t kept[2];

void ncfg_observe_legacy_programs(const char *ipv4, const char *ipv6)
{
	size_t f;

	families[0].programs[0] = ipv4;
	families[0].programs[1] = NULL;
	families[1].programs[0] = ipv6;
	families[1].programs[1] = NULL;
	for (f = 0; f < 2u; f++) {
		lines_free(kept[f].lines, kept[f].count);
		kept[f].lines = NULL;
		kept[f].count = 0;
		kept[f].at = 0;
	}
}

static int64_t now_s(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec + 1;
}

/* The legacy tables the kernel holds of this family, space-separated into
 * `names`: 0 where there are none, or the names file cannot be read. */
static int tables_loaded(const char *proc, const char *name, char *names, size_t cap)
{
	char   path[NCFG_OBSERVE_ROOT_MAX + 64];
	char   one[64];
	FILE  *file;
	size_t used = 0;

	names[0] = '\0';
	(void)snprintf(path, sizeof(path), "%s/%s", proc, name);
	file = fopen(path, "re");
	if (!file) {
		return 0;
	}
	while (fgets(one, sizeof(one), file)) {
		one[strcspn(one, "\r\n")] = '\0';
		if (one[0] && used + strlen(one) + 2u < cap) {
			used += (size_t)snprintf(names + used, cap - used, "%s%s", used ? " " : "", one);
		}
	}
	(void)fclose(file);
	return names[0] != '\0';
}

/* The program's whole output, NUL-ended, or NULL: not run, failed, too long
 * or too slow. */
static char *run_save(const char *program)
{
	int      out[2];
	pid_t    child;
	char    *text;
	size_t   used = 0;
	int      status = 0;
	int64_t  waited = 0;
	int      ok = 1;

	if (access(program, X_OK) != 0 || pipe(out) != 0) {
		return NULL;
	}
	(void)fcntl(out[0], F_SETFD, FD_CLOEXEC);
	child = fork();
	if (child < 0) {
		(void)close(out[0]);
		(void)close(out[1]);
		return NULL;
	}
	if (child == 0) {
		char *argv[2];
		int   null = open("/dev/null", O_RDWR);

		(void)setpgid(0, 0);
		if (null >= 0) {
			(void)dup2(null, 0);
			(void)dup2(null, 2);
		}
		(void)dup2(out[1], 1);
		argv[0] = (char *)(uintptr_t)(const void *)program;
		argv[1] = NULL;
		(void)execv(program, argv);
		_exit(127);
	}
	(void)setpgid(child, child);
	(void)close(out[1]);
	text = malloc(LEGACY_MAX + 1u);
	if (!text) {
		ok = 0;
	}
	while (ok) {
		struct pollfd look = { .fd = out[0], .events = POLLIN, .revents = 0 };
		const int     ready = poll(&look, 1, 100);
		ssize_t       got;

		if (ready < 0 && errno != EINTR) {
			ok = 0;
			break;
		}
		if (ready <= 0) {
			waited += 100;
			if (waited >= LEGACY_DEADLINE_MS) {
				ok = 0;
			}
			continue;
		}
		if (used >= LEGACY_MAX) {
			ok = 0;
			break;
		}
		got = read(out[0], text + used, LEGACY_MAX - used);
		if (got < 0 && errno == EINTR) {
			continue;
		}
		if (got <= 0) {
			break;
		}
		used += (size_t)got;
	}
	(void)close(out[0]);
	if (!ok) {
		(void)kill(-child, SIGKILL);
	}
	(void)waitpid(child, &status, 0);
	if (!ok || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		free(text);
		return NULL;
	}
	text[used] = '\0';
	return text;
}

/* The save program's text as lines, without its dated comments and without
 * the counters a chain line ends with. 0 on out of memory. */
static int clean_lines(char *text, char ***lines, size_t *count)
{
	char *line = text;

	*lines = NULL;
	*count = 0;
	while (line && *line) {
		char  *end = strchr(line, '\n');
		char **grown;
		size_t length;

		if (end) {
			*end = '\0';
		}
		length = strlen(line);
		/* `:INPUT DROP [21:1544]`: the counters move with every packet. */
		if (line[0] == ':' && length > 0u && line[length - 1u] == ']') {
			char *open = strrchr(line, '[');

			if (open && open > line && open[-1] == ' ') {
				open[-1] = '\0';
			}
		}
		if (line[0] != '#' && line[0] != '\0') {
			grown = realloc(*lines, (*count + 1u) * sizeof(**lines));
			if (!grown) {
				lines_free(*lines, *count);
				*lines = NULL;
				*count = 0;
				return 0;
			}
			*lines = grown;
			if (!((*lines)[*count] = strdup(line))) {
				lines_free(*lines, *count);
				*lines = NULL;
				*count = 0;
				return 0;
			}
			(*count)++;
		}
		line = end ? end + 1 : NULL;
	}
	return 1;
}

static int copy_lines(char **from, size_t count, char ***to, size_t *to_count)
{
	size_t at;

	*to = NULL;
	*to_count = 0;
	if (count == 0u) {
		return 1;
	}
	if (!(*to = calloc(count, sizeof(**to)))) {
		return 0;
	}
	for (at = 0; at < count; at++) {
		if (!((*to)[at] = strdup(from[at]))) {
			lines_free(*to, at);
			*to = NULL;
			return 0;
		}
	}
	*to_count = count;
	return 1;
}

int ncfg_observe_legacy_firewall(ncfg_observed_t *observed, const ncfg_observe_roots_t *roots,
    char *err, size_t err_size)
{
	const char   *proc = roots && roots->proc[0] ? roots->proc : "/proc";
	const int64_t now = now_s();
	size_t        f;

	(void)err;
	(void)err_size;
	for (f = 0; f < 2u; f++) {
		char  ***field = f == 0u ? &observed->iptables_legacy : &observed->ip6tables_legacy;
		size_t  *field_count = f == 0u ? &observed->iptables_legacy_count
		                               : &observed->ip6tables_legacy_count;

		lines_free(*field, *field_count);
		*field = NULL;
		*field_count = 0;
		char names[256];

		if (!tables_loaded(proc, families[f].tables, names, sizeof(names))) {
			lines_free(kept[f].lines, kept[f].count);
			kept[f].lines = NULL;
			kept[f].count = 0;
			kept[f].at = 0;
			continue;
		}
		if (kept[f].at == 0 || now - kept[f].at >= LEGACY_EVERY_S) {
			size_t p;
			char  *text = NULL;

			for (p = 0; !text && families[f].programs[p]; p++) {
				text = run_save(families[f].programs[p]);
			}
			kept[f].at = now;
			if (text) {
				char  **lines;
				size_t  count;

				if (clean_lines(text, &lines, &count)) {
					lines_free(kept[f].lines, kept[f].count);
					kept[f].lines = lines;
					kept[f].count = count;
				}
				free(text);
			} else if (kept[f].count == 0u) {
				/* Said rather than shown empty: an empty list reads as no
				 * firewall, on a machine whose kernel holds one. */
				char  line[400];
				char **one = calloc(1u, sizeof(*one));

				(void)snprintf(line, sizeof(line),
				    "legacy tables %s are loaded, and %s could not be run to read them", names,
				    families[f].programs[0]);
				if (one && (one[0] = strdup(line))) {
					kept[f].lines = one;
					kept[f].count = 1u;
				} else {
					free(one);
				}
			}
		}
		/* Out of memory is an observation without these lines, not a failed
		 * one: nothing plans by them. */
		(void)copy_lines(kept[f].lines, kept[f].count, field, field_count);
	}
	return 1;
}
