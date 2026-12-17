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
 * **Read by iptables' own save program, the one place observation runs one**
 * (`sys/rules.c` says why). So it is bounded:
 *
 *   - run only where a legacy table is loaded at all, or where nftables holds a
 *     table iptables keeps there, so on every other machine nothing runs;
 *   - at most every 30 s, the last answer kept between, unless `replaces` has
 *     just changed what is there;
 *   - with a deadline and a ceiling.
 *
 * What it reads is shown to a person, and compared with `firewall {
 * replaces }` (10.1057).
 */
#include "ncfg/observe.h"

#include "ncfg/base.h"
#include "ncfg/observed.h"
#include "ncfg/replaced.h"
#include "ncfg/rules.h"
#include "ncfg/state.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define LEGACY_EVERY_S 30
#define RECORDS_MAX    (4u * 1024u * 1024u)

typedef struct {
	char   **lines;
	size_t   count;
	int64_t  at;           /* monotonic seconds of the last read; 0 never */
} kept_t;

static kept_t          kept[4]; /* by holder, the four that are iptables' */
static struct timespec records_changed;

static void forget(void)
{
	size_t at;

	for (at = 0; at < 4u; at++) {
		ncfg_rules_free(kept[at].lines, kept[at].count);
		memset(&kept[at], 0, sizeof(kept[at]));
	}
}

void ncfg_observe_rules_moved(void)
{
	/* What was read stays until it is read again: a failure to is told from
	 * an empty firewall by it. */
	kept[NCFG_RULES_NFT4].at = 0;
	kept[NCFG_RULES_NFT6].at = 0;
}

void ncfg_observe_legacy_programs(const char *ipv4, const char *ipv6)
{
	ncfg_rules_programs(NCFG_RULES_LEGACY4, ipv4, NULL);
	ncfg_rules_programs(NCFG_RULES_LEGACY6, ipv6, NULL);
	forget();
}

static int64_t now_s(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec + 1;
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
			ncfg_rules_free(*to, at);
			*to = NULL;
			return 0;
		}
	}
	*to_count = count;
	return 1;
}

/* Whether nftables holds a table that iptables keeps there for this family. */
static int in_nftables(const ncfg_observed_t *observed, const char *family)
{
	static const char *const tables[] = { "filter", "nat", "mangle", "raw", "security" };
	size_t                   list;
	size_t                   at;
	size_t                   t;

	for (list = 0; list < 2u; list++) {
		char *const *seen = list ? observed->nat_conflicts : observed->filter_neighbours;
		const size_t count = list ? observed->nat_conflict_count : observed->filter_neighbour_count;

		for (at = 0; at < count; at++) {
			for (t = 0; t < sizeof(tables) / sizeof(tables[0]); t++) {
				char         name[32];
				const size_t length = (size_t)snprintf(name, sizeof(name), "%s %s", family,
				    tables[t]);

				if (strncmp(seen[at], name, length) == 0 &&
				    (seen[at][length] == '/' || seen[at][length] == '\0')) {
					return 1;
				}
			}
		}
	}
	return 0;
}

int ncfg_observe_replaced(ncfg_observed_t *observed, const char *run_dir, char *err,
    size_t err_size)
{
	char        dir[NCFG_OBSERVE_ROOT_MAX];
	char        path[NCFG_OBSERVE_ROOT_MAX + 32];
	struct stat now;
	char       *text;
	FILE       *file;
	size_t      length;
	int         ok = 1;

	ncfg_rules_free(observed->firewall_replaced, observed->firewall_replaced_count);
	observed->firewall_replaced = NULL;
	observed->firewall_replaced_count = 0;
	if (!ncfg_state_kept_dir(run_dir, dir, sizeof(dir))) {
		return 1;
	}
	(void)snprintf(path, sizeof(path), "%s/%s", dir, NCFG_REPLACED_FILE);
	memset(&now, 0, sizeof(now));
	file = fopen(path, "re");
	if (file && fstat(fileno(file), &now) == 0 && (uint64_t)now.st_size <= RECORDS_MAX &&
	    (text = malloc((size_t)now.st_size + 1u)) != NULL) {
		length = fread(text, 1u, (size_t)now.st_size, file);
		text[length] = '\0';
		ok = ncfg_replaced_entries(text, &observed->firewall_replaced,
		    &observed->firewall_replaced_count);
		free(text);
	}
	if (file) {
		(void)fclose(file);
	}
	/* Something was just taken out or put back, so what was read before that
	 * is not what is there. */
	if (now.st_mtim.tv_sec != records_changed.tv_sec ||
	    now.st_mtim.tv_nsec != records_changed.tv_nsec) {
		records_changed = now.st_mtim;
		forget();
	}
	if (!ok) {
		ncfg_error_set(err, err_size, "out of memory reading what the firewall replaced");
	}
	return ok;
}

int ncfg_observe_legacy_firewall(ncfg_observed_t *observed, const ncfg_observe_roots_t *roots,
    char *err, size_t err_size)
{
	char        ***fields[4] = { &observed->iptables_legacy, &observed->ip6tables_legacy,
		&observed->iptables_nft, &observed->ip6tables_nft };
	size_t        *counts[4] = { &observed->iptables_legacy_count,
		&observed->ip6tables_legacy_count, &observed->iptables_nft_count,
		&observed->ip6tables_nft_count };
	const int64_t  now = now_s();
	int            holder;

	(void)err;
	(void)err_size;
	for (holder = 0; holder < 4; holder++) {
		kept_t *keep = &kept[holder];

		ncfg_rules_free(*fields[holder], *counts[holder]);
		*fields[holder] = NULL;
		*counts[holder] = 0;
		if (holder >= NCFG_RULES_NFT4 && !in_nftables(observed,
		        holder == NCFG_RULES_NFT4 ? "ip" : "ip6")) {
			ncfg_rules_free(keep->lines, keep->count);
			memset(keep, 0, sizeof(*keep));
			continue;
		}
		if (keep->at == 0 || now - keep->at >= LEGACY_EVERY_S) {
			char **lines = NULL;
			size_t count = 0;
			char   why[NCFG_ERROR_MAX] = "";

			keep->at = now;
			if (ncfg_rules_read((ncfg_rules_holder_t)holder, roots ? roots->proc : NULL, &lines,
			        &count, why, sizeof(why))) {
				ncfg_rules_free(keep->lines, keep->count);
				keep->lines = lines;
				keep->count = count;
				if (count == 0u && holder < NCFG_RULES_NFT4) {
					keep->at = 0; /* asking again costs one open */
				}
			} else if (keep->count == 0u) {
				/* Said rather than shown empty: an empty list reads as no
				 * firewall, on a machine whose kernel holds one. */
				char **one = calloc(1u, sizeof(*one));

				if (one && (one[0] = strdup(why))) {
					keep->lines = one;
					keep->count = 1u;
				} else {
					free(one);
				}
			}
		}
		/* Out of memory is an observation without these lines, not a failed
		 * one. */
		(void)copy_lines(keep->lines, keep->count, fields[holder], counts[holder]);
	}
	return 1;
}
