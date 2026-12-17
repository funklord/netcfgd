/*
 * rules.c -- iptables' own programs, run to read and to write. rules.h.
 *
 * **Its programs rather than the kernel's blob.** x_tables answers with a
 * structure per match type, every one a decoder of its own and an unknown one
 * a bare name; the save prints all of them as they were written, and the
 * restore is the one program that reads that back (10.1034).
 */
#include "ncfg/rules.h"

#include "ncfg/base.h"
#include "ncfg/program.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEADLINE_MS 5000
#define SAVE_MAX    (1024u * 1024u)
#define RULESET_MAX (8u * 1024u * 1024u)

static const char *const names[NCFG_RULES_HOLDERS][2] = {
	{ "iptables-legacy-save", "iptables-legacy-restore" },
	{ "ip6tables-legacy-save", "ip6tables-legacy-restore" },
	{ "iptables-nft-save", "iptables-nft-restore" },
	{ "ip6tables-nft-save", "ip6tables-nft-restore" },
	{ "nft", "nft" }
};

static const char *given[NCFG_RULES_HOLDERS][2];

void ncfg_rules_programs(ncfg_rules_holder_t holder, const char *save, const char *restore)
{
	given[holder][0] = save;
	given[holder][1] = restore;
}

/* The program's path in `out`: where it is, or where it would be, so that a
 * refusal names it. */
static const char *program(ncfg_rules_holder_t holder, int restore, char *out, size_t out_size)
{
	static const char *const dirs[] = { "/usr/sbin", "/sbin" };
	size_t                   at;

	if (given[holder][restore]) {
		return given[holder][restore];
	}
	for (at = 0; at < 2u; at++) {
		(void)snprintf(out, out_size, "%s/%s", dirs[at], names[holder][restore]);
		if (access(out, X_OK) == 0) {
			return out;
		}
	}
	(void)snprintf(out, out_size, "%s/%s", dirs[0], names[holder][restore]);
	return out;
}

void ncfg_rules_free(char **lines, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		free(lines[at]);
	}
	free(lines);
}

/* Whether x_tables holds any table of this family; its names, for a person. */
static int tables_loaded(ncfg_rules_holder_t holder, const char *proc, char *out, size_t cap)
{
	char   path[512];
	char   one[64];
	FILE  *file;
	size_t used = 0;

	out[0] = '\0';
	(void)snprintf(path, sizeof(path), "%s/net/%s", proc && proc[0] ? proc : "/proc",
	    holder == NCFG_RULES_LEGACY4 ? "ip_tables_names" : "ip6_tables_names");
	file = fopen(path, "re");
	if (!file) {
		return 0;
	}
	while (fgets(one, sizeof(one), file)) {
		one[strcspn(one, "\r\n")] = '\0';
		if (one[0] && used + strlen(one) + 2u < cap) {
			used += (size_t)snprintf(out + used, cap - used, "%s%s", used ? " " : "", one);
		}
	}
	(void)fclose(file);
	return out[0] != '\0';
}

/*
 * Whether `line` opens a table that iptables-nft disowns: one by its name that
 * somebody wrote for nft. Its save says so first -- "# Table `nat' contains
 * incompatible base-chains, use 'nft' tool to list them." -- and then prints it with
 * chains and no rule, which read as a firewall of iptables' that does nothing.
 */
static int is_disowned(const char *text, const char *line)
{
	char        said[96];
	const char *at;

	if (line[0] != '*') {
		return 0;
	}
	(void)snprintf(said, sizeof(said), "# Table `%.40s' ", line + 1);
	at = strstr(text, said);
	return at && strstr(at, "incompatible") != NULL;
}

static int clean_lines(char *text, char ***lines, size_t *count)
{
	char  *copy = strdup(text);
	char  *line = text;
	size_t room = 0;
	int    passing = 0;

	if (!copy) {
		return 0;
	}

	while (line && *line) {
		char  *end = strchr(line, '\n');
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
		passing = passing || is_disowned(copy, line);
		if (line[0] != '#' && line[0] != '\0' && !passing) {
			if (*count == room) {
				char **grown;

				room = room ? room * 2u : 64u;
				grown = realloc(*lines, room * sizeof(*grown));
				if (!grown) {
					free(copy);
					return 0;
				}
				*lines = grown;
			}
			if (!((*lines)[*count] = strdup(line))) {
				free(copy);
				return 0;
			}
			(*count)++;
		}
		passing = passing && strcmp(line, "COMMIT") != 0;
		line = end ? end + 1 : NULL;
	}
	free(copy);
	return 1;
}

int ncfg_rules_read(ncfg_rules_holder_t holder, const char *proc_root, char ***lines,
    size_t *count, char *err, size_t err_size)
{
	char        path[64];
	char        tables[256] = "";
	char        why[NCFG_ERROR_MAX] = "";
	const char *argv[2] = { NULL, NULL };
	char       *text = NULL;
	const int   legacy = holder == NCFG_RULES_LEGACY4 || holder == NCFG_RULES_LEGACY6;

	*lines = NULL;
	*count = 0;
	argv[0] = program(holder, 0, path, sizeof(path));
	if (legacy ? !tables_loaded(holder, proc_root, tables, sizeof(tables))
	           : access(argv[0], X_OK) != 0) {
		return 1;
	}
	if (!ncfg_program_run(argv, NULL, SAVE_MAX, DEADLINE_MS, &text, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "%s%s%s: %s", legacy ? "legacy tables " : "iptables' rules",
		    tables, legacy ? " are loaded and could not be read" : " could not be read", why);
		return 0;
	}
	if (!clean_lines(text, lines, count)) {
		ncfg_rules_free(*lines, *count);
		*lines = NULL;
		*count = 0;
		free(text);
		ncfg_error_set(err, err_size, "out of memory reading iptables' rules");
		return 0;
	}
	free(text);
	return 1;
}

int ncfg_rules_write(ncfg_rules_holder_t holder, const char *script, char *err, size_t err_size)
{
	char        path[64];
	const char *argv[5] = { NULL, "--noflush", "-w", "4", NULL };

	argv[0] = program(holder, 1, path, sizeof(path));
	return ncfg_program_run(argv, script, 4096u, DEADLINE_MS, NULL, err, err_size);
}

int ncfg_rules_table_read(const char *family, const char *table, char **listing, char *err,
    size_t err_size)
{
	char        path[64];
	char        why[NCFG_ERROR_MAX] = "";
	const char *argv[6] = { NULL, "list", "table", family, table, NULL };

	*listing = NULL;
	argv[0] = program(NCFG_RULES_NFTABLES, 0, path, sizeof(path));
	if (ncfg_program_run(argv, NULL, SAVE_MAX, DEADLINE_MS, listing, why, sizeof(why))) {
		return 1;
	}
	if (strstr(why, "No such file or directory") && access(argv[0], X_OK) == 0) {
		return 1;
	}
	ncfg_error_set(err, err_size, "%s", why);
	return 0;
}

int ncfg_rules_ruleset(int json, char **out, char *err, size_t err_size)
{
	char        path[64];
	const char *argv[5] = { NULL, json ? "-j" : "-a", "list", "ruleset", NULL };

	argv[0] = program(NCFG_RULES_NFTABLES, 0, path, sizeof(path));
	return ncfg_program_run(argv, NULL, RULESET_MAX, DEADLINE_MS, out, err, err_size);
}

int ncfg_rules_table_delete(const char *family, const char *table, char *err, size_t err_size)
{
	char        path[64];
	const char *argv[6] = { NULL, "delete", "table", family, table, NULL };

	argv[0] = program(NCFG_RULES_NFTABLES, 1, path, sizeof(path));
	return ncfg_program_run(argv, NULL, 4096u, DEADLINE_MS, NULL, err, err_size);
}

int ncfg_rules_table_load(const char *listing, char *err, size_t err_size)
{
	char        path[64];
	const char *argv[4] = { NULL, "-f", "-", NULL };

	argv[0] = program(NCFG_RULES_NFTABLES, 1, path, sizeof(path));
	return ncfg_program_run(argv, listing, 4096u, DEADLINE_MS, NULL, err, err_size);
}
