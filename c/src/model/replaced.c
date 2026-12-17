/*
 * replaced.c -- the text of taking iptables' rules out and putting them back.
 * replaced.h says what it is for.
 *
 * THE RECORD
 *     @ iptables-legacy4 filter INPUT DROP
 *     -A INPUT -i lo -j ACCEPT
 *     ? -A INPUT -j f2b-sshd
 *   A line of its own per chain, its rules under it as the save printed them.
 *   `?` is a rule that jumps to a chain that was not netcfgd's to take: it
 *   goes back only where that chain is still there. A table of nft's own has
 *   `-` for the policy and its listing under it. No save and no listing has a
 *   line that starts with `@`.
 */
#include "ncfg/replaced.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WORD_MAX_ 128

static const char *const tags[NCFG_RULES_HOLDERS] = { "iptables-legacy4", "iptables-legacy6",
	"iptables-nft4", "iptables-nft6", "nftables" };

static int word_ok(const char *text, size_t length)
{
	size_t at;

	for (at = 0; at < length; at++) {
		if (!isalnum((unsigned char)text[at]) && !strchr("_.+-", text[at])) {
			return 0;
		}
	}
	return length > 0u && length < 64u && text[0] != '-';
}

int ncfg_replaces_valid(const char *entry)
{
	const char *rest;
	const char *slash;

	if (!entry) {
		return 0;
	}
	if (strncmp(entry, "iptables:", 9u) == 0 || strncmp(entry, "nftables:", 9u) == 0) {
		rest = entry + 9;
		slash = strchr(rest, '/');
		return slash && word_ok(rest, (size_t)(slash - rest)) && word_ok(slash + 1, strlen(slash + 1));
	}
	return 0;
}

static int listed(const char *const *entries, size_t count, const char *entry)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(entries[at], entry) == 0) {
			return 1;
		}
	}
	return 0;
}

static int chain_listed(const char *const *entries, size_t count, const char *table,
    const char *chain)
{
	char entry[WORD_MAX_ * 2];

	(void)snprintf(entry, sizeof(entry), "iptables:%s/%s", table, chain);
	return listed(entries, count, entry);
}

/* One blank-ended word of `*from` into `out`, and past it; quotes are one
 * word, kept as they are. 0 at the end. */
static int next_word(const char **from, char *out, size_t out_size)
{
	const char *at = *from;
	size_t      put = 0;
	int         quoted = 0;

	while (*at == ' ') {
		at++;
	}
	if (!*at) {
		return 0;
	}
	while (*at && (quoted || *at != ' ')) {
		if (*at == '\\' && quoted && at[1]) {
			if (put + 1u < out_size) {
				out[put++] = *at;
			}
			at++;
		} else if (*at == '"') {
			quoted = !quoted;
		}
		if (put + 1u < out_size) {
			out[put++] = *at;
		}
		at++;
	}
	out[put] = '\0';
	*from = at;
	return 1;
}

/* `-A CHAIN ... -j TARGET`: the chain, and the target or "". 0 for a line
 * that is no rule. */
static int rule_words(const char *line, char *chain, char *target)
{
	char word[WORD_MAX_];
	int  jump = 0;

	target[0] = '\0';
	if (strncmp(line, "-A ", 3u) != 0) {
		return 0;
	}
	line += 3;
	if (!next_word(&line, chain, WORD_MAX_)) {
		return 0;
	}
	while (next_word(&line, word, sizeof(word))) {
		if (jump) {
			(void)snprintf(target, WORD_MAX_, "%s", word);
			return 1;
		}
		jump = strcmp(word, "-j") == 0 || strcmp(word, "-g") == 0;
	}
	return 1;
}

/* `:CHAIN POLICY`: 0 for any other line. */
static int chain_words(const char *line, char *chain, char *policy)
{
	if (line[0] != ':') {
		return 0;
	}
	line++;
	return next_word(&line, chain, WORD_MAX_) && next_word(&line, policy, WORD_MAX_);
}

/* The lines of one table, as a half-open range after its `*TABLE`. */
static int table_range(const char *const *lines, size_t count, const char *table, size_t *from,
    size_t *to)
{
	size_t at;

	for (at = 0; at < count && !(lines[at][0] == '*' && strcmp(lines[at] + 1, table) == 0); at++) {
	}
	if (at == count) {
		return 0;
	}
	*from = ++at;
	while (at < count && lines[at][0] != '*') {
		at++;
	}
	*to = at;
	return 1;
}

static int is_own_chain(const char *const *lines, size_t from, size_t to, const char *name)
{
	char   chain[WORD_MAX_];
	char   policy[WORD_MAX_];
	size_t at;

	for (at = from; at < to; at++) {
		if (chain_words(lines[at], chain, policy) && strcmp(chain, name) == 0) {
			return policy[0] == '-';
		}
	}
	return 0;
}

/* Whether the rule stays in a base chain that is named: it goes to a chain
 * that is not, which is somebody else's. */
static int stays(const char *const *lines, size_t from, size_t to, const char *table,
    const char *target, const char *const *replaces, size_t replaces_count)
{
	return target[0] && is_own_chain(lines, from, to, target) &&
	    !chain_listed(replaces, replaces_count, table, target);
}

/* Whether a chain of the operator's own is still gone to by a rule that
 * stays: then it stays too, rules and all. */
static int still_used(const char *const *lines, size_t from, size_t to, const char *table,
    const char *name, const char *const *replaces, size_t replaces_count)
{
	char   chain[WORD_MAX_];
	char   target[WORD_MAX_];
	size_t at;

	for (at = from; at < to; at++) {
		if (rule_words(lines[at], chain, target) && strcmp(target, name) == 0 &&
		    !chain_listed(replaces, replaces_count, table, chain)) {
			return 1;
		}
	}
	return 0;
}

int ncfg_replaced_take_out(ncfg_rules_holder_t holder, const char *const *lines, size_t count,
    const char *const *replaces, size_t replaces_count, ncfg_buf_t *script, ncfg_buf_t *records)
{
	size_t start;

	for (start = 0; start < count; start++) {
		const char *table = lines[start] + 1;
		ncfg_buf_t  body;
		ncfg_buf_t  ends;
		ncfg_buf_t  chains;
		size_t      from;
		size_t      to;
		size_t      at;

		if (lines[start][0] != '*' || !table_range(lines, count, table, &from, &to)) {
			continue;
		}
		ncfg_buf_init(&body, 0);
		ncfg_buf_init(&ends, 0);
		ncfg_buf_init(&chains, 0);
		for (at = from; at < to; at++) {
			char   chain[WORD_MAX_];
			char   policy[WORD_MAX_];
			char   of[WORD_MAX_];
			char   target[WORD_MAX_];
			size_t each;
			int    going = 0;
			int    base;

			if (!chain_words(lines[at], chain, policy) ||
			    !chain_listed(replaces, replaces_count, table, chain)) {
				continue;
			}
			base = policy[0] != '-';
			if (!base && still_used(lines, from, to, table, chain, replaces, replaces_count)) {
				continue;
			}
			for (each = from; each < to; each++) {
				going = going || (rule_words(lines[each], of, target) && strcmp(of, chain) == 0 &&
				    !(base && stays(lines, from, to, table, target, replaces, replaces_count)));
			}
			if (!going && base && strcmp(policy, "ACCEPT") == 0) {
				continue;
			}
			if (base) {
				ncfg_buf_addf(&chains, ":%s ACCEPT [0:0]\n", chain);
			}
			ncfg_buf_addf(&body, "-F %s\n", chain);
			if (!base) {
				ncfg_buf_addf(&ends, "-X %s\n", chain);
			}
			if (records) {
				ncfg_buf_addf(records, "@ %s %s %s %s\n", tags[holder], table, chain, policy);
			}
			for (each = from; each < to; each++) {
				int kept;

				if (!rule_words(lines[each], of, target) || strcmp(of, chain) != 0) {
					continue;
				}
				kept = stays(lines, from, to, table, target, replaces, replaces_count);
				if (records) {
					ncfg_buf_addf(records, "%s%s\n", kept ? "? " : "", lines[each]);
				}
				if (kept && base) {
					ncfg_buf_addf(&body, "%s\n", lines[each]);
				}
			}
		}
		if (body.length) {
			ncfg_buf_addf(script, "*%s\n%s%s%sCOMMIT\n", table, ncfg_buf_text(&chains),
			    ncfg_buf_text(&body), ncfg_buf_text(&ends));
		}
		if (ncfg_buf_failed(&body) || ncfg_buf_failed(&ends) || ncfg_buf_failed(&chains)) {
			ncfg_buf_free(&body);
			ncfg_buf_free(&ends);
			ncfg_buf_free(&chains);
			return 0;
		}
		ncfg_buf_free(&body);
		ncfg_buf_free(&ends);
		ncfg_buf_free(&chains);
	}
	return !ncfg_buf_failed(script) && !(records && ncfg_buf_failed(records));
}

/* ------------------------------------------------------------------------ *
 * The records
 * ------------------------------------------------------------------------ */

typedef struct {
	int         holder;
	char        table[WORD_MAX_]; /* or nft's family */
	char        chain[WORD_MAX_]; /* or nft's table */
	char        policy[WORD_MAX_];
	char        entry[WORD_MAX_ * 2 + 16];
	const char *start;            /* the `@` */
	const char *body;             /* the line after it */
	const char *end;              /* past the last line */
} record_t;

/* The record at or after `*from`, and past it. 0 at the end. */
static int next_record(const char **from, record_t *out)
{
	const char *at = *from;

	while (at && *at) {
		const char *line = at;
		const char *end = strchr(at, '\n');
		char        head[WORD_MAX_ * 5];
		char        tag[WORD_MAX_];
		const char *words = head;
		int         holder;

		at = end ? end + 1 : at + strlen(at);
		if (line[0] != '@' || line[1] != ' ') {
			continue;
		}
		(void)snprintf(head, sizeof(head), "%.*s", (int)((end ? end : at) - line - 2), line + 2);
		if (!next_word(&words, tag, sizeof(tag)) || !next_word(&words, out->table, WORD_MAX_) ||
		    !next_word(&words, out->chain, WORD_MAX_) ||
		    !next_word(&words, out->policy, WORD_MAX_)) {
			continue;
		}
		for (holder = 0; holder < NCFG_RULES_HOLDERS && strcmp(tags[holder], tag) != 0; holder++) {
		}
		if (holder == NCFG_RULES_HOLDERS) {
			continue;
		}
		out->holder = holder;
		(void)snprintf(out->entry, sizeof(out->entry), "%s:%s/%s",
		    holder == NCFG_RULES_NFTABLES ? "nftables" : "iptables", out->table, out->chain);
		out->start = line;
		out->body = at;
		while (*at && !(at[0] == '@' && at[1] == ' ')) {
			const char *next = strchr(at, '\n');

			at = next ? next + 1 : at + strlen(at);
		}
		out->end = at;
		*from = at;
		return 1;
	}
	return 0;
}

int ncfg_replaced_entries(const char *records, char ***entries, size_t *count)
{
	record_t record;

	*entries = NULL;
	*count = 0;
	while (records && next_record(&records, &record)) {
		char **grown;

		if (listed((const char *const *)*entries, *count, record.entry)) {
			continue;
		}
		grown = realloc(*entries, (*count + 1u) * sizeof(*grown));
		if (!grown || !(*entries = grown, grown[*count] = strdup(record.entry))) {
			while (*count) {
				free((*entries)[--*count]);
			}
			free(*entries);
			*entries = NULL;
			return 0;
		}
		(*count)++;
	}
	return 1;
}

int ncfg_replaced_holds(const char *records, ncfg_rules_holder_t holder, const char *entry)
{
	record_t record;

	while (records && next_record(&records, &record)) {
		if (record.holder == (int)holder && strcmp(record.entry, entry) == 0) {
			return 1;
		}
	}
	return 0;
}

int ncfg_replaced_keep(const char *records, const char *const *still, size_t still_count,
    ncfg_buf_t *out)
{
	record_t record;

	while (records && next_record(&records, &record)) {
		if (listed(still, still_count, record.entry)) {
			ncfg_buf_addf(out, "%.*s", (int)(record.end - record.start), record.start);
		}
	}
	return !ncfg_buf_failed(out);
}

void ncfg_replaced_record_table(const char *entry, const char *listing, ncfg_buf_t *records)
{
	const char *slash = strchr(entry, '/');

	ncfg_buf_addf(records, "@ nftables %.*s %s -\n%s%s", (int)(slash - entry - 9), entry + 9,
	    slash + 1, listing,
	    listing[0] && listing[strlen(listing) - 1u] != '\n' ? "\n" : "");
}

/* Whether something has loaded rules of its own into the table since: a base
 * chain among the records holds a rule that does not merely jump away. */
static int loaded_again(const char *records, ncfg_rules_holder_t holder, const char *table,
    const char *const *lines, size_t from, size_t to)
{
	record_t record;

	while (next_record(&records, &record)) {
		size_t at;

		if (record.holder != (int)holder || strcmp(record.table, table) != 0 ||
		    record.policy[0] == '-') {
			continue;
		}
		for (at = from; at < to; at++) {
			char chain[WORD_MAX_];
			char target[WORD_MAX_];

			if (rule_words(lines[at], chain, target) && strcmp(chain, record.chain) == 0 &&
			    !is_own_chain(lines, from, to, target)) {
				return 1;
			}
		}
	}
	return 0;
}

static int body_has(const record_t *record, const char *line)
{
	const char *at = record->body;
	const size_t length = strlen(line);

	while (at < record->end) {
		const char *end = strchr(at, '\n');
		const char *text = at[0] == '?' ? at + 2 : at;

		if (!end) {
			end = record->end;
		}
		if ((size_t)(end - text) == length && strncmp(text, line, length) == 0) {
			return 1;
		}
		at = end + 1;
	}
	return 0;
}

int ncfg_replaced_put_back(const char *records, ncfg_rules_holder_t holder,
    const char *const *lines, size_t count, const char *const *still, size_t still_count,
    ncfg_buf_t *script)
{
	const char *from_here = records;
	record_t    first;
	char        done[8][WORD_MAX_];
	size_t      done_count = 0;

	/* A table at a time, each where its first record is met. */
	while (records && next_record(&from_here, &first)) {
		const char *walk = records;
		record_t    record;
		ncfg_buf_t  chains;
		ncfg_buf_t  rules;
		size_t      from = 0;
		size_t      to = 0;
		size_t      at;
		int         seen = 0;

		for (at = 0; at < done_count; at++) {
			seen = seen || strcmp(done[at], first.table) == 0;
		}
		if (first.holder != (int)holder || seen || done_count == 8u) {
			continue;
		}
		(void)snprintf(done[done_count++], WORD_MAX_, "%s", first.table);
		(void)table_range(lines, count, first.table, &from, &to);
		if (loaded_again(records, holder, first.table, lines, from, to)) {
			continue;
		}
		ncfg_buf_init(&chains, 0);
		ncfg_buf_init(&rules, 0);
		while (next_record(&walk, &record)) {
			const char *line = record.body;

			if (record.holder != (int)holder || strcmp(record.table, first.table) != 0 ||
			    listed(still, still_count, record.entry)) {
				continue;
			}
			ncfg_buf_addf(&chains, ":%s %s [0:0]\n", record.chain, record.policy);
			if (record.policy[0] != '-') {
				ncfg_buf_addf(&rules, "-F %s\n", record.chain);
				/* What another program has put there since goes first, where
				 * such a program puts it. */
				for (at = from; at < to; at++) {
					char chain[WORD_MAX_];
					char target[WORD_MAX_];

					if (rule_words(lines[at], chain, target) &&
					    strcmp(chain, record.chain) == 0 && !body_has(&record, lines[at])) {
						ncfg_buf_addf(&rules, "%s\n", lines[at]);
					}
				}
			}
			while (line < record.end) {
				const char *end = strchr(line, '\n');
				const char *text = line[0] == '?' ? line + 2 : line;
				char        one[2048];
				char        chain[WORD_MAX_];
				char        target[WORD_MAX_];

				if (!end) {
					end = record.end;
				}
				if ((size_t)(end - text) < sizeof(one)) {
					(void)snprintf(one, sizeof(one), "%.*s", (int)(end - text), text);
					if (line[0] != '?' || (rule_words(one, chain, target) &&
					        is_own_chain(lines, from, to, target))) {
						ncfg_buf_addf(&rules, "%s\n", one);
					}
				}
				line = end + 1;
			}
		}
		if (chains.length) {
			ncfg_buf_addf(script, "*%s\n%s%sCOMMIT\n", first.table, ncfg_buf_text(&chains),
			    ncfg_buf_text(&rules));
		}
		at = ncfg_buf_failed(&chains) || ncfg_buf_failed(&rules);
		ncfg_buf_free(&chains);
		ncfg_buf_free(&rules);
		if (at) {
			return 0;
		}
	}
	return !ncfg_buf_failed(script);
}
