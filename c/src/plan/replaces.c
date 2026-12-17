/*
 * replaces.c -- the other firewalls' chains that `firewall { replaces }` names
 * (project.md 10.1057).
 *
 * The text of it is `model/replaced.c`'s, asked here for whether there is
 * anything to take out: the same function the executor runs, so a plan with
 * nothing to do and an apply that did it cannot disagree.
 */
#include "plan_internal.h"

#include "ncfg/buf.h"
#include "ncfg/replaced.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ncfg_plan_planned(const ncfg_builder_t *builder, int kind, uint32_t *id)
{
	size_t at;

	for (at = 0; at < builder->plan->action_count; at++) {
		if (builder->plan->actions[at].op.kind == kind) {
			*id = builder->plan->actions[at].id;
			return 1;
		}
	}
	return 0;
}

/* Whether iptables holds the chain with nothing in it: no rule, and a policy
 * that accepts. What `iptables-nft` leaves of every table it has touched. */
static int is_empty(const ncfg_observed_t *observed, int six, const char *table, size_t length,
    const char *chain)
{
	char *const *lines = six ? observed->ip6tables_nft : observed->iptables_nft;
	const size_t count = six ? observed->ip6tables_nft_count : observed->iptables_nft_count;
	const size_t chain_length = strcspn(chain, " ");
	size_t       at;
	int          inside = 0;
	int          accepts = 0;

	for (at = 0; at < count; at++) {
		const char *line = lines[at];

		if (line[0] == '*') {
			inside = strlen(line + 1) == length && strncmp(line + 1, table, length) == 0;
		} else if (inside && line[0] == ':' && strncmp(line + 1, chain, chain_length) == 0 &&
		           strcmp(line + 1 + chain_length, " ACCEPT") == 0) {
			accepts = 1;
		} else if (inside && strncmp(line, "-A ", 3u) == 0 &&
		           strncmp(line + 3, chain, chain_length) == 0 && line[3 + chain_length] == ' ') {
			return 0;
		}
	}
	return accepts;
}

int ncfg_plan_neighbour_is_quiet(const ncfg_observed_t *observed, const ncfg_firewall_t *firewall,
    const char *seen)
{
	const char *blank = strchr(seen, ' ');
	const char *slash = blank ? strchr(blank, '/') : NULL;
	const int   six = strncmp(seen, "ip6 ", 4u) == 0;
	const int   iptables = six || strncmp(seen, "ip ", 3u) == 0;
	size_t      at;

	if (!slash) {
		return 0;
	}
	if (iptables && is_empty(observed, six, blank + 1, (size_t)(slash - blank - 1), slash + 1)) {
		return 1;
	}
	for (at = 0; firewall && at < firewall->replace_count; at++) {
		char entry[256];

		/* Seen as `ip filter/INPUT (input)`. */
		(void)snprintf(entry, sizeof(entry), "iptables:%.*s", (int)strcspn(blank + 1, " "),
		    blank + 1);
		if (iptables && strcmp(firewall->replaces[at], entry) == 0) {
			return 1;
		}
		(void)snprintf(entry, sizeof(entry), "nftables:%.*s/%.*s", (int)(blank - seen), seen,
		    (int)(slash - blank - 1), blank + 1);
		if (strcmp(firewall->replaces[at], entry) == 0) {
			return 1;
		}
	}
	return 0;
}

int ncfg_plan_table_is_replaced(const ncfg_firewall_t *firewall, const char *seen)
{
	const size_t family = strcspn(seen, " ");
	size_t       at;

	for (at = 0; seen[family] && firewall && at < firewall->replace_count; at++) {
		const char *entry = firewall->replaces[at];

		if (strncmp(entry, "nftables:", 9u) == 0 && strncmp(entry + 9, seen, family) == 0 &&
		    entry[9u + family] == '/' && strcmp(entry + 10u + family, seen + family + 1u) == 0) {
			return 1;
		}
	}
	return 0;
}

/* The table `nat` is iptables' where its saves say so, and then it translates a
 * source by a rule of POSTROUTING or not at all. One nobody's save has is a
 * table of nft's own by that name. */
int ncfg_plan_iptables_nat_is_quiet(const ncfg_observed_t *observed,
    const ncfg_firewall_t *firewall)
{
	const struct {
		char *const *lines;
		size_t       count;
	} held[2] = { { observed->iptables_nft, observed->iptables_nft_count },
		{ observed->ip6tables_nft, observed->ip6tables_nft_count } };
	size_t family;
	size_t at;
	int    iptables = 0;

	for (at = 0; firewall && at < firewall->replace_count; at++) {
		if (strcmp(firewall->replaces[at], "iptables:nat/POSTROUTING") == 0) {
			return 1;
		}
	}
	for (family = 0; family < 2u; family++) {
		int inside = 0;

		for (at = 0; at < held[family].count; at++) {
			const char *line = held[family].lines[at];

			if (line[0] == '*') {
				inside = strcmp(line, "*nat") == 0;
				iptables = iptables || inside;
			} else if (inside && strncmp(line, "-A POSTROUTING ", 15u) == 0) {
				return 0;
			}
		}
	}
	return iptables;
}

/* A table of nft's own, `nftables:inet/filter`, seen as a chain of it or as
 * the table. */
static int table_is_there(const ncfg_observed_t *observed, const char *entry)
{
	const char *family = entry + 9;
	const char *slash = strchr(family, '/');
	char        table[128];
	size_t      length;
	size_t      at;

	if (strncmp(entry, "nftables:", 9u) != 0 || !slash) {
		return 0;
	}
	length = (size_t)snprintf(table, sizeof(table), "%.*s %s", (int)(slash - family), family,
	    slash + 1);
	for (at = 0; at < observed->filter_neighbour_count; at++) {
		if (strncmp(observed->filter_neighbours[at], table, length) == 0 &&
		    observed->filter_neighbours[at][length] == '/') {
			return 1;
		}
	}
	for (at = 0; at < observed->nat_conflict_count; at++) {
		if (strncmp(observed->nat_conflicts[at], table, length) == 0 &&
		    strchr("/ ", observed->nat_conflicts[at][length])) {
			return 1;
		}
	}
	return 0;
}

static int in_force(const ncfg_observed_t *observed, const ncfg_firewall_t *firewall, int *failed)
{
	const struct {
		char *const *lines;
		size_t       count;
	} held[4] = { { observed->iptables_legacy, observed->iptables_legacy_count },
		{ observed->ip6tables_legacy, observed->ip6tables_legacy_count },
		{ observed->iptables_nft, observed->iptables_nft_count },
		{ observed->ip6tables_nft, observed->ip6tables_nft_count } };
	ncfg_buf_t script;
	size_t     at;
	int        any = 0;

	ncfg_buf_init(&script, 0);
	for (at = 0; at < 4u; at++) {
		if (!ncfg_replaced_take_out((ncfg_rules_holder_t)at, (const char *const *)held[at].lines,
		        held[at].count, (const char *const *)firewall->replaces, firewall->replace_count,
		        &script, NULL)) {
			*failed = 1;
		}
	}
	any = script.length > 0u;
	ncfg_buf_free(&script);
	for (at = 0; !any && at < firewall->replace_count; at++) {
		any = table_is_there(observed, firewall->replaces[at]);
	}
	return any;
}

static const char *joined(ncfg_plan_t *plan, const char *const *entries, size_t count)
{
	ncfg_buf_t  text;
	const char *kept;
	size_t      at;

	ncfg_buf_init(&text, 0);
	for (at = 0; at < count; at++) {
		ncfg_buf_addf(&text, "%s%s", at ? ", " : "", entries[at]);
	}
	kept = ncfg_plan_intern(plan, count ? ncfg_buf_text(&text) : "<none>");
	ncfg_buf_free(&text);
	return kept;
}

static void push(ncfg_builder_t *builder, const char *const *entries, size_t count,
    const char *was, const uint32_t *waits_on, size_t waits)
{
	const ncfg_observed_t *observed = builder->observed;
	ncfg_op_t              op;
	ncfg_op_t              inverse;
	ncfg_reason_t          reason = ncfg_plan_reason_differs(NULL, "firewall.replaces",
	    joined(builder->plan, entries, count), was);

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_FIREWALL_REPLACES;
	op.u.replaces.entries = entries;
	op.u.replaces.count = count;
	memset(&inverse, 0, sizeof(inverse));
	inverse.kind = NCFG_OP_FIREWALL_REPLACES;
	inverse.u.replaces.entries = (const char *const *)observed->firewall_replaced;
	inverse.u.replaces.count = observed->firewall_replaced_count;
	(void)ncfg_builder_push(builder, &op, &reason, waits_on, waits, &inverse);
}

void ncfg_plan_replaces_back(ncfg_builder_t *builder)
{
	const ncfg_firewall_t *firewall = builder->desired->firewall;
	const ncfg_observed_t *observed = builder->observed;
	const char           **still;
	size_t                 count = 0;
	size_t                 at;
	size_t                 each;

	if (observed->firewall_replaced_count == 0u) {
		return;
	}
	still = calloc(observed->firewall_replaced_count, sizeof(*still));
	if (!still) {
		builder->plan->failed = 1;
		return;
	}
	for (at = 0; at < observed->firewall_replaced_count; at++) {
		for (each = 0; firewall && each < firewall->replace_count; each++) {
			if (strcmp(firewall->replaces[each], observed->firewall_replaced[at]) == 0) {
				still[count++] = observed->firewall_replaced[at];
				break;
			}
		}
	}
	if (count != observed->firewall_replaced_count) {
		push(builder, still, count, joined(builder->plan,
		    (const char *const *)observed->firewall_replaced, observed->firewall_replaced_count),
		    NULL, 0);
	}
	free(still);
}

void ncfg_plan_replaces_out(ncfg_builder_t *builder)
{
	const ncfg_firewall_t *firewall = builder->desired->firewall;
	uint32_t               table;
	int                    failed = 0;

	if (!firewall || firewall->replace_count == 0u ||
	    !in_force(builder->observed, firewall, &failed)) {
		builder->plan->failed = builder->plan->failed || failed;
		return;
	}
	push(builder, (const char *const *)firewall->replaces, firewall->replace_count,
	    "in force beside it", &table,
	    ncfg_plan_planned(builder, NCFG_OP_NFTABLES_REPLACE, &table) ? 1u : 0u);
}
