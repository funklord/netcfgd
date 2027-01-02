/*
 * nat.c -- netcfgd's one nftables table, replaced whole.
 *
 * WHY THERE IS NO PER-RULE DIFF
 *   Decision 0022 gives netcfgd exactly one table and one thing to say with
 *   it: these interfaces are uplinks and traffic leaving them is
 *   masqueraded. So the comparison is between two sorted lists of interface
 *   names, and that is the entire diff -- there is no per-rule
 *   reconciliation because there is no per-rule change.
 *
 *   **That is the floor and not the scope.** 0022 also said netcfgd would
 *   never model which packets may pass; 0283 supersedes it on the holder's
 *   instruction -- filtering and queuing are netcfgd's, in full -- so this
 *   file's one-boolean diff is what exists today rather than what is
 *   intended, and a per-rule reconciliation is coming.
 *
 * THE TWO WARNINGS, AND WHY NEITHER IS A REFUSAL
 *   A second source-NAT chain translates the same packets twice, which breaks
 *   return paths in ways that look like packet loss. netcfgd will not delete
 *   somebody else's table -- it cannot evaluate the filtering in there -- so
 *   the operator is told and the operator decides. And NAT with nothing
 *   forwarded translates packets the kernel already dropped, which is a router
 *   that silently does nothing; both halves are set independently and that is
 *   the mistake worth naming.
 */
#include "plan_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/nft.h"
#include "ncfg/sha256.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int by_name(const void *left, const void *right)
{
	const char *const *one = left;
	const char *const *other = right;

	if (!*one || !*other) {
		return *one ? 1 : (*other ? -1 : 0);
	}
	return strcmp(*one, *other);
}

/* `eth0, wwan0`, or the word for having none, for a plan's reason line. */
static const char *describe(ncfg_plan_t *plan, const char *const *names, size_t count)
{
	ncfg_buf_t  buf;
	const char *text;
	size_t      i;

	if (count == 0u) {
		return "<none>";
	}
	ncfg_buf_init(&buf, 0);
	for (i = 0; i < count; i++) {
		ncfg_buf_addf(&buf, "%s%s", i ? ", " : "", names[i] ? names[i] : "");
	}
	text = ncfg_plan_intern(plan, ncfg_buf_text(&buf));
	ncfg_buf_free(&buf);
	return text ? text : "<none>";
}

/* Whether two name lists are the same list in the same order. */
static int same_uplinks(const char *const *left, size_t left_count, const char *const *right,
    size_t right_count)
{
	size_t i;

	if (left_count != right_count) {
		return 0;
	}
	for (i = 0; i < left_count; i++) {
		if (by_name(&left[i], &right[i]) != 0) {
			return 0;
		}
	}
	return 1;
}

static void warn_conflicts(ncfg_builder_t *builder, size_t wanted_count)
{
	const ncfg_observed_t *observed = builder->observed;
	ncfg_buf_t             buf;
	size_t                 i;

	/*
	 * Reported whenever netcfgd has an opinion about NAT, **including when its
	 * opinion is "none"** -- an operator who has just removed `nat` from their
	 * configuration is exactly the person who needs to know something else is
	 * still translating.
	 */
	if (observed->nat_conflict_count == 0u ||
	    (wanted_count == 0u && observed->nat_count == 0u)) {
		return;
	}
	ncfg_buf_init(&buf, 0);
	for (i = 0; i < observed->nat_conflict_count; i++) {
		const char *table = observed->nat_conflicts[i] ? observed->nat_conflicts[i] : "";

		/* iptables leaves its chain behind, empty; and what `replaces` names
		 * goes in this very plan (10.1066, 10.1070). */
		if ((strcmp(table, "ip nat") == 0 || strcmp(table, "ip6 nat") == 0) &&
		    ncfg_plan_iptables_nat_is_quiet(observed, builder->desired->firewall)) {
			continue;
		}
		if (ncfg_plan_table_is_replaced(builder->desired->firewall, table)) {
			continue;
		}
		ncfg_buf_addf(&buf, "%s%s", buf.length ? "`, `" : "", table);
	}
	if (!buf.length) {
		ncfg_buf_free(&buf);
		return;
	}
	ncfg_plan_warnf(builder->plan, NULL,
	    "nftables table(s) `%s` also translate source addresses. A connection is translated "
	    "once, by the first rule of either to match it, so one changed here may go on being the "
	    "other's. netcfgd will not delete another table by itself: `ncfg firewall import` takes "
	    "over what it can say, or remove the duplicate rule, or drop `nat` here.",
	    ncfg_buf_text(&buf));
	ncfg_buf_free(&buf);
}

/* ------------------------------------------------------------------------ *
 * The firewall half of the table (10.592)
 * ------------------------------------------------------------------------ */

static const char *policy_word(int policy)
{
	return policy == NCFG_FIREWALL_POLICY_DROP ? "drop" : "accept";
}

/* One word back to its enum, for the inverse. */
static int action_of(const char *word)
{
	if (word && strcmp(word, "drop") == 0) {
		return NCFG_FIREWALL_DROP;
	}
	if (word && strcmp(word, "reject") == 0) {
		return NCFG_FIREWALL_REJECT;
	}
	if (word && strcmp(word, "none") == 0) {
		return NCFG_FIREWALL_NONE;
	}
	if (word && strcmp(word, "jump") == 0) {
		return NCFG_FIREWALL_JUMP;
	}
	if (word && strcmp(word, "goto") == 0) {
		return NCFG_FIREWALL_GOTO;
	}
	if (word && strcmp(word, "return") == 0) {
		return NCFG_FIREWALL_RETURN;
	}
	return NCFG_FIREWALL_ACCEPT;
}

/* The inverse of the reader's word, so that a protocol the reader learns
 * (0335) cannot come back from the undo copy as `any`, as it would have from a
 * table of its own here that nobody remembered to grow. */
static int protocol_of(const char *word)
{
	int protocol;

	/* A number is one the language has no word for (10.1004). */
	if (word && word[0] >= '0' && word[0] <= '9') {
		return NCFG_FIREWALL_PROTO_NUMBER;
	}
	for (protocol = NCFG_FIREWALL_PROTO_ANY; word && protocol < NCFG_FIREWALL_PROTO_NUMBER;
	    protocol++) {
		const char *known = ncfg_nft_protocol_word(protocol);

		if (known && strcmp(word, known) == 0) {
			return protocol;
		}
	}
	return NCFG_FIREWALL_PROTO_ANY;
}

static int add_text(char ***list, size_t *count, const char *text)
{
	char **grown;
	size_t at;

	if (!text) {
		return 1;
	}
	for (at = 0; at < *count; at++) {
		if (strcmp((*list)[at], text) == 0) {
			return 1;
		}
	}
	grown = realloc(*list, (*count + 1u) * sizeof(**list));
	if (!grown) {
		return 0;
	}
	*list = grown;
	(*list)[*count] = strdup(text);
	if (!(*list)[*count]) {
		return 0;
	}
	(*count)++;
	return 1;
}

/*
 * The installed firewall as a document's, for the op's inverse: the rules of
 * one chain that share a name in a row are one written rule, each match the
 * values its kernel rules carried, in the order they first appear -- which is
 * the order the builder expanded them in. A rule the decoder refused is not
 * restorable and is not in it. NULL on out of memory.
 */
static ncfg_firewall_t *installed(const ncfg_observed_firewall_t *observed);

/* "a,b,c" into a list of its words; NULL is none. 0 on out of memory. */
static int split_words(const char *text, char ***list, size_t *count)
{
	const char *at = text;

	while (at && *at) {
		const char *comma = strchr(at, ',');
		const size_t length = comma ? (size_t)(comma - at) : strlen(at);
		char        *one = strndup(at, length);
		int          ok = one && add_text(list, count, one);

		free(one);
		if (!ok) {
			return 0;
		}
		at = comma ? comma + 1 : NULL;
	}
	return 1;
}

ncfg_firewall_t *ncfg_plan_firewall_installed(const ncfg_observed_firewall_t *observed)
{
	return observed ? installed(observed) : NULL;
}

static ncfg_firewall_t *installed(const ncfg_observed_firewall_t *observed)
{
	ncfg_firewall_t       *firewall = calloc(1u, sizeof(*firewall));
	const char            *policies[NCFG_FIREWALL_CHAIN_COUNT];
	size_t                 c;
	size_t                 at;

	if (!firewall) {
		return NULL;
	}
	policies[0] = observed->input;
	policies[1] = observed->forward;
	policies[2] = observed->output;
	policies[3] = observed->prerouting;
	policies[4] = observed->postrouting;
	/* The mangle chains where the kernel has them (0346). */
	if ((observed->prerouting && !(firewall->prerouting = calloc(1u, sizeof(ncfg_firewall_chain_t)))) ||
	    (observed->postrouting &&
	    !(firewall->postrouting = calloc(1u, sizeof(ncfg_firewall_chain_t))))) {
		ncfg_firewall_free(firewall);
		return NULL;
	}
	for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
		ncfg_firewall_chain_t *one = ncfg_firewall_chain_of(firewall, c);

		if (one) {
			one->policy = policies[c] && strcmp(policies[c], "drop") == 0
			    ? NCFG_FIREWALL_POLICY_DROP : NCFG_FIREWALL_POLICY_ACCEPT;
		}
	}
	/* The firewall's own chains as the kernel holds them (10.1011). */
	if (observed->chain_count) {
		firewall->chains = calloc(observed->chain_count, sizeof(*firewall->chains));
		if (!firewall->chains) {
			ncfg_firewall_free(firewall);
			return NULL;
		}
		for (c = 0; c < observed->chain_count; c++) {
			firewall->chain_count = c + 1u;
			firewall->chains[c].name = strdup(observed->chains[c]);
			if (!firewall->chains[c].name) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
	}
	for (at = 0; at < observed->rule_count; at++) {
		const ncfg_observed_firewall_rule_t *one = &observed->rules[at];
		ncfg_firewall_chain_t               *chain = NULL;
		ncfg_firewall_rule_t                *rule;
		/* A log's kernel rule (0330) is its written rule's `log`, with the
		 * verdict's row after it carrying the action. */
		const int                            logs = one->action &&
		    strcmp(one->action, "log") == 0;

		/* Each kernel chain into its language chain: a raw chain's rules are
		 * their hook's (0346). */
		{
			const int   index = ncfg_nft_document_chain(one->chain);
			const char *own = ncfg_nft_user_chain(one->chain);

			chain = index >= 0 ? ncfg_firewall_chain_of(firewall, (size_t)index) : NULL;
			for (c = 0; !chain && own && c < firewall->chain_count; c++) {
				if (strcmp(firewall->chains[c].name, own) == 0) {
					chain = &firewall->chains[c];
				}
			}
		}
		if (!chain) {
			continue;
		}
		if (chain->rule_count == 0u ||
		    strcmp(chain->rules[chain->rule_count - 1u].name, one->name) != 0) {
			ncfg_firewall_rule_t *grown = realloc(chain->rules,
			    (chain->rule_count + 1u) * sizeof(*chain->rules));

			if (!grown) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			chain->rules = grown;
			/* The action is the verdict's row's, set below. */
			rule = &chain->rules[chain->rule_count++];
			memset(rule, 0, sizeof(*rule));
			rule->name = strdup(one->name);
			rule->action = action_of(one->action);
			rule->protocol = protocol_of(one->protocol);
			if (rule->protocol == NCFG_FIREWALL_PROTO_NUMBER) {
				rule->protocol_number = strtoll(one->protocol, NULL, 10);
			}
			rule->interface = one->interface ? strdup(one->interface) : NULL;
			rule->out_interface = one->out_interface ? strdup(one->out_interface) : NULL;
			rule->translated = one->translated;
			rule->spoofed = one->spoofed;
			rule->reset = one->reset;
			rule->over = one->over ? strdup(one->over) : NULL;
			rule->reject_with = one->reject_with ? strdup(one->reject_with) : NULL;
			rule->to_type = one->to_type ? strdup(one->to_type) : NULL;
			rule->connections_over = one->connections_over;
			/* Marks and DSCP (0346): what it matches on every row, what it
			 * sets on the verdict's. */
			if ((one->mark && !(rule->mark = strdup(one->mark))) ||
			    (one->ct_mark && !(rule->ct_mark = strdup(one->ct_mark)))) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			rule->dscp = one->dscp;
			/* Owners as the ids the kernel holds (10.1002); the digest is
			 * taken over the ids, so the copy digests as the rule written. */
			if ((one->user && !(rule->user = strdup(one->user))) ||
			    (one->group && !(rule->group = strdup(one->group)))) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			for (c = 0; c < one->not_user_count; c++) {
				if (!add_text(&rule->not_users, &rule->not_user_count, one->not_users[c])) {
					ncfg_firewall_free(firewall);
					return NULL;
				}
			}
			for (c = 0; c < one->not_group_count; c++) {
				if (!add_text(&rule->not_groups, &rule->not_group_count, one->not_groups[c])) {
					ncfg_firewall_free(firewall);
					return NULL;
				}
			}
			/* The rule's rate (10.1000); a log's row carries it too. */
			if ((one->limit && !(rule->limit = strdup(one->limit))) ||
			    (one->limit_over && !(rule->limit_over = strdup(one->limit_over)))) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			/* TCP flags as words, back into lists (10.999). */
			if (!split_words(one->tcp_flags, &rule->tcp_flags, &rule->tcp_flag_count) ||
			    !split_words(one->not_tcp_flags, &rule->not_tcp_flags,
			        &rule->not_tcp_flag_count)) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			if ((one->reject_with && !rule->reject_with) || (one->to_type && !rule->to_type)) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			if (!rule->name || (one->interface && !rule->interface) ||
			    (one->over && !rule->over) ||
			    (one->out_interface && !rule->out_interface)) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			for (c = 0; c < one->state_count; c++) {
				if (!add_text(&rule->states, &rule->state_count, one->states[c])) {
					ncfg_firewall_free(firewall);
					return NULL;
				}
			}
		}
		rule = &chain->rules[chain->rule_count - 1u];
		if (logs) {
			rule->log = 1;
		} else {
			rule->action = action_of(one->action);
			/* The answer is the verdict's row's: a logged rule's first row
			 * is its log, which carries none (0332, 10.998). */
			rule->restore_mark = one->restore_mark;
			rule->save_mark = one->save_mark;
			rule->notrack = one->notrack;
			rule->class_id = one->class_id;
			if (one->jump && !rule->jump && !(rule->jump = strdup(one->jump))) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			if (one->set_dscp.has) {
				rule->set_dscp = one->set_dscp;
			}
			if ((one->set_mark && !rule->set_mark && !(rule->set_mark = strdup(one->set_mark))) ||
			    (one->set_ct_mark && !rule->set_ct_mark &&
			    !(rule->set_ct_mark = strdup(one->set_ct_mark)))) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
			rule->reset = one->reset;
			if (one->reject_with && !rule->reject_with &&
			    !(rule->reject_with = strdup(one->reject_with))) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		if (one->port.has) {
			size_t p;
			int    seen = 0;

			for (p = 0; p < rule->port_count; p++) {
				seen = seen || rule->ports[p] == one->port.value;
			}
			if (!seen) {
				int64_t *grown = realloc(rule->ports, (rule->port_count + 1u) *
				    sizeof(*rule->ports));

				if (!grown) {
					ncfg_firewall_free(firewall);
					return NULL;
				}
				rule->ports = grown;
				rule->ports[rule->port_count++] = one->port.value;
			}
		}
		if (one->icmp_type.has) {
			size_t   t;
			int      known = 0;

			for (t = 0; t < rule->icmp_type_count; t++) {
				known = known || rule->icmp_types[t] == one->icmp_type.value;
			}
			if (!known) {
				int64_t *grown = realloc(rule->icmp_types, (rule->icmp_type_count + 1u) *
				    sizeof(*rule->icmp_types));

				if (!grown) {
					ncfg_firewall_free(firewall);
					return NULL;
				}
				rule->icmp_types = grown;
				rule->icmp_types[rule->icmp_type_count++] = one->icmp_type.value;
			}
		}
		if (!add_text(&rule->port_ranges, &rule->port_range_count, one->port_range)) {
			ncfg_firewall_free(firewall);
			return NULL;
		}
		/* A schedule's UTC pieces, kept as the kernel holds them: the local
		 * schedule cannot be recovered from them, and the builder takes them
		 * as they are, so the restored rules digest as these do (10.663). */
		/* The exclusions (0345): a family's addresses come from that
		 * family's row, in the order the compiler keeps them -- IPv4 rows
		 * first -- so the union is the list as written. */
		for (c = 0; c < one->not_from_count; c++) {
			if (!add_text(&rule->not_from, &rule->not_from_count, one->not_from[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		for (c = 0; c < one->not_to_count; c++) {
			if (!add_text(&rule->not_to, &rule->not_to_count, one->not_to[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		for (c = 0; c < one->not_port_count; c++) {
			if (!add_text(&rule->not_ports, &rule->not_port_count, one->not_ports[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		for (c = 0; c < one->not_interface_count; c++) {
			if (!add_text(&rule->not_interfaces, &rule->not_interface_count,
			        one->not_interfaces[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		for (c = 0; c < one->not_out_interface_count; c++) {
			if (!add_text(&rule->not_out_interfaces, &rule->not_out_interface_count,
			        one->not_out_interfaces[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		for (c = 0; c < one->not_mac_count; c++) {
			if (!add_text(&rule->not_mac, &rule->not_mac_count, one->not_mac[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		for (c = 0; c < one->not_protocol_count; c++) {
			if (!add_text(&rule->not_protocols, &rule->not_protocol_count,
			        one->not_protocols[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		for (c = 0; c < one->not_source_port_count; c++) {
			if (!add_text(&rule->not_source_ports, &rule->not_source_port_count,
			        one->not_source_ports[c])) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
		if (!add_text(&rule->source_ports, &rule->source_port_count, one->source_port)) {
			ncfg_firewall_free(firewall);
			return NULL;
		}
		for (c = 0; c < one->not_icmp_type_count; c++) {
			const int64_t type = strtoll(one->not_icmp_types[c], NULL, 10);
			size_t        t;
			int           known = 0;

			for (t = 0; t < rule->not_icmp_type_count; t++) {
				known = known || rule->not_icmp_types[t] == type;
			}
			if (!known) {
				int64_t *grown = realloc(rule->not_icmp_types,
				    (rule->not_icmp_type_count + 1u) * sizeof(*rule->not_icmp_types));

				if (!grown) {
					ncfg_firewall_free(firewall);
					return NULL;
				}
				rule->not_icmp_types = grown;
				rule->not_icmp_types[rule->not_icmp_type_count++] = type;
			}
		}
		if (!add_text(&rule->from, &rule->from_count, one->from) ||
		    !add_text(&rule->to, &rule->to_count, one->to) ||
		    !add_text(&rule->mac, &rule->mac_count, one->mac) ||
		    !add_text(&rule->utc_pieces, &rule->utc_piece_count, one->time)) {
			ncfg_firewall_free(firewall);
			return NULL;
		}
	}
	/* The presets the rules came from (0341), in the order their rules are
	 * met -- which is the order `presets` named them, since each preset's
	 * rules follow the one before. A preset that contributed no rule leaves
	 * nothing in the kernel to recover it from, and changes nothing there. */
	for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
		const ncfg_firewall_chain_t *chain = ncfg_firewall_chain_of(firewall, c);
		size_t                       r;

		for (r = 0; chain && r < chain->rule_count; r++) {
			const char *name = chain->rules[r].name;
			const char *slash = strchr(name, '/');
			char        preset[NCFG_FIREWALL_SLOT_NAME_MAX + 1u];
			size_t      p;
			int         known = 0;

			if (!slash || (size_t)(slash - name) > NCFG_FIREWALL_SLOT_NAME_MAX) {
				continue;
			}
			memcpy(preset, name, (size_t)(slash - name));
			preset[slash - name] = '\0';
			for (p = 0; p < firewall->preset_count; p++) {
				known = known || strcmp(firewall->presets[p], preset) == 0;
			}
			if (!known && !add_text(&firewall->presets, &firewall->preset_count, preset)) {
				ncfg_firewall_free(firewall);
				return NULL;
			}
		}
	}
	/* The slots (0340), one per pair of family rules, in their order. */
	for (at = 0; at < observed->slot_count; at++) {
		const ncfg_observed_firewall_slot_t *one = &observed->slots[at];
		ncfg_firewall_chain_t               *chain = NULL;
		ncfg_firewall_slot_t                *grown;
		size_t                               s;
		int                                  known = 0;

		/* A slot is a filter chain's (0346). */
		for (c = 0; c < 3u; c++) {
			if (one->chain && strcmp(one->chain, ncfg_firewall_chain_word(c)) == 0) {
				chain = ncfg_firewall_chain_of(firewall, c);
			}
		}
		if (!chain || !one->name) {
			continue;
		}
		for (s = 0; s < chain->slot_count; s++) {
			known = known || strcmp(chain->slots[s].name, one->name) == 0;
		}
		if (known) {
			continue;
		}
		grown = realloc(chain->slots, (chain->slot_count + 1u) * sizeof(*grown));
		if (!grown) {
			ncfg_firewall_free(firewall);
			return NULL;
		}
		chain->slots = grown;
		memset(&chain->slots[chain->slot_count], 0, sizeof(*grown));
		chain->slots[chain->slot_count].name = strdup(one->name);
		chain->slots[chain->slot_count].action = action_of(one->action);
		chain->slots[chain->slot_count].match =
		    one->match && strcmp(one->match, "to") == 0 ? NCFG_FIREWALL_SLOT_TO
		                                                 : NCFG_FIREWALL_SLOT_FROM;
		chain->slots[chain->slot_count].timeout = one->timeout;
		if (!chain->slots[chain->slot_count++].name) {
			ncfg_firewall_free(firewall);
			return NULL;
		}
	}
	return firewall;
}

/* What the reason says about a firewall: each chain's policy and rule count. */
static const char *describe_firewall(ncfg_plan_t *plan, const char *input, size_t in_rules,
    const char *forward, size_t forward_rules, const char *output, size_t out_rules,
    const char *const *chains, size_t chain_count)
{
	ncfg_buf_t  buf;
	const char *text;
	size_t      at;

	ncfg_buf_init(&buf, 0);
	ncfg_buf_addf(&buf, "input %s, %zu rule(s); forward %s, %zu; output %s, %zu",
	    input ? input : "absent", in_rules, forward ? forward : "absent", forward_rules,
	    output ? output : "absent", out_rules);
	/* The firewall's own chains, by name (10.1011). */
	for (at = 0; chains && at < chain_count; at++) {
		ncfg_buf_addf(&buf, "; chain %s", chains[at]);
	}
	text = ncfg_plan_intern(plan, ncfg_buf_text(&buf));
	ncfg_buf_free(&buf);
	return text ? text : "<firewall>";
}

/* ------------------------------------------------------------------------ *
 * Port forwards (0298)
 * ------------------------------------------------------------------------ */

/* A bare IPv4 address out of a CIDR, interned in the plan; NULL for one that
 * is not IPv4. */
static const char *bare_ipv4(ncfg_plan_t *plan, const char *cidr)
{
	ncfg_address_t address;
	char           text[NCFG_ADDRESS_MAX];

	if (!cidr || !ncfg_address_parse(cidr, &address, NULL, 0) || address.is_ipv6) {
		return NULL;
	}
	(void)snprintf(text, sizeof(text), "%u.%u.%u.%u", address.bytes[0], address.bytes[1],
	    address.bytes[2], address.bytes[3]);
	return ncfg_plan_intern(plan, text);
}

/*
 * A global IPv6 address out of a CIDR, as the kernel's read-back prints it --
 * `inet_ntop`'s canonical form, so the two compare equal -- interned in the
 * plan; NULL for IPv4, link-local, or anything not an address (0305).
 */
static const char *bare_ipv6(ncfg_plan_t *plan, const char *cidr)
{
	ncfg_address_t address;
	char           text[INET6_ADDRSTRLEN];

	if (!cidr || !ncfg_address_parse(cidr, &address, NULL, 0) || !address.is_ipv6 ||
	    (address.bytes[0] == 0xfeu && (address.bytes[1] & 0xc0u) == 0x80u) ||
	    !inet_ntop(AF_INET6, address.bytes, text, sizeof(text))) {
		return NULL;
	}
	return ncfg_plan_intern(plan, text);
}

/*
 * The interface whose static IPv4 network holds `host`, and that network as a
 * CIDR, interned: where a return path for a hairpinned connection leaves
 * (0299). 0 where no interface in the document holds it.
 */
static int network_of(ncfg_plan_t *plan, const ncfg_document_t *desired, const char *host,
    const char **via, const char **network)
{
	ncfg_address_t target;
	size_t         i;
	size_t         at;

	if (!host || !ncfg_address_parse(host, &target, NULL, 0) || target.is_ipv6) {
		return 0;
	}
	for (i = 0; i < desired->interface_count; i++) {
		const ncfg_interface_t *interface = &desired->interfaces[i];

		for (at = 0; at < interface->addressing_count; at++) {
			const ncfg_address_source_t *source = &interface->addressing[at];
			ncfg_address_t               own;
			uint32_t                     mask;
			uint32_t                     mine;
			uint32_t                     theirs;
			char                         text[NCFG_ADDRESS_MAX];

			if (source->kind != NCFG_ADDRESS_SOURCE_STATIC || !source->static_address.address ||
			    !ncfg_address_parse(source->static_address.address, &own, NULL, 0) ||
			    own.is_ipv6 || !own.has_prefix || own.prefix == 0u || own.prefix > 30u) {
				continue;
			}
			mask = 0xffffffffu << (32u - own.prefix);
			mine = ((uint32_t)own.bytes[0] << 24) | ((uint32_t)own.bytes[1] << 16) |
			    ((uint32_t)own.bytes[2] << 8) | own.bytes[3];
			theirs = ((uint32_t)target.bytes[0] << 24) | ((uint32_t)target.bytes[1] << 16) |
			    ((uint32_t)target.bytes[2] << 8) | target.bytes[3];
			if ((mine & mask) != (theirs & mask)) {
				continue;
			}
			mine &= mask;
			(void)snprintf(text, sizeof(text), "%u.%u.%u.%u/%u", (unsigned)(mine >> 24),
			    (unsigned)(mine >> 16) & 255u, (unsigned)(mine >> 8) & 255u,
			    (unsigned)mine & 255u, own.prefix);
			*via = interface->name;
			*network = ncfg_plan_intern(plan, text);
			return *network != NULL;
		}
	}
	return 0;
}

/* Append one rule to a growing list. 0 on out of memory. */
static int add_rule(ncfg_forward_rule_t **rules, size_t *count, size_t *room,
    const ncfg_forward_rule_t *rule)
{
	if (*count == *room) {
		size_t               more = *room ? *room * 2u : 8u;
		ncfg_forward_rule_t *grown = realloc(*rules, more * sizeof(*grown));

		if (!grown) {
			return 0;
		}
		*rules = grown;
		*room = more;
	}
	(*rules)[(*count)++] = *rule;
	return 1;
}

static int text_order(const char *one, const char *other)
{
	return strcmp(one ? one : "", other ? other : "");
}

/* The order both sides are compared in: by forward, then kind, then what
 * tells two of one kind apart. The kernel's order is per chain, which is not
 * the document's, so neither side's order is the comparison's. */
static int rule_order(const void *left, const void *right)
{
	const ncfg_forward_rule_t *one = left;
	const ncfg_forward_rule_t *other = right;
	int                        by;

	if ((by = text_order(one->interface, other->interface)) != 0 ||
	    (by = text_order(one->name, other->name)) != 0) {
		return by;
	}
	if (one->kind != other->kind) {
		return one->kind < other->kind ? -1 : 1;
	}
	if ((by = text_order(one->address, other->address)) != 0) {
		return by;
	}
	return text_order(one->network, other->network);
}

/*
 * The kernel rules the document's forwards become (0298, 0299): each forward,
 * its reflection at every IPv4 address the uplink has -- the document's static
 * ones and the observed ones, a lease's included -- and the return path where
 * an interface holds the host's network, unless the forward says `hairpin =
 * false`. Sorted by `rule_order`. Strings borrowed from the document or
 * interned in the plan; the array is the caller's.
 */
static ncfg_forward_rule_t *wanted_forwards(ncfg_builder_t *builder, size_t *count, int *failed)
{
	const ncfg_document_t *desired = builder->desired;
	const ncfg_observed_t *observed = builder->observed;
	ncfg_forward_rule_t   *rules = NULL;
	size_t                 room = 0;
	size_t                 i;
	size_t                 at;

	*count = 0;
	for (i = 0; i < desired->interface_count; i++) {
		const ncfg_interface_t *interface = &desired->interfaces[i];

		/*
		 * **DNS interception is two port forwards to the router itself**
		 * (0305): DNS arriving on the interface, for any address, translated
		 * to the interface's own on 53, where its forwarder listens. The
		 * kernel writing, reading back and comparing them is the port
		 * forwards', unchanged. Named with a `+`, which a `port_forward` label
		 * cannot hold, so neither can meet one. No reflection and no return
		 * path: the host it sends to is this one.
		 */
		if (interface->dhcp_server && interface->dhcp_server->dns_forward &&
		    interface->dhcp_server->dns_intercept) {
			/* Each family to the interface's first static address of it:
			 * IPv6 to a global one, since the forwarder binds the addresses
			 * the interface holds and a link-local one names no interface on
			 * its own. */
			static const char *const names[2][2] = { { "dns+udp", "dns+tcp" },
				{ "dns6+udp", "dns6+tcp" } };
			const char *own[2] = { NULL, NULL };
			size_t      family;

			for (at = 0; at < interface->addressing_count; at++) {
				const ncfg_address_source_t *source = &interface->addressing[at];

				if (source->kind != NCFG_ADDRESS_SOURCE_STATIC) {
					continue;
				}
				if (!own[0]) {
					own[0] = bare_ipv4(builder->plan, source->static_address.address);
				}
				if (!own[1]) {
					own[1] = bare_ipv6(builder->plan, source->static_address.address);
				}
			}
			for (family = 0; family < 2u; family++) {
				ncfg_forward_rule_t rule;

				if (!own[family]) {
					continue;
				}
				memset(&rule, 0, sizeof(rule));
				rule.kind = NCFG_FORWARD_RULE_FORWARD;
				rule.interface = interface->name;
				rule.to = own[family];
				rule.port = 53u;
				rule.to_port = 53u;
				rule.name = names[family][0];
				rule.protocol = NCFG_PORT_FORWARD_UDP;
				if (!add_rule(&rules, count, &room, &rule)) {
					goto oom;
				}
				rule.name = names[family][1];
				rule.protocol = NCFG_PORT_FORWARD_TCP;
				if (!add_rule(&rules, count, &room, &rule)) {
					goto oom;
				}
			}
		}
		for (at = 0; at < interface->port_forward_count; at++) {
			const ncfg_port_forward_t *forward = &interface->port_forwards[at];
			ncfg_forward_rule_t        rule;
			const char                *via = NULL;
			const char                *network = NULL;
			size_t                     a;

			memset(&rule, 0, sizeof(rule));
			rule.kind = NCFG_FORWARD_RULE_FORWARD;
			rule.interface = interface->name;
			rule.name = forward->name;
			rule.protocol = forward->protocol;
			rule.port = (uint16_t)forward->port;
			rule.port_last = (uint16_t)forward->port_last;
			rule.to = forward->to;
			rule.to_port = (uint16_t)(forward->to_port.has ? forward->to_port.value
			                                               : forward->port);
			/* The forward and its reflections; the return path only
			 * carries what they let in (0336). */
			rule.from = forward->from;
			/* To this host (10.1006): one redirect, and nothing to reflect
			 * or carry back -- the host it sends to is this one. */
			if (forward->to && strcmp(forward->to, NCFG_PORT_FORWARD_SELF) == 0) {
				rule.kind = NCFG_FORWARD_RULE_REDIRECT;
				rule.to = NULL;
				if (!add_rule(&rules, count, &room, &rule)) {
					goto oom;
				}
				continue;
			}
			if (!add_rule(&rules, count, &room, &rule)) {
				goto oom;
			}
			if (forward->hairpin.has && !forward->hairpin.value) {
				continue;
			}
			rule.kind = NCFG_FORWARD_RULE_REFLECT;
			for (a = 0; a < interface->addressing_count; a++) {
				const ncfg_address_source_t *source = &interface->addressing[a];

				if (source->kind == NCFG_ADDRESS_SOURCE_STATIC &&
				    (rule.address = bare_ipv4(builder->plan, source->static_address.address)) &&
				    !add_rule(&rules, count, &room, &rule)) {
					goto oom;
				}
			}
			for (a = 0; a < observed->address_count; a++) {
				const ncfg_observed_address_t *seen = &observed->addresses[a];

				if (seen->interface && strcmp(seen->interface, interface->name) == 0 &&
				    (rule.address = bare_ipv4(builder->plan, seen->address)) &&
				    !add_rule(&rules, count, &room, &rule)) {
					goto oom;
				}
			}
			rule.address = NULL;
			if (network_of(builder->plan, desired, forward->to, &via, &network)) {
				rule.kind = NCFG_FORWARD_RULE_HAIRPIN;
				rule.port = rule.to_port;
				rule.network = network;
				rule.via = via;
				rule.from = NULL;
				if (!add_rule(&rules, count, &room, &rule)) {
					goto oom;
				}
			}
		}
	}
	if (*count > 1u) {
		size_t kept = 1;

		qsort(rules, *count, sizeof(*rules), rule_order);
		/* A static address is observed once it is applied, so it arrives from
		 * both sides: one reflection per address. */
		for (at = 1; at < *count; at++) {
			if (rule_order(&rules[at], &rules[kept - 1u]) != 0) {
				rules[kept++] = rules[at];
			}
		}
		*count = kept;
	}
	return rules;
oom:
	free(rules);
	*count = 0;
	*failed = 1;
	return NULL;
}

/* The installed rules as the op's inverse and the comparison want them,
 * borrowing the observation's strings, sorted by `rule_order`. */
static ncfg_forward_rule_t *installed_forwards(const ncfg_observed_t *observed, int *failed)
{
	ncfg_forward_rule_t *rules;
	size_t               at;

	if (observed->port_forward_count == 0u) {
		return NULL;
	}
	rules = calloc(observed->port_forward_count, sizeof(*rules));
	if (!rules) {
		*failed = 1;
		return NULL;
	}
	for (at = 0; at < observed->port_forward_count; at++) {
		const ncfg_observed_forward_t *seen = &observed->port_forwards[at];

		rules[at].kind = seen->kind && strcmp(seen->kind, "reflect") == 0
		    ? NCFG_FORWARD_RULE_REFLECT
		    : seen->kind && strcmp(seen->kind, "hairpin") == 0 ? NCFG_FORWARD_RULE_HAIRPIN
		    : seen->kind && strcmp(seen->kind, "redirect") == 0 ? NCFG_FORWARD_RULE_REDIRECT
		                                                        : NCFG_FORWARD_RULE_FORWARD;
		rules[at].port_last = (uint16_t)seen->port_last;
		rules[at].interface = seen->interface;
		rules[at].name = seen->name;
		rules[at].protocol = seen->protocol && strcmp(seen->protocol, "udp") == 0
		    ? NCFG_PORT_FORWARD_UDP : NCFG_PORT_FORWARD_TCP;
		rules[at].port = (uint16_t)seen->port;
		rules[at].to = seen->to;
		rules[at].to_port = (uint16_t)seen->to_port;
		rules[at].address = seen->address;
		rules[at].network = seen->network;
		rules[at].via = seen->via;
		rules[at].from = seen->from;
	}
	qsort(rules, observed->port_forward_count, sizeof(*rules), rule_order);
	return rules;
}

/* Whether the installed rules are the document's, with nothing the decoder
 * refused beside them. Both sorted by `rule_order`. */
static int same_forwards(const ncfg_forward_rule_t *wanted, size_t count,
    const ncfg_forward_rule_t *installed, const ncfg_observed_t *observed)
{
	size_t at;

	if (observed->port_forward_unread_count != 0u || observed->port_forward_count != count) {
		return 0;
	}
	for (at = 0; at < count; at++) {
		if (rule_order(&wanted[at], &installed[at]) != 0 ||
		    wanted[at].protocol != installed[at].protocol ||
		    wanted[at].port != installed[at].port || wanted[at].to_port != installed[at].to_port ||
		    wanted[at].port_last != installed[at].port_last ||
		    text_order(wanted[at].to, installed[at].to) != 0 ||
		    text_order(wanted[at].via, installed[at].via) != 0 ||
		    text_order(wanted[at].from, installed[at].from) != 0) {
			return 0;
		}
	}
	return 1;
}

/* `wan0/web tcp 443 -> 192.168.1.10:8443, reflected at 203.0.113.1, hairpin
 * via lan0; ...`, for a plan's reason line. */
static const char *describe_forwards(ncfg_plan_t *plan, const ncfg_forward_rule_t *rules,
    size_t count)
{
	ncfg_buf_t  buf;
	const char *text;
	size_t      at;
	int         first = 1;

	if (count == 0u) {
		return "<none>";
	}
	ncfg_buf_init(&buf, 0);
	for (at = 0; at < count; at++) {
		const ncfg_forward_rule_t *rule = &rules[at];

		if (rule->kind == NCFG_FORWARD_RULE_FORWARD) {
			ncfg_buf_addf(&buf, "%s%s/%s %s %u -> %s:%u", first ? "" : "; ",
			    rule->interface ? rule->interface : "", rule->name ? rule->name : "",
			    rule->protocol == NCFG_PORT_FORWARD_UDP ? "udp" : "tcp", (unsigned)rule->port,
			    rule->to ? rule->to : "", (unsigned)rule->to_port);
			if (rule->from) {
				ncfg_buf_addf(&buf, " from %s", rule->from);
			}
			first = 0;
		} else if (rule->kind == NCFG_FORWARD_RULE_REDIRECT) {
			ncfg_buf_addf(&buf, "%s%s/%s %s %u -> this host:%u", first ? "" : "; ",
			    rule->interface ? rule->interface : "", rule->name ? rule->name : "",
			    rule->protocol == NCFG_PORT_FORWARD_UDP ? "udp" : "tcp", (unsigned)rule->port,
			    (unsigned)rule->to_port);
			first = 0;
		} else if (rule->kind == NCFG_FORWARD_RULE_REFLECT) {
			ncfg_buf_addf(&buf, ", reflected at %s", rule->address ? rule->address : "");
		} else {
			ncfg_buf_addf(&buf, ", hairpin via %s", rule->via ? rule->via : "");
		}
	}
	text = ncfg_plan_intern(plan, ncfg_buf_text(&buf));
	ncfg_buf_free(&buf);
	return text ? text : "<port forwards>";
}

/*
 * A port the provider sends to another customer never arrives (10.1210), and the forward
 * would look right for ever: said with the ones that do.
 */
static void warn_others_port(ncfg_builder_t *builder, const ncfg_interface_t *interface,
    const ncfg_port_forward_t *forward)
{
	const ncfg_device_t  *device = ncfg_plan_device(builder->desired, interface->name);
	ncfg_shared_address_t shared;
	ncfg_buf_t            ours;
	size_t                at;

	if (!device || device->kind.kind != (int)NCFG_KIND_TUNNEL || !device->kind.tunnel.shared ||
	    !ncfg_observed_shared_address(builder->observed, &device->kind.tunnel, &shared, NULL, 0) ||
	    ncfg_shared_port_is_ours(&shared, (unsigned)forward->port)) {
		return;
	}
	ncfg_buf_init(&ours, 0);
	for (at = 0; at < ncfg_shared_runs(&shared) && at < 3u; at++) {
		uint16_t from = 0;
		uint16_t to = 0;

		ncfg_shared_run(&shared, at, &from, &to);
		ncfg_buf_addf(&ours, "%s%u-%u", at ? ", " : "", (unsigned)from, (unsigned)to);
	}
	ncfg_plan_warnf(builder->plan, interface->name,
	    "port forward `%s/%s` waits at port %lld, and %s is shared: the provider sends that port to "
	    "another customer. Yours are %s%s; take one of them as `port`, and `to_port = %lld` keeps "
	    "the one inside", interface->name, forward->name, (long long)forward->port, shared.address,
	    ncfg_buf_text(&ours), ncfg_shared_runs(&shared) > 3u ? " and more" : "",
	    (long long)(forward->to_port.has ? forward->to_port.value : forward->port));
	ncfg_buf_free(&ours);
}

/*
 * What a forward needs that the forward itself does not set (0298), said
 * before the apply: IPv4 forwards by the setting of the interface a packet
 * arrives on, and a forward chain that drops by default drops the translated
 * traffic like any other unless a rule accepts it.
 */
static void warn_forwards(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	size_t                 i;
	size_t                 at;

	for (i = 0; i < desired->interface_count; i++) {
		const ncfg_interface_t *interface = &desired->interfaces[i];

		size_t passing = 0;

		if (interface->port_forward_count == 0u) {
			continue;
		}
		/* A redirect is to this host (10.1006): nothing is forwarded, so the
		 * interface's setting is not asked; what is, is whether the input
		 * chain lets the port in. */
		for (at = 0; at < interface->port_forward_count; at++) {
			const ncfg_port_forward_t *forward = &interface->port_forwards[at];

			warn_others_port(builder, interface, forward);
			if (forward->to && strcmp(forward->to, NCFG_PORT_FORWARD_SELF) == 0) {
				const int64_t port = forward->to_port.has ? forward->to_port.value : forward->port;

				if (!ncfg_plan_input_accepts(desired, interface->name,
				        forward->protocol == NCFG_PORT_FORWARD_UDP ? NCFG_FIREWALL_PROTO_UDP
				                                                   : NCFG_FIREWALL_PROTO_TCP,
				        port)) {
					ncfg_plan_warnf(builder->plan, interface->name,
					    "port forward `%s/%s` redirects to this host's port %lld, and the "
					    "firewall's input chain drops it: accept it on `%s`", interface->name,
					    forward->name, (long long)port, interface->name);
				}
			} else {
				passing++;
			}
		}
		if (passing == 0u) {
			continue;
		}
		if (!interface->forwarding.has || !interface->forwarding.value) {
			ncfg_plan_warnf(builder->plan, interface->name,
			    "`%s` forwards ports but does not have `forwarding = true`: IPv4 forwards a "
			    "packet by the setting of the interface it arrives on, so the translated "
			    "traffic would be dropped there. Set it on `%s`", interface->name,
			    interface->name);
		}
		/* 0299: a reflected forward whose host is on no network the document
		 * holds has no return path to write, so a client beside the host is
		 * answered from the wrong address. */
		for (at = 0; at < interface->port_forward_count; at++) {
			const ncfg_port_forward_t *forward = &interface->port_forwards[at];
			const char                *via = NULL;
			const char                *network = NULL;

			if (forward->to && strcmp(forward->to, NCFG_PORT_FORWARD_SELF) == 0) {
				continue;
			}
			if ((!forward->hairpin.has || forward->hairpin.value) &&
			    !network_of(builder->plan, desired, forward->to, &via, &network)) {
				ncfg_plan_warnf(builder->plan, interface->name,
				    "port forward `%s/%s` is reflected for clients inside, but no interface "
				    "here has a static address on %s's network, so there is no return path "
				    "and a client beside that host is answered from the wrong address. Give "
				    "the interface towards it a static address, or set `hairpin = false`",
				    interface->name, forward->name, forward->to);
			}
		}
		if (!desired->firewall || desired->firewall->forward.policy != NCFG_FIREWALL_POLICY_DROP) {
			continue;
		}
		for (at = 0; at < interface->port_forward_count; at++) {
			const ncfg_port_forward_t   *forward = &interface->port_forwards[at];
			const ncfg_firewall_chain_t *chain = &desired->firewall->forward;
			int                          accepted =
			    ncfg_plan_forward_accepts(desired, interface->name,
			        forward->protocol == NCFG_PORT_FORWARD_UDP ? NCFG_FIREWALL_PROTO_UDP
			                                                   : NCFG_FIREWALL_PROTO_TCP,
			        forward->to_port.has ? forward->to_port.value : forward->port, forward->to) ||
			    (forward->to && strcmp(forward->to, NCFG_PORT_FORWARD_SELF) == 0);
			size_t                       r;
			size_t                       t;

			for (r = 0; !accepted && r < chain->rule_count; r++) {
				if (chain->rules[r].action != NCFG_FIREWALL_ACCEPT) {
					continue;
				}
				for (t = 0; t < chain->rules[r].to_count; t++) {
					accepted = accepted || strcmp(chain->rules[r].to[t], forward->to) == 0;
				}
			}
			if (!accepted) {
				ncfg_plan_warnf(builder->plan, interface->name,
				    "port forward `%s/%s` sends to %s, and the firewall's forward chain drops "
				    "by default with no accept rule naming that address, so the translated "
				    "traffic is dropped. Add `accept \"%s\" { protocol = \"%s\"; port = "
				    "[%lld]; to = [\"%s\"] }` to `forward`", interface->name, forward->name,
				    forward->to, forward->name,
				    forward->protocol == NCFG_PORT_FORWARD_UDP ? "udp" : "tcp",
				    (long long)(forward->to_port.has ? forward->to_port.value : forward->port),
				    forward->to);
			}
		}
	}
}

/*
 * To the ports a provider gives of an address others have too (10.1210): a rule for what
 * needs to keep its port and one for the rest, which `nft.h` has the spelling of, or one where the address is
 * ours alone. None while the provider has not said, since to masquerade meanwhile would be
 * to use the others' ports. 0 where there is no memory.
 */
static int want_shared(ncfg_builder_t *builder, const ncfg_device_t *device, const char **wanted,
    size_t *count)
{
	ncfg_shared_address_t shared;
	size_t                rules;
	size_t                at;

	if (!ncfg_observed_shared_address(builder->observed, &device->kind.tunnel, &shared, NULL, 0)) {
		return 1;
	}
	rules = shared.length == 0u ? 1u : 2u;
	for (at = 0; at < rules; at++) {
		const char *entry = rules == 1u
		    ? ncfg_plan_internf(builder->plan, "%s %s", device->name, shared.address)
		    : ncfg_plan_internf(builder->plan, "%s %s %u/%u/%u %s", device->name, shared.address,
		          shared.offset, shared.length, shared.set, at ? "turn" : "keep");

		if (!entry) {
			return 0;
		}
		wanted[(*count)++] = entry;
	}
	return 1;
}

void ncfg_plan_nat(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	const char           **wanted;
	size_t                 count = 0;
	int                    forwarding = 0;
	ncfg_op_t              op;
	ncfg_op_t              inverse;
	ncfg_reason_t          reason;
	ncfg_firewall_t       *was = NULL;
	char                   refusal[NCFG_ERROR_MAX];
	int                    uplinks_same;
	int                    firewall_same;
	int                    forwards_same;
	ncfg_forward_rule_t   *forwards;
	ncfg_forward_rule_t   *forwards_was;
	size_t                 forward_count = 0;
	const char           **offloaded = NULL;
	size_t                 offloaded_count = 0;
	const char           **clamped = NULL;
	size_t                 clamped_count = 0;
	int                    clamp_same;
	int                    offload_wanted = 0;
	int                    offload_same;
	int                    failed = 0;
	uint32_t               waits_on = 0;
	size_t                 waits = 0;
	size_t                 i;

	if (desired->interface_count != 0u) {
		wanted = calloc(desired->interface_count, 2u * sizeof(*wanted)); /* `want_shared` */
		if (!wanted) {
			builder->plan->failed = 1;
			return;
		}
	} else {
		wanted = NULL;
	}
	for (i = 0; i < desired->interface_count; i++) {
		const ncfg_interface_t *interface = &desired->interfaces[i];

		if (interface->nat.has && interface->nat.value) {
			const ncfg_device_t *device = ncfg_plan_device(desired, interface->name);

			if (device && device->kind.kind == (int)NCFG_KIND_TUNNEL && device->kind.tunnel.shared) {
				if (!want_shared(builder, device, wanted, &count)) {
					free(wanted);
					builder->plan->failed = 1;
					return;
				}
			} else if (interface->nat_address) {
				/* `NAME ADDRESS` for source NAT to an address (10.1007): a
				 * space is in no interface name, so the one entry says both. */
				ncfg_buf_t entry;

				ncfg_buf_init(&entry, 0);
				ncfg_buf_addf(&entry, "%s %s", interface->name, interface->nat_address);
				wanted[count] = ncfg_plan_intern(builder->plan, ncfg_buf_text(&entry));
				ncfg_buf_free(&entry);
				if (!wanted[count]) {
					free(wanted);
					builder->plan->failed = 1;
					return;
				}
				count++;
			} else if (interface->nat_family) {
				/* `NAME ipv4`, likewise. */
				wanted[count] = ncfg_plan_internf(builder->plan, "%s %s", interface->name,
				    interface->nat_family);
				if (!wanted[count]) {
					free(wanted);
					builder->plan->failed = 1;
					return;
				}
				count++;
			} else {
				wanted[count++] = interface->name;
			}
		}
		if (interface->forwarding.has && interface->forwarding.value) {
			forwarding = 1;
		}
	}
	if (count != 0u) {
		qsort(wanted, count, sizeof(*wanted), by_name);
	}

	warn_conflicts(builder, count);
	/*
	 * Forwarding is what makes NAT do anything, and the two are set
	 * independently, so this is the mistake that produces a router which
	 * translates nothing because nothing was forwarded to it.
	 */
	if (count != 0u && !forwarding) {
		ncfg_plan_warn(builder->plan, NULL,
		    "`nat` is set but no interface has `forwarding = true`, so nothing will "
		    "reach the translation. Set it on both sides: the LAN, where the traffic "
		    "arrives, and the uplink, where the replies do.");
	} else if (count != 0u) {
		/*
		 * The half people leave out when forwarding is thought of as the
		 * LAN's: the replies arrive on the translating interface, and IPv4
		 * forwards by the setting of the interface a packet arrives on, so
		 * they are dropped there and the router looks dead from inside.
		 */
		for (i = 0; i < desired->interface_count; i++) {
			const ncfg_interface_t *interface = &desired->interfaces[i];

			if (!(interface->nat.has && interface->nat.value) ||
			    (interface->forwarding.has && interface->forwarding.value)) {
				continue;
			}
			ncfg_plan_warnf(builder->plan, interface->name,
			    "`%s` translates traffic but does not have `forwarding = true`: the "
			    "replies arrive on `%s`, and IPv4 forwards a packet by the setting of "
			    "the interface it arrives on, so they would be dropped there. Set it on "
			    "`%s` too", interface->name, interface->name, interface->name);
		}
	}

	warn_forwards(builder);
	forwards = wanted_forwards(builder, &forward_count, &failed);
	forwards_was = installed_forwards(builder->observed, &failed);
	if (failed) {
		builder->plan->failed = 1;
		free(forwards_was);
		free(forwards);
		free(wanted);
		return;
	}
	forwards_same = same_forwards(forwards, forward_count, forwards_was, builder->observed);
	/*
	 * Flow offload (0319): the links of every interface that forwards or
	 * translates, those that exist -- a flowtable naming an absent device is
	 * refused, and one that appears later is a difference the next pass
	 * repairs. Sorted, as the observation's are.
	 */
	if (desired->globals.flow_offload.has && desired->interface_count != 0u) {
		offloaded = calloc(desired->interface_count, sizeof(*offloaded));
		if (!offloaded) {
			builder->plan->failed = 1;
			free(forwards_was);
			free(forwards);
			free(wanted);
			return;
		}
		for (i = 0; i < desired->interface_count; i++) {
			const ncfg_interface_t *interface = &desired->interfaces[i];

			if (((interface->nat.has && interface->nat.value) ||
			        (interface->forwarding.has && interface->forwarding.value)) &&
			    ncfg_observed_link(builder->observed, interface->name)) {
				offloaded[offloaded_count++] = interface->name;
			}
		}
		if (offloaded_count > 1u) {
			qsort(offloaded, offloaded_count, sizeof(*offloaded), by_name);
		}
	}
	/* A host list's file left out (10.1017): its set holds the rest, and the
	 * rules that look in it match less than the document says. */
	for (i = 0; desired->firewall && i < desired->firewall->list_count; i++) {
		char digest[NCFG_SHA256_HEX_SIZE];
		char problem[512];

		if (ncfg_nft_list_digest(&desired->firewall->lists[i], digest, sizeof(digest), problem,
		        sizeof(problem)) && problem[0]) {
			ncfg_plan_warnf(builder->plan, NULL,
			    "host list `%s`: %s, so its sets hold the rest of it and the rules that "
			    "look in them match less than the document says",
			    desired->firewall->lists[i].name, problem);
		}
	}
	offload_wanted = desired->globals.flow_offload.has && offloaded_count != 0u;
	if (desired->globals.flow_offload.has && offloaded_count == 0u) {
		ncfg_plan_warn(builder->plan, NULL,
		    "`flow_offload` is set and no interface with `forwarding` or `nat` has a link "
		    "yet, so there is nothing to offload between; the flowtable is written when one "
		    "appears");
	}
	if (offload_wanted && desired->globals.flow_offload.value == NCFG_FLOW_OFFLOAD_HARDWARE) {
		ncfg_buf_t named;

		ncfg_buf_init(&named, 0);
		for (i = 0; i < offloaded_count; i++) {
			ncfg_buf_addf(&named, "%s%s", i ? "`, `" : "", offloaded[i]);
		}
		ncfg_plan_warnf(builder->plan, NULL,
		    "`flow_offload = \"hardware\"` asks the drivers of `%s` to carry established "
		    "flows; a driver with no flow offload refuses it, and the table is one "
		    "transaction, so NAT and the firewall are then not applied either (0319). "
		    "`\"software\"` works on every device", ncfg_buf_text(&named));
		ncfg_buf_free(&named);
	}
	{
		const ncfg_observed_offload_t *seen = builder->observed->offload;

		offload_same = !offload_wanted ? seen == NULL
		    : seen && seen->rules == NCFG_NFT_OFFLOAD_RULES &&
		        seen->hardware == (desired->globals.flow_offload.value ==
		                           NCFG_FLOW_OFFLOAD_HARDWARE) &&
		        same_uplinks((const char *const *)offloaded, offloaded_count,
		            (const char *const *)seen->devices, seen->device_count);
	}
	/* MSS clamping (0334): every interface the document clamps on, whether
	 * or not its link is there yet -- a PPPoE uplink appears when it dials,
	 * and the rule matches it by name when it does. */
	if (desired->interface_count != 0u) {
		clamped = calloc(desired->interface_count, sizeof(*clamped));
		if (!clamped) {
			builder->plan->failed = 1;
			free(offloaded);
			free(forwards_was);
			free(forwards);
			free(wanted);
			return;
		}
		for (i = 0; i < desired->interface_count; i++) {
			if (desired->interfaces[i].clamp_mss) {
				clamped[clamped_count++] = desired->interfaces[i].name;
			}
		}
		if (clamped_count > 1u) {
			qsort(clamped, clamped_count, sizeof(*clamped), by_name);
		}
	}
	clamp_same = same_uplinks((const char *const *)clamped, clamped_count,
	    (const char *const *)builder->observed->clamp, builder->observed->clamp_count) &&
	    builder->observed->clamp_rules == (int64_t)(2u * clamped_count);
	uplinks_same = same_uplinks((const char *const *)wanted, count,
	    (const char *const *)builder->observed->nat, builder->observed->nat_count);
	firewall_same = ncfg_nft_firewall_matches(desired->firewall, builder->observed->firewall,
	    refusal, sizeof(refusal));
	if (refusal[0] != '\0') {
		ncfg_plan_warnf(builder->plan, NULL,
		    "the firewall cannot be written to nftables: %s. The table is replaced in one "
		    "transaction, so applying this changes neither the firewall nor NAT until it is "
		    "fixed", refusal);
	}
	/* 0294: another table's filter chain at netcfgd's hooks sees every packet
	 * too, and the strictest verdict wins -- so a `drop` here can drop what a
	 * container runtime forwards. Said before the apply, and not fought. */
	if (desired->firewall && builder->observed->filter_neighbour_count) {
		ncfg_buf_t buf;

		ncfg_buf_init(&buf, 0);
		for (i = 0; i < builder->observed->filter_neighbour_count; i++) {
			if (!ncfg_plan_neighbour_is_quiet(builder->observed, desired->firewall,
			        builder->observed->filter_neighbours[i])) {
				ncfg_buf_addf(&buf, "%s%s", buf.length ? "`, `" : "",
				    builder->observed->filter_neighbours[i]);
			}
		}
		if (buf.length) {
			ncfg_plan_warnf(builder->plan, NULL,
			    "other nftables tables filter at the firewall's hooks too: `%s`. Both see "
			    "every packet and the strictest verdict wins, so a `drop` in netcfgd's firewall "
			    "can drop traffic those tables accept -- a container runtime's forwarding, for "
			    "one. netcfgd does not touch them", ncfg_buf_text(&buf));
		}
		ncfg_buf_free(&buf);
	}
	if (uplinks_same && firewall_same && forwards_same && offload_same && clamp_same) {
		free(clamped);
		free(offloaded);
		free(forwards_was);
		free(forwards);
		free(wanted);
		return;
	}
	/*
	 * **A firewall change can cut the connection it is applied over** -- an
	 * `input` that drops the operator's ssh -- and 10.546 is the holder's
	 * word that the control path is part of what is configured. A confirm
	 * window is what brings a machine back from that, so a change with none
	 * says so before it runs rather than after the machine is out of reach.
	 */
	if (!firewall_same && desired->firewall &&
	    !ncfg_plan_confirm_window(desired, builder->options).has) {
		ncfg_plan_warn(builder->plan, NULL,
		    "this changes the firewall with no confirm window armed: a rule or policy that "
		    "drops the connection this is applied over would leave the machine out of reach "
		    "with nothing to put it back. Apply with `--confirm-within 60`, or set "
		    "`global { confirm = 60 }` so every change carries one");
	}
	waits = ncfg_plan_planned(builder, NCFG_OP_FIREWALL_REPLACES, &waits_on) ? 1u : 0u;
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_NFTABLES_REPLACE;
	op.u.nftables.uplinks = (const char *const *)wanted;
	op.u.nftables.uplink_count = count;
	op.u.nftables.firewall = desired->firewall;
	op.u.nftables.forwards = forwards;
	op.u.nftables.forward_count = forward_count;
	if (offload_wanted) {
		op.u.nftables.offload.has = 1;
		op.u.nftables.offload.value = desired->globals.flow_offload.value;
		op.u.nftables.offload_devices = (const char *const *)offloaded;
		op.u.nftables.offload_device_count = offloaded_count;
	}
	op.u.nftables.clamp = (const char *const *)clamped;
	op.u.nftables.clamp_count = clamped_count;
	memset(&inverse, 0, sizeof(inverse));
	inverse.kind = NCFG_OP_NFTABLES_REPLACE;
	/* The clamp as it stands, put back by a revert. */
	inverse.u.nftables.clamp = (const char *const *)builder->observed->clamp;
	inverse.u.nftables.clamp_count = builder->observed->clamp_count;
	/* The table as it stands, which is a real revert rather than a guess: an
	 * empty list and no firewall removes the table, and that is what a
	 * machine with no table had. The firewall is the installed one put back
	 * together, so undoing this op does not leave the host unprotected. */
	inverse.u.nftables.uplinks = (const char *const *)builder->observed->nat;
	inverse.u.nftables.uplink_count = builder->observed->nat_count;
	inverse.u.nftables.forwards = forwards_was;
	inverse.u.nftables.forward_count = forwards_was ? builder->observed->port_forward_count : 0u;
	/* The flowtable as it stands, put back as it was by a revert. */
	if (builder->observed->offload) {
		inverse.u.nftables.offload.has = 1;
		inverse.u.nftables.offload.value = builder->observed->offload->hardware ?
		    NCFG_FLOW_OFFLOAD_HARDWARE : NCFG_FLOW_OFFLOAD_SOFTWARE;
		inverse.u.nftables.offload_devices =
		    (const char *const *)builder->observed->offload->devices;
		inverse.u.nftables.offload_device_count = builder->observed->offload->device_count;
	}
	if (builder->observed->firewall) {
		was = installed(builder->observed->firewall);
		if (!was) {
			failed = 1;
		}
	}
	if (failed) {
		builder->plan->failed = 1;
		ncfg_firewall_free(was);
		free(clamped);
		free(offloaded);
		free(forwards_was);
		free(forwards);
		free(wanted);
		return;
	}
	inverse.u.nftables.firewall = was;
	if (uplinks_same && firewall_same && forwards_same) {
		const ncfg_observed_offload_t *seen = builder->observed->offload;

		reason = ncfg_plan_reason_differs(NULL, "flow_offload",
		    !offload_wanted ? "<none>"
		    : desired->globals.flow_offload.value == NCFG_FLOW_OFFLOAD_HARDWARE ? "hardware"
		                                                                      : "software",
		    !seen ? "<none>" : seen->hardware ? "hardware" : "software");
	} else if (uplinks_same && firewall_same) {
		reason = ncfg_plan_reason_differs(NULL, "port_forwards",
		    describe_forwards(builder->plan, forwards, forward_count),
		    describe_forwards(builder->plan, forwards_was, inverse.u.nftables.forward_count));
	} else if (!uplinks_same) {
		reason = ncfg_plan_reason_differs(NULL, "nat",
		    describe(builder->plan, (const char *const *)wanted, count),
		    describe(builder->plan, (const char *const *)builder->observed->nat,
		        builder->observed->nat_count));
	} else {
		const ncfg_firewall_t          *fw = desired->firewall;
		const ncfg_observed_firewall_t *seen = builder->observed->firewall;

		const char **names = fw && fw->chain_count ? calloc(fw->chain_count, sizeof(*names))
		                                           : NULL;
		size_t       named = 0;

		for (named = 0; names && named < fw->chain_count; named++) {
			names[named] = fw->chains[named].name;
		}
		reason = ncfg_plan_reason_differs(NULL, "firewall",
		    fw ? describe_firewall(builder->plan, policy_word(fw->input.policy),
		        fw->input.rule_count, policy_word(fw->forward.policy), fw->forward.rule_count,
		        policy_word(fw->output.policy), fw->output.rule_count, names, named) : "<none>",
		    /* Written rules on both sides: `was` folds the kernel's rows
		     * back into them, where a row count read a rule gained as two
		     * lost. */
		    seen && was ? describe_firewall(builder->plan, seen->input, was->input.rule_count,
		        seen->forward, was->forward.rule_count, seen->output, was->output.rule_count,
		        (const char *const *)seen->chains, seen->chain_count) : "<none>");
		free(names);
	}
	(void)ncfg_builder_push(builder, &op, &reason, &waits_on, waits, &inverse);
	/* `ncfg_plan_add` copies the list and the firewall into the plan, so these
	 * are the caller's to give back -- the same bargain every string an op
	 * names is under. */
	ncfg_firewall_free(was);
	free(clamped);
	free(offloaded);
	free(forwards_was);
	free(forwards);
	free(wanted);
}
