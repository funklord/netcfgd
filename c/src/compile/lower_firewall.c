/*
 * lower_firewall.c -- layer one's `firewall` block, from text into the model.
 *
 * THE GRAMMAR IS 0294'S AND THIS FILE IS WHERE IT IS ENFORCED
 *
 *     firewall {
 *         input {
 *             policy = "drop"
 *             accept "ssh"         { protocol = "tcp"; port = [22] }
 *             accept "established" { state = ["established", "related"] }
 *             drop   "netbios"     { protocol = "udp"; port = [137, 138] }
 *         }
 *         forward { policy = "drop" }
 *         output  { policy = "accept" }
 *     }
 *
 * **The action is the block's head and the name is its label.** Both halves
 * are 0294's: `rule` is already policy routing's word in this language, and
 * 0287 needs a rule to carry its own standing, which a position in a list
 * cannot be -- inserting a rule above it renames everything below.
 *
 * WHAT IS REFUSED RATHER THAN INTERPRETED
 *   Everything the kernel could not be asked for, and everything two readers
 *   could read differently. A `policy` of `reject`, because nftables has no
 *   such policy and rendering it as `drop` would be this file deciding
 *   somebody's security posture. A rule with no name, because the name is its
 *   identity. Two rules with one name in a chain, because the second would
 *   silently become the first's standing. A `port` with `icmp`, because the
 *   protocol has none and the transaction would be refused by the kernel for
 *   a reason that reads as netcfgd's fault. A state word outside the four,
 *   because `ct state` takes exactly those.
 *
 *   The rule the refusals follow is the tree's: a document that compiles and
 *   cannot be rendered is worse than one that is refused, and a refusal that
 *   names the key is worth more than one that names the block.
 */
#include "lower_internal.h"

#include "ncfg/replaced.h"
#include "ncfg/schedule.h"
#include "ncfg/base.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The four words `ct state` takes, which is the whole set and not a subset of
 * a larger vocabulary: anything else is a typo or a feature this build does
 * not have, and both want saying rather than passing through. */
static const char *const state_words[] = { "new", "established", "related", "invalid" };

static void rule_free(ncfg_firewall_rule_t *rule)
{
	free(rule->name);
	free(rule->ports);
	free(rule->icmp_types);
	ncfg_strings_free(rule->port_ranges, rule->port_range_count);
	ncfg_strings_free(rule->from, rule->from_count);
	ncfg_strings_free(rule->to, rule->to_count);
	free(rule->interface);
	free(rule->out_interface);
	ncfg_strings_free(rule->states, rule->state_count);
	ncfg_strings_free(rule->mac, rule->mac_count);
	ncfg_strings_free(rule->mac_lists, rule->mac_list_count);
	ncfg_strings_free(rule->mac_written, rule->mac_written_count);
	free(rule->hours);
	free(rule->over);
	ncfg_strings_free(rule->days, rule->day_count);
	ncfg_strings_free(rule->utc_pieces, rule->utc_piece_count);
	ncfg_strings_free(rule->not_from, rule->not_from_count);
	ncfg_strings_free(rule->not_to, rule->not_to_count);
	ncfg_strings_free(rule->not_ports, rule->not_port_count);
	ncfg_strings_free(rule->not_interfaces, rule->not_interface_count);
	ncfg_strings_free(rule->not_out_interfaces, rule->not_out_interface_count);
	ncfg_strings_free(rule->not_mac, rule->not_mac_count);
	free(rule->not_icmp_types);
	ncfg_strings_free(rule->not_protocols, rule->not_protocol_count);
	ncfg_strings_free(rule->source_ports, rule->source_port_count);
	ncfg_strings_free(rule->not_source_ports, rule->not_source_port_count);
	free(rule->reject_with);
	ncfg_strings_free(rule->tcp_flags, rule->tcp_flag_count);
	ncfg_strings_free(rule->not_tcp_flags, rule->not_tcp_flag_count);
	free(rule->limit);
	free(rule->limit_over);
	free(rule->user);
	free(rule->group);
	ncfg_strings_free(rule->not_users, rule->not_user_count);
	ncfg_strings_free(rule->not_groups, rule->not_group_count);
	ncfg_strings_free(rule->from_written, rule->from_written_count);
	ncfg_strings_free(rule->to_written, rule->to_written_count);
	ncfg_strings_free(rule->not_from_written, rule->not_from_written_count);
	ncfg_strings_free(rule->not_to_written, rule->not_to_written_count);
	free(rule->set_mark);
	free(rule->set_class);
	free(rule->jump);
	free(rule->to_type);
	free(rule->set_ct_mark);
	free(rule->mark);
	free(rule->ct_mark);
	memset(rule, 0, sizeof(*rule));
}

static void chain_free(ncfg_firewall_chain_t *chain)
{
	size_t i;

	for (i = 0; i < chain->rule_count; i++) {
		rule_free(&chain->rules[i]);
	}
	free(chain->rules);
	for (i = 0; i < chain->slot_count; i++) {
		free(chain->slots[i].name);
	}
	free(chain->slots);
	free(chain->name);
	memset(chain, 0, sizeof(*chain));
}

/*
 * `accept`, `drop` or `reject` -- the block's head rather than a key.
 *
 * Returns 0 for a head that is none of them, which the caller reports as what
 * it is: an unknown block inside a chain, with the three that are allowed
 * named. A chain's own keys and a rule's are different vocabularies and the
 * diagnostic has to say which one the reader is in.
 */
static int rule_action(const char *head, int *out)
{
	if (strcmp(head, "accept") == 0) {
		*out = NCFG_FIREWALL_ACCEPT;
		return 1;
	}
	if (strcmp(head, "drop") == 0) {
		*out = NCFG_FIREWALL_DROP;
		return 1;
	}
	if (strcmp(head, "reject") == 0) {
		*out = NCFG_FIREWALL_REJECT;
		return 1;
	}
	/* A rule that sets and lets the packet go on (0346): no verdict, as a
	 * counting slot has none. */
	if (strcmp(head, "continue") == 0) {
		*out = NCFG_FIREWALL_NONE;
		return 1;
	}
	/* Into a chain of the firewall's own, named by `chain` (10.1011). */
	if (strcmp(head, "jump") == 0) {
		*out = NCFG_FIREWALL_JUMP;
		return 1;
	}
	if (strcmp(head, "goto") == 0) {
		*out = NCFG_FIREWALL_GOTO;
		return 1;
	}
	/* And back out of it, where the rules after are not for this packet
	 * (10.1058): what makes an exemption from a chain sayable. */
	if (strcmp(head, "return") == 0) {
		*out = NCFG_FIREWALL_RETURN;
		return 1;
	}
	return 0;
}

/* **Two words and not three.** nftables has no `policy reject`: a chain's
 * policy is what happens to a packet no rule matched, and the kernel offers
 * accept and drop. A document asking for a third is refused here rather than
 * rendered as one of these, which would be this file choosing. */
static void chain_policy(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    int *out)
{
	char *word = ncfg_as_string(ctx, assignment->value);

	if (!word) {
		return;
	}
	if (strcmp(word, "accept") == 0) {
		*out = NCFG_FIREWALL_POLICY_ACCEPT;
	} else if (strcmp(word, "drop") == 0) {
		*out = NCFG_FIREWALL_POLICY_DROP;
	} else {
		ncfg_diag(ctx, assignment->span,
		    "`%s` is not a chain policy: one of accept, drop. A chain's policy is what "
		    "happens to a packet no rule matched, and the kernel has no `policy reject` "
		    "-- write a `reject` rule at the end of the chain instead", word);
	}
	free(word);
}

/* The protocol a word names, or -1: the table nft.c keeps (10.1004). */
static int protocol_word(const char *word)
{
	const int protocol = ncfg_firewall_protocol_from_word(word);

	return protocol == NCFG_FIREWALL_PROTO_NUMBER ? -1 : protocol;
}

/* `protocol`: a word, or any IP protocol by its number, 1 to 255, written as
 * a number or as its digits -- by its word where the language has one, so a
 * rule reads the same however it was written (10.1004). */
static void rule_protocol(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	int64_t number = -1;
	char   *word = NULL;

	if (assignment->value->kind == NCFG_AST_NUMBER) {
		if (!ncfg_as_i64(ctx, assignment->value, &number)) {
			return;
		}
	} else {
		word = ncfg_as_string(ctx, assignment->value);
		if (!word) {
			return;
		}
		if (word[0] >= '0' && word[0] <= '9') {
			char *end = NULL;

			number = strtoll(word, &end, 10);
			if (!end || *end != '\0') {
				number = 0;
			}
		}
	}
	if (word && number < 0) {
		const int protocol = protocol_word(word);

		if (protocol < 0) {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a protocol netcfgd matches: one of any, tcp, udp, sctp, dccp, "
			    "udplite, icmp, icmpv6, igmp, gre, esp, ah, ipip, sit, ospf, pim, vrrp, l2tp, "
			    "or any other by its number (0294, 0335, 10.1004)", word);
		} else {
			rule->protocol = protocol;
			rule->protocol_number = 0;
		}
		free(word);
		return;
	}
	free(word);
	if (number < 1 || number > 255) {
		ncfg_diag(ctx, assignment->span, "%lld is not an IP protocol: 1 to 255",
		    (long long)number);
		return;
	}
	rule->protocol = ncfg_firewall_protocol_of_number((unsigned char)number);
	rule->protocol_number = rule->protocol == NCFG_FIREWALL_PROTO_NUMBER ? number : 0;
}

/*
 * One port, or a list of them, each a number or a range written as a string,
 * `"1000-2000"` (0331).
 *
 * A single number is accepted as well as a list, for the reason `addressing`
 * accepts a string or a list: a rule for one port is the common case and
 * `port = 22` is what somebody writes. A range is a string because the
 * language has no range literal, and `"60000-61000"` is what nft and iptables
 * both print.
 */
static void rule_ports(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	const ncfg_ast_value_t *value = assignment->value;
	ncfg_ast_value_t *const *entries;
	ncfg_ast_value_t        *one[1];
	size_t                   count;
	size_t                   i;

	if (value->kind == NCFG_AST_LIST) {
		entries = value->entries.at;
		count = value->entries.count;
	} else {
		/* Cast away the const for the one-element case only: the AST is the
		 * caller's and nothing here writes through it. */
		one[0] = (ncfg_ast_value_t *)value;
		entries = one;
		count = 1u;
	}
	free(rule->ports);
	rule->ports = NULL;
	rule->port_count = 0;
	ncfg_strings_free(rule->port_ranges, rule->port_range_count);
	rule->port_ranges = NULL;
	rule->port_range_count = 0;
	if (count == 0) {
		return;
	}
	rule->ports = calloc(count, sizeof(*rule->ports));
	if (!rule->ports) {
		ncfg_lower_oom(ctx);
		return;
	}
	for (i = 0; i < count; i++) {
		int64_t port = 0;

		if (entries[i]->kind == NCFG_AST_STRING) {
			unsigned long low = 0, high = 0;
			char          tail = 0;
			char          normal[16];
			char         *text = ncfg_as_string(ctx, entries[i]);

			if (!text) {
				continue;
			}
			if (sscanf(text, "%lu-%lu%c", &low, &high, &tail) != 2 || low < 1 ||
			    high > 65535 || low >= high) {
				ncfg_diag(ctx, entries[i]->span,
				    "`%s` is not a port range: two ports from 1 to 65535 with a dash, "
				    "the lower first, as \"1000-2000\"", text);
				free(text);
				continue;
			}
			free(text);
			/* Written back without leading zeros or spaces, so the digest
			 * and the reader agree on one spelling. */
			(void)snprintf(normal, sizeof(normal), "%lu-%lu", low, high);
			(void)ncfg_push_string(ctx, &rule->port_ranges, &rule->port_range_count, normal);
			continue;
		}
		if (entries[i]->kind != NCFG_AST_NUMBER) {
			ncfg_diag(ctx, entries[i]->span,
			    "a port is a number or a range as \"1000-2000\", found %s",
			    ncfg_ast_value_describe(entries[i]));
			continue;
		}
		if (!ncfg_as_i64(ctx, entries[i], &port)) {
			continue;
		}
		/* The kernel's range, said here rather than left to the transaction:
		 * `port = 0` and `port = 70000` are both things somebody types, and
		 * a refusal at compile time names the line. */
		if (port < 1 || port > 65535) {
			ncfg_diag(ctx, entries[i]->span,
			    "%lld is not a port: 1 to 65535", (long long)port);
			continue;
		}
		rule->ports[rule->port_count++] = port;
	}
}

/*
 * The ICMP and ICMPv6 types a rule may name in words (0333): the ones an
 * operator writes, as nft spells them. Anything else is written as its number.
 */
static const struct {
	int         icmpv6;
	int         type;
	const char *name;
} icmp_names[] = {
	{ 0, 0, "echo-reply" },
	{ 0, 3, "destination-unreachable" },
	{ 0, 5, "redirect" },
	{ 0, 8, "echo-request" },
	{ 0, 11, "time-exceeded" },
	{ 0, 12, "parameter-problem" },
	{ 1, 1, "destination-unreachable" },
	{ 1, 2, "packet-too-big" },
	{ 1, 3, "time-exceeded" },
	{ 1, 4, "parameter-problem" },
	{ 1, 128, "echo-request" },
	{ 1, 129, "echo-reply" },
	{ 1, 133, "nd-router-solicit" },
	{ 1, 134, "nd-router-advert" },
	{ 1, 135, "nd-neighbor-solicit" },
	{ 1, 136, "nd-neighbor-advert" },
};

const char *ncfg_icmp_type_name(int icmpv6, int64_t type)
{
	size_t at;

	for (at = 0; at < sizeof(icmp_names) / sizeof(icmp_names[0]); at++) {
		if ((icmp_names[at].icmpv6 != 0) == (icmpv6 != 0) && icmp_names[at].type == type) {
			return icmp_names[at].name;
		}
	}
	return NULL;
}

int64_t ncfg_icmp_type_number(int icmpv6, const char *name)
{
	size_t at;

	for (at = 0; name && at < sizeof(icmp_names) / sizeof(icmp_names[0]); at++) {
		if ((icmp_names[at].icmpv6 != 0) == (icmpv6 != 0) &&
		    strcmp(icmp_names[at].name, name) == 0) {
			return icmp_names[at].type;
		}
	}
	return -1;
}

/*
 * `icmp_type`: a name, a number, or a list of either (0333). Names are read
 * once the protocol is known, at the end of the rule, so the order the two
 * keys are written in does not matter; this keeps the words as written.
 */
static void rule_icmp_types(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    const ncfg_ast_value_t **out)
{
	(void)ctx;
	*out = assignment->value;
}

/* The words kept by `rule_icmp_types`, as numbers, for the protocol the rule
 * names. 0 where any is refused, with the diagnostic said. */
static int resolve_icmp_types(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value,
    const ncfg_firewall_rule_t *rule, int64_t **types, size_t *type_count)
{
	ncfg_ast_value_t *const *entries;
	ncfg_ast_value_t        *one[1];
	size_t                   count;
	size_t                   i;
	const int                icmpv6 = rule->protocol == NCFG_FIREWALL_PROTO_ICMPV6;

	if (value->kind == NCFG_AST_LIST) {
		entries = value->entries.at;
		count = value->entries.count;
	} else {
		one[0] = (ncfg_ast_value_t *)value;
		entries = one;
		count = 1u;
	}
	free(*types);
	*types = count ? calloc(count, sizeof(**types)) : NULL;
	*type_count = 0;
	if (count && !*types) {
		ncfg_lower_oom(ctx);
		return 0;
	}
	for (i = 0; i < count; i++) {
		int64_t type = -1;

		if (entries[i]->kind == NCFG_AST_STRING) {
			char *text = ncfg_as_string(ctx, entries[i]);

			type = ncfg_icmp_type_number(icmpv6, text);
			if (type < 0) {
				ncfg_diag(ctx, entries[i]->span,
				    "`%s` is not an %s type netcfgd knows by name: write its number, "
				    "0 to 255", text ? text : "", icmpv6 ? "ICMPv6" : "ICMP");
				free(text);
				return 0;
			}
			free(text);
		} else if (entries[i]->kind == NCFG_AST_NUMBER) {
			if (!ncfg_as_i64(ctx, entries[i], &type)) {
				return 0;
			}
			if (type < 0 || type > 255) {
				ncfg_diag(ctx, entries[i]->span,
				    "%lld is not an ICMP type: 0 to 255", (long long)type);
				return 0;
			}
		} else {
			ncfg_diag(ctx, entries[i]->span,
			    "an ICMP type is a name or a number, found %s",
			    ncfg_ast_value_describe(entries[i]));
			return 0;
		}
		(*types)[(*type_count)++] = type;
	}
	return 1;
}

static void rule_states(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	ncfg_words_t words;
	size_t       i;
	size_t       j;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	/* **Every word checked before any is kept**, so a list with one typo in
	 * it leaves the rule's states as they were rather than half written: a
	 * rule matching `established` where the document said `established,
	 * releated` is a rule nobody asked for. */
	for (i = 0; i < words.count; i++) {
		int known = 0;

		for (j = 0; j < sizeof(state_words) / sizeof(state_words[0]); j++) {
			if (strcmp(words.at[i].text, state_words[j]) == 0) {
				known = 1;
				break;
			}
		}
		if (!known) {
			ncfg_diag(ctx, words.at[i].span,
			    "`%s` is not a connection state: one of new, established, related, "
			    "invalid", words.at[i].text);
			ncfg_words_free(&words);
			return;
		}
	}
	ncfg_strings_free(rule->states, rule->state_count);
	rule->states = NULL;
	rule->state_count = 0;
	for (i = 0; i < words.count; i++) {
		(void)ncfg_push_string(ctx, &rule->states, &rule->state_count, words.at[i].text);
	}
	ncfg_words_free(&words);
}

/* An address list, held as written: the renderer has to put back what the
 * operator typed, which is why these are not canonicalised the way a routing
 * rule's selectors are. */
static void rule_addresses(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char ***out, size_t *count)
{
	ncfg_words_t words;
	size_t       i;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	ncfg_strings_free(*out, *count);
	*out = NULL;
	*count = 0;
	for (i = 0; i < words.count; i++) {
		(void)ncfg_push_string(ctx, out, count, words.at[i].text);
	}
	ncfg_words_free(&words);
}

/*
 * `mac`: the sending station, by address, by OUI prefix, or by host list
 * (10.592). Lists are resolved once every block is read -- `lower.c` -- and
 * the addresses written beside one are kept for the renderer only where one
 * is named, as an access point's are.
 */
static void rule_macs(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	ncfg_words_t words;
	size_t       i;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	for (i = 0; i < words.count; i++) {
		const char *text = words.at[i].text;
		char        why[NCFG_ERROR_MAX];
		char        normal[NCFG_STATION_ADDRESS_SIZE];

		if (strncmp(text, NCFG_HOST_LIST_PREFIX, strlen(NCFG_HOST_LIST_PREFIX)) == 0) {
			const char *name = text + strlen(NCFG_HOST_LIST_PREFIX);

			if (!ncfg_is_host_list_name(name)) {
				ncfg_diag(ctx, words.at[i].span,
				    "`%s` does not name a host list: after `%s` comes the list's name",
				    text, NCFG_HOST_LIST_PREFIX);
				continue;
			}
			if (!ncfg_has_string(rule->mac_lists, rule->mac_list_count, name)) {
				(void)ncfg_push_string(ctx, &rule->mac_lists, &rule->mac_list_count, name);
			}
			continue;
		}
		if (ncfg_station_is_prefix(text)
		    ? !ncfg_station_prefix_normalize(text, normal, sizeof(normal), why, sizeof(why))
		    : !ncfg_station_address_normalize(text, normal, sizeof(normal), why,
		          sizeof(why))) {
			ncfg_diag(ctx, words.at[i].span, "%s", why);
			continue;
		}
		if (!ncfg_has_string(rule->mac, rule->mac_count, normal)) {
			(void)ncfg_push_string(ctx, &rule->mac, &rule->mac_count, normal);
			(void)ncfg_push_string(ctx, &rule->mac_written, &rule->mac_written_count,
			    normal);
		}
	}
	ncfg_words_free(&words);
}

/* `hours`, refused by `schedule.h`'s own sentence and kept normalised. */
static void rule_hours(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	char *text = ncfg_as_string(ctx, assignment->value);
	char  normal[16];
	char  why[256];

	if (!text) {
		return;
	}
	if (!ncfg_schedule_hours_parse(text, NULL, NULL, normal, sizeof(normal), why,
	        sizeof(why))) {
		ncfg_diag(ctx, assignment->span, "`%s` %s", text, why);
		free(text);
		return;
	}
	free(text);
	free(rule->hours);
	rule->hours = strdup(normal);
	if (!rule->hours) {
		ncfg_diag(ctx, assignment->span, "out of memory");
	}
}

/*
 * `over`: "COUNT/DURATION", a duration being a number and `s`, `m`, `h` or
 * `d` -- `"8/15m"` -- kept as "COUNT/SECONDSs". Bounded so the kernel's limit
 * arithmetic stays sane: at least one packet, at most a million, over a
 * second to a week.
 */
/* A rate as `over`, `limit` and `limit_over` take it, into `*out` kept as
 * "COUNT/SECONDSs". */
static void rule_rate(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char **out)
{
	char         *text = ncfg_as_string(ctx, assignment->value);
	char          normal[48];
	char          unit = 0;
	char          tail = 0;
	unsigned long count = 0, amount = 0, seconds;

	if (!text) {
		return;
	}
	if (sscanf(text, "%lu/%lu%c%c", &count, &amount, &unit, &tail) != 3 ||
	    (unit != 's' && unit != 'm' && unit != 'h' && unit != 'd') || count == 0 ||
	    count > 1000000UL || amount == 0 || amount > 604800UL) {
		ncfg_diag(ctx, assignment->span,
		    "`%s` is not a rate `%s` takes: a count, a slash and a duration in s, m, h "
		    "or d, such as \"8/15m\"", text, assignment->key);
		free(text);
		return;
	}
	free(text);
	seconds = amount * (unit == 's' ? 1UL : unit == 'm' ? 60UL : unit == 'h' ? 3600UL : 86400UL);
	if (seconds > 604800UL) {
		ncfg_diag(ctx, assignment->span, "`%s` counts over a week at most", assignment->key);
		return;
	}
	(void)snprintf(normal, sizeof(normal), "%lu/%lus", count, seconds);
	free(*out);
	*out = strdup(normal);
	if (!*out) {
		ncfg_diag(ctx, assignment->span, "out of memory");
	}
}

/*
 * A count in a window, as `rule_rate` reads it, or **a rate in bytes a
 * second** (10.1009, 10.1010): any value without a slash, in the queue's rate
 * grammar, kept as `BBYTES/1s`. `over`'s per address; `limit`'s and
 * `limit_over`'s for the whole rule, which is how arriving traffic is policed.
 */
static void rule_rate_or_bytes(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char **out)
{
	char   *written = ncfg_as_string(ctx, assignment->value);
	int64_t bits = 0;

	if (written && strchr(written, '/') == NULL && (written[0] < '0' || written[0] > '9')) {
		ncfg_diag(ctx, assignment->span,
		    "`%s` is not a rate `%s` takes: a count, a slash and a duration in s, m, h or d, "
		    "such as \"8/15m\", or bytes a second, such as \"5mbit\"", written,
		    assignment->key);
	} else if (written && strchr(written, '/') == NULL) {
		if (ncfg_lower_rate_bits(ctx, written, assignment->span, &bits)) {
			char normal[48];

			if (bits / 8 < 1) {
				ncfg_diag(ctx, assignment->span, "`%s = \"%s\"` is less than a byte a second",
				    assignment->key, written);
			} else {
				(void)snprintf(normal, sizeof(normal), "B%lld/1s", (long long)(bits / 8));
				free(*out);
				*out = strdup(normal);
				if (!*out) {
					ncfg_lower_oom(ctx);
				}
			}
		}
	} else if (written) {
		rule_rate(ctx, assignment, out);
	}
	free(written);
}

/*
 * `days`, every word checked before any is kept, as `state`'s are; kept in
 * week order from Monday and once each, since a day is in a set or not.
 */
static void rule_days(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	static const int week[7] = { 1, 2, 3, 4, 5, 6, 0 };
	ncfg_words_t     words;
	unsigned         mask = 0;
	size_t           i;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	for (i = 0; i < words.count; i++) {
		const int day = ncfg_schedule_day(words.at[i].text, NULL);

		if (day < 0) {
			ncfg_diag(ctx, words.at[i].span,
			    "`%s` is not a day: one of mon, tue, wed, thu, fri, sat, sun, or the "
			    "whole name", words.at[i].text);
			ncfg_words_free(&words);
			return;
		}
		mask |= 1u << day;
	}
	ncfg_words_free(&words);
	ncfg_strings_free(rule->days, rule->day_count);
	rule->days = NULL;
	rule->day_count = 0;
	for (i = 0; i < 7u; i++) {
		if (mask & (1u << week[i])) {
			(void)ncfg_push_string(ctx, &rule->days, &rule->day_count,
			    ncfg_schedule_day_word(week[i]));
		}
	}
}

/*
 * One rule: the action from the head, the name from the label, the matches
 * from the keys.
 *
 * Returns 0 where the rule cannot be kept, which is a missing name or a
 * refused combination -- and the caller carries on with the next rule, so one
 * bad rule does not cost the chain its others. The document is refused anyway
 * once a diagnostic exists; carrying on is what makes a compile report every
 * fault rather than the first.
 */
/*
 * An interface a rule matches: a link's name, or the start of one and a `*`,
 * `"eth*"`, which is nftables' own wildcard (0345) -- every link whose name
 * begins so. Nothing else of a pattern: a `*` anywhere but last, or alone,
 * is refused, since nftables would read the first as a literal and the
 * second matches what no `interface` at all already does.
 */
static char *interface_pattern(ncfg_lower_ctx_t *ctx, const char *text, ncfg_span_t span)
{
	const size_t length = strlen(text);
	char        *copy;

	if (length > 1u && text[length - 1u] == '*') {
		/* IFNAMSIZ, a terminator counted. */
		char prefix[16];

		if (length - 1u >= sizeof(prefix) - 1u || memchr(text, '*', length - 1u)) {
			ncfg_diag(ctx, span, "`%s` is not an interface pattern: the start of a link's "
			    "name and one `*` at the end, as \"eth*\"", text);
			return NULL;
		}
		memcpy(prefix, text, length - 1u);
		prefix[length - 1u] = '\0';
		if (!ncfg_name_ok(ctx, prefix, span, ncfg_link_name_help)) {
			return NULL;
		}
	} else if (!ncfg_name_ok(ctx, text, span, ncfg_link_name_help)) {
		return NULL;
	}
	copy = strdup(text);
	if (!copy) {
		ncfg_lower_oom(ctx);
	}
	return copy;
}

static char *rule_interface(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value)
{
	char *text = ncfg_as_string(ctx, value);
	char *pattern;

	if (!text) {
		return NULL;
	}
	pattern = interface_pattern(ctx, text, value->span);
	free(text);
	return pattern;
}

/* `not_interface` and `not_out_interface`: a name or a list, each a link's
 * name or a pattern. */
static void rule_not_interfaces(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char ***out, size_t *count)
{
	ncfg_words_t words;
	size_t       i;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	ncfg_strings_free(*out, *count);
	*out = NULL;
	*count = 0;
	for (i = 0; i < words.count; i++) {
		char *pattern = interface_pattern(ctx, words.at[i].text, words.at[i].span);

		if (pattern && !ncfg_has_string(*out, *count, pattern)) {
			(void)ncfg_push_string(ctx, out, count, pattern);
		}
		free(pattern);
	}
	ncfg_words_free(&words);
}

/* Which family an address as written is: 4, 6, or 0 for a slot. */
static int address_family(const char *text)
{
	/* A slot is both families, and a host list's are known once it is
	 * resolved (10.1005). */
	if (strncmp(text, "@slot:", 6u) == 0 || strncmp(text, NCFG_HOST_LIST_PREFIX,
	        strlen(NCFG_HOST_LIST_PREFIX)) == 0) {
		return 0;
	}
	return strchr(text, ':') ? 6 : 4;
}

/* An exclusion list in the order the builder tests it (0345): IPv4 first,
 * then IPv6, then slots, each as written. */
static void order_by_family(char **list, size_t count)
{
	static const int order[3] = { 4, 6, 0 };
	char           **sorted;
	size_t           at;
	size_t           kept = 0;
	int              pass;

	if (count < 2u || !(sorted = malloc(count * sizeof(*sorted)))) {
		return;
	}
	for (pass = 0; pass < 3; pass++) {
		for (at = 0; at < count; at++) {
			if (address_family(list[at]) == order[pass]) {
				sorted[kept++] = list[at];
			}
		}
	}
	memcpy(list, sorted, count * sizeof(*sorted));
	free(sorted);
}

/* `not_port`, `source_port`, `not_source_port`: numbers and "LOW-HIGH"
 * ranges, kept as text, one spelling. */
static void rule_port_texts(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char ***list, size_t *list_count)
{
	const ncfg_ast_value_t *value = assignment->value;
	ncfg_ast_value_t *const *entries;
	ncfg_ast_value_t        *one[1];
	size_t                   count;
	size_t                   i;

	if (value->kind == NCFG_AST_LIST) {
		entries = value->entries.at;
		count = value->entries.count;
	} else {
		one[0] = (ncfg_ast_value_t *)value;
		entries = one;
		count = 1u;
	}
	ncfg_strings_free(*list, *list_count);
	*list = NULL;
	*list_count = 0;
	for (i = 0; i < count; i++) {
		char normal[16];

		if (entries[i]->kind == NCFG_AST_STRING) {
			unsigned long low = 0, high = 0;
			char          tail = 0;
			char         *text = ncfg_as_string(ctx, entries[i]);

			if (!text) {
				continue;
			}
			if (sscanf(text, "%lu-%lu%c", &low, &high, &tail) != 2 || low < 1 ||
			    high > 65535 || low >= high) {
				ncfg_diag(ctx, entries[i]->span,
				    "`%s` is not a port range: two ports from 1 to 65535 with a dash, "
				    "the lower first, as \"1000-2000\"", text);
				free(text);
				continue;
			}
			free(text);
			(void)snprintf(normal, sizeof(normal), "%lu-%lu", low, high);
		} else if (entries[i]->kind == NCFG_AST_NUMBER) {
			int64_t port = 0;

			if (!ncfg_as_i64(ctx, entries[i], &port)) {
				continue;
			}
			if (port < 1 || port > 65535) {
				ncfg_diag(ctx, entries[i]->span, "%lld is not a port: 1 to 65535",
				    (long long)port);
				continue;
			}
			(void)snprintf(normal, sizeof(normal), "%lld", (long long)port);
		} else {
			ncfg_diag(ctx, entries[i]->span,
			    "a port is a number or a range as \"1000-2000\", found %s",
			    ncfg_ast_value_describe(entries[i]));
			continue;
		}
		if (!ncfg_has_string(*list, *list_count, normal)) {
			(void)ncfg_push_string(ctx, list, list_count, normal);
		}
	}
}

/* `not_mac`: stations and `aa:bb:cc:*` prefixes, normalised and sorted as
 * `mac` is. */
static void rule_not_macs(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	ncfg_words_t words;
	size_t       i;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	for (i = 0; i < words.count; i++) {
		const char *text = words.at[i].text;
		char        why[NCFG_ERROR_MAX];
		char        normal[NCFG_STATION_ADDRESS_SIZE];

		if (ncfg_station_is_prefix(text)
		    ? !ncfg_station_prefix_normalize(text, normal, sizeof(normal), why, sizeof(why))
		    : !ncfg_station_address_normalize(text, normal, sizeof(normal), why,
		          sizeof(why))) {
			ncfg_diag(ctx, words.at[i].span, "%s", why);
			continue;
		}
		if (!ncfg_has_string(rule->not_mac, rule->not_mac_count, normal)) {
			(void)ncfg_push_string(ctx, &rule->not_mac, &rule->not_mac_count, normal);
		}
	}
	ncfg_words_free(&words);
}

/* `tcp_flags` and `not_tcp_flags`: flag words, kept in the header's order
 * whatever order they were written in, since the test is one mask (10.999). */
static void rule_tcp_flags(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char ***list, size_t *count)
{
	ncfg_words_t words;
	unsigned     bits = 0;
	unsigned     at;
	size_t       i;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	for (i = 0; i < words.count; i++) {
		const unsigned bit = ncfg_firewall_tcp_flag_bit(words.at[i].text);

		if (!bit) {
			ncfg_diag(ctx, words.at[i].span, "`%s` is not a TCP flag: one of fin, syn, rst, "
			    "psh, ack, urg, ecn, cwr", words.at[i].text);
			continue;
		}
		bits |= bit;
	}
	ncfg_words_free(&words);
	ncfg_strings_free(*list, *count);
	*list = NULL;
	*count = 0;
	for (at = 0; at < 8u; at++) {
		if (bits & (1u << at)) {
			(void)ncfg_push_string(ctx, list, count, ncfg_firewall_tcp_flag_word(at));
		}
	}
}

/* Whether `text` can name a user or a group (10.1002): a number, or a name of
 * the letters, digits, `_`, `-` and `.` the shadow tools take, not starting
 * with a digit or `-`, a `$` allowed last for a machine account. */
static int owner_ok(const char *text)
{
	size_t at;
	size_t length = strlen(text);
	int    digits = 1;

	if (length == 0u || length > 32u) {
		return 0;
	}
	for (at = 0; at < length; at++) {
		const char c = text[at];

		digits = digits && c >= '0' && c <= '9';
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		    c == '_' || c == '-' || c == '.' || (c == '$' && at + 1u == length))) {
			return 0;
		}
	}
	if (digits) {
		return length <= 10u && strtoull(text, NULL, 10) < 4294967295ULL;
	}
	return !(text[0] >= '0' && text[0] <= '9') && text[0] != '-';
}

/* `user`, `group`: one name or number; `not_user`, `not_group`: a list of
 * either. Numbers are kept as their text, so the list is one kind. */
static void rule_owner(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char **one, char ***list, size_t *count)
{
	const ncfg_ast_value_t *value = assignment->value;
	ncfg_ast_value_t *const *entries;
	ncfg_ast_value_t        *single[1];
	size_t                   total;
	size_t                   i;

	if (value->kind == NCFG_AST_LIST) {
		entries = value->entries.at;
		total = value->entries.count;
	} else {
		single[0] = (ncfg_ast_value_t *)value;
		entries = single;
		total = 1u;
	}
	if (one && total != 1u) {
		ncfg_diag(ctx, assignment->span, "`%s` names one owner; `not_%s` takes a list",
		    assignment->key, assignment->key);
		return;
	}
	for (i = 0; i < total; i++) {
		char  text[40];
		char *word = NULL;

		if (entries[i]->kind == NCFG_AST_NUMBER) {
			int64_t number = 0;

			if (!ncfg_as_i64(ctx, entries[i], &number)) {
				continue;
			}
			if (number < 0 || number >= 4294967295LL) {
				ncfg_diag(ctx, entries[i]->span, "%lld is not a user or group id",
				    (long long)number);
				continue;
			}
			(void)snprintf(text, sizeof(text), "%lld", (long long)number);
		} else if (entries[i]->kind == NCFG_AST_STRING) {
			word = ncfg_as_string(ctx, entries[i]);
			if (!word) {
				continue;
			}
			if (!owner_ok(word)) {
				ncfg_diag(ctx, entries[i]->span, "`%s` is not a user or group: a name or a "
				    "number", word);
				free(word);
				continue;
			}
			(void)snprintf(text, sizeof(text), "%s", word);
			free(word);
		} else {
			ncfg_diag(ctx, entries[i]->span, "an owner is a name or a number, found %s",
			    ncfg_ast_value_describe(entries[i]));
			continue;
		}
		if (one) {
			free(*one);
			*one = strdup(text);
			if (!*one) {
				ncfg_lower_oom(ctx);
			}
		} else if (!ncfg_has_string(*list, *count, text)) {
			(void)ncfg_push_string(ctx, list, count, text);
		}
	}
}

/* A mark as `set_mark`, `set_ct_mark`, `mark` and `ct_mark` take it (0346): a
 * number, or a number and a mask with a slash, normalised; the packet mark's
 * top bit refused, being netcfgd's (0338). */
static void rule_mark(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    char **out, int packet_mark)
{
	char     normal[32];
	char     number[24];
	char    *text = NULL;
	uint32_t value = 0, mask = 0;

	if (assignment->value->kind == NCFG_AST_NUMBER) {
		int64_t one = 0;

		if (!ncfg_as_i64(ctx, assignment->value, &one)) {
			return;
		}
		(void)snprintf(number, sizeof(number), "%lld", (long long)one);
		text = strdup(number);
	} else {
		text = ncfg_as_string(ctx, assignment->value);
	}
	if (!text) {
		return;
	}
	if (!ncfg_firewall_mark_normal(text, normal, sizeof(normal)) ||
	    !ncfg_firewall_mark_parts(normal, &value, &mask)) {
		ncfg_diag(ctx, assignment->span, "`%s` is not a mark: a number, or a number and a "
		    "mask, \"0x20/0xf0\", the number inside the mask", text);
		free(text);
		return;
	}
	free(text);
	if (packet_mark && ((value | (mask == 0xffffffffu ? 0u : mask)) & NCFG_FIREWALL_MARK_BIT)) {
		ncfg_diag(ctx, assignment->span, "`%s` uses the packet mark's top bit, 0x80000000, "
		    "which netcfgd keeps for itself (0338)", normal);
		return;
	}
	free(*out);
	*out = strdup(normal);
	if (!*out) {
		ncfg_lower_oom(ctx);
	}
}

/* A DSCP by name or number (0346), into an optional number. */
static void rule_dscp(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_optint_t *out)
{
	int number = -1;

	if (assignment->value->kind == NCFG_AST_NUMBER) {
		int64_t one = -1;

		if (!ncfg_as_i64(ctx, assignment->value, &one)) {
			return;
		}
		number = one >= 0 && one <= 63 ? (int)one : -1;
	} else {
		char *text = ncfg_as_string(ctx, assignment->value);

		if (!text) {
			return;
		}
		number = ncfg_firewall_dscp_number(text);
		free(text);
	}
	if (number < 0) {
		ncfg_diag(ctx, assignment->span, "not a DSCP: a number 0 to 63, or a name such as "
		    "ef, cs1 to cs7, af11 to af43, le");
		return;
	}
	out->has = 1;
	out->value = number;
}

/* `not_protocol`: the words `protocol` takes, `any` excepted, and numbers,
 * each kept as its word where it has one (10.1004). */
static void rule_not_protocols(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_rule_t *rule)
{
	const ncfg_ast_value_t *value = assignment->value;
	ncfg_ast_value_t *const *entries;
	ncfg_ast_value_t        *single[1];
	size_t                   total;
	size_t                   i;

	if (value->kind == NCFG_AST_LIST) {
		entries = value->entries.at;
		total = value->entries.count;
	} else {
		single[0] = (ncfg_ast_value_t *)value;
		entries = single;
		total = 1u;
	}
	for (i = 0; i < total; i++) {
		int64_t number = -1;
		char   *word = NULL;
		char    text[16];

		if (entries[i]->kind == NCFG_AST_NUMBER) {
			if (!ncfg_as_i64(ctx, entries[i], &number)) {
				continue;
			}
		} else if (entries[i]->kind == NCFG_AST_STRING) {
			word = ncfg_as_string(ctx, entries[i]);
			if (!word) {
				continue;
			}
			if (word[0] >= '0' && word[0] <= '9') {
				char *end = NULL;

				number = strtoll(word, &end, 10);
				if (!end || *end != '\0') {
					number = 0;
				}
			}
		} else {
			ncfg_diag(ctx, entries[i]->span, "a protocol is a word or a number, found %s",
			    ncfg_ast_value_describe(entries[i]));
			continue;
		}
		if (number >= 0) {
			int named;

			if (number < 1 || number > 255) {
				ncfg_diag(ctx, entries[i]->span, "%lld is not an IP protocol: 1 to 255",
				    (long long)number);
				free(word);
				continue;
			}
			named = ncfg_firewall_protocol_of_number((unsigned char)number);
			if (named != NCFG_FIREWALL_PROTO_NUMBER) {
				(void)snprintf(text, sizeof(text), "%s", ncfg_firewall_protocol_word(named));
			} else {
				(void)snprintf(text, sizeof(text), "%lld", (long long)number);
			}
		} else {
			const int protocol = protocol_word(word);

			if (protocol < 0 || protocol == NCFG_FIREWALL_PROTO_ANY) {
				ncfg_diag(ctx, entries[i]->span, "`%s` is not a protocol to exclude: a word "
				    "`protocol` takes, or a number 1 to 255", word);
				free(word);
				continue;
			}
			(void)snprintf(text, sizeof(text), "%s", word);
		}
		free(word);
		if (!ncfg_has_string(rule->not_protocols, rule->not_protocol_count, text)) {
			(void)ncfg_push_string(ctx, &rule->not_protocols, &rule->not_protocol_count, text);
		}
	}
}

/*
 * The checks 0345 puts on a rule's exclusions, once every key is read. 0 with
 * the diagnostic said.
 */
static int check_exclusions(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_firewall_rule_t *rule)
{
	char *const *lists[2] = { rule->from, rule->to };
	const size_t counts[2] = { rule->from_count, rule->to_count };
	char *const *nots[2] = { rule->not_from, rule->not_to };
	const size_t not_counts[2] = { rule->not_from_count, rule->not_to_count };
	const char  *keys[2] = { "from", "to" };
	int          side;

	{
		const size_t sizes[] = { rule->not_user_count, rule->not_group_count,
			rule->not_source_port_count, rule->not_from_count,
			rule->not_to_count, rule->not_port_count,
			rule->not_interface_count, rule->not_out_interface_count, rule->not_mac_count,
			rule->not_icmp_type_count, rule->not_protocol_count };
		size_t       at;

		for (at = 0; at < sizeof(sizes) / sizeof(sizes[0]); at++) {
			if (sizes[at] > NCFG_FIREWALL_NOT_MAX) {
				ncfg_diag(ctx, block->span, "rule `%s` excludes %zu of one kind, and %u is "
				    "the most: each is a test in every kernel rule it becomes; split it",
				    rule->name, sizes[at], (unsigned)NCFG_FIREWALL_NOT_MAX);
				return 0;
			}
		}
	}
	if ((rule->source_port_count || rule->not_source_port_count) &&
	    rule->protocol != NCFG_FIREWALL_PROTO_TCP && rule->protocol != NCFG_FIREWALL_PROTO_UDP &&
	    rule->protocol != NCFG_FIREWALL_PROTO_SCTP) {
		ncfg_diag(ctx, block->span, "rule `%s` matches source ports with no protocol that has "
		    "them: add `protocol = \"tcp\"`, `\"udp\"` or `\"sctp\"`", rule->name);
		return 0;
	}
	if (rule->not_port_count && rule->protocol != NCFG_FIREWALL_PROTO_TCP &&
	    rule->protocol != NCFG_FIREWALL_PROTO_UDP && rule->protocol != NCFG_FIREWALL_PROTO_SCTP) {
		ncfg_diag(ctx, block->span, "rule `%s` excludes ports with no protocol that has them: "
		    "add `protocol = \"tcp\"`, `\"udp\"` or `\"sctp\"`", rule->name);
		return 0;
	}
	/* One meter per rule: `over` and `connections_over` each key a set on
	 * the source, and two sets in one rule are two rules (10.1001). */
	if (rule->over && rule->connections_over) {
		ncfg_diag(ctx, block->span, "rule `%s` counts both `over` and `connections_over`: "
		    "write a rule for each", rule->name);
		return 0;
	}
	/* **A rule that goes on must set something** (0346): `continue` with
	 * nothing to set only counts, which a rule of its own is not for. */
	if (rule->action == NCFG_FIREWALL_NONE && !rule->set_mark && !rule->set_ct_mark &&
	    !rule->restore_mark && !rule->save_mark && !rule->set_dscp.has && !rule->notrack &&
	    !rule->log && !rule->set_class) {
		ncfg_diag(ctx, block->span, "rule `%s` continues and sets nothing: `continue` is for "
		    "a rule with `set_mark`, `set_ct_mark`, `restore_mark`, `save_mark`, `set_dscp`, "
		    "`set_class`, `notrack` or `log`", rule->name);
		return 0;
	}
	if (rule->limit && rule->limit_over) {
		ncfg_diag(ctx, block->span, "rule `%s` has both `limit` and `limit_over`: a rule is "
		    "within its rate or past it, and two rules say both", rule->name);
		return 0;
	}
	if ((rule->tcp_flag_count || rule->not_tcp_flag_count) &&
	    rule->protocol != NCFG_FIREWALL_PROTO_TCP) {
		ncfg_diag(ctx, block->span, "rule `%s` matches TCP flags without `protocol = "
		    "\"tcp\"`", rule->name);
		return 0;
	}
	{
		size_t a;
		size_t b;

		for (a = 0; a < rule->tcp_flag_count; a++) {
			for (b = 0; b < rule->not_tcp_flag_count; b++) {
				if (strcmp(rule->tcp_flags[a], rule->not_tcp_flags[b]) == 0) {
					ncfg_diag(ctx, block->span, "rule `%s` wants `%s` both set and clear, "
					    "which no packet is", rule->name, rule->tcp_flags[a]);
					return 0;
				}
			}
		}
	}
	if (rule->not_protocol_count && rule->protocol != NCFG_FIREWALL_PROTO_ANY) {
		ncfg_diag(ctx, block->span, "rule `%s` matches one protocol and excludes others: "
		    "a rule of one protocol is none of the rest already", rule->name);
		return 0;
	}
	/* **An exclusion of a family no address of the rule is** could never
	 * apply: every packet the rule matches is of the other family. */
	for (side = 0; side < 2; side++) {
		size_t at;
		size_t n;

		if (!counts[side]) {
			continue;
		}
		for (n = 0; n < not_counts[side]; n++) {
			const int family = address_family(nots[side][n]);
			int       met = family == 0;

			for (at = 0; !met && at < counts[side]; at++) {
				const int one = address_family(lists[side][at]);

				met = one == 0 || one == family;
			}
			if (!met) {
				ncfg_diag(ctx, block->span, "rule `%s` excludes `%s` from `%s`, which holds "
				    "no address of its family: it could never apply", rule->name,
				    nots[side][n], keys[side]);
				return 0;
			}
		}
	}
	order_by_family(rule->not_from, rule->not_from_count);
	order_by_family(rule->not_to, rule->not_to_count);
	return 1;
}

static int lower_rule(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block, int action,
    ncfg_firewall_rule_t *out)
{
	ncfg_firewall_rule_t    rule;
	size_t                  i;
	/* `icmp_type` as written, read once the protocol is known (0333). */
	const ncfg_ast_value_t *icmp_written = NULL;
	const ncfg_ast_value_t *not_icmp_written = NULL;
	/* `over_by = "destination"` (10.1009), applied once `over` is read. */
	int                     over_by_destination = 0;

	memset(&rule, 0, sizeof(rule));
	rule.action = action;
	rule.protocol = NCFG_FIREWALL_PROTO_ANY;
	rule.name = ncfg_require_label(ctx, block);
	if (!rule.name) {
		return 0;
	}

	/*
	 * **The block's own items rather than a merged list.** The merge pass
	 * joins blocks of the same head and label across files and carries a
	 * source per item for diagnostics; a chain and a rule are nested inside
	 * one merged `firewall`, so their items come from one file and the
	 * enclosing walk has already set `ctx->source` to it.
	 */
	for (i = 0; i < block->items.count; i++) {
		const ncfg_ast_item_t       *item = block->items.at[i];
		const ncfg_ast_assignment_t *assignment;
		const char                  *key;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span,
			    "`%s` is not valid inside a firewall rule: a rule is keys only",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		key = assignment->key;
		if (strcmp(key, "protocol") == 0) {
			rule_protocol(ctx, assignment, &rule);
		} else if (strcmp(key, "port") == 0) {
			rule_ports(ctx, assignment, &rule);
		} else if (strcmp(key, "from") == 0) {
			rule_addresses(ctx, assignment, &rule.from, &rule.from_count);
		} else if (strcmp(key, "to") == 0) {
			rule_addresses(ctx, assignment, &rule.to, &rule.to_count);
		} else if (strcmp(key, "interface") == 0) {
			free(rule.interface);
			rule.interface = rule_interface(ctx, assignment->value);
		} else if (strcmp(key, "out_interface") == 0) {
			free(rule.out_interface);
			rule.out_interface = rule_interface(ctx, assignment->value);
		} else if (strcmp(key, "not_from") == 0) {
			rule_addresses(ctx, assignment, &rule.not_from, &rule.not_from_count);
		} else if (strcmp(key, "not_to") == 0) {
			rule_addresses(ctx, assignment, &rule.not_to, &rule.not_to_count);
		} else if (strcmp(key, "not_port") == 0) {
			rule_port_texts(ctx, assignment, &rule.not_ports, &rule.not_port_count);
		} else if (strcmp(key, "source_port") == 0) {
			rule_port_texts(ctx, assignment, &rule.source_ports, &rule.source_port_count);
		} else if (strcmp(key, "not_source_port") == 0) {
			rule_port_texts(ctx, assignment, &rule.not_source_ports,
			    &rule.not_source_port_count);
		} else if (strcmp(key, "not_interface") == 0) {
			rule_not_interfaces(ctx, assignment, &rule.not_interfaces,
			    &rule.not_interface_count);
		} else if (strcmp(key, "not_out_interface") == 0) {
			rule_not_interfaces(ctx, assignment, &rule.not_out_interfaces,
			    &rule.not_out_interface_count);
		} else if (strcmp(key, "not_mac") == 0) {
			rule_not_macs(ctx, assignment, &rule);
		} else if (strcmp(key, "not_icmp_type") == 0) {
			not_icmp_written = assignment->value;
		} else if (strcmp(key, "tcp_flags") == 0) {
			rule_tcp_flags(ctx, assignment, &rule.tcp_flags, &rule.tcp_flag_count);
		} else if (strcmp(key, "not_tcp_flags") == 0) {
			rule_tcp_flags(ctx, assignment, &rule.not_tcp_flags, &rule.not_tcp_flag_count);
		} else if (strcmp(key, "not_protocol") == 0) {
			rule_not_protocols(ctx, assignment, &rule);
		} else if (strcmp(key, "state") == 0) {
			rule_states(ctx, assignment, &rule);
		} else if (strcmp(key, "translated") == 0) {
			int flag;

			if (ncfg_as_bool(ctx, assignment->value, &flag)) {
				rule.translated = flag;
			}
		} else if (strcmp(key, "mac") == 0) {
			rule_macs(ctx, assignment, &rule);
		} else if (strcmp(key, "hours") == 0) {
			rule_hours(ctx, assignment, &rule);
		} else if (strcmp(key, "days") == 0) {
			rule_days(ctx, assignment, &rule);
		} else if (strcmp(key, "over") == 0) {
			rule_rate_or_bytes(ctx, assignment, &rule.over);
		} else if (strcmp(key, "over_by") == 0) {
			char *text = ncfg_as_string(ctx, assignment->value);

			if (text && strcmp(text, "destination") == 0) {
				over_by_destination = 1;
			} else if (text && strcmp(text, "source") != 0) {
				ncfg_diag(ctx, assignment->span, "`over_by = \"%s\"` is `source` or "
				    "`destination`, the address each count is kept for", text);
			}
			free(text);
		} else if (strcmp(key, "limit") == 0) {
			rule_rate_or_bytes(ctx, assignment, &rule.limit);
		} else if (strcmp(key, "limit_over") == 0) {
			rule_rate_or_bytes(ctx, assignment, &rule.limit_over);
		} else if (strcmp(key, "set_mark") == 0) {
			rule_mark(ctx, assignment, &rule.set_mark, 1);
		} else if (strcmp(key, "spoofed") == 0) {
			/* The reverse-path check (10.1013). Only `true` says anything:
			 * a packet that is not spoofed is every other packet. */
			int flag = 0;

			if (ncfg_as_bool(ctx, assignment->value, &flag) && !flag) {
				ncfg_diag(ctx, assignment->span, "`spoofed = false` matches every packet the "
				    "check passes, which is what leaving it out does");
			}
			rule.spoofed = flag;
		} else if (strcmp(key, "to_type") == 0) {
			/* 10.1062. */
			char *text = ncfg_as_string(ctx, assignment->value);

			if (text && ncfg_firewall_to_type_code(text) < 0) {
				ncfg_diag(ctx, assignment->span, "`%s` is no kind of address a packet is for: one "
				    "of local, broadcast or multicast", text);
				free(text);
				text = NULL;
			}
			if (text) {
				free(rule.to_type);
				rule.to_type = text;
			}
		} else if (strcmp(key, "chain") == 0) {
			/* Where a `jump` or `goto` goes (10.1011), checked against the
			 * firewall's chains once every one is read. */
			char *text = ncfg_as_string(ctx, assignment->value);

			if (text) {
				free(rule.jump);
				rule.jump = text;
			}
		} else if (strcmp(key, "set_class") == 0) {
			/* `DEVICE:CLASS` (10.1008), checked against the tree once
			 * every device is read. */
			char *text = ncfg_as_string(ctx, assignment->value);

			if (text && (!strchr(text, ':') || text[0] == ':' ||
			        strchr(text, ':')[1] == '\0' || strchr(strchr(text, ':') + 1, ':'))) {
				ncfg_diag(ctx, assignment->span, "`set_class = \"%s\"` names a device and "
				    "one class of its htb tree, as `\"wan0:voice\"`", text);
				free(text);
				text = NULL;
			}
			if (text) {
				free(rule.set_class);
				rule.set_class = text;
			}
		} else if (strcmp(key, "set_ct_mark") == 0) {
			rule_mark(ctx, assignment, &rule.set_ct_mark, 0);
		} else if (strcmp(key, "mark") == 0) {
			rule_mark(ctx, assignment, &rule.mark, 1);
		} else if (strcmp(key, "ct_mark") == 0) {
			rule_mark(ctx, assignment, &rule.ct_mark, 0);
		} else if (strcmp(key, "restore_mark") == 0 || strcmp(key, "save_mark") == 0 ||
		    strcmp(key, "notrack") == 0) {
			int flag;

			if (ncfg_as_bool(ctx, assignment->value, &flag)) {
				*(strcmp(key, "restore_mark") == 0 ? &rule.restore_mark
				    : strcmp(key, "save_mark") == 0 ? &rule.save_mark : &rule.notrack) = flag;
			}
		} else if (strcmp(key, "set_dscp") == 0) {
			rule_dscp(ctx, assignment, &rule.set_dscp);
		} else if (strcmp(key, "dscp") == 0) {
			rule_dscp(ctx, assignment, &rule.dscp);
		} else if (strcmp(key, "user") == 0) {
			rule_owner(ctx, assignment, &rule.user, NULL, NULL);
		} else if (strcmp(key, "group") == 0) {
			rule_owner(ctx, assignment, &rule.group, NULL, NULL);
		} else if (strcmp(key, "not_user") == 0) {
			rule_owner(ctx, assignment, NULL, &rule.not_users, &rule.not_user_count);
		} else if (strcmp(key, "not_group") == 0) {
			rule_owner(ctx, assignment, NULL, &rule.not_groups, &rule.not_group_count);
		} else if (strcmp(key, "connections_over") == 0) {
			int64_t count = 0;

			if (ncfg_as_i64(ctx, assignment->value, &count)) {
				if (count < 1 || count > 65535) {
					ncfg_diag(ctx, assignment->span, "%lld is not a count of connections: 1 "
					    "to 65535", (long long)count);
				} else {
					rule.connections_over = count;
				}
			}
		} else if (strcmp(key, "log") == 0) {
			int flag;

			if (ncfg_as_bool(ctx, assignment->value, &flag)) {
				rule.log = flag;
			}
		} else if (strcmp(key, "icmp_type") == 0) {
			rule_icmp_types(ctx, assignment, &icmp_written);
		} else if (strcmp(key, "reject_with") == 0) {
			char *word = ncfg_as_string(ctx, assignment->value);

			if (word && ncfg_firewall_reject_code(word) < 0) {
				ncfg_diag(ctx, assignment->span, "`%s` is not an answer a reject gives: one "
				    "of port-unreachable, host-unreachable, no-route, admin-prohibited, or "
				    "`reset = true` for tcp", word);
				free(word);
				word = NULL;
			}
			free(rule.reject_with);
			/* The default is no key at all, so a rule that names it is the
			 * document one that does not. */
			if (word && strcmp(word, "port-unreachable") == 0) {
				free(word);
				word = NULL;
			}
			rule.reject_with = word;
		} else if (strcmp(key, "reset") == 0) {
			int flag;

			if (ncfg_as_bool(ctx, assignment->value, &flag)) {
				rule.reset = flag;
			}
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a firewall rule key: one of protocol, port, from, to, "
			    "interface, out_interface, state, translated, mac, hours, days, over, log, "
			    "reset, reject_with, icmp_type, source_port, tcp_flags, limit, limit_over, "
			    "connections_over, user, group, mark, ct_mark, dscp, set_mark, set_ct_mark, "
			    "restore_mark, save_mark, set_dscp, notrack, spoofed, to_type, "
			    "and not_ before "
			    "from, to, port, tcp_flags, user, group, "
			    "source_port, interface, out_interface, mac, icmp_type or protocol",
			    key);
		}
	}
	/* `log` beside `over` counts the meter once, in the log's rule, and hands
	 * the answer to the verdict's in the mark bit netcfgd reserves (0338). */
	/* **An ICMP type belongs to an ICMP rule** (0333), and its names are the
	 * protocol's: `echo-request` is 8 for one and 128 for the other. */
	if (icmp_written) {
		if (rule.protocol != NCFG_FIREWALL_PROTO_ICMP &&
		    rule.protocol != NCFG_FIREWALL_PROTO_ICMPV6) {
			ncfg_diag(ctx, block->span,
			    "rule `%s` matches an ICMP type with no ICMP protocol: add `protocol = "
			    "\"icmp\"` or `\"icmpv6\"`", rule.name);
			rule_free(&rule);
			return 0;
		}
		if (!resolve_icmp_types(ctx, icmp_written, &rule, &rule.icmp_types,
		        &rule.icmp_type_count)) {
			rule_free(&rule);
			return 0;
		}
	}
	if (not_icmp_written) {
		if (rule.protocol != NCFG_FIREWALL_PROTO_ICMP &&
		    rule.protocol != NCFG_FIREWALL_PROTO_ICMPV6) {
			ncfg_diag(ctx, block->span,
			    "rule `%s` excludes an ICMP type with no ICMP protocol: add `protocol = "
			    "\"icmp\"` or `\"icmpv6\"`", rule.name);
			rule_free(&rule);
			return 0;
		}
		if (!resolve_icmp_types(ctx, not_icmp_written, &rule, &rule.not_icmp_types,
		        &rule.not_icmp_type_count)) {
			rule_free(&rule);
			return 0;
		}
	}
	if (!check_exclusions(ctx, block, &rule)) {
		rule_free(&rule);
		return 0;
	}
	/* **Counting per destination is a byte rate's** (10.1009): a client's
	 * downloads, keyed on the address they go to. A count of packets is
	 * kept for whoever sends them. */
	if (over_by_destination) {
		char *keyed;

		if (!rule.over || rule.over[0] != 'B') {
			ncfg_diag(ctx, block->span, "rule `%s` counts `over` per destination, which is "
			    "for a rate in bytes, as `over = \"5mbit\"`", rule.name);
			rule_free(&rule);
			return 0;
		}
		keyed = malloc(strlen(rule.over) + 5u);
		if (!keyed) {
			ncfg_lower_oom(ctx);
			rule_free(&rule);
			return 0;
		}
		(void)snprintf(keyed, strlen(rule.over) + 5u, "%s@dst", rule.over);
		free(rule.over);
		rule.over = keyed;
	}
	/* **A jump names where it goes, and nothing else names a chain**
	 * (10.1011). */
	if ((rule.action == NCFG_FIREWALL_JUMP || rule.action == NCFG_FIREWALL_GOTO) != (rule.jump != NULL)) {
		ncfg_diag(ctx, block->span, rule.jump
		    ? "rule `%s` names a `chain`, which only a `jump` or `goto` goes to"
		    : "rule `%s` jumps, and needs the `chain` it goes to", rule.name);
		rule_free(&rule);
		return 0;
	}
	/* **An answer belongs to a reject** (10.998), and a reset is TCP's own. */
	if (rule.reject_with && (rule.action != NCFG_FIREWALL_REJECT || rule.reset)) {
		ncfg_diag(ctx, block->span, "rule `%s` answers with `%s`, which only a `reject` "
		    "without `reset` can", rule.name, rule.reject_with);
		rule_free(&rule);
		return 0;
	}
	/* **A reset answers a TCP connection and nothing else** (0332): the kernel
	 * refuses `reject with tcp reset` on a rule that is not tcp's, and a
	 * reset for an accept or a drop says nothing anybody can act on. */
	if (rule.reset && (rule.action != NCFG_FIREWALL_REJECT ||
	        rule.protocol != NCFG_FIREWALL_PROTO_TCP)) {
		ncfg_diag(ctx, block->span,
		    "rule `%s` answers with a `reset`, which only a `reject` of `protocol = "
		    "\"tcp\"` can: a reset is TCP's way of refusing a connection", rule.name);
		rule_free(&rule);
		return 0;
	}
	/* What was written is the resolved set again where no list is named. */
	if (rule.mac_list_count == 0) {
		ncfg_strings_free(rule.mac_written, rule.mac_written_count);
		rule.mac_written = NULL;
		rule.mac_written_count = 0;
	}

	/*
	 * **A port with a protocol that has none.** The kernel would refuse the
	 * transaction, and the sentence an operator would read names a netlink
	 * message rather than the line they wrote -- which is the whole argument
	 * for refusing here. `any` is included: a port means tcp, udp or sctp,
	 * and a rule that does not say which is a rule whose author has not
	 * decided. sctp's destination port sits where tcp's does (0335).
	 */
	if ((rule.port_count > 0 || rule.port_range_count > 0) &&
	    rule.protocol != NCFG_FIREWALL_PROTO_TCP &&
	    rule.protocol != NCFG_FIREWALL_PROTO_UDP &&
	    rule.protocol != NCFG_FIREWALL_PROTO_SCTP &&
	    rule.protocol != NCFG_FIREWALL_PROTO_DCCP &&
	    rule.protocol != NCFG_FIREWALL_PROTO_UDPLITE) {
		ncfg_diag(ctx, block->span,
		    "rule `%s` matches ports with no protocol that has them: add "
		    "`protocol = \"tcp\"`, `\"udp\"` or `\"sctp\"`", rule.name);
		rule_free(&rule);
		return 0;
	}
	*out = rule;
	return 1;
}

/*
 * `slot "NAME" { action = ...; match = ...; timeout = ... }` (0340): a set the
 * chain opens for live updates. `action` and `match` are required, since a
 * slot that does not say what its members get is not one a writer can use.
 */
static int lower_slot(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_firewall_slot_t *out)
{
	ncfg_firewall_slot_t slot;
	int                  have_action = 0;
	int                  have_match = 0;
	int                  ok = 1;
	size_t               i;

	memset(&slot, 0, sizeof(slot));
	slot.name = ncfg_require_label(ctx, block);
	if (!slot.name) {
		return 0;
	}
	if (!ncfg_firewall_slot_name_valid(slot.name)) {
		ncfg_diag(ctx, block->span,
		    "`%s` cannot name a slot: a letter, then letters, digits, `-` or `_`, "
		    "%u at most, since it becomes a set's name and is what a live write names",
		    slot.name, NCFG_FIREWALL_SLOT_NAME_MAX);
		free(slot.name);
		return 0;
	}
	for (i = 0; i < block->items.count; i++) {
		const ncfg_ast_item_t       *item = block->items.at[i];
		const ncfg_ast_assignment_t *assignment;
		char                        *text;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span,
			    "`%s` is not valid inside a slot: a slot is keys only",
			    item->as.block.head);
			ok = 0;
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "action") == 0) {
			text = ncfg_as_string(ctx, assignment->value);
			if (!text) {
				ok = 0;
				continue;
			}
			if (strcmp(text, "none") == 0) {
				/* A set other rules name, and no verdict of its own (10.933). */
				slot.action = NCFG_FIREWALL_NONE;
				have_action = 1;
			} else if (!rule_action(text, &slot.action) ||
			           slot.action > NCFG_FIREWALL_REJECT) {
				ncfg_diag(ctx, assignment->span,
				    "`%s` is not a slot's action: one of accept, drop, reject, none", text);
				ok = 0;
			} else {
				have_action = 1;
			}
			free(text);
		} else if (strcmp(assignment->key, "match") == 0) {
			text = ncfg_as_string(ctx, assignment->value);
			if (!text) {
				ok = 0;
				continue;
			}
			if (strcmp(text, "from") == 0) {
				slot.match = NCFG_FIREWALL_SLOT_FROM;
				have_match = 1;
			} else if (strcmp(text, "to") == 0) {
				slot.match = NCFG_FIREWALL_SLOT_TO;
				have_match = 1;
			} else {
				ncfg_diag(ctx, assignment->span,
				    "`%s` is not what a slot matches: `from`, a packet's source "
				    "address, or `to`, its destination", text);
				ok = 0;
			}
			free(text);
		} else if (strcmp(assignment->key, "timeout") == 0) {
			text = ncfg_as_string(ctx, assignment->value);
			if (!text) {
				ok = 0;
				continue;
			}
			if (!ncfg_firewall_duration(text, &slot.timeout)) {
				ncfg_diag(ctx, assignment->span,
				    "`%s` is not a slot's timeout: a count and s, m, h or d, such as "
				    "\"30m\", a week at most", text);
				ok = 0;
			}
			free(text);
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a slot key: `action`, `match` and `timeout`",
			    assignment->key);
			ok = 0;
		}
	}
	if (ok && (!have_action || !have_match)) {
		ncfg_diag(ctx, block->span,
		    "slot `%s` does not say %s: a writer has to know what being in it does",
		    slot.name, !have_action ? "its `action`" : "what it `match`es");
		ok = 0;
	}
	if (!ok) {
		free(slot.name);
		return 0;
	}
	*out = slot;
	return 1;
}

/*
 * One chain: a policy and the rules under it, in the order they were written.
 * Never sorted -- nftables evaluates a chain in order, so the order is the
 * policy, and `ssh` before `netbios` accepts what the later rule drops.
 *
 * `preset` names the preset the chain is in (0341), or is NULL for the
 * firewall's own. A preset's chain has rules and nothing else -- no policy,
 * which is the host's answer, and no slot, which the host opens -- and each
 * rule is named `PRESET/RULE`.
 */
/*
 * What a rule asks that the hook of `chain_name` cannot give, in a sentence,
 * or NULL (0346, 0302, 10.1002, 10.1008). Asked of a base chain's rules as
 * they are read, and of a chain of the firewall's own once for every base
 * chain a jump reaches it from (10.1011): the kernel validates the expressions
 * against each hook they run at, and a refusal there names nothing.
 */
static const char *rule_misfit(const ncfg_firewall_rule_t *rule, const char *chain_name,
    char *why, size_t why_size)
{
	/* The kernel has no way to answer at prerouting or postrouting, and
	 * conntrack is skipped only before it runs -- at prerouting, or as this
	 * host sends. */
	if (rule->action == NCFG_FIREWALL_REJECT && (strcmp(chain_name, "prerouting") == 0 ||
	    strcmp(chain_name, "postrouting") == 0)) {
		(void)snprintf(why, why_size, "rule `%s` rejects in the %s chain, where the kernel "
		    "cannot answer: drop there, or reject in `input` or `forward`", rule->name,
		    chain_name);
		return why;
	}
	if (rule->notrack && strcmp(chain_name, "prerouting") != 0 &&
	    strcmp(chain_name, "output") != 0) {
		(void)snprintf(why, why_size, "rule `%s` skips connection tracking in the %s chain, "
		    "where it has already run: `notrack` is for `prerouting` and `output`", rule->name,
		    chain_name);
		return why;
	}
	if (rule->notrack && rule->action == NCFG_FIREWALL_REJECT) {
		(void)snprintf(why, why_size, "rule `%s` both skips tracking and rejects: a "
		    "`notrack` rule runs before conntrack, where nothing can be answered", rule->name);
		return why;
	}
	/* **A class is chosen where the packet is already routed** (10.1008):
	 * forwarding sets the kernel's priority from the header's TOS, so one
	 * set at prerouting or input is gone by the time the queue reads it. */
	if (rule->set_class && strcmp(chain_name, "forward") != 0 &&
	    strcmp(chain_name, "output") != 0 && strcmp(chain_name, "postrouting") != 0) {
		(void)snprintf(why, why_size, "rule `%s` sets a class in the %s chain, before the "
		    "kernel routes the packet and sets its own: choose a class in `forward`, "
		    "`output` or `postrouting`", rule->name, chain_name);
		return why;
	}
	/* **Where a packet leaves, in the one chain that has both ends** (0302).
	 * In `input` nothing leaves, and in `output` the interface a packet
	 * leaves by is already `interface`. */
	if ((rule->out_interface || rule->not_out_interface_count) &&
	    strcmp(chain_name, "forward") != 0) {
		(void)snprintf(why, why_size, "rule `%s` matches `out_interface` in the %s chain: "
		    "only a forwarded packet has an interface it arrives on and one it leaves by%s",
		    rule->name, chain_name, strcmp(chain_name, "output") == 0
		        ? "; in `output`, `interface` is the one it leaves by" : "");
		return why;
	}
	/* **`over` counts per source**, so it means something only where the
	 * source is somebody else -- and only as a reason to stop them: an
	 * `accept` past a rate would let in exactly what the rate is there to
	 * keep out. */
	if ((rule->over || rule->connections_over) && (strcmp(chain_name, "output") == 0 ||
	    rule->action == NCFG_FIREWALL_ACCEPT)) {
		(void)snprintf(why, why_size, "rule `%s` counts `%s` %s: it is a per-source limit, "
		    "for a `drop` or `reject` in `input` or `forward`", rule->name,
		    rule->over ? "over" : "connections_over",
		    rule->action == NCFG_FIREWALL_ACCEPT ? "on an accept" : "in the output chain");
		return why;
	}
	/* **Only a packet this host sends has an owner** (10.1002): its
	 * socket's. One arriving or passing through has none to match. */
	if (strcmp(chain_name, "output") != 0 && (rule->user || rule->group ||
	    rule->not_user_count || rule->not_group_count)) {
		(void)snprintf(why, why_size, "rule `%s` matches who sent a packet in the %s chain: "
		    "only a packet this host sends has an owner; match it in `output`", rule->name,
		    chain_name);
		return why;
	}
	/* **The reverse path is asked of the interface a packet came in by**
	 * (10.1013), which a packet this host sends does not have: the kernel
	 * takes the check at prerouting, input and forward only. */
	if (rule->spoofed && strcmp(chain_name, "prerouting") != 0 &&
	    strcmp(chain_name, "input") != 0 && strcmp(chain_name, "forward") != 0) {
		(void)snprintf(why, why_size, "rule `%s` checks the reverse path in the %s chain: only "
		    "a packet that came in by an interface has one; check it in `prerouting`, "
		    "`input` or `forward`", rule->name, chain_name);
		return why;
	}
	/* A packet this host sends has no sending station yet: its link header
	 * is built after the output hook, so `ether saddr` there would compile
	 * into a rule that never matches. */
	if (strcmp(chain_name, "output") == 0 &&
	    (rule->mac_count || rule->mac_list_count || rule->not_mac_count)) {
		(void)snprintf(why, why_size, "rule `%s` matches `mac` in the output chain, where a "
		    "packet this host sends has no sending station to match; match it in `input` "
		    "or `forward`", rule->name);
		return why;
	}
	return NULL;
}

static int lower_chain(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    const char *chain_name, ncfg_firewall_chain_t *out, const char *preset, int user)
{
	ncfg_firewall_chain_t chain;
	int                   policy_named = 0;
	size_t                i;

	memset(&chain, 0, sizeof(chain));
	chain.policy = NCFG_FIREWALL_POLICY_ACCEPT;

	for (i = 0; i < block->items.count; i++) {
		const ncfg_ast_item_t *item = block->items.at[i];

		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT) {
			if (preset && strcmp(item->as.assignment.key, "policy") == 0) {
				ncfg_diag(ctx, item->as.assignment.span,
				    "preset `%s` sets the %s chain's policy: a policy is what the host "
				    "does with what nothing matched, and is the host's own firewall's "
				    "to say", preset, chain_name);
			} else if (user && strcmp(item->as.assignment.key, "policy") == 0) {
				ncfg_diag(ctx, item->as.assignment.span,
				    "chain `%s` is the firewall's own and has no policy: a packet that "
				    "reaches its end goes back to the rule that jumped to it", chain_name);
			} else if (strcmp(item->as.assignment.key, "policy") == 0) {
				chain_policy(ctx, &item->as.assignment, &chain.policy);
				policy_named = 1;
			} else {
				ncfg_diag(ctx, item->as.assignment.span,
				    "`%s` is not a firewall chain key: `policy`, and then the "
				    "rules as `accept`, `drop` or `reject` blocks",
				    item->as.assignment.key);
			}
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_BLOCK) {
			continue;
		}
		/* 0346: a slot is a filter's, read ahead of its chain's rules. */
		if (strcmp(item->as.block.head, "slot") == 0 &&
		    (strcmp(chain_name, "prerouting") == 0 || strcmp(chain_name, "postrouting") == 0)) {
			ncfg_diag(ctx, item->as.block.span,
			    "a slot in the %s chain: a slot opens a set for `input`, `forward` or "
			    "`output`", chain_name);
			continue;
		}
		if (user && strcmp(item->as.block.head, "slot") == 0) {
			ncfg_diag(ctx, item->as.block.span,
			    "a slot in chain `%s`: a slot opens a set for `input`, `forward` or "
			    "`output`", chain_name);
			continue;
		}
		if (preset && strcmp(item->as.block.head, "slot") == 0) {
			ncfg_diag(ctx, item->as.block.span,
			    "preset `%s` opens a slot: a slot is opened by the host that is "
			    "written into, in its own firewall", preset);
			continue;
		}
		if (strcmp(item->as.block.head, "slot") == 0) {
			ncfg_firewall_slot_t  slot;
			ncfg_firewall_slot_t *grown;

			if (!lower_slot(ctx, &item->as.block, &slot)) {
				continue;
			}
			grown = realloc(chain.slots, (chain.slot_count + 1u) * sizeof(*grown));
			if (!grown) {
				ncfg_lower_oom(ctx);
				free(slot.name);
				chain_free(&chain);
				return 0;
			}
			chain.slots = grown;
			chain.slots[chain.slot_count++] = slot;
			continue;
		}
		{
			ncfg_firewall_rule_t rule;
			int                  action = 0;
			size_t               at;

			if (!rule_action(item->as.block.head, &action)) {
				ncfg_diag(ctx, item->as.block.span,
				    "`%s` is not a firewall action: a rule is `accept`, `drop`, "
				    "`reject`, `continue`, `jump`, `goto` or `return`, each with a name, and a "
				    "`slot` opens a set for live updates", item->as.block.head);
				continue;
			}
			if (!lower_rule(ctx, &item->as.block, action, &rule)) {
				continue;
			}
			/* **A `/` is the preset's mark** (0341): `web/http` is the
			 * rule `http` from preset `web`, so a written rule may not
			 * wear one, and a preset's rule is given it here. */
			if (strchr(rule.name, '/') != NULL || strchr(rule.name, '>') != NULL) {
				ncfg_diag(ctx, item->as.block.span,
				    "rule `%s` has a `%c` in its name, which marks a %s",
				    rule.name, strchr(rule.name, '/') ? '/' : '>',
				    strchr(rule.name, '/') ? "preset's rule (`PRESET/RULE`)"
				                           : "zone's compiled rule (`ZONE>REACH:...`)");
				rule_free(&rule);
				continue;
			}
			if (preset) {
				size_t length = strlen(preset) + 1u + strlen(rule.name) + 1u;
				char  *named = malloc(length);

				if (!named) {
					ncfg_lower_oom(ctx);
					rule_free(&rule);
					continue;
				}
				(void)snprintf(named, length, "%s/%s", preset, rule.name);
				free(rule.name);
				rule.name = named;
			}
			/* What the hook allows (0346, 0302, 10.1002, 10.1008), asked of
			 * a base chain here and of a chain of the firewall's own by every
			 * base chain that reaches it (10.1011). */
			if (!user) {
				char why[NCFG_ERROR_MAX];

				if (rule_misfit(&rule, chain_name, why, sizeof(why))) {
					ncfg_diag(ctx, item->as.block.span, "%s", why);
					rule_free(&rule);
					continue;
				}
			} else if (rule.notrack) {
				ncfg_diag(ctx, item->as.block.span, "rule `%s` skips connection tracking in "
				    "chain `%s`: a `notrack` rule is written into the raw chain of its "
				    "hook, which a jump does not reach", rule.name, chain_name);
				rule_free(&rule);
				continue;
			}
			/* **One name per chain**, because the name is the rule's
			 * identity: a second rule wearing it would take the first's
			 * standing, and a red row would name a rule the operator
			 * cannot find. */
			for (at = 0; at < chain.rule_count; at++) {
				if (strcmp(chain.rules[at].name, rule.name) == 0) {
					ncfg_diag(ctx, item->as.block.span,
					    "two rules in `%s` are named `%s`: a name is a "
					    "rule's identity and has to be its own",
					    chain_name, rule.name);
					rule_free(&rule);
					break;
				}
			}
			if (at < chain.rule_count) {
				continue;
			}
			{
				ncfg_firewall_rule_t *grown = realloc(chain.rules,
				    (chain.rule_count + 1u) * sizeof(*grown));

				if (!grown) {
					ncfg_lower_oom(ctx);
					rule_free(&rule);
					chain_free(&chain);
					return 0;
				}
				chain.rules = grown;
				chain.rules[chain.rule_count++] = rule;
			}
		}
	}

	/* **A chain with no policy is refused rather than defaulted.** The two
	 * answers are "everything else is allowed" and "everything else is
	 * blocked", and a firewall whose author did not say which is not a
	 * firewall. */
	if (!policy_named && !preset && !user) {
		ncfg_diag(ctx, block->span,
		    "chain `%s` has no `policy`: say `policy = \"accept\"` or `\"drop\"`, since "
		    "the two are opposite answers for every packet no rule matched", chain_name);
		chain_free(&chain);
		return 0;
	}
	*out = chain;
	return 1;
}

/* Whether `name` can name a preset: a slot's alphabet, since it prefixes a
 * rule's name in the kernel's comment and in a red row. */
static int preset_name_ok(const char *name)
{
	return ncfg_firewall_slot_name_valid(name);
}

/* `presets = ["web", "dns"]` (0341): each name once, each one a preset can
 * have. Whether each is defined is answered once every block is read. */
static void firewall_presets(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_t *firewall)
{
	ncfg_words_t words;
	size_t       i, j;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_words(ctx, assignment->value, &words)) {
		ncfg_words_free(&words);
		return;
	}
	ncfg_strings_free(firewall->presets, firewall->preset_count);
	firewall->presets = NULL;
	firewall->preset_count = 0;
	ctx->presets_span = assignment->span;
	ctx->presets_source = ctx->source;
	for (i = 0; i < words.count; i++) {
		const char *name = words.at[i].text;
		int         twice = 0;

		if (!preset_name_ok(name)) {
			ncfg_diag(ctx, assignment->span,
			    "`%s` cannot name a preset: a letter, then letters, digits, `-` or `_`", name);
			continue;
		}
		for (j = 0; j < firewall->preset_count; j++) {
			twice = twice || strcmp(firewall->presets[j], name) == 0;
		}
		if (twice) {
			ncfg_diag(ctx, assignment->span, "preset `%s` is named twice in `presets`", name);
			continue;
		}
		(void)ncfg_push_string(ctx, &firewall->presets, &firewall->preset_count, name);
	}
	ncfg_words_free(&words);
}

/* `from`'s rules appended to `into`, which takes them over. */
static int chain_append(ncfg_lower_ctx_t *ctx, ncfg_firewall_chain_t *into,
    ncfg_firewall_chain_t *from)
{
	ncfg_firewall_rule_t *grown;

	if (from->rule_count == 0u) {
		return 1;
	}
	grown = realloc(into->rules, (into->rule_count + from->rule_count) * sizeof(*grown));
	if (!grown) {
		ncfg_lower_oom(ctx);
		return 0;
	}
	into->rules = grown;
	memcpy(&into->rules[into->rule_count], from->rules, from->rule_count * sizeof(*grown));
	into->rule_count += from->rule_count;
	free(from->rules);
	from->rules = NULL;
	from->rule_count = 0;
	return 1;
}

/* `replaces = ["iptables:filter/INPUT"]` (10.1057): what this firewall keeps
 * out of force, named one by one. */
static void firewall_replaces(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_firewall_t *firewall)
{
	ncfg_words_t words;
	size_t       i;
	size_t       had;

	/* Added to, not set: a `translation` brings entries of its own (10.1066),
	 * and one both name is one. */
	memset(&words, 0, sizeof(words));
	if (ncfg_as_words(ctx, assignment->value, &words)) {
		for (i = 0; i < words.count; i++) {
			for (had = 0; had < firewall->replace_count &&
			    strcmp(firewall->replaces[had], words.at[i].text) != 0; had++) {
			}
			if (had < firewall->replace_count) {
				continue;
			}
			if (!ncfg_replaces_valid(words.at[i].text)) {
				ncfg_diag(ctx, assignment->span,
				    "`%s` is nothing `replaces` can name: an iptables chain is "
				    "`\"iptables:filter/INPUT\"` and a table of nft's `\"nftables:inet/filter\"`",
				    words.at[i].text);
				continue;
			}
			(void)ncfg_push_string(ctx, &firewall->replaces, &firewall->replace_count,
			    words.at[i].text);
		}
	}
	ncfg_words_free(&words);
}

/* One preset block lowered into the five chains of rules (0346). 0 where it is
 * not one the language allows, which has been said. */
static int lower_preset(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_firewall_chain_t chains[NCFG_FIREWALL_CHAIN_COUNT])
{
	const char *preset = merged->block->label;
	int         seen[NCFG_FIREWALL_CHAIN_COUNT] = { 0, 0, 0, 0, 0 };
	size_t      i, c;

	memset(chains, 0, NCFG_FIREWALL_CHAIN_COUNT * sizeof(*chains));
	if (!preset || !preset_name_ok(preset)) {
		ncfg_diag(ctx, merged->block->span,
		    "`preset` needs a name: a letter, then letters, digits, `-` or `_`, as "
		    "`preset \"web\" { ... }`");
		return 0;
	}
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t *item = merged->items[i].item;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT) {
			ncfg_diag(ctx, item->as.assignment.span,
			    "`%s` is not valid directly inside a preset: it holds chains -- `input`, "
			    "`forward`, `output`, `prerouting`, `postrouting` -- and their rules",
			    item->as.assignment.key);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_BLOCK) {
			continue;
		}
		for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
			if (strcmp(item->as.block.head, ncfg_firewall_chain_word(c)) == 0) {
				break;
			}
		}
		if (c == NCFG_FIREWALL_CHAIN_COUNT) {
			ncfg_diag(ctx, item->as.block.span,
			    "`%s` is not a firewall chain: a preset's are input, forward, output, "
			    "prerouting and postrouting", item->as.block.head);
			continue;
		}
		if (seen[c]) {
			ncfg_diag(ctx, item->as.block.span, "preset `%s` has a second `%s` chain",
			    preset, ncfg_firewall_chain_word(c));
			continue;
		}
		seen[c] = 1;
		(void)lower_chain(ctx, &item->as.block, ncfg_firewall_chain_word(c), &chains[c],
		    preset, 0);
	}
	return 1;
}

/*
 * A rule's `from` or `to` naming a slot's members, `@slot:NAME` (10.932), names
 * one this firewall opens: the kernel would refuse a lookup in a set nobody
 * made, at apply rather than here. Written rules and presets' alike.
 */
static void check_slot_references(ncfg_lower_ctx_t *ctx, const ncfg_firewall_t *firewall)
{
	const ncfg_firewall_chain_t *chains[NCFG_FIREWALL_CHAIN_COUNT];
	size_t                       c, r, a, d, k;

	for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
		chains[c] = ncfg_firewall_chain_at(firewall, c);
	}
	/* Every chain's rules, the firewall's own chains' too (10.1011); the
	 * slots are the base chains'. */
	for (c = 0; c < ncfg_firewall_chain_total(firewall); c++) {
		const ncfg_firewall_chain_t *chain = ncfg_firewall_chain_at(firewall, c);

		for (r = 0; chain && r < chain->rule_count; r++) {
			const ncfg_firewall_rule_t *rule = &chain->rules[r];

			/* Named, and excluded (0345), on either side. */
			const size_t named = rule->from_count + rule->to_count;
			const size_t excluded = rule->not_from_count + rule->not_to_count;

			for (a = 0; a < named + excluded; a++) {
				const char *one;
				int         known = 0;

				if (a < rule->from_count) {
					one = rule->from[a];
				} else if (a < named) {
					one = rule->to[a - rule->from_count];
				} else if (a < named + rule->not_from_count) {
					one = rule->not_from[a - named];
				} else {
					one = rule->not_to[a - named - rule->not_from_count];
				}

				if (strncmp(one, "@slot:", 6u) != 0) {
					continue;
				}
				for (d = 0; d < NCFG_FIREWALL_CHAIN_COUNT; d++) {
					for (k = 0; chains[d] && k < chains[d]->slot_count; k++) {
						known = known || strcmp(chains[d]->slots[k].name, one + 6) == 0;
					}
				}
				if (!known) {
					ncfg_diag(ctx, ctx->presets_span,
					    "rule `%s` names `%s`, and the firewall opens no slot `%s`",
					    rule->name, one, one + 6);
				}
			}
		}
	}
}

/* A host list with files into the firewall's own (10.1017), once, in name
 * order; the copy is the firewall's, which outlives nothing of the list's. */
static void take_list(ncfg_lower_ctx_t *ctx, const ncfg_host_list_t *list)
{
	ncfg_firewall_t  *firewall = ctx->document->firewall;
	ncfg_host_list_t *copy;
	size_t            at;
	size_t            place;

	for (at = 0; at < firewall->list_count; at++) {
		if (strcmp(firewall->lists[at].name, list->name) == 0) {
			return;
		}
	}
	copy = ncfg_push(ctx, &firewall->lists, &firewall->list_count, sizeof(*copy));
	if (!copy) {
		return;
	}
	memset(copy, 0, sizeof(*copy));
	copy->name = ncfg_dup(ctx, list->name);
	for (at = 0; at < list->address_count; at++) {
		(void)ncfg_push_string(ctx, &copy->addresses, &copy->address_count, list->addresses[at]);
	}
	for (at = 0; at < list->file_count; at++) {
		(void)ncfg_push_string(ctx, &copy->file, &copy->file_count, list->file[at]);
	}
	for (at = 0; at < list->file_sha256_count; at++) {
		(void)ncfg_push_string(ctx, &copy->file_sha256, &copy->file_sha256_count, list->file_sha256[at]);
	}
	/* Sorted by name, by moving the new one back into place. */
	for (place = firewall->list_count - 1u; place > 0u &&
	     strcmp(firewall->lists[place - 1u].name, firewall->lists[place].name) > 0; place--) {
		ncfg_host_list_t swap = firewall->lists[place - 1u];

		firewall->lists[place - 1u] = firewall->lists[place];
		firewall->lists[place] = swap;
	}
}

/*
 * One of a rule's address lists with each `@host_list:NAME` replaced by the
 * list's addresses (10.1005), what was written kept in `written`. 0 where a
 * name no list declares, or one with no address, is said.
 */
static int resolve_addresses(ncfg_lower_ctx_t *ctx, ncfg_span_t span, const char *chain,
    const char *rule, const char *key, char ***list, size_t *count, char ***written,
    size_t *written_count)
{
	const size_t prefix = strlen(NCFG_HOST_LIST_PREFIX);
	char       **resolved = NULL;
	size_t       resolved_count = 0;
	size_t       at;
	int          named = 0;

	for (at = 0; at < *count; at++) {
		named = named || strncmp((*list)[at], NCFG_HOST_LIST_PREFIX, prefix) == 0;
	}
	if (!named) {
		return 1;
	}
	for (at = 0; at < *count; at++) {
		const char             *one = (*list)[at];
		const ncfg_host_list_t *host_list = NULL;
		size_t                  find;

		if (strncmp(one, NCFG_HOST_LIST_PREFIX, prefix) != 0) {
			if (!ncfg_has_string(resolved, resolved_count, one)) {
				(void)ncfg_push_string(ctx, &resolved, &resolved_count, one);
			}
			continue;
		}
		for (find = 0; find < ctx->document->host_list_count; find++) {
			if (strcmp(ctx->document->host_lists[find].name, one + prefix) == 0) {
				host_list = &ctx->document->host_lists[find];
			}
		}
		if (!host_list || (host_list->address_count == 0u && host_list->file_count == 0u)) {
			ncfg_diag(ctx, span, "firewall rule `%s/%s` names host list `%s` in `%s`, %s",
			    chain, rule, one + prefix, key,
			    host_list ? "which lists no `address` and reads no `file`"
			              : "which no `host_list` block declares");
			ncfg_strings_free(resolved, resolved_count);
			return 0;
		}
		/* A list with files is the kernel's sets (10.1017): the rule keeps the
		 * name, which the builder looks up, and the list goes to the firewall
		 * whole, its own addresses with it. */
		if (host_list->file_count) {
			take_list(ctx, host_list);
			if (!ncfg_has_string(resolved, resolved_count, one)) {
				(void)ncfg_push_string(ctx, &resolved, &resolved_count, one);
			}
			continue;
		}
		for (find = 0; find < host_list->address_count; find++) {
			if (!ncfg_has_string(resolved, resolved_count, host_list->addresses[find])) {
				(void)ncfg_push_string(ctx, &resolved, &resolved_count,
				    host_list->addresses[find]);
			}
		}
	}
	ncfg_strings_free(*written, *written_count);
	*written = *list;
	*written_count = *count;
	*list = resolved;
	*count = resolved_count;
	return 1;
}

void ncfg_lower_firewall_host_addresses(ncfg_lower_ctx_t *ctx, ncfg_span_t span)
{
	size_t c;

	if (!ctx || !ctx->document || !ctx->document->firewall) {
		return;
	}
	for (c = 0; c < ncfg_firewall_chain_total(ctx->document->firewall); c++) {
		ncfg_firewall_chain_t *chain = ncfg_firewall_chain_of(ctx->document->firewall, c);
		size_t                 r;

		for (r = 0; chain && r < chain->rule_count; r++) {
			ncfg_firewall_rule_t *rule = &chain->rules[r];
			const char           *word = chain->name ? chain->name : ncfg_firewall_chain_word(c);
			ncfg_ast_block_t      block;

			if (!resolve_addresses(ctx, span, word, rule->name, "from", &rule->from,
			        &rule->from_count, &rule->from_written, &rule->from_written_count) ||
			    !resolve_addresses(ctx, span, word, rule->name, "to", &rule->to,
			        &rule->to_count, &rule->to_written, &rule->to_written_count) ||
			    !resolve_addresses(ctx, span, word, rule->name, "not_from", &rule->not_from,
			        &rule->not_from_count, &rule->not_from_written,
			        &rule->not_from_written_count) ||
			    !resolve_addresses(ctx, span, word, rule->name, "not_to", &rule->not_to,
			        &rule->not_to_count, &rule->not_to_written, &rule->not_to_written_count)) {
				continue;
			}
			/* The exclusions' checks again, now their families are known. */
			if (rule->from_written_count || rule->to_written_count ||
			    rule->not_from_written_count || rule->not_to_written_count) {
				memset(&block, 0, sizeof(block));
				block.span = span;
				(void)check_exclusions(ctx, &block, rule);
			}
		}
	}
}

void ncfg_lower_presets(ncfg_lower_ctx_t *ctx, const struct ncfg_merged *merged)
{
	ncfg_firewall_t *firewall = ctx && ctx->document ? ctx->document->firewall : NULL;
	size_t           used, b, c;

	if (!ctx || !merged) {
		return;
	}
	/* Every preset is checked, used or not: a library with a broken entry
	 * is found when it is written rather than when a host first uses it. */
	for (b = 0; b < merged->block_count; b++) {
		ncfg_firewall_chain_t chains[NCFG_FIREWALL_CHAIN_COUNT];
		const char           *label = merged->blocks[b].block->label;
		size_t                at;
		int                   is_used = 0;

		if (strcmp(merged->blocks[b].block->head, "preset") != 0) {
			continue;
		}
		/* A used one is lowered below, and said once. */
		for (at = 0; firewall && label && at < firewall->preset_count; at++) {
			is_used = is_used || strcmp(firewall->presets[at], label) == 0;
		}
		if (is_used) {
			continue;
		}
		if (lower_preset(ctx, &merged->blocks[b], chains)) {
			for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
				chain_free(&chains[c]);
			}
		}
	}
	if (!firewall) {
		return;
	}
	/* Then the used ones, in the order `presets` names them, each after the
	 * written rules and every preset named before it (0339). */
	for (used = 0; used < firewall->preset_count; used++) {
		const ncfg_merged_block_t *found = NULL;
		ncfg_firewall_chain_t      chains[NCFG_FIREWALL_CHAIN_COUNT];

		for (b = 0; b < merged->block_count; b++) {
			const ncfg_ast_block_t *block = merged->blocks[b].block;

			if (strcmp(block->head, "preset") == 0 && block->label &&
			    strcmp(block->label, firewall->presets[used]) == 0) {
				found = &merged->blocks[b];
			}
		}
		if (!found) {
			ctx->source = ctx->presets_source;
			ncfg_diag(ctx, ctx->presets_span,
			    "the firewall uses preset `%s`, and no `preset \"%s\"` block defines it",
			    firewall->presets[used], firewall->presets[used]);
			continue;
		}
		if (!lower_preset(ctx, found, chains)) {
			continue;
		}
		(void)chain_append(ctx, &firewall->input, &chains[0]);
		(void)chain_append(ctx, &firewall->forward, &chains[1]);
		(void)chain_append(ctx, &firewall->output, &chains[2]);
		/* A preset's prerouting or postrouting rules (0346) open the chain
		 * where the firewall has none, at `accept`: the policy is the host's
		 * to say, and a host that wrote none accepts. */
		for (c = 3u; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
			ncfg_firewall_chain_t **into = c == 3u ? &firewall->prerouting
			                                       : &firewall->postrouting;

			if (chains[c].rule_count == 0u) {
				continue;
			}
			if (!*into) {
				*into = calloc(1, sizeof(**into));
				if (!*into) {
					ncfg_lower_oom(ctx);
					continue;
				}
				(*into)->policy = NCFG_FIREWALL_POLICY_ACCEPT;
			}
			(void)chain_append(ctx, *into, &chains[c]);
		}
		for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
			chain_free(&chains[c]);
		}
	}
	check_slot_references(ctx, firewall);
}

static int chain_order(const void *left, const void *right)
{
	return strcmp(((const ncfg_firewall_chain_t *)left)->name,
	    ((const ncfg_firewall_chain_t *)right)->name);
}

/* The chain of the firewall's own named `name`, by its index past the base
 * chains, or -1. */
static long chain_index(const ncfg_firewall_t *firewall, const char *name)
{
	size_t at;

	for (at = 0; name && at < firewall->chain_count; at++) {
		if (strcmp(firewall->chains[at].name, name) == 0) {
			return (long)at;
		}
	}
	return -1;
}

/*
 * Every chain a base chain reaches through jumps, marked in `reached`, and 0
 * where a chain is reached again on the way into itself -- a loop, which the
 * kernel refuses and which no packet could leave. Bounded by the depth, which
 * is at most the number of chains.
 */
static int walk_jumps(const ncfg_firewall_t *firewall, const ncfg_firewall_chain_t *from,
    unsigned char *reached, unsigned char *on_path, size_t depth)
{
	size_t r;

	if (depth > firewall->chain_count) {
		return 0;
	}
	for (r = 0; r < from->rule_count; r++) {
		long next = chain_index(firewall, from->rules[r].jump);

		if (next < 0) {
			continue;
		}
		if (on_path[next]) {
			return 0;
		}
		reached[next] = 1;
		on_path[next] = 1;
		if (!walk_jumps(firewall, &firewall->chains[next], reached, on_path, depth + 1u)) {
			return 0;
		}
		on_path[next] = 0;
	}
	return 1;
}

/*
 * The jumps, once every chain is read (10.1011): each goes to a chain of the
 * firewall's own; none loops; and every rule of a chain is one the hook of
 * every base chain that reaches it allows -- `rule_misfit`, asked once per
 * base chain, since the kernel checks the expressions against each hook a
 * jump brings them to.
 */
static void check_jumps(ncfg_lower_ctx_t *ctx, ncfg_span_t span, const ncfg_firewall_t *firewall)
{
	unsigned char *reached;
	unsigned char *on_path;
	size_t         c;
	size_t         r;
	size_t         u;

	for (c = 0; c < ncfg_firewall_chain_total(firewall); c++) {
		const ncfg_firewall_chain_t *chain = ncfg_firewall_chain_at(firewall, c);

		for (r = 0; chain && r < chain->rule_count; r++) {
			if (chain->rules[r].jump && chain_index(firewall, chain->rules[r].jump) < 0) {
				ncfg_diag(ctx, span, "rule `%s` jumps to `%s`, which is not a `chain` of "
				    "this firewall", chain->rules[r].name, chain->rules[r].jump);
				return;
			}
		}
	}
	if (firewall->chain_count == 0) {
		return;
	}
	reached = calloc(firewall->chain_count, 1u);
	on_path = calloc(firewall->chain_count, 1u);
	if (!reached || !on_path) {
		free(reached);
		free(on_path);
		ncfg_lower_oom(ctx);
		return;
	}
	/* A loop among the chains, whoever reaches them. */
	for (u = 0; u < firewall->chain_count; u++) {
		memset(on_path, 0, firewall->chain_count);
		on_path[u] = 1;
		if (!walk_jumps(firewall, &firewall->chains[u], reached, on_path, 0)) {
			ncfg_diag(ctx, span, "chain `%s` is reached again by its own jumps: a loop the "
			    "kernel refuses, and that no packet could leave", firewall->chains[u].name);
			free(reached);
			free(on_path);
			return;
		}
	}
	for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
		const ncfg_firewall_chain_t *base = ncfg_firewall_chain_at(firewall, c);

		if (!base) {
			continue;
		}
		memset(reached, 0, firewall->chain_count);
		memset(on_path, 0, firewall->chain_count);
		(void)walk_jumps(firewall, base, reached, on_path, 0);
		for (u = 0; u < firewall->chain_count; u++) {
			for (r = 0; reached[u] && r < firewall->chains[u].rule_count; r++) {
				char why[NCFG_ERROR_MAX];

				if (rule_misfit(&firewall->chains[u].rules[r], ncfg_firewall_chain_word(c),
				        why, sizeof(why))) {
					ncfg_diag(ctx, span, "chain `%s`, reached from %s: %s",
					    firewall->chains[u].name, ncfg_firewall_chain_word(c), why);
				}
			}
		}
	}
	free(reached);
	free(on_path);
}

void ncfg_lower_firewall(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged)
{
	ncfg_firewall_t *firewall;
	/*
	 * **Which chains have been said, and not whether they hold rules.** This
	 * keyed on `rule_count` first, and a second `input { policy = "accept" }`
	 * with no rules in it walked straight past and replaced the first chain's
	 * policy -- which `lower_test` caught. A chain that was written is a
	 * chain that was written, rules or not.
	 */
	int              seen_input = 0;
	int              seen_forward = 0;
	int              seen_output = 0;
	int              seen_prerouting = 0;
	int              seen_postrouting = 0;
	size_t           i;

	if (!ctx || !ctx->document || !merged) {
		return;
	}
	/*
	 * **One `firewall` block per configuration, and the merge pass is what
	 * says so.** A check here was written first and measured dead: two
	 * top-level `firewall` blocks are refused before lowering with the
	 * language's own sentence -- "`firewall` is already defined: first
	 * defined at netcfgd.conf:1; write `override firewall` to replace it" --
	 * which is better than anything this file would have said, because it
	 * names the other block's line and offers the mechanism.
	 *
	 * So this is an assertion rather than a check: reaching it twice would
	 * mean the merge pass had changed under us, and overwriting the first
	 * firewall silently is the one outcome worth refusing outright.
	 */
	if (ctx->document->firewall) {
		ncfg_diag(ctx, merged->block->span,
		    "a second `firewall` reached lowering, which the merge pass should have "
		    "refused: this is a defect in netcfgd rather than in the configuration");
		return;
	}
	firewall = calloc(1, sizeof(*firewall));
	if (!firewall) {
		ncfg_lower_oom(ctx);
		return;
	}
	firewall->input.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall->forward.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall->output.policy = NCFG_FIREWALL_POLICY_ACCEPT;

	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t *item = merged->items[i].item;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT &&
		    strcmp(item->as.assignment.key, "presets") == 0) {
			firewall_presets(ctx, &item->as.assignment, firewall);
			continue;
		}
		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT &&
		    strcmp(item->as.assignment.key, "replaces") == 0) {
			firewall_replaces(ctx, &item->as.assignment, firewall);
			continue;
		}
		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT) {
			ncfg_diag(ctx, item->as.assignment.span,
			    "`%s` is not valid directly inside `firewall`: the chains are "
			    "`input`, `forward` and `output`, and the keys go in them, beside "
			    "`presets` and `replaces`", item->as.assignment.key);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_BLOCK) {
			continue;
		}
		{
			const char            *head = item->as.block.head;
			ncfg_firewall_chain_t *target = NULL;

			int *seen = NULL;

			if (strcmp(head, "input") == 0) {
				target = &firewall->input;
				seen = &seen_input;
			} else if (strcmp(head, "forward") == 0) {
				target = &firewall->forward;
				seen = &seen_forward;
			} else if (strcmp(head, "output") == 0) {
				target = &firewall->output;
				seen = &seen_output;
			} else if (strcmp(head, "prerouting") == 0 || strcmp(head, "postrouting") == 0) {
				/* 0346: present only where written. */
				ncfg_firewall_chain_t **slot = strcmp(head, "prerouting") == 0
				    ? &firewall->prerouting : &firewall->postrouting;

				seen = strcmp(head, "prerouting") == 0 ? &seen_prerouting : &seen_postrouting;
				if (!*seen) {
					*slot = calloc(1, sizeof(**slot));
					if (!*slot) {
						ncfg_lower_oom(ctx);
						continue;
					}
					(*slot)->policy = NCFG_FIREWALL_POLICY_ACCEPT;
				}
				target = *slot;
			} else if (strcmp(head, "chain") == 0) {
				/* **A chain of the firewall's own** (10.1011): a name, rules,
				 * reached by `jump` and `goto`. */
				ncfg_firewall_chain_t  chain;
				ncfg_firewall_chain_t *grown;
				char                  *name = ncfg_require_label(ctx, &item->as.block);
				size_t                 other;
				int                    taken = 0;

				if (!name) {
					continue;
				}
				for (other = 0; other < NCFG_FIREWALL_CHAIN_COUNT; other++) {
					taken = taken || strcmp(name, ncfg_firewall_chain_word(other)) == 0;
				}
				for (other = 0; other < firewall->chain_count; other++) {
					taken = taken || strcmp(name, firewall->chains[other].name) == 0;
				}
				if (!ncfg_firewall_slot_name_valid(name) || strlen(name) > 32u || taken) {
					ncfg_diag(ctx, item->as.block.span, "chain `%s`: a name is a letter, then "
					    "letters, digits, `-` and `_`, at most 32, and not a base chain's or "
					    "another chain's", name);
					free(name);
					continue;
				}
				if (!lower_chain(ctx, &item->as.block, name, &chain, NULL, 1)) {
					free(name);
					continue;
				}
				grown = realloc(firewall->chains,
				    (firewall->chain_count + 1u) * sizeof(*grown));
				if (!grown) {
					chain_free(&chain);
					free(name);
					ncfg_lower_oom(ctx);
					continue;
				}
				chain.name = name;
				firewall->chains = grown;
				firewall->chains[firewall->chain_count++] = chain;
				continue;
			} else {
				ncfg_diag(ctx, item->as.block.span,
				    "`%s` is not a firewall chain: input, forward and output, "
				    "prerouting and postrouting (0294, 0346), or a `chain` of the "
				    "firewall's own (10.1011)", head);
				continue;
			}
			if (*seen) {
				ncfg_diag(ctx, item->as.block.span,
				    "a second `%s` chain: say it once, since the order of the "
				    "rules in it is the order they are evaluated in", head);
				continue;
			}
			*seen = 1;
			(void)lower_chain(ctx, &item->as.block, head, target, NULL, 0);
		}
	}
	/* **A slot's name is the firewall's, not the chain's** (0340): a live
	 * write names a slot and nothing else, so two of one name could not be
	 * told apart. */
	{
		const ncfg_firewall_chain_t *chains[3] = { &firewall->input, &firewall->forward,
			&firewall->output };
		size_t c, s, total = 0;

		/* Slots are the three filter chains' alone (0346). */
		for (c = 0; c < 3u; c++) {
			total += chains[c]->slot_count;
			for (s = 0; s < chains[c]->slot_count; s++) {
				const char *name = chains[c]->slots[s].name;
				size_t      d, t;
				int         twice = 0;

				for (d = 0; d <= c && !twice; d++) {
					size_t end = d == c ? s : chains[d]->slot_count;

					for (t = 0; t < end; t++) {
						if (strcmp(chains[d]->slots[t].name, name) == 0) {
							twice = 1;
							break;
						}
					}
				}
				if (twice) {
					ncfg_diag(ctx, merged->block->span,
					    "two slots are named `%s`: a live write names a slot and "
					    "nothing else, so the name has to be the firewall's own", name);
				}
			}
		}
		if (total > NCFG_FIREWALL_SLOT_MAX) {
			ncfg_diag(ctx, merged->block->span,
			    "%zu slots, and a firewall opens %u at most", total,
			    NCFG_FIREWALL_SLOT_MAX);
		}
	}
	if (firewall->chain_count) {
		qsort(firewall->chains, firewall->chain_count, sizeof(*firewall->chains), chain_order);
	}
	check_jumps(ctx, merged->block->span, firewall);
	ctx->document->firewall = firewall;
}

/* ------------------------------------------------------------------------ *
 * Zones (0284's layer three, project.md 10.927)
 * ------------------------------------------------------------------------ */

/* A zone's name: a slot's alphabet, as a preset's is, since it names compiled
 * rules and travels to every host. */
static int zone_name_ok(const char *name)
{
	return ncfg_firewall_slot_name_valid(name);
}

/*
 *     zone "guest" { reach = ["internet"] }
 *
 * The estate's: one name, one meaning, on every host. What it may reach is
 * other zones by name, itself included -- a zone that reaches itself lets its
 * interfaces forward between them.
 */
int ncfg_lower_zone(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged, ncfg_zone_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	size_t                  i;

	memset(out, 0, sizeof(*out));
	out->name = ncfg_require_label(ctx, block);
	if (!out->name) {
		return 0;
	}
	if (!zone_name_ok(out->name)) {
		ncfg_diag(ctx, block->span,
		    "`%s` cannot name a zone: a letter, then letters, digits, `-` or `_`, up to %u",
		    out->name, NCFG_FIREWALL_SLOT_NAME_MAX);
		free(out->name);
		out->name = NULL;
		return 0;
	}
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t       *item = merged->items[i].item;
		const ncfg_ast_assignment_t *assignment;
		ncfg_words_t                 words;
		size_t                       at;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `zone`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		/* Devices by hardware address (10.934), lowercase as a lease file
		 * and a device's `mac` write them, refused here when not one. */
		if (strcmp(assignment->key, "clients") == 0) {
			ncfg_words_t named;
			size_t       one;

			if (!ncfg_as_words(ctx, assignment->value, &named)) {
				ncfg_words_free(&named);
				continue;
			}
			ncfg_strings_free(out->clients, out->client_count);
			out->clients = NULL;
			out->client_count = 0;
			for (one = 0; one < named.count; one++) {
				uint8_t octets[6];
				char    why[NCFG_ERROR_MAX];
				char    shown[18];

				if (!ncfg_ops_parse_mac(named.at[one].text, octets, why, sizeof(why))) {
					ncfg_diag(ctx, named.at[one].span, "zone `%s`'s client `%s`: %s",
					    out->name, named.at[one].text, why);
					continue;
				}
				(void)snprintf(shown, sizeof(shown), "%02x:%02x:%02x:%02x:%02x:%02x",
				    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]);
				(void)ncfg_push_string(ctx, &out->clients, &out->client_count, shown);
			}
			ncfg_words_free(&named);
			continue;
		}
		/* Hosts by address (10.930), each an address or a prefix,
		 * refused here rather than by the kernel at apply. */
		if (strcmp(assignment->key, "hosts") == 0) {
			ncfg_words_t named;
			size_t       one;

			if (!ncfg_as_words(ctx, assignment->value, &named)) {
				ncfg_words_free(&named);
				continue;
			}
			ncfg_strings_free(out->hosts, out->host_count);
			out->hosts = NULL;
			out->host_count = 0;
			for (one = 0; one < named.count; one++) {
				ncfg_address_t address;
				char           why[NCFG_ERROR_MAX];

				/* A slot's members (10.933): hosts that change with no apply,
				 * written live with `ncfg slot add`. The firewall opening the
				 * slot is checked once the chains are whole. */
				if (strncmp(named.at[one].text, "@slot:", 6u) == 0) {
					if (!ncfg_firewall_slot_name_valid(named.at[one].text + 6)) {
						ncfg_diag(ctx, named.at[one].span,
						    "zone `%s`'s host `%s` does not name a slot", out->name,
						    named.at[one].text);
						continue;
					}
					(void)ncfg_push_string(ctx, &out->hosts, &out->host_count,
					    named.at[one].text);
					continue;
				}
				if (!ncfg_address_parse(named.at[one].text, &address, why, sizeof(why))) {
					ncfg_diag(ctx, named.at[one].span, "zone `%s`'s host `%s`: %s", out->name,
					    named.at[one].text, why);
					continue;
				}
				(void)ncfg_push_string(ctx, &out->hosts, &out->host_count, named.at[one].text);
			}
			ncfg_words_free(&named);
			continue;
		}
		/* Each client's cap (10.928): a rate as a queue's is written. */
		if (strcmp(assignment->key, "client_limit") == 0) {
			char   *text = ncfg_as_string(ctx, assignment->value);
			int64_t bits = 0;

			if (!text) {
				continue;
			}
			if (!ncfg_lower_rate_bits(ctx, text, assignment->span, &bits)) {
				free(text);
				continue;
			}
			if (bits < 8) {
				ncfg_diag(ctx, assignment->span,
				    "`client_limit = \"%s\"` is less than a byte a second", text);
				free(text);
				continue;
			}
			free(out->client_limit);
			out->client_limit = text;
			continue;
		}
		if (strcmp(assignment->key, "reach") != 0) {
			ncfg_diag(ctx, assignment->span,
			    "unknown zone key `%s`: a zone says which zones it may `reach`, may "
			    "name `hosts` by address, and may set a `client_limit`", assignment->key);
			continue;
		}
		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			continue;
		}
		for (at = 0; at < words.count; at++) {
			size_t seen;
			int    twice = 0;

			if (!zone_name_ok(words.at[at].text)) {
				ncfg_diag(ctx, words.at[at].span, "`%s` cannot name a zone",
				    words.at[at].text);
				continue;
			}
			for (seen = 0; seen < out->reach_count; seen++) {
				twice = twice || strcmp(out->reach[seen], words.at[at].text) == 0;
			}
			if (twice) {
				ncfg_diag(ctx, words.at[at].span, "zone `%s` reaches `%s` twice", out->name,
				    words.at[at].text);
				continue;
			}
			(void)ncfg_push_string(ctx, &out->reach, &out->reach_count, words.at[at].text);
		}
		ncfg_words_free(&words);
	}
	return 1;
}

static int zone_order(const void *left, const void *right)
{
	return strcmp(((const ncfg_zone_t *)left)->name, ((const ncfg_zone_t *)right)->name);
}

static int text_order(const void *left, const void *right)
{
	return strcmp(*(char *const *)left, *(char *const *)right);
}

static const ncfg_zone_t *zone_named(const ncfg_document_t *document, const char *name)
{
	size_t at;

	for (at = 0; at < document->zone_count; at++) {
		if (strcmp(document->zones[at].name, name) == 0) {
			return &document->zones[at];
		}
	}
	return NULL;
}

/*
 * One link's cap (10.928): two drop rules, one for what its clients send --
 * the meter keyed on the source -- and one for what they receive, keyed on
 * the destination, each over `bytes` a second. Put first in the chain by the
 * caller.
 */
/* With `link` NULL, a zone of hosts (10.931): up from its addresses, down to
 * them, wherever they are routed. */
static int zone_cap(ncfg_lower_ctx_t *ctx, ncfg_firewall_chain_t *caps, const char *zone,
    const char *link, char *const *hosts, size_t host_count, int64_t bytes)
{
	static const char *const ways[2] = { "up", "down" };
	int                      way;

	for (way = 0; way < 2; way++) {
		ncfg_firewall_rule_t  rule;
		ncfg_firewall_rule_t *grown;
		char                  name[160];
		char                  over[48];

		(void)snprintf(name, sizeof(name), "%s>limit:%s:%s", zone, ways[way],
		    link ? link : "hosts");
		(void)snprintf(over, sizeof(over), "B%lld/1s%s", (long long)bytes, way ? "@dst" : "");
		memset(&rule, 0, sizeof(rule));
		rule.name = strdup(name);
		rule.action = NCFG_FIREWALL_DROP;
		rule.over = strdup(over);
		if (link && way == 0) {
			rule.interface = strdup(link);
		} else if (link) {
			rule.out_interface = strdup(link);
		} else {
			size_t at;

			for (at = 0; at < host_count; at++) {
				if (!ncfg_push_string(ctx, way == 0 ? &rule.from : &rule.to,
				        way == 0 ? &rule.from_count : &rule.to_count, hosts[at])) {
					break;
				}
			}
		}
		if (!rule.name || !rule.over ||
		    (link && (way == 0 ? !rule.interface : !rule.out_interface)) ||
		    (!link && (way == 0 ? rule.from_count : rule.to_count) != host_count)) {
			ncfg_lower_oom(ctx);
			rule_free(&rule);
			return 0;
		}
		grown = realloc(caps->rules, (caps->rule_count + 1u) * sizeof(*grown));
		if (!grown) {
			ncfg_lower_oom(ctx);
			rule_free(&rule);
			return 0;
		}
		caps->rules = grown;
		caps->rules[caps->rule_count++] = rule;
	}
	return 1;
}

/* One compiled rule: accept from `in` out of `out`, named `NAME`, and only a
 * reply where `replies`. */
static int zone_rule_hosts(ncfg_lower_ctx_t *ctx, ncfg_firewall_chain_t *forward,
    const char *name, const char *in, const char *out, char *const *from, size_t from_count,
    char *const *to, size_t to_count, int replies);

static int zone_rule(ncfg_lower_ctx_t *ctx, ncfg_firewall_chain_t *forward, const char *name,
    const char *in, const char *out, int replies)
{
	return zone_rule_hosts(ctx, forward, name, in, out, NULL, 0, NULL, 0, replies);
}

/* One compiled rule: accept in by `in` and out by `out` where named, from
 * and to the addresses where given (10.930), and only a reply where
 * `replies`. */
static int zone_rule_hosts(ncfg_lower_ctx_t *ctx, ncfg_firewall_chain_t *forward,
    const char *name, const char *in, const char *out, char *const *from, size_t from_count,
    char *const *to, size_t to_count, int replies)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_rule_t *grown;
	size_t                at;
	int                   ok = 1;

	memset(&rule, 0, sizeof(rule));
	rule.name = strdup(name);
	rule.action = NCFG_FIREWALL_ACCEPT;
	rule.interface = in ? strdup(in) : NULL;
	rule.out_interface = out ? strdup(out) : NULL;
	for (at = 0; ok && at < from_count; at++) {
		ok = ncfg_push_string(ctx, &rule.from, &rule.from_count, from[at]);
	}
	for (at = 0; ok && at < to_count; at++) {
		ok = ncfg_push_string(ctx, &rule.to, &rule.to_count, to[at]);
	}
	if (!ok || !rule.name || (in && !rule.interface) || (out && !rule.out_interface) ||
	    (replies && (!ncfg_push_string(ctx, &rule.states, &rule.state_count, "established") ||
	        !ncfg_push_string(ctx, &rule.states, &rule.state_count, "related")))) {
		ncfg_lower_oom(ctx);
		rule_free(&rule);
		return 0;
	}
	grown = realloc(forward->rules, (forward->rule_count + 1u) * sizeof(*grown));
	if (!grown) {
		ncfg_lower_oom(ctx);
		rule_free(&rule);
		return 0;
	}
	forward->rules = grown;
	forward->rules[forward->rule_count++] = rule;
	return 1;
}

/*
 * The zones this host's interfaces are in, compiled into its forward chain:
 * for each zone Z, each zone R it reaches, each of this host's interfaces a in
 * Z and b in R, an accept from a out of b named `Z>R:a>b`, and the reply's
 * way back named `Z>R:b<a`, established and related only. After the written
 * rules and before the presets (0339); a `>` is the zone's mark, as `/` is a
 * preset's, and a written rule may not wear one.
 *
 * A zone or a reach naming no declared zone is refused, and an interface in a
 * zone on a host with no `firewall` block too: the rules have nowhere to go,
 * and a zone that silently compiled into nothing would be a guest network
 * that reaches everything.
 */
static void zones_compile(ncfg_lower_ctx_t *ctx);

/* Whether a key of an access point's puts stations in `zone` (10.935). */
static int key_names(const ncfg_document_t *document, const char *zone)
{
	size_t point;
	size_t key;

	for (point = 0; point < document->access_point_count; point++) {
		for (key = 0; key < document->access_points[point].key_count; key++) {
			const char *named = document->access_points[point].keys[key].zone;

			if (named && strcmp(named, zone) == 0) {
				return 1;
			}
		}
	}
	return 0;
}

/*
 * A zone with `clients` (10.934) compiles as though its hosts also named its
 * own slot, `@slot:ZONE` -- which the daemon fills from the leases those
 * clients hold -- for the compile only: the zone keeps the hosts it was
 * written with, so a render writes `clients` back and not the slot.
 */
void ncfg_lower_zones(ncfg_lower_ctx_t *ctx)
{
	ncfg_document_t *document = ctx ? ctx->document : NULL;
	char          ***kept = NULL;
	size_t          *kept_count = NULL;
	size_t           z;

	if (!document) {
		zones_compile(ctx);
		return;
	}
	/* A key of an access point's naming a zone (10.935) names one that is
	 * declared, as an interface's `zone` must. */
	for (z = 0; z < document->access_point_count; z++) {
		size_t key;

		for (key = 0; key < document->access_points[z].key_count; key++) {
			const char *named = document->access_points[z].keys[key].zone;

			if (named && !zone_named(document, named)) {
				ncfg_diag(ctx, ctx->zones_span,
				    "access point `%s`'s key `%s` puts stations in zone `%s`, and no "
				    "`zone \"%s\"` block declares it", document->access_points[z].id,
				    document->access_points[z].keys[key].name, named, named);
			}
		}
	}
	if (!document->zone_count) {
		zones_compile(ctx);
		return;
	}
	/* In name order first, as the compile sorts them: what is kept here is
	 * kept by position. Names are unique, so the compile's sort moves none. */
	if (document->zone_count > 1u) {
		qsort(document->zones, document->zone_count, sizeof(*document->zones), zone_order);
	}
	kept = calloc(document->zone_count, sizeof(*kept));
	kept_count = calloc(document->zone_count, sizeof(*kept_count));
	if (!kept || !kept_count) {
		free(kept);
		free(kept_count);
		ncfg_lower_oom(ctx);
		return;
	}
	for (z = 0; z < document->zone_count; z++) {
		ncfg_zone_t *zone = &document->zones[z];
		char       **compiled;
		char         own[6u + NCFG_FIREWALL_SLOT_NAME_MAX + 1u];

		kept[z] = zone->hosts;
		kept_count[z] = zone->host_count;
		if (!zone->client_count && !key_names(document, zone->name)) {
			continue;
		}
		if (zone->host_count > 1u) {
			qsort(zone->hosts, zone->host_count, sizeof(*zone->hosts), text_order);
		}
		if (!ncfg_firewall_slot_name_valid(zone->name)) {
			ncfg_diag(ctx, ctx->zones_span,
			    "zone `%s` names clients, which it holds in a slot named after it, and "
			    "`%s` cannot name a slot: a letter, then letters, digits, - and _, %u at most",
			    zone->name, zone->name, (unsigned)NCFG_FIREWALL_SLOT_NAME_MAX);
			continue;
		}
		compiled = calloc(zone->host_count + 1u, sizeof(*compiled));
		if (!compiled) {
			ncfg_lower_oom(ctx);
			continue;
		}
		if (zone->host_count) {
			memcpy(compiled, zone->hosts, zone->host_count * sizeof(*compiled));
		}
		(void)snprintf(own, sizeof(own), "@slot:%s", zone->name);
		compiled[zone->host_count] = ncfg_dup(ctx, own);
		zone->hosts = compiled;
		zone->host_count++;
	}
	zones_compile(ctx);
	for (z = 0; z < document->zone_count; z++) {
		ncfg_zone_t *zone = &document->zones[z];
		size_t       at;

		if (zone->hosts == kept[z]) {
			continue;
		}
		/* The one string the compile added; the rest are the zone's own. */
		for (at = 0; at < zone->host_count; at++) {
			size_t mine;
			int    own = 1;

			for (mine = 0; mine < kept_count[z]; mine++) {
				own = own && zone->hosts[at] != kept[z][mine];
			}
			if (own) {
				free(zone->hosts[at]);
			}
		}
		free(zone->hosts);
		zone->hosts = kept[z];
		zone->host_count = kept_count[z];
	}
	free(kept);
	free(kept_count);
}

static void zones_compile(ncfg_lower_ctx_t *ctx)
{
	ncfg_document_t *document = ctx ? ctx->document : NULL;
	size_t           z, r, a, b;
	int              any = 0;

	if (!document) {
		return;
	}
	ctx->source = ctx->zones_source;
	/* **In name order, not the order written**: the document keeps zones as a
	 * set by name, so a profile written back lists them sorted, and rules
	 * compiled in file order would come back in another order -- a round
	 * trip that changes the kernel's rule order. */
	if (document->zone_count > 1u) {
		qsort(document->zones, document->zone_count, sizeof(*document->zones), zone_order);
	}
	for (z = 0; z < document->zone_count; z++) {
		if (document->zones[z].reach_count > 1u) {
			qsort(document->zones[z].reach, document->zones[z].reach_count,
			    sizeof(*document->zones[z].reach), text_order);
		}
		if (document->zones[z].host_count > 1u) {
			qsort(document->zones[z].hosts, document->zones[z].host_count,
			    sizeof(*document->zones[z].hosts), text_order);
		}
	}
	for (z = 0; z < document->zone_count; z++) {
		for (r = 0; r < document->zones[z].reach_count; r++) {
			if (!zone_named(document, document->zones[z].reach[r])) {
				ncfg_diag(ctx, ctx->zones_span,
				    "zone `%s` reaches `%s`, and no `zone \"%s\"` block declares it",
				    document->zones[z].name, document->zones[z].reach[r],
				    document->zones[z].reach[r]);
			}
		}
	}
	for (a = 0; a < document->interface_count; a++) {
		const char *zone = document->interfaces[a].zone;

		if (!zone) {
			continue;
		}
		any = 1;
		if (!zone_named(document, zone)) {
			ncfg_diag(ctx, ctx->zones_span,
			    "interface `%s` is in zone `%s`, and no `zone \"%s\"` block declares it",
			    document->interfaces[a].name, zone, zone);
		}
	}
	/* A host with no firewall and no link in a zone is one the estate's zones
	 * reached and that has nothing to enforce them with -- a laptop given the
	 * drop-in -- and is left alone. Zones naming hosts by address compile
	 * wherever there is a firewall to hold them (10.930). */
	if (!any && !document->firewall) {
		return;
	}
	if (!document->firewall) {
		ncfg_diag(ctx, ctx->zones_span,
		    "this host puts interfaces in zones and has no `firewall` block: a zone "
		    "compiles into the firewall's forward chain, so it needs one to compile into");
		return;
	}
	/*
	 * **A zone opens the slot its hosts name** (10.933), where the firewall
	 * does not: zones reach every host of the estate, and a refusal on each
	 * one that had not declared the slot would make the operator write it
	 * on every host by hand. Counting only, `none`, so its members get the
	 * zone's reach and nothing else; a slot the host declares itself is
	 * used as written.
	 */
	for (z = 0; z < document->zone_count; z++) {
		for (r = 0; r < document->zones[z].host_count; r++) {
			const char             *host = document->zones[z].hosts[r];
			ncfg_firewall_chain_t  *chains[3] = { &document->firewall->input,
				&document->firewall->forward, &document->firewall->output };
			ncfg_firewall_slot_t   *opened;
			size_t                  c, k;
			int                     known = 0;

			if (strncmp(host, "@slot:", 6u) != 0) {
				continue;
			}
			for (c = 0; c < 3u; c++) {
				for (k = 0; k < chains[c]->slot_count; k++) {
					known = known || strcmp(chains[c]->slots[k].name, host + 6) == 0;
				}
			}
			if (known) {
				continue;
			}
			opened = ncfg_push(ctx, &document->firewall->forward.slots,
			    &document->firewall->forward.slot_count, sizeof(*opened));
			if (!opened) {
				return;
			}
			opened->name = ncfg_dup(ctx, host + 6);
			opened->action = NCFG_FIREWALL_NONE;
			opened->match = NCFG_FIREWALL_SLOT_FROM;
			opened->zone = 1;
		}
	}
	/*
	 * **The caps first, ahead of the written rules** (10.928): a forward
	 * chain almost always opens with `accept established`, which would let
	 * every download past a cap placed among the zone's rules -- and a cap
	 * grants nothing; it holds the zone's traffic whatever accepts it later,
	 * as a qdisc does. 0339's order is about which layer's permission
	 * decides, and a limit is not a permission.
	 */
	{
		ncfg_firewall_chain_t caps;

		memset(&caps, 0, sizeof(caps));
		for (z = 0; z < document->zone_count; z++) {
			const ncfg_zone_t *zone = &document->zones[z];
			int64_t            bits = 0;

			if (!zone->client_limit ||
			    !ncfg_lower_rate_bits(ctx, zone->client_limit, ctx->zones_span, &bits)) {
				continue;
			}
			for (a = 0; a < document->interface_count; a++) {
				const ncfg_interface_t *in = &document->interfaces[a];

				if (in->zone && strcmp(in->zone, zone->name) == 0) {
					(void)zone_cap(ctx, &caps, zone->name, in->name, NULL, 0, bits / 8);
				}
			}
			/* And its hosts by address, wherever they are (10.931). */
			if (zone->host_count) {
				(void)zone_cap(ctx, &caps, zone->name, NULL, zone->hosts, zone->host_count,
				    bits / 8);
			}
		}
		if (caps.rule_count) {
			ncfg_firewall_chain_t *forward = &document->firewall->forward;
			ncfg_firewall_rule_t  *joined = realloc(caps.rules,
			    (caps.rule_count + forward->rule_count) * sizeof(*joined));

			if (!joined) {
				ncfg_lower_oom(ctx);
				chain_free(&caps);
				return;
			}
			memcpy(joined + caps.rule_count, forward->rules,
			    forward->rule_count * sizeof(*joined));
			free(forward->rules);
			forward->rules = joined;
			forward->rule_count += caps.rule_count;
		} else {
			free(caps.rules);
		}
	}
	for (z = 0; z < document->zone_count; z++) {
		const ncfg_zone_t *zone = &document->zones[z];

		for (r = 0; r < zone->reach_count; r++) {
			for (a = 0; a < document->interface_count; a++) {
				const ncfg_interface_t *in = &document->interfaces[a];

				if (!in->zone || strcmp(in->zone, zone->name) != 0) {
					continue;
				}
				for (b = 0; b < document->interface_count; b++) {
					const ncfg_interface_t *out = &document->interfaces[b];
					char                    name[256];

					if (b == a || !out->zone || strcmp(out->zone, zone->reach[r]) != 0) {
						continue;
					}
					(void)snprintf(name, sizeof(name), "%s>%s:%s>%s", zone->name,
					    zone->reach[r], in->name, out->name);
					(void)zone_rule(ctx, &document->firewall->forward, name, in->name,
					    out->name, 0);
					(void)snprintf(name, sizeof(name), "%s>%s:%s<%s", zone->name,
					    zone->reach[r], out->name, in->name);
					(void)zone_rule(ctx, &document->firewall->forward, name, out->name,
					    in->name, 1);
				}
			}
			/* Hosts by address (10.930), on either side: from Z's hosts
			 * out by each of R's links here, in by each of Z's links to
			 * R's hosts, and from Z's hosts to R's -- each with its
			 * reply. `hosts` stands where a link's name would. */
			{
				const ncfg_zone_t *reached = zone_named(document, zone->reach[r]);
				ncfg_firewall_chain_t *forward = &document->firewall->forward;
				char                   name[256];

				if (!reached) {
					continue;
				}
				for (b = 0; zone->host_count && b < document->interface_count; b++) {
					const ncfg_interface_t *out = &document->interfaces[b];

					if (!out->zone || strcmp(out->zone, reached->name) != 0) {
						continue;
					}
					(void)snprintf(name, sizeof(name), "%s>%s:hosts>%s", zone->name,
					    reached->name, out->name);
					(void)zone_rule_hosts(ctx, forward, name, NULL, out->name, zone->hosts,
					    zone->host_count, NULL, 0, 0);
					(void)snprintf(name, sizeof(name), "%s>%s:%s<hosts", zone->name,
					    reached->name, out->name);
					(void)zone_rule_hosts(ctx, forward, name, out->name, NULL, NULL, 0,
					    zone->hosts, zone->host_count, 1);
				}
				for (a = 0; reached->host_count && a < document->interface_count; a++) {
					const ncfg_interface_t *in = &document->interfaces[a];

					if (!in->zone || strcmp(in->zone, zone->name) != 0) {
						continue;
					}
					(void)snprintf(name, sizeof(name), "%s>%s:%s>hosts", zone->name,
					    reached->name, in->name);
					(void)zone_rule_hosts(ctx, forward, name, in->name, NULL, NULL, 0,
					    reached->hosts, reached->host_count, 0);
					(void)snprintf(name, sizeof(name), "%s>%s:hosts<%s", zone->name,
					    reached->name, in->name);
					(void)zone_rule_hosts(ctx, forward, name, NULL, in->name, reached->hosts,
					    reached->host_count, NULL, 0, 1);
				}
				if (zone->host_count && reached->host_count) {
					(void)snprintf(name, sizeof(name), "%s>%s:hosts>hosts", zone->name,
					    reached->name);
					(void)zone_rule_hosts(ctx, forward, name, NULL, NULL, zone->hosts,
					    zone->host_count, reached->hosts, reached->host_count, 0);
					(void)snprintf(name, sizeof(name), "%s>%s:hosts<hosts", zone->name,
					    reached->name);
					(void)zone_rule_hosts(ctx, forward, name, NULL, NULL, reached->hosts,
					    reached->host_count, zone->hosts, zone->host_count, 1);
				}
			}
		}
	}
}

/*
 * Each `set_class` against the device it names (10.1008): a device whose
 * qdisc is an htb tree, and a class of it with no classes under it -- htb
 * puts a packet only in a leaf, and sends one aimed at an inner class to
 * the default. Resolved to the class's handle, which the kernel rule carries.
 */
void ncfg_lower_firewall_classes(ncfg_lower_ctx_t *ctx, ncfg_span_t span)
{
	ncfg_firewall_t *firewall = ctx->document->firewall;
	size_t           c;

	for (c = 0; firewall && c < ncfg_firewall_chain_total(firewall); c++) {
		ncfg_firewall_chain_t *chain = (ncfg_firewall_chain_t *)ncfg_firewall_chain_at(
		    firewall, c);
		size_t                 r;

		for (r = 0; chain && r < chain->rule_count; r++) {
			ncfg_firewall_rule_t      *rule = &chain->rules[r];
			const ncfg_qdisc_policy_t *tree = NULL;
			const char                *colon;
			uint32_t                   minor = 0;
			size_t                     d;
			size_t                     other;

			if (!rule->set_class || !(colon = strchr(rule->set_class, ':'))) {
				continue;
			}
			for (d = 0; d < ctx->document->device_count; d++) {
				const ncfg_device_t *device = &ctx->document->devices[d];

				if (device->name && strlen(device->name) == (size_t)(colon - rule->set_class) &&
				    strncmp(device->name, rule->set_class, (size_t)(colon - rule->set_class)) ==
				        0 && device->qdisc && device->qdisc->kind == NCFG_QDISC_HTB) {
					tree = device->qdisc;
				}
			}
			if (tree) {
				minor = ncfg_qdisc_class_minor(tree, colon + 1);
				for (other = 0; minor && other < tree->class_count; other++) {
					if (tree->classes[other].parent &&
					    strcmp(tree->classes[other].parent, colon + 1) == 0) {
						minor = 0;
					}
				}
			}
			if (!minor) {
				ncfg_diag(ctx, span, "rule `%s` sets class `%s`, which is not a class with no "
				    "classes under it in an htb tree of that device", rule->name,
				    rule->set_class);
				continue;
			}
			rule->class_id = (int64_t)(0x6e0000u | minor);
		}
	}
}
