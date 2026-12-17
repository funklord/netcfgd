/*
 * firewall_import_nft.c -- a firewall written for nftables, as a `firewall`
 * block. firewall_import.h says what an import is.
 *
 * READ AS JSON, NAMED AS WRITTEN
 *   `nft -j list ruleset` is what is converted, since it says which part of a
 *   rule is which; `nft -a list ruleset` is where a rule that is left out gets
 *   the words its author would know it by, found by its handle.
 *
 * A TABLE GOES WHOLE
 *   `replaces` takes a table of nft's out, so one that also translates or marks
 *   is not converted: it would stop doing that too. Saying so is better than
 *   half of it.
 *
 * ONE RULE MAY BECOME SEVERAL
 *   `iifname { "lo", "eth1" }`, `meta l4proto { tcp, udp }` and a verdict map
 *   are one line there and one rule per value here. The rule is read once for
 *   each combination, each reading taking its own value.
 */
#include "import_internal.h"

#include "ncfg/base.h"
#include "ncfg_json.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COMBINATIONS_MAX 64u
#define ELEMENTS_MAX     200u

typedef struct {
	const ncfg_json_doc_t *doc;
	uint32_t               objects; /* the `nftables` array */
	const char            *listing;
	char                   family[16];
	char                   table[64];
} ruleset_t;

/* Which value of each many-valued match this reading takes, and how many there
 * turned out to be. */
enum { PICK_IN, PICK_OUT, PICK_PROTOCOL, PICK_KIND, PICK_MAP, PICKS };
typedef struct {
	size_t take[PICKS];
	size_t of[PICKS];
} picks_t;

typedef struct {
	const ruleset_t *from;
	rule_t          *rule;
	picks_t         *picks;
	int              family; /* 4 or 6 where a match says so */
	int              has_protocol;
	int              hook_output;
} reading_t;

static const char *text_of(const ncfg_json_doc_t *doc, uint32_t node, char *out, size_t out_size)
{
	size_t      length = 0;
	const char *bytes;

	if (ncfg_json_type(doc, node) == NCFG_JSON_NUMBER) {
		(void)snprintf(out, out_size, "%lld", (long long)ncfg_json_int(doc, node, 0));
		return out;
	}
	bytes = ncfg_json_string(doc, node, &length);
	(void)snprintf(out, out_size, "%.*s", (int)length, bytes ? bytes : "");
	return out;
}

static const char *member(const ncfg_json_doc_t *doc, uint32_t object, const char *name, char *out,
    size_t out_size)
{
	return text_of(doc, ncfg_json_member(doc, object, name), out, out_size);
}

static int has_member(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	return ncfg_json_member(doc, object, name) != NCFG_JSON_NONE;
}

/* `  ip saddr 10.0.0.1 accept # handle 7`, found by table and handle. */
static char *written_as(const ruleset_t *from, int64_t handle)
{
	char        head[128];
	char        tail[40];
	const char *at;

	(void)snprintf(head, sizeof(head), "table %s %s {", from->family, from->table);
	(void)snprintf(tail, sizeof(tail), " # handle %lld", (long long)handle);
	at = from->listing ? strstr(from->listing, head) : NULL;
	while (at && *at) {
		const char  *end = strchr(at, '\n');
		const size_t length = end ? (size_t)(end - at) : strlen(at);

		if (at[0] == '}') {
			break;
		}
		if (length > strlen(tail) && strncmp(at + length - strlen(tail), tail, strlen(tail)) == 0) {
			const size_t blank = strspn(at, "\t ");

			return strndup(at + blank, length - strlen(tail) - blank);
		}
		at = end ? end + 1 : NULL;
	}
	(void)snprintf(head, sizeof(head), "the rule with handle %lld of table %s %.40s",
	    (long long)handle, from->family, from->table);
	return strdup(head);
}

static uint32_t set_named(const ruleset_t *from, const char *name)
{
	const uint32_t count = ncfg_json_count(from->doc, from->objects);
	uint32_t       at;
	char           text[64];

	for (at = 0; at < count; at++) {
		const uint32_t set = ncfg_json_member(from->doc,
		    ncfg_json_at(from->doc, from->objects, at), "set");

		if (set != NCFG_JSON_NONE &&
		    strcmp(member(from->doc, set, "name", text, sizeof(text)), name) == 0 &&
		    strcmp(member(from->doc, set, "table", text, sizeof(text)), from->table) == 0 &&
		    strcmp(member(from->doc, set, "family", text, sizeof(text)), from->family) == 0) {
			return set;
		}
	}
	return NCFG_JSON_NONE;
}

/* One value as the language writes it: `10.0.0.0/8`, `10-20`, `eth0`. 0 for a
 * shape it has no word for. */
static int value_word(const ncfg_json_doc_t *doc, uint32_t node, char *out, size_t out_size)
{
	uint32_t inner;
	char     a[64];
	char     b[64];

	if (ncfg_json_type(doc, node) != NCFG_JSON_OBJECT) {
		(void)text_of(doc, node, out, out_size);
		return out[0] != '\0';
	}
	if ((inner = ncfg_json_member(doc, node, "prefix")) != NCFG_JSON_NONE) {
		(void)snprintf(out, out_size, "%s/%s", member(doc, inner, "addr", a, sizeof(a)),
		    member(doc, inner, "len", b, sizeof(b)));
		return 1;
	}
	if ((inner = ncfg_json_member(doc, node, "range")) != NCFG_JSON_NONE) {
		(void)snprintf(out, out_size, "%s-%s", text_of(doc, ncfg_json_at(doc, inner, 0u), a, sizeof(a)),
		    text_of(doc, ncfg_json_at(doc, inner, 1u), b, sizeof(b)));
		return 1;
	}
	if ((inner = ncfg_json_member(doc, node, "elem")) != NCFG_JSON_NONE) {
		return value_word(doc, ncfg_json_member(doc, inner, "val"), out, out_size);
	}
	return 0;
}

/* The values a right side stands for: one, an anonymous set's, or a named
 * set's where it does not change by itself. NULL, and the rule told why. */
static char (*values_of(reading_t *reading, uint32_t right, size_t *count))[64]
{
	const ncfg_json_doc_t *doc = reading->from->doc;
	uint32_t               list = NCFG_JSON_NONE;
	char                   name[64];
	char                 (*values)[64];
	size_t                 at;

	*count = 1u;
	if (ncfg_json_type(doc, right) == NCFG_JSON_OBJECT) {
		list = ncfg_json_member(doc, right, "set");
	} else if (ncfg_json_type(doc, right) == NCFG_JSON_ARRAY) {
		list = right;
	} else if (text_of(doc, right, name, sizeof(name))[0] == '@') {
		const uint32_t set = set_named(reading->from, name + 1);

		if (set == NCFG_JSON_NONE) {
			ncfg_import_why(reading->rule, "the set `%s` was not found", name + 1);
			return NULL;
		}
		/* Filled as the firewall runs, by a rule of its own or by a program
		 * that bans: a copy of today's members is not what it says. */
		if (has_member(doc, set, "timeout") || has_member(doc, set, "flags")) {
			const uint32_t flags = ncfg_json_member(doc, set, "flags");
			size_t         f;
			char           flag[24];

			for (f = 0; f < ncfg_json_count(doc, flags) || f == 0u; f++) {
				(void)text_of(doc, ncfg_json_count(doc, flags)
				    ? ncfg_json_at(doc, flags, (uint32_t)f) : flags, flag, sizeof(flag));
				if (strcmp(flag, "dynamic") == 0 || strcmp(flag, "timeout") == 0 ||
				    has_member(doc, set, "timeout")) {
					ncfg_import_why(reading->rule, "the set `%s` changes as the firewall runs; here that "
					    "is a `slot`, whose members are written live", name + 1);
					return NULL;
				}
			}
		}
		list = ncfg_json_member(doc, set, "elem");
		if (ncfg_json_count(doc, list) == 0u) {
			ncfg_import_why(reading->rule, "the set `%s` is empty", name + 1);
			return NULL;
		}
	}
	if (list != NCFG_JSON_NONE) {
		*count = ncfg_json_count(doc, list);
	}
	if (*count == 0u || *count > ELEMENTS_MAX) {
		ncfg_import_why(reading->rule, "it matches %zu values, which belong in a `host_list` with a "
		    "`file`", *count);
		return NULL;
	}
	values = calloc(*count, sizeof(*values));
	for (at = 0; values && at < *count; at++) {
		if (!value_word(doc, list == NCFG_JSON_NONE ? right : ncfg_json_at(doc, list, (uint32_t)at),
		        values[at], sizeof(values[at]))) {
			ncfg_import_why(reading->rule, "one of its values is nothing netcfgd can match");
			free(values);
			return NULL;
		}
	}
	return values;
}

/* `key = ["a", "b"]`, or bare where one is all the key takes or the value is a
 * number. */
static void put_values(rule_t *rule, const char *name, int not, char (*values)[64], size_t count,
    int numbers)
{
	size_t at;

	ncfg_buf_addf(&rule->keys, "%s%s = [", not ? "not_" : "", name);
	for (at = 0; at < count; at++) {
		char text[64];

		ncfg_import_plain(values[at], text, sizeof(text));
		ncfg_buf_addf(&rule->keys, numbers && strspn(text, "0123456789") == strlen(text)
		    ? "%s%s" : "%s\"%s\"", at ? ", " : "", text);
	}
	ncfg_buf_addf(&rule->keys, "]\n");
	rule->matches = 1;
}

/* One value of several, for a key that takes one: this reading's. */
static const char *picked(reading_t *reading, int which, char (*values)[64], size_t count)
{
	if (reading->picks->of[which] > 1u && reading->picks->of[which] != count) {
		ncfg_import_why(reading->rule, "it matches the same thing by two lists");
	}
	reading->picks->of[which] = count;
	return values[reading->picks->take[which] < count ? reading->picks->take[which] : 0u];
}

static void protocol(reading_t *reading, const char *word)
{
	rule_t *rule = reading->rule;

	if (strcmp(word, "ipv6-icmp") == 0) {
		word = "icmpv6";
	}
	if (reading->has_protocol) {
		if (strcmp(rule->protocol, word) != 0 && strcmp(word, "th") != 0) {
			ncfg_import_why(rule, "it names two protocols");
		}
		return;
	}
	if (strcmp(word, "th") == 0) {
		ncfg_import_why(rule, "it matches a port of no protocol");
		return;
	}
	reading->has_protocol = 1;
	(void)snprintf(rule->protocol, sizeof(rule->protocol), "%.15s", word);
	rule->icmp = strncmp(word, "icmp", 4u) == 0;
	rule->matches = 1;
	if (strspn(word, "0123456789") == strlen(word)) {
		ncfg_buf_addf(&rule->keys, "protocol = %s\n", word);
	} else if (ncfg_firewall_protocol_from_word(word) < 0) {
		ncfg_import_why(rule, "netcfgd has no protocol called `%s`", word);
	} else {
		ncfg_buf_addf(&rule->keys, "protocol = \"%s\"\n", word);
	}
}

static void family(reading_t *reading, int which)
{
	if (reading->family && reading->family != which) {
		ncfg_import_why(reading->rule, "it is for IPv4 and IPv6 at once, so for nothing");
	}
	reading->family = which;
}

/* nft's names for the ICMP types netcfgd knows by number only. */
static const char *icmp_word(int six, const char *word)
{
	static const struct {
		int         six;
		const char *word;
		const char *number;
	} types[] = { { 1, "mld-listener-query", "130" }, { 1, "mld-listener-report", "131" },
		{ 1, "mld-listener-done", "132" }, { 1, "mld-listener-reduction", "132" },
		{ 1, "nd-redirect", "137" }, { 1, "router-renumbering", "138" },
		{ 1, "ind-neighbor-solicit", "141" }, { 1, "ind-neighbor-advert", "142" },
		{ 1, "mld2-listener-report", "143" }, { 0, "source-quench", "4" },
		{ 0, "router-advertisement", "9" }, { 0, "router-solicitation", "10" },
		{ 0, "timestamp-request", "13" }, { 0, "timestamp-reply", "14" },
		{ 0, "info-request", "15" }, { 0, "info-reply", "16" },
		{ 0, "address-mask-request", "17" }, { 0, "address-mask-reply", "18" } };
	size_t at;

	for (at = 0; at < sizeof(types) / sizeof(types[0]); at++) {
		if (types[at].six == six && strcmp(types[at].word, word) == 0) {
			return types[at].number;
		}
	}
	return word;
}

static void states(reading_t *reading, int not, char (*values)[64], size_t count)
{
	static const char *const all[] = { "new", "established", "related", "invalid" };
	char                     kept[4][64];
	size_t                   kept_count = 0;
	size_t                   at;
	size_t                   each;

	for (each = 0; each < count; each++) {
		for (at = 0; at < 4u && strcmp(all[at], values[each]) != 0; at++) {
		}
		if (at == 4u) {
			ncfg_import_why(reading->rule, "netcfgd has no word for the connection state `%s`",
			    values[each]);
			return;
		}
	}
	for (at = 0; at < 4u; at++) {
		int in = 0;

		for (each = 0; each < count; each++) {
			in = in || strcmp(all[at], values[each]) == 0;
		}
		if (in != not) {
			(void)snprintf(kept[kept_count++], sizeof(kept[0]), "%s", all[at]);
			if (!not && at != 0u) {
				ncfg_import_hint(reading->rule, "%s", all[at]);
			}
		}
	}
	put_values(reading->rule, "state", 0, kept, kept_count, 0);
}

static void device(reading_t *reading, int out, int not, char (*values)[64], size_t count)
{
	const char *name = out ? "out_interface" : "interface";
	char        text[64];

	if (not) {
		put_values(reading->rule, name, 1, values, count, 0);
		return;
	}
	ncfg_import_plain(picked(reading, out ? PICK_OUT : PICK_IN, values, count), text, sizeof(text));
	ncfg_buf_addf(&reading->rule->keys, "%s = \"%s\"\n", name, text);
	reading->rule->matches = 1;
	ncfg_import_hint(reading->rule, "%.40s", strcmp(text, "lo") == 0 ? "loopback" : text);
}

/* What a packet is matched by, `left`, against the values of `right`. */
static void match(reading_t *reading, uint32_t left, const char *op, uint32_t right)
{
	const ncfg_json_doc_t *doc = reading->from->doc;
	rule_t                *rule = reading->rule;
	const int              not = strcmp(op, "!=") == 0;
	uint32_t               node;
	char                   what[32] = "";
	char                   field[32] = "";
	char                 (*values)[64];
	size_t                 count = 0;

	if ((node = ncfg_json_member(doc, left, "&")) != NCFG_JSON_NONE) {
		/* `tcp flags & (a|b) == a`. */
		const uint32_t payload = ncfg_json_member(doc, ncfg_json_at(doc, node, 0u), "payload");
		const uint32_t mask = ncfg_json_at(doc, node, 1u);
		const uint32_t ored = ncfg_json_member(doc, mask, "|");
		const uint32_t set_of = ncfg_json_member(doc, right, "|");
		char           on[256] = " ";
		char           off[256] = " ";
		const uint32_t sides[2] = { set_of != NCFG_JSON_NONE ? set_of : right,
			ored != NCFG_JSON_NONE ? ored : mask };
		int            side;

		if (payload == NCFG_JSON_NONE || not ||
		    strcmp(member(doc, payload, "field", field, sizeof(field)), "flags") != 0) {
			ncfg_import_why(rule, "netcfgd has no word for part of a field");
			return;
		}
		for (side = 0; side < 2; side++) {
			const size_t flags = ncfg_json_type(doc, sides[side]) == NCFG_JSON_ARRAY
			    ? ncfg_json_count(doc, sides[side]) : 1u;
			size_t       at;

			for (at = 0; at < flags; at++) {
				char  word[16];
				char  spaced[24];
				char *into = side ? off : on;

				(void)text_of(doc, ncfg_json_type(doc, sides[side]) == NCFG_JSON_ARRAY
				    ? ncfg_json_at(doc, sides[side], (uint32_t)at) : sides[side], word, sizeof(word));
				(void)snprintf(spaced, sizeof(spaced), " %s ", word);
				if (word[0] && word[0] != '0' && !(side && strstr(on, spaced)) &&
				    strlen(into) + strlen(word) + 2u < sizeof(on)) {
					(void)strcat(into, word);
					(void)strcat(into, " ");
				}
			}
		}
		protocol(reading, "tcp");
		for (side = 0; side < 2; side++) {
			char  *rest = NULL;
			char  *word = strtok_r(side ? off : on, " ", &rest);
			size_t put = 0;

			for (; word; word = strtok_r(NULL, " ", &rest)) {
				ncfg_buf_addf(&rule->keys, "%s\"%s\"", put++ ? ", " : side ? "not_tcp_flags = ["
				    : "tcp_flags = [", word);
			}
			if (put) {
				ncfg_buf_addf(&rule->keys, "]\n");
			}
		}
		return;
	}
	if ((node = ncfg_json_member(doc, left, "fib")) != NCFG_JSON_NONE) {
		const uint32_t flags = ncfg_json_member(doc, node, "flags");
		char           a[16];
		char           b[16];

		if (strcmp(member(doc, node, "result", a, sizeof(a)), "type") == 0 && !not &&
		    strcmp(ncfg_json_count(doc, flags) == 1u ? text_of(doc, ncfg_json_at(doc, flags, 0u), b,
		        sizeof(b)) : text_of(doc, flags, b, sizeof(b)), "daddr") == 0) {
			char (*kinds)[64] = values_of(reading, right, &count);
			const char *kind = kinds ? picked(reading, PICK_KIND, kinds, count) : "";

			if (ncfg_firewall_to_type_code(kind) < 0) {
				ncfg_import_why(rule, "netcfgd knows an address as local, broadcast or multicast, and "
				    "not as `%s`", kind);
			} else {
				ncfg_buf_addf(&rule->keys, "to_type = \"%s\"\n", kind);
				rule->matches = 1;
				ncfg_import_hint(rule, "%s", kind);
			}
			free(kinds);
			return;
		}

		if (strcmp(op, "==") == 0 && ncfg_json_type(doc, right) == NCFG_JSON_BOOL &&
		    !ncfg_json_bool(doc, right, 1) && ncfg_json_count(doc, flags) == 2u &&
		    strcmp(text_of(doc, ncfg_json_at(doc, flags, 0u), a, sizeof(a)), "saddr") == 0 &&
		    strcmp(text_of(doc, ncfg_json_at(doc, flags, 1u), b, sizeof(b)), "iif") == 0) {
			ncfg_buf_addf(&rule->keys, "spoofed = true\n");
			rule->matches = 1;
			ncfg_import_hint(rule, "spoofed");
		} else {
			ncfg_import_why(rule, "netcfgd asks the routing table whether a source is spoofed and "
			    "what kind of address a packet is for, and nothing else");
		}
		return;
	}
	if (strcmp(op, "==") != 0 && strcmp(op, "in") != 0 && !not) {
		ncfg_import_why(rule, "netcfgd cannot compare by `%s`", op);
		return;
	}
	values = values_of(reading, right, &count);
	if (!values) {
		ncfg_import_why(rule, "out of memory");
		return;
	}
	if ((node = ncfg_json_member(doc, left, "meta")) != NCFG_JSON_NONE) {
		(void)member(doc, node, "key", field, sizeof(field));
		if (strcmp(field, "iifname") == 0 || strcmp(field, "iif") == 0) {
			device(reading, 0, not, values, count);
		} else if (strcmp(field, "oifname") == 0 || strcmp(field, "oif") == 0) {
			device(reading, 1, not, values, count);
		} else if (strcmp(field, "l4proto") == 0) {
			if (not) {
				put_values(rule, "protocol", 1, values, count, 1);
			} else {
				protocol(reading, picked(reading, PICK_PROTOCOL, values, count));
			}
		} else if ((strcmp(field, "nfproto") == 0 || strcmp(field, "protocol") == 0) && count == 1u &&
		           !not) {
			family(reading, strstr(values[0], "6") ? 6 : 4);
		} else if ((strcmp(field, "skuid") == 0 || strcmp(field, "skgid") == 0) &&
		           (not || count == 1u)) {
			const char *who = field[2] == 'u' ? "user" : "group";

			if (not) {
				put_values(rule, who, 1, values, count, 0);
			} else {
				char text[64];

				ncfg_import_plain(values[0], text, sizeof(text));
				ncfg_buf_addf(&rule->keys, "%s = \"%s\"\n", who, text);
				rule->matches = 1;
			}
		} else if (strcmp(field, "mark") == 0 && count == 1u && !not) {
			char mark[32];

			if (ncfg_firewall_mark_normal(values[0], mark, sizeof(mark))) {
				ncfg_buf_addf(&rule->keys, "mark = \"%s\"\n", mark);
				rule->matches = 1;
			} else {
				ncfg_import_why(rule, "netcfgd does not read the mark `%s`", values[0]);
			}
		} else {
			ncfg_import_why(rule, "netcfgd has no word for `meta %s`", field);
		}
	} else if ((node = ncfg_json_member(doc, left, "ct")) != NCFG_JSON_NONE) {
		(void)member(doc, node, "key", field, sizeof(field));
		if (strcmp(field, "state") == 0) {
			states(reading, not, values, count);
		} else if (strcmp(field, "status") == 0 && count == 1u && !not &&
		           strcmp(values[0], "dnat") == 0) {
			ncfg_buf_addf(&rule->keys, "translated = true\n");
			ncfg_import_hint(rule, "translated");
			rule->matches = 1;
		} else {
			ncfg_import_why(rule, "netcfgd has no word for `ct %s`", field);
		}
	} else if ((node = ncfg_json_member(doc, left, "payload")) != NCFG_JSON_NONE) {
		(void)member(doc, node, "protocol", what, sizeof(what));
		(void)member(doc, node, "field", field, sizeof(field));
		if ((strcmp(what, "ip") == 0 || strcmp(what, "ip6") == 0) &&
		    (strcmp(field, "saddr") == 0 || strcmp(field, "daddr") == 0)) {
			family(reading, what[2] ? 6 : 4);
			put_values(rule, field[0] == 's' ? "from" : "to", not, values, count, 0);
			if (!not) {
				rule->addressed = 1;
				(void)snprintf(field[0] == 's' ? rule->source : rule->destination,
				    sizeof(rule->source), "%s", values[0]);
			}
		} else if ((strcmp(what, "ip") == 0 && strcmp(field, "protocol") == 0) ||
		           (strcmp(what, "ip6") == 0 && strcmp(field, "nexthdr") == 0)) {
			family(reading, what[2] ? 6 : 4);
			if (not) {
				put_values(rule, "protocol", 1, values, count, 1);
			} else {
				protocol(reading, picked(reading, PICK_PROTOCOL, values, count));
			}
		} else if (strcmp(field, "dport") == 0 || strcmp(field, "sport") == 0) {
			protocol(reading, what);
			put_values(rule, field[0] == 'd' ? "port" : "source_port", not, values, count, 1);
			if (field[0] == 'd' && !not) {
				ncfg_import_port_hint(rule, values[0]);
			}
		} else if ((strcmp(what, "icmp") == 0 || strcmp(what, "icmpv6") == 0) &&
		           strcmp(field, "type") == 0) {
			size_t at;

			protocol(reading, what);
			for (at = 0; at < count; at++) {
				char word[64];

				(void)snprintf(word, sizeof(word), "%s", icmp_word(what[4] != '\0', values[at]));
				(void)snprintf(values[at], sizeof(values[at]), "%s", word);
			}
			put_values(rule, "icmp_type", not, values, count, 1);
			ncfg_import_hint(rule, "%s", strcmp(values[0], "echo-request") == 0 ? "ping" : what);
		} else if (strcmp(what, "ether") == 0 && strcmp(field, "saddr") == 0) {
			put_values(rule, "mac", not, values, count, 0);
		} else {
			ncfg_import_why(rule, "netcfgd has no word for `%s %s`", what, field);
		}
	} else {
		ncfg_import_why(rule, "netcfgd has no word for one of its matches");
	}
	free(values);
}

/* A verdict or another statement that ends a rule, `name` its key. 0 where it
 * is none of them. */
static int verdict(reading_t *reading, uint32_t node)
{
	const ncfg_json_doc_t *doc = reading->from->doc;
	rule_t                *rule = reading->rule;
	uint32_t               inner;
	char                   text[64];

	if (has_member(doc, node, "accept") || has_member(doc, node, "drop")) {
		rule->target = TARGET_VERDICT;
		rule->verb = has_member(doc, node, "drop") ? "drop" : "accept";
	} else if (has_member(doc, node, "return")) {
		rule->target = TARGET_RETURN;
	} else if (has_member(doc, node, "continue")) {
		rule->target = TARGET_SET;
		rule->verb = "continue";
	} else if ((inner = ncfg_json_member(doc, node, "reject")) != NCFG_JSON_NONE) {
		rule->target = TARGET_VERDICT;
		rule->verb = "reject";
		if (strcmp(member(doc, inner, "type", text, sizeof(text)), "tcp reset") == 0) {
			ncfg_buf_addf(&rule->keys, "reset = true\n");
			protocol(reading, "tcp");
		} else if (strstr(member(doc, inner, "expr", text, sizeof(text)), "prohib")) {
			ncfg_buf_addf(&rule->keys, "reject_with = \"admin-prohibited\"\n");
		} else if (strstr(text, "host-") || strstr(text, "addr-")) {
			ncfg_buf_addf(&rule->keys, "reject_with = \"host-unreachable\"\n");
		} else if (strstr(text, "net-") || strstr(text, "no-route")) {
			ncfg_buf_addf(&rule->keys, "reject_with = \"no-route\"\n");
		}
	} else if ((inner = ncfg_json_member(doc, node, "jump")) != NCFG_JSON_NONE ||
	           (inner = ncfg_json_member(doc, node, "goto")) != NCFG_JSON_NONE) {
		rule->target = TARGET_JUMP;
		rule->verb = has_member(doc, node, "goto") ? "goto" : "jump";
		(void)member(doc, inner, "target", rule->jump, sizeof(rule->jump));
	} else {
		return 0;
	}
	return 1;
}

static void statement(reading_t *reading, uint32_t node)
{
	const ncfg_json_doc_t *doc = reading->from->doc;
	rule_t                *rule = reading->rule;
	uint32_t               inner;
	char                   text[64];

	if (verdict(reading, node) || has_member(doc, node, "counter")) {
		return;
	}
	if ((inner = ncfg_json_member(doc, node, "match")) != NCFG_JSON_NONE) {
		match(reading, ncfg_json_member(doc, inner, "left"), member(doc, inner, "op", text,
		    sizeof(text)), ncfg_json_member(doc, inner, "right"));
	} else if ((inner = ncfg_json_member(doc, node, "vmap")) != NCFG_JSON_NONE) {
		const uint32_t pairs = ncfg_json_member(doc, ncfg_json_member(doc, inner, "data"), "set");
		const size_t   count = ncfg_json_count(doc, pairs);
		uint32_t       pair;

		if (count == 0u) {
			ncfg_import_why(rule, "it looks its verdict up in a map of its own");
			return;
		}
		reading->picks->of[PICK_MAP] = count;
		pair = ncfg_json_at(doc, pairs, (uint32_t)reading->picks->take[PICK_MAP]);
		match(reading, ncfg_json_member(doc, inner, "key"), "==", ncfg_json_at(doc, pair, 0u));
		if (!verdict(reading, ncfg_json_at(doc, pair, 1u))) {
			ncfg_import_why(rule, "its map has a verdict netcfgd does not");
		}
	} else if ((inner = ncfg_json_member(doc, node, "limit")) != NCFG_JSON_NONE) {
		char rate[64];
		char per[16];

		(void)snprintf(text, sizeof(text), "%lld/%c", (long long)ncfg_json_int(doc,
		    ncfg_json_member(doc, inner, "rate"), 0), member(doc, inner, "per", per, sizeof(per))[0]);
		if (has_member(doc, inner, "rate_unit") || !ncfg_import_rate(text,
		        (long)ncfg_json_int(doc, ncfg_json_member(doc, inner, "burst"), 5), rate,
		        sizeof(rate))) {
			ncfg_import_why(rule, "netcfgd does not read its rate");
			return;
		}
		ncfg_buf_addf(&rule->keys, "%s = \"%s\"\n", ncfg_json_bool(doc, ncfg_json_member(doc, inner,
		    "inv"), 0) ? "limit_over" : "limit", rate);
		rule->matches = 1;
	} else if ((inner = ncfg_json_member(doc, node, "log")) != NCFG_JSON_NONE) {
		ncfg_buf_addf(&rule->keys, "log = true\n");
		if (!rule->name[0] && ncfg_json_type(doc, inner) == NCFG_JSON_OBJECT) {
			ncfg_import_plain(member(doc, inner, "prefix", text, sizeof(text)), rule->name,
			    sizeof(rule->name));
			while (rule->name[0] && strchr(" :[]-", rule->name[strlen(rule->name) - 1u])) {
				rule->name[strlen(rule->name) - 1u] = '\0';
			}
		}
		if (rule->target == TARGET_NONE) {
			rule->target = TARGET_LOG;
			rule->verb = "continue";
		}
	} else {
		size_t      length = 0;
		const char *name = ncfg_json_key(doc, ncfg_json_node(doc, node)
		    ? ncfg_json_node(doc, node)->first_child : NCFG_JSON_NONE, &length);

		ncfg_import_why(rule, "netcfgd has no word for `%.*s`", (int)length, name ? name : "");
	}
}

/* One rule of `chain` as `nft` gives it, read once for each combination of the
 * values it has and netcfgd takes one of. 0 on out of memory. */
static int read_rule(const ruleset_t *from, chain_t *chain, uint32_t node)
{
	const ncfg_json_doc_t *doc = from->doc;
	const uint32_t         expr = ncfg_json_member(doc, node, "expr");
	picks_t                picks;
	size_t                 number = 0;
	size_t                 total = 1u;

	memset(&picks, 0, sizeof(picks));
	for (number = 0; number < total; number++) {
		reading_t reading = { .from = from, .picks = &picks };
		size_t    rest = number;
		size_t    at;
		char      comment[128];

		for (at = 0; at < PICKS; at++) {
			const size_t of = picks.of[at] ? picks.of[at] : 1u;

			picks.take[at] = rest % of;
			rest /= of;
		}
		reading.rule = ncfg_import_rule_add(chain);
		if (!reading.rule) {
			return 0;
		}
		reading.rule->line = written_as(from, ncfg_json_int(doc, ncfg_json_member(doc, node, "handle"),
		    0));
		if (!reading.rule->line) {
			return 0;
		}
		if (has_member(doc, node, "comment")) {
			ncfg_import_plain(member(doc, node, "comment", comment, sizeof(comment)),
			    reading.rule->name, sizeof(reading.rule->name));
		}
		for (at = 0; at < ncfg_json_count(doc, expr); at++) {
			statement(&reading, ncfg_json_at(doc, expr, (uint32_t)at));
		}
		if (reading.rule->target == TARGET_NONE && !reading.rule->why) {
			reading.rule->gone = 1; /* it counts, and decides nothing */
		}
		if (reading.family && !reading.rule->addressed && !reading.rule->icmp) {
			ncfg_buf_addf(&reading.rule->keys, "from = [\"%s\"]\n", reading.family == 4
			    ? "0.0.0.0/0" : "::/0");
		}
		if (number == 0u) {
			for (at = 0; at < PICKS; at++) {
				total *= picks.of[at] ? picks.of[at] : 1u;
			}
			if (total > COMBINATIONS_MAX) {
				ncfg_import_why(reading.rule, "it stands for %zu rules", total);
			}
		}
		if (reading.rule->why) {
			break; /* said once, whichever of its values it was */
		}
	}
	return 1;
}

typedef struct {
	char family[16];
	char name[64];
	int  filters;   /* base chains at input, forward or output */
	int  decides;   /* a rule, or a policy that drops */
	char other[64]; /* a chain that does something else */
	int  twice;     /* two chains at one hook */
	int  owned;     /* by a program still running, and the kernel lets no other change it */
	int  nat;       /* a base chain that translates */
} table_t;

/* Programs that write one table, translation and all, from settings of their
 * own: no rule of it is anybody's to move, so the advice is where to look. */
static const struct {
	const char *name;
	const char *advice;
} written_tables[] = {
	{ "fw4", "is OpenWrt's own, written from /etc/config/firewall with its translation, and is not "
	    "converted. Write what that file lets in as a `firewall` block and stop the `firewall` "
	    "service, since a packet has to pass both while it runs" }
};

static const char *written_by_a_program(const table_t *table)
{
	size_t at;

	for (at = 0; strcmp(table->family, "inet") == 0 &&
	    at < sizeof(written_tables) / sizeof(written_tables[0]); at++) {
		if (strcmp(written_tables[at].name, table->name) == 0) {
			return written_tables[at].advice;
		}
	}
	return NULL;
}

static table_t *table_in(table_t *tables, size_t count, const char *family, const char *name)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(tables[at].family, family) == 0 && strcmp(tables[at].name, name) == 0) {
			return &tables[at];
		}
	}
	return NULL;
}

/* The hook of a base chain that filters, as iptables names its chain. */
static const char *hook_word(const char *hook)
{
	return strcmp(hook, "input") == 0 ? "INPUT" : strcmp(hook, "forward") == 0 ? "FORWARD"
	    : strcmp(hook, "output") == 0 ? "OUTPUT" : NULL;
}

/* Every table's shape: what it would mean to take it out. */
static size_t shapes(const ncfg_json_doc_t *doc, uint32_t objects, table_t *tables, size_t room)
{
	const uint32_t count = ncfg_json_count(doc, objects);
	size_t         found = 0;
	int            seen[64][3];
	uint32_t       at;

	memset(seen, 0, sizeof(seen));
	for (at = 0; at < count; at++) {
		const uint32_t object = ncfg_json_at(doc, objects, at);
		uint32_t       node = ncfg_json_member(doc, object, "table");
		char           a[64];
		char           b[64];
		table_t       *table;

		if (node != NCFG_JSON_NONE && found < room) {
			memset(&tables[found], 0, sizeof(tables[found]));
			(void)member(doc, node, "family", tables[found].family, sizeof(tables[found].family));
			(void)member(doc, node, "name", tables[found].name, sizeof(tables[found].name));
			{
				const uint32_t flags = ncfg_json_member(doc, node, "flags");
				uint32_t       each;

				/* nft writes one flag as a word and several as a list. */
				tables[found].owned = strcmp(text_of(doc, flags, a, sizeof(a)), "owner") == 0;
				for (each = 0; each < ncfg_json_count(doc, flags); each++) {
					if (strcmp(text_of(doc, ncfg_json_at(doc, flags, each), a, sizeof(a)), "owner") == 0) {
						tables[found].owned = 1;
					}
				}
			}
			found++;
			continue;
		}
		if ((node = ncfg_json_member(doc, object, "chain")) == NCFG_JSON_NONE &&
		    (node = ncfg_json_member(doc, object, "rule")) == NCFG_JSON_NONE &&
		    (node = ncfg_json_member(doc, object, "flowtable")) == NCFG_JSON_NONE) {
			continue;
		}
		table = table_in(tables, found, member(doc, node, "family", a, sizeof(a)),
		    member(doc, node, "table", b, sizeof(b)));
		if (!table) {
			continue;
		}
		if (has_member(doc, object, "flowtable")) {
			(void)member(doc, node, "name", table->other, sizeof(table->other));
		} else if (has_member(doc, object, "rule")) {
			table->decides = 1;
		} else if (has_member(doc, node, "hook")) {
			const char *word = hook_word(member(doc, node, "hook", a, sizeof(a)));

			if (strcmp(member(doc, node, "type", b, sizeof(b)), "nat") == 0) {
				table->nat = 1;
			} else if (!word || strcmp(b, "filter") != 0) {
				(void)member(doc, node, "name", table->other, sizeof(table->other));
			} else {
				int *times = &seen[(size_t)(table - tables) % 64u][word[0] == 'I' ? 0
				    : word[0] == 'F' ? 1 : 2];

				table->filters = 1;
				table->twice = table->twice || *times;
				*times = 1;
				table->decides = table->decides ||
				    strcmp(member(doc, node, "policy", b, sizeof(b)), "drop") == 0;
			}
		}
	}
	return found;
}

/* ------------------------------------------------------------------------ *
 * firewalld's table
 * ------------------------------------------------------------------------ */

/* Whether `name` is a chain of it that filters in input, forward or output: its
 * table has its translation and its marks as well, each chain named for its kind. */
static int filters_there(const ncfg_json_doc_t *doc, uint32_t chain, const char *name)
{
	char text[64];

	return strncmp(name, "filter_", 7u) == 0 && (!has_member(doc, chain, "hook") ||
	    hook_word(member(doc, chain, "hook", text, sizeof(text))) != NULL);
}

/*
 * A rule of one of the others. Each chain of a zone is there whether or not it
 * has anything in it, so what only goes from one to the next says nothing; what
 * does something is a masquerade or a port forward, and stops with firewalld.
 */
static void elsewhere(import_t *import, const ruleset_t *from, uint32_t rule, const char *chain)
{
	const ncfg_json_doc_t *doc = from->doc;
	const uint32_t         expr = ncfg_json_member(doc, rule, "expr");
	const uint32_t         last = ncfg_json_at(doc, expr, ncfg_json_count(doc, expr) - 1u);
	char                  *line;

	if (ncfg_json_count(doc, expr) == 0u || has_member(doc, last, "jump") ||
	    has_member(doc, last, "goto") || has_member(doc, last, "return")) {
		return;
	}
	if (strncmp(chain, "filter_", 7u) == 0) {
		ncfg_import_note(import, "firewalld also drops IPv6 packets whose source could not be "
		    "answered the way they came, before anything else; here that is a `drop` with "
		    "`spoofed = true`, and is left to you");
		return;
	}
	if (strncmp(chain, "nat_", 4u) == 0) {
		ncfg_import_note(import, "firewalld also masquerades or forwards ports here, which can follow "
		    "and stops with it: ask again once this is confirmed, before firewalld is stopped");
		return;
	}
	line = written_as(from, ncfg_json_int(doc, ncfg_json_member(doc, rule, "handle"), 0));
	if (!line) {
		import->oom = 1;
		return;
	}
	ncfg_import_leave(import, line, "it changes packets, and a `firewall` block only lets them "
	    "through or not");
	free(line);
}

static chain_t *chain_named(save_t *save, const char *name)
{
	size_t at;

	for (at = 0; at < save->count; at++) {
		if (strcmp(save->chains[at].name, name) == 0) {
			return &save->chains[at];
		}
	}
	return NULL;
}

static int says_nothing(const chain_t *chain)
{
	size_t at;

	for (at = 0; at < chain->count; at++) {
		if (!chain->rules[at].gone && (chain->rules[at].why ||
		        chain->rules[at].target != TARGET_RETURN)) {
			return 0;
		}
	}
	return 1;
}

static int comes_back(const chain_t *chain)
{
	size_t at;

	for (at = 0; at < chain->count; at++) {
		if (!chain->rules[at].gone && chain->rules[at].target == TARGET_RETURN) {
			return 1;
		}
	}
	return 0;
}

/* Not written, and no way to the chain it went to either. */
static void drop_rule(rule_t *rule)
{
	rule->gone = 1;
	rule->target = TARGET_NONE;
}

/* `to`'s rules where `chain` goes to it whatever the packet is. `to` may be gone to
 * from elsewhere as well, so they are copied. 0 on out of memory. */
static int unfold(chain_t *chain, size_t at, const chain_t *to)
{
	const size_t tail = chain->count - at - 1u;
	size_t       each;

	for (each = 0; each < to->count; each++) {
		const rule_t *rule = &to->rules[each];
		rule_t       *copy;

		if (rule->gone) {
			continue;
		}
		copy = ncfg_import_rule_add(chain);
		if (!copy) {
			return 0;
		}
		*copy = *rule;
		ncfg_buf_init(&copy->keys, 0);
		ncfg_buf_addf(&copy->keys, "%s", ncfg_buf_text(&rule->keys));
		copy->line = strdup(rule->line);
		copy->why = rule->why ? strdup(rule->why) : NULL;
		if (!copy->line || (rule->why && !copy->why) || ncfg_buf_failed(&copy->keys)) {
			return 0;
		}
	}
	/* The rules after the jump go behind those just put at the end. */
	for (each = 0; each < tail; each++) {
		const rule_t moved = chain->rules[at + 1u];

		memmove(&chain->rules[at + 1u], &chain->rules[at + 2u],
		    (chain->count - at - 2u) * sizeof(moved));
		chain->rules[chain->count - 1u] = moved;
	}
	drop_rule(&chain->rules[at]);
	return 1;
}

/*
 * Its chains as a person would write them. firewalld makes seven for each zone in
 * each direction and goes from one to the next, most of them empty: 600 lines for
 * a laptop. What an empty chain is gone to for is nothing, and a chain always gone
 * to is as well written where it is gone from. 0 on out of memory.
 */
static int tidy(save_t *save)
{
	int    changed = 1;
	size_t at;
	size_t each;

	while (changed) {
		changed = 0;
		for (at = 0; at < save->count; at++) {
			chain_t *chain = &save->chains[at];

			for (each = 0; each < chain->count; each++) {
				rule_t        *rule = &chain->rules[each];
				const chain_t *to = rule->target == TARGET_JUMP && !rule->gone && !rule->why
				    ? chain_named(save, rule->jump) : NULL;

				if (!to || to == chain) {
					continue;
				}
				if (says_nothing(to)) {
					drop_rule(rule);
					changed = 1;
				} else if (rule->keys.length == 0u && strcmp(rule->verb, "jump") == 0 &&
				           !comes_back(to)) {
					if (!unfold(chain, each, to)) {
						return 0;
					}
					changed = 1;
				}
			}
		}
	}
	/* A rule for whatever is left leaves nothing to those after it. */
	for (at = 0; at < save->count; at++) {
		chain_t *chain = &save->chains[at];
		int      over = 0;

		for (each = 0; each < chain->count; each++) {
			rule_t *rule = &chain->rules[each];

			if (over) {
				drop_rule(rule);
			} else if (!rule->gone && !rule->why && rule->target == TARGET_VERDICT &&
			           !rule->matches && !strstr(ncfg_buf_text(&rule->keys), "from = ")) {
				over = 1;
			}
		}
	}
	/* `filter_IN_public` is `IN_public`, its zone's name in full: 32 letters is
	 * what a chain here may have. */
	for (at = 0; at < save->count; at++) {
		chain_t *chain = &save->chains[at];

		if (strncmp(chain->name, "filter_", 7u) == 0) {
			memmove(chain->name, chain->name + 7, strlen(chain->name + 7) + 1u);
		}
		for (each = 0; each < chain->count; each++) {
			char *jump = chain->rules[each].jump;

			if (strncmp(jump, "filter_", 7u) == 0) {
				memmove(jump, jump + 7, strlen(jump + 7) + 1u);
			}
		}
	}
	return 1;
}

/* One table's chains and rules, its base chains under iptables' names. */
static int read_table(import_t *import, const ruleset_t *from, save_t *save)
{
	const ncfg_json_doc_t *doc = from->doc;
	const uint32_t         count = ncfg_json_count(doc, from->objects);
	int                    pass;
	uint32_t               at;

	for (pass = 0; pass < 2; pass++) {
		for (at = 0; at < count; at++) {
			const uint32_t node = ncfg_json_member(doc, ncfg_json_at(doc, from->objects, at),
			    pass ? "rule" : "chain");
			char           text[64];
			char           name[64];
			const char    *word = NULL;

			if (node == NCFG_JSON_NONE ||
			    strcmp(member(doc, node, "family", text, sizeof(text)), from->family) != 0 ||
			    strcmp(member(doc, node, "table", text, sizeof(text)), from->table) != 0) {
				continue;
			}
			if (!pass) {
				(void)member(doc, node, "name", name, sizeof(name));
				if (import->beside && !filters_there(doc, node, name)) {
					continue;
				}
				if (has_member(doc, node, "hook")) {
					if (strcmp(member(doc, node, "type", text, sizeof(text)), "nat") == 0) {
						continue; /* 10.1070 reads those */
					}
					word = hook_word(member(doc, node, "hook", text, sizeof(text)));
				}
				if (!ncfg_import_chain_add(save, word ? "filter" : name[0] ? "filter" : "", word ? word
				        : name, word ? strcmp(member(doc, node, "policy", text, sizeof(text)), "drop") == 0
				                     : -1)) {
					return 0;
				}
			} else {
				chain_t *chain = NULL;
				uint32_t each;

				/* Its chain by name, and by the hook where it is a base one. */
				(void)member(doc, node, "chain", name, sizeof(name));
				if (import->beside && strncmp(name, "filter_", 7u) != 0) {
					elsewhere(import, from, node, name);
					continue;
				}
				for (each = 0; each < count && !word; each++) {
					const uint32_t owner = ncfg_json_member(doc, ncfg_json_at(doc, from->objects, each),
					    "chain");

					if (owner != NCFG_JSON_NONE && has_member(doc, owner, "hook") &&
					    strcmp(member(doc, owner, "name", text, sizeof(text)), name) == 0 &&
					    strcmp(member(doc, owner, "table", text, sizeof(text)), from->table) == 0 &&
					    strcmp(member(doc, owner, "family", text, sizeof(text)), from->family) == 0) {
						word = strcmp(member(doc, owner, "type", text, sizeof(text)), "nat") == 0
						    ? "" : hook_word(member(doc, owner, "hook", text, sizeof(text)));
					}
				}
				if (word && !word[0]) {
					continue;
				}
				for (each = 0; each < save->count; each++) {
					if (strcmp(save->chains[each].name, word ? word : name) == 0) {
						chain = &save->chains[each];
					}
				}
				if (!chain && import->beside) {
					elsewhere(import, from, node, name);
					continue;
				}
				if (!chain || !read_rule(from, chain, node)) {
					return 0;
				}
			}
		}
	}
	return !import->beside || tidy(save);
}

/* ------------------------------------------------------------------------ *
 * What firewalld translates
 * ------------------------------------------------------------------------ */

#define ITEMS_MAX 256u

typedef struct {
	const ruleset_t    *from;
	ncfg_import_item_t *items;
	size_t              count;
	char                zone[64]; /* a source with a zone of its own */
} translations_t;

static void cannot(ncfg_import_item_t *item, const char *word)
{
	if (!item->said[0]) {
		(void)snprintf(item->said, sizeof(item->said), "%.90s", word);
	}
}

/* Into `word` what a translation here takes as one value; it already having
 * another is two matches at once, and no packet. */
static void one_value(const ncfg_json_doc_t *doc, uint32_t node, ncfg_import_item_t *item, char *into,
    size_t room, const char *what)
{
	char word[64];

	if (!value_word(doc, node, word, sizeof(word)) || (into[0] && strcmp(into, word) != 0) ||
	    strlen(word) >= room) {
		cannot(item, what);
		return;
	}
	(void)snprintf(into, room, "%s", word);
}

/* What one rule adds to the way that led to it: its matches, and what it does.
 * The chain it goes on to in `jump`. */
static void item_rule(const ncfg_json_doc_t *doc, uint32_t rule, ncfg_import_item_t *item, char *jump,
    size_t jump_size, size_t pick, size_t *picks)
{
	const uint32_t expr = ncfg_json_member(doc, rule, "expr");
	uint32_t       at;

	jump[0] = '\0';
	if (has_member(doc, rule, "comment")) {
		(void)member(doc, rule, "comment", item->comment, sizeof(item->comment));
	}
	for (at = 0; at < ncfg_json_count(doc, expr); at++) {
		const uint32_t node = ncfg_json_at(doc, expr, at);
		const uint32_t match = ncfg_json_member(doc, node, "match");
		uint32_t       inner;
		char           a[64];
		char           b[64];

		if (match != NCFG_JSON_NONE) {
			const uint32_t left = ncfg_json_member(doc, match, "left");
			const uint32_t whole = ncfg_json_member(doc, match, "right");
			const uint32_t set = ncfg_json_member(doc, whole, "set");
			const uint32_t right = set != NCFG_JSON_NONE && *picks <= 1u && ncfg_json_count(doc, set)
			    ? ncfg_json_at(doc, set, (uint32_t)pick) : whole;
			const int      is = strcmp(member(doc, match, "op", a, sizeof(a)), "==") == 0;

			/* `tcp dport { 80, 443 }` is a forward for each. */
			if (right != whole) {
				*picks = ncfg_json_count(doc, set);
			}
			if ((inner = ncfg_json_member(doc, left, "meta")) != NCFG_JSON_NONE) {
				(void)member(doc, inner, "key", a, sizeof(a));
				(void)snprintf(a, sizeof(a), "%s", strcmp(a, "iif") == 0 ? "iifname" : strcmp(a, "oif") == 0
				    ? "oifname" : member(doc, inner, "key", b, sizeof(b)));
				if (strcmp(a, "oifname") == 0 && !is &&
				    strcmp(text_of(doc, right, b, sizeof(b)), "lo") == 0) {
					continue; /* netcfgd translates at one interface, and it is not that */
				} else if (is && strcmp(a, "iifname") == 0) {
					one_value(doc, right, item, item->in, sizeof(item->in), "iifname");
				} else if (is && strcmp(a, "oifname") == 0) {
					one_value(doc, right, item, item->out, sizeof(item->out), "oifname");
				} else if (is && strcmp(a, "nfproto") == 0) {
					item->six = strcmp(text_of(doc, right, b, sizeof(b)), "ipv6") == 0;
				} else {
					cannot(item, a);
				}
			} else if (is && (inner = ncfg_json_member(doc, left, "payload")) != NCFG_JSON_NONE) {
				(void)member(doc, inner, "protocol", a, sizeof(a));
				(void)member(doc, inner, "field", b, sizeof(b));
				if (strcmp(b, "saddr") == 0 && strncmp(a, "ip", 2u) == 0) {
					item->six = a[2] == '6';
					one_value(doc, right, item, item->source, sizeof(item->source), "saddr");
				} else if (strcmp(b, "dport") == 0) {
					(void)snprintf(item->protocol, sizeof(item->protocol), "%.15s", a);
					one_value(doc, right, item, item->port, sizeof(item->port), "dport");
				} else {
					cannot(item, b);
				}
			} else {
				cannot(item, "one of its matches");
			}
		} else if ((inner = ncfg_json_member(doc, node, "masquerade")) != NCFG_JSON_NONE) {
			(void)snprintf(item->target, sizeof(item->target), "MASQUERADE");
			if (has_member(doc, inner, "port") || has_member(doc, inner, "flags")) {
				cannot(item, "the ports it masquerades from");
			}
		} else if ((inner = ncfg_json_member(doc, node, "snat")) != NCFG_JSON_NONE) {
			(void)snprintf(item->target, sizeof(item->target), "SNAT");
			item->six = item->six || strcmp(member(doc, inner, "family", a, sizeof(a)), "ip6") == 0;
			(void)member(doc, inner, "addr", item->to, sizeof(item->to));
			if (has_member(doc, inner, "port") || has_member(doc, inner, "flags")) {
				cannot(item, "the ports it translates to");
			}
		} else if ((inner = ncfg_json_member(doc, node, "dnat")) != NCFG_JSON_NONE) {
			(void)snprintf(item->target, sizeof(item->target), "DNAT");
			item->six = item->six || strcmp(member(doc, inner, "family", a, sizeof(a)), "ip6") == 0;
			(void)member(doc, inner, "addr", a, sizeof(a));
			(void)member(doc, inner, "port", b, sizeof(b));
			(void)snprintf(item->to, sizeof(item->to), "%s%s%s", a, b[0] ? ":" : "", b);
		} else if ((inner = ncfg_json_member(doc, node, "redirect")) != NCFG_JSON_NONE) {
			(void)snprintf(item->target, sizeof(item->target), "REDIRECT");
			(void)member(doc, inner, "port", item->to, sizeof(item->to));
		} else if ((inner = ncfg_json_member(doc, node, "jump")) != NCFG_JSON_NONE ||
		           (inner = ncfg_json_member(doc, node, "goto")) != NCFG_JSON_NONE) {
			(void)member(doc, inner, "target", jump, jump_size);
		} else if (!has_member(doc, node, "return") && !has_member(doc, node, "counter")) {
			(void)snprintf(item->target, sizeof(item->target), "other");
			cannot(item, "what it does");
		}
	}
}

/* How much more than its interface a way to a rule asks for. */
static size_t asked(const ncfg_import_item_t *item)
{
	return (item->said[0] ? 1000u : 0u) + strlen(item->in) + strlen(item->out) + strlen(item->source);
}

/*
 * `item`, as one way to its rule has it. firewalld goes to a zone's chain by the
 * interface, again for each one a packet may have come from, and at last for what
 * is in no zone: the plainest way to a rule at an interface is what it is there,
 * and one with no interface counts only where there is no other.
 */
static int item_add(translations_t *all, const ncfg_import_item_t *item)
{
	const int   leaves = strcmp(item->target, "MASQUERADE") == 0 || strcmp(item->target, "SNAT") == 0;
	const char *where = leaves ? item->out : item->in;
	size_t      at;

	for (at = 0; at < all->count; at++) {
		ncfg_import_item_t *had = &all->items[at];
		const char         *was = leaves ? had->out : had->in;

		if (had->handle != item->handle || strcmp(had->port, item->port) != 0 || (where[0] && was[0] && strcmp(was, where) != 0)) {
			continue;
		}
		if (where[0] && (!was[0] || asked(item) < asked(had))) {
			char *line = had->line;

			*had = *item;
			had->line = line;
		}
		return 1;
	}
	if (all->count == ITEMS_MAX) {
		return 1;
	}
	all->items[all->count] = *item;
	all->items[all->count].line = written_as(all->from, item->handle);
	if (!all->items[all->count].line) {
		return 0;
	}
	all->count++;
	return 1;
}

/* Every translation `chain` comes to, by the way `came` describes. */
static int item_walk(translations_t *all, const char *chain, const ncfg_import_item_t *came, int depth)
{
	const ncfg_json_doc_t *doc = all->from->doc;
	const uint32_t         count = ncfg_json_count(doc, all->from->objects);
	uint32_t               at;

	for (at = 0; depth < 8 && at < count; at++) {
		const uint32_t     rule = ncfg_json_member(doc, ncfg_json_at(doc, all->from->objects, at), "rule");
		ncfg_import_item_t item;
		char               jump[64];
		char               text[64];
		size_t             pick;
		size_t             picks = 1u;

		if (rule == NCFG_JSON_NONE ||
		    strcmp(member(doc, rule, "table", text, sizeof(text)), all->from->table) != 0 ||
		    strcmp(member(doc, rule, "family", text, sizeof(text)), all->from->family) != 0 ||
		    strcmp(member(doc, rule, "chain", text, sizeof(text)), chain) != 0) {
			continue;
		}
		for (pick = 0; pick < picks && pick < ELEMENTS_MAX; pick++) {
			size_t sets = 0;

			item = *came;
			item_rule(doc, rule, &item, jump, sizeof(jump), pick, &sets);
			picks = sets ? sets : 1u;
			if (depth == 1 && item.source[0] && jump[0] && !all->zone[0]) {
				(void)snprintf(all->zone, sizeof(all->zone), "%s", item.source);
			}
			if (jump[0]) {
				if (!item_walk(all, jump, &item, depth + 1)) {
					return 0;
				}
			} else if (item.target[0]) {
				item.handle = (long long)ncfg_json_int(doc, ncfg_json_member(doc, rule, "handle"), 0);
				if (!item_add(all, &item)) {
					return 0;
				}
			}
		}
	}
	return 1;
}

/* The translating base chains of the table, each walked by what it is hooked to.
 * One at `output` translates this machine's own, which nothing here does. */
static int walk_bases(translations_t *all)
{
	const ncfg_json_doc_t *doc = all->from->doc;
	const uint32_t         count = ncfg_json_count(doc, all->from->objects);
	ncfg_import_item_t     came;
	uint32_t               at;

	for (at = 0; at < count; at++) {
		const uint32_t chain = ncfg_json_member(doc, ncfg_json_at(doc, all->from->objects, at), "chain");
		char           text[64];
		char           name[64];

		if (chain == NCFG_JSON_NONE ||
		    strcmp(member(doc, chain, "table", text, sizeof(text)), all->from->table) != 0 ||
		    strcmp(member(doc, chain, "family", text, sizeof(text)), all->from->family) != 0 ||
		    strcmp(member(doc, chain, "type", text, sizeof(text)), "nat") != 0) {
			continue;
		}
		memset(&came, 0, sizeof(came));
		came.six = strcmp(all->from->family, "ip6") == 0;
		(void)member(doc, chain, "hook", text, sizeof(text));
		if (strcmp(text, "prerouting") != 0 && strcmp(text, "postrouting") != 0) {
			cannot(&came, text);
		}
		if (!item_walk(all, member(doc, chain, "name", name, sizeof(name)), &came, 0)) {
			return 0;
		}
	}
	return 1;
}

int ncfg_firewall_import_table_translations(const char *json, const char *listing,
    const char *table, int take_out, const ncfg_document_t *desired, const ncfg_observed_t *observed,
    int six_routed, ncfg_firewall_import_t *out, char *err, size_t err_size)
{
	const int         firewalld = strcmp(table, "inet/firewalld") == 0;
	const char       *slash = strchr(table, '/');
	ncfg_json_doc_t  *doc;
	translations_t    all;
	import_t          import;
	ruleset_t         from;
	char              who[112];
	char              entry[96];
	size_t            at;
	int               ok;

	memset(out, 0, sizeof(*out));
	memset(&import, 0, sizeof(import));
	memset(&all, 0, sizeof(all));
	import.out = out;
	if (!slash) {
		ncfg_error_set(err, err_size, "`%s` is no table", table);
		return 0;
	}
	doc = ncfg_json_parse(json, strlen(json), err, err_size);
	if (!doc) {
		return 0;
	}
	memset(&from, 0, sizeof(from));
	from.doc = doc;
	from.objects = ncfg_json_member(doc, ncfg_json_root(doc), "nftables");
	from.listing = listing;
	(void)snprintf(from.family, sizeof(from.family), "%.*s", (int)(slash - table), table);
	(void)snprintf(from.table, sizeof(from.table), "%s", slash + 1);
	(void)snprintf(who, sizeof(who), "the nftables table %s %s", from.family, from.table);
	(void)snprintf(entry, sizeof(entry), "nftables:%s", table);
	all.from = &from;
	all.items = calloc(ITEMS_MAX, sizeof(*all.items));
	ok = all.items && walk_bases(&all) &&
	    ncfg_import_beside(&import, firewalld ? "firewalld" : who, firewalld ? "it is stopped"
	        : "its firewall is taken over too", take_out ? entry : NULL, all.items, all.count, desired,
	        observed, six_routed) && !import.oom;
	if (ok && firewalld && out->text && strstr(out->text, "port_forward") && all.zone[0]) {
		ncfg_import_note(&import, "firewalld has a zone for what comes from %s, which its forwards at an "
		    "interface pass by; here they do not, so see that the firewall still says about it what "
		    "it should", all.zone);
	}
	if (!ok) {
		ncfg_error_set(err, err_size, "out of memory converting what %s translates",
		    firewalld ? "firewalld" : who);
		ncfg_firewall_import_free(out);
	}
	for (at = 0; at < all.count; at++) {
		free(all.items[at].line);
	}
	free(all.items);
	ncfg_json_free(doc);
	return ok;
}

/* A table that translates and does nothing else, as `FAMILY/NAME`: nobody's but
 * the operator's, and not iptables'. "" for none. */
static void only_translates(const table_t *tables, size_t count, int iptables_is_there, char *out,
    size_t out_size)
{
	size_t at;

	for (at = 0; at < count; at++) {
		const table_t *table = &tables[at];
		const int      one = strcmp(table->family, "ip") == 0 || strcmp(table->family, "ip6") == 0;

		if (table->nat && table->decides && !table->filters && !table->other[0] && !table->owned &&
		    strcmp(table->name, "netcfgd") != 0 && !ncfg_firewall_keeper(table->name) &&
		    !written_by_a_program(table) && (one || strcmp(table->family, "inet") == 0) &&
		    !(one && iptables_is_there && strcmp(table->name, "nat") == 0)) {
			(void)snprintf(out, out_size, "%s/%s", table->family, table->name);
			return;
		}
	}
}

int ncfg_firewall_import_nat_table(const char *json, int iptables_is_there, char *out, size_t out_size,
    char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(json, strlen(json), err, err_size);
	table_t          tables[64];

	out[0] = '\0';
	if (!doc) {
		return 0;
	}
	only_translates(tables, shapes(doc, ncfg_json_member(doc, ncfg_json_root(doc), "nftables"), tables,
	    sizeof(tables) / sizeof(tables[0])), iptables_is_there, out, out_size);
	ncfg_json_free(doc);
	return 1;
}

int ncfg_firewall_import_nftables(const char *json, const char *listing, int iptables_is_there,
    ncfg_firewall_import_t *out, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc;
	table_t          tables[64];
	const table_t   *chosen[2] = { NULL, NULL };
	import_t         import;
	ruleset_t        from;
	size_t           count;
	size_t           at;
	int              ok = 1;

	memset(out, 0, sizeof(*out));
	memset(&import, 0, sizeof(import));
	import.out = out;
	import.four.family = 4;
	import.six.family = 6;
	doc = ncfg_json_parse(json, strlen(json), err, err_size);
	if (!doc) {
		return 0;
	}
	memset(&from, 0, sizeof(from));
	from.doc = doc;
	from.objects = ncfg_json_member(doc, ncfg_json_root(doc), "nftables");
	from.listing = listing;
	count = shapes(doc, from.objects, tables, sizeof(tables) / sizeof(tables[0]));
	for (at = 0; at < count; at++) {
		const table_t *table = &tables[at];
		const int      ip = strcmp(table->family, "ip") == 0;
		const int      ip6 = strcmp(table->family, "ip6") == 0;
		const char    *keeper = ncfg_firewall_keeper(table->name);

		if (!table->filters || !table->decides || strcmp(table->name, "netcfgd") == 0 ||
		    (iptables_is_there && (ip || ip6) && strcmp(table->name, "filter") == 0)) {
			continue;
		}
		if (keeper) {
			ncfg_import_note(&import, "the nftables table `%s %s` is %s's and stays", table->family,
			    table->name, keeper);
		} else if (written_by_a_program(table)) {
			ncfg_import_note(&import, "the nftables table `%s %s` %s", table->family, table->name,
			    written_by_a_program(table));
		} else if (!chosen[0] && strcmp(table->family, "inet") == 0 &&
		           strcmp(table->name, "firewalld") == 0) {
			chosen[0] = table;
			import.beside = "firewalld";
			ncfg_import_note(&import, "firewalld keeps its own rules in force while it runs, beside these: "
			    "nothing is opened by the switch, and nothing is ever without a firewall. Once this is "
			    "kept, stop it for good, or a port opened here stays shut there: `systemctl disable "
			    "--now firewalld`");
		} else if (table->owned) {
			ncfg_import_note(&import, "the nftables table `%s %s` is not converted: a running program "
			    "owns it, and nobody else may take it out until that stops", table->family, table->name);
		} else if (table->other[0]) {
			ncfg_import_note(&import, "the nftables table `%s %s` is not converted: its `%s` does "
			    "something other than filter, and netcfgd takes a table out whole. With that moved to a "
			    "table of its own, the rest can come", table->family, table->name, table->other);
		} else if (table->twice) {
			ncfg_import_note(&import, "the nftables table `%s %s` is not converted: it has two chains "
			    "at one hook, where a packet has to pass both", table->family, table->name);
		} else if (!chosen[0] && (ip || ip6 || strcmp(table->family, "inet") == 0)) {
			chosen[0] = table;
		} else if (chosen[0] && !chosen[1] && (ip || ip6) &&
		           strcmp(chosen[0]->family, "inet") != 0 &&
		           strcmp(chosen[0]->family, table->family) != 0) {
			chosen[1] = table;
		} else {
			ncfg_import_note(&import, "the nftables table `%s %s` filters here as well and stays: a "
			    "packet has to pass it and netcfgd's both", table->family, table->name);
		}
	}
	for (at = 0; ok && at < 2u && chosen[at]; at++) {
		(void)snprintf(from.family, sizeof(from.family), "%s", chosen[at]->family);
		(void)snprintf(from.table, sizeof(from.table), "%s", chosen[at]->name);
		import.both = strcmp(from.family, "inet") == 0;
		(void)snprintf(import.tables + strlen(import.tables),
		    sizeof(import.tables) - strlen(import.tables), "%s\"nftables:%s/%s\"", at ? ", " : "",
		    from.family, from.table);
		if (chosen[at]->nat && !import.beside && !out->translates[0]) {
			(void)snprintf(out->translates, sizeof(out->translates), "%s/%s", from.family, from.table);
		}
		ok = read_table(&import, &from, strcmp(from.family, "ip6") == 0 ? &import.six : &import.four);
		if (!ok) {
			ncfg_error_set(err, err_size, "out of memory converting the firewall");
		}
	}
	ncfg_json_free(doc);
	return ncfg_import_finish(&import, out, ok, err, err_size);
}
