/*
 * firewall_import_nat.c -- iptables' translations, as `translation` blocks
 * (project.md 10.1066).
 *
 * THE SECOND STEP
 *   The filter chains go first, by firewall_import.c, since two filters shut
 *   each other's out. Translations of two programs do not, so they can follow
 *   once netcfgd has the firewall, under a window of their own.
 *
 * A CHAIN GOES WHOLE, OR STAYS
 *   What `replaces` takes out is a chain. A translation left behind by the
 *   switch is a host nobody reaches, so one rule that cannot be said the same
 *   keeps its chain with iptables, and is named. A rule is read by a list of the
 *   words it may have and not by the ones it may not: a match nobody here has
 *   heard of keeps the chain too.
 */
#include "import_internal.h"

#include "ncfg/base.h"
#include "ncfg/value.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PLACES_MAX 64
#define WORD_ROOM  256

/* What one interface gains. */
typedef struct {
	char       name[32];
	int        nat;
	int        ipv4_only; /* of `nat`, where IPv6 is routed as it is */
	int        clamp;
	char       address[64];
	ncfg_buf_t forwards;
} place_t;

typedef struct {
	const ncfg_document_t  *desired;
	const ncfg_observed_t  *observed;
	int                     six_routed;
	place_t                 places[PLACES_MAX];
	size_t                  count;
	size_t                  forwards;
	/* `! -o`, an unknown match: the sentence for the chain that stays. */
	char                    why[256];
} nat_t;

/* A rule's words, those that may be there. */
typedef struct {
	char in[32];
	char out[32];
	char source[64];
	char destination[64];
	char protocol[16];
	char port[32];
	char target[64];
	char to[96];
	char comment[64];
	int  clamp;
	int  syn;
} words_t;

static int next_word(const char **from, char *out, size_t room)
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
	for (; *at && (quoted || *at != ' '); at++) {
		if (*at == '"') {
			quoted = !quoted;
			continue;
		}
		if (*at == '\\' && quoted && at[1]) {
			at++;
		}
		if (put + 1u < room) {
			out[put++] = *at;
		}
	}
	out[put] = '\0';
	*from = at;
	return 1;
}

static int read_words(nat_t *nat, const char *line, words_t *out)
{
	static const struct {
		const char *word;
		size_t      offset;
		size_t      room;
	} taken[] = { { "-i", offsetof(words_t, in), sizeof(out->in) },
		{ "-o", offsetof(words_t, out), sizeof(out->out) },
		{ "-s", offsetof(words_t, source), sizeof(out->source) },
		{ "-d", offsetof(words_t, destination), sizeof(out->destination) },
		{ "-p", offsetof(words_t, protocol), sizeof(out->protocol) },
		{ "--dport", offsetof(words_t, port), sizeof(out->port) },
		{ "-j", offsetof(words_t, target), sizeof(out->target) },
		{ "--to-source", offsetof(words_t, to), sizeof(out->to) },
		{ "--to-destination", offsetof(words_t, to), sizeof(out->to) },
		{ "--to-ports", offsetof(words_t, to), sizeof(out->to) },
		{ "--comment", offsetof(words_t, comment), sizeof(out->comment) } };
	char   word[WORD_ROOM];
	char   value[WORD_ROOM];
	size_t at;

	memset(out, 0, sizeof(*out));
	line += 3; /* `-A ` */
	if (!next_word(&line, word, sizeof(word))) {
		return 0;
	}
	while (next_word(&line, word, sizeof(word))) {
		if (strcmp(word, "--clamp-mss-to-pmtu") == 0) {
			out->clamp = 1;
			continue;
		}
		if (strcmp(word, "-m") == 0) {
			if (!next_word(&line, value, sizeof(value)) || (strcmp(value, "tcp") != 0 &&
			        strcmp(value, "udp") != 0 && strcmp(value, "comment") != 0)) {
				(void)snprintf(nat->why, sizeof(nat->why), "a translation here cannot match `%.60s`",
				    value);
				return 0;
			}
			continue;
		}
		if (strcmp(word, "--tcp-flags") == 0) {
			char of[WORD_ROOM] = "";

			if (next_word(&line, of, sizeof(of)) && next_word(&line, value, sizeof(value)) &&
			    strcmp(of, "SYN,RST") == 0 && strcmp(value, "SYN") == 0) {
				out->syn = 1;
				continue;
			}
		}
		for (at = 0; at < sizeof(taken) / sizeof(taken[0]) && strcmp(taken[at].word, word) != 0;
		     at++) {
		}
		if (at == sizeof(taken) / sizeof(taken[0]) || !next_word(&line, value, sizeof(value)) ||
		    (strlen(value) >= taken[at].room && strcmp(word, "--comment") != 0)) {
			(void)snprintf(nat->why, sizeof(nat->why), "a translation here cannot say `%.60s`", word);
			return 0;
		}
		(void)snprintf((char *)out + taken[at].offset, taken[at].room, "%s", value);
	}
	return 1;
}

static place_t *place(nat_t *nat, const char *name)
{
	size_t at;

	for (at = 0; at < nat->count; at++) {
		if (strcmp(nat->places[at].name, name) == 0) {
			return &nat->places[at];
		}
	}
	for (at = 0; at < nat->desired->interface_count; at++) {
		if (strcmp(nat->desired->interfaces[at].name, name) == 0) {
			break;
		}
	}
	if (at == nat->desired->interface_count || nat->count == PLACES_MAX) {
		(void)snprintf(nat->why, sizeof(nat->why), "netcfgd has no `interface %s`, which a "
		    "translation belongs to", name[0] ? name : "...");
		return NULL;
	}
	(void)snprintf(nat->places[nat->count].name, sizeof(nat->places[0].name), "%s", name);
	ncfg_buf_init(&nat->places[nat->count].forwards, 0);
	return &nat->places[nat->count++];
}

/* Whether a network is one no router passes on, so that leaving untranslated
 * was never a use anybody had for it: what `-s` beside MASQUERADE says. */
static int is_private(const char *network)
{
	ncfg_address_t address;

	if (!ncfg_address_parse(network, &address, NULL, 0) || address.is_ipv6 || !address.has_prefix) {
		return 0;
	}
	return (address.bytes[0] == 10u && address.prefix >= 8u) ||
	    (address.bytes[0] == 172u && (address.bytes[1] & 0xf0u) == 16u && address.prefix >= 12u) ||
	    (address.bytes[0] == 192u && address.bytes[1] == 168u && address.prefix >= 16u);
}

/* The interface that holds an address, for a forward that names the one it was
 * sent to and no interface. "" for none. */
static void holder_of(const ncfg_observed_t *observed, const char *address, char *out, size_t room)
{
	const size_t length = strcspn(address, "/");
	size_t       at;

	out[0] = '\0';
	for (at = 0; at < observed->address_count; at++) {
		const ncfg_observed_address_t *one = &observed->addresses[at];

		if (one->address && strncmp(one->address, address, length) == 0 &&
		    (one->address[length] == '/' || !one->address[length])) {
			(void)snprintf(out, room, "%s", one->interface);
			return;
		}
	}
}

static int masquerade(nat_t *nat, const words_t *words, int six, int other_family_has_it)
{
	place_t *where;
	char     canonical[64];

	if (!words->out[0] || words->in[0] || words->destination[0] || words->protocol[0] ||
	    words->port[0]) {
		(void)snprintf(nat->why, sizeof(nat->why), "an interface here translates everything that "
		    "leaves it, and this only some");
		return 0;
	}
	if (words->source[0] && !is_private(words->source)) {
		(void)snprintf(nat->why, sizeof(nat->why), "an interface here translates everything that "
		    "leaves it, and not what comes from %s alone", words->source);
		return 0;
	}
	where = place(nat, words->out);
	if (!where) {
		return 0;
	}
	if (strcmp(words->target, "SNAT") == 0) {
		if (!ncfg_address_canonical(words->to, canonical, sizeof(canonical), NULL, 0) ||
		    strchr(words->to, '/') || (where->address[0] && strcmp(where->address, canonical) != 0)) {
			(void)snprintf(nat->why, sizeof(nat->why), "netcfgd translates to one address, and not "
			    "to `%.60s`", words->to);
			return 0;
		}
		if (where->nat) {
			(void)snprintf(nat->why, sizeof(nat->why), "it both masquerades and names an address");
			return 0;
		}
		(void)snprintf(where->address, sizeof(where->address), "%s", canonical);
		return 1;
	}
	if (words->to[0] || where->address[0]) {
		(void)snprintf(nat->why, sizeof(nat->why), words->to[0] ? "netcfgd does not choose the ports "
		    "it masquerades from" : "it both masquerades and names an address");
		return 0;
	}
	/* `nat = true` is both families', and `nat = "ipv4"` one's (10.1071). */
	if (six && !other_family_has_it) {
		(void)snprintf(nat->why, sizeof(nat->why), "netcfgd translates IPv4 alone or both, and this is "
		    "IPv6 alone");
		return 0;
	}
	where->nat = 1;
	where->ipv4_only = !other_family_has_it && nat->six_routed;
	return 1;
}

static int forward(nat_t *nat, const words_t *words, int six)
{
	const int redirect = strcmp(words->target, "REDIRECT") == 0;
	place_t  *where;
	char      name[64];
	char      held[32] = "";
	char      to[96];
	char      port[32];
	char     *to_port;
	size_t    at;
	size_t    put = 0;

	if (six) {
		(void)snprintf(nat->why, sizeof(nat->why), "netcfgd forwards ports over IPv4 alone");
		return 0;
	}
	if ((strcmp(words->protocol, "tcp") != 0 && strcmp(words->protocol, "udp") != 0) ||
	    !words->port[0] || words->out[0] || !words->to[0]) {
		(void)snprintf(nat->why, sizeof(nat->why), "a `port_forward` takes one port, or a range, of tcp "
		    "or of udp");
		return 0;
	}
	if (words->destination[0]) {
		holder_of(nat->observed, words->destination, held, sizeof(held));
		if (!held[0] || (strchr(words->destination, '/') && !strstr(words->destination, "/32")) ||
		    (words->in[0] && strcmp(words->in, held) != 0)) {
			(void)snprintf(nat->why, sizeof(nat->why), "`%s` is no address of the interface it arrives "
			    "on", words->destination);
			return 0;
		}
	}
	where = place(nat, words->in[0] ? words->in : held);
	if (!where) {
		return 0;
	}
	(void)snprintf(port, sizeof(port), "%s", words->port);
	for (at = 0; port[at]; at++) {
		port[at] = port[at] == ':' ? '-' : port[at];
	}
	(void)snprintf(to, sizeof(to), "%s", words->to);
	to_port = redirect ? to : strchr(to, ':');
	if (to_port && !redirect) {
		*to_port++ = '\0';
	}
	if (to_port && strcmp(to_port, port) == 0) {
		to_port = NULL;
	}
	if ((to_port && (strchr(port, '-') || to_port[strspn(to_port, "0123456789")])) ||
	    (!redirect && strspn(to, "0123456789.") != strlen(to))) {
		(void)snprintf(nat->why, sizeof(nat->why), "a `port_forward` goes to one host, a range on the "
		    "same ports, and not to `%.60s`", words->to);
		return 0;
	}
	/* Its comment, where that can be a name, and the port it is of. */
	for (at = 0; words->comment[at] && put < 20u; at++) {
		const unsigned char one = (unsigned char)words->comment[at];

		if (isalnum(one)) {
			name[put++] = (char)tolower(one);
		} else if (put && name[put - 1u] != '-') {
			name[put++] = '-';
		}
	}
	while (put && name[put - 1u] == '-') {
		put--;
	}
	(void)snprintf(name + put, sizeof(name) - put, "%s%s%s", put ? "-" : "",
	    words->protocol[0] == 'u' ? "udp-" : put ? "" : "tcp-", port);
	ncfg_buf_addf(&where->forwards, "\tport_forward \"%s\" {\n\t\tprotocol = \"%s\"\n", name,
	    words->protocol);
	ncfg_buf_addf(&where->forwards, strchr(port, '-') ? "\t\tport = \"%s\"\n" : "\t\tport = %s\n",
	    port);
	ncfg_buf_addf(&where->forwards, "\t\tto = \"%s\"\n", redirect ? "@self" : to);
	if (to_port) {
		ncfg_buf_addf(&where->forwards, "\t\tto_port = %s\n", to_port);
	}
	if (words->source[0]) {
		ncfg_buf_addf(&where->forwards, "\t\tfrom = \"%s\"\n", words->source);
	}
	ncfg_buf_addf(&where->forwards, "\t}\n");
	nat->forwards++;
	return 1;
}

static const chain_t *chain_named(const save_t *save, const char *table, const char *name)
{
	size_t at;

	for (at = 0; at < save->count; at++) {
		if (strcmp(save->chains[at].table, table) == 0 && strcmp(save->chains[at].name, name) == 0) {
			return &save->chains[at];
		}
	}
	return NULL;
}

/* Whether a family masquerades at an interface, whatever else its rule says:
 * the other family's look at it. */
static int masquerades(const save_t *save, const char *out)
{
	const chain_t *chain = chain_named(save, "nat", "POSTROUTING");
	size_t         at;

	for (at = 0; chain && at < chain->count; at++) {
		if (chain->rules[at].target == TARGET_NAT && strcmp(chain->rules[at].out, out) == 0 &&
		    strstr(chain->rules[at].line, "-j MASQUERADE")) {
			return 1;
		}
	}
	return 0;
}

/* One base chain of one family, read into `nat`. How many rules it had that are
 * to go, or -1 with `nat->why` and the line. */
static int read_chain(nat_t *nat, const import_t *import, int six, const char *table,
    const char *name, const char **line)
{
	const save_t  *save = six ? &import->six : &import->four;
	const chain_t *chain = chain_named(save, table, name);
	int            taken = 0;
	size_t         at;

	for (at = 0; chain && at < chain->count; at++) {
		const rule_t *rule = &chain->rules[at];
		words_t       words;
		int           ok = 0;

		*line = rule->line;
		nat->why[0] = '\0';
		if (rule->target == TARGET_JUMP && ncfg_firewall_keeper(rule->jump)) {
			continue; /* that program's, and stays by itself */
		}
		if (!read_words(nat, rule->line, &words)) {
			return -1;
		}
		if (strcmp(words.target, "MASQUERADE") == 0 || strcmp(words.target, "SNAT") == 0) {
			ok = masquerade(nat, &words, six, masquerades(six ? &import->four : &import->six, words.out));
		} else if (strcmp(words.target, "DNAT") == 0 || strcmp(words.target, "REDIRECT") == 0) {
			ok = forward(nat, &words, six);
		} else if (strcmp(words.target, "TCPMSS") == 0 && words.clamp && words.syn && words.out[0] &&
		           !words.in[0] && !words.source[0] && !words.destination[0] && !words.port[0]) {
			place_t *where = place(nat, words.out);

			ok = where != NULL;
			if (where) {
				where->clamp = 1;
			}
		} else {
			(void)snprintf(nat->why, sizeof(nat->why), "a translation here has nothing like `%.60s`",
			    words.target[0] ? words.target : "no target");
		}
		if (!ok) {
			return -1;
		}
		taken++;
	}
	return taken;
}

static void places_free(nat_t *nat)
{
	size_t at;

	for (at = 0; at < nat->count; at++) {
		ncfg_buf_free(&nat->places[at].forwards);
	}
	nat->count = 0;
	nat->forwards = 0;
}

static const struct {
	const char *table;
	const char *name;
} bases[] = { { "nat", "PREROUTING" }, { "nat", "POSTROUTING" }, { "mangle", "FORWARD" },
	{ "mangle", "POSTROUTING" } };

#define BASES (sizeof(bases) / sizeof(bases[0]))

/* Every base chain in `going`, one after the other. The one that cannot go,
 * with `line` and `nat->why`, or -1. */
static int read_all(nat_t *nat, const import_t *import, const int *going, int *taken,
    const char **line)
{
	size_t at;
	int    six;

	places_free(nat);
	memset(nat->places, 0, sizeof(nat->places));
	for (at = 0; at < BASES; at++) {
		taken[at] = 0;
		for (six = 0; going[at] && six < 2; six++) {
			const int found = read_chain(nat, import, six, bases[at].table, bases[at].name, line);

			if (found < 0) {
				return (int)at;
			}
			taken[at] += found;
		}
	}
	return -1;
}

/* One interface's block, after `replaces` where it has that. */
static void write_place(const place_t *where, ncfg_buf_t *text)
{
	if (where->nat) {
		ncfg_buf_addf(text, where->ipv4_only ? "\tnat = \"ipv4\"\n" : "\tnat = true\n");
	}
	if (where->address[0]) {
		ncfg_buf_addf(text, "\tnat_address = \"%s\"\n", where->address);
	}
	if (where->clamp) {
		ncfg_buf_addf(text, "\tclamp_mss = true\n");
	}
	ncfg_buf_addf(text, "%s}\n", where->forwards.length ? ncfg_buf_text(&where->forwards) : "");
}

/* Whether the configuration translates as `item` does already, so that it is not
 * offered for as long as the program it came from runs. */
static int has_already(const ncfg_document_t *desired, const ncfg_import_item_t *item)
{
	const int  masquerades_there = strcmp(item->target, "MASQUERADE") == 0 ||
	    strcmp(item->target, "SNAT") == 0;
	const long port = strtol(item->port, NULL, 10);
	size_t     at;
	size_t     each;

	for (at = 0; at < desired->interface_count; at++) {
		const ncfg_interface_t *one = &desired->interfaces[at];

		if (strcmp(one->name, masquerades_there ? item->out : item->in) != 0) {
			continue;
		}
		if (masquerades_there) {
			return strcmp(item->target, "SNAT") == 0
			    ? one->nat_address && strcmp(one->nat_address, item->to) == 0
			    : one->nat.has && one->nat.value;
		}
		for (each = 0; each < one->port_forward_count; each++) {
			const ncfg_port_forward_t *forwarded = &one->port_forwards[each];

			if (forwarded->port == port && (forwarded->protocol == NCFG_PORT_FORWARD_UDP) ==
			        (strcmp(item->protocol, "udp") == 0)) {
				return 1;
			}
		}
	}
	return 0;
}

int ncfg_import_beside(import_t *import, const char *who, const char *until, const char *replaces,
    const ncfg_import_item_t *items, size_t count, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, int six_routed)
{
	ncfg_firewall_import_t *out = import->out;
	nat_t     *nat = calloc(1, sizeof(*nat));
	ncfg_buf_t text;
	size_t     missing = 0;
	size_t     at;

	if (!nat) {
		return 0;
	}
	nat->desired = desired;
	nat->observed = observed;
	nat->six_routed = six_routed;
	for (at = 0; at < count; at++) {
		const ncfg_import_item_t *item = &items[at];
		words_t                   words;
		size_t                    each;
		int                       other = 0;
		int                       ok = 0;

		memset(&words, 0, sizeof(words));
		(void)snprintf(words.in, sizeof(words.in), "%s", item->in);
		(void)snprintf(words.out, sizeof(words.out), "%s", item->out);
		(void)snprintf(words.source, sizeof(words.source), "%s", item->source);
		(void)snprintf(words.protocol, sizeof(words.protocol), "%s", item->protocol);
		(void)snprintf(words.port, sizeof(words.port), "%s", item->port);
		(void)snprintf(words.to, sizeof(words.to), "%.95s", item->to);
		(void)snprintf(words.target, sizeof(words.target), "%s", item->target);
		(void)snprintf(words.comment, sizeof(words.comment), "%s", item->comment);
		nat->why[0] = '\0';
		for (each = 0; each < count; each++) {
			other = other || (items[each].six != item->six && strcmp(items[each].target, item->target) == 0 &&
			    strcmp(items[each].out, item->out) == 0);
		}
		if (item->said[0]) {
			(void)snprintf(nat->why, sizeof(nat->why), "a translation here cannot say `%.90s`",
			    item->said);
		} else if (strcmp(item->target, "MASQUERADE") == 0 || strcmp(item->target, "SNAT") == 0) {
			ok = masquerade(nat, &words, item->six, other);
		} else {
			ok = forward(nat, &words, item->six);
		}
		if (ok) {
			missing += has_already(desired, item) ? 0u : 1u;
		} else {
			ncfg_import_leave(import, item->line, nat->why);
		}
	}
	ncfg_buf_init(&text, 0);
	for (at = 0; missing && at < nat->count; at++) {
		if (!nat->places[at].nat && !nat->places[at].address[0] &&
		    !nat->places[at].forwards.length) {
			continue;
		}
		if (text.length == 0u) {
			ncfg_buf_addf(&text, "# What %s translates on this machine, imported by netcfgd", who);
			if (replaces) {
				ncfg_buf_addf(&text, ". It is\n# netcfgd's from here: change it here, and delete this "
				    "file to go back to the old way.\n");
			} else {
				ncfg_buf_addf(&text, ", and\n# still in force beside this until %s. The two say the "
				    "same.\n", until);
			}
		} else {
			ncfg_buf_addf(&text, "\n");
		}
		ncfg_buf_addf(&text, "translation \"%s\" {\n", nat->places[at].name);
		if (replaces) {
			ncfg_buf_addf(&text, "\t# Out of force while this stands, and put back when it goes.\n"
			    "\treplaces = [\"%s\"]\n", replaces);
			replaces = NULL;
		}
		write_place(&nat->places[at], &text);
	}
	if (text.length) {
		free(out->text);
		out->text = ncfg_buf_failed(&text) ? NULL : strdup(ncfg_buf_text(&text));
		out->name = "translation";
		out->rules = missing;
		import->oom = import->oom || !out->text;
	}
	places_free(nat);
	free(nat);
	ncfg_buf_free(&text);
	return 1;
}

int ncfg_import_translations(import_t *import, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, int six_routed)
{
	ncfg_firewall_import_t *out = import->out;
	nat_t      *nat = calloc(1, sizeof(*nat));
	ncfg_buf_t  replaces;
	ncfg_buf_t  text;
	const char *line = "";
	int         going[BASES] = { 1, 1, 1, 1 };
	int         taken[BASES];
	int         refused;
	size_t      at;

	if (!nat) {
		return 0;
	}
	nat->desired = desired;
	nat->observed = observed;
	nat->six_routed = six_routed;
	/* A chain that cannot go is left out and the rest read again, since what it
	 * had already said of an interface goes with it. */
	while ((refused = read_all(nat, import, going, taken, &line)) >= 0) {
		ncfg_import_note(import, "the %s table's %s chain stays with iptables and works as before: "
		    "`%s` -- %s", bases[refused].table, bases[refused].name, line, nat->why);
		going[refused] = 0;
	}
	ncfg_buf_init(&replaces, 0);
	ncfg_buf_init(&text, 0);
	for (at = 0; at < BASES; at++) {
		if (taken[at]) {
			ncfg_buf_addf(&replaces, "%s\"iptables:%s/%s\"", replaces.length ? ", " : "",
			    bases[at].table, bases[at].name);
		}
	}
	for (at = 0; at < nat->count; at++) {
		place_t *where = &nat->places[at];

		if (!where->nat && !where->address[0] && !where->clamp && !where->forwards.length) {
			continue;
		}
		ncfg_buf_addf(&text, text.length ? "\ntranslation \"%s\" {\n"
		    : "# What this machine translated in iptables, imported by netcfgd. It is netcfgd's\n"
		      "# from here: change it here, and delete this file to go back to the old way.\n"
		      "translation \"%s\" {\n", where->name);
		if (replaces.length) {
			ncfg_buf_addf(&text, "\t# Out of force while this stands, and put back when it goes.\n"
			    "\treplaces = [%s]\n", ncfg_buf_text(&replaces));
			replaces.length = 0;
		}
		write_place(where, &text);
	}
	if (text.length) {
		free(out->text);
		out->text = ncfg_buf_failed(&text) ? NULL : strdup(ncfg_buf_text(&text));
		out->name = "translation";
		out->rules = nat->forwards;
		import->oom = import->oom || !out->text;
	}
	places_free(nat);
	free(nat);
	ncfg_buf_free(&replaces);
	ncfg_buf_free(&text);
	return 1;
}
