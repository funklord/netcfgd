/*
 * firewall_import.c -- iptables' rules as a `firewall` block. The header says
 * what this is and is not.
 *
 * HOW IT GOES
 *   Each family's save text becomes chains of rules, each rule a verb and the
 *   keys it matches by, already in the language's words. The two families'
 *   copies of a chain are then laid over each other: a rule both have is
 *   written once, and one that only one has says which family it is for,
 *   since netcfgd's chains see both. Last, the chains are written out.
 *
 * WHAT THE TEXT IS WORTH
 *   It is compiled by the daemon before anything is applied, like any other
 *   drop-in; a mistake here is a refusal with a line number and never a
 *   firewall nobody wrote.
 */
#include "import_internal.h"

#include "ncfg/base.h"
#include "ncfg/rules.h"

#include <ctype.h>
#include <fnmatch.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define WORDS_MAX 128
/* Past this many comparisons the families are written one after the other
 * rather than laid over each other. */
#define OVERLAY_MAX 4000000u

typedef struct {
	const char *pattern;
	const char *who;
	/* Its chains only refuse or pass on, so an operator's own rules beside
	 * a jump to them can move without it. */
	int         only_refuses;
} keeper_t;

static const keeper_t keepers[] = {
	{ "DOCKER*", "Docker", 0 },
	{ "docker*", "Docker", 0 },
	{ "LIBVIRT_*", "libvirt", 0 },
	{ "libvirt*", "libvirt", 0 },
	{ "NETAVARK*", "Podman", 0 },
	{ "netavark*", "Podman", 0 },
	{ "CNI-*", "a container network", 0 },
	{ "KUBE-*", "Kubernetes", 0 },
	{ "cali-*", "Calico", 0 },
	{ "CILIUM*", "Cilium", 0 },
	{ "FLANNEL*", "Flannel", 0 },
	{ "ts-*", "Tailscale", 0 },
	{ "incus*", "Incus", 0 },
	{ "lxd*", "LXD", 0 },
	{ "MINIUPNPD*", "miniupnpd", 0 },
	{ "f2b-*", "fail2ban", 1 },
	{ "fail2ban-*", "fail2ban", 1 },
	{ "sshguard", "sshguard", 1 },
	{ "CROWDSEC*", "CrowdSec", 1 },
	{ "crowdsec*", "CrowdSec", 1 }
};

static const keeper_t *keeper_of(const char *chain)
{
	size_t at;

	for (at = 0; chain && at < sizeof(keepers) / sizeof(keepers[0]); at++) {
		if (fnmatch(keepers[at].pattern, chain, 0) == 0) {
			return &keepers[at];
		}
	}
	return NULL;
}

const char *ncfg_firewall_keeper(const char *chain)
{
	const keeper_t *keeper = keeper_of(chain);

	return keeper ? keeper->who : NULL;
}

static void rule_clear(rule_t *rule)
{
	free(rule->line);
	free(rule->why);
	ncfg_buf_free(&rule->keys);
	memset(rule, 0, sizeof(*rule));
}

static void save_free(save_t *save)
{
	size_t at;
	size_t each;

	for (at = 0; at < save->count; at++) {
		for (each = 0; each < save->chains[at].count; each++) {
			rule_clear(&save->chains[at].rules[each]);
		}
		free(save->chains[at].rules);
	}
	free(save->chains);
	memset(save, 0, sizeof(*save));
}

static chain_t *chain_in(save_t *save, const char *table, const char *name)
{
	size_t at;

	for (at = 0; at < save->count; at++) {
		if (strcmp(save->chains[at].table, table) == 0 &&
		    strcmp(save->chains[at].name, name) == 0) {
			return &save->chains[at];
		}
	}
	return NULL;
}

chain_t *ncfg_import_chain_add(save_t *save, const char *table, const char *name, int policy)
{
	chain_t *chain = chain_in(save, table, name);

	if (chain) {
		chain->policy = policy;
		return chain;
	}
	if (save->count == save->room) {
		const size_t room = save->room ? save->room * 2u : 16u;
		chain_t     *grown = realloc(save->chains, room * sizeof(*grown));

		if (!grown) {
			return NULL;
		}
		save->chains = grown;
		save->room = room;
	}
	chain = &save->chains[save->count++];
	memset(chain, 0, sizeof(*chain));
	(void)snprintf(chain->table, sizeof(chain->table), "%s", table);
	(void)snprintf(chain->name, sizeof(chain->name), "%s", name);
	chain->policy = policy;
	return chain;
}

rule_t *ncfg_import_rule_add(chain_t *chain)
{
	if (chain->count == chain->room) {
		const size_t room = chain->room ? chain->room * 2u : 16u;
		rule_t      *grown = realloc(chain->rules, room * sizeof(*grown));

		if (!grown) {
			return NULL;
		}
		chain->rules = grown;
		chain->room = room;
	}
	memset(&chain->rules[chain->count], 0, sizeof(*chain->rules));
	ncfg_buf_init(&chain->rules[chain->count].keys, 0);
	return &chain->rules[chain->count++];
}

/* A save line's words: blank-separated, `"` quoting with `\` inside it, as
 * iptables-save writes and iptables-restore reads. In place. -1 for too many. */
static int split(char *text, char **words)
{
	int   count = 0;
	char *from = text;

	while (*from) {
		char *to;

		while (*from == ' ' || *from == '\t') {
			from++;
		}
		if (!*from) {
			break;
		}
		if (count == WORDS_MAX) {
			return -1;
		}
		words[count++] = to = from;
		if (*from == '"') {
			from++;
			while (*from && *from != '"') {
				if (*from == '\\' && from[1]) {
					from++;
				}
				*to++ = *from++;
			}
			if (*from) {
				from++;
			}
		} else {
			while (*from && *from != ' ' && *from != '\t') {
				*to++ = *from++;
			}
		}
		if (*from) {
			from++;
		}
		*to = '\0';
	}
	return count;
}


/* The first reason stands: it is the match that could not be said, and what
 * follows from it is not news. */
void ncfg_import_why(rule_t *rule, const char *format, ...)
{
	char    text[256];
	va_list args;

	if (rule->why) {
		return;
	}
	va_start(args, format);
	(void)vsnprintf(text, sizeof(text), format, args);
	va_end(args);
	rule->why = strdup(text);
}

/* Text for inside the language's quotes: what could end them, or is not
 * plain, becomes a dash. */
void ncfg_import_plain(const char *text, char *out, size_t out_size)
{
	size_t at = 0;

	for (; *text && at + 1u < out_size; text++) {
		const unsigned char c = (unsigned char)*text;

		out[at++] = c < 0x20u || c > 0x7eu || c == '"' || c == '\\' || c == '$' || c == '@'
		    ? '-' : (char)c;
	}
	while (at && out[at - 1u] == ' ') {
		at--;
	}
	out[at] = '\0';
}

static void key(rule_t *rule, const char *name, const char *value)
{
	char text[512];

	ncfg_import_plain(value, text, sizeof(text));
	ncfg_buf_addf(&rule->keys, "%s = \"%s\"\n", name, text);
	rule->matches = 1;
}

void ncfg_import_hint(rule_t *rule, const char *format, ...)
{
	va_list args;

	if (rule->hint[0]) {
		return;
	}
	va_start(args, format);
	(void)vsnprintf(rule->hint, sizeof(rule->hint), format, args);
	va_end(args);
}

static const struct {
	long        port;
	const char *word;
} services[] = { { 22, "ssh" }, { 25, "smtp" }, { 53, "dns" }, { 67, "dhcp" }, { 80, "http" },
	{ 123, "ntp" }, { 443, "https" }, { 445, "smb" }, { 546, "dhcpv6" }, { 631, "printing" },
	{ 2049, "nfs" }, { 5353, "mdns" }, { 48090, "netcfgd" } };

/* iptables' `a:b` as `a-b`, an end left out being the first port or the last.
 * 0 where it is not a port or a range of them. */
static int port_word(const char *text, char *out, size_t out_size)
{
	const char   *colon = strchr(text, ':');
	char         *end;
	unsigned long low = 1;
	unsigned long high = 65535;

	if (text[0] && text[0] != ':') {
		low = strtoul(text, &end, 10);
		if (end == text || (*end && end != colon)) {
			return 0;
		}
	}
	if (!colon) {
		high = low;
	} else if (colon[1]) {
		high = strtoul(colon + 1, &end, 10);
		if (*end) {
			return 0;
		}
	}
	if (low > high || high > 65535ul) {
		return 0;
	}
	(void)(low == high ? snprintf(out, out_size, "%lu", low)
	                   : snprintf(out, out_size, "%lu-%lu", low, high));
	return 1;
}

void ncfg_import_port_hint(rule_t *rule, const char *word)
{
	size_t at;

	for (at = 0; at < sizeof(services) / sizeof(services[0]); at++) {
		if (services[at].port == strtol(word, NULL, 10) && !strchr(word, '-')) {
			ncfg_import_hint(rule, "%s", services[at].word);
		}
	}
	ncfg_import_hint(rule, "%s %s", rule->protocol[0] ? rule->protocol : "port", word);
}

static void ports(rule_t *rule, const char *name, char *list, int names_it)
{
	ncfg_buf_t value;
	char      *one = list;
	int        many = strchr(list, ',') != NULL;

	ncfg_buf_init(&value, 0);
	while (one && *one) {
		char  word[32];
		char *comma = strchr(one, ',');

		if (comma) {
			*comma = '\0';
		}
		if (!port_word(one, word, sizeof(word))) {
			ncfg_import_why(rule, "`%s` is not a port netcfgd reads", one);
			break;
		}
		ncfg_buf_addf(&value, !strchr(word, '-') ? "%s%s" : "%s\"%s\"",
		    value.length ? ", " : "", word);
		if (names_it) {
			ncfg_import_port_hint(rule, word);
		}
		if (names_it && !many) {
			(void)snprintf(rule->port, sizeof(rule->port), "%s", word);
		}
		one = comma ? comma + 1 : NULL;
	}
	ncfg_buf_addf(&rule->keys, many ? "%s = [%s]\n" : "%s = %s\n", name, ncfg_buf_text(&value));
	ncfg_buf_free(&value);
	rule->matches = 1;
}

/* "COUNT/DURATION", the duration in the largest unit that holds it. */
static void per(long count, long seconds, char *out, size_t out_size)
{
	char duration[32];

	ncfg_firewall_duration_text(seconds, duration, sizeof(duration));
	(void)snprintf(out, out_size, "%ld/%s", count, duration);
}

/* `N/unit` with a burst, as "COUNT/DURATION", the count also the burst, which
 * is how `limit` and `over` are written. */
int ncfg_import_rate(const char *text, long burst, char *out, size_t out_size)
{
	char *slash;
	long  count = strtol(text, &slash, 10);
	long  unit;

	if (slash == text || *slash != '/' || count <= 0) {
		return 0;
	}
	switch (slash[1]) {
	case 's': unit = 1; break;
	case 'm': unit = 60; break;
	case 'h': unit = 3600; break;
	case 'd': unit = 86400; break;
	default: return 0;
	}
	if (burst <= 0) {
		burst = 5;
	}
	/* BURST in the time it takes to earn it: the same rate, said once. Where
	 * that is no whole number of seconds the rate is kept and the burst is
	 * the rate's own. */
	if (burst * unit % count == 0 && burst * unit / count <= 604800) {
		unit = burst * unit / count;
		count = burst;
	}
	per(count, unit, out, out_size);
	return 1;
}

/* A `-s` or `-d`, whose key is an address's. */
static void address(rule_t *rule, const char *name, int not, const char *value, int family)
{
	const char *slash = strchr(value, '/');
	char        text[64];

	/* `/32` and `/128` say nothing a bare address does not. */
	if (slash && strcmp(slash, family == 4 ? "/32" : "/128") == 0) {
		(void)snprintf(text, sizeof(text), "%.*s", (int)(slash - value), value);
	} else {
		(void)snprintf(text, sizeof(text), "%s", value);
	}
	ncfg_buf_addf(&rule->keys, "%s%s = [\"%s\"]\n", not ? "not_" : "", name, text);
	rule->matches = 1;
	if (!not) {
		rule->addressed = 1;
		(void)snprintf(name[0] == 'f' ? rule->source : rule->destination,
		    sizeof(rule->source), "%s", text);
	}
}

static void device(rule_t *rule, const char *name, int not, const char *value)
{
	char text[32];

	ncfg_import_plain(value, text, sizeof(text));
	if (text[0] && text[strlen(text) - 1u] == '+') {
		if (strlen(text) == 1u) {
			return; /* any interface */
		}
		text[strlen(text) - 1u] = '*';
	}
	if (not) {
		ncfg_buf_addf(&rule->keys, "not_%s = [\"%s\"]\n", name, text);
	} else {
		ncfg_buf_addf(&rule->keys, "%s = \"%s\"\n", name, text);
	}
	rule->matches = 1;
	if (!not) {
		ncfg_import_hint(rule, "%s", strcmp(text, "lo") == 0 ? "loopback" : text);
	}
}

static void states(rule_t *rule, int not, char *list)
{
	static const char *const all[] = { "NEW", "ESTABLISHED", "RELATED", "INVALID" };
	int                      has[4] = { 0, 0, 0, 0 };
	ncfg_buf_t               value;
	char                    *one;
	char                    *rest = NULL;
	size_t                   at;

	if (strcmp(list, "DNAT") == 0 && !not) {
		ncfg_buf_addf(&rule->keys, "translated = true\n");
		rule->matches = 1;
		return;
	}
	for (one = strtok_r(list, ",", &rest); one; one = strtok_r(NULL, ",", &rest)) {
		for (at = 0; at < 4u && strcmp(one, all[at]) != 0; at++) {
		}
		if (at == 4u) {
			ncfg_import_why(rule, "netcfgd has no word for the connection state `%s`", one);
			return;
		}
		has[at] = 1;
	}
	ncfg_buf_init(&value, 0);
	for (at = 0; at < 4u; at++) {
		if (has[at] != not) {
			char   word[16];
			size_t c;

			for (c = 0; all[at][c]; c++) {
				word[c] = (char)tolower((unsigned char)all[at][c]);
			}
			word[c] = '\0';
			ncfg_buf_addf(&value, "%s\"%s\"", value.length ? ", " : "", word);
		}
	}
	ncfg_buf_addf(&rule->keys, "state = [%s]\n", ncfg_buf_text(&value));
	ncfg_buf_free(&value);
	rule->matches = 1;
	if (has[1] && !not) {
		ncfg_import_hint(rule, "established");
	} else if (has[3] && !not) {
		ncfg_import_hint(rule, "invalid");
	}
}

static void flag_words(ncfg_buf_t *out, const char *list, const char *except)
{
	static const char *const words[] = { "FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR" };
	size_t                   at;

	for (at = 0; at < 8u; at++) {
		const int in = strstr(list, words[at]) != NULL || (strcmp(list, "ALL") == 0 && at < 6u);
		const int out_of = except && (strstr(except, words[at]) != NULL ||
		    (strcmp(except, "ALL") == 0 && at < 6u));

		if (in && !out_of) {
			ncfg_buf_addf(out, "%s\"%c%c%c\"", out->length ? ", " : "",
			    tolower((unsigned char)words[at][0]), tolower((unsigned char)words[at][1]),
			    tolower((unsigned char)words[at][2]));
		}
	}
}

static void tcp_flags(rule_t *rule, const char *mask, const char *set)
{
	ncfg_buf_t on;
	ncfg_buf_t off;

	ncfg_buf_init(&on, 0);
	ncfg_buf_init(&off, 0);
	flag_words(&on, set, NULL);
	flag_words(&off, mask, set);
	if (on.length) {
		ncfg_buf_addf(&rule->keys, "tcp_flags = [%s]\n", ncfg_buf_text(&on));
	}
	if (off.length) {
		ncfg_buf_addf(&rule->keys, "not_tcp_flags = [%s]\n", ncfg_buf_text(&off));
	}
	ncfg_buf_free(&on);
	ncfg_buf_free(&off);
	rule->matches = 1;
}

static int is_bare_option(const char *word)
{
	static const char *const bare[] = { "--set", "--update", "--rcheck", "--rsource",
		"--connlimit-saddr", "--save-mark", "--restore-mark", "--clamp-mss-to-pmtu",
		"--notrack", "--invert", "--rdest", "--remove", "--rttl", "--random", "--random-fully",
		"--persistent", "--log-uid", "--log-ip-options", "--log-tcp-options",
		"--log-tcp-sequence", "--syn", "--validmark", "--loose", "--physdev-is-bridged",
		"--physdev-is-in", "--physdev-is-out", "--connlimit-daddr", "--kerneltz", "-f",
		"--next", "--strict", "--reap", "--transparent", "--nowildcard", "--socket-exists",
		"--contiguous" };
	size_t                   at;

	for (at = 0; at < sizeof(bare) / sizeof(bare[0]); at++) {
		if (strcmp(word, bare[at]) == 0) {
			return 1;
		}
	}
	return 0;
}

static void reject_with(rule_t *rule, const char *with)
{
	if (strstr(with, "port-unreach")) {
		return;
	}
	if (strcmp(with, "tcp-reset") == 0) {
		ncfg_buf_addf(&rule->keys, "reset = true\n");
	} else if (strstr(with, "prohib")) {
		ncfg_buf_addf(&rule->keys, "reject_with = \"admin-prohibited\"\n");
	} else if (strstr(with, "host-unreach") || strstr(with, "addr-unreach")) {
		ncfg_buf_addf(&rule->keys, "reject_with = \"host-unreachable\"\n");
	} else if (strstr(with, "net-unreach") || strstr(with, "no-route")) {
		ncfg_buf_addf(&rule->keys, "reject_with = \"no-route\"\n");
	} else {
		ncfg_import_why(rule, "netcfgd cannot reject with `%s`", with);
	}
}

/* One `-A CHAIN ...`, its words after the chain. */
static void read_rule(rule_t *rule, const char *table, const char *chain, int family, char **words,
    int count)
{
	const int output = strcmp(chain, "OUTPUT") == 0;
	char      module[32] = "";
	char      limit[64] = "";
	char      above[64] = "";
	long      burst = 0;
	long      connections = 0;
	int       at;
	int       not = 0;

	for (at = 0; at < count; at++) {
		const char *word = words[at];
		char       *value = at + 1 < count ? words[at + 1] : NULL;
		const int   inverted = not;

		not = 0;
		if (strcmp(word, "!") == 0) {
			not = 1;
			continue;
		}
		if (strcmp(word, "--tcp-flags") == 0 && at + 2 < count) {
			if (inverted) {
				ncfg_import_why(rule, "netcfgd cannot say `! --tcp-flags`");
			} else {
				tcp_flags(rule, words[at + 1], words[at + 2]);
			}
			at += 2;
			continue;
		}
		if (is_bare_option(word)) {
			value = NULL;
		} else if (!value) {
			ncfg_import_why(rule, "it ends at `%s`", word);
			break;
		} else {
			at++;
		}
		if (strcmp(word, "-m") == 0) {
			(void)snprintf(module, sizeof(module), "%s", value);
		} else if (strcmp(word, "-p") == 0) {
			if (strcmp(value, "all") == 0) {
				continue;
			}
			(void)snprintf(rule->protocol, sizeof(rule->protocol), "%s",
			    strcmp(value, "ipv6-icmp") == 0 ? "icmpv6" : value);
			if (strncmp(rule->protocol, "icmp", 4u) == 0 && !inverted) {
				rule->icmp = 1;
			}
			if (isdigit((unsigned char)rule->protocol[0])) {
				ncfg_buf_addf(&rule->keys, inverted ? "not_protocol = [%s]\n" : "protocol = %s\n",
				    rule->protocol);
			} else if (ncfg_firewall_protocol_from_word(rule->protocol) < 0) {
				ncfg_import_why(rule, "netcfgd has no protocol called `%s`", rule->protocol);
			} else {
				ncfg_buf_addf(&rule->keys,
				    inverted ? "not_protocol = [\"%s\"]\n" : "protocol = \"%s\"\n",
				    rule->protocol);
			}
			rule->matches = 1;
		} else if (strcmp(word, "-s") == 0 || strcmp(word, "-d") == 0) {
			address(rule, word[1] == 's' ? "from" : "to", inverted, value, family);
		} else if (strcmp(word, "-i") == 0) {
			device(rule, "interface", inverted, value);
			(void)snprintf(rule->in, sizeof(rule->in), "%s", inverted ? "" : value);
		} else if (strcmp(word, "-o") == 0) {
			device(rule, output ? "interface" : "out_interface", inverted, value);
			(void)snprintf(rule->out, sizeof(rule->out), "%s", inverted ? "" : value);
		} else if (strcmp(word, "--dport") == 0 || strcmp(word, "--dports") == 0) {
			ports(rule, inverted ? "not_port" : "port", value, !inverted);
		} else if (strcmp(word, "--sport") == 0 || strcmp(word, "--sports") == 0) {
			ports(rule, inverted ? "not_source_port" : "source_port", value, 0);
		} else if (strcmp(word, "--state") == 0 || strcmp(word, "--ctstate") == 0) {
			states(rule, inverted, value);
		} else if (strcmp(word, "--comment") == 0) {
			ncfg_import_plain(value, rule->name, sizeof(rule->name));
		} else if (strcmp(word, "--icmp-type") == 0 || strcmp(word, "--icmpv6-type") == 0) {
			if (strchr(value, '/')) {
				ncfg_import_why(rule, "netcfgd matches an ICMP type and not its code, `%s`", value);
			} else if (strcmp(value, "any") != 0 && strcmp(value, "255") != 0) {
				ncfg_buf_addf(&rule->keys, isdigit((unsigned char)value[0]) ? "%sicmp_type = [%s]\n"
				    : "%sicmp_type = [\"%s\"]\n", inverted ? "not_" : "", value);
				if (strcmp(value, family == 4 ? "8" : "128") == 0) {
					ncfg_import_hint(rule, "ping");
				}
			}
			ncfg_import_hint(rule, "%s", rule->protocol);
		} else if (strcmp(word, "--limit") == 0) {
			(void)snprintf(limit, sizeof(limit), "%s", value);
		} else if (strcmp(word, "--limit-burst") == 0 ||
		           strcmp(word, "--hashlimit-burst") == 0) {
			burst = strtol(value, NULL, 10);
		} else if (strcmp(word, "--hashlimit-above") == 0 && !inverted) {
			(void)snprintf(above, sizeof(above), "%s", value);
		} else if (strcmp(word, "--hashlimit-mode") == 0 && strcmp(value, "srcip") == 0) {
			;
		} else if (strcmp(word, "--hashlimit-name") == 0 ||
		           strcmp(word, "--hashlimit-htable-expire") == 0 ||
		           strcmp(word, "--hashlimit-htable-gcinterval") == 0 ||
		           strcmp(word, "--hashlimit-htable-max") == 0 ||
		           strcmp(word, "--hashlimit-htable-size") == 0) {
			; /* its bookkeeping, and netcfgd's meter has its own */
		} else if (strcmp(word, "--src-range") == 0 || strcmp(word, "--dst-range") == 0) {
			address(rule, word[2] == 's' ? "from" : "to", inverted, value, family);
		} else if (strcmp(word, "--dst-type") == 0 && !inverted) {
			char   kind[32];
			size_t c;

			ncfg_import_plain(value, kind, sizeof(kind));
			for (c = 0; kind[c]; c++) {
				kind[c] = (char)tolower((unsigned char)kind[c]);
			}
			if (ncfg_firewall_to_type_code(kind) < 0) {
				ncfg_import_why(rule, "netcfgd knows an address as local, broadcast or multicast, and "
				    "not as `%s`", value);
			} else {
				key(rule, "to_type", kind);
				ncfg_import_hint(rule, "%s", kind);
			}
		} else if ((strcmp(word, "--hl-eq") == 0 && rule->icmp && family == 6 && !inverted) ||
		           (strcmp(word, "--rt-type") == 0 && strcmp(value, "0") == 0)) {
			rule->kernel = word[2] == 'h' ? KERNEL_HOPS : KERNEL_ROUTING;
		} else if (strcmp(word, "--mac-source") == 0) {
			char   text[32];
			size_t c;

			ncfg_import_plain(value, text, sizeof(text));
			for (c = 0; text[c]; c++) {
				text[c] = (char)tolower((unsigned char)text[c]);
			}
			ncfg_buf_addf(&rule->keys, "%smac = [\"%s\"]\n", inverted ? "not_" : "", text);
			rule->matches = 1;
		} else if (strcmp(word, "--uid-owner") == 0 || strcmp(word, "--gid-owner") == 0) {
			const char *name = word[2] == 'u' ? "user" : "group";

			if (strchr(value, '-') && isdigit((unsigned char)value[0])) {
				ncfg_import_why(rule, "netcfgd matches one %s and not a range of them", name);
			} else if (inverted) {
				ncfg_buf_addf(&rule->keys, "not_%s = [\"%s\"]\n", name, value);
			} else {
				ncfg_buf_addf(&rule->keys, "%s = \"%s\"\n", name, value);
			}
			rule->matches = 1;
		} else if (strcmp(word, "--mark") == 0 && !inverted) {
			char normal[32];

			if (ncfg_firewall_mark_normal(value, normal, sizeof(normal))) {
				key(rule, strcmp(module, "connmark") == 0 ? "ct_mark" : "mark", normal);
			} else {
				ncfg_import_why(rule, "netcfgd does not read the mark `%s`", value);
			}
		} else if (strcmp(word, "--dscp") == 0 && !inverted) {
			ncfg_buf_addf(&rule->keys, "dscp = %ld\n", strtol(value, NULL, 0));
			rule->matches = 1;
		} else if (strcmp(word, "--connlimit-above") == 0 && !inverted) {
			connections = strtol(value, NULL, 10);
		} else if (strcmp(word, "--connlimit-mask") == 0) {
			if (strtol(value, NULL, 10) != (family == 4 ? 32 : 128)) {
				ncfg_import_why(rule, "netcfgd counts connections per address and not per network");
			}
		} else if (strcmp(word, "--connlimit-saddr") == 0 || strcmp(word, "--rsource") == 0) {
			;
		} else if (strcmp(word, "--set") == 0 && strcmp(module, "recent") == 0) {
			rule->recent = RECENT_SET;
		} else if (strcmp(word, "--update") == 0 || strcmp(word, "--rcheck") == 0) {
			rule->recent = RECENT_TEST;
			if (inverted) {
				ncfg_import_why(rule, "netcfgd cannot say `! %s`", word);
			}
		} else if (strcmp(word, "--seconds") == 0) {
			rule->seconds = strtol(value, NULL, 10);
		} else if (strcmp(word, "--hitcount") == 0) {
			rule->hits = strtol(value, NULL, 10);
		} else if (strcmp(word, "--name") == 0 && strcmp(module, "recent") == 0) {
			(void)snprintf(rule->recent_name, sizeof(rule->recent_name), "%s", value);
		} else if (strcmp(word, "--mask") == 0 && strcmp(module, "recent") == 0) {
			if (strcmp(value, "255.255.255.255") != 0 &&
			    strcmp(value, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") != 0) {
				ncfg_import_why(rule, "netcfgd counts per address and not per network");
			}
		} else if (strcmp(word, "--invert") == 0 && strcmp(module, "rpfilter") == 0) {
			ncfg_buf_addf(&rule->keys, "spoofed = true\n");
			rule->matches = 1;
			ncfg_import_hint(rule, "spoofed");
		} else if (strcmp(word, "-j") == 0 || strcmp(word, "-g") == 0) {
			if (strcmp(value, "ACCEPT") == 0) {
				rule->target = TARGET_VERDICT;
				rule->verb = "accept";
			} else if (strcmp(value, "DROP") == 0) {
				rule->target = TARGET_VERDICT;
				rule->verb = "drop";
			} else if (strcmp(value, "REJECT") == 0) {
				rule->target = TARGET_VERDICT;
				rule->verb = "reject";
			} else if (strcmp(value, "RETURN") == 0) {
				rule->target = TARGET_RETURN;
			} else if (strcmp(value, "LOG") == 0) {
				rule->target = TARGET_LOG;
				rule->verb = "continue";
				ncfg_buf_addf(&rule->keys, "log = true\n");
			} else if (strcmp(value, "MASQUERADE") == 0 || strcmp(value, "SNAT") == 0 ||
			           strcmp(value, "DNAT") == 0 || strcmp(value, "REDIRECT") == 0) {
				rule->target = TARGET_NAT;
				rule->redirect = value[0] == 'R';
				rule->verb = value[0] == 'M' || value[0] == 'S' ? "out" : "in";
			} else if (strcmp(value, "TCPMSS") == 0) {
				rule->target = TARGET_CLAMP;
			} else if (strcmp(value, "MARK") == 0 || strcmp(value, "CONNMARK") == 0 ||
			           strcmp(value, "DSCP") == 0 || strcmp(value, "CT") == 0 ||
			           strcmp(value, "NOTRACK") == 0) {
				rule->target = TARGET_SET;
				rule->verb = "continue";
				(void)snprintf(module, sizeof(module), "%s", value);
				if (value[0] == 'N') {
					ncfg_buf_addf(&rule->keys, "notrack = true\n");
				}
			} else if (value[0] && (isupper((unsigned char)value[0]) == 0 ||
			           strlen(value) < 64u)) {
				rule->target = TARGET_JUMP;
				rule->verb = word[1] == 'g' ? "goto" : "jump";
				(void)snprintf(rule->jump, sizeof(rule->jump), "%s", value);
			}
		} else if (strcmp(word, "--reject-with") == 0) {
			reject_with(rule, value);
		} else if (strcmp(word, "--log-prefix") == 0) {
			char text[NAME_MAX_ + 1];

			ncfg_import_plain(value, text, sizeof(text));
			if (!rule->name[0]) {
				while (text[0] && strchr(" :[]", text[strlen(text) - 1u])) {
					text[strlen(text) - 1u] = '\0';
				}
				(void)snprintf(rule->name, sizeof(rule->name), "%s", text);
			}
		} else if (strncmp(word, "--log-", 6u) == 0) {
			;
		} else if (strcmp(word, "--to-source") == 0 || strcmp(word, "--to-destination") == 0 ||
		           (strcmp(word, "--to-ports") == 0 && rule->target == TARGET_NAT &&
		               rule->redirect)) {
			(void)snprintf(rule->translate, sizeof(rule->translate), "%s", value);
		} else if (strcmp(word, "--clamp-mss-to-pmtu") == 0) {
			rule->redirect = 1;
		} else if (strcmp(word, "--set-xmark") == 0 &&
		           (strcmp(module, "MARK") == 0 || strcmp(module, "CONNMARK") == 0)) {
			char  normal[32];
			char *whole = strstr(value, "/0xffffffff");

			if (whole) {
				*whole = '\0';
			}
			if (ncfg_firewall_mark_normal(value, normal, sizeof(normal))) {
				ncfg_buf_addf(&rule->keys, "%s = \"%s\"\n",
				    module[0] == 'M' ? "set_mark" : "set_ct_mark", normal);
			} else {
				ncfg_import_why(rule, "netcfgd cannot set the mark `%s`", value);
			}
		} else if (strcmp(word, "--save-mark") == 0 || strcmp(word, "--restore-mark") == 0) {
			ncfg_buf_addf(&rule->keys, "%s = true\n", word[2] == 's' ? "save_mark" : "restore_mark");
		} else if ((strcmp(word, "--nfmask") == 0 || strcmp(word, "--ctmask") == 0) &&
		           strcmp(value, "0xffffffff") == 0) {
			;
		} else if (strcmp(word, "--set-dscp") == 0) {
			ncfg_buf_addf(&rule->keys, "set_dscp = %ld\n", strtol(value, NULL, 0));
		} else if (strcmp(word, "--notrack") == 0) {
			ncfg_buf_addf(&rule->keys, "notrack = true\n");
		} else {
			ncfg_import_why(rule, "netcfgd has no word for `%s%s%s%s`", inverted ? "! " : "", word,
			    value ? " " : "", value ? value : "");
		}
	}
	if (limit[0]) {
		char text[64];

		if (ncfg_import_rate(limit, burst, text, sizeof(text))) {
			key(rule, "limit", text);
		} else {
			ncfg_import_why(rule, "netcfgd does not read the rate `%s`", limit);
		}
	}
	if (above[0]) {
		char text[64];

		if (ncfg_import_rate(above, burst, text, sizeof(text))) {
			key(rule, "over", text);
		} else {
			ncfg_import_why(rule, "netcfgd does not read the rate `%s`", above);
		}
	}
	if (connections > 0) {
		ncfg_buf_addf(&rule->keys, "connections_over = %ld\n", connections);
		rule->matches = 1;
	}
	/* A rule against IPv6's type 0 routing header: Linux has not acted on one
	 * since 2007, so it dropped what nobody would have followed. */
	if (rule->kernel == KERNEL_ROUTING && !rule->why) {
		if (rule->verb && strcmp(rule->verb, "accept") != 0) {
			rule->gone = 1;
		} else {
			ncfg_import_why(rule, "netcfgd has no word for a routing header");
		}
	}
	if (rule->target == TARGET_NONE && rule->recent == RECENT_NONE && !rule->why) {
		/* It counts packets and decides nothing -- which is known only of a
		 * rule every word of which was read. */
		rule->gone = 1;
	}
	(void)table;
}

static int read_save(const char *text, int family, save_t *save, char *err, size_t err_size)
{
	char *copy;
	char *line;
	char *rest = NULL;
	char  table[16] = "";

	save->family = family;
	if (!text) {
		return 1;
	}
	copy = strdup(text);
	if (!copy) {
		ncfg_error_set(err, err_size, "out of memory reading the firewall");
		return 0;
	}
	for (line = strtok_r(copy, "\n", &rest); line; line = strtok_r(NULL, "\n", &rest)) {
		char *words[WORDS_MAX];
		int   count;

		if (line[0] == '*') {
			(void)snprintf(table, sizeof(table), "%s", line + 1);
		} else if (line[0] == ':' && table[0]) {
			char name[64] = "";
			char policy[16] = "";

			if (sscanf(line + 1, "%63s %15s", name, policy) < 2 ||
			    !ncfg_import_chain_add(save, table, name, policy[0] == '-' ? -1
			        : strcmp(policy, "DROP") == 0)) {
				ncfg_error_set(err, err_size, "the chain line `%.80s` was not read", line);
				free(copy);
				return 0;
			}
		} else if (strncmp(line, "-A ", 3u) == 0 && table[0]) {
			char    *kept = strdup(line);
			chain_t *chain;
			rule_t  *rule;

			count = split(line, words);
			chain = kept && count >= 2 ? chain_in(save, table, words[1]) : NULL;
			if (!chain || !(rule = ncfg_import_rule_add(chain))) {
				ncfg_error_set(err, err_size, "the rule `%.80s` was not read%s", kept ? kept : "",
				    count < 0 ? ": it has too many words" : "");
				free(kept);
				free(copy);
				return 0;
			}
			rule->line = kept;
			rule->family = family;
			read_rule(rule, table, words[1], family, words + 2, count - 2);
		}
		/* A comment, COMMIT, or a `[packets:bytes]` line nobody asked for. */
	}
	free(copy);
	return 1;
}

/* ------------------------------------------------------------------------ *
 * What is said about it
 * ------------------------------------------------------------------------ */

void ncfg_import_note(import_t *import, const char *format, ...)
{
	ncfg_firewall_import_t *out = import->out;
	char                    text[512];
	va_list                 args;
	char                  **grown;
	size_t                  at;

	va_start(args, format);
	(void)vsnprintf(text, sizeof(text), format, args);
	va_end(args);
	for (at = 0; at < out->note_count; at++) {
		if (strcmp(out->notes[at], text) == 0) {
			return;
		}
	}
	grown = realloc(out->notes, (out->note_count + 1u) * sizeof(*grown));
	if (!grown || !(out->notes = grown, out->notes[out->note_count] = strdup(text))) {
		import->oom = 1;
		return;
	}
	out->note_count++;
}

void ncfg_import_leave(import_t *import, const char *line, const char *reason)
{
	ncfg_firewall_import_t *out = import->out;
	ncfg_import_left_t     *grown = realloc(out->left, (out->left_count + 1u) * sizeof(*grown));

	if (!grown) {
		import->oom = 1;
		return;
	}
	out->left = grown;
	grown[out->left_count].line = strdup(line);
	grown[out->left_count].why = strdup(reason);
	if (!grown[out->left_count].line || !grown[out->left_count].why) {
		free(grown[out->left_count].line);
		free(grown[out->left_count].why);
		import->oom = 1;
		return;
	}
	out->left_count++;
}

/* ------------------------------------------------------------------------ *
 * The rules, one chain at a time
 * ------------------------------------------------------------------------ */

/*
 * iptables' brute-force guard, which is two rules: one that records who asked
 * and one that refuses whoever asked too often. Here it is one, `over`.
 *
 * Recorded first, the refusing rule counts the packet it is looking at, so
 * HITS is one more than it lets through; refusing first, it does not. Either
 * is near enough to netfilter's own meter, as 10.885 says of the same guard.
 */
static void fold_recent(chain_t *chain)
{
	size_t at;
	size_t other;

	for (at = 0; at < chain->count; at++) {
		rule_t *test = &chain->rules[at];

		if (test->recent != RECENT_TEST || test->why) {
			continue;
		}
		for (other = 0; other < chain->count; other++) {
			rule_t *set = &chain->rules[other];

			if (set->recent == RECENT_SET && strcmp(set->recent_name, test->recent_name) == 0) {
				long count = test->hits - (other < at ? 1 : 0);
				char text[64];

				if (test->seconds <= 0 || count <= 0) {
					break;
				}
				if (set->target == TARGET_NONE) {
					set->gone = 1;
				}
				set->recent = RECENT_NONE;
				test->recent = RECENT_NONE;
				per(count, test->seconds, text, sizeof(text));
				ncfg_buf_addf(&test->keys, "over = \"%s\"\n", text);
				test->matches = 1;
				break;
			}
		}
		if (test->recent != RECENT_NONE) {
			ncfg_import_why(test, "netcfgd has no list of recent addresses, only a count per address over "
			    "a time");
		}
	}
	for (at = 0; at < chain->count; at++) {
		if (chain->rules[at].recent != RECENT_NONE) {
			ncfg_import_why(&chain->rules[at], "it records addresses for a rule that could not be converted");
		}
	}
}

/* What a chain of the operator's own does not have, resolved before anything
 * is written: where `RETURN` goes, and which jumps are another program's. */
static void settle(import_t *import, save_t *save, chain_t *chain)
{
	size_t at;

	for (at = 0; at < chain->count; at++) {
		if (chain->rules[at].kernel == KERNEL_HOPS && !chain->rules[at].why) {
			ncfg_import_note(import, "the hop limit some ICMPv6 rules asked for is left off: the "
			    "kernel refuses neighbour discovery from further than one hop by itself");
		} else if (chain->rules[at].kernel == KERNEL_ROUTING && !chain->rules[at].why) {
			ncfg_import_note(import, "the rules against IPv6 routing headers of type 0 are left out: "
			    "Linux has ignored such headers since 2007");
		}
	}

	fold_recent(chain);
	for (at = 0; at < chain->count; at++) {
		rule_t *rule = &chain->rules[at];

		if (rule->target == TARGET_RETURN) {
			if (chain->policy >= 0) {
				/* Back from a base chain is its policy. */
				rule->target = TARGET_VERDICT;
				rule->verb = chain->policy ? "drop" : "accept";
			} else if (at + 1u == chain->count) {
				rule->gone = 1; /* where the end of the chain goes anyway */
			} else {
				rule->target = TARGET_VERDICT;
				rule->verb = "return";
			}
		} else if (rule->target == TARGET_JUMP && !keeper_of(rule->jump)) {
			const chain_t *to = chain_in(save, chain->table, rule->jump);

			if (!to) {
				ncfg_import_why(rule, "netcfgd has nothing like the target `%s`", rule->jump);
			} else if (to->count == 0u) {
				rule->gone = 1;
			}
		} else if (rule->target == TARGET_NAT || rule->target == TARGET_CLAMP) {
			ncfg_import_why(rule, "it does not belong in a filter chain");
		}
	}
}

/* Which base chains reach each chain, so that a chain's `-o` is written as
 * what the hook it is reached from calls it. */
static void reach(save_t *save, chain_t *chain, int bit, int depth)
{
	size_t at;

	if ((chain->reach & bit) || depth > 64) {
		return;
	}
	chain->reach |= bit;
	for (at = 0; at < chain->count; at++) {
		if (chain->rules[at].target == TARGET_JUMP && !keeper_of(chain->rules[at].jump)) {
			chain_t *to = chain_in(save, chain->table, chain->rules[at].jump);

			if (to) {
				reach(save, to, bit, depth + 1);
			}
		}
	}
}

#define REACH_INPUT   1
#define REACH_FORWARD 2
#define REACH_OUTPUT  4

/* The language's name for a chain of the operator's own: letters, digits, `-`
 * and `_`, 32 at most, and none of the base chains'. */
static void chain_word(const char *name, char *out, size_t out_size)
{
	static const char *const taken[] = { "input", "forward", "output", "prerouting",
		"postrouting" };
	size_t                   at;
	size_t                   put = 0;

	for (at = 0; name[at] && put + 1u < out_size && put < 32u; at++) {
		out[put++] = isalnum((unsigned char)name[at]) || name[at] == '_' ? name[at] : '-';
	}
	out[put] = '\0';
	for (at = 0; at < sizeof(taken) / sizeof(taken[0]); at++) {
		if (strcasecmp(out, taken[at]) == 0) {
			(void)snprintf(out, out_size, "my-%s", taken[at]);
			return;
		}
	}
}

static int same_rule(const rule_t *a, const rule_t *b)
{
	return !a->why && !b->why && a->verb && b->verb && strcmp(a->verb, b->verb) == 0 &&
	    strcmp(a->jump, b->jump) == 0 && a->addressed == 0 && b->addressed == 0 &&
	    strcmp(ncfg_buf_text(&a->keys), ncfg_buf_text(&b->keys)) == 0;
}

typedef struct {
	char   names[512][NAME_MAX_ + 24];
	size_t count;
} taken_t;

static void name_rule(const rule_t *rule, taken_t *taken, char *out, size_t out_size)
{
	char   base[NAME_MAX_ + 1];
	size_t at;
	int    number = 1;
	int    again = 1;

	if (rule->name[0]) {
		(void)snprintf(base, sizeof(base), "%s", rule->name);
	} else if (rule->target == TARGET_JUMP) {
		(void)snprintf(base, sizeof(base), "%.40s", rule->hint[0] ? rule->hint : rule->jump);
	} else {
		(void)snprintf(base, sizeof(base), "%s%.36s", !rule->matches && rule->target != TARGET_LOG
		    ? "" : strcmp(rule->verb, "drop") == 0 || strcmp(rule->verb, "reject") == 0 ? "no " : rule->target == TARGET_LOG
		        ? "log " : "", rule->hint[0] ? rule->hint
		        : rule->source[0] ? rule->source : rule->destination[0] ? rule->destination
		        : rule->protocol[0] ? rule->protocol
		        : rule->matches ? "rule" : "the rest");
	}
	/* A slash is how a preset's rules are named (0341). */
	for (at = 0; base[at]; at++) {
		base[at] = base[at] == '/' ? ' ' : base[at];
	}
	(void)snprintf(out, out_size, "%s", base);
	while (again) {
		again = 0;
		for (at = 0; at < taken->count; at++) {
			if (strcmp(taken->names[at], out) == 0) {
				(void)snprintf(out, out_size, "%s %d", base, ++number);
				again = 1;
				break;
			}
		}
	}
	if (taken->count < sizeof(taken->names) / sizeof(taken->names[0])) {
		(void)snprintf(taken->names[taken->count++], sizeof(taken->names[0]), "%s", out);
	}
}

/* `reach`'s chain for an `out_interface`: only `forward` has both ends, and
 * in `output` it is simply the interface. */
static void write_keys(import_t *import, const rule_t *rule, int reached, ncfg_buf_t *out)
{
	const char *from = ncfg_buf_text(&rule->keys);

	(void)import;
	while (*from) {
		const char *end = strchr(from, '\n');
		const int   length = end ? (int)(end - from) : (int)strlen(from);
		const char *out_of = strncmp(from, "not_out_interface", 17u) == 0 ? "not_interface"
		    : strncmp(from, "out_interface", 13u) == 0 ? "interface" : NULL;

		if (out_of && reached == REACH_OUTPUT) {
			const char *equals = strchr(from, ' ');

			ncfg_buf_addf(out, "\t\t\t%s%.*s\n", out_of, length - (int)(equals - from), equals);
		} else {
			ncfg_buf_addf(out, "\t\t\t%.*s\n", length, from);
		}
		from = end ? end + 1 : from + length;
	}
}

static void write_rule(import_t *import, const rule_t *rule, int family, int reached,
    taken_t *taken, ncfg_buf_t *out)
{
	char name[NAME_MAX_ + 24];

	if (rule->gone) {
		return;
	}
	if (rule->why || !rule->verb) {
		const char *reason = rule->why ? rule->why : "netcfgd has no such rule";

		ncfg_buf_addf(out, "\t\t# NOT CONVERTED, %s:\n\t\t#   %s\n", reason, rule->line);
		ncfg_import_leave(import, rule->line, reason);
		return;
	}
	name_rule(rule, taken, name, sizeof(name));
	ncfg_buf_addf(out, "\t\t%s \"%s\" {\n", rule->verb, name);
	write_keys(import, rule, reached, out);
	if (family && !rule->addressed && !rule->icmp) {
		ncfg_buf_addf(out, "\t\t\tfrom = [\"%s\"]\n", family == 4 ? "0.0.0.0/0" : "::/0");
	}
	if (rule->target == TARGET_JUMP) {
		char word[40];

		chain_word(rule->jump, word, sizeof(word));
		ncfg_buf_addf(out, "\t\t\tchain = \"%s\"\n", word);
	}
	ncfg_buf_addf(out, "\t\t}\n");
	import->out->rules++;
}

/*
 * The accepts of a chain another program keeps, beside which this chain is
 * about to start dropping: in `input` and `output` what that program lets in
 * has to be let in here too, or its guests lose their DHCP and DNS. A copy of
 * what it holds today, and said to be one.
 */
static void write_kept_accepts(import_t *import, save_t *save, const rule_t *jump, int family,
    int reached, taken_t *taken, ncfg_buf_t *out)
{
	const chain_t *chain = chain_in(save, "filter", jump->jump);
	const keeper_t *keeper = keeper_of(jump->jump);
	size_t          at;

	if (!chain || !keeper || keeper->only_refuses) {
		return;
	}
	for (at = 0; at < chain->count; at++) {
		const rule_t *rule = &chain->rules[at];
		rule_t        copy = *rule;

		if (rule->why || rule->gone || !rule->verb || strcmp(rule->verb, "accept") != 0 ||
		    !rule->matches) {
			continue;
		}
		if (!copy.name[0]) {
			(void)snprintf(copy.name, sizeof(copy.name), "%s %.30s", keeper->who,
			    rule->hint[0] ? rule->hint : "traffic");
		}
		write_rule(import, &copy, family, reached, taken, out);
		ncfg_import_note(import, "%s keeps the chain %s and it stays; what it accepts today is copied, so "
		    "that netcfgd's own chain does not drop it", keeper->who, jump->jump);
	}
}

/* The two families' rules of one chain, in order, each written once. */
static int write_rules(import_t *import, chain_t *four, chain_t *six, int both, ncfg_buf_t *out)
{
	const size_t    a = four ? four->count : 0u;
	const size_t    b = six ? six->count : 0u;
	const int       reached = (four ? four->reach : 0) | (six ? six->reach : 0);
	unsigned short *longest = NULL;
	taken_t        *taken = calloc(1u, sizeof(*taken));
	size_t          i = 0;
	size_t          j = 0;

	if (!taken) {
		import->oom = 1;
		return 0;
	}
	/* The longest run of rules both have, so that order is kept in each. */
	if (a && b && a < 60000u && b < 60000u && (a + 1u) * (b + 1u) <= OVERLAY_MAX) {
		longest = calloc((a + 1u) * (b + 1u), sizeof(*longest));
		for (i = a; longest && i-- > 0u;) {
			for (j = b; j-- > 0u;) {
				longest[i * (b + 1u) + j] = same_rule(&four->rules[i], &six->rules[j])
				    ? (unsigned short)(longest[(i + 1u) * (b + 1u) + j + 1u] + 1u)
				    : longest[(i + 1u) * (b + 1u) + j] > longest[i * (b + 1u) + j + 1u]
				        ? longest[(i + 1u) * (b + 1u) + j] : longest[i * (b + 1u) + j + 1u];
			}
		}
	}
	i = 0;
	j = 0;
	while (i < a || j < b) {
		rule_t *rule;
		save_t *save;
		int     family;

		if (i < a && j < b && longest && same_rule(&four->rules[i], &six->rules[j])) {
			rule = &four->rules[i++];
			save = &import->four;
			j++;
			family = 0;
		} else if (i < a && (j >= b || !longest ||
		           longest[(i + 1u) * (b + 1u) + j] >= longest[i * (b + 1u) + j + 1u])) {
			rule = &four->rules[i++];
			save = &import->four;
			family = both ? 4 : 0;
		} else {
			rule = &six->rules[j++];
			save = &import->six;
			family = both ? 6 : 0;
		}
		if (rule->target == TARGET_JUMP && keeper_of(rule->jump)) {
			write_kept_accepts(import, save, rule, rule->family, reached, taken, out);
			continue;
		}
		write_rule(import, rule, family, reached, taken, out);
	}
	free(longest);
	free(taken);
	return 1;
}

/* A chain whose converted form takes the place of iptables'. */
static void replace(import_t *import, const char *table, const char *chain)
{
	ncfg_buf_addf(&import->replaces, "%s\"iptables:%s/%s\"", import->replaces.length ? ", " : "",
	    table, chain);
}

static int says_anything(const chain_t *chain)
{
	return chain && (chain->count > 0u || chain->policy > 0);
}

/* Another program's accepting chain is reached from here, so the two decide
 * together and this chain is not the operator's alone. */
static const keeper_t *shared_with(const chain_t *chain)
{
	size_t at;

	for (at = 0; chain && at < chain->count; at++) {
		const keeper_t *keeper = chain->rules[at].target == TARGET_JUMP
		    ? keeper_of(chain->rules[at].jump) : NULL;

		if (keeper && !keeper->only_refuses) {
			return keeper;
		}
	}
	return NULL;
}

/* Nothing in it stops a packet, so the other family may pass through it. */
static int only_accepts(const chain_t *chain)
{
	size_t at;

	for (at = 0; at < chain->count; at++) {
		if (!chain->rules[at].gone && (!chain->rules[at].verb ||
		        strcmp(chain->rules[at].verb, "accept") != 0)) {
			return 0;
		}
	}
	return 1;
}

static int write_base(import_t *import, const char *name, const char *word, ncfg_buf_t *out)
{
	chain_t    *four = chain_in(&import->four, "filter", name);
	chain_t    *six = chain_in(&import->six, "filter", name);
	const int   drop4 = four && four->policy > 0;
	const int   drop6 = six && six->policy > 0;
	const int   rules4 = four && four->count > 0u;
	const int   rules6 = six && six->count > 0u;
	const char *verb[2] = { "accept", "drop" };
	int         policy = drop4;
	int         last = 0;

	if (strcmp(name, "FORWARD") == 0) {
		const keeper_t *keeper = shared_with(four) ? shared_with(four) : shared_with(six);

		if (keeper) {
			/* A container's traffic is accepted in that program's chain and
			 * would be dropped in ours, so forwarding stays where it is. */
			ncfg_import_note(import, "forwarding stays with iptables, because %s decides it there: the "
			    "FORWARD rules are left as they are and can still be changed with iptables",
			    keeper->who);
			ncfg_buf_addf(out, "\tforward { policy = \"accept\" }\n");
			return 1;
		}
	}
	if (!says_anything(four) && !says_anything(six)) {
		ncfg_buf_addf(out, "\t%s { policy = \"accept\" }\n", word);
		return 1;
	}
	replace(import, "filter", name);
	/*
	 * One family with no rule of its own gets its policy first and in one
	 * rule, and the other's rules then need not each say whose they are.
	 */
	if (rules4 && rules6 && drop4 != drop6) {
		last = drop6 ? 2 : 1;
		policy = drop4;
	} else if (!rules4 && rules6) {
		policy = drop6;
	}
	ncfg_buf_addf(out, "\t%s {\n\t\tpolicy = \"%s\"\n", word, verb[policy]);
	if (rules4 && !rules6 && !import->both && (drop4 || drop6 || !only_accepts(four))) {
		ncfg_buf_addf(out, "\t\t%s \"all of IPv6\" {\n\t\t\tfrom = [\"::/0\"]\n\t\t}\n", verb[drop6]);
		if (!drop6 && strcmp(name, "INPUT") == 0) {
			ncfg_import_note(import, "IPv6 is not filtered on this machine today and this keeps it so, by the "
			    "rule `all of IPv6`: without it the other rules cover IPv6 too, which also needs "
			    "an `accept` of `icmpv6`");
		}
	} else if (!rules4 && rules6 && (drop4 || drop6 || !only_accepts(six))) {
		ncfg_buf_addf(out, "\t\t%s \"all of IPv4\" {\n\t\t\tfrom = [\"0.0.0.0/0\"]\n\t\t}\n",
		    verb[drop4]);
	}
	if (!write_rules(import, four, six, rules4 && rules6, out)) {
		return 0;
	}
	if (last) {
		ncfg_buf_addf(out, "\t\t%s \"the rest of IPv6\" {\n\t\t\tfrom = [\"::/0\"]\n\t\t}\n",
		    verb[last - 1]);
	}
	ncfg_buf_addf(out, "\t}\n");
	return 1;
}

/* The operator's own filter chains that a converted base chain reaches. */
static int write_own(import_t *import, ncfg_buf_t *out)
{
	int pass;

	for (pass = 0; pass < 2; pass++) {
		save_t *save = pass ? &import->six : &import->four;
		size_t  at;

		for (at = 0; at < save->count; at++) {
			chain_t *chain = &save->chains[at];
			chain_t *other = chain_in(pass ? &import->four : &import->six, "filter", chain->name);
			char     word[40];

			if (strcmp(chain->table, "filter") != 0 || chain->policy >= 0 ||
			    keeper_of(chain->name) || (pass && other && other->reach)) {
				continue;
			}
			if (!chain->reach && !(other && other->reach)) {
				continue;
			}
			if (other && !other->reach) {
				other = NULL;
			}
			if (!chain->reach) {
				continue; /* the other pass writes it */
			}
			chain_word(chain->name, word, sizeof(word));
			ncfg_buf_addf(out, "\tchain \"%s\" {\n", word);
			if (!write_rules(import, pass ? other : chain, pass ? chain : other, other != NULL,
			        out)) {
				return 0;
			}
			ncfg_buf_addf(out, "\t}\n");
			replace(import, "filter", chain->name);
		}
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Translation, which stays where it is
 * ------------------------------------------------------------------------ */

/* What says the same in the language, for the one kind of rule each is. */
static void equal_of(const rule_t *rule, char *out, size_t out_size)
{
	out[0] = '\0';
	if (rule->target == TARGET_NAT && strcmp(rule->verb, "out") == 0 && rule->out[0]) {
		(void)snprintf(out, out_size, "`%s` in `interface %s`", rule->translate[0]
		    ? "nat_address" : "nat = true", rule->out);
	} else if (rule->target == TARGET_NAT && strcmp(rule->verb, "in") == 0) {
		(void)snprintf(out, out_size, "a `port_forward` in `interface %s`",
		    rule->in[0] ? rule->in : "...");
	} else if (rule->target == TARGET_CLAMP && rule->out[0]) {
		(void)snprintf(out, out_size, "`clamp_mss = true` in `interface %s`", rule->out);
	}
}

/*
 * The nat, mangle and raw chains are left to iptables.
 *
 * **They go on working beside netcfgd's firewall**: a translation and a mark
 * are not verdicts, so two programs' do not shut each other's out, which is the
 * whole reason a filter chain has to move. And here translation is an
 * interface's, not the firewall's: writing it would need a block of an interface
 * that has one already -- and `override` replaces a block whole, so the first cut
 * of this took the interface's address away -- or a new block for one netcfgd
 * does not manage, and then would. So what would say the same is named.
 */
static void note_translation(import_t *import)
{
	int pass;

	for (pass = 0; pass < 2; pass++) {
		save_t *save = pass ? &import->six : &import->four;
		size_t  at;

		for (at = 0; at < save->count; at++) {
			chain_t        *chain = &save->chains[at];
			const keeper_t *keeper = shared_with(chain);
			char            equal[128] = "";
			size_t          each;

			if (strcmp(chain->table, "filter") == 0 || chain->policy < 0 || chain->count == 0u) {
				continue;
			}
			for (each = 0; each < chain->count && !equal[0] && !keeper; each++) {
				equal_of(&chain->rules[each], equal, sizeof(equal));
			}
			ncfg_import_note(import, "the %s table's %s chain stays with iptables and works as before"
			    "%s%s%s%s%s", chain->table, chain->name, keeper ? "; it is shared with " : "",
			    keeper ? keeper->who : "", equal[0] ? ". Here it would be " : "", equal,
			    equal[0] ? ", which can follow: ask again once this is confirmed" : "");
		}
	}
}

/* ------------------------------------------------------------------------ *
 * The whole
 * ------------------------------------------------------------------------ */

void ncfg_firewall_import_free(ncfg_firewall_import_t *import)
{
	size_t at;

	if (!import) {
		return;
	}
	free(import->text);
	for (at = 0; at < import->left_count; at++) {
		free(import->left[at].line);
		free(import->left[at].why);
	}
	free(import->left);
	for (at = 0; at < import->note_count; at++) {
		free(import->notes[at]);
	}
	free(import->notes);
	memset(import, 0, sizeof(*import));
}

/* What was read into `import`, settled, written and checked; `import`'s rules
 * are gone after it. */
int ncfg_import_finish(import_t *import, ncfg_firewall_import_t *out, int ok, char *err,
    size_t err_size)
{
	static const struct {
		const char *name;
		const char *word;
		int         bit;
	} base[] = { { "INPUT", "input", REACH_INPUT }, { "FORWARD", "forward", REACH_FORWARD },
		{ "OUTPUT", "output", REACH_OUTPUT } };
	ncfg_buf_t chains;
	ncfg_buf_t text;
	size_t     at;
	int        pass;

	ncfg_buf_init(&import->replaces, 0);
	ncfg_buf_init(&chains, 0);
	ncfg_buf_init(&text, 0);
	for (pass = 0; ok && pass < 2; pass++) {
		save_t *save = pass ? &import->six : &import->four;

		for (at = 0; at < save->count; at++) {
			if (strcmp(save->chains[at].table, "filter") == 0) {
				settle(import, save, &save->chains[at]);
			}
		}
		for (at = 0; at < 3u; at++) {
			chain_t *chain = chain_in(save, "filter", base[at].name);

			if (chain && !(at == 1u && (shared_with(chain) ||
			        shared_with(chain_in(pass ? &import->four : &import->six, "filter",
			            "FORWARD"))))) {
				reach(save, chain, base[at].bit, 0);
			}
		}
	}
	for (at = 0; ok && at < 3u; at++) {
		ok = write_base(import, base[at].name, base[at].word, &chains);
	}
	ok = ok && write_own(import, &chains);
	if (ok) {
		note_translation(import);
	}
	if (ok && import->replaces.length) {
		if (import->beside) {
			ncfg_buf_addf(&text, "# The firewall %s runs on this machine, imported by netcfgd. %s's "
			    "own stands\n# beside it until it is stopped, and a packet has to pass both till "
			    "then.\nfirewall {\n%s}\n", import->beside, import->beside,
			    ncfg_buf_text(&chains));
		} else {
			ncfg_buf_addf(&text, "# The firewall this machine ran in %s, imported by netcfgd. It is "
			    "netcfgd's\n# from here: change it here, and delete this file to go back to the old "
			    "one.\nfirewall {\n\t# Out of force while this stands, and put back when it goes.\n"
			    "\treplaces = [%s]\n%s}\n", import->tables[0] ? "nftables" : "iptables",
			    import->tables[0] ? import->tables : ncfg_buf_text(&import->replaces),
			    ncfg_buf_text(&chains));
		}
		out->text = strdup(ncfg_buf_text(&text));
		out->beside = import->beside;
		if (!out->text) {
			import->oom = 1;
		}
	}
	if (ok && (import->oom || ncfg_buf_failed(&text) || ncfg_buf_failed(&chains))) {
		ncfg_error_set(err, err_size, "out of memory converting the firewall");
		ok = 0;
	}
	ncfg_buf_free(&import->replaces);
	ncfg_buf_free(&chains);
	ncfg_buf_free(&text);
	save_free(&import->four);
	save_free(&import->six);
	if (!ok) {
		ncfg_firewall_import_free(out);
	}
	return ok;
}

int ncfg_firewall_import_iptables(const char *save4, const char *save6,
    ncfg_firewall_import_t *out, char *err, size_t err_size)
{
	import_t import;
	int      ok;

	memset(out, 0, sizeof(*out));
	memset(&import, 0, sizeof(import));
	import.out = out;
	ok = read_save(save4, 4, &import.four, err, err_size) &&
	    read_save(save6, 6, &import.six, err, err_size);
	return ncfg_import_finish(&import, out, ok, err, err_size);
}

/* ------------------------------------------------------------------------ *
 * This machine's
 * ------------------------------------------------------------------------ */

static char *one_text(char *const *lines, size_t count)
{
	ncfg_buf_t text;
	char      *copy;
	size_t     at;

	if (count == 0u) {
		return NULL;
	}
	ncfg_buf_init(&text, 0);
	for (at = 0; at < count; at++) {
		ncfg_buf_addf(&text, "%s\n", lines[at]);
	}
	copy = ncfg_buf_failed(&text) ? NULL : strdup(ncfg_buf_text(&text));
	ncfg_buf_free(&text);
	return copy;
}

/* Whether a save decides anything: a rule, or a policy that is not accept. */
static int decides(char *const *lines, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		const size_t length = strlen(lines[at]);

		if (lines[at][0] == '-' || (lines[at][0] == ':' && length > 5u &&
		        strcmp(lines[at] + length - 5u, " DROP") == 0)) {
			return 1;
		}
	}
	return 0;
}

static const char *line_of(char *const *first, size_t first_count, char *const *second, size_t at)
{
	return at < first_count ? first[at] : second[at - first_count];
}

/* The tables nft shows that are iptables' own. */
static int is_iptables(const char *seen, const char *table)
{
	static const char *const tables[] = { "filter", "nat", "mangle", "raw", "security" };
	size_t                   at;

	for (at = 0; at < sizeof(tables) / sizeof(tables[0]); at++) {
		if (strcmp(table, tables[at]) == 0) {
			return strncmp(seen, "ip ", 3u) == 0 || strncmp(seen, "ip6 ", 4u) == 0;
		}
	}
	return 0;
}

/* Whether netcfgd's firewall took the place of iptables' already. */
static int has_taken_over(const ncfg_firewall_t *firewall)
{
	size_t at;

	for (at = 0; firewall && at < firewall->replace_count; at++) {
		if (strncmp(firewall->replaces[at], "iptables:filter/", 16u) == 0) {
			return 1;
		}
	}
	return 0;
}

/* Whether what `text` would bring from a program that still runs is here already:
 * it goes on being found as long as that does. By its chains, whose rules may have
 * been changed here since. */
static int stands_already(const char *text, const ncfg_firewall_t *firewall)
{
	static const char head[] = "\n\tchain \"";
	const char       *at;
	size_t            found = 0;

	for (at = text; firewall && (at = strstr(at, head)) != NULL;) {
		size_t length;
		size_t each;

		at += sizeof(head) - 1u;
		length = strcspn(at, "\"");
		for (each = 0; each < firewall->chain_count &&
		    (strlen(firewall->chains[each].name) != length ||
		        strncmp(firewall->chains[each].name, at, length) != 0); each++) {
		}
		if (each == firewall->chain_count) {
			return 0;
		}
		found++;
	}
	return found > 0u;
}

/* Whether iptables-nft keeps the table `*NAME`, in either family. */
static int iptables_keeps(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; at < observed->iptables_nft_count + observed->ip6tables_nft_count; at++) {
		if (strcmp(line_of(observed->iptables_nft, observed->iptables_nft_count,
		        observed->ip6tables_nft, at), name) == 0) {
			return 1;
		}
	}
	return 0;
}

static int routes_ipv6(void)
{
	FILE *file = fopen("/proc/sys/net/ipv6/conf/all/forwarding", "re");
	int   one = file ? fgetc(file) : '0';

	if (file) {
		(void)fclose(file);
	}
	return one == '1';
}

int ncfg_firewall_import_translations(const char *save4, const char *save6,
    const ncfg_document_t *desired, const ncfg_observed_t *observed, int six_routed,
    ncfg_firewall_import_t *out, char *err, size_t err_size)
{
	import_t import;
	int      ok;

	memset(out, 0, sizeof(*out));
	memset(&import, 0, sizeof(import));
	import.out = out;
	ok = read_save(save4, 4, &import.four, err, err_size) &&
	    read_save(save6, 6, &import.six, err, err_size);
	if (ok && (!ncfg_import_translations(&import, desired, observed, six_routed) || import.oom)) {
		ncfg_error_set(err, err_size, "out of memory converting what iptables translates");
		ok = 0;
	}
	save_free(&import.four);
	save_free(&import.six);
	if (!ok) {
		ncfg_firewall_import_free(out);
	}
	return ok;
}

/*
 * A table that filters and translates is taken out whole, by its firewall, so what
 * it translates is netcfgd's first, beside it (10.1070). `out` is that firewall: it
 * stays where `desired` has the translation, and is the translation until then. A
 * rule of that with no equal keeps the table, as taking it would lose the rule.
 */
static int translated_first(const char *json, const char *listing, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, ncfg_firewall_import_t *out, char *err, size_t err_size)
{
	ncfg_firewall_import_t nat;
	import_t               say;
	size_t                 at;

	if (!ncfg_firewall_import_table_translations(json, listing, out->translates, 0, desired, observed,
	        routes_ipv6(), &nat, err, err_size)) {
		ncfg_firewall_import_free(out);
		return 0;
	}
	if (!nat.text && nat.left_count == 0u) {
		ncfg_firewall_import_free(&nat);
		return 1;
	}
	memset(&say, 0, sizeof(say));
	say.out = &nat;
	if (nat.left_count) {
		for (at = 0; at < nat.left_count; at++) {
			ncfg_import_note(&say, "the nftables table `%s` is not converted: it also translates, and is "
			    "taken out whole, which would lose `%.160s` -- %s", out->translates, nat.left[at].line,
			    nat.left[at].why);
			free(nat.left[at].line);
			free(nat.left[at].why);
		}
		nat.left_count = 0;
		free(nat.text);
		nat.text = NULL;
		nat.name = NULL;
	} else {
		ncfg_import_note(&say, "the table `%s` filters as well, which follows: ask again once this is "
		    "confirmed", out->translates);
	}
	ncfg_firewall_import_free(out);
	*out = nat;
	if (say.oom) {
		ncfg_firewall_import_free(out);
		ncfg_error_set(err, err_size, "out of memory converting the firewall");
		return 0;
	}
	return 1;
}

/* `table ip nat` and its like: what it translates in its place, whole or not at
 * all. Asked of nft here where the firewall did not need it. */
static int own_nat_table(const char *json, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, ncfg_firewall_import_t *out, char *err, size_t err_size)
{
	ncfg_firewall_import_t nat;
	import_t               say;
	char                  *fetched = NULL;
	char                  *listing = NULL;
	char                   table[96];
	char                   ignored[NCFG_ERROR_MAX];
	size_t                 at;
	int                    ok;

	/* `replaces` is the firewall's, so it comes after that. A machine with no nft(8)
	 * has no such table that anybody wrote. */
	if (!desired || !desired->firewall || observed->nat_conflict_count == 0u) {
		return 1;
	}
	if (!json && !ncfg_rules_ruleset(1, &fetched, ignored, sizeof(ignored))) {
		return 1;
	}
	ok = ncfg_firewall_import_nat_table(json ? json : fetched, iptables_keeps(observed, "*nat"), table,
	    sizeof(table), err, err_size);
	if (ok && table[0] && ncfg_rules_ruleset(0, &listing, ignored, sizeof(ignored))) {
		ok = ncfg_firewall_import_table_translations(json ? json : fetched, listing, table, 1, desired,
		    observed, routes_ipv6(), &nat, err, err_size);
		if (ok) {
			memset(&say, 0, sizeof(say));
			say.out = out;
			for (at = 0; at < nat.left_count; at++) {
				ncfg_import_note(&say, "the nftables table `%s` stays and translates as before: `%.160s` -- "
				    "%s", table, nat.left[at].line, nat.left[at].why);
			}
			if (nat.left_count == 0u && nat.text) {
				out->text = nat.text;
				out->name = nat.name;
				out->rules = nat.rules;
				nat.text = NULL;
			}
			ncfg_firewall_import_free(&nat);
			if (say.oom) {
				ncfg_firewall_import_free(out);
				ncfg_error_set(err, err_size, "out of memory converting the firewall");
				ok = 0;
			}
		}
	}
	free(fetched);
	free(listing);
	return ok;
}

int ncfg_firewall_import_machine(const ncfg_observed_t *observed, const ncfg_document_t *desired,
    ncfg_firewall_import_t *out, char *err, size_t err_size)
{
	import_t say;
	char    *four;
	char    *six;
	size_t   at;
	int      legacy;
	int      nft;
	int      written_in_nft = 0;
	int      ok;
	char    *json = NULL;
	char    *listing = NULL;
	const char *stays = NULL;

	memset(out, 0, sizeof(*out));
	if (!observed) {
		ncfg_error_set(err, err_size, "this machine has not been observed yet");
		return 0;
	}
	for (at = 0; at < observed->iptables_legacy_count + observed->ip6tables_legacy_count; at++) {
		const char *line = line_of(observed->iptables_legacy, observed->iptables_legacy_count,
		    observed->ip6tables_legacy, at);

		if (!strchr("*:-C", line[0])) {
			/* Not a save: the observation's sentence for why there is none. */
			ncfg_error_set(err, err_size, "%s", line);
			return 0;
		}
	}
	legacy = decides(observed->iptables_legacy, observed->iptables_legacy_count) ||
	    decides(observed->ip6tables_legacy, observed->ip6tables_legacy_count);
	nft = decides(observed->iptables_nft, observed->iptables_nft_count) ||
	    decides(observed->ip6tables_nft, observed->ip6tables_nft_count);
	four = legacy ? one_text(observed->iptables_legacy, observed->iptables_legacy_count)
	              : one_text(observed->iptables_nft, observed->iptables_nft_count);
	six = legacy ? one_text(observed->ip6tables_legacy, observed->ip6tables_legacy_count)
	             : one_text(observed->ip6tables_nft, observed->ip6tables_nft_count);
	for (at = 0; !legacy && !nft && at < observed->filter_neighbour_count; at++) {
		written_in_nft = 1;
	}
	if (written_in_nft) {
		ok = ncfg_rules_ruleset(1, &json, err, err_size) &&
		    ncfg_rules_ruleset(0, &listing, err, err_size) &&
		    ncfg_firewall_import_nftables(json, listing, iptables_keeps(observed, "*filter"), out, err,
		        err_size);
		/* netcfgd has that firewall already, and the program it came from runs on:
		 * what is left is what that translates, and then to stop it. */
		if (ok && out->beside && out->text &&
		    stands_already(out->text, desired ? desired->firewall : NULL)) {
			stays = out->beside;
			ncfg_firewall_import_free(out);
			ok = ncfg_firewall_import_table_translations(json, listing, "inet/firewalld", 0, desired,
			    observed, routes_ipv6(), out, err, err_size);
		} else if (ok && out->translates[0]) {
			ok = translated_first(json, listing, desired, observed, out, err, err_size);
		}
	} else {
		ok = ncfg_firewall_import_iptables(four, six, out, err, err_size);
		/* The firewall is done, so what is left is what iptables translates. */
		if (ok && (has_taken_over(desired ? desired->firewall : NULL) ||
		        (desired && desired->firewall && !out->text && out->left_count == 0u))) {
			ncfg_firewall_import_free(out);
			ok = ncfg_firewall_import_translations(four, six, desired, observed, routes_ipv6(), out,
			    err, err_size);
		}
	}
	/* And where that is nothing, a table of nft's own that only translates. */
	if (ok && !legacy && !out->text && out->left_count == 0u && !stays) {
		ok = own_nat_table(json, desired, observed, out, err, err_size);
	}
	free(json);
	free(listing);
	free(four);
	free(six);
	if (!ok) {
		return 0;
	}
	memset(&say, 0, sizeof(say));
	say.out = out;
	if (stays && out->text) {
		ncfg_import_note(&say, "netcfgd has %s's firewall already, and this is what it translates. Once "
		    "this is kept too, stop it for good: `systemctl disable --now %s`", stays, stays);
	} else if (stays) {
		ncfg_import_note(&say, "netcfgd has %s's rules already, and %s still runs: a packet has to pass "
		    "both, so a port opened here stays shut there. Stop it for good with `systemctl disable "
		    "--now %s`%s", stays, stays, stays, out->left_count ? ", which ends what is named above" : "");
	}
	for (at = 0; legacy && nft &&
	    at < observed->iptables_nft_count + observed->ip6tables_nft_count; at++) {
		const char *line = line_of(observed->iptables_nft, observed->iptables_nft_count,
		    observed->ip6tables_nft, at);

		if (line[0] == '-') {
			ncfg_import_leave(&say, line, "iptables holds rules twice here, in x_tables and in nftables, and "
			    "only the first were converted");
		}
	}
	for (at = 0; !written_in_nft && at < observed->filter_neighbour_count; at++) {
		const char     *seen = observed->filter_neighbours[at];
		const char     *blank = strchr(seen, ' ');
		char            table[64];
		int             length;
		const keeper_t *keeper;

		if (!blank) {
			continue;
		}
		(void)snprintf(table, sizeof(table), "%.*s", (int)strcspn(blank + 1, "/ "), blank + 1);
		if (is_iptables(seen, table)) {
			continue;
		}
		length = (int)(blank - seen) + 1 + (int)strlen(table);
		keeper = keeper_of(table);
		if (keeper) {
			ncfg_import_note(&say, "the nftables table `%.*s` is %s's and stays", length, seen, keeper->who);
		} else {
			ncfg_import_note(&say, "the nftables table `%.*s` filters here as well and is not converted: it "
			    "stays in force beside netcfgd's, and the stricter of the two wins", length, seen);
		}
	}
	if (desired && desired->firewall && out->text && !out->name) {
		ncfg_import_note(&say, "netcfgd has a firewall of its own already, and a machine has one: take what "
		    "that one says into this, or this into it");
	}
	if (say.oom) {
		ncfg_firewall_import_free(out);
		ncfg_error_set(err, err_size, "out of memory converting the firewall");
		return 0;
	}
	return 1;
}
