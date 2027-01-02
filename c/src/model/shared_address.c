/*
 * shared_address.c -- MAP-E's and lightweight 4over6's arithmetic (RFC 7597,
 * RFC 7596); project.md 10.1210. See the header for what it is for.
 *
 * Every number here comes from a provider, so each is held to what the RFC lets it
 * be before it is shifted by.
 */
#include "ncfg/shared_address.h"

#include "ncfg/base.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	uint8_t  ipv4[4];
	uint8_t  ipv6[16];
	uint8_t  relay[16];
	int      has_ipv4;
	int      has_ipv6;
	int      has_relay;
	int      draft3;
	long     embedded;    /* bits of address and port set in the customer's prefix; -1 unsaid */
	long     ipv4_length;
	long     ipv6_length; /* -1 unsaid */
	long     offset;      /* -1 unsaid */
	long     set_length;  /* -1 unsaid */
	long     set;         /* as DHCPv6 has it, 16 bits; -1 unsaid */
	int      other;       /* another kind's */
} rule_t;

static unsigned bit_of(const uint8_t *bytes, unsigned at)
{
	return ((unsigned)bytes[at / 8u] >> (7u - at % 8u)) & 1u;
}

/* `count` bits from `at`, as a number. Past the end is 0. */
static uint32_t bits_of(const uint8_t bytes[16], unsigned at, unsigned count)
{
	uint32_t value = 0;
	unsigned i;

	for (i = 0; i < count; i++) {
		value = (value << 1) | (at + i < 128u ? bit_of(bytes, at + i) : 0u);
	}
	return value;
}

static int same_bits(const uint8_t *left, const uint8_t *right, unsigned count)
{
	unsigned i;

	for (i = 0; i < count; i++) {
		if (bit_of(left, i) != bit_of(right, i)) {
			return 0;
		}
	}
	return 1;
}

static void copy_bits(uint8_t *to, const uint8_t *from, unsigned count)
{
	unsigned i;

	for (i = 0; i < count; i++) {
		uint8_t mask = (uint8_t)(0x80u >> (i % 8u));

		to[i / 8u] = (uint8_t)((to[i / 8u] & ~mask) | (from[i / 8u] & mask));
	}
}

/* A whole number of 0 to `high`, and nothing after it. */
static int number(const char *text, long high, long *out)
{
	char *end = NULL;
	long  value;

	if (text[0] < '0' || text[0] > '9' || strlen(text) > 6u) {
		return 0;
	}
	value = strtol(text, &end, 10);
	if (!end || *end != '\0' || value > high) {
		return 0;
	}
	*out = value;
	return 1;
}

/* One rule's words, in `text`, which is written over. */
static int read_rule(char *text, const char *type, rule_t *out, char *err, size_t err_size)
{
	char *word;
	char *rest = NULL;

	memset(out, 0, sizeof(*out));
	out->embedded = -1;
	out->ipv4_length = 32;
	out->ipv6_length = -1;
	out->offset = -1;
	out->set_length = -1;
	out->set = -1;
	for (word = strtok_r(text, ",", &rest); word; word = strtok_r(NULL, ",", &rest)) {
		char *value = strchr(word, '=');
		int   ok = 1;

		if (!value) {
			if (strcmp(word, "draft3") == 0) {
				out->draft3 = 1;
			}
			/* `fmr`, a rule that also says where other customers are. Theirs is
			 * reached through the relay, as everybody is, which a provider has to
			 * allow: RFC 7597 section 5.4. */
			continue;
		}
		*value++ = '\0';
		if (strcmp(word, "type") == 0) {
			out->other = strcmp(value, type) != 0;
		} else if (strcmp(word, "ealen") == 0) {
			ok = number(value, 48, &out->embedded);
		} else if (strcmp(word, "prefix4len") == 0) {
			ok = number(value, 32, &out->ipv4_length);
		} else if (strcmp(word, "prefix6len") == 0) {
			ok = number(value, 128, &out->ipv6_length);
		} else if (strcmp(word, "offset") == 0) {
			ok = number(value, 16, &out->offset);
		} else if (strcmp(word, "psidlen") == 0) {
			ok = number(value, 16, &out->set_length);
		} else if (strcmp(word, "psid") == 0) {
			ok = number(value, 65535, &out->set);
		} else if (strcmp(word, "ipv4prefix") == 0) {
			ok = out->has_ipv4 = inet_pton(AF_INET, value, out->ipv4) == 1;
		} else if (strcmp(word, "ipv6prefix") == 0) {
			ok = out->has_ipv6 = inet_pton(AF_INET6, value, out->ipv6) == 1;
		} else if (strcmp(word, "br") == 0) {
			ok = out->has_relay = inet_pton(AF_INET6, value, out->relay) == 1;
		}
		if (!ok) {
			ncfg_error_set(err, err_size, "the provider's rule says `%s=%s`, which cannot be",
			    word, value);
			return 0;
		}
	}
	return 1;
}

/* What is missing of a rule, or cannot be, whoever's prefix it meets; fills in what was
 * left out. */
static int rule_holds(rule_t *rule, const char *type, char *err, size_t err_size)
{
	int      lightweight = strcmp(type, "lw4o6") == 0;
	unsigned missing = (unsigned)(32 - rule->ipv4_length);

	if (!rule->has_ipv4 || !rule->has_ipv6 || rule->ipv6_length < 0) {
		ncfg_error_set(err, err_size, "the provider's rule has no %s",
		    !rule->has_ipv4 ? "`ipv4prefix`" : !rule->has_ipv6 ? "`ipv6prefix`" : "`prefix6len`");
		return 0;
	}
	if (!rule->has_relay) {
		ncfg_error_set(err, err_size, "the provider's rule names no relay (`br`)");
		return 0;
	}
	if (rule->offset < 0) {
		rule->offset = lightweight ? 0 : rule->draft3 ? 4 : 6;
	}
	if (lightweight) {
		/* The address is the whole of it, and the prefix says nothing. */
		rule->embedded = 0;
		if (rule->ipv4_length != 32) {
			ncfg_error_set(err, err_size, "a lightweight 4over6 rule is one IPv4 address, "
			    "and this is a /%ld", rule->ipv4_length);
			return 0;
		}
	}
	if (rule->embedded == 0) {
		/* Nothing in the prefix: the port set is said outright, or there is none. */
		if (rule->set_length < 0) {
			rule->set_length = 0;
		}
		if (rule->set_length > 0 && rule->set < 0) {
			ncfg_error_set(err, err_size, "the provider's rule shares the address and does "
			    "not say which ports are this customer's (`psid`)");
			return 0;
		}
	} else if (rule->embedded > 0) {
		long derived = rule->embedded > (long)missing ? rule->embedded - (long)missing : 0;

		/* 0 is how DHCPv6 says it says nothing. */
		if (rule->set_length > 0 && rule->set_length != derived) {
			ncfg_error_set(err, err_size, "the provider's rule contradicts itself: `ealen=%ld` "
			    "with `prefix4len=%ld` leaves %ld bits of port set, and `psidlen` is %ld",
			    rule->embedded, rule->ipv4_length, derived, rule->set_length);
			return 0;
		}
		rule->set_length = derived;
	}
	if (rule->set_length > 0 && rule->offset + rule->set_length > 16) {
		ncfg_error_set(err, err_size, "the provider's rule takes %ld bits of a port, which "
		    "has 16", rule->offset + rule->set_length);
		return 0;
	}
	if (rule->offset == 0 && rule->set_length > 14) {
		ncfg_error_set(err, err_size, "the provider's rule leaves this customer fewer than "
		    "four ports");
		return 0;
	}
	if (rule->set_length > 0 && (1ul << rule->offset) - 1u > NCFG_SHARED_RUNS_MAX) {
		ncfg_error_set(err, err_size, "the provider's rule (`offset=%ld`) cuts the ports into "
		    "%lu runs, more than the %u netcfgd makes rules for", rule->offset,
		    (1ul << rule->offset) - 1u, NCFG_SHARED_RUNS_MAX);
		return 0;
	}
	return 1;
}

/* The prefix this machine holds that `rule` is about: the longest. 0 where none. */
static int match(const rule_t *rule, int lightweight, const char *const *held, size_t held_count,
    uint8_t prefix[16], unsigned *length)
{
	size_t i;
	int    found = 0;

	for (i = 0; i < held_count; i++) {
		uint8_t     address[16];
		char        text[INET6_ADDRSTRLEN];
		const char *slash = held[i] ? strchr(held[i], '/') : NULL;
		long        mine;
		unsigned    rules = (unsigned)rule->ipv6_length;

		if (!slash || (size_t)(slash - held[i]) >= sizeof(text) || !number(slash + 1, 128, &mine)) {
			continue;
		}
		memcpy(text, held[i], (size_t)(slash - held[i]));
		text[slash - held[i]] = '\0';
		if (inet_pton(AF_INET6, text, address) != 1) {
			continue;
		}
		/* An address of its own, by DHCPv6, stands for the /64 it is in. */
		if (mine > 64 && (rules <= 64u || lightweight)) {
			mine = 64;
		}
		if ((unsigned)mine >= rules && same_bits(address, rule->ipv6, rules)) {
			if (!found || (unsigned)mine > *length) {
				memset(prefix, 0, 16);
				copy_bits(prefix, address, (unsigned)mine);
				*length = (unsigned)mine;
				found = 1;
			}
		} else if (lightweight && (unsigned)mine < rules &&
		    same_bits(address, rule->ipv6, (unsigned)mine)) {
			/* The rule names a part of what we hold, up to one address of it. */
			if (!found || rules > *length) {
				memset(prefix, 0, 16);
				copy_bits(prefix, rule->ipv6, rules);
				*length = rules;
				found = 1;
			}
		}
	}
	return found;
}

static int work_out(rule_t *rule, const uint8_t prefix[16], unsigned length,
    ncfg_shared_address_t *out, char *err, size_t err_size)
{
	uint8_t  ipv4[4];
	uint8_t  ipv6[16];
	unsigned suffix;
	unsigned at = rule->draft3 ? 9u : 10u;
	uint32_t value;

	if (rule->embedded < 0) {
		/* Left out: what is between the rule's prefix and ours. */
		rule->embedded = (long)length - rule->ipv6_length;
		if (rule->embedded > 48) {
			rule->embedded = 48;
		}
		if (!rule_holds(rule, "map-e", err, err_size)) {
			return 0;
		}
	}
	if (rule->ipv6_length + rule->embedded > (long)length) {
		ncfg_error_set(err, err_size, "the provider's rule reads %ld bits of this "
		    "connection's IPv6 prefix, and it is a /%u: a longer one has to be delegated",
		    rule->ipv6_length + rule->embedded, length);
		return 0;
	}
	suffix = (unsigned)(rule->embedded - (rule->embedded > 0 ? rule->set_length : 0));
	value = ((uint32_t)rule->ipv4[0] << 24) | ((uint32_t)rule->ipv4[1] << 16) |
	    ((uint32_t)rule->ipv4[2] << 8) | rule->ipv4[3];
	if (rule->ipv4_length < 32) {
		value &= rule->ipv4_length ? ~(uint32_t)0 << (32 - rule->ipv4_length) : 0u;
	}
	if (suffix > 0) {
		/* With fewer bits than complete it, a whole IPv4 prefix is this customer's, and
		 * its first address is the one used. */
		value |= bits_of(prefix, (unsigned)rule->ipv6_length, suffix)
		    << (32u - (unsigned)rule->ipv4_length - suffix);
	}
	ipv4[0] = (uint8_t)(value >> 24);
	ipv4[1] = (uint8_t)(value >> 16);
	ipv4[2] = (uint8_t)(value >> 8);
	ipv4[3] = (uint8_t)value;
	if (ipv4[0] == 0 || ipv4[0] == 127 || ipv4[0] >= 224) {
		ncfg_error_set(err, err_size, "the provider's rule gives %u.%u.%u.%u, which is no "
		    "machine's address", ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
		return 0;
	}
	out->offset = (unsigned)rule->offset;
	out->length = (unsigned)rule->set_length;
	out->set = 0;
	if (out->length > 0) {
		out->set = rule->embedded > 0
		    ? bits_of(prefix, (unsigned)rule->ipv6_length + suffix, out->length)
		    : (uint32_t)rule->set >> (16u - out->length);
	}
	memset(ipv6, 0, sizeof(ipv6));
	memcpy(ipv6 + at, ipv4, 4);
	ipv6[at + 4u] = (uint8_t)(out->set >> 8);
	ipv6[at + 5u] = (uint8_t)out->set;
	copy_bits(ipv6, prefix, length);
	if (!inet_ntop(AF_INET, ipv4, out->address, sizeof(out->address)) ||
	    !inet_ntop(AF_INET6, ipv6, out->local, sizeof(out->local)) ||
	    !inet_ntop(AF_INET6, rule->relay, out->relay, sizeof(out->relay))) {
		ncfg_error_set(err, err_size, "an address does not fit its text");
		return 0;
	}
	return 1;
}

/* Every rule in `rules` read, and with `out` the one that is about us worked out. */
static int walk(const char *type, const char *rules, const char *const *held, size_t held_count,
    ncfg_shared_address_t *out, char *err, size_t err_size)
{
	char     text[NCFG_SHARED_RULE_MAX];
	char    *one;
	char    *rest = NULL;
	rule_t   best;
	uint8_t  prefix[16];
	unsigned length = 0;
	size_t   read = 0;
	int      found = 0;

	if (!rules || strlen(rules) >= sizeof(text)) {
		ncfg_error_set(err, err_size, "%s", rules ? "the provider's rules are too long to be any"
		    : "the provider has said no rule");
		return 0;
	}
	memcpy(text, rules, strlen(rules) + 1u);
	for (one = strtok_r(text, " ", &rest); one; one = strtok_r(NULL, " ", &rest)) {
		rule_t   rule;
		uint8_t  mine[16];
		unsigned mine_length = 0;

		if (!read_rule(one, type, &rule, err, err_size)) {
			return 0;
		}
		if (rule.other) {
			continue;
		}
		if (!rule_holds(&rule, type, err, err_size)) {
			return 0;
		}
		read++;
		if (match(&rule, strcmp(type, "lw4o6") == 0, held, held_count, mine, &mine_length) &&
		    (!found || rule.ipv6_length > best.ipv6_length)) {
			best = rule;
			memcpy(prefix, mine, sizeof(prefix));
			length = mine_length;
			found = 1;
		}
	}
	if (read == 0) {
		ncfg_error_set(err, err_size, "the provider's rules hold none for %s", type);
		return 0;
	}
	if (!out) {
		return 1;
	}
	if (!found) {
		ncfg_error_set(err, err_size, "none of the provider's rules is about an IPv6 prefix "
		    "this connection has");
		return 0;
	}
	return work_out(&best, prefix, length, out, err, err_size);
}

int ncfg_shared_address_of(const char *type, const char *rules, const char *const *held,
    size_t held_count, ncfg_shared_address_t *out, char *err, size_t err_size)
{
	memset(out, 0, sizeof(*out));
	return walk(type, rules, held, held_count, out, err, err_size);
}

int ncfg_shared_rules_valid(const char *type, const char *rules, char *err, size_t err_size)
{
	return walk(type, rules, NULL, 0, NULL, err, err_size);
}

size_t ncfg_shared_runs(const ncfg_shared_address_t *shared)
{
	return shared->length == 0 || shared->offset == 0 ? 1u : ((size_t)1 << shared->offset) - 1u;
}

void ncfg_shared_run(const ncfg_shared_address_t *shared, size_t at, uint16_t *from, uint16_t *to)
{
	unsigned low = 0;
	unsigned size = 65536u;

	if (shared->length > 0) {
		unsigned below = 16u - shared->offset - shared->length;

		size = 1u << below;
		low = shared->set << below;
		if (shared->offset > 0) {
			low |= ((unsigned)at + 1u) << (16u - shared->offset);
		}
	}
	/* 0 is no port, and to the kernel it is "any". */
	*to = (uint16_t)(low + size - 1u);
	*from = (uint16_t)(low ? low : 1u);
}

int ncfg_shared_port_is_ours(const ncfg_shared_address_t *shared, unsigned port)
{
	unsigned below;

	if (port == 0 || port > 65535u) {
		return 0;
	}
	if (shared->length == 0) {
		return 1;
	}
	below = 16u - shared->offset - shared->length;
	return (shared->offset == 0 || (port >> (16u - shared->offset)) != 0) &&
	    ((port >> below) & ((1u << shared->length) - 1u)) == shared->set;
}
