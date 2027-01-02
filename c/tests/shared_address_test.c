/*
 * shared_address_test.c -- MAP-E and lightweight 4over6 against the RFCs' own worked
 * examples (RFC 7597, appendix A), which nobody here wrote; project.md 10.1210.
 */
#include "ncfg/base.h"
#include "ncfg/shared_address.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-66s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static ncfg_shared_address_t got;
static char                  why[NCFG_ERROR_MAX];

static int of(const char *type, const char *rules, const char *held)
{
	why[0] = '\0';
	return ncfg_shared_address_of(type, rules, &held, held ? 1u : 0u, &got, why, sizeof(why));
}

static int is(const char *address, const char *local, unsigned length, unsigned set)
{
	int same = strcmp(got.address, address) == 0 && strcmp(got.local, local) == 0 &&
	    got.length == length && got.set == set;

	if (!same) {
		printf("  got %s from %s, set %u of %u bits; %s\n", got.address, got.local, got.set,
		    got.length, why);
	}
	return same;
}

static int refused(const char *type, const char *rules, const char *held, const char *word)
{
	int no = !of(type, rules, held) && strstr(why, word) != NULL;

	if (!no) {
		printf("  said `%s`\n", why);
	}
	return no;
}

/* Every port put to the question, against the runs. */
static int runs_agree(void)
{
	unsigned port;
	size_t   at;
	unsigned counted = 0;
	unsigned inside = 0;

	for (port = 1; port < 65536u; port++) {
		counted += ncfg_shared_port_is_ours(&got, port) ? 1u : 0u;
	}
	for (at = 0; at < ncfg_shared_runs(&got); at++) {
		uint16_t from = 0;
		uint16_t to = 0;

		ncfg_shared_run(&got, at, &from, &to);
		for (port = from; port <= to; port++) {
			if (!ncfg_shared_port_is_ours(&got, port)) {
				return 0;
			}
			inside++;
		}
	}
	return counted == inside && counted > 0;
}

#define BASIC "ealen=16,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,ipv6prefix=2001:db8::," \
	"offset=6,br=2001:db8:ffff::1"

int main(void)
{
	static const char *const several[] = { "fd00::1/64", "2001:db8:12:3400::/56" };
	uint16_t from = 0;
	uint16_t to = 0;

	check(of("map-e", "type=map-e," BASIC ",", "2001:db8:12:3400::/56") &&
	    is("192.0.2.18", "2001:db8:12:3400:0:c000:212:34", 8, 0x34), "example 1, the basic rule");
	check(strcmp(got.relay, "2001:db8:ffff::1") == 0, "and its relay");
	check(ncfg_shared_runs(&got) == 63u, "63 runs of ports");
	ncfg_shared_run(&got, 0, &from, &to);
	check(from == 1232 && to == 1235, "the first 1232-1235");
	ncfg_shared_run(&got, 1, &from, &to);
	check(from == 2256 && to == 2259, "the second 2256-2259");
	ncfg_shared_run(&got, 62, &from, &to);
	check(from == 64720 && to == 64723, "the last 64720-64723");
	check(runs_agree(), "the runs and the question agree on every port");
	check(!ncfg_shared_port_is_ours(&got, 208) && !ncfg_shared_port_is_ours(&got, 0) &&
	    !ncfg_shared_port_is_ours(&got, 70000), "none below 1024, and none that is no port");

	check(of("map-e", "ealen=0,prefix4len=32,prefix6len=56,ipv4prefix=192.0.2.18,"
	    "ipv6prefix=2001:db8:12:3400::,br=2001:db8:ffff::1", "2001:db8:12:3400::/56") &&
	    is("192.0.2.18", "2001:db8:12:3400:0:c000:212:0", 0, 0), "example 4, an address of its own");
	ncfg_shared_run(&got, 0, &from, &to);
	check(ncfg_shared_runs(&got) == 1u && from == 1 && to == 65535 && runs_agree(), "every port");

	/* DHCPv6 has the set's number at the left of 16 bits: 0x34 of 8 is 0x3400. */
	check(of("map-e", "ealen=0,prefix4len=32,prefix6len=56,ipv4prefix=192.0.2.18,"
	    "ipv6prefix=2001:db8:12:3400::,offset=6,psidlen=8,psid=13312,br=2001:db8:ffff::1",
	    "2001:db8:12:3400::/56") &&
	    is("192.0.2.18", "2001:db8:12:3400:0:c000:212:34", 8, 0x34), "example 5, the set said");

	check(ncfg_shared_address_of("map-e", BASIC, several, 2, &got, why, sizeof(why)) &&
	    strcmp(got.address, "192.0.2.18") == 0, "the prefix it is about, among several");
	check(of("map-e", "type=map-t," BASIC " ealen=16,prefix4len=24,prefix6len=32,"
	    "ipv4prefix=198.51.100.0,ipv6prefix=2001:db8::,br=2001:db8::1 " BASIC,
	    "2001:db8:12:3400::/56") && strcmp(got.address, "192.0.2.18") == 0,
	    "the longest rule that matches, and another kind's passed over");
	check(of("map-e", "prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,ipv6prefix=2001:db8::,"
	    "br=2001:db8:ffff::1", "2001:db8:12:3400::/56") &&
	    is("192.0.2.18", "2001:db8:12:3400:0:c000:212:34", 8, 0x34), "ealen left out");
	/* Four bits of the eight missing: 2001:db8:10::/44 has 0001 after the rule's 40. */
	check(of("map-e", "ealen=4,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,"
	    "ipv6prefix=2001:db8::,br=2001:db8:ffff::1", "2001:db8:10::/44") &&
	    is("192.0.2.16", "2001:db8:10::c000:210:0", 0, 0), "a whole IPv4 prefix");
	/* 0x12 is within the rule's 40 bits, where it has 0. */
	check(refused("map-e", "ealen=4,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,"
	    "ipv6prefix=2001:db8::,br=2001:db8:ffff::1", "2001:db8:1200::/44",
	    "none of the provider's rules"), "a prefix that differs in the rule's own bits");
	/* The draft's address, a byte earlier: what v6plus and OCN still use. */
	check(of("map-e", "draft3,ealen=16,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,"
	    "ipv6prefix=2001:db8::,br=2001:db8:ffff::1", "2001:db8:12:3400::/56") &&
	    is("192.0.2.18", "2001:db8:12:3400:c0:2:1200:3400", 8, 0x34) && got.offset == 4u &&
	    ncfg_shared_runs(&got) == 15u, "the third draft's address and offset");

	check(of("lw4o6", "type=lw4o6,prefix4len=32,prefix6len=64,ipv4prefix=192.0.2.18,"
	    "ipv6prefix=2001:db8:0:1::,offset=0,psidlen=6,psid=53248,br=2001:db8:ffff::1,",
	    "2001:db8:0:1:0:aaff:fe00:1/64") &&
	    is("192.0.2.18", "2001:db8:0:1:0:c000:212:34", 6, 0x34), "lightweight 4over6");
	ncfg_shared_run(&got, 0, &from, &to);
	check(ncfg_shared_runs(&got) == 1u && from == 53248 && to == 54271 && runs_agree(),
	    "one run of 1024 ports");
	check(of("lw4o6", "ipv4prefix=192.0.2.18,prefix6len=128,ipv6prefix=2001:db8:0:1::9,"
	    "br=2001:db8:ffff::1", "2001:db8:0:1::9/128") &&
	    is("192.0.2.18", "2001:db8:0:1::9", 0, 0), "from the one address it names");
	check(of("lw4o6", "ipv4prefix=192.0.2.18,prefix6len=128,ipv6prefix=2001:db8:0:1::9,"
	    "br=2001:db8:ffff::1", "2001:db8::/48") &&
	    is("192.0.2.18", "2001:db8:0:1::9", 0, 0), "which is in a prefix of ours");
	check(of("lw4o6", "ipv4prefix=192.0.2.18,prefix6len=64,ipv6prefix=2001:db8:0:1::,psidlen=8,"
	    "psid=0,br=2001:db8:ffff::1", "2001:db8:0:1::/64"), "the set numbered 0");
	ncfg_shared_run(&got, 0, &from, &to);
	check(from == 1 && to == 255 && runs_agree(), "starts at 1, since 0 is no port");

	check(refused("map-e", BASIC, "2001:db9::/56", "none of the provider's rules"),
	    "another's prefix");
	check(refused("map-e", BASIC, NULL, "none of the provider's rules"), "no prefix at all");
	check(refused("map-e", BASIC, "2001:db8:12::/48", "is a /48"), "a prefix too short");
	check(refused("map-e", "ealen=16,psidlen=4,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,"
	    "ipv6prefix=2001:db8::,br=::1", "2001:db8:12:3400::/56", "contradicts"), "a contradiction");
	check(refused("map-e", "ealen=40,prefix4len=24,prefix6len=8,ipv4prefix=192.0.2.0,"
	    "ipv6prefix=2001::,br=::1", "2001:db8:12:3400::/56", "has 16"), "more bits than a port has");
	check(refused("map-e", "ealen=10,offset=12,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,"
	    "ipv6prefix=2001:db8::,br=::1", "2001:db8:12:3400::/56", "4095 runs"), "too many runs");
	check(refused("map-e", "ealen=16,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,"
	    "ipv6prefix=2001:db8::", "2001:db8:12:3400::/56", "no relay"), "no relay");
	check(refused("map-e", "ealen=99," BASIC, "2001:db8:12:3400::/56", "ealen=99"), "a number too high");
	check(refused("map-e", "prefix6len=40,ealen=16,prefix4len=8,ipv4prefix=127.0.0.1,"
	    "ipv6prefix=2001:db8::,br=::1", "2001:db8:12:3400::/56", "no machine's"), "a loopback address");
	check(refused("lw4o6", "ipv4prefix=192.0.2.0,prefix4len=24,prefix6len=64,"
	    "ipv6prefix=2001:db8:0:1::,br=::1", "2001:db8:0:1::/64", "one IPv4 address"),
	    "lightweight with a prefix");
	check(refused("lw4o6", "ipv4prefix=192.0.2.1,psidlen=4,prefix6len=64,"
	    "ipv6prefix=2001:db8:0:1::,br=::1", "2001:db8:0:1::/64", "which ports"),
	    "shared, and no set said");
	check(refused("map-e", "", "2001:db8::/56", "none for map-e") &&
	    refused("map-e", NULL, "2001:db8::/56", "no rule"), "nothing said");
	check(ncfg_shared_rules_valid("map-e", BASIC, why, sizeof(why)) &&
	    !ncfg_shared_rules_valid("lw4o6", "br=x", why, sizeof(why)), "a rule read by itself");

	printf(failures ? "%d FAILED\n" : "every check passed\n", failures);
	return failures ? 1 : 0;
}
