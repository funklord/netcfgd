/*
 * mdns_test.c -- what is carried of mDNS between networks, and what is not (project.md
 * 10.1176). The carrying itself is tests/live/mdns.sh, between namespaces.
 */
#include "ncfg/mdns.h"

#include "ncfg/carrier.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* Two questions, the second's name a pointer into the first's, both asked to be
 * answered alone. */
static const uint8_t asked[] = { 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 4, '_', 'i', 'p', 'p', 5, 'l', 'o',
	'c', 'a', 'l', 0, 0, 12, 0x80, 1, 2, 'a', 'b', 0xc0, 12, 0, 255, 0x80, 1 };

static void what_is_carried(void)
{
	uint8_t packet[sizeof(asked)];
	size_t  cut;
	int     any = 0;

	memcpy(packet, asked, sizeof(asked));
	check(ncfg_mdns_carry(packet, sizeof(packet)) && packet[26] == 0 && packet[35] == 0,
	    "a question to be answered alone is asked of all, where it is carried");
	packet[26] = packet[35] = 0x80;
	check(memcmp(packet, asked, sizeof(asked)) == 0, "  and nothing else in it is changed");
	for (cut = 0; cut < sizeof(asked); cut++) {
		memcpy(packet, asked, sizeof(asked));
		any |= ncfg_mdns_carry(packet, cut);
	}
	check(!any, "one that ends within its questions is not carried, wherever it ends");
	memcpy(packet, asked, sizeof(asked));
	packet[2] = 0x28;
	check(!ncfg_mdns_carry(packet, sizeof(packet)), "nor one that is an update, or another operation");
	memcpy(packet, asked, sizeof(asked));
	packet[3] = 3;
	check(!ncfg_mdns_carry(packet, sizeof(packet)), "nor one that says it failed");
	memcpy(packet, asked, sizeof(asked));
	packet[12] = 0x44;
	check(!ncfg_mdns_carry(packet, sizeof(packet)), "nor a name with a label of no known kind");
}

static void how_often(void)
{
	static ncfg_mdns_lately_t lately;
	uint8_t                   packet[4] = { 1, 2, 3, 4 };
	unsigned                  at;
	unsigned                  carried = 0;

	check(ncfg_mdns_allowed(&lately, packet, 4, 10000) && !ncfg_mdns_allowed(&lately, packet, 4, 10400),
	    "the same packet again within half a second is not carried again");
	check(ncfg_mdns_allowed(&lately, packet, 4, 10600), "  and is after it");
	for (at = 0; at < 2u * NCFG_MDNS_PER_SECOND; at++) {
		packet[0] = (uint8_t)at;
		packet[1] = (uint8_t)(at >> 8);
		packet[2] = 9;
		carried += (unsigned)ncfg_mdns_allowed(&lately, packet, 4, 20000);
	}
	check(carried == NCFG_MDNS_PER_SECOND, "no more than the most in a second");
	packet[2] = 8;
	check(ncfg_mdns_allowed(&lately, packet, 4, 21000), "  and in the next they are carried again");
}

static void how_it_is_kept(void)
{
	char *two[] = { (char *)"lan0", (char *)"iot0" };
	char *space[] = { (char *)"lan0", (char *)"a b" };
	char  line[NCFG_CARRIER_LINE_MAX];

	check(ncfg_carrier_line(two, 2, line, sizeof(line)) && strcmp(line, "lan0 iot0") == 0,
	    "the networks are kept as one line");
	check(!ncfg_carrier_line(two, 1, line, sizeof(line)) && !ncfg_carrier_line(space, 2, line, sizeof(line)) &&
	        !ncfg_carrier_line(two, 2, line, 8),
	    "one network, a name with a space and a line that does not fit are refused");
}

int main(void)
{
	what_is_carried();
	how_often();
	how_it_is_kept();
	printf("%d failed\n", failures);
	return failures != 0;
}
