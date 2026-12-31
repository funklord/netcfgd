/*
 * iptv_test.c -- who listens to which television channel, from the IGMP heard (project.md
 * 10.1178). The sockets and the stream are tests/live/iptv.sh's.
 */
#include "ncfg/iptv.h"

#include <stdio.h>
#include <string.h>

#define CHANNEL 0xef010105u /* 239.1.1.5 */
#define OTHER   0xe8010106u /* 232.1.1.6 */
#define SENDER  0xc000024du

static int               failures;
static ncfg_iptv_table_t table;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static void put32(uint8_t *out, uint32_t value)
{
	out[0] = (uint8_t)(value >> 24);
	out[1] = (uint8_t)(value >> 16);
	out[2] = (uint8_t)(value >> 8);
	out[3] = (uint8_t)value;
}

static void seal(uint8_t *message, size_t length)
{
	uint32_t sum = 0;
	size_t   at;

	message[2] = message[3] = 0;
	for (at = 0; at < length; at++) {
		sum += at % 2u ? message[at] : (uint32_t)message[at] << 8;
		sum = (sum & 0xffffu) + (sum >> 16);
	}
	message[2] = (uint8_t)(~sum >> 8);
	message[3] = (uint8_t)~sum;
}

static int v2(unsigned link, uint8_t type, uint32_t group, uint64_t now)
{
	uint8_t message[8] = { type };

	put32(message + 4, group);
	seal(message, sizeof(message));
	return ncfg_iptv_hear(&table, link, 0x0a3d0015u, message, sizeof(message), now);
}

/* One record of version 3, with COUNT sources counted up from SOURCE and a word after. */
static size_t v3_message(uint8_t *message, uint8_t kind, uint32_t group, uint32_t source, unsigned count)
{
	const size_t length = 8u + 8u + 4u * count + 4u;
	unsigned     at;

	memset(message, 0, length);
	message[0] = 0x22;
	message[7] = 1;
	message[8] = kind;
	message[9] = 1;
	message[11] = (uint8_t)count;
	put32(message + 12, group);
	for (at = 0; at < count; at++) {
		put32(message + 16u + 4u * at, source + at);
	}
	seal(message, length);
	return length;
}

static int v3(unsigned link, uint32_t host, uint8_t kind, uint32_t group, unsigned sources, uint64_t now)
{
	uint8_t message[128];

	return ncfg_iptv_hear(&table, link, host, message, v3_message(message, kind, group, SENDER, sources), now);
}

static size_t groups(void)
{
	uint32_t all[NCFG_IPTV_GROUPS_MAX];

	return ncfg_iptv_groups(&table, all, NCFG_IPTV_GROUPS_MAX);
}

static void version_2(void)
{
	memset(&table, 0, sizeof(table));
	check(v2(1, 0x16, CHANNEL, 1000) && ncfg_iptv_wants(&table, 1, CHANNEL, SENDER) &&
	        !ncfg_iptv_wants(&table, 2, CHANNEL, SENDER),
	    "a channel joined on one network is wanted there, from any source");
	check(v2(1, 0x17, CHANNEL, 2000) && table.ask == CHANNEL && !ncfg_iptv_forget(&table, 3999) &&
	        ncfg_iptv_wants(&table, 1, CHANNEL, SENDER),
	    "left, whether another listens is asked, and it goes on for two seconds");
	(void)v2(1, 0x16, CHANNEL, 3000);
	check(!ncfg_iptv_forget(&table, 4000), "  for good, where one answers");
	(void)v2(1, 0x17, CHANNEL, 5000);
	check(ncfg_iptv_forget(&table, 7000) && groups() == 0, "  and ends where nobody does");
	check(!v2(1, 0x17, CHANNEL, 8000) && !table.ask, "a leaving of what nobody had says nothing");
	(void)v2(1, 0x16, CHANNEL, 10000);
	check(!ncfg_iptv_forget(&table, 9999 + NCFG_IPTV_HOLDS_MS) && ncfg_iptv_forget(&table, 10000 + NCFG_IPTV_HOLDS_MS),
	    "one that answers no more is forgotten after its time");
	check(!v2(1, 0x16, 0xe00000fbu, 1) && !v2(1, 0x16, 0xeffffffau, 1) && !v2(1, 0x16, 0xc0a80101u, 1) &&
	        table.count == 0u,
	    "what stays on a link, UPnP's group and no group at all are not carried");
}

static void version_3(void)
{
	uint32_t sources[NCFG_IPTV_SOURCES_MAX];
	size_t   count;

	memset(&table, 0, sizeof(table));
	(void)v3(1, 21, 4, CHANNEL, 0, 1000);
	(void)v3(1, 22, 4, CHANNEL, 0, 1000);
	check(v3(1, 21, 3, CHANNEL, 0, 2000) && ncfg_iptv_wants(&table, 1, CHANNEL, SENDER) && !table.ask,
	    "two watch: one leaving ends nothing");
	check(v3(1, 22, 3, CHANNEL, 0, 2000) && groups() == 0, "  and the last leaving ends it at once");
	(void)v3(1, 21, 5, OTHER, 2, 1000);
	check(ncfg_iptv_wants(&table, 1, OTHER, SENDER) && ncfg_iptv_wants(&table, 1, OTHER, SENDER + 1u) &&
	        !ncfg_iptv_wants(&table, 1, OTHER, SENDER + 2u) &&
	        !ncfg_iptv_asked(&table, OTHER, sources, &count) && count == 2u && sources[1] == SENDER + 1u,
	    "sources named are the ones wanted, and the ones asked for");
	(void)v3(2, 30, 1, OTHER, 1, 1000);
	check(!ncfg_iptv_asked(&table, OTHER, sources, &count) && count == 2u, "  each once, from two networks");
	(void)v3(1, 21, 6, OTHER, 1, 1000);
	check(!ncfg_iptv_wants(&table, 1, OTHER, SENDER) && ncfg_iptv_wants(&table, 1, OTHER, SENDER + 1u),
	    "  one let go is wanted no more");
	(void)v3(2, 30, 2, OTHER, 0, 1000);
	check(ncfg_iptv_asked(&table, OTHER, sources, &count) && count == 0u, "  and one who wants all is given all");
	(void)v3(1, 21, 5, OTHER, NCFG_IPTV_SOURCES_MAX + 1u, 1000);
	check(ncfg_iptv_wants(&table, 1, OTHER, 1), "more sources than there is room for are every source");
	ncfg_iptv_forget_link(&table, 1);
	check(table.count == 1u && table.listeners[0].link == 2u, "a network that went takes its listeners with it");
}

static void what_is_refused(void)
{
	uint8_t      message[128];
	const size_t length = v3_message(message, 5, OTHER, SENDER, 3);
	size_t       cut;
	unsigned     at;
	int          any = 0;

	memset(&table, 0, sizeof(table));
	for (cut = 0; cut < length; cut++) {
		uint8_t part[128];

		memcpy(part, message, cut);
		if (cut >= 8u) {
			seal(part, cut);
		}
		any |= ncfg_iptv_hear(&table, 1, 21, part, cut, 1);
	}
	check(!any && table.count == 0u, "a report cut short anywhere is taken for none");
	message[20] ^= 1u;
	check(!ncfg_iptv_hear(&table, 1, 21, message, length, 1), "  nor is one whose checksum is off");
	for (at = 0; at < 2u * NCFG_IPTV_GROUPS_MAX; at++) {
		(void)v2(1, 0x16, CHANNEL + 256u * at, 1);
	}
	check(groups() == NCFG_IPTV_GROUPS_MAX, "a device that joins everything gets the most there is, and no more");
	for (at = 0; at < 2u * NCFG_IPTV_LISTENERS_MAX; at++) {
		(void)v3(1, at + 1u, 4, CHANNEL, 0, 1);
	}
	check(table.count == NCFG_IPTV_LISTENERS_MAX && groups() == NCFG_IPTV_GROUPS_MAX,
	    "  and so do many devices");
}

int main(void)
{
	uint8_t question[12];

	version_2();
	version_3();
	what_is_refused();
	ncfg_iptv_question(CHANNEL, question);
	check(question[0] == 0x11 && question[1] == 10 && question[4] == 0xef && question[9] == 125 &&
	        !ncfg_iptv_hear(&table, 1, 1, question, sizeof(question), 1),
	    "a question is well formed, and is nobody's answer");
	printf("%d failed\n", failures);
	return failures != 0;
}
