/*
 * ipv6_relay_test.c -- neighbour discovery read and written, and what is believed of hosts
 * (project.md 10.1179). The sockets, the routes and the hosts are tests/live/ipv6_relay.sh's.
 */
#include "ncfg/ipv6_relay.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static int                 failures;
static ncfg_relay_router_t router;
static ncfg_relay_hosts_t  hosts;
static uint8_t             packet[NCFG_RELAY_PACKET_MAX];
static const uint8_t       mac[6] = { 2, 0, 0, 0, 0, 7 };

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static const uint8_t *ip(const char *text)
{
	static uint8_t bytes[4][16];
	static size_t  next;
	uint8_t       *out = bytes[next++ % 4u];

	(void)inet_pton(AF_INET6, text, out);
	return out;
}

/* The checksum, put right after a change. */
static void seal(size_t length)
{
	uint32_t sum = (uint32_t)(length - 40u) + 58u;
	size_t   at;

	packet[42] = packet[43] = 0;
	for (at = 8; at < length; at++) {
		sum += at % 2u ? packet[at] : (uint32_t)packet[at] << 8;
	}
	while (sum >> 16) {
		sum = (sum & 0xffffu) + (sum >> 16);
	}
	packet[42] = (uint8_t)(~sum >> 8);
	packet[43] = (uint8_t)~sum;
}

/* What a router says, by the same hands that say it again: then changed where asked. */
static size_t advert(const char *source, const char *prefix, uint32_t lifetime_ms, uint32_t valid_ms)
{
	ncfg_relay_router_t says;

	memset(&says, 0, sizeof(says));
	says.router_until = lifetime_ms;
	says.hop_limit = 64;
	says.prefix_count = 1;
	memcpy(says.prefixes[0].address, ip(prefix), 16);
	says.prefixes[0].length = 64;
	says.prefixes[0].flags = 0xc0;
	says.prefixes[0].valid_until = valid_ms;
	says.prefixes[0].preferred_until = valid_ms / 2u;
	return ncfg_relay_build_router(&says, ip(source), mac, NULL, 0, 0, packet);
}

static int hear(size_t length, uint64_t now)
{
	ncfg_nd_message_t message;

	return ncfg_nd_read(packet, length, &message) && ncfg_relay_hear_router(&router, &message, now);
}

static void messages(void)
{
	ncfg_nd_message_t message;
	size_t            length = ncfg_nd_build_solicit(ip("fe80::1"), mac, ip("2001:db8:7::12:3456"), packet);
	size_t            cut;
	int               read = 0;

	check(ncfg_nd_read(packet, length, &message) && message.type == NCFG_ND_SOLICIT &&
	        memcmp(message.target, ip("2001:db8:7::12:3456"), 16) == 0 && message.has_hardware &&
	        memcmp(message.hardware, mac, 6) == 0 && memcmp(message.destination, ip("ff02::1:ff12:3456"), 16) == 0,
	    "a question is read as it was written, to where its owner listens");
	for (cut = 0; cut < length; cut++) {
		uint8_t part[128];

		memcpy(part, packet, cut);
		read |= ncfg_nd_read(part, cut, &message);
	}
	check(!read, "  and cut short anywhere it is none");
	packet[7] = 254;
	check(!ncfg_nd_read(packet, length, &message), "  nor is one that has passed a router");
	packet[7] = 255;
	packet[60] ^= 1u;
	check(!ncfg_nd_read(packet, length, &message), "  nor one whose checksum is off");
	packet[60] ^= 1u;
	packet[40 + 24 + 1] = 0;
	seal(length);
	check(!ncfg_nd_read(packet, length, &message), "  nor one with an option of no length");
	packet[40 + 24 + 1] = 2;
	seal(length);
	check(!ncfg_nd_read(packet, length, &message), "  nor one with an option longer than itself");

	length = ncfg_nd_build_advert(ip("fe80::1"), mac, ip("fe80::2"), ip("2001:db8:7::5"), packet);
	check(ncfg_nd_read(packet, length, &message) && message.type == NCFG_ND_ADVERT &&
	        message.icmp[4] == 0xc0u && memcmp(message.destination, ip("fe80::2"), 16) == 0,
	    "an answer goes to who asked, and overrides nothing");
	length = ncfg_nd_build_advert(ip("fe80::1"), mac, ip("::"), ip("2001:db8:7::5"), packet);
	check(ncfg_nd_read(packet, length, &message) && message.icmp[4] == 0x80u &&
	        memcmp(message.destination, ip("ff02::1"), 16) == 0, "  and to all where who asked has no address yet");
	length = advert("2001:db8:7::1", "2001:db8:7::", 1000, 1000);
	check(!ncfg_nd_read(packet, length, &message), "no router speaks from an address that is not link-local");
}

static void routers(void)
{
	ncfg_nd_message_t message;
	size_t            length;

	memset(&router, 0, sizeof(router));
	length = advert("fe80::a", "2001:db8:7::", 1800000, 86400000);
	packet[45] = 0xc8; /* use DHCPv6, for both; and preferred to others */
	seal(length);
	check(hear(length, 5000) && router.prefix_count == 1u && ncfg_relay_shared(&router, ip("2001:db8:7::ffff:1")) &&
	        !ncfg_relay_shared(&router, ip("2001:db8:7:1::1")), "a router's /64 is what is shared");
	length = ncfg_relay_build_router(&router, ip("fe80::b"), mac, NULL, 0, 605000, packet);
	check(ncfg_nd_read(packet, length, &message) && message.icmp[5] == 0x08u && message.icmp[6] == 1200u >> 8 &&
	        message.icmp[7] == (1200u & 0xffu), "said again ten minutes later it has ten less, and no DHCPv6");
	length = ncfg_relay_build_router(&router, ip("fe80::b"), mac, NULL, 1, 605000, packet);
	check(ncfg_nd_read(packet, length, &message) && message.icmp[6] == 0u && message.icmp[7] == 0u &&
	        memcmp(message.icmp + 16 + 8 + 8, "\0\0\0\0", 4) == 0, "  and taken back, it is no router and nothing new");
	check(hear(advert("fe80::c", "fd00:7::", 0, 86400000), 6000) && router.prefix_count == 2u &&
	        router.router_until == 1805000u, "one that is no way out adds its network, and takes no way away");
	check(hear(advert("fe80::a", "2001:db8:7::", 0, 0), 7000) && router.router_until == 7000u,
	    "  but the one that was may say it is not any more");
	ncfg_relay_expire(&router, 7001);
	check(router.prefix_count == 1u && !ncfg_relay_shared(&router, ip("2001:db8:7::1")), "    nor its network");
	length = advert("fe80::a", "2001::", 1000, 1000);
	packet[40 + 16 + 8 + 2] = 16;
	seal(length);
	check(hear(length, 8000) && router.prefix_count == 1u, "half the internet is nobody's network to share");

	memset(&router, 0, sizeof(router));
	ncfg_relay_assume(&router, ip("2001:db8:9::55"), 1000);
	check(router.heard == 2 && ncfg_relay_shared(&router, ip("2001:db8:9::1")), "a modem's own address says which /64");
	check(hear(advert("fe80::a", "2001:db8:7::", 1000, 1000), 2000) && router.heard == 1 && router.prefix_count == 1u &&
	        ncfg_relay_shared(&router, ip("2001:db8:7::1")), "  until a router does");
}

static void who_is_where(void)
{
	ncfg_relay_host_t *host;
	uint8_t            address[16];
	unsigned           at;

	memset(&hosts, 0, sizeof(hosts));
	host = ncfg_relay_seen(&hosts, ip("2001:db8:7::5"), 1, 0, 1000);
	check(host && host->link == 1u && host->routed == 0u, "a host is where it was seen");
	check(!ncfg_relay_seen(&hosts, ip("2001:db8:7::5"), 2, 0, 30999), "  and is not believed elsewhere at once");
	host = ncfg_relay_seen(&hosts, ip("2001:db8:7::5"), 2, 0, 31000);
	check(host && host->link == 2u && hosts.count == 1u, "  though it is later");
	host = ncfg_relay_seen(&hosts, ip("2001:db8:7::5"), 1, 1, 31001);
	check(host && host->link == 1u, "  or at once where nobody has it where it was");
	memcpy(address, ip("2001:db8:7:0:1::"), 16);
	for (at = 0; at < NCFG_RELAY_HOSTS_MAX; at++) {
		address[14] = (uint8_t)(at >> 8);
		address[15] = (uint8_t)at;
		host = ncfg_relay_seen(&hosts, address, 1, 0, 1);
	}
	check(!host && hosts.count == NCFG_RELAY_HOSTS_MAX && ncfg_relay_find(&hosts, ip("2001:db8:7::5")),
	    "there is room for so many, and those there stay");
	ncfg_relay_forget(&hosts, ncfg_relay_find(&hosts, ip("2001:db8:7::5")));
	check(!ncfg_relay_find(&hosts, ip("2001:db8:7::5")) && ncfg_relay_seen(&hosts, address, 1, 0, 1),
	    "  and one forgotten makes room");
}

int main(void)
{
	messages();
	routers();
	who_is_where();
	printf("%s\n", failures ? "ipv6_relay_test: FAILED" : "ipv6_relay_test: all checks passed");
	return failures != 0;
}
