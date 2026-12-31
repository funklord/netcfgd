/*
 * messages.c -- neighbour discovery read and written, and what is known of routers and
 * hosts (ipv6_relay.h, project.md 10.1179). No socket and no clock of its own: everything
 * any host on a link can send comes through here.
 */
#include "ncfg/ipv6_relay.h"

#include <string.h>

#define HEAD       40u
#define ICMPV6     58u
#define HOP_LIMIT  255u
/* Options, by number (RFC 4861 4.6, 8106, 8781). */
#define SOURCE_MAC 1u
#define TARGET_MAC 2u
#define PREFIX     3u
#define MTU        5u
#define RDNSS      25u
#define DNSSL      31u
#define PREF64     38u
/* An assumed router's times, renewed at every look. */
#define ASSUMED_MS 1800000u

static const uint8_t nobody[16];
static const uint8_t every_host[16] = { 0xff, 0x02, [15] = 1 };
static const uint8_t every_router[16] = { 0xff, 0x02, [15] = 2 };

static uint32_t read_u32(const uint8_t *at)
{
	return (uint32_t)at[0] << 24 | (uint32_t)at[1] << 16 | (uint32_t)at[2] << 8 | at[3];
}

static void write_u32(uint8_t *at, uint32_t value)
{
	at[0] = (uint8_t)(value >> 24);
	at[1] = (uint8_t)(value >> 16);
	at[2] = (uint8_t)(value >> 8);
	at[3] = (uint8_t)value;
}

/* The checksum with the addresses and the length before it (RFC 8200 8.1); 0 over a whole
 * message that has a right one. */
static uint16_t checksum(const uint8_t *packet, size_t length)
{
	uint32_t sum = (uint32_t)length + ICMPV6;
	size_t   at;

	for (at = 8; at < HEAD + length; at++) {
		sum += at % 2u ? packet[at] : (uint32_t)packet[at] << 8;
	}
	while (sum >> 16) {
		sum = (sum & 0xffffu) + (sum >> 16);
	}
	return (uint16_t)~sum;
}

int ncfg_nd_read(const uint8_t *packet, size_t length, ncfg_nd_message_t *out)
{
	size_t payload;
	size_t fixed;
	size_t at;
	size_t wanted;

	memset(out, 0, sizeof(*out));
	if (length < HEAD + 8u || packet[0] >> 4 != 6u || packet[6] != ICMPV6 || packet[7] != HOP_LIMIT) {
		return 0;
	}
	payload = (size_t)packet[4] << 8 | packet[5];
	if (payload < 8u || HEAD + payload > length || checksum(packet, payload) != 0u) {
		return 0;
	}
	out->icmp = packet + HEAD;
	out->length = payload;
	out->type = out->icmp[0];
	memcpy(out->source, packet + 8, 16);
	memcpy(out->destination, packet + 24, 16);
	switch (out->type) {
	case NCFG_ND_ROUTER_SOLICIT:
		fixed = 8;
		wanted = SOURCE_MAC;
		break;
	case NCFG_ND_ROUTER_ADVERT:
		fixed = 16;
		wanted = SOURCE_MAC;
		break;
	case NCFG_ND_SOLICIT:
		fixed = 24;
		wanted = SOURCE_MAC;
		break;
	case NCFG_ND_ADVERT:
		fixed = 24;
		wanted = TARGET_MAC;
		break;
	default:
		return 0;
	}
	if (out->icmp[1] != 0u || payload < fixed) {
		return 0;
	}
	if (fixed == 24u) {
		memcpy(out->target, out->icmp + 8, 16);
		if (out->target[0] == 0xffu) {
			return 0;
		}
	}
	/* Only a router's own link-local address may say what a router says. */
	if (out->type == NCFG_ND_ROUTER_ADVERT &&
	    (out->source[0] != 0xfeu || (out->source[1] & 0xc0u) != 0x80u)) {
		return 0;
	}
	for (at = fixed; at < payload;) {
		size_t size;

		if (payload - at < 8u) {
			return 0;
		}
		size = (size_t)out->icmp[at + 1u] * 8u;
		if (size == 0u || size > payload - at) {
			return 0;
		}
		if (out->icmp[at] == wanted && size == 8u) {
			memcpy(out->hardware, out->icmp + at + 2u, 6);
			out->has_hardware = 1;
		}
		at += size;
	}
	return 1;
}

/* ---- the uplink's router ---------------------------------------------------- */

static uint64_t until(uint32_t seconds, uint64_t now_ms)
{
	return seconds == UINT32_MAX ? NCFG_RELAY_FOR_EVER : now_ms + (uint64_t)seconds * 1000u;
}

static uint32_t left_of(uint64_t until_ms, uint64_t now_ms)
{
	uint64_t seconds;

	if (until_ms == NCFG_RELAY_FOR_EVER) {
		return UINT32_MAX;
	}
	seconds = until_ms > now_ms ? (until_ms - now_ms) / 1000u : 0u;
	return seconds < UINT32_MAX ? (uint32_t)seconds : UINT32_MAX - 1u;
}

static int within(const uint8_t *address, const uint8_t *prefix, unsigned length)
{
	const unsigned whole = length / 8u;
	const unsigned rest = length % 8u;

	return memcmp(address, prefix, whole) == 0 &&
	    (rest == 0u || ((address[whole] ^ prefix[whole]) & (0xff00u >> rest) & 0xffu) == 0u);
}

static void hear_prefix(ncfg_relay_router_t *router, const uint8_t *option, uint64_t now_ms)
{
	const uint8_t        length = option[2];
	const uint8_t *const address = option + 16;
	ncfg_relay_prefix_t *one = NULL;
	size_t               at;

	/* Shorter than any network has, it would make strangers' addresses neighbours. */
	if (length < 48u || length > 128u || address[0] == 0xffu || address[0] == 0xfeu || address[0] == 0u) {
		return;
	}
	for (at = 0; at < router->prefix_count; at++) {
		if (router->prefixes[at].length == length && within(address, router->prefixes[at].address, length)) {
			one = &router->prefixes[at];
		}
	}
	if (!one) {
		if (router->prefix_count == NCFG_RELAY_PREFIXES_MAX) {
			return;
		}
		one = &router->prefixes[router->prefix_count++];
		memset(one, 0, sizeof(*one));
		for (at = 0; at < 16u; at++) {
			const unsigned bits = at * 8u < length ? length - (unsigned)at * 8u : 0u;

			one->address[at] = bits >= 8u ? address[at] : (uint8_t)(address[at] & (0xff00u >> bits));
		}
		one->length = length;
	}
	one->flags = option[3] & 0xc0u;
	one->valid_until = until(read_u32(option + 4), now_ms);
	one->preferred_until = until(read_u32(option + 8), now_ms);
}

int ncfg_relay_hear_router(ncfg_relay_router_t *router, const ncfg_nd_message_t *message, uint64_t now_ms)
{
	const uint8_t *const icmp = message->icmp;
	uint32_t             lifetime;
	size_t               at;

	if (message->type != NCFG_ND_ROUTER_ADVERT) {
		return 0;
	}
	if (router->heard != 1) {
		memset(router, 0, sizeof(*router));
	}
	lifetime = (uint32_t)icmp[6] << 8 | icmp[7];
	/* One that is no way to the internet, beside the one that is, changes nothing of it. */
	if (!router->heard || lifetime != 0u || memcmp(router->source, message->source, 16) == 0) {
		memcpy(router->source, message->source, 16);
		router->router_until = until(lifetime, now_ms);
		router->hop_limit = icmp[4];
		router->flags = icmp[5] & 0x18u;
		router->reachable = read_u32(icmp + 8);
		router->retransmit = read_u32(icmp + 12);
		router->extra_length = 0;
		for (at = 16; at < message->length; at += (size_t)icmp[at + 1u] * 8u) {
			const size_t size = (size_t)icmp[at + 1u] * 8u;

			if ((icmp[at] == MTU || icmp[at] == RDNSS || icmp[at] == DNSSL || icmp[at] == PREF64) &&
			    router->extra_length + size <= NCFG_RELAY_EXTRA_MAX) {
				memcpy(router->extra + router->extra_length, icmp + at, size);
				router->extra_length += size;
			}
		}
	}
	router->heard = 1;
	for (at = 16; at < message->length; at += (size_t)icmp[at + 1u] * 8u) {
		if (icmp[at] == PREFIX && icmp[at + 1u] == 4u) {
			hear_prefix(router, icmp + at, now_ms);
		}
	}
	return 1;
}

void ncfg_relay_assume(ncfg_relay_router_t *router, const uint8_t address[16], uint64_t now_ms)
{
	uint8_t option[32];

	if (router->heard == 1) {
		return;
	}
	memset(option, 0, sizeof(option));
	option[2] = 64;
	option[3] = 0xc0u;
	write_u32(option + 4, ASSUMED_MS / 1000u);
	write_u32(option + 8, ASSUMED_MS / 1000u);
	memcpy(option + 16, address, 16);
	router->heard = 2;
	router->hop_limit = 64;
	router->router_until = now_ms + ASSUMED_MS;
	hear_prefix(router, option, now_ms);
}

void ncfg_relay_expire(ncfg_relay_router_t *router, uint64_t now_ms)
{
	size_t at = 0;

	while (at < router->prefix_count) {
		if (router->prefixes[at].valid_until <= now_ms) {
			router->prefixes[at] = router->prefixes[--router->prefix_count];
		} else {
			at++;
		}
	}
}

int ncfg_relay_shared(const ncfg_relay_router_t *router, const uint8_t address[16])
{
	size_t at;

	for (at = 0; at < router->prefix_count; at++) {
		if (within(address, router->prefixes[at].address, router->prefixes[at].length)) {
			return 1;
		}
	}
	return 0;
}

/* ---- hosts ------------------------------------------------------------------- */

ncfg_relay_host_t *ncfg_relay_find(ncfg_relay_hosts_t *table, const uint8_t address[16])
{
	size_t at;

	for (at = 0; at < table->count; at++) {
		if (memcmp(table->hosts[at].address, address, 16) == 0) {
			return &table->hosts[at];
		}
	}
	return NULL;
}

ncfg_relay_host_t *ncfg_relay_seen(ncfg_relay_hosts_t *table, const uint8_t address[16], unsigned link,
    int sure, uint64_t now_ms)
{
	ncfg_relay_host_t *host = ncfg_relay_find(table, address);

	if (host && host->link != link && !sure && now_ms - host->seen_ms < NCFG_RELAY_FRESH_MS) {
		return NULL;
	}
	if (!host) {
		if (table->count == NCFG_RELAY_HOSTS_MAX) {
			return NULL;
		}
		host = &table->hosts[table->count++];
		memset(host, 0, sizeof(*host));
		memcpy(host->address, address, 16);
	}
	host->link = link;
	host->seen_ms = now_ms;
	host->misses = 0;
	return host;
}

void ncfg_relay_forget(ncfg_relay_hosts_t *table, ncfg_relay_host_t *host)
{
	*host = table->hosts[--table->count];
}

/* ---- messages written -------------------------------------------------------- */

static size_t finish(uint8_t *out, size_t length, const uint8_t *source, const uint8_t *to)
{
	uint16_t sum;

	memset(out, 0, 8);
	out[0] = 0x60;
	out[4] = (uint8_t)(length >> 8);
	out[5] = (uint8_t)length;
	out[6] = ICMPV6;
	out[7] = HOP_LIMIT;
	memcpy(out + 8, source, 16);
	memcpy(out + 24, to, 16);
	out[HEAD + 2u] = out[HEAD + 3u] = 0;
	sum = checksum(out, length);
	out[HEAD + 2u] = (uint8_t)(sum >> 8);
	out[HEAD + 3u] = (uint8_t)sum;
	return HEAD + length;
}

static void write_mac(uint8_t *option, uint8_t kind, const uint8_t mac[6])
{
	option[0] = kind;
	option[1] = 1;
	memcpy(option + 2, mac, 6);
}

size_t ncfg_nd_build_solicit(const uint8_t source[16], const uint8_t mac[6], const uint8_t target[16],
    uint8_t out[NCFG_RELAY_PACKET_MAX])
{
	/* Where whoever has the address listens for being asked (RFC 4291 2.7.1). */
	uint8_t to[16] = { 0xff, 0x02, [11] = 1, [12] = 0xff };

	memcpy(to + 13, target + 13, 3);
	memset(out + HEAD, 0, 32);
	out[HEAD] = NCFG_ND_SOLICIT;
	memcpy(out + HEAD + 8, target, 16);
	write_mac(out + HEAD + 24, SOURCE_MAC, mac);
	return finish(out, 32, source, to);
}

size_t ncfg_nd_build_advert(const uint8_t source[16], const uint8_t mac[6], const uint8_t to[16],
    const uint8_t target[16], uint8_t out[NCFG_RELAY_PACKET_MAX])
{
	const int asker = memcmp(to, nobody, 16) != 0;

	memset(out + HEAD, 0, 32);
	out[HEAD] = NCFG_ND_ADVERT;
	/* From a router, asked for; and not "forget what you knew", which is the owner's to say. */
	out[HEAD + 4u] = asker ? 0xc0u : 0x80u;
	memcpy(out + HEAD + 8, target, 16);
	write_mac(out + HEAD + 24, TARGET_MAC, mac);
	return finish(out, 32, source, asker ? to : every_host);
}

size_t ncfg_nd_build_router_solicit(const uint8_t source[16], uint8_t out[NCFG_RELAY_PACKET_MAX])
{
	memset(out + HEAD, 0, 8);
	out[HEAD] = NCFG_ND_ROUTER_SOLICIT;
	return finish(out, 8, source, every_router);
}

size_t ncfg_relay_build_router(const ncfg_relay_router_t *router, const uint8_t source[16],
    const uint8_t mac[6], const uint8_t *to, int withdrawn, uint64_t now_ms,
    uint8_t out[NCFG_RELAY_PACKET_MAX])
{
	const uint32_t lifetime = withdrawn ? 0u : left_of(router->router_until, now_ms);
	uint8_t *const icmp = out + HEAD;
	size_t         length = 16;
	size_t         at;

	memset(icmp, 0, 16);
	icmp[0] = NCFG_ND_ROUTER_ADVERT;
	icmp[4] = router->hop_limit;
	icmp[5] = router->flags;
	icmp[6] = (uint8_t)((lifetime < 0xffffu ? lifetime : 0xffffu) >> 8);
	icmp[7] = (uint8_t)(lifetime < 0xffffu ? lifetime : 0xffffu);
	write_u32(icmp + 8, router->reachable);
	write_u32(icmp + 12, router->retransmit);
	write_mac(icmp + length, SOURCE_MAC, mac);
	length += 8;
	for (at = 0; at < router->prefix_count; at++) {
		const ncfg_relay_prefix_t *one = &router->prefixes[at];

		memset(icmp + length, 0, 32);
		icmp[length] = PREFIX;
		icmp[length + 1u] = 4;
		icmp[length + 2u] = one->length;
		icmp[length + 3u] = one->flags;
		write_u32(icmp + length + 4, left_of(one->valid_until, now_ms));
		write_u32(icmp + length + 8, withdrawn ? 0u : left_of(one->preferred_until, now_ms));
		memcpy(icmp + length + 16, one->address, 16);
		length += 32;
	}
	if (!withdrawn) {
		memcpy(icmp + length, router->extra, router->extra_length);
		length += router->extra_length;
	}
	return finish(out, length, source, to ? to : every_host);
}
