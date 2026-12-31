/*
 * listeners.c -- who listens to what, from the IGMP heard on the LANs (iptv.h, RFC 2236,
 * RFC 3376). No socket and no clock in it.
 */
#include "ncfg/iptv.h"

#include <string.h>

#define IGMP_V1_REPORT 0x12u
#define IGMP_V2_REPORT 0x16u
#define IGMP_V2_LEAVE  0x17u
#define IGMP_V3_REPORT 0x22u
#define IGMP_QUERY     0x11u

/* A version 3 record's kinds. */
enum { IS_INCLUDE = 1, IS_EXCLUDE, TO_INCLUDE, TO_EXCLUDE, ALLOW, BLOCK };

static uint32_t read32(const uint8_t *at)
{
	return ((uint32_t)at[0] << 24) | ((uint32_t)at[1] << 16) | ((uint32_t)at[2] << 8) | at[3];
}

static uint16_t checksum(const uint8_t *message, size_t length)
{
	uint32_t sum = 0;
	size_t   at;

	for (at = 0; at < length; at++) {
		sum += at % 2u ? message[at] : (uint32_t)message[at] << 8;
		sum = (sum & 0xffffu) + (sum >> 16);
	}
	return (uint16_t)~sum;
}

int ncfg_iptv_carried(uint32_t group)
{
	return (group >> 28) == 0xeu && (group >> 8) != 0xe00000u && (group >> 8) != 0xefffffu;
}

static ncfg_iptv_listener_t *listener(ncfg_iptv_table_t *table, unsigned link, uint32_t group, uint32_t host)
{
	size_t at;

	for (at = 0; at < table->count; at++) {
		ncfg_iptv_listener_t *one = &table->listeners[at];

		if (one->link == link && one->group == group && one->host == host) {
			return one;
		}
	}
	return NULL;
}

static ncfg_iptv_listener_t *listener_or_new(ncfg_iptv_table_t *table, unsigned link, uint32_t group,
    uint32_t host)
{
	ncfg_iptv_listener_t *one = listener(table, link, group, host);
	uint32_t              groups[NCFG_IPTV_GROUPS_MAX];
	size_t                count;
	size_t                at;

	if (one || table->count == NCFG_IPTV_LISTENERS_MAX) {
		return one;
	}
	count = ncfg_iptv_groups(table, groups, NCFG_IPTV_GROUPS_MAX);
	for (at = 0; at < count && groups[at] != group; at++) {
	}
	if (at == NCFG_IPTV_GROUPS_MAX) {
		return NULL;
	}
	one = &table->listeners[table->count++];
	memset(one, 0, sizeof(*one));
	one->link = link;
	one->group = group;
	one->host = host;
	return one;
}

static void drop(ncfg_iptv_table_t *table, ncfg_iptv_listener_t *one)
{
	*one = table->listeners[--table->count];
}

static size_t source_at(const ncfg_iptv_listener_t *one, uint32_t source)
{
	size_t at;

	for (at = 0; at < one->source_count && one->sources[at] != source; at++) {
	}
	return at;
}

static void add_sources(ncfg_iptv_listener_t *one, const uint8_t *sources, size_t count)
{
	size_t at;

	for (at = 0; !one->any && at < count; at++) {
		const uint32_t source = read32(sources + 4u * at);

		if (source_at(one, source) < one->source_count) {
			continue;
		}
		if (one->source_count == NCFG_IPTV_SOURCES_MAX) {
			one->any = 1;
			return;
		}
		one->sources[one->source_count++] = source;
	}
}

static int record(ncfg_iptv_table_t *table, unsigned link, uint32_t host, uint8_t kind, uint32_t group,
    const uint8_t *sources, size_t count, uint64_t now_ms)
{
	ncfg_iptv_listener_t *one = listener(table, link, group, host);
	size_t                at;

	if (kind == BLOCK) {
		if (!one || one->any) {
			return one != NULL;
		}
		for (at = 0; at < count; at++) {
			const size_t found = source_at(one, read32(sources + 4u * at));

			if (found < one->source_count) {
				one->sources[found] = one->sources[--one->source_count];
			}
		}
		if (one->source_count == 0u) {
			drop(table, one);
		}
		return 1;
	}
	if ((kind == IS_INCLUDE || kind == TO_INCLUDE) && count == 0u) {
		if (one) {
			drop(table, one);
		}
		return one != NULL;
	}
	if (kind == ALLOW && count == 0u) {
		return 0;
	}
	one = listener_or_new(table, link, group, host);
	if (!one) {
		return 0;
	}
	if (kind == IS_EXCLUDE || kind == TO_EXCLUDE) {
		one->any = 1;
		one->source_count = 0;
	} else {
		if (kind != ALLOW) {
			one->any = 0;
			one->source_count = 0;
		}
		add_sources(one, sources, count);
	}
	one->until_ms = now_ms + NCFG_IPTV_HOLDS_MS;
	return 1;
}

static int hear_v3(ncfg_iptv_table_t *table, unsigned link, uint32_t host, const uint8_t *message,
    size_t length, uint64_t now_ms)
{
	size_t records = ((size_t)message[6] << 8) | message[7];
	size_t at = 8u;
	int    changed = 0;

	/* Whole, or none of it is taken. */
	for (; records > 0u; records--) {
		size_t sources;

		if (length - at < 8u) {
			return 0;
		}
		sources = ((size_t)message[at + 2u] << 8) | message[at + 3u];
		at += 8u;
		if ((length - at) / 4u < sources + message[at - 7u]) {
			return 0;
		}
		at += 4u * (sources + message[at - 7u]);
	}
	records = ((size_t)message[6] << 8) | message[7];
	for (at = 8u; records > 0u; records--) {
		const uint8_t  kind = message[at];
		const size_t   more = message[at + 1u];
		const size_t   sources = ((size_t)message[at + 2u] << 8) | message[at + 3u];
		const uint32_t group = read32(message + at + 4u);

		if (kind >= IS_INCLUDE && kind <= BLOCK && ncfg_iptv_carried(group)) {
			changed |= record(table, link, host, kind, group, message + at + 8u, sources, now_ms);
		}
		at += 8u + 4u * (sources + more);
	}
	return changed;
}

int ncfg_iptv_hear(ncfg_iptv_table_t *table, unsigned link, uint32_t host, const uint8_t *message,
    size_t length, uint64_t now_ms)
{
	ncfg_iptv_listener_t *one;
	uint32_t              group;

	table->ask = 0;
	if (length < 8u || checksum(message, length) != 0u) {
		return 0;
	}
	if (message[0] == IGMP_V3_REPORT) {
		return hear_v3(table, link, host, message, length, now_ms);
	}
	group = read32(message + 4);
	if (!ncfg_iptv_carried(group)) {
		return 0;
	}
	if (message[0] == IGMP_V1_REPORT || message[0] == IGMP_V2_REPORT) {
		one = listener_or_new(table, link, group, 0);
		if (one) {
			one->any = 1;
			one->until_ms = now_ms + NCFG_IPTV_HOLDS_MS;
		}
		return one != NULL;
	}
	if (message[0] == IGMP_V2_LEAVE) {
		/* Another may have kept quiet because this one answered. */
		one = listener(table, link, group, 0);
		if (one) {
			table->ask = group;
			if (one->until_ms > now_ms + NCFG_IPTV_LAST_MS) {
				one->until_ms = now_ms + NCFG_IPTV_LAST_MS;
			}
		}
		return one != NULL;
	}
	return 0;
}

int ncfg_iptv_forget(ncfg_iptv_table_t *table, uint64_t now_ms)
{
	size_t at = 0;
	int    any = 0;

	while (at < table->count) {
		if (table->listeners[at].until_ms <= now_ms) {
			drop(table, &table->listeners[at]);
			any = 1;
		} else {
			at++;
		}
	}
	return any;
}

void ncfg_iptv_forget_link(ncfg_iptv_table_t *table, unsigned link)
{
	size_t at = 0;

	while (at < table->count) {
		if (table->listeners[at].link == link) {
			drop(table, &table->listeners[at]);
		} else {
			at++;
		}
	}
}

size_t ncfg_iptv_groups(const ncfg_iptv_table_t *table, uint32_t *out, size_t room)
{
	size_t count = 0;
	size_t at;
	size_t one;

	for (at = 0; at < table->count; at++) {
		for (one = 0; one < count && out[one] != table->listeners[at].group; one++) {
		}
		if (one == count && count < room) {
			out[count++] = table->listeners[at].group;
		}
	}
	return count;
}

int ncfg_iptv_asked(const ncfg_iptv_table_t *table, uint32_t group, uint32_t *sources, size_t *count)
{
	size_t at;
	size_t source;
	size_t one;

	*count = 0;
	for (at = 0; at < table->count; at++) {
		if (table->listeners[at].group != group) {
			continue;
		}
		if (table->listeners[at].any) {
			*count = 0;
			return 1;
		}
		for (source = 0; source < table->listeners[at].source_count; source++) {
			for (one = 0; one < *count && sources[one] != table->listeners[at].sources[source]; one++) {
			}
			if (one < *count) {
				continue;
			}
			if (*count == NCFG_IPTV_SOURCES_MAX) {
				*count = 0;
				return 1;
			}
			sources[(*count)++] = table->listeners[at].sources[source];
		}
	}
	return 0;
}

int ncfg_iptv_wants(const ncfg_iptv_table_t *table, unsigned link, uint32_t group, uint32_t source)
{
	size_t at;

	for (at = 0; at < table->count; at++) {
		const ncfg_iptv_listener_t *one = &table->listeners[at];

		if (one->link == link && one->group == group &&
		    (one->any || source_at(one, source) < one->source_count)) {
			return 1;
		}
	}
	return 0;
}

void ncfg_iptv_question(uint32_t group, uint8_t out[12])
{
	uint16_t sum;

	memset(out, 0, 12u);
	out[0] = IGMP_QUERY;
	out[1] = group ? 10u : 100u; /* tenths of a second to answer in */
	out[4] = (uint8_t)(group >> 24);
	out[5] = (uint8_t)(group >> 16);
	out[6] = (uint8_t)(group >> 8);
	out[7] = (uint8_t)group;
	out[8] = 2; /* heard twice before it is given up */
	out[9] = (uint8_t)(NCFG_IPTV_ASK_MS / 1000u);
	sum = checksum(out, 12u);
	out[2] = (uint8_t)(sum >> 8);
	out[3] = (uint8_t)sum;
}
