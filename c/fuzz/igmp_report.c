/*
 * An IGMP message, as `netcfgd-iptv` hears it on a LAN (project.md 10.1178).
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   Any device on the LAN may send one, and a version 3 report is a count of records,
 *   each with a count of sources and of words after them: three lengths of the sender's
 *   own choosing. The checksum is put right first, or nothing past it would be reached.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   However many messages come, the table holds no more than its room, no group that is
 *   not carried, and no listener with nothing listened to.
 */
#include "fuzz.h"

#include "ncfg/iptv.h"

#include <stdlib.h>
#include <string.h>

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static ncfg_iptv_table_t table;
	uint8_t                  message[2048];
	uint32_t                 groups[NCFG_IPTV_GROUPS_MAX];
	uint32_t                 sources[NCFG_IPTV_SOURCES_MAX];
	size_t                   count;
	size_t                   at;

	memset(&table, 0, sizeof(table));
	while (length > 3u) {
		const size_t part = (((size_t)data[0] << 8) | data[1]) % sizeof(message);
		const size_t take = part < length - 3u ? part : length - 3u;
		uint32_t     sum = 0;

		memcpy(message, data + 3, take);
		if (take >= 8u) {
			message[2] = message[3] = 0;
			for (at = 0; at < take; at++) {
				sum += at % 2u ? message[at] : (uint32_t)message[at] << 8;
				sum = (sum & 0xffffu) + (sum >> 16);
			}
			message[2] = (uint8_t)(~sum >> 8);
			message[3] = (uint8_t)~sum;
		}
		(void)ncfg_iptv_hear(&table, data[2] % 3u, data[2] / 3u, message, take, 1000u);
		data += 3u + take;
		length -= 3u + take;
	}
	if (table.count > NCFG_IPTV_LISTENERS_MAX) {
		abort();
	}
	for (at = 0; at < table.count; at++) {
		if (!ncfg_iptv_carried(table.listeners[at].group) ||
		    (!table.listeners[at].any && table.listeners[at].source_count == 0u) ||
		    table.listeners[at].source_count > NCFG_IPTV_SOURCES_MAX) {
			abort();
		}
	}
	count = ncfg_iptv_groups(&table, groups, NCFG_IPTV_GROUPS_MAX);
	for (at = 0; at < count; at++) {
		size_t named = 0;

		if (!ncfg_iptv_asked(&table, groups[at], sources, &named) && named == 0u) {
			abort(); /* a group nobody listens to */
		}
	}
	return 0;
}
