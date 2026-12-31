/*
 * A neighbour discovery message, as `netcfgd-ipv6-relay` hears it (project.md 10.1179).
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   Any host on any of the links may send one, the uplink's included, and what follows its
 *   fixed part is options of the sender's own lengths, some of them kept and said again.
 *   The lengths and the checksum are put right first, or nothing past them would be reached.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   However many come, what is said again is itself a message that can be read, no longer
 *   than its room; no more is kept than there is room for; and no network is shared that is
 *   wider than any there is.
 */
#include "fuzz.h"

#include "ncfg/ipv6_relay.h"

#include <stdlib.h>
#include <string.h>

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const uint8_t own[16] = { 0xfe, 0x80, [15] = 1 };
	static const uint8_t mac[6] = { 2 };
	ncfg_relay_router_t  router;
	ncfg_nd_message_t    message;
	uint8_t              packet[2048];
	uint8_t              again[NCFG_RELAY_PACKET_MAX];
	uint64_t             now = 1000;
	size_t               at;

	(void)ncfg_nd_read(data, length, &message);
	memset(&router, 0, sizeof(router));
	while (length > 3u) {
		const size_t part = (((size_t)data[0] << 8) | data[1]) % (sizeof(packet) - 40u);
		const size_t take = part < length - 3u ? part : length - 3u;
		uint32_t     sum = (uint32_t)take + 58u;

		memset(packet, 0, 40);
		packet[0] = 0x60;
		packet[4] = (uint8_t)(take >> 8);
		packet[5] = (uint8_t)take;
		packet[6] = 58;
		packet[7] = 255;
		packet[8] = 0xfe;
		packet[9] = 0x80;
		packet[23] = data[2];
		memcpy(packet + 40, data + 3, take);
		if (take >= 8u) {
			packet[40] = (uint8_t)(133u + packet[40] % 4u);
			packet[41] = packet[42] = packet[43] = 0;
			for (at = 8; at < 40u + take; at++) {
				sum += at % 2u ? packet[at] : (uint32_t)packet[at] << 8;
			}
			while (sum >> 16) {
				sum = (sum & 0xffffu) + (sum >> 16);
			}
			packet[42] = (uint8_t)(~sum >> 8);
			packet[43] = (uint8_t)~sum;
		}
		if (ncfg_nd_read(packet, 40u + take, &message) && ncfg_relay_hear_router(&router, &message, now)) {
			const size_t said = ncfg_relay_build_router(&router, own, mac, NULL, data[2] & 1, now, again);

			if (said > sizeof(again) || !ncfg_nd_read(again, said, &message)) {
				abort();
			}
		}
		if (router.prefix_count > NCFG_RELAY_PREFIXES_MAX || router.extra_length > NCFG_RELAY_EXTRA_MAX) {
			abort();
		}
		for (at = 0; at < router.prefix_count; at++) {
			if (router.prefixes[at].length < 48u || router.prefixes[at].length > 128u ||
			    !ncfg_relay_shared(&router, router.prefixes[at].address)) {
				abort();
			}
		}
		now += 1000u;
		if (data[2] & 2) {
			ncfg_relay_expire(&router, now);
		}
		data += 3u + take;
		length -= 3u + take;
	}
	return 0;
}
