/*
 * A packet as `netcfgd-clat` translates it, either way (project.md 10.1181).
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   Whatever reaches this machine from the internet by IPv4 comes through here, as IPv6
 *   with headers of the sender's own lengths, and an error has another packet in it.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   What comes out is a packet that says its own length and its own version, no longer than
 *   its room, and one the other half can be given: the pieces a packet is cut into are none
 *   of them longer than it.
 */
#include "fuzz.h"

#include "ncfg/clat.h"

#include <stdlib.h>
#include <string.h>

#define MOST 2048u

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const unsigned lengths[] = { 96, 64, 56, 48, 40, 32, 0, 95 };
	static ncfg_clat_t    clat = { { 192, 0, 0, 2 }, { 0x20, 1, 0x0d, 0xb8, 0, 7, [15] = 9 },
		{ { 0, 0x64, 0xff, 0x9b }, 96 } };
	uint8_t               packet[MOST];
	uint8_t               out[MOST + NCFG_CLAT_GROWTH];
	uint8_t               piece[MOST];
	ncfg_clat_prefix_t    prefix;
	unsigned              lifetime;
	size_t                room;
	size_t                at = 0;
	size_t                got;

	if (length < 4u || length - 3u > MOST) {
		return 0;
	}
	(void)ncfg_clat_prefix_of_advert(data, length, &prefix, &lifetime);
	clat.provider.length = lengths[data[0] & 7u];
	room = data[0] & 8u ? data[1] : sizeof(out);
	length -= 3u;
	memcpy(packet, data + 3, length);
	/* Its ends put right by turns, or nothing past them would be reached. */
	if ((data[0] & 16u) && length >= 40u) {
		if (data[0] & 32u) {
			packet[0] = 0x45;
			packet[2] = (uint8_t)(length >> 8);
			packet[3] = (uint8_t)length;
			memcpy(packet + 12, clat.four, 4);
		} else {
			packet[0] = 0x60;
			packet[4] = (uint8_t)((length - 40u) >> 8);
			packet[5] = (uint8_t)(length - 40u);
			memcpy(packet + 8, clat.provider.address, 12);
			memcpy(packet + 24, clat.six, 16);
		}
	}
	got = ncfg_clat_to_six(&clat, packet, length, out, room);
	if (got && (got > room || out[0] >> 4 != 6 || (((size_t)out[4] << 8) | out[5]) + 40u != got)) {
		abort();
	}
	got = ncfg_clat_to_four(&clat, packet, length, out, room);
	if (got && (got > room || out[0] != 0x45 || (((size_t)out[2] << 8) | out[3]) != got)) {
		abort();
	}
	while ((got = ncfg_clat_part(packet, length, 1280u + data[2], &at, piece)) != 0u) {
		if (got > length || at > length) {
			abort();
		}
	}
	return 0;
}
