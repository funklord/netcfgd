/*
 * translate.c -- one packet, from IPv4 to IPv6 and back (clat.h; RFC 7915).
 *
 * Everything read here a stranger may have written: each length is checked against what is
 * there before it is used, and nothing is kept from one packet to the next.
 *
 * A packet inside an ICMP error is translated by the same two functions, with INNER set: it
 * may be cut short, and it holds no error itself.
 */
#include "ncfg/clat.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#define FOUR_HEADER     20u
#define SIX_HEADER      40u
#define FRAGMENT_HEADER 8u
#define ICMP_HEADER     8u
#define ICMP4           1u
#define TCP             6u
#define UDP             17u
#define ICMP6           58u
/* An ICMPv6 error is no longer than this, whatever it is about (RFC 4443 2.4). */
#define ERROR_MAX       1280u
#define EXTENSIONS_MAX  8

/* Who an error is from when it is from a router with no IPv4 address (RFC 7600 4.8). */
static const uint8_t some_router[4] = { 192, 0, 0, 8 };

static uint16_t get16(const uint8_t *at)
{
	return (uint16_t)(at[0] << 8 | at[1]);
}

static void put16(uint8_t *at, uint32_t value)
{
	at[0] = (uint8_t)(value >> 8);
	at[1] = (uint8_t)value;
}

/* ---- checksums ------------------------------------------------------------- */

static uint32_t sum(uint32_t so_far, const uint8_t *data, size_t length)
{
	size_t at;

	for (at = 0; at + 1u < length; at += 2u) {
		so_far += get16(data + at);
	}
	return at < length ? so_far + ((uint32_t)data[at] << 8) : so_far;
}

static uint16_t fold(uint32_t value)
{
	while (value >> 16) {
		value = (value & 0xffffu) + (value >> 16);
	}
	return (uint16_t)value;
}

/* A checksum with WAS in it put right for IS: both are sums of what it covers. */
static uint16_t mended(uint16_t checksum, uint32_t was, uint32_t is)
{
	return (uint16_t)~fold((uint32_t)(uint16_t)~checksum + (uint16_t)~fold(was) + fold(is));
}

/* What IPv6 puts under a checksum beside the message itself. */
static uint32_t pseudo_six(const uint8_t *addresses, size_t length, unsigned protocol)
{
	return sum(0, addresses, 32) + (uint32_t)(length >> 16) + (uint32_t)(length & 0xffffu) + protocol;
}

/* TCP's or UDP's, whose cover differs by the addresses alone. BODY may be cut short. */
static void mend_transport(uint8_t *body, size_t have, unsigned protocol, uint32_t was, uint32_t is)
{
	const size_t at = protocol == TCP ? 16u : 6u;
	uint16_t     checksum;

	if ((protocol != TCP && protocol != UDP) || have < at + 2u) {
		return;
	}
	checksum = get16(body + at);
	if (protocol == UDP && checksum == 0u) {
		return; /* none, which only IPv4 has: the caller's to see to */
	}
	checksum = mended(checksum, was, is);
	put16(body + at, protocol == UDP && checksum == 0u ? 0xffffu : checksum);
}

/* ---- addresses ------------------------------------------------------------- */

static int length_known(unsigned length)
{
	return length == 96u || (length >= 32u && length <= 64u && length % 8u == 0u);
}

/* RFC 6052 2.2: the four octets follow the prefix, and step over the ninth. */
static void embed(const ncfg_clat_prefix_t *prefix, const uint8_t four[4], uint8_t out[16])
{
	size_t at = prefix->length / 8u;
	size_t one;

	memset(out, 0, 16);
	memcpy(out, prefix->address, at);
	for (one = 0; one < 4u; one++) {
		if (at == 8u) {
			at++;
		}
		out[at++] = four[one];
	}
}

static int extract(const ncfg_clat_prefix_t *prefix, const uint8_t address[16], uint8_t four[4])
{
	size_t at = prefix->length / 8u;
	size_t one;

	if (memcmp(address, prefix->address, at) != 0) {
		return 0;
	}
	for (one = 0; one < 4u; one++) {
		if (at == 8u) {
			at++;
		}
		four[one] = address[at++];
	}
	return 1;
}

static void to_six(const ncfg_clat_t *clat, const uint8_t four[4], uint8_t out[16])
{
	if (memcmp(four, clat->four, 4) == 0) {
		memcpy(out, clat->six, 16);
	} else {
		embed(&clat->provider, four, out);
	}
}

static int to_four(const ncfg_clat_t *clat, const uint8_t six[16], uint8_t out[4])
{
	if (memcmp(six, clat->six, 16) == 0) {
		memcpy(out, clat->four, 4);
		return 1;
	}
	return extract(&clat->provider, six, out);
}

int ncfg_clat_prefix_parse(const char *text, ncfg_clat_prefix_t *out)
{
	char        address[INET6_ADDRSTRLEN];
	const char *slash = text ? strchr(text, '/') : NULL;
	char       *end = NULL;
	long        length;

	if (!slash || (size_t)(slash - text) >= sizeof(address) || slash[1] < '0' || slash[1] > '9') {
		return 0;
	}
	memcpy(address, text, (size_t)(slash - text));
	address[slash - text] = '\0';
	length = strtol(slash + 1, &end, 10);
	memset(out, 0, sizeof(*out));
	if (*end || length < 0 || !length_known((unsigned)length) ||
	    inet_pton(AF_INET6, address, out->address) != 1) {
		return 0;
	}
	out->length = (unsigned)length;
	memset(out->address + length / 8, 0, 16u - (size_t)length / 8u);
	return 1;
}

int ncfg_clat_prefix_of_answer(const uint8_t address[16], ncfg_clat_prefix_t *out)
{
	static const unsigned lengths[] = { 96, 64, 56, 48, 40, 32 };
	size_t                at;

	for (at = 0; at < sizeof(lengths) / sizeof(lengths[0]); at++) {
		uint8_t four[4];

		memset(out, 0, sizeof(*out));
		out->length = lengths[at];
		memcpy(out->address, address, lengths[at] / 8u);
		/* 192.0.0.170 and .171, which are the name's own. */
		if (extract(out, address, four) && four[0] == 192u && four[1] == 0u && four[2] == 0u &&
		    (four[3] == 170u || four[3] == 171u)) {
			return 1;
		}
	}
	memset(out, 0, sizeof(*out));
	return 0;
}

int ncfg_clat_prefix_of_advert(const uint8_t *icmp, size_t length, ncfg_clat_prefix_t *out,
    unsigned *lifetime)
{
	static const unsigned lengths[] = { 96, 64, 56, 48, 40, 32 };
	size_t                at = 16;

	if (length < 16u || icmp[0] != 134u) {
		return 0;
	}
	while (at + 2u <= length) {
		const size_t size = (size_t)icmp[at + 1u] * 8u;

		if (size == 0u || size > length - at) {
			return 0;
		}
		if (icmp[at] == 38u && size == 16u && (icmp[at + 3u] & 7u) < sizeof(lengths) / sizeof(lengths[0])) {
			memset(out, 0, sizeof(*out));
			out->length = lengths[icmp[at + 3u] & 7u];
			memcpy(out->address, icmp + at + 4u, out->length / 8u);
			*lifetime = get16(icmp + at + 2u) & 0xfff8u;
			return 1;
		}
		at += size;
	}
	return 0;
}

/* ---- IPv4 to IPv6 ---------------------------------------------------------- */

static size_t six_of_four(const ncfg_clat_t *clat, const uint8_t *in, size_t have, uint8_t *out,
    size_t room, int inner);

/* An IPv4 error's type, code and word as IPv6 has them; 0 where it has none. */
static int error_to_six(const uint8_t *in, uint8_t *out)
{
	static const uint8_t pointers[20] = { 0, 1, 4, 4, 255, 255, 255, 255, 7, 6, 255, 255, 8, 8, 8, 8,
		24, 24, 24, 24 };
	uint32_t mtu;

	memset(out, 0, ICMP_HEADER);
	if (in[0] == 11u) {
		out[0] = 3;
		out[1] = in[1];
		return in[1] <= 1u;
	}
	if (in[0] == 12u && in[1] == 0u && in[4] < sizeof(pointers) && pointers[in[4]] != 255u) {
		out[0] = 4;
		out[7] = pointers[in[4]];
		return 1;
	}
	if (in[0] != 3u) {
		return 0;
	}
	out[0] = 1;
	switch (in[1]) {
	case 0: case 1: case 5: case 6: case 7: case 8: case 11: case 12:
		return 1;
	case 2:
		out[0] = 4;
		out[1] = 1;
		out[7] = 6;
		return 1;
	case 3:
		out[1] = 4;
		return 1;
	case 4:
		mtu = (uint32_t)get16(in + 6) + FOUR_HEADER;
		out[0] = 2;
		put16(out + 6, mtu < ERROR_MAX ? ERROR_MAX : mtu > 0xffffu ? 0xffffu : mtu);
		return 1;
	case 9: case 10: case 13: case 15:
		out[1] = 1;
		return 1;
	default:
		return 0;
	}
}

/* A message of LENGTH, of which HAVE is there, for the IPv6 addresses at ADDRESSES; what it
 * is now, or 0. */
static size_t icmp_to_six(const ncfg_clat_t *clat, const uint8_t *in, size_t have, size_t length,
    const uint8_t *addresses, uint8_t *out, size_t room, int inner)
{
	size_t   told;
	uint32_t was;

	if (have < ICMP_HEADER) {
		return 0;
	}
	if (in[0] == 8u || in[0] == 0u) {
		memcpy(out, in, have);
		out[0] = in[0] == 8u ? 128 : 129;
		was = get16(in);
		put16(out + 2, mended(get16(in + 2), was, get16(out) + pseudo_six(addresses, length, ICMP6)));
		return have;
	}
	if (inner || room < ICMP_HEADER || !error_to_six(in, out)) {
		return 0;
	}
	if (room > ERROR_MAX - SIX_HEADER) {
		room = ERROR_MAX - SIX_HEADER;
	}
	told = six_of_four(clat, in + ICMP_HEADER, have - ICMP_HEADER, out + ICMP_HEADER, room - ICMP_HEADER, 1);
	if (told == 0u) {
		return 0;
	}
	told += ICMP_HEADER;
	put16(out + 2, (uint16_t)~fold(sum(pseudo_six(addresses, told, ICMP6), out, told)));
	return told;
}

static size_t six_of_four(const ncfg_clat_t *clat, const uint8_t *in, size_t have, uint8_t *out,
    size_t room, int inner)
{
	size_t   header;
	size_t   total;
	size_t   body;  /* what the packet says follows its header */
	size_t   there; /* what of it is here */
	size_t   before = SIX_HEADER;
	unsigned fragment;
	unsigned protocol;

	if (have < FOUR_HEADER || in[0] >> 4 != 4u) {
		return 0;
	}
	header = (size_t)(in[0] & 15u) * 4u;
	total = get16(in + 2);
	if (header < FOUR_HEADER || header > have || total < header || (!inner && total > have)) {
		return 0;
	}
	body = total - header;
	there = (total < have ? total : have) - header;
	fragment = get16(in + 6) & 0x3fffu;
	protocol = in[9];
	if (fragment) {
		before += FRAGMENT_HEADER;
	}
	if (room < before) {
		return 0;
	}
	if (room - before < there) {
		if (!inner) {
			return 0;
		}
		there = room - before;
	}
	memset(out, 0, before);
	out[0] = (uint8_t)(0x60u | in[1] >> 4);
	out[1] = (uint8_t)(in[1] << 4);
	out[6] = (uint8_t)(protocol == ICMP4 ? ICMP6 : protocol);
	out[7] = in[8];
	to_six(clat, in + 12, out + 8);
	to_six(clat, in + 16, out + 24);
	if (fragment) {
		uint8_t *more = out + SIX_HEADER;

		more[0] = out[6];
		out[6] = IPPROTO_FRAGMENT;
		put16(more + 2, (fragment & 0x1fffu) << 3 | fragment >> 13);
		memcpy(more + 6, in + 4, 2);
	}
	if (protocol == ICMP4) {
		/* Its checksum in IPv6 covers the length of the whole, which no fragment knows. */
		const size_t is = fragment ? 0u : icmp_to_six(clat, in + header, there, body, out + 8, out + before,
		    room - before, inner);

		if (is == 0u) {
			return 0;
		}
		body = inner ? body : is;
		there = is;
	} else {
		const uint32_t was = sum(0, in + 12, 8);
		const uint32_t is = sum(0, out + 8, 32);

		memcpy(out + before, in + header, there);
		if ((fragment & 0x1fffu) == 0u) {
			if (!inner && protocol == UDP && there >= 8u && get16(out + before + 6) == 0u) {
				uint16_t checksum;

				/* IPv6 has no UDP without one, and a part cannot be given the whole's. */
				if (fragment) {
					return 0;
				}
				checksum = (uint16_t)~fold(sum(pseudo_six(out + 8, there, UDP), out + before, there));
				put16(out + before + 6, checksum ? checksum : 0xffffu);
			} else {
				mend_transport(out + before, there, protocol, was, is);
			}
		}
	}
	put16(out + 4, (uint32_t)(body + before - SIX_HEADER));
	return body + before - SIX_HEADER > 0xffffu ? 0u : before + there;
}

/* ---- IPv6 to IPv4 ---------------------------------------------------------- */

static size_t four_of_six(const ncfg_clat_t *clat, const uint8_t *in, size_t have, uint8_t *out,
    size_t room, int inner);

static int error_to_four(const uint8_t *in, uint8_t *out)
{
	const uint32_t word = (uint32_t)get16(in + 4) << 16 | get16(in + 6);

	memset(out, 0, ICMP_HEADER);
	out[0] = 3;
	switch (in[0]) {
	case 1:
		out[1] = in[1] == 1u ? 10 : in[1] == 4u ? 3 : 1;
		return in[1] <= 4u;
	case 2:
		out[1] = 4;
		/* What was sent was longer by a header, and by another if it was in parts. */
		put16(out + 6, word < 1280u ? 1280u - NCFG_CLAT_GROWTH
		                            : word - NCFG_CLAT_GROWTH > 0xffffu ? 0xffffu : word - NCFG_CLAT_GROWTH);
		return 1;
	case 3:
		out[0] = 11;
		out[1] = in[1];
		return in[1] <= 1u;
	case 4:
		if (in[1] == 1u) {
			out[1] = 2;
			return 1;
		}
		out[0] = 12;
		out[4] = word >= 24u ? 16 : word >= 8u ? 12 : word == 7u ? 8 : word == 6u ? 9 : word >= 4u ? 2 :
		    (uint8_t)word;
		return in[1] == 0u && word < 40u && word != 2u && word != 3u;
	default:
		return 0;
	}
}

static size_t icmp_to_four(const ncfg_clat_t *clat, const uint8_t *in, size_t have, size_t length,
    const uint8_t *addresses, uint8_t *out, size_t room, int inner)
{
	size_t told;

	if (have < ICMP_HEADER) {
		return 0;
	}
	if (in[0] == 128u || in[0] == 129u) {
		memcpy(out, in, have);
		out[0] = in[0] == 128u ? 8 : 0;
		put16(out + 2, mended(get16(in + 2), get16(in) + pseudo_six(addresses, length, ICMP6), get16(out)));
		return have;
	}
	if (inner || room < ICMP_HEADER || !error_to_four(in, out)) {
		return 0;
	}
	told = four_of_six(clat, in + ICMP_HEADER, have - ICMP_HEADER, out + ICMP_HEADER, room - ICMP_HEADER, 1);
	if (told == 0u) {
		return 0;
	}
	told += ICMP_HEADER;
	put16(out + 2, (uint16_t)~fold(sum(0, out, told)));
	return told;
}

/* Past what comes between the header and the message; 0 where that is not to be read. */
static size_t skip_extensions(const uint8_t *in, size_t have, unsigned *protocol, const uint8_t **fragment)
{
	size_t at = SIX_HEADER;
	int    count;

	*protocol = in[6];
	*fragment = NULL;
	for (count = 0; count < EXTENSIONS_MAX; count++) {
		if (*protocol != IPPROTO_HOPOPTS && *protocol != IPPROTO_ROUTING && *protocol != IPPROTO_DSTOPTS &&
		    *protocol != IPPROTO_FRAGMENT) {
			return at;
		}
		if (have - at < 8u || (*protocol == IPPROTO_FRAGMENT && *fragment) ||
		    (*protocol == IPPROTO_ROUTING && in[at + 3u] != 0u)) {
			return 0;
		}
		if (*protocol == IPPROTO_FRAGMENT) {
			*fragment = in + at;
			*protocol = in[at];
			at += FRAGMENT_HEADER;
			if (get16(*fragment + 2) & 0xfff8u) {
				return at; /* a later part, with no more headers of its own */
			}
		} else {
			const size_t size = ((size_t)in[at + 1u] + 1u) * 8u;

			if (size > have - at) {
				return 0;
			}
			*protocol = in[at];
			at += size;
		}
	}
	return 0;
}

static size_t four_of_six(const ncfg_clat_t *clat, const uint8_t *in, size_t have, uint8_t *out,
    size_t room, int inner)
{
	const uint8_t *fragment = NULL;
	size_t         total;
	size_t         before;
	size_t         body;
	size_t         there;
	unsigned       offset;
	unsigned       protocol = 0;

	if (have < SIX_HEADER || in[0] >> 4 != 6u || room < FOUR_HEADER) {
		return 0;
	}
	total = (size_t)get16(in + 4) + SIX_HEADER;
	if (!inner && total > have) {
		return 0;
	}
	before = skip_extensions(in, total < have ? total : have, &protocol, &fragment);
	if (before == 0u) {
		return 0;
	}
	body = total - before;
	there = (total < have ? total : have) - before;
	offset = fragment ? get16(fragment + 2) & 0xfff9u : 0u;
	if (room - FOUR_HEADER < there) {
		if (!inner) {
			return 0;
		}
		there = room - FOUR_HEADER;
	}
	memset(out, 0, FOUR_HEADER);
	out[0] = 0x45;
	out[1] = (uint8_t)(in[0] << 4 | in[1] >> 4);
	out[8] = in[7];
	out[9] = (uint8_t)(protocol == ICMP6 ? ICMP4 : protocol);
	if (fragment) {
		memcpy(out + 4, fragment + 6, 2);
		put16(out + 6, offset >> 3 | (offset & 1u) << 13);
	} else {
		put16(out + 6, 0x4000u);
	}
	if (!to_four(clat, in + 24, out + 16)) {
		return 0;
	}
	if (!to_four(clat, in + 8, out + 12)) {
		/* Only an error comes from a router on the way, which has no IPv4 address. */
		if (inner || protocol != ICMP6 || there < 1u || in[before] >= 128u) {
			return 0;
		}
		memcpy(out + 12, some_router, 4);
	}
	if (protocol == ICMP6) {
		const size_t is = offset ? 0u : icmp_to_four(clat, in + before, there, body, in + 8, out + FOUR_HEADER,
		    room - FOUR_HEADER, inner);

		if (is == 0u) {
			return 0;
		}
		body = inner ? body : is;
		there = is;
	} else {
		memcpy(out + FOUR_HEADER, in + before, there);
		if (offset >> 3 == 0u) {
			mend_transport(out + FOUR_HEADER, there, protocol, sum(0, in + 8, 32), sum(0, out + 12, 8));
		}
	}
	if (body + FOUR_HEADER > 0xffffu) {
		return 0;
	}
	put16(out + 2, (uint32_t)(body + FOUR_HEADER));
	put16(out + 10, (uint16_t)~fold(sum(0, out, FOUR_HEADER)));
	return FOUR_HEADER + there;
}

/* ---- what the sockets call ------------------------------------------------- */

size_t ncfg_clat_to_six(const ncfg_clat_t *clat, const uint8_t *packet, size_t length, uint8_t *out,
    size_t room)
{
	/* To the internet, and from the one address: what is for a link's own hosts, or from
	 * somebody `nat` did not see to, has nobody there to answer it. */
	if (length < FOUR_HEADER || !length_known(clat->provider.length) ||
	    memcmp(packet + 12, clat->four, 4) != 0 || packet[16] >= 224u || packet[16] == 127u ||
	    packet[16] == 0u || memcmp(packet + 16, clat->four, 4) == 0) {
		return 0;
	}
	return six_of_four(clat, packet, length, out, room, 0);
}

size_t ncfg_clat_to_four(const ncfg_clat_t *clat, const uint8_t *packet, size_t length, uint8_t *out,
    size_t room)
{
	if (length < SIX_HEADER || !length_known(clat->provider.length) ||
	    memcmp(packet + 24, clat->six, 16) != 0) {
		return 0;
	}
	return four_of_six(clat, packet, length, out, room, 0);
}

size_t ncfg_clat_part(const uint8_t *packet, size_t length, unsigned mtu, size_t *at, uint8_t *out)
{
	const size_t header = length >= FOUR_HEADER ? (size_t)(packet[0] & 15u) * 4u : 0u;
	unsigned     flags;
	size_t       most;
	size_t       body;

	if (*at >= length) {
		return 0;
	}
	flags = header >= FOUR_HEADER ? get16(packet + 6) : 0x4000u;
	if (length <= header || (flags & 0x4000u) || mtu < ERROR_MAX || get16(packet + 2) != length ||
	    length - header + SIX_HEADER + (flags & 0x3fffu ? FRAGMENT_HEADER : 0u) <= mtu) {
		memcpy(out, packet, length);
		*at = length;
		return length;
	}
	most = (mtu - SIX_HEADER - FRAGMENT_HEADER) & ~(size_t)7;
	body = length - header - *at;
	body = body > most ? most : body;
	memcpy(out, packet, header);
	memcpy(out + header, packet + header + *at, body);
	put16(out + 2, (uint32_t)(header + body));
	if ((flags & 0x1fffu) + *at / 8u > 0x1fffu) {
		return 0;
	}
	/* "More" where more follows, of this piece or of what this was itself a piece of. */
	put16(out + 6, (flags & 0x1fffu) + (uint32_t)(*at / 8u) +
	    (header + *at + body < length || (flags & 0x2000u) ? 0x2000u : 0u));
	*at += body;
	if (header + *at >= length) {
		*at = length;
	}
	return header + body;
}
