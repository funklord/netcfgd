/*
 * clat_test.c -- one packet from IPv4 to IPv6 and back (`ncfg/clat.h`, 10.1181).
 *
 * What a kernel makes of the packets is `tests/live/clat.sh`'s. Here: that each checksum is
 * right by a sum done apart from the translator's own, what is refused, and that a packet
 * cut anywhere is never read past.
 */
#include "ncfg/clat.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
static int failures;

static void check(int ok, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
	}
	printf("%-76s %s\n", what, ok ? "ok" : "FAILED");
}

static const uint8_t server[4] = { 198, 51, 100, 7 };
static ncfg_clat_t   clat;

static void put(uint8_t *at, unsigned value)
{
	at[0] = (uint8_t)(value >> 8);
	at[1] = (uint8_t)value;
}

static unsigned get(const uint8_t *at)
{
	return (unsigned)at[0] << 8 | at[1];
}

/* RFC 1071, in the plainest way there is. */
static unsigned total(const uint8_t *data, size_t length, unsigned long so_far)
{
	size_t at;

	for (at = 0; at < length; at++) {
		so_far += at % 2u ? data[at] : (unsigned long)data[at] << 8;
	}
	while (so_far > 0xffffu) {
		so_far = so_far % 0x10000u + so_far / 0x10000u;
	}
	return (unsigned)so_far;
}

/* 0xffff where the checksum in it is right, which is what a receiver asks. */
static unsigned covers(const uint8_t *packet, size_t length)
{
	if (packet[0] >> 4 == 4) {
		const size_t   header = (packet[0] & 15u) * 4u;
		const unsigned long more = packet[9] == 1u ? 0ul
		                                           : total(packet + 12, 8, 0) + packet[9] + (length - header);

		return total(packet, header, 0) == 0xffffu ? total(packet + header, length - header, more) : 0u;
	}
	return total(packet + 40, length - 40u, total(packet + 8, 32, 0) + packet[6] + (length - 40u));
}

static size_t four_packet(uint8_t *out, unsigned protocol, const uint8_t from[4], const uint8_t to[4],
    size_t body)
{
	const size_t length = 20u + body;
	const size_t at = protocol == 6u ? 36u : protocol == 17u ? 26u : 22u;
	size_t       one;

	memset(out, 0, 20);
	out[0] = 0x45;
	out[1] = 0xb8;
	put(out + 2, (unsigned)length);
	put(out + 4, 0x1234);
	put(out + 6, 0x4000);
	out[8] = 61;
	out[9] = (uint8_t)protocol;
	memcpy(out + 12, from, 4);
	memcpy(out + 16, to, 4);
	put(out + 10, 0xffffu - total(out, 20, 0));
	for (one = 0; one < body; one++) {
		out[20u + one] = (uint8_t)(one * 7u + 3u);
	}
	if (protocol == 1u) {
		out[20] = 8;
		out[21] = 0;
	}
	if (protocol == 17u) {
		put(out + 24, (unsigned)body);
	}
	put(out + at, 0);
	put(out + at, 0xffffu - total(out + 20, body, protocol == 1u ? 0ul
	                                                             : total(out + 12, 8, 0) + protocol + body));
	return length;
}

static void there_and_back(void)
{
	static const struct {
		unsigned    protocol;
		size_t      body;
		const char *what;
	} kinds[] = { { 6, 60, "TCP" }, { 17, 31, "UDP, of an odd length" }, { 1, 64, "a ping" }, { 6, 20, "TCP with nothing in it" } };
	static const char *const prefixes[] = { "64:ff9b::/96", "2001:db8:1::/48", "2001:db8:1:2::/64", "2001:db8::/32",
		"2001:db8:100::/40", "2001:db8:1:200::/56" };
	size_t one;
	size_t which;

	for (which = 0; which < sizeof(prefixes) / sizeof(prefixes[0]); which++) {
		check(ncfg_clat_prefix_parse(prefixes[which], &clat.provider), prefixes[which]);
		for (one = 0; one < sizeof(kinds) / sizeof(kinds[0]); one++) {
			uint8_t      four[256];
			uint8_t      six[256 + NCFG_CLAT_GROWTH];
			uint8_t      back[256];
			const size_t length = four_packet(four, kinds[one].protocol, clat.four, server, kinds[one].body);
			const size_t longer = ncfg_clat_to_six(&clat, four, length, six, sizeof(six));
			uint8_t      swapped[16];
			size_t       again;

			check(longer == length + 20u && covers(six, longer) == 0xffffu && memcmp(six + 8, clat.six, 16) == 0 &&
			    six[7] == 61u && (six[0] & 15u) == 0xbu && six[1] == 0x80u, kinds[one].what);
			/* And its answer: the two ends the other way round, which no checksum sees. */
			memcpy(swapped, six + 8, 16);
			memcpy(six + 8, six + 24, 16);
			memcpy(six + 24, swapped, 16);
			again = ncfg_clat_to_four(&clat, six, longer, back, sizeof(back));
			check(again == length && covers(back, again) == 0xffffu && memcmp(back + 12, server, 4) == 0 &&
			    memcmp(back + 16, clat.four, 4) == 0 &&
			    memcmp(back + 44, four + 44, length > 44u ? length - 44u : 0u) == 0, "  and back");
		}
	}
	check(ncfg_clat_prefix_parse("64:ff9b::/96", &clat.provider), "the well-known prefix from here on");
}

static void what_is_not_passed_on(void)
{
	static const uint8_t other[4] = { 192, 168, 7, 10 };
	static const uint8_t many[4] = { 224, 0, 0, 251 };
	uint8_t              four[1600];
	uint8_t              six[1600 + NCFG_CLAT_GROWTH];
	size_t               length = four_packet(four, 17, other, server, 40);

	check(ncfg_clat_to_six(&clat, four, length, six, sizeof(six)) == 0u, "from an address `nat` did not see to: no");
	length = four_packet(four, 17, clat.four, many, 40);
	check(ncfg_clat_to_six(&clat, four, length, six, sizeof(six)) == 0u, "to everybody on a link: no");
	length = four_packet(four, 17, clat.four, server, 40);
	check(ncfg_clat_to_six(&clat, four, length - 1u, six, sizeof(six)) == 0u, "shorter than it says: no");
	check(ncfg_clat_to_six(&clat, four, length, six, length + 19u) == 0u, "with no room: no");
	put(four + 26, 0);
	check(ncfg_clat_to_six(&clat, four, length, six, sizeof(six)) == length + 20u && covers(six, length + 20u) == 0xffffu,
	    "UDP with no checksum is given one, which IPv6 asks for");
	memcpy(six + 24, six + 8, 16);
	check(ncfg_clat_to_four(&clat, six, length + 20u, four, sizeof(four)) != 0u, "from oneself to oneself is the kernel's to judge");
	six[8] = 0x26;
	check(ncfg_clat_to_four(&clat, six, length + 20u, four, sizeof(four)) == 0u, "UDP from an IPv6 host: no");
	six[24] ^= 1;
	check(ncfg_clat_to_four(&clat, six, length + 20u, four, sizeof(four)) == 0u, "to another address: no");
}

/* An error about a packet of ours: from a router with no IPv4 address, with ours in it. */
static void an_error_is_about_our_packet(void)
{
	static const uint8_t unnamed[4] = { 192, 0, 0, 8 };
	uint8_t              four[600];
	uint8_t              six[1300];
	uint8_t              error[1300];
	uint8_t              back[1300];
	const size_t         length = four_packet(four, 6, clat.four, server, 480);
	const size_t         longer = ncfg_clat_to_six(&clat, four, length, six, sizeof(six));
	size_t               told;

	memset(error, 0, sizeof(error));
	error[0] = 0x60;
	put(error + 4, (unsigned)(8u + longer));
	error[6] = 58;
	error[7] = 60;
	(void)inet_pton(AF_INET6, "2001:db8:7::1", error + 8);
	memcpy(error + 24, clat.six, 16);
	error[40] = 2; /* too big, 1400 at most */
	put(error + 46, 1400);
	memcpy(error + 48, six, longer);
	put(error + 42, 0xffffu - total(error + 40, 8u + longer, total(error + 8, 32, 0) + 58u + 8u + longer));
	check(covers(error, 48u + longer) == 0xffffu, "an error made for the test is a right one");
	told = ncfg_clat_to_four(&clat, error, 48u + longer, back, sizeof(back));
	check(told == 28u + length && covers(back, told) == 0xffffu && back[20] == 3u && back[21] == 4u,
	    "too big becomes \"needs fragments\"");
	check(get(back + 26) == 1400u - NCFG_CLAT_GROWTH, "  with the size that leaves room for what is added");
	check(memcmp(back + 12, unnamed, 4) == 0, "  from the address for a router that has none");
	check(memcmp(back + 28 + 12, four + 12, 8 + 480) == 0, "  about the very packet that was sent");
	told = ncfg_clat_to_four(&clat, error, 48u + longer, back, 100);
	check(told == 0u, "  and not at all where there is no room for it");
	/* And one of IPv4's, about what came in: its way out. */
	{
		uint8_t      in[160];
		uint8_t      out[160 + 2 * NCFG_CLAT_GROWTH];
		const size_t inner = four_packet(in + 28, 17, server, clat.four, 40);

		(void)four_packet(in, 1, clat.four, server, 8u + inner);
		(void)four_packet(in + 28, 17, server, clat.four, 40);
		in[20] = 3;
		in[21] = 3;
		memset(in + 22, 0, 6);
		put(in + 22, 0xffffu - total(in + 20, 8u + inner, 0));
		told = ncfg_clat_to_six(&clat, in, 28u + inner, out, sizeof(out));
		check(told == 48u + inner + 20u && covers(out, told) == 0xffffu && out[40] == 1u && out[41] == 4u &&
		    memcmp(out + 48 + 24, clat.six, 16) == 0, "nobody at a port, said the other way");
		in[20] = 5;
		check(ncfg_clat_to_six(&clat, in, 28u + inner, out, sizeof(out)) == 0u, "a redirect has no word there: no");
	}
}

static void pieces(void)
{
	static uint8_t four[4200];
	static uint8_t part[4200];
	static uint8_t six[4300];
	static uint8_t whole[4200];
	const size_t   length = four_packet(four, 17, clat.four, server, 4000);
	size_t         at = 0;
	size_t         count = 0;
	size_t         most = 0;
	size_t         got;
	int            right = 1;

	check(ncfg_clat_part(four, length, 1500, &at, part) == length && ncfg_clat_part(four, length, 1500, &at, part) == 0u,
	    "a packet its sender will not have cut is one piece, for the uplink to refuse");
	put(four + 6, 0);
	at = 0;
	while ((got = ncfg_clat_part(four, length, 1500, &at, part)) != 0u && count < 10u) {
		uint8_t      back[1600];
		const size_t longer = ncfg_clat_to_six(&clat, part, got, six, sizeof(six));
		uint8_t      from[16];
		size_t       again;

		most = longer > most ? longer : most;
		right = right && longer == got + 28u && six[6] == 44u && six[40] == 17u;
		memcpy(from, six + 8, 16);
		memcpy(six + 8, six + 24, 16);
		memcpy(six + 24, from, 16);
		again = ncfg_clat_to_four(&clat, six, longer, back, sizeof(back));
		right = right && again == got && get(back + 4) == 0x1234u;
		if (again >= 20u) {
			memcpy(whole + (get(back + 6) & 0x1fffu) * 8u, back + 20, again - 20u);
		}
		right = right && ((get(back + 6) & 0x2000u) != 0u) == (at < length);
		count++;
	}
	check(count == 3u && right && most <= 1500u && most > 1480u, "one that may be cut is three, as long as the uplink takes");
	check(memcmp(whole + 8, four + 28, 3992) == 0 && total(whole, 4000, total(four + 12, 8, 0) + 17u + 4000u) == 0xffffu,
	    "  which are the whole again at the other end, with a checksum that is right");
}

static void nothing_is_read_past_the_end(void)
{
	unsigned state = 2166136261u;
	size_t   round;
	size_t   passed = 0;

	for (round = 0; round < 200000u; round++) {
		uint8_t  made[160];
		uint8_t *exact;
		uint8_t  out[256];
		size_t   length = four_packet(made, round % 3u == 0u ? 1u : round % 3u == 1u ? 17u : 6u, clat.four, server,
		    100);
		size_t   at;
		size_t   change;

		if (round % 2u) {
			uint8_t six[200];

			length = ncfg_clat_to_six(&clat, made, length, six, sizeof(six));
			memcpy(made, six, length);
			memcpy(made + 8, six + 24, 16);
			memcpy(made + 24, six + 8, 16);
		}
		for (change = 0; change < round % 5u; change++) {
			state = (state ^ (unsigned)round) * 16777619u;
			made[(state >> 8) % 48u] = (uint8_t)(state >> 20);
		}
		state = (state ^ 77u) * 16777619u;
		if (round % 4u == 0u) {
			length = (state >> 9) % (length + 1u);
		}
		/* Of that very size, so that a sanitizer sees one octet too many. */
		exact = malloc(length ? length : 1u);
		if (!exact) {
			break;
		}
		memcpy(exact, made, length);
		at = 0;
		passed += ncfg_clat_to_six(&clat, exact, length, out, 1u + (state >> 12) % 255u) != 0u;
		passed += ncfg_clat_to_four(&clat, exact, length, out, 1u + (state >> 12) % 255u) != 0u;
		if (length) {
			uint8_t *piece = malloc(length);

			while (piece && ncfg_clat_part(exact, length, 1280, &at, piece) != 0u) {
			}
			free(piece);
		}
		free(exact);
	}
	printf("%zu of %zu still packets\n", passed, round);
	check(round == 200000u, "200000 packets, cut and changed, are each answered");
}

static void the_prefix_is_found(void)
{
	static const uint8_t advert[] = { 134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0,
		1, 1, 2, 2, 3, 3, 4, 4,
		38, 2, 0x07, 0x08, 0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 };
	uint8_t              changed[sizeof(advert)];
	ncfg_clat_prefix_t   prefix;
	uint8_t              address[16];
	unsigned             lifetime = 0;

	check(ncfg_clat_prefix_of_advert(advert, sizeof(advert), &prefix, &lifetime) && prefix.length == 96u &&
	    lifetime == 1800u && memcmp(&prefix, &clat.provider, sizeof(prefix)) == 0, "a router's advertisement says it");
	memcpy(changed, advert, sizeof(advert));
	changed[17] = 0;
	check(!ncfg_clat_prefix_of_advert(changed, sizeof(changed), &prefix, &lifetime), "an option of no length ends the reading");
	check(!ncfg_clat_prefix_of_advert(advert, sizeof(advert) - 1u, &prefix, &lifetime), "and one cut short");
	changed[17] = 1;
	changed[27] = 0x0f;
	check(!ncfg_clat_prefix_of_advert(changed, sizeof(changed), &prefix, &lifetime), "a length nobody has defined is none");
	(void)inet_pton(AF_INET6, "64:ff9b::c000:ab", address);
	check(ncfg_clat_prefix_of_answer(address, &prefix) && prefix.length == 96u, "so does a DNS64's answer");
	(void)inet_pton(AF_INET6, "2001:db8:1:2:c0:0:aa00:0", address);
	check(ncfg_clat_prefix_of_answer(address, &prefix) && prefix.length == 64u, "  with a prefix of 64");
	(void)inet_pton(AF_INET6, "2001:db8::1", address);
	check(!ncfg_clat_prefix_of_answer(address, &prefix), "an address with nothing of the kind in it is none");
	check(!ncfg_clat_prefix_parse("64:ff9b::/95", &prefix) && !ncfg_clat_prefix_parse("64:ff9b::", &prefix) &&
	    !ncfg_clat_prefix_parse("/96", &prefix) && !ncfg_clat_prefix_parse("::/96x", &prefix), "what is no prefix is refused");
}

int main(void)
{
	clat.four[0] = 192;
	clat.four[3] = 2;
	(void)inet_pton(AF_INET6, "2001:db8:7:0:4242:1:2:3", clat.six);
	there_and_back();
	what_is_not_passed_on();
	an_error_is_about_our_packet();
	pieces();
	nothing_is_read_past_the_end();
	the_prefix_is_found();
	printf("clat_test: %d checks, %d failed\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
