/*
 * advice_test.c -- the frames of `advice.h` (project.md 10.1130), as bytes: a BSS transition
 * management request read, its candidates in the order they are tried, the answer written,
 * and the station's capabilities said in its association. What hostapd makes of them is
 * `tests/hull/air-advice`.
 */
#include "ncfg/advice.h"

#include <stdio.h>
#include <string.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

/* A neighbour report of BSSID's last byte LAST, on CLASS and CHANNEL, with a preference
 * subelement where PREFERENCE is not -1, into OUT: its length. */
static size_t report(uint8_t *out, uint8_t last, uint8_t class, uint8_t channel, int preference)
{
	size_t at = 0;

	out[at++] = 52;
	out[at++] = preference >= 0 ? 16 : 13;
	memcpy(out + at, "\2\0\0\0\0", 5);
	out[at + 5] = last;
	at += 6;
	memcpy(out + at, "\x8f\0\0\0", 4); /* BSSID information, as hostapd writes its own */
	at += 4;
	out[at++] = class;
	out[at++] = channel;
	out[at++] = 7; /* HT */
	if (preference >= 0) {
		out[at++] = 3;
		out[at++] = 1;
		out[at++] = (uint8_t)preference;
	}
	return at;
}

/* A request, token 5 with MODE, a timer of 200 and a validity of 1, then TAIL. */
static size_t request(uint8_t *out, uint8_t mode, const uint8_t *tail, size_t tail_length)
{
	static const uint8_t head[7] = { 10, 7, 5, 0, 200, 0, 1 };

	memcpy(out, head, sizeof(head));
	out[3] = mode;
	memcpy(out + sizeof(head), tail, tail_length);
	return sizeof(head) + tail_length;
}

static void requests(void)
{
	static const uint8_t vendor[] = { 221, 3, 0x50, 0x6f, 0x9a };
	uint8_t              tail[512];
	uint8_t              frame[600];
	size_t               tail_length = 0;
	size_t               length;
	size_t               at;
	ncfg_advice_request_t read;
	char                  why[256];

	tail_length += report(tail + tail_length, 1, 81, 6, 100);
	tail_length += report(tail + tail_length, 2, 81, 11, 255);
	tail_length += report(tail + tail_length, 3, 115, 36, -1);
	tail_length += report(tail + tail_length, 4, 81, 1, 0);
	memcpy(tail + tail_length, vendor, sizeof(vendor));
	tail_length += sizeof(vendor);
	length = request(frame, NCFG_ADVICE_MODE_CANDIDATES | NCFG_ADVICE_MODE_DISASSOCIATION, tail, tail_length);
	check(ncfg_advice_request_read(frame, length, &read, why, sizeof(why)) && read.token == 5u &&
	        read.disassociation_timer == 200u && read.validity == 1u &&
	        (read.mode & NCFG_ADVICE_MODE_DISASSOCIATION) && read.candidate_count == 4u && read.dropped == 0u,
	    "a request with four candidates, disassociation imminent, is read whole");
	check(read.candidates[0].bssid[5] == 2u && read.candidates[0].preference == 255u &&
	        read.candidates[1].bssid[5] == 1u && read.candidates[2].bssid[5] == 3u &&
	        !read.candidates[2].has_preference && read.candidates[3].bssid[5] == 4u &&
	        read.candidates[3].has_preference && read.candidates[3].preference == 0u,
	    "  the highest preference first, one with none after, the one not to use last");
	check(read.candidates[0].frequency == 2462u && read.candidates[1].frequency == 2437u &&
	        read.candidates[2].frequency == 5180u && read.candidates[2].operating_class == 115u &&
	        read.candidates[0].information == 0x8fu && read.candidates[0].phy_type == 7u,
	    "  each with its channel's frequency, its class and its information");
	length = request(frame, 0, tail, tail_length);
	check(ncfg_advice_request_read(frame, length, &read, why, sizeof(why)) && read.candidate_count == 0u,
	    "a request whose mode says no list has none, whatever follows");
	length = request(frame, NCFG_ADVICE_MODE_CANDIDATES, tail, 20);
	check(!ncfg_advice_request_read(frame, length, &read, why, sizeof(why)),
	    "a candidate running past the frame's end is refused");
	check(!ncfg_advice_request_read(frame, 6, &read, why, sizeof(why)), "  and so is a request too short to be one");
	frame[1] = 8;
	check(!ncfg_advice_request_read(frame, length, &read, why, sizeof(why)),
	    "  and an answer read as a request");
	{
		/* A report whose preference subelement says two bytes, at the report's end. */
		uint8_t bad[32];
		size_t  bad_length = report(bad, 1, 81, 6, 9);

		bad[bad_length - 2u] = 2;
		length = request(frame, NCFG_ADVICE_MODE_CANDIDATES, bad, bad_length);
		check(!ncfg_advice_request_read(frame, length, &read, why, sizeof(why)),
		    "  and a subelement running past its report");
		bad_length = report(bad, 1, 81, 6, -1);
		bad[1] = 12;
		length = request(frame, NCFG_ADVICE_MODE_CANDIDATES, bad, bad_length - 1u);
		check(!ncfg_advice_request_read(frame, length, &read, why, sizeof(why)),
		    "  and a report too short to name its PHY");
	}
	{
		/* The BSS ending in 30 minutes, and the network leaving it, with a URL. */
		uint8_t both[64] = { 4, 10, 1, 2, 3, 4, 5, 6, 7, 8, 30, 0, 3, 'u', 'r', 'l' };
		size_t  both_length = 16u + report(both + 16, 7, 81, 1, 1);

		length = request(frame, NCFG_ADVICE_MODE_CANDIDATES | NCFG_ADVICE_MODE_TERMINATION | NCFG_ADVICE_MODE_ESS,
		    both, both_length);
		check(ncfg_advice_request_read(frame, length, &read, why, sizeof(why)) && read.has_termination &&
		        read.termination_minutes == 30u && read.candidate_count == 1u && read.candidates[0].bssid[5] == 7u,
		    "the BSS's end and the network's URL are read past, to the list after them");
		length = request(frame, NCFG_ADVICE_MODE_TERMINATION, both, 11);
		check(!ncfg_advice_request_read(frame, length, &read, why, sizeof(why)),
		    "  and an end cut short is refused");
		both[12] = 40;
		length = request(frame, NCFG_ADVICE_MODE_TERMINATION | NCFG_ADVICE_MODE_ESS, both, both_length);
		check(!ncfg_advice_request_read(frame, length, &read, why, sizeof(why)),
		    "  and so is a URL longer than the frame");
	}
	tail_length = 0;
	for (at = 0; at < NCFG_ADVICE_CANDIDATES_MAX + 2u; at++) {
		tail_length += report(tail + tail_length, (uint8_t)at, 81, 1, (int)at + 1);
	}
	length = request(frame, NCFG_ADVICE_MODE_CANDIDATES, tail, tail_length);
	check(ncfg_advice_request_read(frame, length, &read, why, sizeof(why)) &&
	        read.candidate_count == NCFG_ADVICE_CANDIDATES_MAX && read.dropped == 2u &&
	        read.candidates[0].preference == NCFG_ADVICE_CANDIDATES_MAX,
	    "of eighteen candidates sixteen are kept and two counted, the kept in order");
}

static void answers(void)
{
	static const uint8_t target[6] = { 2, 0, 0, 0, 0, 9 };
	static const uint8_t accepted[11] = { 10, 8, 5, 0, 0, 2, 0, 0, 0, 0, 9 };
	static const uint8_t refused[5] = { 10, 8, 5, 7, 0 };
	uint8_t              out[NCFG_ADVICE_ANSWER_MAX];

	check(ncfg_advice_answer(out, sizeof(out), 5, NCFG_ADVICE_ACCEPT, target) == 11u &&
	        memcmp(out, accepted, sizeof(accepted)) == 0,
	    "an answer accepting names the target");
	check(ncfg_advice_answer(out, sizeof(out), 5, NCFG_ADVICE_REJECT_NO_CANDIDATES, NULL) == 5u &&
	        memcmp(out, refused, sizeof(refused)) == 0,
	    "  one refusing says why, and names none");
	check(ncfg_advice_answer(out, 10, 5, NCFG_ADVICE_ACCEPT, target) == 0u &&
	        ncfg_advice_answer(out, sizeof(out), 5, NCFG_ADVICE_ACCEPT, NULL) == 0u,
	    "  and one that does not fit, or accepts nowhere, is not written");
}

static void frequencies(void)
{
	check(ncfg_advice_frequency(81, 1) == 2412u && ncfg_advice_frequency(81, 13) == 2472u &&
	        ncfg_advice_frequency(82, 14) == 2484u,
	    "2.4 GHz's channels");
	check(ncfg_advice_frequency(115, 36) == 5180u && ncfg_advice_frequency(125, 165) == 5825u,
	    "5 GHz's");
	check(ncfg_advice_frequency(131, 1) == 5955u && ncfg_advice_frequency(136, 2) == 5935u &&
	        ncfg_advice_frequency(133, 37) == 6135u,
	    "6 GHz's, by its classes");
	check(ncfg_advice_frequency(81, 0) == 0u && ncfg_advice_frequency(81, 200) == 0u &&
	        ncfg_advice_frequency(81, 20) == 0u,
	    "and a channel that is none is 0");
}

static void capabilities(void)
{
	static const uint8_t rsn[] = { 48, 2, 1, 0 };
	static const uint8_t with_rsnx[] = { 48, 2, 1, 0, 54, 3, 1, 2, 0, 244, 1, 0x20 };
	static const uint8_t after[] = { 48, 2, 1, 0, 127, 3, 0, 0, 0x08 };
	static const uint8_t before_rsnx[] = { 48, 2, 1, 0, 54, 3, 1, 2, 0, 127, 3, 0, 0, 0x08, 244, 1, 0x20 };
	/* hwsim's own, as the kernel sent them where the station sent none. */
	static const uint8_t radio[8] = { 0x04, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x40 };
	static const uint8_t merged[] = { 48, 2, 1, 0, 127, 8, 0x04, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x40 };
	uint8_t              out[64];

	check(ncfg_advice_capabilities(rsn, sizeof(rsn), NULL, 0, 1, out, sizeof(out)) == sizeof(after) &&
	        memcmp(out, after, sizeof(after)) == 0,
	    "BSS transition is said after the RSN element");
	check(ncfg_advice_capabilities(with_rsnx, sizeof(with_rsnx), NULL, 0, 1, out, sizeof(out)) ==
	            sizeof(before_rsnx) &&
	        memcmp(out, before_rsnx, sizeof(before_rsnx)) == 0,
	    "  and before an RSNXE, where the standard's order has it");
	check(ncfg_advice_capabilities(rsn, sizeof(rsn), radio, sizeof(radio), 1, out, sizeof(out)) == sizeof(merged) &&
	        memcmp(out, merged, sizeof(merged)) == 0,
	    "  with the radio's own capabilities, which the kernel would otherwise drop");
	check(ncfg_advice_capabilities(rsn, sizeof(rsn), radio, sizeof(radio), 0, out, sizeof(out)) == sizeof(rsn) &&
	        memcmp(out, rsn, sizeof(rsn)) == 0,
	    "  and not at all for an access point that does not offer it");
	check(ncfg_advice_capabilities(rsn, sizeof(rsn), NULL, 0, 1, out, 8) == 0u &&
	        ncfg_advice_capabilities(rsn, sizeof(rsn), out, NCFG_ADVICE_EXTENDED_MAX + 1u, 1, out, sizeof(out)) == 0u,
	    "  and not where it does not fit, or the radio says more than is kept");
}

/* 802.11k's (10.1131): the request for a neighbour report, and the report read. */
static void neighbour_reports(void)
{
	static const uint8_t asked[] = { 5, 4, 9, 0, 4, 'r', 'o', 'a', 'm' };
	uint8_t              out[64];
	uint8_t              frame[128] = { 5, 5, 9 };
	size_t               length = 3;
	ncfg_advice_neighbour_t named[4];
	size_t               count = 0;
	size_t               dropped = 0;
	uint8_t              token = 0;
	char                 why[256];

	check(ncfg_advice_neighbours_request(out, sizeof(out), 9, (const uint8_t *)"roam", 4) == sizeof(asked) &&
	        memcmp(out, asked, sizeof(asked)) == 0,
	    "a neighbour report is asked for by token, for the network's SSID");
	check(ncfg_advice_neighbours_request(out, 8, 9, (const uint8_t *)"roam", 4) == 0u &&
	        ncfg_advice_neighbours_request(out, sizeof(out), 9, out, 33) == 0u,
	    "  and not where it does not fit, or for an SSID longer than one");
	/* The access point's own entry, a measurement report hostapd may add, and another. */
	length += report(frame + length, 1, 81, 1, -1);
	frame[length++] = 39;
	frame[length++] = 3;
	frame[length++] = 1;
	frame[length++] = 0;
	frame[length++] = 8;
	length += report(frame + length, 2, 81, 6, -1);
	check(ncfg_advice_neighbours_answer_read(frame, length, &token, named, 4, &count, &dropped, why, sizeof(why)) &&
	        token == 9u && count == 2u && dropped == 0u && named[0].frequency == 2412u &&
	        named[1].frequency == 2437u && named[1].bssid[5] == 2u,
	    "a report is read: its token and the two it names, past a measurement report");
	check(ncfg_advice_neighbours_answer_read(frame, length, &token, named, 1, &count, &dropped, why, sizeof(why)) &&
	        count == 1u && dropped == 1u,
	    "  more than are kept are counted");
	check(!ncfg_advice_neighbours_answer_read(frame, length - 1u, &token, named, 4, &count, &dropped, why,
	          sizeof(why)),
	    "  one whose last element runs past its end is refused");
	frame[1] = 4;
	check(!ncfg_advice_neighbours_answer_read(frame, length, &token, named, 4, &count, &dropped, why, sizeof(why)) &&
	        !ncfg_advice_neighbours_answer_read(frame, 2, &token, named, 4, &count, &dropped, why, sizeof(why)),
	    "  and so is a request read as a report, or a report too short to have a token");
}

int main(void)
{
	requests();
	answers();
	neighbour_reports();
	frequencies();
	capabilities();
	if (failures) {
		printf("advice_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("advice_test: all checks passed\n");
	return 0;
}
