/*
 * What an access point tells a station of where to go (`advice.h`, project.md 10.1130), as a
 * stranger -- or the access point held, gone bad -- sends it: each input read as a BSS
 * transition management request, and its body again as a run of elements holding neighbour
 * reports, and again as an 802.11k neighbour report (10.1131); and the station's own
 * elements, with its capabilities added.
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   The request comes from the air into the root daemon, and the station acts on it: it
 *   looks on the channels the candidates name, and may leave for one. 0348 asks for it: no
 *   parser of frames is enabled that was not fuzzed.
 *
 * THE INPUT
 *   A request's body from its category on. The first byte, with its category and action
 *   put right, is also tried as a request, so that the parser is not stopped at the door.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   No more candidates than are kept; in the order they are tried, the preference never
 *   rising; each one's frequency the one its class and channel name. The elements with the
 *   station's capabilities are what they were, with the element more -- the radio's
 *   capabilities and BSS transition -- or nothing, and nothing for a radio saying more
 *   than is kept.
 */
#include "fuzz.h"

#include "ncfg/advice.h"

#include <stdlib.h>
#include <string.h>

static void request(const unsigned char *data, size_t length)
{
	ncfg_advice_request_t read;
	char                  why[256];
	size_t                at;

	if (!ncfg_advice_request_read(data, length, &read, why, sizeof(why))) {
		return;
	}
	if (read.candidate_count > NCFG_ADVICE_CANDIDATES_MAX) {
		abort();
	}
	for (at = 0; at < read.candidate_count; at++) {
		const ncfg_advice_neighbour_t *one = &read.candidates[at];
		const unsigned                 rank = one->has_preference ? one->preference : 1u;

		if (one->frequency != ncfg_advice_frequency(one->operating_class, one->channel)) {
			abort();
		}
		if (at > 0u && rank > (read.candidates[at - 1u].has_preference ? read.candidates[at - 1u].preference : 1u)) {
			abort();
		}
	}
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static unsigned char    copy[4096];
	ncfg_advice_neighbour_t neighbours[NCFG_ADVICE_CANDIDATES_MAX];
	uint8_t                 out[4096 + 8];
	size_t                  count = 0;
	size_t                  dropped = 0;
	size_t                  made;

	request(data, length);
	if (length >= 2u && length <= sizeof(copy)) {
		memcpy(copy, data, length);
		copy[0] = NCFG_ADVICE_CATEGORY_WNM;
		copy[1] = NCFG_ADVICE_TRANSITION_ASKED;
		if (length >= 4u) {
			copy[3] |= NCFG_ADVICE_MODE_CANDIDATES;
		}
		request(copy, length);
	}
	if (ncfg_advice_neighbours_read(data, length, neighbours, NCFG_ADVICE_CANDIDATES_MAX, &count, &dropped) &&
	    count > NCFG_ADVICE_CANDIDATES_MAX) {
		abort();
	}
	/* And as a neighbour report (10.1131), its category and action put right too. */
	if (length >= 2u && length <= sizeof(copy)) {
		uint8_t token = 0;

		memcpy(copy, data, length);
		copy[0] = NCFG_ADVICE_CATEGORY_RADIO;
		copy[1] = NCFG_ADVICE_NEIGHBOURS_ANSWER;
		if (ncfg_advice_neighbours_answer_read(copy, length, &token, neighbours, 4u, &count, &dropped, NULL, 0u) &&
		    count > 4u) {
			abort();
		}
	}
	if (length == 0u) {
		return 0;
	}
	/* The radio's capabilities, as many of the input's first bytes as its second says. */
	{
		const size_t radio = length >= 2u ? data[1] % (NCFG_ADVICE_EXTENDED_MAX + 2u) : 0u;
		const size_t taken = radio <= length ? radio : length;
		const size_t said = taken > 3u ? taken : 3u;

		made = ncfg_advice_capabilities(data, length, data, taken, data[0] & 1u, out, sizeof(out));
		if (made && made != length + ((data[0] & 1u) ? 2u + said : 0u)) {
			abort();
		}
		if (taken > NCFG_ADVICE_EXTENDED_MAX && made) {
			abort();
		}
	}
	return 0;
}
