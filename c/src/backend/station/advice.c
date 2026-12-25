/*
 * advice.c -- the frames of `advice.h`.
 *
 * Every length is the air's, and checked against what is there before it is read.
 */
#include "ncfg/advice.h"

#include "ncfg/base.h"

#include <string.h>

/* The Neighbor Report element's id, and its fixed part: BSSID, BSSID Information,
 * operating class, channel and PHY type (9.4.2.36). */
#define NEIGHBOUR_REPORT 52u
#define NEIGHBOUR_FIXED  13u
/* Its BSS Transition Candidate Preference subelement (Table 9-211). */
#define SUBELEMENT_PREFERENCE 3u
/* The request's BSS Termination Duration subelement: id 4, length 10, a TSF and minutes. */
#define TERMINATION_LENGTH 12u

uint32_t ncfg_advice_frequency(uint8_t operating_class, uint8_t channel)
{
	/* 6 GHz's classes, 131 to 137 (Table E-4): channel 2 apart from the rest. */
	if (operating_class >= 131u && operating_class <= 137u) {
		if (operating_class == 136u && channel == 2u) {
			return 5935u;
		}
		return channel >= 1u && channel <= 233u ? 5950u + 5u * channel : 0u;
	}
	if (channel == 14u) {
		return 2484u;
	}
	if (channel >= 1u && channel <= 13u) {
		return 2407u + 5u * channel;
	}
	if (channel >= 32u && channel <= 177u) {
		return 5000u + 5u * channel;
	}
	return 0u;
}

/* One report's body, from its BSSID on, of LENGTH, into OUT. */
static int neighbour_read(const uint8_t *body, size_t length, ncfg_advice_neighbour_t *out)
{
	size_t at = NEIGHBOUR_FIXED;

	if (length < NEIGHBOUR_FIXED) {
		return 0;
	}
	memset(out, 0, sizeof(*out));
	memcpy(out->bssid, body, 6u);
	out->information = (uint32_t)body[6] | (uint32_t)body[7] << 8 | (uint32_t)body[8] << 16 |
	    (uint32_t)body[9] << 24;
	out->operating_class = body[10];
	out->channel = body[11];
	out->phy_type = body[12];
	out->frequency = ncfg_advice_frequency(out->operating_class, out->channel);
	/* Subelements, each an id and a length; one running past the report is the report's
	 * fault, and the report is refused. */
	while (at < length) {
		if (length - at < 2u || body[at + 1u] > length - at - 2u) {
			return 0;
		}
		if (body[at] == SUBELEMENT_PREFERENCE && body[at + 1u] >= 1u) {
			out->has_preference = 1;
			out->preference = body[at + 2u];
		}
		at += 2u + body[at + 1u];
	}
	return 1;
}

int ncfg_advice_neighbours_read(const uint8_t *elements, size_t length, ncfg_advice_neighbour_t *out, size_t cap,
    size_t *count, size_t *dropped)
{
	size_t at = 0;

	*count = 0;
	*dropped = 0;
	while (at < length) {
		size_t size;

		if (length - at < 2u) {
			return 0;
		}
		size = elements[at + 1u];
		if (size > length - at - 2u) {
			return 0;
		}
		if (elements[at] == NEIGHBOUR_REPORT) {
			ncfg_advice_neighbour_t one;

			if (!neighbour_read(elements + at + 2u, size, &one)) {
				return 0;
			}
			if (*count < cap) {
				out[(*count)++] = one;
			} else {
				(*dropped)++;
			}
		}
		at += 2u + size;
	}
	return 1;
}

/* The order to try them in: the highest preference first, stable, so that of one
 * preference the access point's order stands. A candidate without the subelement is
 * taken as the least wanted that is still wanted, 1. Insertion: sixteen at most. */
static void by_preference(ncfg_advice_neighbour_t *candidates, size_t count)
{
	size_t at;

	for (at = 1; at < count; at++) {
		const ncfg_advice_neighbour_t one = candidates[at];
		const unsigned                rank = one.has_preference ? one.preference : 1u;
		size_t                        to = at;

		while (to > 0u && (candidates[to - 1u].has_preference ? candidates[to - 1u].preference : 1u) < rank) {
			candidates[to] = candidates[to - 1u];
			to--;
		}
		candidates[to] = one;
	}
}

int ncfg_advice_request_read(const uint8_t *frame, size_t length, ncfg_advice_request_t *out, char *why,
    size_t why_size)
{
	size_t at = 7;

	memset(out, 0, sizeof(*out));
	if (length < 2u || frame[0] != NCFG_ADVICE_CATEGORY_WNM || frame[1] != NCFG_ADVICE_TRANSITION_ASKED) {
		ncfg_error_set(why, why_size, "it is not a BSS transition management request");
		return 0;
	}
	/* Category, action, token, mode, the timer's two bytes and the validity. */
	if (length < 7u) {
		ncfg_error_set(why, why_size, "a BSS transition management request of %zu bytes is too short to be one",
		    length);
		return 0;
	}
	out->token = frame[2];
	out->mode = frame[3];
	out->disassociation_timer = (uint16_t)(frame[4] | frame[5] << 8);
	out->validity = frame[6];
	if (out->mode & NCFG_ADVICE_MODE_TERMINATION) {
		if (length - at < TERMINATION_LENGTH || frame[at] != 4u || frame[at + 1u] != 10u) {
			ncfg_error_set(why, why_size, "a BSS transition management request says the BSS is ending and "
			    "carries no duration that can be read");
			return 0;
		}
		out->has_termination = 1;
		out->termination_minutes = (uint16_t)(frame[at + 10u] | frame[at + 11u] << 8);
		at += TERMINATION_LENGTH;
	}
	if (out->mode & NCFG_ADVICE_MODE_ESS) {
		if (length - at < 1u || frame[at] > length - at - 1u) {
			ncfg_error_set(why, why_size, "a BSS transition management request's URL runs past its end");
			return 0;
		}
		at += 1u + frame[at];
	}
	/* What follows is the candidate list, where the mode says there is one; anything after
	 * a list that is not one (an MBO element, a vendor's) is passed over with it. */
	if ((out->mode & NCFG_ADVICE_MODE_CANDIDATES) &&
	    !ncfg_advice_neighbours_read(frame + at, length - at, out->candidates, NCFG_ADVICE_CANDIDATES_MAX,
	        &out->candidate_count, &out->dropped)) {
		ncfg_error_set(why, why_size, "a BSS transition management request's candidate list runs past its "
		    "end, or names a candidate too short to be one");
		return 0;
	}
	by_preference(out->candidates, out->candidate_count);
	return 1;
}

size_t ncfg_advice_answer(uint8_t *out, size_t cap, uint8_t token, uint8_t status, const uint8_t target[6])
{
	const size_t length = status == NCFG_ADVICE_ACCEPT ? 11u : 5u;

	if (cap < length || (status == NCFG_ADVICE_ACCEPT && !target)) {
		return 0;
	}
	out[0] = NCFG_ADVICE_CATEGORY_WNM;
	out[1] = NCFG_ADVICE_TRANSITION_ANSWER;
	out[2] = token;
	out[3] = status;
	out[4] = 0u; /* BSS termination delay: none asked for */
	if (status == NCFG_ADVICE_ACCEPT) {
		memcpy(out + 5, target, 6u);
	}
	return length;
}

size_t ncfg_advice_capabilities(const uint8_t *elements, size_t length, const uint8_t *radio, size_t radio_length,
    int transition, uint8_t *out, size_t cap)
{
	uint8_t extended[2u + NCFG_ADVICE_EXTENDED_MAX];
	size_t  size = 0;
	size_t  at = 0;
	size_t  written = 0;
	int     put = !transition;

	if (radio_length > NCFG_ADVICE_EXTENDED_MAX || (radio_length && !radio)) {
		return 0;
	}
	if (transition) {
		/* The radio's, and bit 19, BSS Transition: the third byte's fourth bit. */
		size = radio_length > 3u ? radio_length : 3u;
		memset(extended, 0, sizeof(extended));
		extended[0] = 127u;
		extended[1] = (uint8_t)size;
		if (radio_length) {
			memcpy(extended + 2, radio, radio_length);
		}
		extended[4] |= 0x08u;
		size += 2u;
	}
	if (length + size > cap) {
		return 0;
	}
	while (at < length) {
		const size_t one = length - at >= 2u ? 2u + elements[at + 1u] : length - at;
		const size_t whole = one > length - at ? length - at : one;

		if (!put && elements[at] == 244u) {
			memcpy(out + written, extended, size);
			written += size;
			put = 1;
		}
		memcpy(out + written, elements + at, whole);
		written += whole;
		at += whole;
	}
	if (!put) {
		memcpy(out + written, extended, size);
		written += size;
	}
	return written;
}

size_t ncfg_advice_neighbours_request(uint8_t *out, size_t cap, uint8_t token, const uint8_t *ssid,
    size_t ssid_length)
{
	/* Category, action and token; then the SSID element, which names the network asked of
	 * (9.6.6.6): an access point answers for its own where none is given. */
	const size_t length = 3u + 2u + ssid_length;

	if (ssid_length > 32u || (ssid_length && !ssid) || cap < length) {
		return 0;
	}
	out[0] = NCFG_ADVICE_CATEGORY_RADIO;
	out[1] = NCFG_ADVICE_NEIGHBOURS_ASKED;
	out[2] = token;
	out[3] = 0u;
	out[4] = (uint8_t)ssid_length;
	if (ssid_length) {
		memcpy(out + 5, ssid, ssid_length);
	}
	return length;
}

int ncfg_advice_neighbours_answer_read(const uint8_t *frame, size_t length, uint8_t *token,
    ncfg_advice_neighbour_t *out, size_t cap, size_t *count, size_t *dropped, char *why, size_t why_size)
{
	*count = 0;
	*dropped = 0;
	if (length < 3u || frame[0] != NCFG_ADVICE_CATEGORY_RADIO || frame[1] != NCFG_ADVICE_NEIGHBOURS_ANSWER) {
		ncfg_error_set(why, why_size, "it is not a neighbour report");
		return 0;
	}
	*token = frame[2];
	if (!ncfg_advice_neighbours_read(frame + 3, length - 3u, out, cap, count, dropped)) {
		ncfg_error_set(why, why_size, "a neighbour report's elements run past its end, or name an access point "
		    "too short to be one");
		return 0;
	}
	return 1;
}
