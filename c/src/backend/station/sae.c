/*
 * SAE as a station runs it (ncfg/sae.h; project.md 10.1099): the commit and the
 * confirm as bytes, and the state they move, IEEE 802.11-2020 12.4.8. No
 * cryptography here -- that is `ncfg_sae_crypto_t`'s -- and no radio: what the
 * frames ride in is the SME's.
 *
 * WHAT A STATION'S EXCHANGE IS
 *   It sends a commit (sequence 1); the access point answers with its own, or
 *   with a token to send the commit again with (status 76), or says it takes no
 *   group 19 (77). Its commit taken, the station sends a confirm (sequence 2), and
 *   the access point's confirm, checked, ends it with a PMK.
 *
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **A commit sent back to us is refused**: the reflection attack, our own
 *   scalar or element returned as the access point's. **No downgrade between
 *   the two ways of finding the element**: a commit asked for with H2E (status
 *   126) is answered with status 126, and one without with 0; an answer in the
 *   other is refused rather than followed, since an attacker able to say 0 to a
 *   station that offered 126 would put it back to hunting and pecking. **Tokens
 *   and repeated commits are counted** (dot11RSNASAESync), so an access point,
 *   or somebody speaking as it, cannot keep the station committing for ever.
 *   **Every length is checked before it is read**; the parser is fuzzed
 *   (`c/fuzz/sae_frame.c`, 0348's condition).
 */
#include "ncfg/sae.h"

#include "ncfg/log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* Element ids (9.4.2): an extension element, and the extensions SAE uses. */
#define ELEMENT_EXTENSION          255u
#define EXTENSION_TOKEN_CONTAINER  93u
#define EXTENSION_REJECTED_GROUPS  92u
#define EXTENSION_PASSWORD_ID      33u

static void say(ncfg_sae_outcome_t *out, ncfg_sae_verdict_t verdict, const char *format, ...)
{
	va_list args;

	out->verdict = verdict;
	va_start(args, format);
	(void)vsnprintf(out->why, sizeof(out->why), format, args);
	va_end(args);
}

static void fail(ncfg_sae_t *sae, ncfg_sae_outcome_t *out, const char *format, ...)
{
	va_list args;

	out->verdict = NCFG_SAE_FAIL;
	va_start(args, format);
	(void)vsnprintf(out->why, sizeof(out->why), format, args);
	va_end(args);
	ncfg_log_emitf("station", NCFG_LOG_WARNING, "SAE: %s", out->why);
	ncfg_sae_clear(sae);
	sae->state = NCFG_SAE_FAILED;
}

/* Our commit: the group, the token where one was asked for outside H2E, the
 * scalar and the element, and under H2E the token in its container after them. */
static void send_commit(ncfg_sae_t *sae, ncfg_sae_outcome_t *out)
{
	size_t at = 0;

	out->reply[at++] = (uint8_t)(NCFG_SAE_GROUP & 0xffu);
	out->reply[at++] = (uint8_t)(NCFG_SAE_GROUP >> 8);
	if (!sae->h2e && sae->token_length) {
		memcpy(out->reply + at, sae->token, sae->token_length);
		at += sae->token_length;
	}
	memcpy(out->reply + at, sae->scalar, NCFG_SAE_SCALAR_LEN);
	at += NCFG_SAE_SCALAR_LEN;
	memcpy(out->reply + at, sae->element, NCFG_SAE_ELEMENT_LEN);
	at += NCFG_SAE_ELEMENT_LEN;
	if (sae->h2e && sae->token_length) {
		out->reply[at++] = ELEMENT_EXTENSION;
		out->reply[at++] = (uint8_t)(1u + sae->token_length);
		out->reply[at++] = EXTENSION_TOKEN_CONTAINER;
		memcpy(out->reply + at, sae->token, sae->token_length);
		at += sae->token_length;
	}
	out->seq = 1u;
	out->status = sae->h2e ? NCFG_SAE_STATUS_HASH_TO_ELEMENT : NCFG_SAE_STATUS_SUCCESS;
	out->reply_length = at;
	sae->state = NCFG_SAE_COMMITTED;
	say(out, NCFG_SAE_SEND, "commit sent%s", sae->token_length ? ", with the access point's token" : "");
}

static int send_confirm(ncfg_sae_t *sae, ncfg_sae_outcome_t *out)
{
	if (sae->send_confirm == 0xffffu ||
	    !sae->crypto->confirm(sae->kck, (uint16_t)(sae->send_confirm + 1u), sae->scalar, sae->element,
	        sae->peer_scalar, sae->peer_element, out->reply + 2)) {
		return 0;
	}
	sae->send_confirm++;
	out->reply[0] = (uint8_t)(sae->send_confirm & 0xffu);
	out->reply[1] = (uint8_t)(sae->send_confirm >> 8);
	out->reply_length = 2u + NCFG_SAE_CONFIRM_LEN;
	out->seq = 2u;
	out->status = NCFG_SAE_STATUS_SUCCESS;
	sae->state = NCFG_SAE_CONFIRMED;
	say(out, NCFG_SAE_SEND, "confirm %u sent", (unsigned)sae->send_confirm);
	return 1;
}

int ncfg_sae_begin(ncfg_sae_t *sae, const ncfg_sae_crypto_t *crypto, const char *password,
    size_t password_length, const uint8_t *pt, const uint8_t own[6], const uint8_t peer[6], int h2e,
    ncfg_sae_outcome_t *out)
{
	int found;

	if (!sae || !out) {
		return 0;
	}
	memset(sae, 0, sizeof(*sae));
	memset(out, 0, sizeof(*out));
	if (!crypto || !own || !peer || (h2e && !pt) || (!h2e && (!password || password_length == 0u))) {
		say(out, NCFG_SAE_FAIL, "the exchange was begun with nothing to begin it from");
		return 0;
	}
	sae->crypto = crypto;
	sae->h2e = h2e ? 1 : 0;
	memcpy(sae->own, own, 6);
	memcpy(sae->peer, peer, 6);
	found = sae->h2e ? crypto->pwe_from_pt(pt, own, peer, sae->pwe)
	                 : crypto->pwe_hunt(password, password_length, own, peer, sae->pwe);
	if (!found || !crypto->commit(sae->pwe, sae->rand, sae->scalar, sae->element)) {
		fail(sae, out, "no commit could be made from the password (%s)",
		    sae->h2e ? "hash to element" : "hunting and pecking");
		return 0;
	}
	send_commit(sae, out);
	return 1;
}

/* Elements after a commit's element: each whole, and of those SAE knows, one
 * this side can take. 0 with WHY where not. */
static int commit_elements(const uint8_t *at, size_t length, const char **why)
{
	while (length > 0u) {
		size_t size;

		if (length < 2u || (size = at[1]) > length - 2u) {
			*why = "an element after the access point's commit runs past the frame";
			return 0;
		}
		if (at[0] == ELEMENT_EXTENSION && size >= 1u && at[2] == EXTENSION_REJECTED_GROUPS) {
			/* The salt of the keys would be the groups it names, and an access
			 * point has no group of ours to have rejected. */
			*why = "the access point's commit names groups it rejected, which a station of "
			       "one group cannot answer";
			return 0;
		}
		if (at[0] == ELEMENT_EXTENSION && size >= 1u && at[2] == EXTENSION_PASSWORD_ID) {
			*why = "the access point's commit names a password identifier, and this station "
			       "uses none";
			return 0;
		}
		at += 2u + size;
		length -= 2u + size;
	}
	return 1;
}

static void their_commit(ncfg_sae_t *sae, uint16_t status, const uint8_t *body, size_t length,
    ncfg_sae_outcome_t *out)
{
	const uint16_t want = sae->h2e ? NCFG_SAE_STATUS_HASH_TO_ELEMENT : NCFG_SAE_STATUS_SUCCESS;
	const char    *why = NULL;
	uint16_t       group;

	if (status == NCFG_SAE_STATUS_TOKEN_REQUIRED) {
		/* The group, then the token, whole (H2E: in its container). */
		const uint8_t *token = body + 2;
		size_t         token_length = length >= 2u ? length - 2u : 0u;

		if (sae->state != NCFG_SAE_COMMITTED) {
			say(out, NCFG_SAE_IGNORE, "a token, while no commit of ours waits for an answer");
			return;
		}
		if (sae->h2e && token_length >= 3u && token[0] == ELEMENT_EXTENSION &&
		    token[2] == EXTENSION_TOKEN_CONTAINER && token[1] >= 1u && token[1] == token_length - 2u) {
			token += 3;
			token_length -= 3u;
		} else if (sae->h2e) {
			token_length = 0u;
		}
		if (length < 2u || (uint16_t)(body[0] | body[1] << 8) != NCFG_SAE_GROUP || token_length == 0u ||
		    token_length > NCFG_SAE_TOKEN_MAX) {
			fail(sae, out, "the access point asked for a token and gave none this side can send back");
			return;
		}
		if (++sae->sync > NCFG_SAE_SYNC_MAX) {
			fail(sae, out, "the access point asked for a token %u times", NCFG_SAE_SYNC_MAX + 1u);
			return;
		}
		memcpy(sae->token, token, token_length);
		sae->token_length = token_length;
		send_commit(sae, out);
		return;
	}
	if (status == NCFG_SAE_STATUS_GROUP_UNSUPPORTED) {
		fail(sae, out, "the access point takes no group 19, the one group this station has");
		return;
	}
	if (status != want) {
		fail(sae, out, "the access point answered a commit %s with status %u%s",
		    sae->h2e ? "made by hash to element" : "made by hunting and pecking", (unsigned)status,
		    status == NCFG_SAE_STATUS_SUCCESS || status == NCFG_SAE_STATUS_HASH_TO_ELEMENT
		        ? ": the other way, which is refused rather than followed" : "");
		return;
	}
	if (length < 2u + NCFG_SAE_SCALAR_LEN + NCFG_SAE_ELEMENT_LEN) {
		fail(sae, out, "the access point's commit is %zu bytes, too short for a scalar and an element",
		    length);
		return;
	}
	group = (uint16_t)(body[0] | body[1] << 8);
	if (group != NCFG_SAE_GROUP) {
		fail(sae, out, "the access point committed in group %u, and this station has 19 alone",
		    (unsigned)group);
		return;
	}
	if (!commit_elements(body + 2 + NCFG_SAE_SCALAR_LEN + NCFG_SAE_ELEMENT_LEN,
	        length - 2u - NCFG_SAE_SCALAR_LEN - NCFG_SAE_ELEMENT_LEN, &why)) {
		fail(sae, out, "%s", why);
		return;
	}
	if (sae->state == NCFG_SAE_CONFIRMED) {
		/* Ours went unheard: the same commit again is answered with the confirm
		 * again, counted; another is not this exchange's. */
		if (memcmp(body + 2, sae->peer_scalar, NCFG_SAE_SCALAR_LEN) != 0 ||
		    memcmp(body + 2 + NCFG_SAE_SCALAR_LEN, sae->peer_element, NCFG_SAE_ELEMENT_LEN) != 0) {
			say(out, NCFG_SAE_IGNORE, "a second commit unlike the first, while ours is confirmed");
			return;
		}
		if (++sae->sync > NCFG_SAE_SYNC_MAX) {
			fail(sae, out, "the access point sent its commit %u times", NCFG_SAE_SYNC_MAX + 1u);
			return;
		}
		if (!send_confirm(sae, out)) {
			fail(sae, out, "no confirm could be made again");
		}
		return;
	}
	if (sae->state != NCFG_SAE_COMMITTED) {
		say(out, NCFG_SAE_IGNORE, "a commit, while no commit of ours waits for an answer");
		return;
	}
	/* The reflection attack: our own scalar or element given back as theirs. */
	if (memcmp(body + 2, sae->scalar, NCFG_SAE_SCALAR_LEN) == 0 ||
	    memcmp(body + 2 + NCFG_SAE_SCALAR_LEN, sae->element, NCFG_SAE_ELEMENT_LEN) == 0) {
		fail(sae, out, "the access point's commit is this station's own, sent back: a reflection, "
		    "refused");
		return;
	}
	memcpy(sae->peer_scalar, body + 2, NCFG_SAE_SCALAR_LEN);
	memcpy(sae->peer_element, body + 2 + NCFG_SAE_SCALAR_LEN, NCFG_SAE_ELEMENT_LEN);
	if (!sae->crypto->keys(sae->pwe, sae->rand, sae->scalar, sae->peer_scalar, sae->peer_element,
	        sae->kck, sae->pmk, sae->pmkid)) {
		fail(sae, out, "the access point's commit is not one: its scalar or element is refused");
		return;
	}
	if (!send_confirm(sae, out)) {
		fail(sae, out, "no confirm could be made");
	}
}

static void their_confirm(ncfg_sae_t *sae, uint16_t status, const uint8_t *body, size_t length,
    ncfg_sae_outcome_t *out)
{
	uint8_t  verifier[NCFG_SAE_CONFIRM_LEN];
	uint8_t  differ = 0;
	uint16_t counter;
	size_t   at;

	if (sae->state != NCFG_SAE_CONFIRMED) {
		say(out, NCFG_SAE_IGNORE, "a confirm, while no confirm of ours waits for one");
		return;
	}
	if (status != NCFG_SAE_STATUS_SUCCESS) {
		fail(sae, out, "the access point refused our proof of the passphrase, most often because "
		    "it has another passphrase: status %u", (unsigned)status);
		return;
	}
	if (length != 2u + NCFG_SAE_CONFIRM_LEN) {
		fail(sae, out, "the access point's confirm is %zu bytes, not %u", length,
		    2u + NCFG_SAE_CONFIRM_LEN);
		return;
	}
	counter = (uint16_t)(body[0] | body[1] << 8);
	if (!sae->crypto->confirm(sae->kck, counter, sae->peer_scalar, sae->peer_element, sae->scalar,
	        sae->element, verifier)) {
		fail(sae, out, "the access point's confirm could not be checked");
		return;
	}
	for (at = 0; at < NCFG_SAE_CONFIRM_LEN; at++) {
		differ |= (uint8_t)(verifier[at] ^ body[2u + at]);
	}
	memset(verifier, 0, sizeof(verifier));
	if (differ) {
		fail(sae, out, "the access point's confirm does not check: the password is not this one");
		return;
	}
	sae->state = NCFG_SAE_ACCEPTED;
	/* What stands now is the PMK and its id; the exchange's own secrets go. */
	memset(sae->rand, 0, sizeof(sae->rand));
	memset(sae->kck, 0, sizeof(sae->kck));
	memset(sae->pwe, 0, sizeof(sae->pwe));
	say(out, NCFG_SAE_DONE, "the access point's confirm checks: authenticated");
}

void ncfg_sae_receive(ncfg_sae_t *sae, uint16_t seq, uint16_t status, const uint8_t *body,
    size_t length, ncfg_sae_outcome_t *out)
{
	if (!out) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (!sae || !sae->crypto || sae->state == NCFG_SAE_NOTHING || sae->state == NCFG_SAE_FAILED ||
	    sae->state == NCFG_SAE_ACCEPTED || (!body && length > 0u)) {
		say(out, NCFG_SAE_IGNORE, "no exchange waits for a frame");
		return;
	}
	if (!body) {
		body = (const uint8_t *)"";
	}
	if (seq == 1u) {
		their_commit(sae, status, body, length, out);
	} else if (seq == 2u) {
		their_confirm(sae, status, body, length, out);
	} else {
		say(out, NCFG_SAE_IGNORE, "an authentication frame of sequence %u is no SAE's", (unsigned)seq);
	}
}

void ncfg_sae_clear(ncfg_sae_t *sae)
{
	volatile uint8_t *at;
	size_t            i;

	if (!sae) {
		return;
	}
	at = (volatile uint8_t *)sae;
	for (i = 0; i < sizeof(*sae); i++) {
		at[i] = 0;
	}
}
