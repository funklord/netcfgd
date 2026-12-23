/*
 * SAE's authentication frames as a stranger in radio range sends them (`sae.h`,
 * project.md 10.1099).
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   The bytes come from the air, before anybody has proved who they are, into the
 *   station's process. 0348 asks for it: no parser of frames is enabled that was
 *   not fuzzed.
 *
 * WHAT IS PUT IN THE WAY, AND WHAT IS NOT
 *   Real arithmetic would refuse almost every commit and check no confirm, so it is
 *   stood in for: every element is taken, the keys are fixed, and a confirm is
 *   thirty-two zeros. What lies behind it -- tokens, repeats, the confirm's
 *   checking, the state -- is reached as though the access point were the attacker.
 *
 * THE INPUT
 *   One byte whose low bit says H2E, then frames: a byte of sequence number, two
 *   of status, two of length, the body.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   A reply fits its buffer and is a commit or a confirm. The exchange is accepted
 *   only by a confirm, and only from the state that sent one. A failed or finished
 *   exchange answers nothing more. A token taken is never longer than the room for it.
 */
#include "fuzz.h"

#include "ncfg/sae.h"

#include <stdlib.h>
#include <string.h>

static int pwe_from_pt(const uint8_t pt[NCFG_SAE_ELEMENT_LEN], const uint8_t a[6], const uint8_t b[6],
    uint8_t pwe[NCFG_SAE_ELEMENT_LEN])
{
	(void)pt;
	(void)a;
	(void)b;
	memset(pwe, 0x22, NCFG_SAE_ELEMENT_LEN);
	return 1;
}

static int pwe_hunt(const char *password, size_t password_length, const uint8_t a[6], const uint8_t b[6],
    uint8_t pwe[NCFG_SAE_ELEMENT_LEN])
{
	(void)password;
	(void)password_length;
	(void)a;
	(void)b;
	memset(pwe, 0x22, NCFG_SAE_ELEMENT_LEN);
	return 1;
}

static int commit(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], uint8_t rand[NCFG_SAE_SCALAR_LEN],
    uint8_t scalar[NCFG_SAE_SCALAR_LEN], uint8_t element[NCFG_SAE_ELEMENT_LEN])
{
	(void)pwe;
	memset(rand, 0x33, NCFG_SAE_SCALAR_LEN);
	memset(scalar, 0x44, NCFG_SAE_SCALAR_LEN);
	memset(element, 0x55, NCFG_SAE_ELEMENT_LEN);
	return 1;
}

static int keys(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], const uint8_t rand[NCFG_SAE_SCALAR_LEN],
    const uint8_t own[NCFG_SAE_SCALAR_LEN], const uint8_t peer[NCFG_SAE_SCALAR_LEN],
    const uint8_t peer_element[NCFG_SAE_ELEMENT_LEN], uint8_t kck[NCFG_SAE_KCK_LEN],
    uint8_t pmk[NCFG_SAE_PMK_LEN], uint8_t pmkid[NCFG_SAE_PMKID_LEN])
{
	(void)pwe;
	(void)rand;
	(void)own;
	/* The last byte of each is read: a length too long is the sanitizer's. */
	if ((peer[NCFG_SAE_SCALAR_LEN - 1u] ^ peer_element[NCFG_SAE_ELEMENT_LEN - 1u]) == 0xffu) {
		return 0;
	}
	memset(kck, 0x66, NCFG_SAE_KCK_LEN);
	memset(pmk, 0x77, NCFG_SAE_PMK_LEN);
	memset(pmkid, 0x88, NCFG_SAE_PMKID_LEN);
	return 1;
}

static int confirm(const uint8_t kck[NCFG_SAE_KCK_LEN], uint16_t send_confirm,
    const uint8_t scalar1[NCFG_SAE_SCALAR_LEN], const uint8_t element1[NCFG_SAE_ELEMENT_LEN],
    const uint8_t scalar2[NCFG_SAE_SCALAR_LEN], const uint8_t element2[NCFG_SAE_ELEMENT_LEN],
    uint8_t out[NCFG_SAE_CONFIRM_LEN])
{
	(void)kck;
	(void)send_confirm;
	(void)scalar1;
	(void)element1;
	(void)scalar2;
	(void)element2;
	memset(out, 0, NCFG_SAE_CONFIRM_LEN);
	return 1;
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const ncfg_sae_crypto_t crypto = { pwe_from_pt, pwe_hunt, commit, keys, confirm };
	static const uint8_t           own[6] = { 2, 0, 0, 0, 0, 1 };
	static const uint8_t           peer[6] = { 2, 0, 0, 0, 0, 2 };
	static const uint8_t           pt[NCFG_SAE_ELEMENT_LEN];
	ncfg_sae_t                     sae;
	ncfg_sae_outcome_t             out;
	int                            h2e;

	if (length == 0u) {
		return 0;
	}
	h2e = data[0] & 1u;
	if (!ncfg_sae_begin(&sae, &crypto, "password", 8u, h2e ? pt : NULL, own, peer, h2e, &out)) {
		abort(); /* the stand-ins never fail */
	}
	data++;
	length--;
	while (length >= 5u) {
		const ncfg_sae_state_t before = sae.state;
		const uint16_t         seq = data[0];
		const uint16_t         status = (uint16_t)(data[1] | data[2] << 8);
		const size_t           size = (size_t)data[3] << 8 | data[4];

		data += 5;
		length -= 5u;
		if (size > length) {
			break;
		}
		ncfg_sae_receive(&sae, seq, status, data, size, &out);
		data += size;
		length -= size;
		if (out.reply_length > sizeof(out.reply) || sae.token_length > sizeof(sae.token)) {
			abort();
		}
		if (out.verdict == NCFG_SAE_SEND && (out.reply_length == 0u || (out.seq != 1u && out.seq != 2u))) {
			abort(); /* an answer that is neither commit nor confirm */
		}
		if (out.verdict == NCFG_SAE_DONE && (seq != 2u || before != NCFG_SAE_CONFIRMED)) {
			abort(); /* accepted by something other than a confirm */
		}
		if ((before == NCFG_SAE_FAILED || before == NCFG_SAE_ACCEPTED) && out.verdict != NCFG_SAE_IGNORE) {
			abort(); /* an exchange that was over spoke again */
		}
	}
	ncfg_sae_clear(&sae);
	return 0;
}
