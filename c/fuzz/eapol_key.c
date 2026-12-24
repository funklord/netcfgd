/*
 * WPA2's key frames and a beacon's RSN element, as a stranger in radio range sends
 * them (`wpa.h`, 0348).
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   The bytes come from the air, before anybody has proved who they are, into the
 *   root daemon. 0348 asks for it: no parser of frames is enabled that was not fuzzed.
 *
 * WHAT IS PUT IN THE WAY, AND WHAT IS NOT
 *   A real MIC would stop every input at the first check, so the hash here is the
 *   same for everything and unwrapping copies: what lies behind the cryptography is
 *   reached as though the access point itself were the attacker.
 *
 * THE INPUT, TAKEN TWICE: AS WPA2 AND AS SAE (AKM 8, 10.1099)
 *   A length byte and a beacon's element of that length, then frames, each behind
 *   two bytes of length.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   An answer fits its buffer and is a key frame by the reader's own judgement. A key
 *   comes with an answer and never without. **No key is handed out twice running**,
 *   which is KRACK. A group key's number is 1 to 3.
 */
#include "fuzz.h"

#include "ncfg/wpa.h"

#include <stdlib.h>
#include <string.h>

static int same_hash(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
    size_t length, uint8_t out[20])
{
	(void)context;
	(void)key;
	(void)key_length;
	if (length > 0u && (data[0] ^ data[length - 1u]) == 0xff) {
		out[0] = 0; /* the last byte is read: a length too long is the sanitizer's */
	}
	memset(out, 0, 20);
	return 1;
}

static int copied(void *context, const uint8_t key[16], const uint8_t *wrapped, size_t length,
    uint8_t *out)
{
	(void)context;
	(void)key;
	memcpy(out, wrapped, length - 8u);
	return 1;
}

static int no_passphrase(void *context, const char *passphrase, size_t passphrase_length,
    const uint8_t *ssid, size_t ssid_length, uint8_t out[NCFG_WPA_PMK_LEN])
{
	(void)context;
	(void)passphrase;
	(void)passphrase_length;
	(void)ssid;
	(void)ssid_length;
	memset(out, 0, NCFG_WPA_PMK_LEN);
	return 1;
}

static int zeros(void *context, uint8_t *out, size_t length)
{
	(void)context;
	memset(out, 0, length);
	return 1;
}

/* AKM 8's two, as same_hash is WPA2's: the same for everything. */
static int same_hash256(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
    size_t length, uint8_t out[32])
{
	(void)context;
	(void)key;
	(void)key_length;
	if (length > 0u && (data[0] ^ data[length - 1u]) == 0xff) {
		out[0] = 0;
	}
	memset(out, 0, 32);
	return 1;
}

static int same_cmac(void *context, const uint8_t key[16], const uint8_t *data, size_t length, uint8_t out[16])
{
	(void)context;
	(void)key;
	if (length > 0u && (data[0] ^ data[length - 1u]) == 0xff) {
		out[0] = 0;
	}
	memset(out, 0, 16);
	return 1;
}

static void one_way(unsigned akm, const unsigned char *data, size_t length);

/* Every input both ways in: WPA2's passphrase, and SAE's AKM 8 (10.1099), whose
 * frames are of descriptor version 0 and whose message 3 carries an IGTK. */
int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	one_way(NCFG_WPA_AKM_PSK, data, length);
	one_way(NCFG_WPA_AKM_SAE, data, length);
	return 0;
}

static void one_way(unsigned akm, const unsigned char *data, size_t length)
{
	static const ncfg_wpa_crypto_t crypto = { same_hash, copied, no_passphrase, zeros, NULL, same_hash256,
		same_cmac, NULL };
	static const uint8_t           pmk[NCFG_WPA_PMK_LEN];
	static const uint8_t           own[6] = { 2, 0, 0, 0, 0, 1 };
	static const uint8_t           theirs[6] = { 2, 0, 0, 0, 0, 2 };
	uint8_t                        asked[NCFG_WPA_ELEMENT_MAX];
	uint8_t                        last[NCFG_WPA_TK_LEN];
	int                            has_last = 0;
	ncfg_wpa_t                     wpa;
	ncfg_wpa_outcome_t             out;
	ncfg_wpa_frame_t               read;
	char                           why[256];
	size_t                         element;
	const size_t                   asked_length = ncfg_wpa_element(asked);

	if (length == 0u || (element = data[0]) > length - 1u) {
		return;
	}
	(void)ncfg_wpa_offered(data + 1, element, why, sizeof(why));
	if (!ncfg_wpa_begin_akm(&wpa, &crypto, akm, pmk, own, theirs, asked, asked_length, data + 1, element)) {
		return;
	}
	data += 1u + element;
	length -= 1u + element;
	while (length >= 2u) {
		const size_t size = (size_t)data[0] << 8 | data[1];

		data += 2;
		length -= 2u;
		if (size > length) {
			break;
		}
		ncfg_wpa_receive(&wpa, data, size, &out);
		data += size;
		length -= size;
		if (!out.said || out.reply_length > sizeof(out.reply)) {
			abort();
		}
		if ((out.pairwise || out.group) && out.verdict != NCFG_WPA_ANSWER) {
			abort(); /* a key for an exchange that did not stand */
		}
		if (out.verdict == NCFG_WPA_ANSWER &&
		    !ncfg_wpa_frame_read(out.reply, out.reply_length, &read)) {
			abort(); /* an answer that is no key frame */
		}
		if (out.management && (akm != NCFG_WPA_AKM_SAE || out.verdict != NCFG_WPA_ANSWER ||
		                       (out.igtk_index != 4u && out.igtk_index != 5u))) {
			abort(); /* a management key out of an exchange that has none, or misnumbered */
		}
		if (out.group) {
			if (out.gtk_index < 1u || out.gtk_index > 3u ||
			    (has_last && memcmp(last, out.gtk, sizeof(last)) == 0)) {
				abort(); /* installed again, its packet numbers over again */
			}
			memcpy(last, out.gtk, sizeof(last));
			has_last = 1;
		}
	}
}
