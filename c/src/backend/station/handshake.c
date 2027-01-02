/*
 * handshake.c -- the 4-way and the group key handshake, the station's side (`wpa.h`,
 * where the attacks this is written against are).
 *
 * THE ORDER A FRAME IS JUDGED IN
 *   What kind it is, then its replay counter, then -- for every kind but message 1,
 *   which has none -- its MIC, and only then what it carries. The counter moves
 *   after the MIC has been checked and never before, or a stranger's frame with a
 *   high number would shut the access point out.
 */
#include "station_internal.h"

#include "ncfg/base.h"
#include "ncfg/ft.h"

#include <string.h>

/* Key data is at most this once unwrapped: an RSN element, a group key and what
 * an access point adds. More is refused and not cut. */
#define KEY_DATA_MAX 1024u

/* WPA2's ways, keyed by the PRF over HMAC-SHA1 and signed by HMAC-SHA1: the passphrase's,
 * and 802.1X's AKM 1 (10.1105), whose PMK is EAP's. */
static int by_sha1(unsigned akm)
{
	return akm == NCFG_WPA_AKM_PSK || akm == NCFG_WPA_AKM_8021X;
}

/* Fast transition's AKMs (10.1112, 10.1113, 10.1212): keyed by its hierarchy, PMK-R1 the PMK. */
static int by_ft(unsigned akm)
{
	return akm == NCFG_WPA_AKM_FT_PSK || akm == NCFG_WPA_AKM_FT_SAE || akm == NCFG_WPA_AKM_FT_8021X;
}

/* The key descriptor version an AKM's frames carry: 2, HMAC-SHA1 and AES, for WPA2's;
 * 3, AES-128-CMAC, for 802.1X-SHA256's, FT-PSK's (10.1112) and FT-EAP's; 0, "as the AKM has it",
 * for SAE's, FT-SAE's (10.1113) and OWE's. */
static uint16_t descriptor_of(unsigned akm)
{
	if (by_sha1(akm)) {
		return 2u;
	}
	return akm == NCFG_WPA_AKM_8021X_SHA256 || akm == NCFG_WPA_AKM_FT_PSK ||
	        akm == NCFG_WPA_AKM_FT_8021X ? 3u : 0u;
}

/* Whether an exchange protects its management frames, so that message 3 has to carry the
 * key they are protected by: WPA3's, 802.1X-SHA256's as netcfgd asks for it, and a fast
 * transition's where its way says so (10.1113). */
static int protects_management(const ncfg_wpa_t *wpa)
{
	return wpa->akm == NCFG_WPA_AKM_SAE || wpa->akm == NCFG_WPA_AKM_OWE ||
	    wpa->akm == NCFG_WPA_AKM_8021X_SHA256 || wpa->protect;
}

static int same_secret(const uint8_t *a, const uint8_t *b, size_t length)
{
	volatile uint8_t differs = 0;
	size_t           at;

	for (at = 0; at < length; at++) {
		differs = (uint8_t)(differs | (a[at] ^ b[at]));
	}
	return differs == 0;
}

/*
 * AKM 8's: KDF-SHA256 (12.7.1.6.2), HMAC-SHA256(PMK, i || label || data || 384),
 * i and the length two bytes little-endian, the label without its NUL, the data
 * the two addresses and the two nonces each smaller first. 48 bytes for CCMP.
 */
static int derive_sae(const ncfg_wpa_t *wpa, const uint8_t *anonce, ncfg_wpa_keys_t *out)
{
	static const char label[] = "Pairwise key expansion";
	uint8_t           said[2u + sizeof(label) - 1u + 12u + 2u * NCFG_WPA_NONCE_LEN + 2u];
	uint8_t           made[64];
	uint8_t          *at = said + 2u + sizeof(label) - 1u;
	const int         own_first = memcmp(wpa->own, wpa->theirs, 6) < 0;
	const int         snonce_first = memcmp(wpa->snonce, anonce, NCFG_WPA_NONCE_LEN) < 0;
	uint8_t           round;
	int               ok = 1;

	memcpy(said + 2, label, sizeof(label) - 1u);
	memcpy(at, own_first ? wpa->own : wpa->theirs, 6);
	memcpy(at + 6, own_first ? wpa->theirs : wpa->own, 6);
	at += 12;
	memcpy(at, snonce_first ? wpa->snonce : anonce, NCFG_WPA_NONCE_LEN);
	memcpy(at + NCFG_WPA_NONCE_LEN, snonce_first ? anonce : wpa->snonce, NCFG_WPA_NONCE_LEN);
	at += 2u * NCFG_WPA_NONCE_LEN;
	at[0] = (uint8_t)(384u & 0xffu);
	at[1] = (uint8_t)(384u >> 8);
	for (round = 0; round < 2u && ok; round++) {
		said[0] = (uint8_t)(round + 1u);
		said[1] = 0;
		ok = wpa->crypto->hmac_sha256(wpa->crypto->context, wpa->pmk, sizeof(wpa->pmk), said,
		    sizeof(said), made + 32u * round);
	}
	if (ok) {
		memcpy(out->kck, made, 16);
		memcpy(out->kek, made + 16, 16);
		memcpy(out->tk, made + 32, 16);
		memcpy(out->anonce, anonce, NCFG_WPA_NONCE_LEN);
	}
	explicit_bzero(made, sizeof(made));
	return ok;
}

/* The standard's PRF over HMAC-SHA1: the pairwise key's 48 bytes for CCMP. */
static int derive(const ncfg_wpa_t *wpa, const uint8_t *anonce, ncfg_wpa_keys_t *out)
{
	static const char label[] = "Pairwise key expansion"; /* its NUL is the zero between */
	uint8_t           said[sizeof(label) + 12u + 2u * NCFG_WPA_NONCE_LEN + 1u];
	uint8_t           made[60];
	uint8_t          *at = said + sizeof(label);
	const int         own_first = memcmp(wpa->own, wpa->theirs, 6) < 0;
	const int         snonce_first = memcmp(wpa->snonce, anonce, NCFG_WPA_NONCE_LEN) < 0;
	uint8_t           round;
	int               ok = 1;

	if (by_ft(wpa->akm)) {
		/* FT's own (12.7.1.7.5): the PMK is PMK-R1, and the nonces and addresses go in
		 * their own order, not the smaller first. */
		return ncfg_ft_ptk(wpa->crypto, wpa->pmk, wpa->snonce, anonce, wpa->theirs, wpa->own, out);
	}
	if (!by_sha1(wpa->akm)) {
		return derive_sae(wpa, anonce, out); /* KDF-SHA256 for SAE, OWE on group 19, and AKM 5 */
	}
	memcpy(said, label, sizeof(label));
	memcpy(at, own_first ? wpa->own : wpa->theirs, 6);
	memcpy(at + 6, own_first ? wpa->theirs : wpa->own, 6);
	at += 12;
	memcpy(at, snonce_first ? wpa->snonce : anonce, NCFG_WPA_NONCE_LEN);
	memcpy(at + NCFG_WPA_NONCE_LEN, snonce_first ? anonce : wpa->snonce, NCFG_WPA_NONCE_LEN);
	at += 2u * NCFG_WPA_NONCE_LEN;
	for (round = 0; round < 3u && ok; round++) {
		*at = round;
		ok = wpa->crypto->hmac_sha1(wpa->crypto->context, wpa->pmk, sizeof(wpa->pmk), said,
		    sizeof(said), made + 20u * round);
	}
	if (ok) {
		memcpy(out->kck, made, 16);
		memcpy(out->kek, made + 16, 16);
		memcpy(out->tk, made + 32, 16);
		memcpy(out->anonce, anonce, NCFG_WPA_NONCE_LEN);
	}
	explicit_bzero(made, sizeof(made));
	return ok;
}

/* The MIC of a frame whose MIC field reads zero. */
static int mic_of(const ncfg_wpa_t *wpa, const uint8_t kck[16], const uint8_t *frame, size_t length,
    uint8_t out[16])
{
	uint8_t whole[20];
	int     ok;

	/* AKM 8's, 5's, 4's and 9's are AES-128-CMAC, all sixteen bytes; OWE's on group 19
	 * HMAC-SHA256, its first sixteen (10.1102); WPA2's HMAC-SHA1, its first sixteen. */
	if (wpa->akm == NCFG_WPA_AKM_SAE || wpa->akm == NCFG_WPA_AKM_8021X_SHA256 || by_ft(wpa->akm)) {
		return wpa->crypto->aes_cmac(wpa->crypto->context, kck, frame, length, out);
	}
	if (wpa->akm == NCFG_WPA_AKM_OWE) {
		uint8_t long_mic[32];

		ok = wpa->crypto->hmac_sha256(wpa->crypto->context, kck, 16, frame, length, long_mic);
		memcpy(out, long_mic, 16);
		explicit_bzero(long_mic, sizeof(long_mic));
		return ok;
	}
	ok = wpa->crypto->hmac_sha1(wpa->crypto->context, kck, 16, frame, length, whole);
	memcpy(out, whole, 16);
	return ok;
}

/* Whether KEYS signed the frame. */
static int signed_by(const ncfg_wpa_t *wpa, const ncfg_wpa_keys_t *keys, const uint8_t *bytes,
    const ncfg_wpa_frame_t *frame)
{
	uint8_t copy[NCFG_WPA_AT_DATA + KEY_DATA_MAX + 8u];
	uint8_t mic[16];

	if (frame->length > sizeof(copy)) {
		return 0;
	}
	memcpy(copy, bytes, frame->length);
	memset(copy + NCFG_WPA_AT_MIC, 0, 16);
	return mic_of(wpa, keys->kck, copy, frame->length, mic) && same_secret(mic, frame->mic, 16);
}

static void answer(const ncfg_wpa_t *wpa, const ncfg_wpa_keys_t *keys, uint16_t info,
    const ncfg_wpa_frame_t *frame, const uint8_t *nonce, const uint8_t *data, size_t data_length,
    ncfg_wpa_outcome_t *out)
{
	uint8_t mic[16];

	out->reply_length = ncfg_wpa_frame_write(out->reply,
	    (uint16_t)(info | NCFG_WPA_INFO_MIC | descriptor_of(wpa->akm)),
	    frame->replay, nonce, data, data_length);
	if (!mic_of(wpa, keys->kck, out->reply, out->reply_length, mic)) {
		out->verdict = NCFG_WPA_FAILED;
		out->reply_length = 0;
		out->said = "the answer could not be signed: the crypto library refused";
		return;
	}
	memcpy(out->reply + NCFG_WPA_AT_MIC, mic, 16);
	out->verdict = NCFG_WPA_ANSWER;
}

/* Message 1: nobody signed it, so it begins something and ends nothing. */
static void first(ncfg_wpa_t *wpa, const ncfg_wpa_frame_t *frame, ncfg_wpa_outcome_t *out)
{
	/* One nonce of ours to an exchange, however many first messages come: a
	 * stranger's between the access point's two would otherwise leave this side
	 * with another key than the message 2 the access point took was made with. */
	if (!wpa->snonce_known) {
		if (!wpa->crypto->random(wpa->crypto->context, wpa->snonce, sizeof(wpa->snonce))) {
			out->verdict = NCFG_WPA_FAILED;
			out->said = "no random number for the key exchange could be had";
			return;
		}
		wpa->snonce_known = 1;
	}
	if (!derive(wpa, frame->nonce, &wpa->begun)) {
		out->verdict = NCFG_WPA_FAILED;
		out->said = "the pairwise key could not be derived: the crypto library refused";
		return;
	}
	wpa->has_begun = 1;
	answer(wpa, &wpa->begun,
	    (uint16_t)(NCFG_WPA_INFO_PAIRWISE | (wpa->has_keys ? NCFG_WPA_INFO_SECURE : 0u)), frame,
	    wpa->snonce, wpa->asked, wpa->asked_length, out);
	if (out->verdict == NCFG_WPA_ANSWER) {
		out->said = "message 1 of the key exchange answered";
	}
}

/* The group key of unwrapped key data, handed out unless it is there already:
 * under another number too, since it is the key and not the number that must not
 * start over. 0 where it is none this station can use. */
static int take_group(ncfg_wpa_t *wpa, const ncfg_wpa_key_data_t *data, const ncfg_wpa_frame_t *frame,
    ncfg_wpa_outcome_t *out)
{
	size_t at;

	if (!data->gtk || data->gtk_length != NCFG_WPA_TK_LEN || data->gtk_index == 0u) {
		return 0;
	}
	for (at = 1; at < 4u; at++) {
		if (wpa->has_group[at] && same_secret(wpa->group[at], data->gtk, NCFG_WPA_TK_LEN)) {
			return 1;
		}
	}
	memcpy(wpa->group[data->gtk_index], data->gtk, NCFG_WPA_TK_LEN);
	wpa->has_group[data->gtk_index] = 1;
	out->group = 1;
	out->gtk_index = data->gtk_index;
	memcpy(out->gtk, data->gtk, NCFG_WPA_TK_LEN);
	memcpy(out->gtk_rsc, frame->rsc, sizeof(out->gtk_rsc));
	return 1;
}

/* The management group key (AKM 8) of unwrapped key data, as take_group: handed
 * out unless it is there already. 0 where there is none, which with protected
 * management frames required is a message this side cannot finish. */
static int take_management(ncfg_wpa_t *wpa, const ncfg_wpa_key_data_t *data, ncfg_wpa_outcome_t *out)
{
	const unsigned slot = data->igtk ? data->igtk_index - 4u : 0u;
	unsigned       at;

	if (!data->igtk || slot > 1u) {
		return 0;
	}
	for (at = 0; at < 2u; at++) {
		if (wpa->has_management[at] && same_secret(wpa->management[at], data->igtk, NCFG_WPA_IGTK_LEN)) {
			return 1;
		}
	}
	memcpy(wpa->management[slot], data->igtk, NCFG_WPA_IGTK_LEN);
	wpa->has_management[slot] = 1;
	out->management = 1;
	out->igtk_index = data->igtk_index;
	memcpy(out->igtk, data->igtk, NCFG_WPA_IGTK_LEN);
	memcpy(out->igtk_pn, data->igtk_pn, sizeof(out->igtk_pn));
	return 1;
}

/* Message 3, signed by KEYS, its key data unwrapped. */
static void third(ncfg_wpa_t *wpa, const ncfg_wpa_frame_t *frame, const ncfg_wpa_key_data_t *data,
    int begun, ncfg_wpa_outcome_t *out)
{
	ncfg_wpa_keys_t *keys = begun ? &wpa->begun : &wpa->in_force;

	if (!same_secret(keys->anonce, frame->nonce, NCFG_WPA_NONCE_LEN)) {
		out->said = "message 3 is of another exchange than message 1";
		return;
	}
	if (by_ft(wpa->akm)) {
		const uint8_t *name = NULL;

		/* FT's message 3 (12.7.6.4) names PMKR1Name in its RSN element, which is otherwise
		 * the beacon's, and repeats the association answer's mobility domain and FT
		 * elements byte for byte. */
		if (!data->rsn || !ncfg_ft_rsn_same(data->rsn, data->rsn_length, wpa->seen, wpa->seen_length)) {
			out->verdict = NCFG_WPA_FAILED;
			out->said = "the access point says other security in message 3 than in its beacon, so "
			            "somebody altered one of them";
			return;
		}
		if (!ncfg_ft_rsn_name(data->rsn, data->rsn_length, &name) ||
		    !same_secret(name, wpa->ft_r1_name, sizeof(wpa->ft_r1_name))) {
			out->verdict = NCFG_WPA_FAILED;
			out->said = "message 3 names another PMK-R1 than the one this station holds";
			return;
		}
		if (!data->mobility || memcmp(data->mobility, wpa->ft_mobility, sizeof(wpa->ft_mobility)) != 0 ||
		    !data->ft || data->ft_length != wpa->ft_element_length ||
		    memcmp(data->ft, wpa->ft_element, data->ft_length) != 0) {
			out->verdict = NCFG_WPA_FAILED;
			out->said = "message 3 carries other mobility domain or FT elements than the association "
			            "answer, so somebody altered one of them";
			return;
		}
	} else if (!data->rsn || data->rsn_length != wpa->seen_length ||
	    memcmp(data->rsn, wpa->seen, wpa->seen_length) != 0) {
		out->verdict = NCFG_WPA_FAILED;
		out->said = "the access point says other security in message 3 than in its beacon, so "
		            "somebody altered one of them";
		return;
	}
	if (!take_group(wpa, data, frame, out)) {
		out->verdict = NCFG_WPA_FAILED;
		out->said = "message 3 carries no group key this station can use";
		return;
	}
	if (protects_management(wpa) && !take_management(wpa, data, out)) {
		out->verdict = NCFG_WPA_FAILED;
		out->group = 0;
		out->said = "message 3 carries no management group key, which protected management frames "
		            "require";
		return;
	}
	answer(wpa, keys, NCFG_WPA_INFO_PAIRWISE | NCFG_WPA_INFO_SECURE, frame, NULL, NULL, 0, out);
	if (out->verdict != NCFG_WPA_ANSWER) {
		out->group = 0;
		out->management = 0;
		return;
	}
	if (!begun) {
		out->said = "message 3 came again: answered again, and no key is installed twice";
		return;
	}
	/* The next exchange has a nonce of its own, so its key is another. */
	wpa->in_force = wpa->begun;
	wpa->has_keys = 1;
	explicit_bzero(&wpa->begun, sizeof(wpa->begun));
	wpa->has_begun = 0;
	explicit_bzero(wpa->snonce, sizeof(wpa->snonce));
	wpa->snonce_known = 0;
	out->pairwise = 1;
	memcpy(out->tk, wpa->in_force.tk, NCFG_WPA_TK_LEN);
	out->said = "the access point has proved it holds the same PMK; the keys are agreed";
}

void ncfg_wpa_receive(ncfg_wpa_t *wpa, const uint8_t *bytes, size_t length, ncfg_wpa_outcome_t *out)
{
	const uint16_t      kinds = NCFG_WPA_INFO_PAIRWISE | NCFG_WPA_INFO_ACK | NCFG_WPA_INFO_MIC |
	    NCFG_WPA_INFO_ERROR | NCFG_WPA_INFO_REQUEST | NCFG_WPA_INFO_SMK;
	const uint16_t      proved = NCFG_WPA_INFO_SECURE | NCFG_WPA_INFO_ENCRYPTED;
	ncfg_wpa_frame_t    frame;
	ncfg_wpa_key_data_t data;
	uint8_t             plain[KEY_DATA_MAX];
	uint16_t            kind;
	int                 begun = 0;

	memset(out, 0, sizeof(*out));
	out->verdict = NCFG_WPA_IGNORED;
	out->said = "not a key frame";
	if (!wpa->crypto || !ncfg_wpa_frame_read(bytes, length, &frame)) {
		return;
	}
	/* Descriptor version 2 is WPA2's HMAC-SHA1 and AES, 3 AKM 5's AES-128-CMAC; 0 says
	 * "as the AKM has it", which SAE's is. Any other is another kind of frame. */
	if ((frame.info & NCFG_WPA_INFO_VERSION) != descriptor_of(wpa->akm)) {
		out->said = wpa->akm == NCFG_WPA_AKM_SAE ? "a key frame of another kind than SAE's"
		          : wpa->akm == NCFG_WPA_AKM_OWE ? "a key frame of another kind than OWE's"
		          : wpa->akm == NCFG_WPA_AKM_8021X ? "a key frame of another kind than 802.1X's"
		          : wpa->akm == NCFG_WPA_AKM_8021X_SHA256 ? "a key frame of another kind than 802.1X-SHA256's"
		          : by_ft(wpa->akm) ? "a key frame of another kind than fast transition's"
		                                                  : "a key frame of another kind than WPA2's with a passphrase";
		return;
	}
	if (wpa->replay_known && memcmp(frame.replay, wpa->replay, 8) <= 0) {
		out->said = "a key frame that was sent before";
		return;
	}
	kind = frame.info & kinds;
	if (kind == (NCFG_WPA_INFO_PAIRWISE | NCFG_WPA_INFO_ACK)) {
		first(wpa, &frame, out);
		return;
	}
	if ((kind & (uint16_t)~NCFG_WPA_INFO_PAIRWISE) != (NCFG_WPA_INFO_ACK | NCFG_WPA_INFO_MIC)) {
		out->said = "a key frame this station has no part in";
		return;
	}
	if (wpa->has_begun && (kind & NCFG_WPA_INFO_PAIRWISE) &&
	    signed_by(wpa, &wpa->begun, bytes, &frame)) {
		begun = 1;
	} else if (!wpa->has_keys || !signed_by(wpa, &wpa->in_force, bytes, &frame)) {
		/* With a wrong passphrase the access point throws message 2 away and
		 * message 3 never comes, so this is not how one shows itself. */
		out->said = "a key frame that is not signed with this network's key";
		return;
	}
	memcpy(wpa->replay, frame.replay, 8);
	wpa->replay_known = 1;
	if ((frame.info & proved) != proved ||
	    ((kind & NCFG_WPA_INFO_PAIRWISE) && !(frame.info & NCFG_WPA_INFO_INSTALL))) {
		out->said = "a signed key frame that carries no key";
		return;
	}
	if (frame.data_length < 24u || frame.data_length % 8u != 0u ||
	    frame.data_length - 8u > sizeof(plain) ||
	    !wpa->crypto->key_unwrap(wpa->crypto->context, begun ? wpa->begun.kek : wpa->in_force.kek,
	        frame.data, frame.data_length, plain) ||
	    !ncfg_wpa_key_data_read(plain, frame.data_length - 8u, &data)) {
		out->said = "a signed key frame whose keys cannot be read";
		explicit_bzero(plain, sizeof(plain));
		return;
	}
	if (kind & NCFG_WPA_INFO_PAIRWISE) {
		third(wpa, &frame, &data, begun, out);
	} else if (!take_group(wpa, &data, &frame, out)) {
		out->said = "a new group key this station cannot use";
	} else {
		/* A new management group key may come with a new group key; one that
		 * does not come keeps the one in force. */
		if (protects_management(wpa) && data.igtk) {
			(void)take_management(wpa, &data, out);
		}
		answer(wpa, &wpa->in_force, NCFG_WPA_INFO_SECURE, &frame, NULL, NULL, 0, out);
		if (out->verdict != NCFG_WPA_ANSWER) {
			out->group = 0;
			out->management = 0;
		} else {
			out->said = out->group ? "the access point changed the group key"
			                       : "the group key came again, and is not installed twice";
		}
	}
	explicit_bzero(plain, sizeof(plain));
}

int ncfg_wpa_pmk(const ncfg_wpa_crypto_t *crypto, const char *passphrase, const uint8_t *ssid,
    size_t ssid_length, uint8_t out[NCFG_WPA_PMK_LEN], char *err, size_t err_size)
{
	const size_t length = passphrase ? strlen(passphrase) : 0u;
	size_t       at;

	if (length == 64u && strspn(passphrase, "0123456789abcdefABCDEF") == 64u) {
		for (at = 0; at < 64u; at++) {
			const char    c = passphrase[at];
			const uint8_t digit = (uint8_t)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);

			out[at / 2u] = (uint8_t)(at % 2u ? out[at / 2u] | digit : digit << 4);
		}
		return 1;
	}
	if (length < 8u || length > 63u) {
		ncfg_error_set(err, err_size, "a WPA2 passphrase is 8 to 63 characters, or 64 hex digits, "
		    "and this one is %zu", length);
		return 0;
	}
	for (at = 0; at < length; at++) {
		if (passphrase[at] < 32 || passphrase[at] > 126) {
			ncfg_error_set(err, err_size, "character %zu of the passphrase is not one WPA2 has",
			    at + 1u);
			return 0;
		}
	}
	if (ssid_length == 0u || ssid_length > 32u ||
	    !crypto->pbkdf2_sha1(crypto->context, passphrase, length, ssid, ssid_length, out)) {
		ncfg_error_set(err, err_size, "the key of this network could not be made from its passphrase");
		return 0;
	}
	return 1;
}

int ncfg_wpa_begin(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto,
    const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t own[6], const uint8_t theirs[6],
    const uint8_t *asked, size_t asked_length, const uint8_t *seen, size_t seen_length)
{
	return ncfg_wpa_begin_akm(wpa, crypto, NCFG_WPA_AKM_PSK, pmk, own, theirs, asked, asked_length,
	    seen, seen_length);
}

int ncfg_wpa_begin_akm(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto, unsigned akm,
    const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t own[6], const uint8_t theirs[6],
    const uint8_t *asked, size_t asked_length, const uint8_t *seen, size_t seen_length)
{
	ncfg_wpa_forget(wpa);
	if (!crypto || asked_length > sizeof(wpa->asked) || seen_length > sizeof(wpa->seen) ||
	    asked_length == 0u || seen_length == 0u ||
	    (akm != NCFG_WPA_AKM_PSK && akm != NCFG_WPA_AKM_SAE && akm != NCFG_WPA_AKM_OWE &&
	        akm != NCFG_WPA_AKM_8021X && akm != NCFG_WPA_AKM_8021X_SHA256 && !by_ft(akm)) ||
	    ((akm == NCFG_WPA_AKM_SAE || akm == NCFG_WPA_AKM_8021X_SHA256) && (!crypto->hmac_sha256 || !crypto->aes_cmac)) ||
	    (by_ft(akm) && (!crypto->hmac_sha256 || !crypto->aes_cmac || !crypto->sha256)) ||
	    (akm == NCFG_WPA_AKM_OWE && !crypto->hmac_sha256)) {
		return 0;
	}
	wpa->crypto = crypto;
	wpa->akm = akm;
	memcpy(wpa->pmk, pmk, NCFG_WPA_PMK_LEN);
	memcpy(wpa->own, own, 6);
	memcpy(wpa->theirs, theirs, 6);
	memcpy(wpa->asked, asked, asked_length);
	wpa->asked_length = asked_length;
	memcpy(wpa->seen, seen, seen_length);
	wpa->seen_length = seen_length;
	return 1;
}

int ncfg_wpa_begin_ft(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto, const ncfg_wpa_ft_way_t *way,
    const uint8_t pmk_r1[NCFG_WPA_PMK_LEN], const uint8_t r1_name[16], const uint8_t own[6],
    const uint8_t theirs[6], const uint8_t *seen, size_t seen_length, const uint8_t mobility[5],
    const uint8_t *ft, size_t ft_length)
{
	/* Message 2's key data (12.7.6.3): the association's RSN element naming PMKR1Name, then
	 * the association answer's mobility domain and FT elements as they came, and the
	 * association's RSNXE where it had one, which the access point holds message 2 to. */
	uint8_t asked[NCFG_WPA_ELEMENT_MAX];
	size_t  length;

	if (!way || !by_ft(way->akm) || way->rsnx_length > sizeof(way->rsnx) || !ft || ft_length < 2u ||
	    ft_length > NCFG_WPA_ELEMENT_MAX || !mobility || mobility[0] != 54u || mobility[1] != 3u) {
		return 0;
	}
	length = ncfg_wpa_element_ft(asked, way->akm, way->management, r1_name);
	if (length + 5u + ft_length + way->rsnx_length > sizeof(asked)) {
		return 0;
	}
	memcpy(asked + length, mobility, 5);
	memcpy(asked + length + 5u, ft, ft_length);
	length += 5u + ft_length;
	memcpy(asked + length, way->rsnx, way->rsnx_length);
	length += way->rsnx_length;
	if (!ncfg_wpa_begin_akm(wpa, crypto, way->akm, pmk_r1, own, theirs, asked, length, seen, seen_length)) {
		explicit_bzero(asked, sizeof(asked));
		return 0;
	}
	wpa->protect = way->management;
	memcpy(wpa->ft_r1_name, r1_name, sizeof(wpa->ft_r1_name));
	memcpy(wpa->ft_mobility, mobility, sizeof(wpa->ft_mobility));
	memcpy(wpa->ft_element, ft, ft_length);
	wpa->ft_element_length = ft_length;
	explicit_bzero(asked, sizeof(asked));
	return 1;
}

int ncfg_wpa_logged_in_again(ncfg_wpa_t *wpa, const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t *r1_name)
{
	/* In message 2's RSN element the name follows the capabilities and a count of one
	 * (`ncfg_wpa_element_ft`). */
	const size_t at = 24u;

	if (by_ft(wpa->akm) != (r1_name != NULL) ||
	    (r1_name && (wpa->asked_length < at + sizeof(wpa->ft_r1_name) ||
	        !same_secret(wpa->asked + at, wpa->ft_r1_name, sizeof(wpa->ft_r1_name))))) {
		return 0;
	}
	memcpy(wpa->pmk, pmk, NCFG_WPA_PMK_LEN);
	if (r1_name) {
		memcpy(wpa->asked + at, r1_name, sizeof(wpa->ft_r1_name));
		memcpy(wpa->ft_r1_name, r1_name, sizeof(wpa->ft_r1_name));
	}
	/* What the key before began is nothing now. */
	explicit_bzero(&wpa->begun, sizeof(wpa->begun));
	wpa->has_begun = 0;
	explicit_bzero(wpa->snonce, sizeof(wpa->snonce));
	wpa->snonce_known = 0;
	return 1;
}

int ncfg_wpa_ft_moved(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto, const ncfg_wpa_ft_way_t *way,
    const uint8_t pmk_r1[NCFG_WPA_PMK_LEN], const uint8_t r1_name[16], const uint8_t own[6],
    const uint8_t theirs[6], const uint8_t *seen, size_t seen_length, const uint8_t mobility[5],
    const uint8_t *ft, size_t ft_length, const ncfg_wpa_keys_t *keys, const uint8_t gtk[NCFG_WPA_TK_LEN],
    uint8_t gtk_index, const uint8_t *igtk, uint8_t igtk_index)
{
	if (gtk_index == 0u || gtk_index > 3u || (igtk && igtk_index != 4u && igtk_index != 5u) ||
	    (way && way->management && !igtk) ||
	    !ncfg_wpa_begin_ft(wpa, crypto, way, pmk_r1, r1_name, own, theirs, seen, seen_length, mobility, ft,
	        ft_length)) {
		return 0;
	}
	/* The reassociation agreed these, so they are in force with no 4-way; the replay counter
	 * is the new association's, and starts unknown. */
	wpa->in_force = *keys;
	wpa->has_keys = 1;
	memcpy(wpa->group[gtk_index], gtk, NCFG_WPA_TK_LEN);
	wpa->has_group[gtk_index] = 1;
	if (igtk) {
		memcpy(wpa->management[igtk_index - 4u], igtk, NCFG_WPA_IGTK_LEN);
		wpa->has_management[igtk_index - 4u] = 1;
	}
	return 1;
}

void ncfg_wpa_outcome_forget(ncfg_wpa_outcome_t *out)
{
	explicit_bzero(out, sizeof(*out));
	out->said = "";
}

void ncfg_wpa_forget(ncfg_wpa_t *wpa)
{
	explicit_bzero(wpa, sizeof(*wpa));
}
