/*
 * ft.c -- fast transition's keys and elements, the station's side (`ft.h`, where the
 * attacks this is written against are; project.md 10.1112).
 *
 * Everything read here comes from the air before anything has been proved about it:
 * each length is held against what is there before a byte behind it is read, and
 * `c/fuzz/ft_element.c` looks for where that is not so.
 */
#include "ncfg/ft.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <string.h>

#define ID_RSN      48u
#define ID_MOBILITY 54u
#define ID_FT       55u
#define ID_RIC      57u
#define ID_RSNX     244u

#define SUB_R1KH 1u
#define SUB_GTK  2u
#define SUB_R0KH 3u
#define SUB_IGTK 4u

/* The FT element's fixed part (9.4.2.47): MIC control 2, MIC 16, ANonce 32, SNonce 32. */
#define FT_FIXED (2u + 16u + 2u * NCFG_WPA_NONCE_LEN)
#define AT_MIC     4u
#define AT_ANONCE  (AT_MIC + 16u)
#define AT_SNONCE  (AT_ANONCE + NCFG_WPA_NONCE_LEN)

static uint16_t little16(const uint8_t *at)
{
	return (uint16_t)((unsigned)at[1] << 8 | at[0]);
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

int ncfg_ft_element_read(const uint8_t *element, size_t length, ncfg_ft_element_t *out)
{
	size_t at = 2u + FT_FIXED;

	memset(out, 0, sizeof(*out));
	if (!element || length < at || element[0] != ID_FT || element[1] != length - 2u) {
		return 0;
	}
	out->rsnx_used = element[2] & 0x01u;
	out->element_count = element[3];
	out->mic = element + AT_MIC;
	out->anonce = element + AT_ANONCE;
	out->snonce = element + AT_SNONCE;
	while (length - at >= 2u) {
		const uint8_t *sub = element + at;
		const size_t   size = sub[1];

		if (size > length - at - 2u) {
			return 0;
		}
		if (sub[0] == SUB_R1KH) {
			if (size != 6u || out->r1kh) {
				return 0;
			}
			out->r1kh = sub + 2;
		} else if (sub[0] == SUB_R0KH) {
			if (size < 1u || size > NCFG_FT_R0KH_MAX || out->r0kh) {
				return 0;
			}
			out->r0kh = sub + 2;
			out->r0kh_length = size;
		} else if (sub[0] == SUB_GTK) {
			if (out->gtk) {
				return 0;
			}
			out->gtk = sub + 2;
			out->gtk_length = size;
		} else if (sub[0] == SUB_IGTK) {
			if (out->igtk) {
				return 0;
			}
			out->igtk = sub + 2;
			out->igtk_length = size;
		}
		at += size + 2u;
	}
	return at == length;
}

int ncfg_ft_elements_read(const uint8_t *body, size_t length, ncfg_ft_elements_t *out)
{
	size_t at = 0;

	memset(out, 0, sizeof(*out));
	while (length - at >= 2u) {
		const uint8_t *element = body + at;
		const size_t   size = element[1];

		if (size > length - at - 2u) {
			return 0;
		}
		if (element[0] == ID_RSN) {
			if (out->rsn) {
				return 0;
			}
			out->rsn = element;
			out->rsn_length = size + 2u;
		} else if (element[0] == ID_MOBILITY) {
			if (out->mobility || size != 3u) {
				return 0;
			}
			out->mobility = element;
		} else if (element[0] == ID_FT) {
			if (out->ft) {
				return 0;
			}
			out->ft = element;
			out->ft_length = size + 2u;
		} else if (element[0] == ID_RSNX) {
			if (out->rsnx) {
				return 0;
			}
			out->rsnx = element;
			out->rsnx_length = size + 2u;
		} else if (element[0] == ID_RIC && !out->ric) {
			out->ric = element;
		}
		at += size + 2u;
	}
	return 1;
}

int ncfg_ft_rsn_name(const uint8_t *rsn, size_t length, const uint8_t **name)
{
	size_t at = 2u + 2u + 4u; /* id, length, version, the group cipher */
	size_t count;
	int    list;

	*name = NULL;
	if (!rsn || length < at || rsn[0] != ID_RSN || rsn[1] != length - 2u) {
		return 0;
	}
	/* The pairwise ciphers, then the AKMs: each a count and as many suites. */
	for (list = 0; list < 2; list++) {
		if (length - at < 2u) {
			return 0;
		}
		count = little16(rsn + at);
		at += 2u;
		if (count > (length - at) / 4u) {
			return 0;
		}
		at += 4u * count;
	}
	/* The capabilities, then the PMKID count and the PMKIDs. */
	if (length - at < 4u) {
		return 0;
	}
	at += 2u;
	count = little16(rsn + at);
	at += 2u;
	if (count != 1u || length - at < NCFG_FT_NAME_LEN) {
		return 0;
	}
	*name = rsn + at;
	return 1;
}

/* RSN of LENGTH without its PMKIDs into OUT: up to the capabilities as it is, then, where
 * a group management cipher follows, a PMKID count of zero and it. Its length, or 0 where
 * it cannot be read. */
static size_t without_names(const uint8_t *rsn, size_t length, uint8_t *out)
{
	size_t at = 2u + 2u + 4u;
	size_t count;
	size_t rest;
	int    list;

	if (!rsn || length < at || length > 257u || rsn[0] != ID_RSN || rsn[1] != length - 2u) {
		return 0;
	}
	for (list = 0; list < 2; list++) {
		if (length - at < 2u) {
			return 0;
		}
		count = little16(rsn + at);
		at += 2u;
		if (count > (length - at) / 4u) {
			return 0;
		}
		at += 4u * count;
	}
	if (length - at < 2u) {
		memcpy(out, rsn, at);
		return at;
	}
	at += 2u; /* the capabilities */
	memcpy(out, rsn, at);
	if (length - at < 2u) {
		return length - at == 0u ? at : 0u;
	}
	count = little16(rsn + at);
	if (count > (length - at - 2u) / NCFG_FT_NAME_LEN) {
		return 0;
	}
	rest = length - at - 2u - count * NCFG_FT_NAME_LEN;
	if (rest) {
		out[at] = 0u;
		out[at + 1u] = 0u;
		memcpy(out + at + 2u, rsn + length - rest, rest);
		return at + 2u + rest;
	}
	return at;
}

int ncfg_ft_rsn_same(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length)
{
	uint8_t      one[257];
	uint8_t      other[257];
	const size_t one_length = without_names(a, a_length, one);
	const size_t other_length = without_names(b, b_length, other);

	/* The length byte is the one thing that may differ, and the rest says it. */
	return one_length != 0u && one_length == other_length && memcmp(one + 2, other + 2, one_length - 2u) == 0;
}

/*
 * KDF-Hash-Length over HMAC-SHA256 (12.7.1.6.2): HMAC(KEY, i || LABEL || CONTEXT || L) for
 * i from 1, i and L two bytes little-endian, L in bits, the label without its NUL; BITS of
 * it into OUT.
 */
static int kdf_sha256(const ncfg_wpa_crypto_t *crypto, const uint8_t *key, size_t key_length, const char *label,
    const uint8_t *context, size_t context_length, uint8_t *out, unsigned bits)
{
	uint8_t      said[2u + 8u + 1u + 32u + 2u + NCFG_FT_R0KH_MAX + 6u + 2u + 2u * NCFG_WPA_NONCE_LEN];
	uint8_t      made[32];
	const size_t label_length = strlen(label);
	const size_t bytes = bits / 8u;
	size_t       done = 0;
	uint16_t     round = 1;
	int          ok = 1;

	if (!crypto || !crypto->hmac_sha256 || label_length > 8u ||
	    context_length > sizeof(said) - 4u - label_length) {
		return 0;
	}
	memcpy(said + 2, label, label_length);
	memcpy(said + 2u + label_length, context, context_length);
	said[2u + label_length + context_length] = (uint8_t)(bits & 0xffu);
	said[3u + label_length + context_length] = (uint8_t)(bits >> 8);
	while (done < bytes && ok) {
		const size_t take = bytes - done < 32u ? bytes - done : 32u;

		said[0] = (uint8_t)(round & 0xffu);
		said[1] = (uint8_t)(round >> 8);
		ok = crypto->hmac_sha256(crypto->context, key, key_length, said, 4u + label_length + context_length,
		    made);
		memcpy(out + done, made, take);
		done += take;
		round++;
	}
	explicit_bzero(made, sizeof(made));
	explicit_bzero(said, sizeof(said));
	return ok;
}

/* Truncate-128(SHA-256(the PARTS one after the other)), the names of FT's keys. */
static int name_of(const ncfg_wpa_crypto_t *crypto, const uint8_t *const *parts, const size_t *lengths,
    size_t count, uint8_t out[NCFG_FT_NAME_LEN])
{
	uint8_t said[6u + NCFG_FT_NAME_LEN + 6u + 6u];
	uint8_t hash[32];
	size_t  used = 0;
	size_t  at;
	int     ok;

	if (!crypto || !crypto->sha256) {
		return 0;
	}
	for (at = 0; at < count; at++) {
		if (lengths[at] > sizeof(said) - used) {
			return 0;
		}
		memcpy(said + used, parts[at], lengths[at]);
		used += lengths[at];
	}
	ok = crypto->sha256(crypto->context, said, used, hash);
	memcpy(out, hash, NCFG_FT_NAME_LEN);
	explicit_bzero(hash, sizeof(hash));
	return ok;
}

int ncfg_ft_root(const ncfg_wpa_crypto_t *crypto, const ncfg_wpa_ft_way_t *way,
    const uint8_t xxkey[NCFG_WPA_PMK_LEN], const uint8_t *ssid, size_t ssid_length,
    const uint8_t mobility[NCFG_FT_MOBILITY_LEN], const uint8_t *r0kh, size_t r0kh_length, const uint8_t own[6],
    ncfg_ft_root_t *out)
{
	uint8_t              context[1u + 32u + 2u + 1u + NCFG_FT_R0KH_MAX + 6u];
	uint8_t              data[48];
	size_t               at = 0;
	static const uint8_t label[] = "FT-R0N";
	const uint8_t       *parts[2];
	size_t               lengths[2];
	int                  ok;

	memset(out, 0, sizeof(*out));
	if (!way || (way->akm != NCFG_WPA_AKM_FT_PSK && way->akm != NCFG_WPA_AKM_FT_SAE &&
	        way->akm != NCFG_WPA_AKM_FT_8021X) ||
	    (way->akm == NCFG_WPA_AKM_FT_SAE && !way->management) || way->rsnx_length > sizeof(way->rsnx) ||
	    ssid_length == 0u || ssid_length > 32u || r0kh_length == 0u || r0kh_length > NCFG_FT_R0KH_MAX ||
	    mobility[0] != ID_MOBILITY || mobility[1] != 3u) {
		return 0;
	}
	/* SSIDlength || SSID || MDID || R0KHlength || R0KH-ID || S0KH-ID */
	context[at++] = (uint8_t)ssid_length;
	memcpy(context + at, ssid, ssid_length);
	at += ssid_length;
	memcpy(context + at, mobility + 2, 2);
	at += 2u;
	context[at++] = (uint8_t)r0kh_length;
	memcpy(context + at, r0kh, r0kh_length);
	at += r0kh_length;
	memcpy(context + at, own, 6);
	at += 6u;
	/* PMK-R0 the first 256 bits, PMK-R0Name-Salt the 128 after them. */
	ok = kdf_sha256(crypto, xxkey, NCFG_WPA_PMK_LEN, "FT-R0", context, at, data, 384u);
	parts[0] = label;
	lengths[0] = 6u;
	parts[1] = data + 32;
	lengths[1] = 16u;
	ok = ok && name_of(crypto, parts, lengths, 2u, out->r0_name);
	if (ok) {
		out->way = *way;
		memcpy(out->pmk_r0, data, NCFG_WPA_PMK_LEN);
		memcpy(out->mobility, mobility, NCFG_FT_MOBILITY_LEN);
		memcpy(out->r0kh, r0kh, r0kh_length);
		out->r0kh_length = r0kh_length;
		memcpy(out->own, own, 6);
	}
	explicit_bzero(data, sizeof(data));
	explicit_bzero(context, sizeof(context));
	return ok;
}

int ncfg_ft_r1(const ncfg_wpa_crypto_t *crypto, const ncfg_ft_root_t *root, const uint8_t r1kh[6],
    uint8_t pmk_r1[NCFG_WPA_PMK_LEN], uint8_t r1_name[NCFG_FT_NAME_LEN])
{
	static const uint8_t label[] = "FT-R1N";
	uint8_t              context[12];
	const uint8_t       *parts[4];
	size_t               lengths[4];

	memcpy(context, r1kh, 6);
	memcpy(context + 6, root->own, 6);
	parts[0] = label;
	lengths[0] = 6u;
	parts[1] = root->r0_name;
	lengths[1] = NCFG_FT_NAME_LEN;
	parts[2] = r1kh;
	lengths[2] = 6u;
	parts[3] = root->own;
	lengths[3] = 6u;
	return kdf_sha256(crypto, root->pmk_r0, NCFG_WPA_PMK_LEN, "FT-R1", context, sizeof(context), pmk_r1, 256u) &&
	    name_of(crypto, parts, lengths, 4u, r1_name);
}

int ncfg_ft_ptk(const ncfg_wpa_crypto_t *crypto, const uint8_t pmk_r1[NCFG_WPA_PMK_LEN],
    const uint8_t snonce[NCFG_WPA_NONCE_LEN], const uint8_t anonce[NCFG_WPA_NONCE_LEN], const uint8_t bssid[6],
    const uint8_t own[6], ncfg_wpa_keys_t *out)
{
	uint8_t context[2u * NCFG_WPA_NONCE_LEN + 12u];
	uint8_t made[48];
	int     ok;

	memcpy(context, snonce, NCFG_WPA_NONCE_LEN);
	memcpy(context + NCFG_WPA_NONCE_LEN, anonce, NCFG_WPA_NONCE_LEN);
	memcpy(context + 2u * NCFG_WPA_NONCE_LEN, bssid, 6);
	memcpy(context + 2u * NCFG_WPA_NONCE_LEN + 6u, own, 6);
	ok = kdf_sha256(crypto, pmk_r1, NCFG_WPA_PMK_LEN, "FT-PTK", context, sizeof(context), made, 384u);
	if (ok) {
		memcpy(out->kck, made, 16);
		memcpy(out->kek, made + 16, 16);
		memcpy(out->tk, made + 32, 16);
		memcpy(out->anonce, anonce, NCFG_WPA_NONCE_LEN);
	}
	explicit_bzero(made, sizeof(made));
	return ok;
}

/* An FT element of ours into OUT: the MIC control -- RSNXE_USED where it says so, and the
 * count -- a MIC of zeros, the two nonces (either may be NULL, for zeros), R1KH-ID where it
 * is not NULL, and R0KH-ID. Its length. */
static size_t write_ft(uint8_t *out, int rsnx_used, uint8_t element_count, const uint8_t *anonce,
    const uint8_t *snonce, const uint8_t *r1kh, const ncfg_ft_root_t *root)
{
	size_t at = 2u + FT_FIXED;

	memset(out, 0, at);
	out[0] = ID_FT;
	out[2] = rsnx_used ? 0x01u : 0x00u;
	out[3] = element_count;
	if (anonce) {
		memcpy(out + AT_ANONCE, anonce, NCFG_WPA_NONCE_LEN);
	}
	if (snonce) {
		memcpy(out + AT_SNONCE, snonce, NCFG_WPA_NONCE_LEN);
	}
	if (r1kh) {
		out[at] = SUB_R1KH;
		out[at + 1u] = 6u;
		memcpy(out + at + 2u, r1kh, 6);
		at += 8u;
	}
	out[at] = SUB_R0KH;
	out[at + 1u] = (uint8_t)root->r0kh_length;
	memcpy(out + at + 2u, root->r0kh, root->r0kh_length);
	at += 2u + root->r0kh_length;
	out[1] = (uint8_t)(at - 2u);
	return at;
}

/* AES-128-CMAC(KCK, SPA || AA || SEQ || RSN || MDE || FTE with its MIC zero [|| RSNXE]), as
 * 13.8.4 and 13.8.5 have it, into MIC. */
static int mic_of(const ncfg_wpa_crypto_t *crypto, const uint8_t kck[16], const uint8_t own[6],
    const uint8_t target[6], uint8_t seq, const uint8_t *rsn, size_t rsn_length, const uint8_t *mobility,
    const uint8_t *ft, size_t ft_length, const uint8_t *rsnx, size_t rsnx_length, uint8_t mic[16])
{
	uint8_t said[13u + 257u + NCFG_FT_MOBILITY_LEN + 257u + 257u];
	size_t  at = 0;
	int     ok;

	if (!crypto || !crypto->aes_cmac || rsn_length > 257u || ft_length > 257u || ft_length < 2u + FT_FIXED ||
	    rsnx_length > 257u) {
		return 0;
	}
	memcpy(said, own, 6);
	memcpy(said + 6, target, 6);
	said[12] = seq;
	at = 13u;
	memcpy(said + at, rsn, rsn_length);
	at += rsn_length;
	memcpy(said + at, mobility, NCFG_FT_MOBILITY_LEN);
	at += NCFG_FT_MOBILITY_LEN;
	memcpy(said + at, ft, ft_length);
	memset(said + at + AT_MIC, 0, 16);
	at += ft_length;
	if (rsnx_length) {
		memcpy(said + at, rsnx, rsnx_length);
		at += rsnx_length;
	}
	ok = crypto->aes_cmac(crypto->context, kck, said, at, mic);
	explicit_bzero(said, sizeof(said));
	return ok;
}

size_t ncfg_ft_begin(ncfg_ft_t *ft, const ncfg_wpa_crypto_t *crypto, const ncfg_ft_root_t *root,
    const uint8_t target[6], uint8_t *out, size_t cap, char *why, size_t why_size)
{
	size_t at;

	ncfg_ft_forget(ft);
	if (!crypto || !crypto->random || !crypto->sha256 || !crypto->aes_cmac || !crypto->hmac_sha256 ||
	    !crypto->key_unwrap || !root || root->r0kh_length == 0u || cap < NCFG_FT_ELEMENTS_MAX) {
		ncfg_error_set(why, why_size, "a fast transition was begun without what it is made of");
		return 0;
	}
	if (!crypto->random(crypto->context, ft->snonce, sizeof(ft->snonce))) {
		ncfg_error_set(why, why_size, "no random number for the fast transition's nonce could be had");
		return 0;
	}
	ft->crypto = crypto;
	ft->root = root;
	memcpy(ft->target, target, 6);
	/* RSNE (PMKR0Name) || MDE || FTE (SNonce, R0KH-ID) [|| RSNXE], unsigned: 13.8.2. As
	 * wpa_supplicant does, the RSNXE goes where the association had one, and is said used
	 * only in the signed reassociation. */
	at = ncfg_wpa_element_ft(out, root->way.akm, root->way.management, root->r0_name);
	memcpy(out + at, root->mobility, NCFG_FT_MOBILITY_LEN);
	at += NCFG_FT_MOBILITY_LEN;
	at += write_ft(out + at, 0, 0u, NULL, ft->snonce, NULL, root);
	memcpy(out + at, root->way.rsnx, root->way.rsnx_length);
	at += root->way.rsnx_length;
	return at;
}

int ncfg_ft_answered(ncfg_ft_t *ft, const uint8_t *body, size_t length, char *why, size_t why_size)
{
	ncfg_ft_elements_t elements;
	ncfg_ft_element_t  element;
	const uint8_t     *name = NULL;
	uint8_t            mic[16];
	size_t             at;

	if (!ft->crypto || ft->answered || ft->spent) {
		ncfg_error_set(why, why_size, "an authentication answer came to no fast transition begun");
		return 0;
	}
	if (!ncfg_ft_elements_read(body, length, &elements) || !elements.rsn || !elements.mobility || !elements.ft ||
	    !ncfg_ft_element_read(elements.ft, elements.ft_length, &element)) {
		ncfg_error_set(why, why_size, "the access point's authentication answer lacks an element fast "
		    "transition needs, or one cannot be read");
		return 0;
	}
	if (!ncfg_ft_rsn_name(elements.rsn, elements.rsn_length, &name) ||
	    !same_secret(name, ft->root->r0_name, NCFG_FT_NAME_LEN)) {
		ncfg_error_set(why, why_size, "the access point's authentication answer names another PMK-R0 "
		    "than the one asked for");
		return 0;
	}
	if (memcmp(elements.mobility + 2, ft->root->mobility + 2, 2) != 0) {
		ncfg_error_set(why, why_size, "the access point answered for mobility domain %02x%02x, not "
		    "%02x%02x", elements.mobility[2], elements.mobility[3], ft->root->mobility[2],
		    ft->root->mobility[3]);
		return 0;
	}
	if (!same_secret(element.snonce, ft->snonce, NCFG_WPA_NONCE_LEN)) {
		ncfg_error_set(why, why_size, "the access point's authentication answer is to another SNonce");
		return 0;
	}
	if (!element.r0kh || element.r0kh_length != ft->root->r0kh_length ||
	    memcmp(element.r0kh, ft->root->r0kh, element.r0kh_length) != 0 || !element.r1kh) {
		ncfg_error_set(why, why_size, "the access point's authentication answer names another R0KH-ID, "
		    "or no R1KH-ID");
		return 0;
	}
	memcpy(ft->anonce, element.anonce, NCFG_WPA_NONCE_LEN);
	memcpy(ft->r1kh, element.r1kh, 6);
	if (!ncfg_ft_r1(ft->crypto, ft->root, ft->r1kh, ft->pmk_r1, ft->r1_name) ||
	    !ncfg_ft_ptk(ft->crypto, ft->pmk_r1, ft->snonce, ft->anonce, ft->target, ft->root->own, &ft->keys)) {
		ncfg_error_set(why, why_size, "the fast transition's keys could not be derived: the crypto library "
		    "refused");
		return 0;
	}
	/* RSNE (PMKR1Name) || MDE || FTE (both nonces, both key holders, its MIC over the
	 * three) [|| RSNXE, the fourth the MIC covers, said used in the MIC control: 13.8.4]. */
	at = ncfg_wpa_element_ft(ft->request, ft->root->way.akm, ft->root->way.management, ft->r1_name);
	{
		const size_t   rsn_length = at;
		const size_t   rsnx_length = ft->root->way.rsnx_length;
		const uint8_t *rsnx = ft->root->way.rsnx;
		size_t         ft_at;
		size_t         ft_length;

		memcpy(ft->request + at, ft->root->mobility, NCFG_FT_MOBILITY_LEN);
		at += NCFG_FT_MOBILITY_LEN;
		ft_at = at;
		ft_length = write_ft(ft->request + at, rsnx_length != 0u, rsnx_length ? 4u : 3u, ft->anonce, ft->snonce,
		    ft->r1kh, ft->root);
		at += ft_length;
		memcpy(ft->request + at, rsnx, rsnx_length);
		at += rsnx_length;
		if (!mic_of(ft->crypto, ft->keys.kck, ft->root->own, ft->target, 5u, ft->request, rsn_length,
		        ft->root->mobility, ft->request + ft_at, ft_length, rsnx_length ? rsnx : NULL, rsnx_length, mic)) {
			ncfg_error_set(why, why_size, "the reassociation could not be signed: the crypto library refused");
			return 0;
		}
		memcpy(ft->request + ft_at + AT_MIC, mic, 16);
	}
	ft->request_length = at;
	ft->answered = 1;
	return 1;
}

/* A wrapped key of a subelement, from WRAPPED of LENGTH, unwrapped with KEK into OUT; KEY_LENGTH
 * bytes of it are the key. */
static int unwrapped(const ncfg_wpa_crypto_t *crypto, const uint8_t kek[16], const uint8_t *wrapped, size_t length,
    size_t key_length, uint8_t *out, size_t out_size)
{
	uint8_t plain[64];
	int     ok;

	if (length < 24u || length % 8u != 0u || length - 8u > sizeof(plain) || key_length > length - 8u ||
	    key_length != out_size) {
		return 0;
	}
	ok = crypto->key_unwrap(crypto->context, kek, wrapped, length, plain);
	if (ok) {
		memcpy(out, plain, key_length);
	}
	explicit_bzero(plain, sizeof(plain));
	return ok;
}

int ncfg_ft_finished(ncfg_ft_t *ft, const uint8_t *body, size_t length, ncfg_ft_group_t *out, char *why,
    size_t why_size)
{
	ncfg_ft_elements_t elements;
	ncfg_ft_element_t  element;
	const uint8_t     *name = NULL;
	uint8_t            mic[16];
	const int          was_spent = ft->spent;
	int                rsnx_counted;

	memset(out, 0, sizeof(*out));
	if (!ft->crypto || !ft->answered || was_spent) {
		ncfg_error_set(why, why_size, was_spent ? "a reassociation answer came again for a fast transition "
		    "whose keys were handed out: refused, and nothing is installed twice"
		    : "a reassociation answer came to no fast transition under way");
		return 0;
	}
	ft->spent = 1;
	if (!ncfg_ft_elements_read(body, length, &elements) || !elements.rsn || !elements.mobility || !elements.ft ||
	    !ncfg_ft_element_read(elements.ft, elements.ft_length, &element)) {
		ncfg_error_set(why, why_size, "the access point's reassociation answer lacks an element fast "
		    "transition needs, or one cannot be read");
		return 0;
	}
	/* What the MIC covers is what its count says: the three, and the RSNXE where it is
	 * counted too. A RIC this station never asked for is refused rather than covered. */
	rsnx_counted = elements.rsnx && element.element_count == 4u;
	if (elements.ric || element.element_count != (rsnx_counted ? 4u : 3u)) {
		ncfg_error_set(why, why_size, "the access point's reassociation answer signs %u elements, not the "
		    "three of fast transition", (unsigned)element.element_count);
		return 0;
	}
	if (!mic_of(ft->crypto, ft->keys.kck, ft->root->own, ft->target, 6u, elements.rsn, elements.rsn_length,
	        elements.mobility, elements.ft, elements.ft_length, rsnx_counted ? elements.rsnx : NULL,
	        rsnx_counted ? elements.rsnx_length : 0u, mic) ||
	    !same_secret(mic, element.mic, 16)) {
		ncfg_error_set(why, why_size, "the access point's reassociation answer is not signed with the "
		    "fast transition's key");
		return 0;
	}
	if (!ncfg_ft_rsn_name(elements.rsn, elements.rsn_length, &name) ||
	    !same_secret(name, ft->r1_name, NCFG_FT_NAME_LEN) ||
	    memcmp(elements.mobility + 2, ft->root->mobility + 2, 2) != 0 ||
	    !same_secret(element.snonce, ft->snonce, NCFG_WPA_NONCE_LEN) ||
	    !same_secret(element.anonce, ft->anonce, NCFG_WPA_NONCE_LEN) ||
	    !element.r1kh || memcmp(element.r1kh, ft->r1kh, 6) != 0 ||
	    !element.r0kh || element.r0kh_length != ft->root->r0kh_length ||
	    memcmp(element.r0kh, ft->root->r0kh, element.r0kh_length) != 0) {
		ncfg_error_set(why, why_size, "the access point's signed reassociation answer is to another "
		    "exchange: its PMKR1Name, mobility domain, nonces or key holders are not ours");
		return 0;
	}
	/* Key info 2 (the key id in its low two bits), key length 1, RSC 8, the key wrapped. */
	if (!element.gtk || element.gtk_length < 11u ||
	    !unwrapped(ft->crypto, ft->keys.kek, element.gtk + 11, element.gtk_length - 11u, element.gtk[2], out->gtk,
	        sizeof(out->gtk)) ||
	    (little16(element.gtk) & 0x03u) == 0u) {
		ncfg_error_set(why, why_size, "the access point's reassociation answer carries no group key this "
		    "station can use");
		explicit_bzero(out, sizeof(*out));
		return 0;
	}
	out->gtk_index = (uint8_t)(little16(element.gtk) & 0x03u);
	memcpy(out->gtk_rsc, element.gtk + 3, sizeof(out->gtk_rsc));
	/* Key id 2, IPN 6, key length 1, the key wrapped: required where the way protects
	 * management frames (10.1113), and taken where the access point sends one anyway. */
	if (!element.igtk && ft->root->way.management) {
		ncfg_error_set(why, why_size, "the access point's reassociation answer carries no management "
		    "group key, which protected management frames require");
		explicit_bzero(out, sizeof(*out));
		return 0;
	}
	if (element.igtk) {
		if (element.igtk_length < 9u ||
		    (little16(element.igtk) != 4u && little16(element.igtk) != 5u) ||
		    !unwrapped(ft->crypto, ft->keys.kek, element.igtk + 9, element.igtk_length - 9u, element.igtk[8],
		        out->igtk, sizeof(out->igtk))) {
			ncfg_error_set(why, why_size, "the access point's reassociation answer carries a management "
			    "group key that cannot be read");
			explicit_bzero(out, sizeof(*out));
			return 0;
		}
		out->management = 1;
		out->igtk_index = (uint8_t)little16(element.igtk);
		memcpy(out->igtk_pn, element.igtk + 2, sizeof(out->igtk_pn));
	}
	if (elements.ft_length <= sizeof(out->ft)) {
		memcpy(out->ft, elements.ft, elements.ft_length);
		out->ft_length = elements.ft_length;
	}
	/* Spent: the nonce goes, so nothing can be made to match it again. */
	explicit_bzero(ft->snonce, sizeof(ft->snonce));
	return 1;
}

void ncfg_ft_forget(ncfg_ft_t *ft)
{
	explicit_bzero(ft, sizeof(*ft));
}

void ncfg_ft_root_forget(ncfg_ft_root_t *root)
{
	explicit_bzero(root, sizeof(*root));
}
