/*
 * frame.c -- EAPOL-Key frames and RSN elements, read and written (`wpa.h`).
 *
 * Everything here reads bytes a stranger in radio range chose, before anything
 * has been proved about them. Each length is held against what is there before a
 * byte behind it is read; `c/fuzz/eapol_key.c` looks for where that is not so.
 */
#include "station_internal.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <string.h>

/* Where each field of the key descriptor is, from the 802.1X header on. */
enum {
	AT_TYPE = 1, AT_BODY = 2, AT_DESCRIPTOR = 4, AT_INFO = 5, AT_KEY_LENGTH = 7, AT_REPLAY = 9,
	AT_NONCE = 17, AT_RSC = 65, AT_MIC = NCFG_WPA_AT_MIC, AT_DATA_LENGTH = 97,
	AT_DATA = NCFG_WPA_AT_DATA
};

#define EAPOL_KEY 3u
#define DESCRIPTOR_RSN 2u

static uint16_t big16(const uint8_t *at)
{
	return (uint16_t)((unsigned)at[0] << 8 | at[1]);
}

static uint16_t little16(const uint8_t *at)
{
	return (uint16_t)((unsigned)at[1] << 8 | at[0]);
}

static void put_big16(uint8_t *at, size_t value)
{
	at[0] = (uint8_t)(value >> 8);
	at[1] = (uint8_t)value;
}

int ncfg_wpa_frame_read(const uint8_t *bytes, size_t length, ncfg_wpa_frame_t *frame)
{
	size_t said;

	memset(frame, 0, sizeof(*frame));
	if (length < AT_DATA || bytes[AT_TYPE] != EAPOL_KEY || bytes[AT_DESCRIPTOR] != DESCRIPTOR_RSN) {
		return 0;
	}
	/* Ethernet pads a short frame, so more than it says is nothing wrong. */
	said = (size_t)big16(bytes + AT_BODY) + AT_DESCRIPTOR;
	if (said > length || said < AT_DATA) {
		return 0;
	}
	frame->data_length = big16(bytes + AT_DATA_LENGTH);
	if (frame->data_length > said - AT_DATA) {
		return 0;
	}
	frame->info = big16(bytes + AT_INFO);
	frame->key_length = big16(bytes + AT_KEY_LENGTH);
	frame->replay = bytes + AT_REPLAY;
	frame->nonce = bytes + AT_NONCE;
	frame->rsc = bytes + AT_RSC;
	frame->mic = bytes + AT_MIC;
	frame->data = bytes + AT_DATA;
	frame->length = said;
	return 1;
}

size_t ncfg_wpa_frame_write(uint8_t *out, uint16_t info, const uint8_t replay[8],
    const uint8_t *nonce, const uint8_t *data, size_t data_length)
{
	memset(out, 0, AT_DATA);
	out[0] = 1; /* 802.1X-2001's number, which every access point takes */
	out[AT_TYPE] = EAPOL_KEY;
	put_big16(out + AT_BODY, AT_DATA - AT_DESCRIPTOR + data_length);
	out[AT_DESCRIPTOR] = DESCRIPTOR_RSN;
	put_big16(out + AT_INFO, info);
	memcpy(out + AT_REPLAY, replay, 8);
	if (nonce) {
		memcpy(out + AT_NONCE, nonce, NCFG_WPA_NONCE_LEN);
	}
	put_big16(out + AT_DATA_LENGTH, data_length);
	if (data_length) {
		memcpy(out + AT_DATA, data, data_length);
	}
	return AT_DATA + data_length;
}

/* A suite of the standard's own, 00-0F-AC:KIND. */
static int suite_is(const uint8_t *at, uint8_t kind)
{
	return at[0] == 0x00 && at[1] == 0x0f && at[2] == 0xac && at[3] == kind;
}

/* A counted list of suites at *AT, and whether KIND is in it. 0 where it runs
 * past END. */
static int suites(const uint8_t **at, const uint8_t *end, uint8_t kind, int *has)
{
	size_t count;

	*has = 0;
	if (end - *at < 2) {
		return 0;
	}
	count = little16(*at);
	*at += 2;
	if (count == 0u || (size_t)(end - *at) / 4u < count) {
		return 0;
	}
	for (; count > 0u; count--, *at += 4) {
		*has |= suite_is(*at, kind);
	}
	return 1;
}

/* Why a network whose group cipher, at SUITE, is not CCMP is not joined. A router set to
 * "WPA/WPA2 mixed" sends TKIP to everybody, and its owner is told what to change. */
static const char *not_ccmp(const uint8_t *suite)
{
	return suite_is(suite, 2)
	    ? "still allows the old WPA encryption, TKIP, which this wifi client does not join: set the router to "
	      "WPA2 or WPA3 alone (AES), or the radio's client to wpa_supplicant"
	    : "encrypts what it sends to everybody with something other than CCMP";
}

int ncfg_wpa_offered(const uint8_t *element, size_t length, char *why, size_t why_size)
{
	const uint8_t *at = element + 2;
	const uint8_t *end = element + length;
	int            pairwise;
	int            by_passphrase;
	const char    *said = NULL;

	if (!element || length < 2u || element[0] != 0x30 || element[1] != length - 2u ||
	    end - at < 6 || little16(at) != 1u) {
		ncfg_error_set(why, why_size, "says nothing of WPA2 that can be read");
		return 0;
	}
	at += 2;
	if (!suite_is(at, 4)) {
		said = not_ccmp(at);
	}
	at += 4;
	if (!suites(&at, end, 4, &pairwise) || !suites(&at, end, 2, &by_passphrase)) {
		said = "says nothing of WPA2 that can be read";
	} else if (!said && !pairwise) {
		said = "offers no CCMP";
	} else if (!said && !by_passphrase) {
		said = "is joined by something other than a WPA2 passphrase";
	} else if (!said && end - at >= 2 && (little16(at) & 0x0040u)) {
		said = "requires protected management frames, which netcfgd's own station does not do yet";
	}
	if (said) {
		ncfg_error_set(why, why_size, "%s", said);
		return 0;
	}
	return 1;
}

static int offered_akm(const uint8_t *element, size_t length, uint8_t akm, const char *name, char *why,
    size_t why_size);

int ncfg_wpa_offered_sae(const uint8_t *element, size_t length, char *why, size_t why_size)
{
	return offered_akm(element, length, 8, "SAE", why, why_size);
}

int ncfg_wpa_offered_owe(const uint8_t *element, size_t length, char *why, size_t why_size)
{
	return offered_akm(element, length, 18, "OWE", why, why_size);
}

/* CCMP both ways, AKM, and protected management frames at least capable: what WPA3's
 * two ways in, SAE and OWE (10.1099, 10.1102), each ask of a beacon. */
static int offered_akm(const uint8_t *element, size_t length, uint8_t akm, const char *name, char *why,
    size_t why_size)
{
	const uint8_t *at = element + 2;
	const uint8_t *end = element + length;
	int            pairwise;
	int            by_sae;
	const char    *said = NULL;

	if (!element || length < 2u || element[0] != 0x30 || element[1] != length - 2u ||
	    end - at < 6 || little16(at) != 1u) {
		ncfg_error_set(why, why_size, "says nothing of WPA3 that can be read");
		return 0;
	}
	at += 2;
	if (!suite_is(at, 4)) {
		said = not_ccmp(at);
	}
	at += 4;
	if (!suites(&at, end, 4, &pairwise) || !suites(&at, end, akm, &by_sae)) {
		said = "says nothing of WPA3 that can be read";
	} else if (!said && !pairwise) {
		said = "offers no CCMP";
	} else if (!said && !by_sae) {
		ncfg_error_set(why, why_size, "offers no %s", name);
		return 0;
	} else if (!said && (end - at < 2 || !(little16(at) & 0x0080u))) {
		/* MFPC, bit 7: SAE or OWE without protected management frames is not WPA3. */
		ncfg_error_set(why, why_size, "offers %s without protected management frames", name);
		return 0;
	}
	if (said) {
		ncfg_error_set(why, why_size, "%s", said);
		return 0;
	}
	return 1;
}

int ncfg_wpa_offered_eap(const uint8_t *element, size_t length, unsigned *akm, char *why, size_t why_size)
{
	const uint8_t *at = element + 2;
	const uint8_t *end = element + length;
	const uint8_t *akms;
	unsigned       capabilities = 0;
	int            pairwise = 0;
	int            has_sha256 = 0;
	int            has_plain = 0;
	const char    *said = NULL;

	*akm = 0u;
	if (!element || length < 2u || element[0] != 0x30 || element[1] != length - 2u ||
	    end - at < 6 || little16(at) != 1u) {
		ncfg_error_set(why, why_size, "says nothing of WPA2 that can be read");
		return 0;
	}
	at += 2;
	if (!suite_is(at, 4)) {
		said = not_ccmp(at);
	}
	at += 4;
	akms = NULL;
	if (!suites(&at, end, 4, &pairwise)) {
		said = "says nothing of WPA2 that can be read";
	} else {
		akms = at;
		if (!suites(&at, end, NCFG_WPA_AKM_8021X_SHA256, &has_sha256)) {
			said = "says nothing of WPA2 that can be read";
		} else {
			at = akms;
			(void)suites(&at, end, NCFG_WPA_AKM_8021X, &has_plain);
			capabilities = end - at >= 2 ? little16(at) : 0u;
		}
	}
	if (!said && !pairwise) {
		said = "offers no CCMP";
	} else if (!said && has_sha256 && (capabilities & 0x0080u)) {
		/* MFPC, bit 7: AKM 5 with protected management frames, preferred. */
		*akm = NCFG_WPA_AKM_8021X_SHA256;
		return 1;
	} else if (!said && has_plain && !(capabilities & 0x0040u)) {
		*akm = NCFG_WPA_AKM_8021X;
		return 1;
	} else if (!said && has_plain) {
		said = "requires protected management frames with 802.1X's AKM 1, which netcfgd's own station "
		       "does only by AKM 5, which it does not offer";
	} else if (!said && has_sha256) {
		said = "offers 802.1X-SHA256 without protected management frames";
	} else if (!said) {
		said = "offers no 802.1X";
	}
	ncfg_error_set(why, why_size, "%s", said);
	return 0;
}

size_t ncfg_wpa_element_eap(uint8_t *out, unsigned akm)
{
	/* AKM 5 as SAE's, protected management frames required; AKM 1 as a passphrase's,
	 * none asked for. */
	const size_t length = akm == NCFG_WPA_AKM_8021X_SHA256 ? ncfg_wpa_element_sae(out) : ncfg_wpa_element(out);

	out[19] = (uint8_t)akm;
	return length;
}

size_t ncfg_wpa_element_sae(uint8_t *out)
{
	/* Version 1, group CCMP, pairwise CCMP, AKM SAE, capabilities MFPR | MFPC,
	 * no PMKID, and BIP-CMAC-128 for the management frames it protects. */
	static const uint8_t element[] = { 0x30, 0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
		0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0, 0x00,
		0x00, 0x00, 0x00, 0x0f, 0xac, 0x06 };

	memcpy(out, element, sizeof(element));
	return sizeof(element);
}

size_t ncfg_wpa_element_owe(uint8_t *out)
{
	/* As SAE's, AKM 18. */
	const size_t length = ncfg_wpa_element_sae(out);

	out[19] = 18;
	return length;
}

int ncfg_wpa_offered_ft(const uint8_t *element, size_t length, unsigned akm, int *management, char *why,
    size_t why_size)
{
	const uint8_t *at = element + 2;
	const uint8_t *end = element + length;
	int            pairwise;
	int            by_ft;
	unsigned       capabilities;
	const char    *said = NULL;

	*management = 0;
	if (akm != NCFG_WPA_AKM_FT_PSK && akm != NCFG_WPA_AKM_FT_SAE && akm != NCFG_WPA_AKM_FT_8021X) {
		ncfg_error_set(why, why_size, "is asked of a fast transition this station does not know");
		return 0;
	}
	if (!element || length < 2u || element[0] != 0x30 || element[1] != length - 2u ||
	    end - at < 6 || little16(at) != 1u) {
		ncfg_error_set(why, why_size, "says nothing of fast transition that can be read");
		return 0;
	}
	at += 2;
	if (!suite_is(at, 4)) {
		said = not_ccmp(at);
	}
	at += 4;
	if (!suites(&at, end, 4, &pairwise) || !suites(&at, end, (uint8_t)akm, &by_ft)) {
		ncfg_error_set(why, why_size, "says nothing of fast transition that can be read");
		return 0;
	}
	capabilities = end - at >= 2 ? little16(at) : 0u;
	if (!said && !pairwise) {
		said = "offers no CCMP";
	} else if (!said && !by_ft) {
		said = akm == NCFG_WPA_AKM_FT_SAE ? "offers no fast transition by SAE (FT-SAE)"
		     : akm == NCFG_WPA_AKM_FT_8021X ? "offers no fast transition by 802.1X (FT-EAP)"
		                                  : "offers no fast transition by a passphrase (FT-PSK)";
	} else if (!said && akm == NCFG_WPA_AKM_FT_SAE && !(capabilities & 0x0080u)) {
		/* MFPC, bit 7: SAE's fast transition without protected management frames is not WPA3. */
		said = "offers FT-SAE without protected management frames";
	}
	if (said) {
		ncfg_error_set(why, why_size, "%s", said);
		return 0;
	}
	/* AKM 9's are protected always (10.1113); AKM 4's where the access point requires it
	 * (MFPR, bit 6), and as they come where it only may. AKM 3's where it may, too: the same
	 * station would hold such an access point by AKM 5, which protects them, and a fast roam
	 * is no reason to give that up (10.1212). */
	*management = akm == NCFG_WPA_AKM_FT_SAE || (capabilities & 0x0040u) != 0u ||
	    (akm == NCFG_WPA_AKM_FT_8021X && (capabilities & 0x0080u) != 0u);
	return 1;
}

size_t ncfg_wpa_element_ft(uint8_t *out, unsigned akm, int management, const uint8_t *name)
{
	/* WPA2's, or SAE's where management frames are protected -- capable and required, and
	 * BIP-CMAC-128 named after the PMKIDs -- with AKM; with a name, a PMKID count of one and
	 * the PMKID after the capabilities, as 9.4.2.24.1 orders them. */
	size_t length = management ? ncfg_wpa_element_sae(out) : ncfg_wpa_element(out);

	out[19] = (uint8_t)akm;
	if (name) {
		static const uint8_t bip[4] = { 0x00, 0x0f, 0xac, 0x06 };

		out[22] = 1u;
		out[23] = 0u;
		memcpy(out + 24, name, 16);
		length = 40u;
		if (management) {
			memcpy(out + 40, bip, sizeof(bip));
			length = 44u;
		}
		out[1] = (uint8_t)(length - 2u);
	}
	return length;
}

size_t ncfg_wpa_element_pmkid(uint8_t *out, size_t length, const uint8_t pmkid[16])
{
	/* Of 22 bytes, ending at the capabilities, or of 28, a PMKID count of zero and
	 * BIP-CMAC-128 after them: a count of one and the PMKID between, as 9.4.2.24.1 orders
	 * them, the management cipher after it where there was one. */
	static const uint8_t bip[4] = { 0x00, 0x0f, 0xac, 0x06 };

	if (length != 22u && length != 28u) {
		return 0;
	}
	out[22] = 1u;
	out[23] = 0u;
	memcpy(out + 24, pmkid, 16);
	if (length == 28u) {
		memcpy(out + 40, bip, sizeof(bip));
	}
	length += 16u + (length == 22u ? 2u : 0u);
	out[1] = (uint8_t)(length - 2u);
	return length;
}

size_t ncfg_wpa_element(uint8_t *out)
{
	static const uint8_t element[] = { 0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
		0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00 };

	memcpy(out, element, sizeof(element));
	return sizeof(element);
}

int ncfg_wpa_key_data_read(const uint8_t *data, size_t length, ncfg_wpa_key_data_t *out)
{
	size_t at = 0;

	memset(out, 0, sizeof(*out));
	while (length - at >= 2u) {
		const uint8_t *element = data + at;
		const size_t   size = element[1];

		/* Padding: one 0xdd, and zeros to the end. */
		if (element[0] == 0xdd && size == 0u) {
			break;
		}
		if (size > length - at - 2u) {
			return 0;
		}
		if (element[0] == 0x30 && !out->rsn) {
			out->rsn = element;
			out->rsn_length = size + 2u;
		} else if (element[0] == 54u && !out->mobility) {
			/* The mobility domain (9.4.2.46): its id two bytes and a byte of capability. */
			if (size != 3u) {
				return 0;
			}
			out->mobility = element;
		} else if (element[0] == 55u && !out->ft) {
			out->ft = element;
			out->ft_length = size + 2u;
		} else if (element[0] == 0xdd && size >= 6u && suite_is(element + 2, 1)) {
			if (out->gtk) {
				return 0; /* two group keys: which one is a guess */
			}
			out->gtk_index = element[6] & 0x03u;
			out->gtk = element + 8;
			out->gtk_length = size - 6u;
		} else if (element[0] == 0xdd && size >= 4u && suite_is(element + 2, 9)) {
			/* The IGTK KDE (12.7.2): key id two bytes, its packet number six, the
			 * key sixteen -- exactly, as BIP-CMAC-128's is. */
			if (out->igtk || size != 4u + 2u + 6u + NCFG_WPA_IGTK_LEN ||
			    (little16(element + 6) != 4u && little16(element + 6) != 5u)) {
				return 0;
			}
			out->igtk_index = (uint8_t)little16(element + 6);
			out->igtk_pn = element + 8;
			out->igtk = element + 14;
		}
		at += size + 2u;
	}
	return 1;
}
