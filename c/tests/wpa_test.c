/*
 * wpa_test.c -- WPA2's key exchange against an access point made here, and what a
 * stranger in radio range can send between its frames (`wpa.h`).
 *
 * THE CRYPTOGRAPHY, the station's, is the program's own: Mbed TLS's (10.1090), checked
 * first against the standards' own examples. The access point's half is written out
 * here rather than taken from the code under test, over OpenSSL found by `dlopen`
 * (`libcrypto.h`), so that two libraries and two halves have to agree about the
 * standard; without one this says the exchange was not tried. `tests/hull/station`
 * asks hostapd. AKM 8's (WPA3, 10.1099) too: KDF-SHA256 over OpenSSL's HMAC-SHA256
 * and a CMAC written here over its AES, against the station's Mbed TLS.
 */
#include "libcrypto.h"

#include "ncfg/base.h"
#include "ncfg/wpa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-76s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

/* Counted and not random, so that a nonce used twice is seen. */
static int use_random(void *context, uint8_t *out, size_t length)
{
	unsigned *drawn = context;

	memset(out, (int)(0x40u + ++*drawn), length);
	return 1;
}

static unsigned         drawn;
static ncfg_wpa_crypto_t crypto;

/* ---- the access point ---- */

static const uint8_t station_mac[6] = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t point_mac[6] = { 0x02, 0, 0, 0, 0, 0x02 };
static const uint8_t beacon[] = { 0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0,
	0x0f, 0xac, 2, 0x0c, 0 };

typedef struct {
	uint8_t pmk[32];
	uint8_t anonce[32];
	uint8_t ptk[48]; /* kck, kek, tk */
	uint8_t counter;
} point_t;

/* The access point's way in: WPA2's passphrase, or SAE's PMK (AKM 8, 10.1099); 2 OWE's
 * (AKM 18, 10.1102), 3 802.1X-SHA256's (AKM 5, 10.1105) -- KDF-SHA256 and AES-CMAC as SAE's,
 * of descriptor version 3. */
static int point_sae;

static void point_derive_sae(point_t *point, const uint8_t *snonce)
{
	uint8_t said[2 + 22 + 76 + 2] = { 0, 0, 'P', 'a', 'i', 'r', 'w', 'i', 's', 'e', ' ', 'k', 'e', 'y',
		' ', 'e', 'x', 'p', 'a', 'n', 's', 'i', 'o', 'n' };
	uint8_t made[64];
	int     first = memcmp(point->anonce, snonce, 32) < 0;
	int     round;

	memcpy(said + 24, station_mac, 6);
	memcpy(said + 30, point_mac, 6);
	memcpy(said + 36, first ? point->anonce : snonce, 32);
	memcpy(said + 68, first ? snonce : point->anonce, 32);
	said[100] = 0x80;
	said[101] = 0x01; /* 384 bits */
	for (round = 0; round < 2; round++) {
		said[0] = (uint8_t)(round + 1);
		(void)use_hmac_sha256(point->pmk, 32, said, sizeof(said), made + 32 * round);
	}
	memcpy(point->ptk, made, 48);
}

static void point_derive(point_t *point, const uint8_t *snonce)
{
	if (point_sae) {
		point_derive_sae(point, snonce);
		return;
	}
	uint8_t said[23 + 76 + 1] = "Pairwise key expansion";
	uint8_t made[60];
	int     first = memcmp(point->anonce, snonce, 32) < 0;
	int     round;

	memcpy(said + 23, station_mac, 6);
	memcpy(said + 29, point_mac, 6);
	memcpy(said + 35, first ? point->anonce : snonce, 32);
	memcpy(said + 67, first ? snonce : point->anonce, 32);
	for (round = 0; round < 3; round++) {
		said[99] = (uint8_t)round;
		(void)use_hmac(NULL, point->pmk, 32, said, 100, made + 20 * round);
	}
	memcpy(point->ptk, made, 48);
}

/* A frame of the access point's: key data wrapped and the whole signed, by PTK, or
 * neither where that is NULL. */
static size_t point_frame(point_t *point, const uint8_t *ptk, unsigned info, const uint8_t *data,
    size_t data_length, uint8_t *out)
{
	uint8_t plain[512];
	uint8_t mic[20];
	size_t  wrapped = 0;

	memset(out, 0, 99);
	if (point_sae) {
		info &= ~7u; /* descriptor version 0: as AKM 8 has it */
		info |= point_sae == 3 ? 3u : 0u; /* and 3, AES-128-CMAC, AKM 5's */
	}
	out[0] = 2;
	out[1] = 3;
	out[4] = 2;
	out[5] = (uint8_t)(info >> 8);
	out[6] = (uint8_t)info;
	out[8] = 16;
	out[16] = ++point->counter;
	if (info & NCFG_WPA_INFO_PAIRWISE) {
		memcpy(out + 17, point->anonce, 32);
	}
	out[65] = 7; /* the group's packet number */
	if (data_length) {
		aes_key_t schedule;

		memcpy(plain, data, data_length);
		if (data_length % 8u || data_length < 16u) {
			plain[data_length++] = 0xdd;
			while (data_length % 8u || data_length < 16u) {
				plain[data_length++] = 0;
			}
		}
		(void)ssl_encrypt_key(ptk + 16, 128, &schedule);
		wrapped = (size_t)ssl_wrap(&schedule, NULL, out + 99, plain, (unsigned)data_length);
	}
	out[97] = (uint8_t)(wrapped >> 8);
	out[98] = (uint8_t)wrapped;
	out[2] = (uint8_t)((95u + wrapped) >> 8);
	out[3] = (uint8_t)(95u + wrapped);
	if (ptk && point_sae == 2) {
		uint8_t long_mic[32]; /* OWE's (10.1102): HMAC-SHA256, its first sixteen */

		(void)use_hmac_sha256(ptk, 16, out, 99u + wrapped, long_mic);
		memcpy(out + 81, long_mic, 16);
	} else if (ptk && point_sae) {
		(void)use_cmac(ptk, out, 99u + wrapped, mic);
		memcpy(out + 81, mic, 16);
	} else if (ptk) {
		(void)use_hmac(NULL, ptk, 16, out, 99u + wrapped, mic);
		memcpy(out + 81, mic, 16);
	}
	return 99u + wrapped;
}

/* Whether the station's answer is signed by PTK, and repeats the counter asked with. */
static int answered(const point_t *point, const uint8_t *ptk, const ncfg_wpa_outcome_t *out)
{
	uint8_t copy[NCFG_WPA_REPLY_MAX];
	uint8_t mic[20];

	if (out->verdict != NCFG_WPA_ANSWER || out->reply_length < 99u || out->reply[16] != point->counter) {
		return 0;
	}
	memcpy(copy, out->reply, out->reply_length);
	memset(copy + 81, 0, 16);
	if (point_sae == 2) {
		uint8_t long_mic[32];

		(void)use_hmac_sha256(ptk, 16, copy, out->reply_length, long_mic);
		return (out->reply[6] & 7u) == 0u && memcmp(long_mic, out->reply + 81, 16) == 0;
	}
	if (point_sae) {
		/* And of descriptor version 0, as the station is to answer under AKM 8; 3 under AKM 5. */
		(void)use_cmac(ptk, copy, out->reply_length, mic);
		return (out->reply[6] & 7u) == (point_sae == 3 ? 3u : 0u) && memcmp(mic, out->reply + 81, 16) == 0;
	}
	(void)use_hmac(NULL, ptk, 16, copy, out->reply_length, mic);
	return memcmp(mic, out->reply + 81, 16) == 0;
}

#define FIRST (2u | NCFG_WPA_INFO_PAIRWISE | NCFG_WPA_INFO_ACK)
#define THIRD (FIRST | NCFG_WPA_INFO_MIC | NCFG_WPA_INFO_SECURE | NCFG_WPA_INFO_INSTALL | \
	NCFG_WPA_INFO_ENCRYPTED)
#define GROUP (2u | NCFG_WPA_INFO_ACK | NCFG_WPA_INFO_MIC | NCFG_WPA_INFO_SECURE | NCFG_WPA_INFO_ENCRYPTED)

/* Key data: ELEMENT, and the group key KEY under INDEX. */
static size_t key_data(const uint8_t *element, size_t length, uint8_t index, uint8_t key, uint8_t *out)
{
	const uint8_t head[] = { 0xdd, 22, 0, 0x0f, 0xac, 1, index, 0 };

	if (length) {
		memcpy(out, element, length);
	}
	memcpy(out + length, head, sizeof(head));
	memset(out + length + sizeof(head), key, 16);
	return length + sizeof(head) + 16u;
}

static void begin(ncfg_wpa_t *wpa, point_t *point)
{
	uint8_t asked[NCFG_WPA_ELEMENT_MAX];
	char    why[NCFG_ERROR_MAX] = "";
	size_t  length = ncfg_wpa_element(asked);

	memset(point, 0, sizeof(*point));
	(void)ncfg_wpa_pmk(&crypto, "ThisIsAPassword", (const uint8_t *)"ThisIsASSID", 11, point->pmk, why,
	    sizeof(why));
	memset(point->anonce, 0x11, 32);
	(void)ncfg_wpa_begin(wpa, &crypto, point->pmk, station_mac, point_mac, asked, length, beacon,
	    sizeof(beacon));
}

/* Messages 1 to 4. 1 where the station handed out both keys, the access point's own. */
static int agree(ncfg_wpa_t *wpa, point_t *point, uint8_t group, ncfg_wpa_outcome_t *out)
{
	uint8_t frame[700];
	uint8_t data[300];
	size_t  length = point_frame(point, NULL, FIRST, NULL, 0, frame);

	ncfg_wpa_receive(wpa, frame, length, out);
	point_derive(point, out->reply + 17);
	if (!answered(point, point->ptk, out) || out->pairwise || out->group) {
		return 0;
	}
	length = point_frame(point, point->ptk, THIRD, data, key_data(beacon, sizeof(beacon), 1, group, data),
	    frame);
	ncfg_wpa_receive(wpa, frame, length, out);
	return answered(point, point->ptk, out) && out->pairwise && memcmp(out->tk, point->ptk + 32, 16) == 0;
}

/* SAE's beacon: AKM 8, protected management frames capable and required, BIP. */
static const uint8_t beacon_sae[] = { 0x30, 0x1a, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0,
	0x0f, 0xac, 8, 0xcc, 0, 0, 0, 0, 0x0f, 0xac, 6 };

/* WPA3-Personal's handshake (AKM 8, 10.1099): RFC 4231 and RFC 4493 for the two new
 * primitives, both sides', then the exchange against the access point made here. */
static void sae_handshake(void)
{
	static const uint8_t cmac_key[16] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7,
		0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
	static const uint8_t cmac_message[40] = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9,
		0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e,
		0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11 };
	static const uint8_t cmac_empty[16] = { 0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3,
		0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46 };
	static const uint8_t cmac_16[16] = { 0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b,
		0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c };
	static const uint8_t cmac_40[16] = { 0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca,
		0x32, 0x61, 0x14, 0x97, 0xc8, 0x27 };
	static const uint8_t hmac_key[20] = { 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
		0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };
	static const uint8_t hmac_hi[32] = { 0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8,
		0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9,
		0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7 };
	uint8_t            made[32];
	uint8_t            asked[NCFG_WPA_ELEMENT_MAX];
	uint8_t            frame[700];
	uint8_t            data[300];
	uint8_t            element[sizeof(beacon_sae)];
	ncfg_wpa_crypto_t  wpa2_only = crypto;
	ncfg_wpa_t         wpa;
	ncfg_wpa_outcome_t out;
	point_t            point;
	char               why[NCFG_ERROR_MAX] = "";
	size_t             length;
	int                round;

	check(crypto.hmac_sha256(NULL, hmac_key, 20, (const uint8_t *)"Hi There", 8, made) &&
	        memcmp(made, hmac_hi, 32) == 0,
	    "the station's HMAC-SHA256 is RFC 4231's");
	check(use_hmac_sha256(hmac_key, 20, (const uint8_t *)"Hi There", 8, made) && memcmp(made, hmac_hi, 32) == 0,
	    "  and so is the access point's");
	for (round = 0; round < 3; round++) {
		const size_t   sizes[3] = { 0, 16, 40 };
		const uint8_t *want[3] = { cmac_empty, cmac_16, cmac_40 };
		uint8_t        theirs[16];
		char           what[80];

		(void)snprintf(what, sizeof(what), "AES-128-CMAC of %zu bytes is RFC 4493's, both sides'",
		    sizes[round]);
		check(crypto.aes_cmac(NULL, cmac_key, cmac_message, sizes[round], made) &&
		        memcmp(made, want[round], 16) == 0 && use_cmac(cmac_key, cmac_message, sizes[round], theirs) &&
		        memcmp(theirs, want[round], 16) == 0,
		    what);
	}

	check(ncfg_wpa_offered_sae(beacon_sae, sizeof(beacon_sae), why, sizeof(why)) &&
	        ncfg_wpa_offered_sae(asked, ncfg_wpa_element_sae(asked), why, sizeof(why)),
	    "a network offering SAE with protected management frames is one to join by SAE");
	memcpy(element, beacon_sae, sizeof(element));
	element[20] = 0;
	check(!ncfg_wpa_offered_sae(element, sizeof(element), why, sizeof(why)) && strstr(why, "management"),
	    "  and one offering SAE without them is not WPA3");
	check(!ncfg_wpa_offered_sae(beacon, sizeof(beacon), why, sizeof(why)) && strstr(why, "no SAE"),
	    "  nor one offering a passphrase alone");

	wpa2_only.hmac_sha256 = NULL;
	length = ncfg_wpa_element_sae(asked);
	check(!ncfg_wpa_begin_akm(&wpa, &wpa2_only, NCFG_WPA_AKM_SAE, point.pmk, station_mac, point_mac, asked,
	          length, beacon_sae, sizeof(beacon_sae)),
	    "an exchange for AKM 8 with no HMAC-SHA256 to do it with is refused");

	point_sae = 1;
	memset(&point, 0, sizeof(point));
	memset(point.pmk, 0x5a, sizeof(point.pmk)); /* SAE's PMK, as the exchange before gave it */
	memset(point.anonce, 0x11, 32);
	check(ncfg_wpa_begin_akm(&wpa, &crypto, NCFG_WPA_AKM_SAE, point.pmk, station_mac, point_mac, asked,
	          length, beacon_sae, sizeof(beacon_sae)),
	    "AKM 8: the exchange begins with SAE's PMK");
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	point_derive(&point, out.reply + 17);
	check(answered(&point, point.ptk, &out) && !out.pairwise,
	    "  message 1 is answered under KDF-SHA256 and AES-CMAC, descriptor version 0");
	{
		size_t        used = key_data(beacon_sae, sizeof(beacon_sae), 1, 0x77, data);
		const uint8_t igtk[] = { 0xdd, 28, 0, 0x0f, 0xac, 9, 4, 0, 1, 2, 3, 4, 5, 6 };

		memcpy(data + used, igtk, sizeof(igtk));
		memset(data + used + sizeof(igtk), 0x99, 16);
		used += sizeof(igtk) + 16u;
		length = point_frame(&point, point.ptk, THIRD, data, used, frame);
	}
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out) && out.pairwise && memcmp(out.tk, point.ptk + 32, 16) == 0 &&
	        out.group && out.gtk[0] == 0x77,
	    "  message 3 gives the pairwise and the group key");
	check(out.management && out.igtk_index == 4u && out.igtk[0] == 0x99 && out.igtk_pn[0] == 1 &&
	        out.igtk_pn[5] == 6,
	    "  and the management group key, its number and its packet number");

	memset(point.anonce, 0x12, 32);
	(void)ncfg_wpa_begin_akm(&wpa, &crypto, NCFG_WPA_AKM_SAE, point.pmk, station_mac, point_mac, asked,
	    ncfg_wpa_element_sae(asked), beacon_sae, sizeof(beacon_sae));
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	point_derive(&point, out.reply + 17);
	length = point_frame(&point, point.ptk, THIRD, data, key_data(beacon_sae, sizeof(beacon_sae), 1, 0x77, data),
	    frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(out.verdict == NCFG_WPA_FAILED && !out.pairwise && strstr(out.said, "management"),
	    "  a message 3 without the management group key ends it, installing nothing");

	/* OWE (AKM 18, 10.1102): the same exchange, its MIC HMAC-SHA256's first sixteen. */
	point_sae = 2;
	memset(point.anonce, 0x14, 32);
	{
		uint8_t       beacon_owe[sizeof(beacon_sae)];
		size_t        used;
		const uint8_t igtk[] = { 0xdd, 28, 0, 0x0f, 0xac, 9, 5, 0, 1, 2, 3, 4, 5, 6 };

		memcpy(beacon_owe, beacon_sae, sizeof(beacon_owe));
		beacon_owe[19] = 18;
		check(ncfg_wpa_offered_owe(beacon_owe, sizeof(beacon_owe), why, sizeof(why)) &&
		        !ncfg_wpa_offered_owe(beacon_sae, sizeof(beacon_sae), why, sizeof(why)) && strstr(why, "no OWE"),
		    "a network offering OWE is one to join by it, and one of SAE's is not");
		check(ncfg_wpa_begin_akm(&wpa, &crypto, NCFG_WPA_AKM_OWE, point.pmk, station_mac, point_mac, asked,
		          ncfg_wpa_element_owe(asked), beacon_owe, sizeof(beacon_owe)),
		    "AKM 18: the exchange begins with OWE's PMK");
		length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
		ncfg_wpa_receive(&wpa, frame, length, &out);
		point_derive(&point, out.reply + 17);
		check(answered(&point, point.ptk, &out), "  message 1 is answered under KDF-SHA256 and HMAC-SHA256");
		used = key_data(beacon_owe, sizeof(beacon_owe), 1, 0x77, data);
		memcpy(data + used, igtk, sizeof(igtk));
		memset(data + used + sizeof(igtk), 0x98, 16);
		used += sizeof(igtk) + 16u;
		length = point_frame(&point, point.ptk, THIRD, data, used, frame);
		ncfg_wpa_receive(&wpa, frame, length, &out);
		check(answered(&point, point.ptk, &out) && out.pairwise && out.group && out.management &&
		        out.igtk_index == 5u,
		    "  and message 3 gives the pairwise, group and management keys");
	}
	memset(point.anonce, 0x13, 32);
	point_sae = 0;
	(void)ncfg_wpa_begin_akm(&wpa, &crypto, NCFG_WPA_AKM_SAE, point.pmk, station_mac, point_mac, asked,
	    ncfg_wpa_element_sae(asked), beacon_sae, sizeof(beacon_sae));
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(out.verdict == NCFG_WPA_IGNORED && strstr(out.said, "SAE"),
	    "  and a WPA2 frame (descriptor version 2) in an SAE exchange is not one of its own");
}

/* 802.1X's beacons (10.1105): AKM 1 alone, management frames as they come; and AKM 1 and 5
 * with them capable, which is AKM 5's. */
static const uint8_t beacon_eap[] = { 0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0,
	0x0f, 0xac, 1, 0x00, 0 };
static const uint8_t beacon_eap_both[] = { 0x30, 0x1e, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0,
	0, 0x0f, 0xac, 1, 0, 0x0f, 0xac, 5, 0x80, 0, 0, 0, 0, 0x0f, 0xac, 6 };

/* WPA2-Enterprise's handshake (10.1105): the PMK EAP's MSK gave, AKM 1 as a passphrase's
 * network and AKM 5 as SAE's, but of descriptor version 3. */
static void eap_handshake(void)
{
	uint8_t            asked[NCFG_WPA_ELEMENT_MAX];
	uint8_t            frame[700];
	uint8_t            data[300];
	uint8_t            element[sizeof(beacon_eap_both)];
	ncfg_wpa_t         wpa;
	ncfg_wpa_outcome_t out;
	point_t            point;
	char               why[NCFG_ERROR_MAX] = "";
	unsigned           akm = 0;
	size_t             length;

	check(ncfg_wpa_offered_eap(beacon_eap, sizeof(beacon_eap), &akm, why, sizeof(why)) &&
	        akm == NCFG_WPA_AKM_8021X,
	    "802.1X: a network offering AKM 1 is joined by it");
	check(ncfg_wpa_offered_eap(beacon_eap_both, sizeof(beacon_eap_both), &akm, why, sizeof(why)) &&
	        akm == NCFG_WPA_AKM_8021X_SHA256,
	    "  one offering AKM 1 and 5 with protected management frames by AKM 5");
	memcpy(element, beacon_eap_both, sizeof(element));
	element[24] = 0;
	check(ncfg_wpa_offered_eap(element, sizeof(element), &akm, why, sizeof(why)) && akm == NCFG_WPA_AKM_8021X,
	    "  and without them by AKM 1");
	memcpy(element, beacon_eap, sizeof(beacon_eap));
	element[20] = 0xc0;
	check(!ncfg_wpa_offered_eap(element, sizeof(beacon_eap), &akm, why, sizeof(why)) && strstr(why, "AKM 1"),
	    "  one requiring them with AKM 1 alone is not, and said why");
	check(!ncfg_wpa_offered_eap(beacon, sizeof(beacon), &akm, why, sizeof(why)) && strstr(why, "no 802.1X"),
	    "  nor one of a passphrase");
	check(!ncfg_wpa_offered(beacon_eap, sizeof(beacon_eap), why, sizeof(why)),
	    "  and a network of 802.1X is not taken for one of a passphrase");
	check(ncfg_wpa_element_eap(asked, NCFG_WPA_AKM_8021X) == 22u && asked[19] == 1u && asked[20] == 0u &&
	        ncfg_wpa_element_eap(asked, NCFG_WPA_AKM_8021X_SHA256) == 28u && asked[19] == 5u &&
	        asked[20] == 0xc0u,
	    "  its elements name AKM 1, and AKM 5 with protected management frames required");

	/* AKM 1: the passphrase's exchange, the PMK EAP's. */
	point_sae = 0;
	memset(&point, 0, sizeof(point));
	memset(point.pmk, 0x3e, sizeof(point.pmk));
	memset(point.anonce, 0x21, 32);
	length = ncfg_wpa_element_eap(asked, NCFG_WPA_AKM_8021X);
	check(ncfg_wpa_begin_akm(&wpa, &crypto, NCFG_WPA_AKM_8021X, point.pmk, station_mac, point_mac, asked, length,
	          beacon_eap, sizeof(beacon_eap)),
	    "AKM 1: the exchange begins with the MSK's PMK");
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	point_derive(&point, out.reply + 17);
	check(answered(&point, point.ptk, &out) && (out.reply[6] & 7u) == 2u && !out.pairwise,
	    "  message 1 is answered under the PRF and HMAC-SHA1, descriptor version 2");
	length = point_frame(&point, point.ptk, THIRD, data, key_data(beacon_eap, sizeof(beacon_eap), 1, 0x66, data),
	    frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out) && out.pairwise && memcmp(out.tk, point.ptk + 32, 16) == 0 &&
	        out.group && out.gtk[0] == 0x66 && !out.management,
	    "  message 3 gives the pairwise and the group key, and asks no management one");
	/* Logged in again on the one association (10.1213): the 4-way after it is by the new key. */
	{
		uint8_t before[16];

		memcpy(before, out.tk, sizeof(before));
		memset(point.pmk, 0x4f, sizeof(point.pmk));
		memset(point.anonce, 0x31, 32);
		check(!ncfg_wpa_logged_in_again(&wpa, point.pmk, point.anonce) &&
		        ncfg_wpa_logged_in_again(&wpa, point.pmk, NULL),
		    "AKM 1: a login renewed gives another key, which has no name");
		length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
		ncfg_wpa_receive(&wpa, frame, length, &out);
		point_derive(&point, out.reply + 17);
		check(answered(&point, point.ptk, &out), "  message 1 is answered by it");
		length = point_frame(&point, point.ptk, THIRD, data,
		    key_data(beacon_eap, sizeof(beacon_eap), 2, 0x67, data), frame);
		ncfg_wpa_receive(&wpa, frame, length, &out);
		check(answered(&point, point.ptk, &out) && out.pairwise && memcmp(out.tk, before, 16) != 0 &&
		        memcmp(out.tk, point.ptk + 32, 16) == 0, "  and message 3 changes the pairwise key");
	}

	/* AKM 5: KDF-SHA256 and AES-CMAC, descriptor version 3, the IGTK required. */
	point_sae = 3;
	memset(point.anonce, 0x22, 32);
	length = ncfg_wpa_element_eap(asked, NCFG_WPA_AKM_8021X_SHA256);
	check(ncfg_wpa_begin_akm(&wpa, &crypto, NCFG_WPA_AKM_8021X_SHA256, point.pmk, station_mac, point_mac, asked,
	          length, beacon_eap_both, sizeof(beacon_eap_both)),
	    "AKM 5: the exchange begins with the MSK's PMK");
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	point_derive(&point, out.reply + 17);
	check(answered(&point, point.ptk, &out) && !out.pairwise,
	    "  message 1 is answered under KDF-SHA256 and AES-CMAC, descriptor version 3");
	{
		size_t        used = key_data(beacon_eap_both, sizeof(beacon_eap_both), 2, 0x55, data);
		const uint8_t igtk[] = { 0xdd, 28, 0, 0x0f, 0xac, 9, 4, 0, 1, 2, 3, 4, 5, 6 };

		memcpy(data + used, igtk, sizeof(igtk));
		memset(data + used + sizeof(igtk), 0x44, 16);
		used += sizeof(igtk) + 16u;
		length = point_frame(&point, point.ptk, THIRD, data, used, frame);
	}
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out) && out.pairwise && out.group && out.gtk_index == 2u &&
	        out.management && out.igtk[0] == 0x44,
	    "  message 3 gives the pairwise, group and management keys");
	memset(point.anonce, 0x23, 32);
	(void)ncfg_wpa_begin_akm(&wpa, &crypto, NCFG_WPA_AKM_8021X_SHA256, point.pmk, station_mac, point_mac, asked,
	    ncfg_wpa_element_eap(asked, NCFG_WPA_AKM_8021X_SHA256), beacon_eap_both, sizeof(beacon_eap_both));
	point_sae = 1; /* SAE's descriptor, version 0 */
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(out.verdict == NCFG_WPA_IGNORED && strstr(out.said, "802.1X-SHA256"),
	    "  and a frame of another descriptor in an AKM 5 exchange is not one of its own");
	point_sae = 0;
}

static void parsing(void)
{
	uint8_t          own[NCFG_WPA_ELEMENT_MAX];
	uint8_t          frame[120] = { 2, 3, 0, 95, 2 };
	uint8_t          element[sizeof(beacon)];
	ncfg_wpa_frame_t read;
	char             why[NCFG_ERROR_MAX] = "";
	size_t           length;
	int              all = 1;

	check(ncfg_wpa_offered(own, ncfg_wpa_element(own), why, sizeof(why)) &&
	        ncfg_wpa_offered(beacon, sizeof(beacon), why, sizeof(why)),
	    "a network with CCMP and a passphrase is one to join");
	for (length = 0; length < sizeof(beacon); length++) {
		all = all && !ncfg_wpa_offered(beacon, length, why, sizeof(why));
	}
	check(all, "  and one whose element is cut anywhere is not");
	memcpy(element, beacon, sizeof(beacon));
	element[7] = 2;
	check(!ncfg_wpa_offered(element, sizeof(element), why, sizeof(why)) && strstr(why, "TKIP"),
	    "a network with TKIP for its group is left out");
	memcpy(element, beacon, sizeof(beacon));
	element[19] = 8;
	check(!ncfg_wpa_offered(element, sizeof(element), why, sizeof(why)) && strstr(why, "passphrase"),
	    "one joined by SAE alone is left out");
	memcpy(element, beacon, sizeof(beacon));
	element[20] = 0xc0;
	check(!ncfg_wpa_offered(element, sizeof(element), why, sizeof(why)) && strstr(why, "management"),
	    "one that requires protected management frames is left out");

	check(ncfg_wpa_frame_read(frame, 99, &read) && ncfg_wpa_frame_read(frame, 120, &read) &&
	        read.length == 99u,
	    "a key frame is read, and what pads it is not part of it");
	check(!ncfg_wpa_frame_read(frame, 98, &read), "a key frame cut short is none");
	frame[98] = 1;
	check(!ncfg_wpa_frame_read(frame, 120, &read), "nor one whose key data runs past its end");
	frame[98] = 0;
	frame[3] = 94;
	check(!ncfg_wpa_frame_read(frame, 120, &read), "nor one that says it is shorter than its fields");
}

int main(void)
{
	ncfg_wpa_t         wpa;
	ncfg_wpa_outcome_t out;
	point_t            point;
	point_t            stranger;
	uint8_t            frame[700];
	uint8_t            kept[700];
	uint8_t            data[300];
	uint8_t            pmk[32];
	uint8_t            was[48];
	uint8_t            altered[sizeof(beacon)];
	char               why[NCFG_ERROR_MAX] = "";
	size_t             length;
	size_t             kept_length;
	size_t             at;
	int                all;

	parsing();
	/* The program's own, but for a nonce that is counted. */
	crypto = *ncfg_wpa_crypto();
	crypto.random = use_random;
	crypto.context = &drawn;
	{
		/* RFC 3394 4.1, and RFC 2202 3's second, as the standards give them. */
		static const uint8_t kek[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
		uint8_t wrapped[24] = { 0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8,
			0xFB, 0x5A, 0x7B, 0x82, 0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5 };
		static const uint8_t mac[20] = { 0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74,
			0x16, 0xd5, 0xf1, 0x84, 0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79 };
		uint8_t plain[16];
		uint8_t made[20];
		uint8_t random_bytes[32] = { 0 };
		uint8_t none[32] = { 0 };

		check(crypto.key_unwrap(NULL, kek, wrapped, 24, plain) && plain[0] == 0x00 && plain[1] == 0x11 &&
		        plain[15] == 0xff,
		    "the station's key unwrapping gives RFC 3394's own example back");
		wrapped[3] ^= 1u;
		check(!crypto.key_unwrap(NULL, kek, wrapped, 24, plain),
		    "  and refuses a wrapped key changed by one bit");
		check(!crypto.key_unwrap(NULL, kek, wrapped, 20, plain) && !crypto.key_unwrap(NULL, kek, wrapped, 16, plain),
		    "  and one that is no whole number of blocks, or too short");
		check(crypto.hmac_sha1(NULL, (const uint8_t *)"Jefe", 4,
		          (const uint8_t *)"what do ya want for nothing?", 28, made) && memcmp(made, mac, 20) == 0,
		    "its HMAC-SHA1 is RFC 2202's");
		check(ncfg_wpa_crypto()->random(NULL, random_bytes, sizeof(random_bytes)) &&
		        memcmp(random_bytes, none, sizeof(none)) != 0,
		    "and its nonces come from the kernel");
	}

	/* IEEE 802.11i-2004 H.4.1. */
	check(ncfg_wpa_pmk(&crypto, "password", (const uint8_t *)"IEEE", 4, pmk, why, sizeof(why)) &&
	        pmk[0] == 0xf4 && pmk[1] == 0x2c && pmk[31] == 0x2e,
	    "the standard's own passphrase makes the standard's key");
	check(ncfg_wpa_pmk(&crypto, "F42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e",
	          (const uint8_t *)"x", 1, pmk, why, sizeof(why)) && pmk[0] == 0xf4 && pmk[31] == 0x2e,
	    "a key given as 64 hex digits is that key");
	check(!ncfg_wpa_pmk(&crypto, "seven77", (const uint8_t *)"x", 1, pmk, why, sizeof(why)) &&
	        !strstr(why, "seven77"),
	    "a passphrase too short is refused, and not repeated");

	if (!crypto_open()) {
		printf("wpa_test: no libcrypto here for the access point's half, so the key exchange itself "
		       "was NOT tested\n");
		return failures ? 1 : 0;
	}
	/* The two libraries, over inputs neither standard gives. */
	{
		uint8_t  key[40];
		uint8_t  bytes[200];
		uint8_t  ours[32];
		uint8_t  theirs[32];
		unsigned round;
		int      same = 1;

		for (round = 0; round < 200u && same; round++) {
			const size_t key_length = 1u + round % 40u;
			const size_t count = (round * 7u) % 200u;
			size_t       place;

			for (place = 0; place < sizeof(key); place++) {
				key[place] = (uint8_t)(round * 31u + place * 7u);
			}
			for (place = 0; place < sizeof(bytes); place++) {
				bytes[place] = (uint8_t)(round + place * 13u);
			}
			same = crypto.hmac_sha1(NULL, key, key_length, bytes, count, ours) &&
			    use_hmac(NULL, key, key_length, bytes, count, theirs) && memcmp(ours, theirs, 20) == 0;
			if (same && round % 50u == 0u) {
				same = crypto.pbkdf2_sha1(NULL, (const char *)bytes, 8u + round % 56u, key, key_length % 32u + 1u,
				           ours) &&
				    use_pbkdf2(NULL, (const char *)bytes, 8u + round % 56u, key, key_length % 32u + 1u, theirs) &&
				    memcmp(ours, theirs, 32) == 0;
			}
			/* A group key as the access point's library wraps it, unwrapped by both. */
			if (same && round % 10u == 0u) {
				aes_key_t schedule;
				uint8_t   wrapped[40];
				uint8_t   back[32];

				same = ssl_encrypt_key(key, 128, &schedule) == 0 &&
				    ssl_wrap(&schedule, NULL, wrapped, bytes, 32u) == 40 &&
				    crypto.key_unwrap(NULL, key, wrapped, 40u, ours) && use_unwrap(NULL, key, wrapped, 40u, back) &&
				    memcmp(ours, back, 32) == 0 && memcmp(ours, bytes, 32) == 0;
			}
		}
		check(same, "Mbed TLS and OpenSSL agree on 200 HMACs, 20 unwrapped keys and four passphrases");
	}

	begin(&wpa, &point);
	check(agree(&wpa, &point, 0xaa, &out) && out.group && out.gtk_index == 1 && out.gtk[0] == 0xaa &&
	        out.gtk_rsc[0] == 7,
	    "four messages agree on the pairwise key, and the group key comes with them");

	/* KRACK: the answer to message 3 lost, or held back, and message 3 sent again. */
	length = point_frame(&point, point.ptk, THIRD, data, key_data(beacon, sizeof(beacon), 1, 0xaa, data),
	    frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out), "message 3 sent again is answered again");
	check(!out.pairwise && !out.group, "  and installs neither key a second time");
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(out.verdict == NCFG_WPA_IGNORED, "  and the very same frame once more is not even answered");
	length = point_frame(&point, point.ptk, THIRD, data, key_data(beacon, sizeof(beacon), 2, 0xaa, data),
	    frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out) && !out.group, "  nor is the group key under another number");

	/* The group key changed, and that message sent again. */
	length = point_frame(&point, point.ptk, GROUP, data, key_data(NULL, 0, 2, 0xbb, data), frame);
	memcpy(kept, frame, length);
	kept_length = length;
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out) && out.group && out.gtk_index == 2 && out.gtk[0] == 0xbb &&
	        !out.pairwise,
	    "a new group key is taken");
	length = point_frame(&point, point.ptk, GROUP, data, key_data(NULL, 0, 2, 0xbb, data), frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out) && !out.group, "  and once only, though it is sent twice");
	ncfg_wpa_receive(&wpa, kept, kept_length, &out);
	check(out.verdict == NCFG_WPA_IGNORED, "  and an old one played back is ignored");

	/* A stranger's message 1 on a network that is up. */
	memcpy(was, point.ptk, sizeof(was));
	stranger = point;
	memset(stranger.anonce, 0x99, 32);
	stranger.counter = 200;
	length = point_frame(&stranger, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(out.verdict == NCFG_WPA_ANSWER && !out.pairwise && !out.group,
	    "a first message nobody signed installs nothing");
	length = point_frame(&point, was, GROUP, data, key_data(NULL, 0, 1, 0xcc, data), frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, was, &out) && out.group,
	    "  and neither its key nor its high counter puts out those in force");

	/* The pairwise key changed while the network is up. */
	memset(point.anonce, 0x22, 32);
	check(agree(&wpa, &point, 0xdd, &out) && memcmp(was + 32, point.ptk + 32, 16) != 0 && out.group,
	    "the pairwise key is changed for another");
	check(drawn >= 2u, "  with a nonce of its own");

	/* Somebody's message 1 between the access point's two. */
	begin(&wpa, &point);
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	point_derive(&point, out.reply + 17);
	stranger = point;
	memset(stranger.anonce, 0x99, 32);
	length = point_frame(&stranger, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(answered(&point, point.ptk, &out),
	    "a stranger's message between two of the access point's changes no key of theirs");

	/* Wrong or altered from here on. */
	begin(&wpa, &point);
	length = point_frame(&point, NULL, FIRST, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	point_derive(&point, out.reply + 17);
	length = point_frame(&point, point.ptk, THIRD, data, key_data(beacon, sizeof(beacon), 1, 0xaa, data),
	    frame);
	all = 1;
	for (at = 0; at < length; at++) {
		ncfg_wpa_t trial = wpa;

		memcpy(kept, frame, length);
		kept[at] ^= 0x01;
		ncfg_wpa_receive(&trial, kept, length, &out);
		/* The header's version is outside what is trusted, yet signed as well. */
		all = all && !out.pairwise && !out.group && out.verdict != NCFG_WPA_FAILED;
	}
	check(all, "message 3 with any one bit of it altered installs nothing");
	memcpy(altered, beacon, sizeof(beacon));
	altered[7] = 2;
	length = point_frame(&point, point.ptk, THIRD, data, key_data(altered, sizeof(altered), 1, 0xaa, data),
	    frame);
	{
		ncfg_wpa_t trial = wpa;

		ncfg_wpa_receive(&trial, frame, length, &out);
		check(out.verdict == NCFG_WPA_FAILED && !out.pairwise && !out.group && strstr(out.said, "beacon"),
		    "other security in message 3 than in the beacon ends it");
		length = point_frame(&point, point.ptk, THIRD, beacon, sizeof(beacon), frame);
		trial = wpa;
		ncfg_wpa_receive(&trial, frame, length, &out);
		check(out.verdict == NCFG_WPA_FAILED && !out.pairwise, "message 3 with no group key ends it");
		length = point_frame(&point, point.ptk, THIRD & ~NCFG_WPA_INFO_ENCRYPTED, data,
		    key_data(beacon, sizeof(beacon), 1, 0xaa, data), frame);
		trial = wpa;
		ncfg_wpa_receive(&trial, frame, length, &out);
		check(out.verdict == NCFG_WPA_IGNORED && !out.pairwise,
		    "message 3 that says its keys are in the clear is not read");
		memset(was, 0, sizeof(was));
		length = point_frame(&point, was, THIRD, data, key_data(beacon, sizeof(beacon), 1, 0xaa, data),
		    frame);
		trial = wpa;
		ncfg_wpa_receive(&trial, frame, length, &out);
		check(out.verdict == NCFG_WPA_IGNORED, "message 3 signed with a key of zeros is refused");
	}
	ncfg_wpa_outcome_forget(&out);
	ncfg_wpa_forget(&wpa);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(out.verdict == NCFG_WPA_IGNORED, "a station that has forgotten its keys answers nobody");
	begin(&wpa, &point);
	length = point_frame(&point, was, GROUP, data, key_data(NULL, 0, 1, 0, data), frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	check(out.verdict == NCFG_WPA_IGNORED, "  nor takes a group key before there is a pairwise one");

	sae_handshake();
	eap_handshake();
	if (failures) {
		printf("wpa_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("wpa_test: all checks passed\n");
	return 0;
}
