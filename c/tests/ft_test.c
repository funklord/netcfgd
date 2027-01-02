/*
 * ft_test.c -- 802.11r's fast transition (`ft.h`, project.md 10.1112 and 10.1113) against
 * an access point made here, and what a stranger can send in its place: by a passphrase,
 * by a passphrase with management frames protected, and by SAE with hash to element's
 * RSNXE, each its first association and its transition.
 *
 * THE TWO HALVES ARE WRITTEN APART. The station's keys are Mbed TLS's, through
 * `ncfg_wpa_crypto`; the access point's are derived here from the standard's formulas
 * (802.11-2020 12.7.1.7) over OpenSSL found by `dlopen` (`libcrypto.h`), with a CMAC
 * written here over its AES. So a key, a name or a MIC agrees only where two libraries
 * and two readings of the standard do; `tests/hull/station` asks hostapd, which is the
 * third. Without OpenSSL this says the exchange was not tried, and fails.
 */
#include "libcrypto.h"

#include "ncfg/base.h"
#include "ncfg/ft.h"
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

static int use_random(void *context, uint8_t *out, size_t length)
{
	unsigned *drawn = context;

	memset(out, (int)(0x40u + ++*drawn), length);
	return 1;
}

static unsigned          drawn;
static ncfg_wpa_crypto_t crypto;
static unsigned char *(*ssl_sha256_digest)(const unsigned char *, size_t, unsigned char *);

static const uint8_t station_mac[6] = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t point_a[6] = { 0x02, 0, 0, 0, 0, 0x0a };
static const uint8_t point_b[6] = { 0x02, 0, 0, 0, 0, 0x0b };
static const uint8_t ssid[] = "roam";
static const uint8_t mobility[5] = { 54, 3, 0x01, 0xff, 0x00 };
static const uint8_t r0kh[] = "02000000000a";
/* A beacon offering WPA2's passphrase and FT-PSK, CCMP both ways, no PMKID. */
static const uint8_t beacon_psk[] = { 0x30, 0x18, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac,
	2, 0, 0x0f, 0xac, 4, 0x00, 0 };
/* The same requiring protected management frames, MFPR and MFPC. */
static const uint8_t beacon_psk_mfp[] = { 0x30, 0x18, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f,
	0xac, 2, 0, 0x0f, 0xac, 4, 0xc0, 0 };
/* SAE and FT-SAE, protected management frames capable: WPA3's, as hostapd writes it with
 * BIP-CMAC-128 left unsaid. */
static const uint8_t beacon_sae[] = { 0x30, 0x18, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac,
	8, 0, 0x0f, 0xac, 9, 0x80, 0 };
/* 802.1X, 802.1X-SHA256 and FT-EAP, protected management frames capable, as netcfgd's own. */
static const uint8_t beacon_eap[] = { 0x30, 0x1c, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 3, 0, 0, 0x0f, 0xac,
	1, 0, 0x0f, 0xac, 5, 0, 0x0f, 0xac, 3, 0x80, 0 };
/* FT-EAP with none. */
static const uint8_t beacon_eap_bare[] = { 0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f,
	0xac, 3, 0, 0 };
/* Hash to element's RSNXE. */
static const uint8_t rsnx_h2e[] = { 244, 1, 0x20 };
static const uint8_t igtk[16] = { 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee,
	0xef, 0xe0 };

/* The case under test: the way, and the beacon it is offered by. */
static ncfg_wpa_ft_way_t way;
static const uint8_t    *beacon = beacon_psk;
static size_t            beacon_length = sizeof(beacon_psk);

/* ---- the access point's keys, from the standard's formulas over OpenSSL ---- */

static void point_kdf(const uint8_t *key, const char *label, const uint8_t *context, size_t context_length,
    uint8_t *out, unsigned bits)
{
	uint8_t  said[256];
	uint8_t  made[32];
	size_t   label_length = strlen(label);
	size_t   done = 0;
	unsigned round = 1;

	memcpy(said + 2, label, label_length);
	memcpy(said + 2 + label_length, context, context_length);
	said[2 + label_length + context_length] = (uint8_t)bits;
	said[3 + label_length + context_length] = (uint8_t)(bits >> 8);
	while (done < bits / 8u) {
		size_t take = bits / 8u - done < 32u ? bits / 8u - done : 32u;

		said[0] = (uint8_t)round;
		said[1] = 0;
		(void)use_hmac_sha256(key, 32, said, 4 + label_length + context_length, made);
		memcpy(out + done, made, take);
		done += take;
		round++;
	}
}

typedef struct {
	uint8_t pmk_r0[32];
	uint8_t r0_name[16];
	uint8_t pmk_r1[32];
	uint8_t r1_name[16];
	uint8_t ptk[48];
} point_keys_t;

static void point_derive(const uint8_t psk[32], const uint8_t r1kh[6], const uint8_t *snonce,
    const uint8_t *anonce, point_keys_t *out)
{
	uint8_t context[128];
	uint8_t data[48];
	uint8_t hash[32];
	size_t  at = 0;

	context[at++] = sizeof(ssid) - 1u;
	memcpy(context + at, ssid, sizeof(ssid) - 1u);
	at += sizeof(ssid) - 1u;
	memcpy(context + at, mobility + 2, 2);
	at += 2;
	context[at++] = sizeof(r0kh) - 1u;
	memcpy(context + at, r0kh, sizeof(r0kh) - 1u);
	at += sizeof(r0kh) - 1u;
	memcpy(context + at, station_mac, 6);
	at += 6;
	point_kdf(psk, "FT-R0", context, at, data, 384);
	memcpy(out->pmk_r0, data, 32);
	memcpy(context, "FT-R0N", 6);
	memcpy(context + 6, data + 32, 16);
	ssl_sha256_digest(context, 22, hash);
	memcpy(out->r0_name, hash, 16);
	memcpy(context, r1kh, 6);
	memcpy(context + 6, station_mac, 6);
	point_kdf(out->pmk_r0, "FT-R1", context, 12, out->pmk_r1, 256);
	memcpy(context, "FT-R1N", 6);
	memcpy(context + 6, out->r0_name, 16);
	memcpy(context + 22, r1kh, 6);
	memcpy(context + 28, station_mac, 6);
	ssl_sha256_digest(context, 34, hash);
	memcpy(out->r1_name, hash, 16);
	if (snonce && anonce) {
		memcpy(context, snonce, 32);
		memcpy(context + 32, anonce, 32);
		memcpy(context + 64, r1kh, 6); /* the BSSID, which is R1KH-ID here as hostapd has it */
		memcpy(context + 70, station_mac, 6);
		point_kdf(out->pmk_r1, "FT-PTK", context, 76, out->ptk, 384);
	}
}

/* ---- the access point's elements ---- */

static size_t point_rsn(uint8_t *out, const uint8_t *name)
{
	memcpy(out, beacon, beacon_length);
	if (!name) {
		return beacon_length;
	}
	out[beacon_length] = 1;
	out[beacon_length + 1] = 0;
	memcpy(out + beacon_length + 2, name, 16);
	out[1] = (uint8_t)(beacon_length + 18 - 2);
	return beacon_length + 18;
}

/* An FT element: COUNT for its MIC control, RSNXE_USED where the way has an RSNXE and COUNT
 * is not zero, the two nonces, R1KH, a wrapped GTK -- and IGTK where the way protects
 * management frames -- where KEK is not NULL, and R0KH. */
static size_t point_ft(uint8_t *out, uint8_t count, const uint8_t *anonce, const uint8_t *snonce,
    const uint8_t *r1kh, const uint8_t *kek, const uint8_t gtk[16])
{
	size_t at = 84;

	memset(out, 0, at);
	out[0] = 55;
	out[2] = way.rsnx_length && count ? 1 : 0;
	out[3] = count;
	if (anonce) {
		memcpy(out + 20, anonce, 32);
	}
	memcpy(out + 52, snonce, 32);
	out[at++] = 1;
	out[at++] = 6;
	memcpy(out + at, r1kh, 6);
	at += 6;
	if (kek) {
		aes_key_t schedule;

		/* Key info (key id 2), key length 16, RSC, the key wrapped: 24 bytes. */
		out[at++] = 2;
		out[at++] = 2 + 1 + 8 + 24;
		out[at++] = 2;
		out[at++] = 0;
		out[at++] = 16;
		memset(out + at, 0, 8);
		out[at] = 9;
		at += 8;
		(void)ssl_encrypt_key(kek, 128, &schedule);
		(void)ssl_wrap(&schedule, NULL, out + at, gtk, 16);
		at += 24;
		if (way.management) {
			/* Key id 4, IPN 6, key length 16, the key wrapped: 33 bytes. */
			out[at++] = 4;
			out[at++] = 2 + 6 + 1 + 24;
			out[at++] = 4;
			out[at++] = 0;
			memset(out + at, 0, 6);
			out[at] = 7;
			at += 6;
			out[at++] = 16;
			(void)ssl_wrap(&schedule, NULL, out + at, igtk, 16);
			at += 24;
		}
	}
	out[at++] = 3;
	out[at++] = sizeof(r0kh) - 1u;
	memcpy(out + at, r0kh, sizeof(r0kh) - 1u);
	at += sizeof(r0kh) - 1u;
	out[1] = (uint8_t)(at - 2);
	return at;
}

/* The MIC of 13.8.4: SPA || AA || SEQ || RSNE || MDE || FTE with its MIC zeroed [|| RSNXE]. */
static void point_mic(const uint8_t kck[16], const uint8_t *aa, uint8_t seq, const uint8_t *rsn, size_t rsn_length,
    const uint8_t *ft, size_t ft_length, const uint8_t *rsnx, size_t rsnx_length, uint8_t mic[16])
{
	uint8_t said[600];
	size_t  at = 13;

	memcpy(said, station_mac, 6);
	memcpy(said + 6, aa, 6);
	said[12] = seq;
	memcpy(said + at, rsn, rsn_length);
	at += rsn_length;
	memcpy(said + at, mobility, 5);
	at += 5;
	memcpy(said + at, ft, ft_length);
	memset(said + at + 4, 0, 16);
	at += ft_length;
	if (rsnx_length) {
		memcpy(said + at, rsnx, rsnx_length);
		at += rsnx_length;
	}
	(void)use_cmac(kck, said, at, mic);
}

/* ---- EAPOL-Key frames of the access point's, descriptor version 3 -- 0 for FT-SAE ---- */

static uint8_t counter;

static size_t point_frame(const uint8_t *ptk, unsigned info, const uint8_t *anonce, const uint8_t *data,
    size_t data_length, uint8_t *out)
{
	uint8_t plain[512];
	size_t  wrapped = 0;

	memset(out, 0, 99);
	info = (info & ~7u) | (way.akm == NCFG_WPA_AKM_FT_SAE ? 0u : 3u);
	out[0] = 2;
	out[1] = 3;
	out[4] = 2;
	out[5] = (uint8_t)(info >> 8);
	out[6] = (uint8_t)info;
	out[8] = 16;
	out[16] = ++counter;
	if (anonce) {
		memcpy(out + 17, anonce, 32);
	}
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
	if (ptk) {
		(void)use_cmac(ptk, out, 99u + wrapped, out + 81);
	}
	return 99u + wrapped;
}

#define FIRST  (NCFG_WPA_INFO_PAIRWISE | NCFG_WPA_INFO_ACK)
#define THIRD  (NCFG_WPA_INFO_PAIRWISE | NCFG_WPA_INFO_ACK | NCFG_WPA_INFO_MIC | NCFG_WPA_INFO_SECURE | \
                NCFG_WPA_INFO_ENCRYPTED | NCFG_WPA_INFO_INSTALL)
#define GROUP  (NCFG_WPA_INFO_ACK | NCFG_WPA_INFO_MIC | NCFG_WPA_INFO_SECURE | NCFG_WPA_INFO_ENCRYPTED)

/* Whether the station's answer is signed by KCK. */
static int answer_signed(const uint8_t kck[16], const ncfg_wpa_outcome_t *out)
{
	uint8_t copy[NCFG_WPA_REPLY_MAX];
	uint8_t mic[16];

	if (out->verdict != NCFG_WPA_ANSWER || out->reply_length > sizeof(copy)) {
		return 0;
	}
	memcpy(copy, out->reply, out->reply_length);
	memset(copy + 81, 0, 16);
	(void)use_cmac(kck, copy, out->reply_length, mic);
	return memcmp(mic, out->reply + 81, 16) == 0;
}

/* Key data of message 3: RSNE naming NAME, MDE, FTE, the GTK KDE, key id 1, and where the
 * way protects management frames the IGTK KDE, key id 4. */
static size_t third_data(const uint8_t *name, const uint8_t *ft, size_t ft_length, const uint8_t gtk[16],
    uint8_t *out)
{
	size_t at = point_rsn(out, name);

	memcpy(out + at, mobility, 5);
	at += 5;
	memcpy(out + at, ft, ft_length);
	at += ft_length;
	out[at++] = 0xdd;
	out[at++] = 22;
	out[at++] = 0x00;
	out[at++] = 0x0f;
	out[at++] = 0xac;
	out[at++] = 0x01;
	out[at++] = 0x01;
	out[at++] = 0x00;
	memcpy(out + at, gtk, 16);
	at += 16;
	if (way.management) {
		out[at++] = 0xdd;
		out[at++] = 28;
		out[at++] = 0x00;
		out[at++] = 0x0f;
		out[at++] = 0xac;
		out[at++] = 0x09;
		out[at++] = 4;
		out[at++] = 0;
		memset(out + at, 0, 6);
		out[at] = 3;
		at += 6;
		memcpy(out + at, igtk, 16);
		at += 16;
	}
	return at;
}

static const uint8_t psk[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 9, 10, 11, 12, 13, 14, 15, 16,
	17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
static const uint8_t gtk_a[16] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
	0xae, 0xaf, 0xa0 };
static const uint8_t gtk_b[16] = { 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
	0xbe, 0xbf, 0xb0 };

/* Logged in again on the association WPA holds with A, whose answer's FT element ASSOC_FT was
 * (10.1213): the hierarchy made anew from the login's other key, and the 4-way by it. */
static void logged_in_again(ncfg_wpa_t *wpa, const uint8_t *assoc_ft, size_t ft_length)
{
	static const uint8_t other[32] = { 0x77, 0x66 };
	static const uint8_t anonce[32] = { 0x6b };
	ncfg_ft_root_t       root;
	ncfg_wpa_outcome_t   out;
	point_keys_t         keys;
	uint8_t              pmk_r1[32];
	uint8_t              name[16];
	uint8_t              data[400];
	uint8_t              frame[800];
	uint8_t              snonce[32];
	size_t               length;

	check(!ncfg_wpa_logged_in_again(wpa, other, NULL) &&
	        ncfg_ft_root(&crypto, &way, other, ssid, sizeof(ssid) - 1u, mobility, r0kh, sizeof(r0kh) - 1u,
	            station_mac, &root) &&
	        ncfg_ft_r1(&crypto, &root, point_a, pmk_r1, name) && ncfg_wpa_logged_in_again(wpa, pmk_r1, name),
	    "a login renewed makes another PMK-R1, which has a name");
	length = point_frame(NULL, FIRST, anonce, NULL, 0, frame);
	ncfg_wpa_receive(wpa, frame, length, &out);
	memcpy(snonce, out.reply + 17, 32);
	point_derive(other, point_a, snonce, anonce, &keys);
	check(answer_signed(keys.ptk, &out) && memcmp(out.reply + 99 + 24, keys.r1_name, 16) == 0,
	    "  message 2 is signed by it and says its name");
	length = third_data(keys.r1_name, assoc_ft, ft_length, gtk_b, data);
	length = point_frame(keys.ptk, THIRD, anonce, data, length, frame);
	ncfg_wpa_receive(wpa, frame, length, &out);
	check(answer_signed(keys.ptk, &out) && out.pairwise && memcmp(out.tk, keys.ptk + 32, 16) == 0,
	    "  and message 3 installs its pairwise key");
	ncfg_ft_root_forget(&root);
}

/* The first association with A: the association answer's FT element, the 4-way, and the
 * ways a message 3 may be altered. */
static void first_association(ncfg_ft_root_t *root)
{
	static const uint8_t anonce[32] = { 0x5a };
	uint8_t              assoc_ft[300];
	uint8_t              pmk_r1[32];
	uint8_t              r1_name[16];
	uint8_t              data[400];
	uint8_t              frame[800];
	uint8_t              snonce[32];
	point_keys_t         keys;
	ncfg_wpa_t           wpa;
	ncfg_wpa_outcome_t   out;
	size_t               ft_length;
	size_t               length;
	size_t               at;
	int                  round;

	/* The association answer's FT element: both key holders, no nonces. */
	memset(snonce, 0, sizeof(snonce));
	ft_length = point_ft(assoc_ft, 0, NULL, snonce, point_a, NULL, NULL);
	check(ncfg_ft_root(&crypto, &way, psk, ssid, sizeof(ssid) - 1u, mobility, r0kh, sizeof(r0kh) - 1u, station_mac,
	          root) &&
	        ncfg_ft_r1(&crypto, root, point_a, pmk_r1, r1_name),
	    "PMK-R0 and PMK-R1 are made");
	point_derive(psk, point_a, NULL, NULL, &keys);
	check(memcmp(root->pmk_r0, keys.pmk_r0, 32) == 0 && memcmp(root->r0_name, keys.r0_name, 16) == 0,
	    "  PMK-R0 and PMKR0Name as OpenSSL and the standard's formula make them");
	check(memcmp(pmk_r1, keys.pmk_r1, 32) == 0 && memcmp(r1_name, keys.r1_name, 16) == 0,
	    "  PMK-R1 and PMKR1Name likewise");
	check(ncfg_wpa_begin_ft(&wpa, &crypto, &way, pmk_r1, r1_name, station_mac, point_a, beacon, beacon_length,
	          mobility, assoc_ft, ft_length),
	    "the 4-way of a first association is begun with PMK-R1");
	length = point_frame(NULL, FIRST, anonce, NULL, 0, frame);
	ncfg_wpa_receive(&wpa, frame, length, &out);
	memcpy(snonce, out.reply + 17, 32);
	point_derive(psk, point_a, snonce, anonce, &keys);
	check(answer_signed(keys.ptk, &out) &&
	        (out.reply[6] & 7u) == (way.akm == NCFG_WPA_AKM_FT_SAE ? 0u : 3u),
	    "  message 2 is signed with the FT-PTK's KCK, by AES-128-CMAC, of the way's descriptor version");
	at = 99;
	{
		/* The association's own RSN element with PMKR1Name, written out here: WPA2's for AKM
		 * 4, and SAE's -- MFPR and MFPC, BIP-CMAC-128 after the PMKID -- where management
		 * frames are protected. */
		static const uint8_t asked[] = { 0x30, 0x26, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f,
			0xac, 4, 0, 0, 1, 0 };
		static const uint8_t bip[] = { 0x00, 0x0f, 0xac, 0x06 };

		memcpy(data, asked, sizeof(asked));
		data[19] = (uint8_t)way.akm;
		memcpy(data + sizeof(asked), r1_name, 16);
		length = sizeof(asked) + 16u;
		if (way.management) {
			data[1] = 0x2a;
			data[20] = 0xc0;
			memcpy(data + length, bip, sizeof(bip));
			length += sizeof(bip);
		}
	}
	check(out.reply_length > at && memcmp(out.reply + at, data, length) == 0 &&
	        memcmp(out.reply + at + length, mobility, 5) == 0 &&
	        memcmp(out.reply + at + length + 5, assoc_ft, ft_length) == 0 &&
	        memcmp(out.reply + at + length + 5 + ft_length, way.rsnx, way.rsnx_length) == 0 &&
	        out.reply_length == at + length + 5 + ft_length + way.rsnx_length,
	    "  and carries the RSNE naming PMKR1Name, the MDE and the association answer's FTE, and the RSNXE");
	/* Message 3 altered three ways, each refused -- and, where management frames are
	 * protected, one without their key: then as it should be, and installed. */
	for (round = 0; round < 5; round++) {
		uint8_t     ft[300];
		uint8_t     name[16];
		const char *what[5] = { "  a message 3 whose FTE is not the association answer's is refused",
			"  one naming another PMK-R1 is refused",
			"  one whose RSNE is not the beacon's besides its PMKID is refused",
			"  one carrying no management group key, which protected frames require, is refused",
			"  message 3 as it should be installs the pairwise and the group key" };
		ncfg_wpa_t  copy = wpa;

		if (round == 3 && !way.management) {
			continue;
		}
		memcpy(ft, assoc_ft, ft_length);
		memcpy(name, r1_name, 16);
		if (round == 0) {
			ft[ft_length - 1] ^= 1;
		} else if (round == 1) {
			name[0] ^= 1;
		}
		length = third_data(name, ft, ft_length, gtk_a, data);
		if (round == 2) {
			data[13] = 2; /* the pairwise cipher TKIP, not the beacon's CCMP */
		} else if (round == 3) {
			length -= 30u; /* the IGTK KDE, last */
		}
		length = point_frame(keys.ptk, THIRD, anonce, data, length, frame);
		ncfg_wpa_receive(&copy, frame, length, &out);
		if (round < 4) {
			check(out.verdict == NCFG_WPA_FAILED && !out.pairwise && !out.group, what[round]);
		} else {
			check(answer_signed(keys.ptk, &out) && out.pairwise && memcmp(out.tk, keys.ptk + 32, 16) == 0 &&
			        out.group && memcmp(out.gtk, gtk_a, 16) == 0 && out.management == way.management &&
			        (!way.management || (memcmp(out.igtk, igtk, 16) == 0 && out.igtk_index == 4u)),
			    way.management ? "  message 3 as it should be installs the pairwise, the group and the "
			                     "management group key"
			                   : what[round]);
			wpa = copy;
		}
		ncfg_wpa_outcome_forget(&out);
	}
	if (way.akm == NCFG_WPA_AKM_FT_8021X) {
		logged_in_again(&wpa, assoc_ft, ft_length);
	}
	ncfg_wpa_forget(&wpa);
}

/* The transition from A to B, over the air. */
static void transition(const ncfg_ft_root_t *root)
{
	static const uint8_t anonce[32] = { 0x6b, 0x6b };
	uint8_t              request[NCFG_FT_ELEMENTS_MAX];
	uint8_t              answer[600];
	uint8_t              element[300];
	uint8_t              mic[16];
	ncfg_ft_t            ft;
	ncfg_ft_t            again;
	ncfg_ft_elements_t   parts;
	ncfg_ft_element_t    said;
	ncfg_ft_group_t      group;
	ncfg_ft_group_t      spent;
	point_keys_t         keys;
	const uint8_t       *name = NULL;
	char                 why[NCFG_ERROR_MAX] = "";
	size_t               length;
	size_t               at;
	size_t               ft_length;

	length = ncfg_ft_begin(&ft, &crypto, root, point_b, request, sizeof(request), why, sizeof(why));
	check(length > 0u && ncfg_ft_elements_read(request, length, &parts) && parts.rsn && parts.mobility && parts.ft &&
	        ncfg_ft_rsn_name(parts.rsn, parts.rsn_length, &name) && memcmp(name, root->r0_name, 16) == 0 &&
	        memcmp(parts.mobility, mobility, 5) == 0,
	    "the transition's authentication names PMKR0Name and the mobility domain");
	check(ncfg_ft_element_read(parts.ft, parts.ft_length, &said) && said.r0kh &&
	        said.r0kh_length == sizeof(r0kh) - 1u && memcmp(said.r0kh, r0kh, said.r0kh_length) == 0 &&
	        !said.r1kh && said.element_count == 0u,
	    "  and R0KH-ID, its FTE unsigned");
	/* B's answer: RSNE naming PMKR0Name, MDE, FTE with ANonce, the SNonce, R1KH-ID and R0KH-ID. */
	at = point_rsn(answer, root->r0_name);
	memcpy(answer + at, mobility, 5);
	at += 5;
	ft_length = point_ft(answer + at, 0, anonce, said.snonce, point_b, NULL, NULL);
	at += ft_length;
	{
		/* To another SNonce, and from another mobility domain: refused, before anything is made. */
		uint8_t   altered[600];
		ncfg_ft_t copy = ft;

		memcpy(altered, answer, at);
		altered[at - ft_length + 52] ^= 1;
		check(!ncfg_ft_answered(&copy, altered, at, why, sizeof(why)), "  an answer to another SNonce is refused");
		copy = ft;
		memcpy(altered, answer, at);
		altered[point_rsn(element, root->r0_name) + 2] ^= 1;
		check(!ncfg_ft_answered(&copy, altered, at, why, sizeof(why)),
		    "  and one for another mobility domain");
	}
	check(ncfg_ft_answered(&ft, answer, at, why, sizeof(why)), "B's authentication answer is taken");
	point_derive(psk, point_b, said.snonce, anonce, &keys);
	check(memcmp(ft.r1_name, keys.r1_name, 16) == 0 && memcmp(ft.keys.kck, keys.ptk, 16) == 0 &&
	        memcmp(ft.keys.tk, keys.ptk + 32, 16) == 0,
	    "  B's PMK-R1 and PTK as the access point makes them");
	check(ncfg_ft_elements_read(ft.request, ft.request_length, &parts) && parts.rsn && parts.ft &&
	        ncfg_ft_rsn_name(parts.rsn, parts.rsn_length, &name) && memcmp(name, keys.r1_name, 16) == 0 &&
	        ncfg_ft_element_read(parts.ft, parts.ft_length, &said) &&
	        said.element_count == (way.rsnx_length ? 4u : 3u) && said.rsnx_used == (way.rsnx_length ? 1u : 0u) &&
	        said.r1kh && memcmp(said.r1kh, point_b, 6) == 0 &&
	        (way.rsnx_length ? parts.rsnx && parts.rsnx_length == way.rsnx_length &&
	                               memcmp(parts.rsnx, way.rsnx, way.rsnx_length) == 0
	                         : !parts.rsnx),
	    way.rsnx_length ? "  the reassociation names PMKR1Name and both key holders, four elements signed, the "
	                      "RSNXE said used"
	                    : "  the reassociation names PMKR1Name and both key holders, three elements signed");
	point_mic(keys.ptk, point_b, 5, parts.rsn, parts.rsn_length, parts.ft, parts.ft_length, parts.rsnx,
	    parts.rsnx_length, mic);
	check(memcmp(mic, said.mic, 16) == 0, "  and its MIC is what the access point computes (seq 5)");
	/* B's reassociation answer: RSNE naming PMKR1Name, MDE, FTE signed (seq 6) with the GTK. */
	at = point_rsn(answer, keys.r1_name);
	length = at;
	memcpy(answer + at, mobility, 5);
	at += 5;
	ft_length = point_ft(answer + at, way.rsnx_length ? 4 : 3, anonce, ft.snonce, point_b, keys.ptk + 16, gtk_b);
	memcpy(answer + at + ft_length, way.rsnx, way.rsnx_length);
	point_mic(keys.ptk, point_b, 6, answer, length, answer + at, ft_length, way.rsnx, way.rsnx_length,
	    answer + at + 4);
	at += ft_length + way.rsnx_length;
	{
		uint8_t   altered[600];
		ncfg_ft_t copy = ft;

		memcpy(altered, answer, at);
		altered[at - way.rsnx_length - 1] ^= 1; /* R0KH-ID's last byte, under the MIC */
		check(!ncfg_ft_finished(&copy, altered, at, &group, why, sizeof(why)),
		    "  a reassociation answer altered under its MIC is refused");
	}
	if (way.management) {
		/* The same answer without its IGTK subelement, signed again: refused for what it lacks. */
		uint8_t   bare[600];
		uint8_t   bare_ft[300];
		size_t    bare_length = length;
		size_t    bare_ft_length;
		ncfg_ft_t copy = ft;

		memcpy(bare, answer, length);
		memcpy(bare + bare_length, mobility, 5);
		bare_length += 5;
		way.management = 0;
		bare_ft_length = point_ft(bare_ft, way.rsnx_length ? 4 : 3, anonce, ft.snonce, point_b, keys.ptk + 16,
		    gtk_b);
		way.management = 1;
		memcpy(bare + bare_length, bare_ft, bare_ft_length);
		memcpy(bare + bare_length + bare_ft_length, way.rsnx, way.rsnx_length);
		point_mic(keys.ptk, point_b, 6, bare, length, bare + bare_length, bare_ft_length, way.rsnx, way.rsnx_length,
		    bare + bare_length + 4);
		bare_length += bare_ft_length + way.rsnx_length;
		check(!ncfg_ft_finished(&copy, bare, bare_length, &group, why, sizeof(why)) &&
		        strstr(why, "management group key"),
		    "  one signed but carrying no management group key, which protected frames require, is refused");
	}
	again = ft;
	check(ncfg_ft_finished(&ft, answer, at, &group, why, sizeof(why)) && memcmp(group.gtk, gtk_b, 16) == 0 &&
	        group.gtk_index == 2u && group.gtk_rsc[0] == 9u && group.management == way.management &&
	        (!way.management || (memcmp(group.igtk, igtk, 16) == 0 && group.igtk_index == 4u &&
	                                group.igtk_pn[0] == 7u)),
	    way.management ? "B's reassociation answer is taken, its group and management group keys unwrapped"
	                   : "B's reassociation answer is taken, and its group key unwrapped");
	check(!ncfg_ft_finished(&ft, answer, at, &spent, why, sizeof(why)) && strstr(why, "came again"),
	    "  the same answer again is refused, and nothing installed twice (KRACK)");
	(void)again;
	/* After it, B's group key changed by a frame signed with the transition's KCK. */
	{
		ncfg_wpa_t         wpa;
		ncfg_wpa_outcome_t out;
		uint8_t            data[64];
		uint8_t            frame[400];
		static const uint8_t next[16] = { 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
			0xcd, 0xce, 0xcf, 0xc0 };

		check(ncfg_wpa_ft_moved(&wpa, &crypto, &way, ft.pmk_r1, ft.r1_name, station_mac, point_b, beacon,
		          beacon_length, mobility, group.ft, group.ft_length, &ft.keys, group.gtk, group.gtk_index,
		          group.management ? group.igtk : NULL, group.igtk_index),
		    "the station is moved to B, its keys in force with no 4-way");
		data[0] = 0xdd;
		data[1] = 22;
		data[2] = 0x00;
		data[3] = 0x0f;
		data[4] = 0xac;
		data[5] = 0x01;
		data[6] = 0x01;
		data[7] = 0x00;
		memcpy(data + 8, next, 16);
		length = point_frame(keys.ptk, GROUP, NULL, data, 24, frame);
		ncfg_wpa_receive(&wpa, frame, length, &out);
		check(answer_signed(keys.ptk, &out) && out.group && memcmp(out.gtk, next, 16) == 0 && !out.pairwise &&
		        !out.management,
		    "  and B's next group key, signed with the transition's KCK, is taken");
		ncfg_wpa_outcome_forget(&out);
		ncfg_wpa_forget(&wpa);
	}
	ncfg_ft_forget(&ft);
}

/* What a stranger can make of an FT element. */
static void parsing(void)
{
	uint8_t           element[200];
	uint8_t           snonce[32] = { 0 };
	ncfg_ft_element_t said;
	size_t            length = point_ft(element, 0, NULL, snonce, point_a, NULL, NULL);

	check(ncfg_ft_element_read(element, length, &said) && said.r1kh && said.r0kh, "an FT element is read");
	check(!ncfg_ft_element_read(element, length - 1u, &said), "  one shorter than it says is refused");
	element[85] = 5; /* R1KH-ID of five bytes */
	check(!ncfg_ft_element_read(element, length, &said), "  an R1KH-ID of another length than six is refused");
	element[85] = 6;
	element[length - (sizeof(r0kh) - 1u) - 1u] = 60; /* R0KH-ID running past the end */
	check(!ncfg_ft_element_read(element, length, &said), "  a subelement running past its end is refused");
	element[length - (sizeof(r0kh) - 1u) - 1u] = sizeof(r0kh) - 1u;
	{
		/* The fixed part and R1KH-ID, then R1KH-ID again. */
		uint8_t twice[120];

		memcpy(twice, element, 92);
		memcpy(twice + 92, element + 84, 8);
		twice[1] = 100 - 2;
		check(!ncfg_ft_element_read(twice, 100, &said), "  two of one subelement are refused");
	}
	{
		uint8_t            body[] = { 54, 3, 1, 2, 0, 54, 3, 1, 2, 0 };
		ncfg_ft_elements_t parts;

		check(!ncfg_ft_elements_read(body, sizeof(body), &parts), "  and two mobility domain elements");
	}
}

int main(void)
{
	void          *library;
	ncfg_ft_root_t root;

	if (!crypto_open() || !(library = dlopen("libcrypto.so.3", RTLD_NOW)) ||
	    !find(library, "SHA256", &ssl_sha256_digest)) {
		check(0, "OpenSSL's libcrypto, the access point's half, is here");
		return 1;
	}
	(void)use_hmac;
	(void)use_unwrap;
	(void)use_pbkdf2;
	crypto = *ncfg_wpa_crypto();
	crypto.random = use_random;
	crypto.context = &drawn;
	parsing();
	{
		char why[NCFG_ERROR_MAX] = "";
		int  management = -1;

		check(ncfg_wpa_offered_ft(beacon_psk, sizeof(beacon_psk), NCFG_WPA_AKM_FT_PSK, &management, why, sizeof(why)) &&
		        management == 0,
		    "a beacon offering FT-PSK is joined by it, management frames as they come");
		check(!ncfg_wpa_offered_ft((const uint8_t[]){ 0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1,
		                               0, 0, 0x0f, 0xac, 2, 0, 0 },
		          22, NCFG_WPA_AKM_FT_PSK, &management, why, sizeof(why)) &&
		        strstr(why, "FT-PSK"),
		    "  one of WPA2's passphrase alone is not");
		check(ncfg_wpa_offered_ft(beacon_psk_mfp, sizeof(beacon_psk_mfp), NCFG_WPA_AKM_FT_PSK, &management, why,
		          sizeof(why)) &&
		        management == 1,
		    "  one requiring protected management frames is joined by FT-PSK with them (10.1113)");
		check(ncfg_wpa_offered_ft(beacon_sae, sizeof(beacon_sae), NCFG_WPA_AKM_FT_SAE, &management, why,
		          sizeof(why)) &&
		        management == 1,
		    "a beacon offering FT-SAE is joined by it, management frames protected");
		check(ncfg_wpa_offered_ft(beacon_eap, sizeof(beacon_eap), NCFG_WPA_AKM_FT_8021X, &management, why,
		          sizeof(why)) && management == 1,
		    "a beacon offering FT-EAP is joined by it, management frames protected where they can be (10.1212)");
		check(ncfg_wpa_offered_ft(beacon_eap_bare, sizeof(beacon_eap_bare), NCFG_WPA_AKM_FT_8021X, &management, why,
		          sizeof(why)) && management == 0, "  and as they come where they cannot");
		check(!ncfg_wpa_offered_ft(beacon_psk, sizeof(beacon_psk), NCFG_WPA_AKM_FT_SAE, &management, why,
		          sizeof(why)) &&
		        strstr(why, "FT-SAE"),
		    "  one of FT-PSK alone is not joined by FT-SAE");
		{
			uint8_t bare[sizeof(beacon_sae)];

			memcpy(bare, beacon_sae, sizeof(bare));
			bare[24] = 0;
			check(!ncfg_wpa_offered_ft(bare, sizeof(bare), NCFG_WPA_AKM_FT_SAE, &management, why, sizeof(why)) &&
			        strstr(why, "without protected management frames"),
			    "  nor one offering FT-SAE without protected management frames");
		}
	}
	{
		static const struct {
			const char    *name;
			unsigned       akm;
			int            management;
			const uint8_t *beacon;
			size_t         beacon_length;
			int            h2e;
		} cases[] = {
			{ "FT-PSK", NCFG_WPA_AKM_FT_PSK, 0, beacon_psk, sizeof(beacon_psk), 0 },
			{ "FT-PSK, management frames protected", NCFG_WPA_AKM_FT_PSK, 1, beacon_psk_mfp,
			    sizeof(beacon_psk_mfp), 0 },
			{ "FT-SAE by hash to element", NCFG_WPA_AKM_FT_SAE, 1, beacon_sae, sizeof(beacon_sae), 1 },
			{ "FT-SAE by hunting and pecking", NCFG_WPA_AKM_FT_SAE, 1, beacon_sae, sizeof(beacon_sae), 0 },
			{ "FT-EAP, management frames protected", NCFG_WPA_AKM_FT_8021X, 1, beacon_eap, sizeof(beacon_eap), 0 },
			{ "FT-EAP", NCFG_WPA_AKM_FT_8021X, 0, beacon_eap_bare, sizeof(beacon_eap_bare), 0 },
		};
		size_t at;

		for (at = 0; at < sizeof(cases) / sizeof(cases[0]); at++) {
			printf("-- %s\n", cases[at].name);
			memset(&way, 0, sizeof(way));
			way.akm = cases[at].akm;
			way.management = cases[at].management;
			if (cases[at].h2e) {
				memcpy(way.rsnx, rsnx_h2e, sizeof(rsnx_h2e));
				way.rsnx_length = sizeof(rsnx_h2e);
			}
			beacon = cases[at].beacon;
			beacon_length = cases[at].beacon_length;
			first_association(&root);
			transition(&root);
			ncfg_ft_root_forget(&root);
		}
	}
	printf("%s\n", failures ? "ft_test: FAILED" : "ft_test: all passed");
	return failures ? 1 : 0;
}
