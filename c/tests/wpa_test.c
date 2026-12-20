/*
 * wpa_test.c -- WPA2's key exchange against an access point made here, and what a
 * stranger in radio range can send between its frames (`wpa.h`).
 *
 * THE CRYPTOGRAPHY is OpenSSL's, found by `dlopen` in whatever libcrypto this machine
 * has: netcfgd writes none (0348) and which library it links is not settled, so the
 * build asks for none. Without one this test says it tested nothing but the parser.
 * The access point's half is written out here rather than taken from the code under
 * test, so the two have to agree about the standard. `tests/live/hwsim.sh` asks hostapd.
 */
#include "ncfg/base.h"
#include "ncfg/wpa.h"

#include <dlfcn.h>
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

/* ---- OpenSSL's, by the prototypes its manual gives ---- */

typedef struct { uint32_t words[61]; int rounds; } aes_key_t;
static const void *(*ssl_sha1)(void);
static unsigned char *(*ssl_hmac)(const void *, const void *, int, const unsigned char *, size_t,
    unsigned char *, unsigned int *);
static int (*ssl_pbkdf2)(const char *, int, const unsigned char *, int, int, int, unsigned char *);
static int (*ssl_encrypt_key)(const unsigned char *, int, aes_key_t *);
static int (*ssl_decrypt_key)(const unsigned char *, int, aes_key_t *);
static int (*ssl_wrap)(aes_key_t *, const unsigned char *, unsigned char *, const unsigned char *,
    unsigned int);
static int (*ssl_unwrap)(aes_key_t *, const unsigned char *, unsigned char *, const unsigned char *,
    unsigned int);

static int find(void *library, const char *name, void *into)
{
	void *found = dlsym(library, name);

	memcpy(into, &found, sizeof(found));
	return found != NULL;
}

static int crypto_open(void)
{
	void *library = dlopen("libcrypto.so.3", RTLD_NOW);

	if (!library) {
		library = dlopen("libcrypto.so", RTLD_NOW);
	}
	return library && find(library, "EVP_sha1", &ssl_sha1) && find(library, "HMAC", &ssl_hmac) &&
	    find(library, "PKCS5_PBKDF2_HMAC_SHA1", &ssl_pbkdf2) &&
	    find(library, "AES_set_encrypt_key", &ssl_encrypt_key) &&
	    find(library, "AES_set_decrypt_key", &ssl_decrypt_key) &&
	    find(library, "AES_wrap_key", &ssl_wrap) && find(library, "AES_unwrap_key", &ssl_unwrap);
}

static int use_hmac(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
    size_t length, uint8_t out[20])
{
	(void)context;
	return ssl_hmac(ssl_sha1(), key, (int)key_length, data, length, out, NULL) != NULL;
}

static int use_unwrap(void *context, const uint8_t key[16], const uint8_t *wrapped, size_t length,
    uint8_t *out)
{
	aes_key_t schedule;

	(void)context;
	return ssl_decrypt_key(key, 128, &schedule) == 0 &&
	    ssl_unwrap(&schedule, NULL, out, wrapped, (unsigned)length) == (int)length - 8;
}

static int use_pbkdf2(void *context, const char *passphrase, size_t passphrase_length,
    const uint8_t *ssid, size_t ssid_length, uint8_t out[NCFG_WPA_PMK_LEN])
{
	(void)context;
	return ssl_pbkdf2(passphrase, (int)passphrase_length, ssid, (int)ssid_length, 4096, 32, out);
}

/* Counted and not random, so that a nonce used twice is seen. */
static int use_random(void *context, uint8_t *out, size_t length)
{
	unsigned *drawn = context;

	memset(out, (int)(0x40u + ++*drawn), length);
	return 1;
}

static unsigned         drawn;
static ncfg_wpa_crypto_t crypto = { use_hmac, use_unwrap, use_pbkdf2, use_random, &drawn };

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

static void point_derive(point_t *point, const uint8_t *snonce)
{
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
	if (ptk) {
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
	check(!ncfg_wpa_offered(element, sizeof(element), why, sizeof(why)) && strstr(why, "everybody"),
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
	if (!crypto_open()) {
		printf("wpa_test: no libcrypto here, so the key exchange itself was NOT tested\n");
		return failures ? 1 : 0;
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

	if (failures) {
		printf("wpa_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("wpa_test: all checks passed\n");
	return 0;
}
