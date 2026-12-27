/*
 * pmksa_test.c -- the station's PMKSA cache (`pmksa.h`, project.md 10.1139): an 802.1X
 * PMK's PMKID, the RSN element naming one, and the table -- found, lapsed, dropped,
 * replaced, bounded and wiped.
 *
 * THE PMKID IS CHECKED AGAINST A PUBLISHED ANSWER. 802.11-2020 Annex J carries SAE's
 * PMKID (sae_test.c has it) and none for 802.1X's, so AKM 1's is hashcat's example for
 * its mode 16800, which is the same formula (12.7.1.3: HMAC-SHA1-128(PMK, "PMK Name" | AA
 * | SPA), the PMK a passphrase's there): ESSID ed487162465a774bfba60eb603a39f3a in hex,
 * AA 46:04:ba:73:4d:4e, SPA 89:ac:f0:e7:61:f4, passphrase "hashcat!", PMKID
 * 2582a8281bf9d4308d6f5731d0e61c61. AKM 5's, HMAC-SHA-256's, has no published example;
 * it is checked against OpenSSL's HMAC over the same bytes (`libcrypto.h`) and the
 * value Python's hashlib gives, written here.
 */
#include "libcrypto.h"

#include "ncfg/base.h"
#include "ncfg/pmksa.h"
#include "ncfg/wpa.h"

#include <stdio.h>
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

static const uint8_t essid[16] = { 0xed, 0x48, 0x71, 0x62, 0x46, 0x5a, 0x77, 0x4b, 0xfb, 0xa6, 0x0e, 0xb6, 0x03,
	0xa3, 0x9f, 0x3a };
static const uint8_t aa[6] = { 0x46, 0x04, 0xba, 0x73, 0x4d, 0x4e };
static const uint8_t spa[6] = { 0x89, 0xac, 0xf0, 0xe7, 0x61, 0xf4 };
static const uint8_t want_pmk[32] = { 0x5b, 0x13, 0xd4, 0xba, 0xbb, 0x37, 0x14, 0xcc, 0xc6, 0x2c, 0x9f, 0x71, 0x86,
	0x4b, 0xc9, 0x84, 0xef, 0xd6, 0xa5, 0x5f, 0x23, 0x7c, 0x7a, 0x87, 0xfc, 0x21, 0x51, 0xe1, 0xca, 0x65, 0x8a,
	0x9d };
static const uint8_t want_sha1[16] = { 0x25, 0x82, 0xa8, 0x28, 0x1b, 0xf9, 0xd4, 0x30, 0x8d, 0x6f, 0x57, 0x31,
	0xd0, 0xe6, 0x1c, 0x61 };
static const uint8_t want_sha256[16] = { 0x26, 0x31, 0xf3, 0x16, 0x7e, 0xa8, 0x42, 0x19, 0xfe, 0xf1, 0x06, 0x46,
	0xac, 0xd5, 0x0e, 0x75 };

static void pmkid_derivation(void)
{
	const ncfg_wpa_crypto_t *crypto = ncfg_wpa_crypto();
	uint8_t                  pmk[32];
	uint8_t                  pmkid[16];
	uint8_t                  data[20];
	uint8_t                  digest[32];
	char                     err[NCFG_ERROR_MAX] = "";

	check(ncfg_wpa_pmk(crypto, "hashcat!", essid, sizeof(essid), pmk, err, sizeof(err)) &&
	    memcmp(pmk, want_pmk, 32) == 0, "hashcat's 16800 example: the passphrase's PMK, as hashlib's");
	check(ncfg_pmksa_pmkid(crypto, NCFG_WPA_AKM_8021X, pmk, aa, spa, pmkid) && memcmp(pmkid, want_sha1, 16) == 0,
	    "  its PMKID by AKM 1's HMAC-SHA1-128, the published 2582a828...");
	check(ncfg_pmksa_pmkid(crypto, NCFG_WPA_AKM_8021X_SHA256, pmk, aa, spa, pmkid) &&
	    memcmp(pmkid, want_sha256, 16) == 0, "  by AKM 5's HMAC-SHA-256-128, hashlib's 2631f316...");
	memcpy(data, "PMK Name", 8);
	memcpy(data + 8, aa, 6);
	memcpy(data + 14, spa, 6);
	if (crypto_open()) {
		check(use_hmac_sha256(pmk, 32, data, sizeof(data), digest) && memcmp(digest, pmkid, 16) == 0,
		    "  and OpenSSL's HMAC-SHA256 over the same bytes agrees");
	} else {
		check(0, "  OpenSSL's libcrypto could not be found to check AKM 5's against");
	}
	/* AA and SPA in that order: the other way round is another name. */
	check(ncfg_pmksa_pmkid(crypto, NCFG_WPA_AKM_8021X, pmk, spa, aa, pmkid) && memcmp(pmkid, want_sha1, 16) != 0,
	    "  the addresses swapped give another PMKID");
	check(!ncfg_pmksa_pmkid(crypto, NCFG_WPA_AKM_PSK, pmk, aa, spa, pmkid) &&
	    !ncfg_pmksa_pmkid(crypto, NCFG_WPA_AKM_SAE, pmk, aa, spa, pmkid),
	    "  an AKM whose PMKID is not 802.1X's is refused (SAE's is its exchange's)");
}

static void element(void)
{
	uint8_t       out[NCFG_WPA_ELEMENT_MAX];
	const uint8_t name[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	size_t        length;

	length = ncfg_wpa_element_pmkid(out, ncfg_wpa_element_eap(out, NCFG_WPA_AKM_8021X), name);
	check(length == 40u && out[1] == 38u && out[19] == 1u && out[22] == 1u && out[23] == 0u &&
	    memcmp(out + 24, name, 16) == 0, "AKM 1's element with a PMKID: a count of one and it, after the capabilities");
	length = ncfg_wpa_element_pmkid(out, ncfg_wpa_element_sae(out), name);
	check(length == 44u && out[1] == 42u && out[19] == 8u && out[20] == 0xc0u && out[22] == 1u &&
	    memcmp(out + 24, name, 16) == 0 && out[40] == 0x00 && out[41] == 0x0f && out[42] == 0xac && out[43] == 6u,
	    "SAE's: the PMKID, then BIP-CMAC-128 after it");
	length = ncfg_wpa_element_pmkid(out, ncfg_wpa_element_eap(out, NCFG_WPA_AKM_8021X_SHA256), name);
	check(length == 44u && out[19] == 5u && out[43] == 6u, "AKM 5's likewise");
	check(ncfg_wpa_element_pmkid(out, 40u, name) == 0u, "one already naming a PMKID is refused");
}

static int all_zero(const void *bytes, size_t length)
{
	const uint8_t *at = bytes;
	size_t         i;

	for (i = 0; i < length; i++) {
		if (at[i]) {
			return 0;
		}
	}
	return 1;
}

static void table(void)
{
	static ncfg_pmksa_t       cache;
	const uint8_t             a[6] = { 2, 0, 0, 0, 0, 0xa };
	const uint8_t             b[6] = { 2, 0, 0, 0, 0, 0xb };
	const uint8_t             ssid[] = "house";
	const uint8_t             pmk[32] = { 0x11, 0x22, 0x33 };
	const uint8_t             pmkid[16] = { 0x44, 0x55 };
	const uint8_t             other_pmk[32] = { 0x66, 0x77 };
	const ncfg_pmksa_entry_t *found;
	uint8_t                   bssid[6] = { 2, 0, 0, 0, 1, 0 };
	size_t                    at;
	int                       ok;

	memset(&cache, 0, sizeof(cache));
	check(ncfg_pmksa_add(&cache, a, ssid, 5, NCFG_WPA_AKM_SAE, pmk, pmkid, NCFG_PMKSA_LIFETIME_S, 1000),
	    "the cache keeps a PMKSA");
	found = ncfg_pmksa_find(&cache, a, ssid, 5, NCFG_WPA_AKM_SAE, 2000);
	check(found && memcmp(found->pmk, pmk, 32) == 0 && memcmp(found->pmkid, pmkid, 16) == 0,
	    "  found again for its access point, network and AKM, PMK and PMKID as kept");
	check(!ncfg_pmksa_find(&cache, b, ssid, 5, NCFG_WPA_AKM_SAE, 2000) &&
	    !ncfg_pmksa_find(&cache, a, (const uint8_t *)"houses", 6, NCFG_WPA_AKM_SAE, 2000) &&
	    !ncfg_pmksa_find(&cache, a, ssid, 5, NCFG_WPA_AKM_8021X, 2000),
	    "  not for another access point, another network or another AKM");
	check(ncfg_pmksa_find(&cache, a, ssid, 5, NCFG_WPA_AKM_SAE, 1000 + NCFG_PMKSA_LIFETIME_S * 1000L - 1) != NULL,
	    "  still there a millisecond before dot11RSNAConfigPMKLifetime's 43200 s");
	check(!ncfg_pmksa_find(&cache, a, ssid, 5, NCFG_WPA_AKM_SAE, 1000 + NCFG_PMKSA_LIFETIME_S * 1000L) &&
	    all_zero(&cache, sizeof(cache)), "  gone at it, and its PMK wiped from memory");

	(void)ncfg_pmksa_add(&cache, a, ssid, 5, NCFG_WPA_AKM_8021X, pmk, pmkid, 60, 0);
	(void)ncfg_pmksa_add(&cache, b, ssid, 5, NCFG_WPA_AKM_8021X, pmk, pmkid, 60, 0);
	check(ncfg_pmksa_drop(&cache, a, ssid, 5, NCFG_WPA_AKM_8021X) &&
	    !ncfg_pmksa_find(&cache, a, ssid, 5, NCFG_WPA_AKM_8021X, 1) &&
	    ncfg_pmksa_find(&cache, b, ssid, 5, NCFG_WPA_AKM_8021X, 1) != NULL,
	    "dropped on a refusal: that access point's alone");
	check(!ncfg_pmksa_drop(&cache, a, ssid, 5, NCFG_WPA_AKM_8021X), "  and dropping it again finds nothing");
	check(ncfg_pmksa_find(&cache, b, ssid, 5, NCFG_WPA_AKM_8021X, 59999) &&
	    !ncfg_pmksa_find(&cache, b, ssid, 5, NCFG_WPA_AKM_8021X, 60000),
	    "a lifetime of its own, a minute, kept to");

	ncfg_pmksa_clear(&cache);
	(void)ncfg_pmksa_add(&cache, a, ssid, 5, NCFG_WPA_AKM_SAE, pmk, pmkid, 100, 0);
	(void)ncfg_pmksa_add(&cache, a, ssid, 5, NCFG_WPA_AKM_SAE, other_pmk, pmkid, 100, 10);
	found = ncfg_pmksa_find(&cache, a, ssid, 5, NCFG_WPA_AKM_SAE, 20);
	check(ncfg_pmksa_expire(&cache, 20) == 1u && found && memcmp(found->pmk, other_pmk, 32) == 0,
	    "one for the same three replaces it, rather than standing beside it");

	ncfg_pmksa_clear(&cache);
	ok = 1;
	for (at = 0; at < NCFG_PMKSA_MAX + 1u; at++) {
		bssid[5] = (uint8_t)at;
		/* The first kept lapses first. */
		ok &= ncfg_pmksa_add(&cache, bssid, ssid, 5, NCFG_WPA_AKM_SAE, pmk, pmkid, 1000 + (long)at, 0);
	}
	bssid[5] = 0;
	check(ok && ncfg_pmksa_expire(&cache, 1) == NCFG_PMKSA_MAX &&
	    !ncfg_pmksa_find(&cache, bssid, ssid, 5, NCFG_WPA_AKM_SAE, 1),
	    "bounded at 32: the 33rd takes the place of the one that lapses first");
	bssid[5] = NCFG_PMKSA_MAX;
	check(ncfg_pmksa_find(&cache, bssid, ssid, 5, NCFG_WPA_AKM_SAE, 1) != NULL, "  and the 33rd is there");
	check(!ncfg_pmksa_add(&cache, a, (const uint8_t *)"a name of thirty-three bytes long", 33, NCFG_WPA_AKM_SAE,
	    pmk, pmkid, 1, 0), "an SSID over 32 bytes is refused");
	ncfg_pmksa_clear(&cache);
	check(all_zero(&cache, sizeof(cache)), "cleared at exit, every byte");

	check(ncfg_pmksa_station_on(), "the station's own cache is on unless switched off");
	(void)ncfg_pmksa_add(ncfg_pmksa_station(), a, ssid, 5, NCFG_WPA_AKM_SAE, pmk, pmkid, 60, ncfg_pmksa_now_ms());
	ncfg_pmksa_station_switch(0);
	check(!ncfg_pmksa_station_on() && all_zero(ncfg_pmksa_station(), sizeof(ncfg_pmksa_t)),
	    "  switched off, it is off and what it held is wiped");
	ncfg_pmksa_station_switch(1);
}

int main(void)
{
	/* libcrypto.h's others, which this test does not need. */
	(void)use_hmac;
	(void)use_pbkdf2;
	(void)use_unwrap;
	(void)use_cmac;
	pmkid_derivation();
	element();
	table();
	printf("%s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
