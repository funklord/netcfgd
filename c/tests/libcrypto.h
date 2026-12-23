/*
 * libcrypto.h -- `ncfg_wpa_crypto_t`'s functions over whatever libcrypto this machine
 * has, found by `dlopen`, for the tests of netcfgd's own station.
 *
 * netcfgd writes no cryptography (0348) and which library it is to link is not
 * settled, so the build asks for none and no program of netcfgd's includes this.
 */
#ifndef NCFG_TESTS_LIBCRYPTO_H
#define NCFG_TESTS_LIBCRYPTO_H

#include "ncfg/wpa.h"

#include <dlfcn.h>
#include <string.h>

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
/* AKM 8's (10.1099): SHA-256 for its HMAC, and one AES block, which CMAC is made of. */
static const void *(*ssl_sha256)(void);
static void (*ssl_aes_encrypt)(const unsigned char *, unsigned char *, const aes_key_t *);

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
	    find(library, "AES_wrap_key", &ssl_wrap) && find(library, "AES_unwrap_key", &ssl_unwrap) &&
	    find(library, "EVP_sha256", &ssl_sha256) && find(library, "AES_encrypt", &ssl_aes_encrypt);
}

static int use_hmac_sha256(const uint8_t *key, size_t key_length, const uint8_t *data, size_t length,
    uint8_t out[32])
{
	return ssl_hmac(ssl_sha256(), key, (int)key_length, data, length, out, NULL) != NULL;
}

/* AES-128-CMAC, RFC 4493, over OpenSSL's AES block: written here so that the
 * access point's MIC is not the station's library checking itself. */
static void cmac_double(uint8_t block[16])
{
	const uint8_t carry = (uint8_t)(block[0] >> 7);
	int           at;

	for (at = 0; at < 15; at++) {
		block[at] = (uint8_t)(block[at] << 1 | block[at + 1] >> 7);
	}
	block[15] = (uint8_t)(block[15] << 1);
	if (carry) {
		block[15] ^= 0x87u;
	}
}

static int use_cmac(const uint8_t key[16], const uint8_t *data, size_t length, uint8_t out[16])
{
	aes_key_t schedule;
	uint8_t   k1[16] = { 0 };
	uint8_t   x[16] = { 0 };
	uint8_t   last[16];
	size_t    blocks = (length + 15u) / 16u;
	size_t    at;
	size_t    i;

	if (ssl_encrypt_key(key, 128, &schedule) != 0) {
		return 0;
	}
	ssl_aes_encrypt(k1, k1, &schedule);
	cmac_double(k1);
	if (blocks == 0u) {
		blocks = 1u;
	}
	for (at = 0; at + 1u < blocks; at++) {
		for (i = 0; i < 16u; i++) {
			x[i] ^= data[16u * at + i];
		}
		ssl_aes_encrypt(x, x, &schedule);
	}
	memset(last, 0, sizeof(last));
	if (length && length % 16u == 0u) {
		memcpy(last, data + 16u * at, 16);
	} else {
		/* K2 = double(K1), and the last block padded with 0x80 and zeros. */
		memcpy(last, data + 16u * at, length - 16u * at);
		last[length - 16u * at] = 0x80u;
		cmac_double(k1);
	}
	for (i = 0; i < 16u; i++) {
		x[i] ^= (uint8_t)(last[i] ^ k1[i]);
	}
	ssl_aes_encrypt(x, out, &schedule);
	return 1;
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

#endif /* NCFG_TESTS_LIBCRYPTO_H */
