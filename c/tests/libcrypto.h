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

#endif /* NCFG_TESTS_LIBCRYPTO_H */
