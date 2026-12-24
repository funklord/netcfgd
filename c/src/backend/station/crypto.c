/*
 * crypto.c -- the cryptography of netcfgd's own station, from Mbed TLS (0348, 10.1090).
 *
 * 0348's first condition is that no primitive is written here, so each of the four
 * calls `ncfg_wpa_crypto_t` makes is one of Mbed TLS's: HMAC-SHA1 (`md`), PBKDF2 over
 * it (`pkcs5`), and RFC 3394's key unwrapping (`nist_kw`). Only this file includes it,
 * and the library's own context zeroes the key it held when it is freed.
 */
#include "ncfg/wpa.h"

#include "ncfg/log.h"

#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"
#include "mbedtls/md.h"
#include "mbedtls/nist_kw.h"
#include "mbedtls/pkcs5.h"

#include <errno.h>
#include <string.h>
#include <sys/random.h>

static int hmac_sha1(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
    size_t length, uint8_t out[20])
{
	const mbedtls_md_info_t *sha1 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);

	(void)context;
	return sha1 && mbedtls_md_hmac(sha1, key, key_length, data, length, out) == 0;
}

/* AKM 8's two (10.1099). */
static int hmac_sha256(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
    size_t length, uint8_t out[32])
{
	const mbedtls_md_info_t *sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

	(void)context;
	return sha256 && mbedtls_md_hmac(sha256, key, key_length, data, length, out) == 0;
}

/* Fast transition's names (10.1112). */
static int sha256(void *context, const uint8_t *data, size_t length, uint8_t out[32])
{
	const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

	(void)context;
	return info && mbedtls_md(info, data, length, out) == 0;
}

static int aes_cmac(void *context, const uint8_t key[16], const uint8_t *data, size_t length,
    uint8_t out[16])
{
	const mbedtls_cipher_info_t *aes = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);

	(void)context;
	return aes && mbedtls_cipher_cmac(aes, key, 128u, data, length, out) == 0;
}

static int key_unwrap(void *context, const uint8_t key[16], const uint8_t *wrapped, size_t length,
    uint8_t *out)
{
	mbedtls_nist_kw_context kw;
	size_t                  written = 0;
	int                     ok;

	(void)context;
	if (length < 24u || length % 8u != 0u) {
		return 0;
	}
	mbedtls_nist_kw_init(&kw);
	/* Unwrapping is the cipher's decryption, so the key is set for that (0). */
	ok = mbedtls_nist_kw_setkey(&kw, MBEDTLS_CIPHER_ID_AES, key, 128u, 0) == 0 &&
	    mbedtls_nist_kw_unwrap(&kw, MBEDTLS_KW_MODE_KW, wrapped, length, out, &written,
	        length - 8u) == 0 &&
	    written == length - 8u;
	mbedtls_nist_kw_free(&kw);
	return ok;
}

static int pbkdf2_sha1(void *context, const char *passphrase, size_t passphrase_length,
    const uint8_t *ssid, size_t ssid_length, uint8_t out[NCFG_WPA_PMK_LEN])
{
	(void)context;
	return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, (const unsigned char *)passphrase,
	           passphrase_length, ssid, ssid_length, 4096u, NCFG_WPA_PMK_LEN, out) == 0;
}

/* The kernel's, which blocks only before it has been seeded once after boot. */
static int random_bytes(void *context, uint8_t *out, size_t length)
{
	size_t had = 0;

	(void)context;
	while (had < length) {
		const ssize_t got = getrandom(out + had, length - had, 0);

		if (got < 0 && errno == EINTR) {
			continue;
		}
		if (got <= 0) {
			ncfg_log_emitf("station", NCFG_LOG_ERROR, "no random bytes from the kernel for a "
			    "nonce: %s", got < 0 ? strerror(errno) : "it gave none");
			return 0;
		}
		had += (size_t)got;
	}
	return 1;
}

static const ncfg_wpa_crypto_t mbedtls_crypto = { hmac_sha1, key_unwrap, pbkdf2_sha1,
	random_bytes, NULL, hmac_sha256, aes_cmac, sha256 };

const ncfg_wpa_crypto_t *ncfg_wpa_crypto(void)
{
	return &mbedtls_crypto;
}
