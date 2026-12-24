/*
 * snmp_crypto.c -- USM's cryptography, from Mbed TLS (project.md 10.1116).
 *
 * 0348's condition carries over: no primitive is written here. SHA-1 and the
 * SHA-2 family (`md`), their HMAC, and AES in CFB-128 (`cipher`) are the
 * library's; what is ours is RFC 3414's use of them. Only this file of the
 * engine includes Mbed TLS.
 */
#include "snmp_internal.h"

#include "mbedtls/cipher.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#include <errno.h>
#include <string.h>
#include <sys/random.h>

static mbedtls_md_type_t md_type(ncfg_snmp_auth_t auth)
{
	switch (auth) {
	case NCFG_SNMP_AUTH_SHA1:
		return MBEDTLS_MD_SHA1;
	case NCFG_SNMP_AUTH_SHA224:
		return MBEDTLS_MD_SHA224;
	case NCFG_SNMP_AUTH_SHA256:
		return MBEDTLS_MD_SHA256;
	case NCFG_SNMP_AUTH_SHA384:
		return MBEDTLS_MD_SHA384;
	case NCFG_SNMP_AUTH_SHA512:
		return MBEDTLS_MD_SHA512;
	case NCFG_SNMP_AUTH_NONE:
	default:
		return MBEDTLS_MD_NONE;
	}
}

int ncfg_snmp_crypto_password_hash(ncfg_snmp_auth_t auth, const uint8_t *password,
    size_t password_length, uint8_t *out)
{
	const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md_type(auth));
	mbedtls_md_context_t     md;
	uint8_t                  block[64];
	size_t                   index = 0;
	size_t                   count;
	int                      ok;

	if (!info || !password_length) {
		return 0;
	}
	mbedtls_md_init(&md);
	ok = mbedtls_md_setup(&md, info, 0) == 0 && mbedtls_md_starts(&md) == 0;
	/* 1,048,576 octets of the password, repeated, in blocks of 64. */
	for (count = 0; ok && count < 1048576u; count += sizeof(block)) {
		size_t at;

		for (at = 0; at < sizeof(block); at++) {
			block[at] = password[index++ % password_length];
		}
		ok = mbedtls_md_update(&md, block, sizeof(block)) == 0;
	}
	ok = ok && mbedtls_md_finish(&md, out) == 0;
	mbedtls_md_free(&md);
	mbedtls_platform_zeroize(block, sizeof(block));
	return ok;
}

int ncfg_snmp_crypto_hash3(ncfg_snmp_auth_t auth, const uint8_t *a, size_t a_length,
    const uint8_t *b, size_t b_length, const uint8_t *c, size_t c_length, uint8_t *out)
{
	const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md_type(auth));
	mbedtls_md_context_t     md;
	int                      ok;

	if (!info) {
		return 0;
	}
	mbedtls_md_init(&md);
	ok = mbedtls_md_setup(&md, info, 0) == 0 && mbedtls_md_starts(&md) == 0 &&
	    mbedtls_md_update(&md, a, a_length) == 0 && mbedtls_md_update(&md, b, b_length) == 0 &&
	    mbedtls_md_update(&md, c, c_length) == 0 && mbedtls_md_finish(&md, out) == 0;
	mbedtls_md_free(&md);
	return ok;
}

int ncfg_snmp_crypto_hmac(ncfg_snmp_auth_t auth, const uint8_t *key, size_t key_length,
    const uint8_t *data, size_t length, uint8_t *out)
{
	const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md_type(auth));

	return info && mbedtls_md_hmac(info, key, key_length, data, length, out) == 0;
}

int ncfg_snmp_crypto_aes_cfb(int encrypt, const uint8_t key[16], const uint8_t iv[16],
    const uint8_t *in, size_t length, uint8_t *out)
{
	const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_CFB128);
	mbedtls_cipher_context_t     cipher;
	size_t                       written = 0;
	size_t                       last = 0;
	int                          ok;

	if (!info) {
		return 0;
	}
	mbedtls_cipher_init(&cipher);
	ok = mbedtls_cipher_setup(&cipher, info) == 0 &&
	    mbedtls_cipher_setkey(&cipher, key, 128, encrypt ? MBEDTLS_ENCRYPT : MBEDTLS_DECRYPT) == 0 &&
	    mbedtls_cipher_set_iv(&cipher, iv, 16u) == 0 && mbedtls_cipher_reset(&cipher) == 0 &&
	    mbedtls_cipher_update(&cipher, in, length, out, &written) == 0 &&
	    mbedtls_cipher_finish(&cipher, out + written, &last) == 0 && written + last == length;
	mbedtls_cipher_free(&cipher);
	return ok;
}

/* The kernel's, which blocks only before it has been seeded once after boot. */
int ncfg_snmp_crypto_random(uint8_t *out, size_t length)
{
	size_t had = 0;

	while (had < length) {
		const ssize_t got = getrandom(out + had, length - had, 0);

		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			return 0;
		}
		had += (size_t)got;
	}
	return 1;
}

void ncfg_snmp_crypto_forget(void *bytes, size_t length)
{
	mbedtls_platform_zeroize(bytes, length);
}
