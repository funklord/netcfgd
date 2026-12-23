/*
 * MS-CHAPv2's cryptography (`ncfg/mschapv2.h`, RFC 2759) on Mbed TLS's SHA-1 and DES
 * and its 2.28 release's MD4. What is written here is RFC 2759's arrangement of
 * them, and the UTF-8 the password arrives in read into the UTF-16 it is hashed as.
 */
#include "ncfg/mschapv2.h"

#include "ncfg/log.h"

#include <mbedtls/constant_time.h>
#include <mbedtls/des.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha1.h>

#include "vendor/md4.h"

#include <string.h>

/*
 * PASSWORD, UTF-8, as UTF-16LE into OUT; the bytes written, through LENGTH_OUT.
 * Strict: an overlong form, a surrogate written in UTF-8, a code point past
 * U+10FFFF and a sequence cut short are each refused, since two spellings of
 * one password hashing differently is a password that works only sometimes.
 */
static int utf16le(const char *password, size_t length, uint8_t *out, size_t out_cap,
    size_t *length_out)
{
	const uint8_t *in = (const uint8_t *)password;
	size_t         at = 0;
	size_t         put = 0;

	while (at < length) {
		const uint8_t lead = in[at];
		uint32_t      code;
		size_t        more;
		uint8_t       low = 0x80u;
		uint8_t       high = 0xbfu;

		if (lead < 0x80u) {
			code = lead;
			more = 0;
		} else if (lead >= 0xc2u && lead <= 0xdfu) {
			code = lead & 0x1fu;
			more = 1;
		} else if (lead >= 0xe0u && lead <= 0xefu) {
			code = lead & 0x0fu;
			more = 2;
			if (lead == 0xe0u) {
				low = 0xa0u;  /* shorter than three bytes needs */
			} else if (lead == 0xedu) {
				high = 0x9fu; /* U+D800 to U+DFFF, the surrogates */
			}
		} else if (lead >= 0xf0u && lead <= 0xf4u) {
			code = lead & 0x07u;
			more = 3;
			if (lead == 0xf0u) {
				low = 0x90u;  /* shorter than four bytes needs */
			} else if (lead == 0xf4u) {
				high = 0x8fu; /* past U+10FFFF */
			}
		} else {
			ncfg_log_emitf("station", NCFG_LOG_WARNING, "MSCHAPv2: the password is not "
			    "UTF-8: byte %zu, 0x%02x, begins no character", at, (unsigned)lead);
			return 0;
		}
		if (more > length - at - 1u) {
			ncfg_log_emitf("station", NCFG_LOG_WARNING, "MSCHAPv2: the password is not "
			    "UTF-8: the character at byte %zu is cut short", at);
			return 0;
		}
		for (size_t i = 1; i <= more; i++) {
			const uint8_t next = in[at + i];

			if (next < low || next > high) {
				ncfg_log_emitf("station", NCFG_LOG_WARNING, "MSCHAPv2: the password is "
				    "not UTF-8: byte %zu, 0x%02x, does not continue the character at %zu",
				    at + i, (unsigned)next, at);
				return 0;
			}
			code = code << 6 | (next & 0x3fu);
			low = 0x80u;
			high = 0xbfu;
		}
		at += more + 1u;
		if (code >= 0x10000u) {
			const uint32_t over = code - 0x10000u;
			const uint32_t first = 0xd800u | over >> 10;
			const uint32_t second = 0xdc00u | (over & 0x3ffu);

			if (out_cap - put < 4u) {
				goto too_long;
			}
			out[put++] = (uint8_t)first;
			out[put++] = (uint8_t)(first >> 8);
			out[put++] = (uint8_t)second;
			out[put++] = (uint8_t)(second >> 8);
		} else {
			if (out_cap - put < 2u) {
				goto too_long;
			}
			out[put++] = (uint8_t)code;
			out[put++] = (uint8_t)(code >> 8);
		}
	}
	*length_out = put;
	return 1;
too_long:
	ncfg_log_emitf("station", NCFG_LOG_WARNING, "MSCHAPv2: the password is longer than "
	    "the %u UTF-16 code units MS-CHAPv2 hashes", NCFG_MSCHAPV2_PASSWORD_MAX);
	return 0;
}

int ncfg_mschapv2_password_hash(const char *password, size_t length,
    uint8_t hash[NCFG_MSCHAPV2_HASH_LEN])
{
	uint8_t unicode[NCFG_MSCHAPV2_PASSWORD_MAX * 2u];
	size_t  unicode_length = 0;
	int     ok;

	if (!password && length) {
		return 0;
	}
	ok = utf16le(password, length, unicode, sizeof(unicode), &unicode_length) &&
	    mbedtls_md4_ret(unicode, unicode_length, hash) == 0;
	mbedtls_platform_zeroize(unicode, sizeof(unicode));
	return ok;
}

int ncfg_mschapv2_challenge_hash(const uint8_t peer[NCFG_MSCHAPV2_CHALLENGE_LEN],
    const uint8_t authenticator[NCFG_MSCHAPV2_CHALLENGE_LEN], const char *username,
    size_t username_length, uint8_t out[8])
{
	mbedtls_sha1_context sha;
	uint8_t              digest[20];
	int                  ok;

	mbedtls_sha1_init(&sha);
	ok = mbedtls_sha1_starts(&sha) == 0 &&
	    mbedtls_sha1_update(&sha, peer, NCFG_MSCHAPV2_CHALLENGE_LEN) == 0 &&
	    mbedtls_sha1_update(&sha, authenticator, NCFG_MSCHAPV2_CHALLENGE_LEN) == 0 &&
	    mbedtls_sha1_update(&sha, (const unsigned char *)username, username_length) == 0 &&
	    mbedtls_sha1_finish(&sha, digest) == 0;
	mbedtls_sha1_free(&sha);
	if (ok) {
		memcpy(out, digest, 8u);
	} else {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "MSCHAPv2: SHA-1 failed for the challenge hash");
	}
	return ok;
}

void ncfg_mschapv2_des_key(const uint8_t in[7], uint8_t out[8])
{
	out[0] = in[0];
	for (unsigned i = 1; i < 7u; i++) {
		out[i] = (uint8_t)(in[i - 1u] << (8u - i) | in[i] >> i);
	}
	out[7] = (uint8_t)(in[6] << 1);
	mbedtls_des_key_set_parity(out);
}

/* DesEncrypt (8.6): CLEAR under the seven bytes of KEY. */
static int des_encrypt(const uint8_t clear[8], const uint8_t key[7], uint8_t cipher[8])
{
	mbedtls_des_context des;
	uint8_t             spread[MBEDTLS_DES_KEY_SIZE];
	int                 ok;

	ncfg_mschapv2_des_key(key, spread);
	mbedtls_des_init(&des);
	ok = mbedtls_des_setkey_enc(&des, spread) == 0 && mbedtls_des_crypt_ecb(&des, clear, cipher) == 0;
	mbedtls_des_free(&des);
	mbedtls_platform_zeroize(spread, sizeof(spread));
	if (!ok) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "MSCHAPv2: DES failed for the challenge response");
	}
	return ok;
}

int ncfg_mschapv2_nt_response(const uint8_t hash[NCFG_MSCHAPV2_HASH_LEN],
    const uint8_t authenticator[NCFG_MSCHAPV2_CHALLENGE_LEN],
    const uint8_t peer[NCFG_MSCHAPV2_CHALLENGE_LEN], const char *username,
    size_t username_length, uint8_t out[NCFG_MSCHAPV2_NT_RESPONSE_LEN])
{
	uint8_t challenge[8];
	uint8_t padded[21]; /* ChallengeResponse's ZPasswordHash: the hash, and five zeros */
	int     ok;

	if (!ncfg_mschapv2_challenge_hash(peer, authenticator, username, username_length, challenge)) {
		return 0;
	}
	memset(padded, 0, sizeof(padded));
	memcpy(padded, hash, NCFG_MSCHAPV2_HASH_LEN);
	ok = des_encrypt(challenge, padded, out) && des_encrypt(challenge, padded + 7, out + 8) &&
	    des_encrypt(challenge, padded + 14, out + 16);
	mbedtls_platform_zeroize(padded, sizeof(padded));
	return ok;
}

int ncfg_mschapv2_authenticator_response(const uint8_t hash[NCFG_MSCHAPV2_HASH_LEN],
    const uint8_t nt_response[NCFG_MSCHAPV2_NT_RESPONSE_LEN],
    const uint8_t peer[NCFG_MSCHAPV2_CHALLENGE_LEN],
    const uint8_t authenticator[NCFG_MSCHAPV2_CHALLENGE_LEN], const char *username,
    size_t username_length, uint8_t out[NCFG_MSCHAPV2_AUTHENTICATOR_LEN])
{
	static const char    magic1[] = "Magic server to client signing constant";
	static const char    magic2[] = "Pad to make it do more than one iteration";
	mbedtls_sha1_context sha;
	uint8_t              hash_hash[NCFG_MSCHAPV2_HASH_LEN];
	uint8_t              digest[20];
	uint8_t              challenge[8];
	int                  ok;

	if (mbedtls_md4_ret(hash, NCFG_MSCHAPV2_HASH_LEN, hash_hash) != 0) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "MSCHAPv2: MD4 failed for the authenticator response");
		return 0;
	}
	if (!ncfg_mschapv2_challenge_hash(peer, authenticator, username, username_length, challenge)) {
		mbedtls_platform_zeroize(hash_hash, sizeof(hash_hash));
		return 0;
	}
	/* The magic strings without their NULs: 39 and 41 bytes, as RFC 2759 8.7 spells them. */
	mbedtls_sha1_init(&sha);
	ok = mbedtls_sha1_starts(&sha) == 0 &&
	    mbedtls_sha1_update(&sha, hash_hash, sizeof(hash_hash)) == 0 &&
	    mbedtls_sha1_update(&sha, nt_response, NCFG_MSCHAPV2_NT_RESPONSE_LEN) == 0 &&
	    mbedtls_sha1_update(&sha, (const unsigned char *)magic1, sizeof(magic1) - 1u) == 0 &&
	    mbedtls_sha1_finish(&sha, digest) == 0 &&
	    mbedtls_sha1_starts(&sha) == 0 &&
	    mbedtls_sha1_update(&sha, digest, sizeof(digest)) == 0 &&
	    mbedtls_sha1_update(&sha, challenge, sizeof(challenge)) == 0 &&
	    mbedtls_sha1_update(&sha, (const unsigned char *)magic2, sizeof(magic2) - 1u) == 0 &&
	    mbedtls_sha1_finish(&sha, out) == 0;
	mbedtls_sha1_free(&sha);
	mbedtls_platform_zeroize(hash_hash, sizeof(hash_hash));
	mbedtls_platform_zeroize(digest, sizeof(digest));
	if (!ok) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "MSCHAPv2: SHA-1 failed for the authenticator response");
	}
	return ok;
}

static int hex_digit(uint8_t c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	return -1;
}

int ncfg_mschapv2_check_authenticator(const uint8_t expected[NCFG_MSCHAPV2_AUTHENTICATOR_LEN],
    const uint8_t *message, size_t length)
{
	uint8_t said[NCFG_MSCHAPV2_AUTHENTICATOR_LEN];

	/* RFC 2759 writes the hex in capitals; wpa_supplicant takes either, and so does this. */
	if (!message || length < 2u + 2u * NCFG_MSCHAPV2_AUTHENTICATOR_LEN || message[0] != 'S' ||
	    message[1] != '=') {
		return 0;
	}
	for (size_t i = 0; i < NCFG_MSCHAPV2_AUTHENTICATOR_LEN; i++) {
		const int high = hex_digit(message[2u + 2u * i]);
		const int low = hex_digit(message[3u + 2u * i]);

		if (high < 0 || low < 0) {
			return 0;
		}
		said[i] = (uint8_t)(high << 4 | low);
	}
	/* What follows is " M=<text>" or nothing; anything else is not RFC 2759's message. */
	if (length > 2u + 2u * NCFG_MSCHAPV2_AUTHENTICATOR_LEN &&
	    message[2u + 2u * NCFG_MSCHAPV2_AUTHENTICATOR_LEN] != ' ') {
		return 0;
	}
	return mbedtls_ct_memcmp(said, expected, NCFG_MSCHAPV2_AUTHENTICATOR_LEN) == 0;
}
