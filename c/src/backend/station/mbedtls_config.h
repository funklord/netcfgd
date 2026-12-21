/*
 * mbedtls_config.h -- the part of Mbed TLS netcfgd's own station links (0348, 10.1090).
 *
 * WPA2-Personal's key exchange and nothing else: HMAC-SHA1, PBKDF2 over it, and AES
 * key unwrapping (RFC 3394), the cryptography `ncfg_wpa_crypto_t` asks for. No TLS, no
 * PSA layer, no entropy source of its own: the random bytes are the kernel's.
 */
#ifndef NCFG_MBEDTLS_CONFIG_H
#define NCFG_MBEDTLS_CONFIG_H

#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_NIST_KW_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA1_C
#define MBEDTLS_PKCS5_C

/* The tables in the program's read-only data, and one of them, not four: about 6 KB
 * where it would be 16, at a little speed, which a key exchange does not need. */
#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_AES_FEWER_TABLES

#endif
