/*
 * mbedtls_config.h -- the part of Mbed TLS netcfgd's own station links (0348, 10.1090).
 *
 * WPA2-Personal's key exchange: HMAC-SHA1, PBKDF2 over it, and AES key unwrapping
 * (RFC 3394), the cryptography `ncfg_wpa_crypto_t` asks for. And WPA3-Personal's SAE
 * (10.1099, `sae_crypto.c`): the bignum and curve arithmetic of NIST P-256 alone,
 * SHA-256 with its HMAC, and HKDF. No TLS, no PSA layer, no entropy source of its own:
 * the random bytes are the kernel's.
 */
#ifndef NCFG_MBEDTLS_CONFIG_H
#define NCFG_MBEDTLS_CONFIG_H

#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_NIST_KW_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA1_C
#define MBEDTLS_PKCS5_C

/* SAE, group 19 only: REVmd's production groups start there, and the others would
 * each be a curve's tables more. NIST_OPTIM is the fast reduction for P-256. */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_SHA256_C
#define MBEDTLS_HKDF_C
/* AKM 8's MIC (10.1099). */
#define MBEDTLS_CMAC_C

/* The tables in the program's read-only data, and one of them, not four: about 6 KB
 * where it would be 16, at a little speed, which a key exchange does not need. */
#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_AES_FEWER_TABLES

#endif
