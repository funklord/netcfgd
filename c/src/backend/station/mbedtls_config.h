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

/* PEAP's inner MSCHAPv2 (`mschapv2.c`): DES, under the three keys of its challenge
 * response, and MD4 for its password hash -- MD4 not the library's in this release,
 * but its 2.28 release's file in `vendor/`, which this turns on. */
#define MBEDTLS_DES_C
#define MBEDTLS_MD4_C

/* EAP's TLS tunnel (10.1105): TLS 1.2 as a client, the suites RADIUS servers
 * offer -- ECDHE with RSA or ECDSA certificates, AES-GCM and AES-CBC, and the
 * RSA key exchange older ones still have -- X.509 to check the server, and the
 * PRF for the keys. TLS 1.3 waits: its EAP keys are another derivation
 * (RFC 9190), and PSA, which it needs. */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_ENCRYPT_THEN_MAC
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_RSA_ENABLED
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_BASE64_C
#define MBEDTLS_GCM_C
#define MBEDTLS_CIPHER_MODE_CBC
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE
/* A server's records arrive whole, up to TLS's 16 KB; ours are small. */
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096

/* SNMPv3's User-based Security Model (project.md 10.1116, `src/backend/snmp/`):
 * RFC 7860's SHA-224 beside the SHA-2 already here, and RFC 3826's AES in
 * CFB-128. */
#define MBEDTLS_SHA224_C
#define MBEDTLS_CIPHER_MODE_CFB

/* The tables in the program's read-only data, and one of them, not four: about 6 KB
 * where it would be 16, at a little speed, which a key exchange does not need. */
#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_AES_FEWER_TABLES

#endif
