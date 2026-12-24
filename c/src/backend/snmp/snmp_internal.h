/*
 * snmp_internal.h -- what the SNMP engine's files share and nothing else sees.
 */
#ifndef NCFG_SNMP_INTERNAL_H
#define NCFG_SNMP_INTERNAL_H

#include "ncfg/snmp.h"

/* ber.c: the v3 message whose scoped PDU (or its ciphertext) is DATA, with
 * MAC_LENGTH zero octets for the digest; *AUTH_AT is where they are, from
 * *START. As ncfg_snmp_pdu_encode otherwise. */
size_t ncfg_snmp_v3_encode(int32_t msg_id, uint8_t flags, const uint8_t *engine_id,
    size_t engine_id_length, int32_t boots, int32_t time_now, const char *user,
    size_t mac_length, const uint8_t *priv_params, size_t priv_params_length,
    const uint8_t *data, size_t data_length, int data_encrypted, uint8_t *out, size_t out_size,
    size_t *start, size_t *auth_at);
/* ber.c: a scoped PDU with an empty context name. */
size_t ncfg_snmp_scoped_pdu_encode(const uint8_t *context_engine, size_t context_engine_length,
    const ncfg_snmp_pdu_t *pdu, uint8_t *out, size_t out_size, size_t *start);

/* snmp_crypto.c, the one file that sees Mbed TLS. Each 1, or 0. */

/* RFC 3414 A.2.2 (and RFC 7860 4 for SHA-2): the password repeated to a
 * megabyte and hashed. OUT holds the digest's length. */
int ncfg_snmp_crypto_password_hash(ncfg_snmp_auth_t auth, const uint8_t *password,
    size_t password_length, uint8_t *out);
/* The digest of the concatenation of three pieces, for localization. */
int ncfg_snmp_crypto_hash3(ncfg_snmp_auth_t auth, const uint8_t *a, size_t a_length,
    const uint8_t *b, size_t b_length, const uint8_t *c, size_t c_length, uint8_t *out);
/* HMAC under AUTH's hash, the full digest. */
int ncfg_snmp_crypto_hmac(ncfg_snmp_auth_t auth, const uint8_t *key, size_t key_length,
    const uint8_t *data, size_t length, uint8_t *out);
/* AES-128 in CFB with 128-bit feedback, either way. */
int ncfg_snmp_crypto_aes_cfb(int encrypt, const uint8_t key[16], const uint8_t iv[16],
    const uint8_t *in, size_t length, uint8_t *out);
/* The kernel's random bytes. */
int ncfg_snmp_crypto_random(uint8_t *out, size_t length);
/* Zeroes LENGTH bytes in a way the compiler keeps. */
void ncfg_snmp_crypto_forget(void *bytes, size_t length);

#endif
