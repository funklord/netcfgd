/*
 * MS-CHAPv2's cryptography (RFC 2759), for PEAPv0's inner method (`ncfg/peap.h`,
 * decision 0348): the password's hash, the peer's answer to the server's challenge,
 * and the server's proof that it knows the password too.
 *
 * `mschapv2.c` is, with `crypto.c`, `sae_crypto.c` and `eap_tls.c`, a file that sees
 * Mbed TLS: SHA-1 and DES are the library's, and MD4, which Mbed TLS 3 no longer
 * carries, is its 2.28 release's own file, vendored under
 * `src/backend/station/vendor/`. Nothing cryptographic is written here.
 *
 * WHAT IS NOT HERE
 *   The master keys of RFC 3079. PEAPv0's MSK is the TLS tunnel's ("client EAP
 *   encryption", RFC 5216 2.3, as hostapd and wpa_supplicant derive it); MS-CHAPv2's
 *   keys would enter only through the Crypto-Binding TLV's compound keys, which this
 *   station does not send, and which hostapd's server asks for only optionally.
 */
#ifndef NCFG_MSCHAPV2_H
#define NCFG_MSCHAPV2_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_MSCHAPV2_CHALLENGE_LEN     16u
#define NCFG_MSCHAPV2_HASH_LEN          16u
#define NCFG_MSCHAPV2_NT_RESPONSE_LEN   24u
#define NCFG_MSCHAPV2_AUTHENTICATOR_LEN 20u
/* RFC 2759's "0-to-256-unicode-char Password", counted in UTF-16 code units. */
#define NCFG_MSCHAPV2_PASSWORD_MAX      256u

/* NtPasswordHash (RFC 2759 8.3): MD4 of the password as UTF-16LE. PASSWORD is UTF-8.
 * 1, or 0 where it is not valid UTF-8 or is longer than NCFG_MSCHAPV2_PASSWORD_MAX
 * code units. */
int ncfg_mschapv2_password_hash(const char *password, size_t length,
    uint8_t hash[NCFG_MSCHAPV2_HASH_LEN]);

/* ChallengeHash (8.2): the first 8 bytes of SHA-1 over the two challenges and the
 * user name, which is without any domain. 1, or 0 where the library failed. */
int ncfg_mschapv2_challenge_hash(const uint8_t peer[NCFG_MSCHAPV2_CHALLENGE_LEN],
    const uint8_t authenticator[NCFG_MSCHAPV2_CHALLENGE_LEN], const char *username,
    size_t username_length, uint8_t out[8]);

/* A DES key of seven bytes spread over eight with odd parity (8.6, 9.3). */
void ncfg_mschapv2_des_key(const uint8_t in[7], uint8_t out[8]);

/* GenerateNTResponse (8.1). 1, or 0 where the library failed. */
int ncfg_mschapv2_nt_response(const uint8_t hash[NCFG_MSCHAPV2_HASH_LEN],
    const uint8_t authenticator[NCFG_MSCHAPV2_CHALLENGE_LEN],
    const uint8_t peer[NCFG_MSCHAPV2_CHALLENGE_LEN], const char *username,
    size_t username_length, uint8_t out[NCFG_MSCHAPV2_NT_RESPONSE_LEN]);

/* GenerateAuthenticatorResponse (8.7), as its twenty bytes: the "S=" and the hex
 * are the message's, which ncfg_mschapv2_check_authenticator reads. 1, or 0. */
int ncfg_mschapv2_authenticator_response(const uint8_t hash[NCFG_MSCHAPV2_HASH_LEN],
    const uint8_t nt_response[NCFG_MSCHAPV2_NT_RESPONSE_LEN],
    const uint8_t peer[NCFG_MSCHAPV2_CHALLENGE_LEN],
    const uint8_t authenticator[NCFG_MSCHAPV2_CHALLENGE_LEN], const char *username,
    size_t username_length, uint8_t out[NCFG_MSCHAPV2_AUTHENTICATOR_LEN]);

/* The server's Success message (RFC 2759 5, "S=<40 hex> M=<text>") checked against
 * EXPECTED, the comparison in constant time. 1 where it carries exactly EXPECTED. */
int ncfg_mschapv2_check_authenticator(const uint8_t expected[NCFG_MSCHAPV2_AUTHENTICATOR_LEN],
    const uint8_t *message, size_t length);

#endif
