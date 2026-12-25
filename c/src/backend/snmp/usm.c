/*
 * usm.c -- the User-based Security Model (RFC 3414, 3826, 7860).
 *
 * WHAT IS CHECKED, IN ORDER
 *   A message is authenticated before anything in its scoped PDU is read: the
 *   digest is computed over the datagram as it arrived with its own digest
 *   zeroed, and compared with what it carried in constant time. Only then is
 *   it decrypted (RFC 3414 3.2 steps 7 and 8), and only then is the PDU read.
 *   Which security a message has is its flags', checked by the caller against
 *   what it asked for.
 *
 * THE IV
 *   RFC 3826 3.1.2.1: the authoritative engine's boots and time, four octets
 *   each, then the 64-bit salt that goes out as msgPrivacyParameters. Ours is a
 *   counter from a random start, so no two messages of one session share an IV
 *   while its boots and time stand still.
 */
#include "snmp_internal.h"
#include "usm_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

int ncfg_snmp_auth_parse(const char *name, ncfg_snmp_auth_t *out, char *err, size_t err_size)
{
	static const struct {
		const char      *name;
		ncfg_snmp_auth_t auth;
	} names[] = {
		{ "SHA", NCFG_SNMP_AUTH_SHA1 },       { "SHA-1", NCFG_SNMP_AUTH_SHA1 },
		{ "SHA1", NCFG_SNMP_AUTH_SHA1 },      { "SHA-224", NCFG_SNMP_AUTH_SHA224 },
		{ "SHA224", NCFG_SNMP_AUTH_SHA224 },  { "SHA-256", NCFG_SNMP_AUTH_SHA256 },
		{ "SHA256", NCFG_SNMP_AUTH_SHA256 },  { "SHA-384", NCFG_SNMP_AUTH_SHA384 },
		{ "SHA384", NCFG_SNMP_AUTH_SHA384 },  { "SHA-512", NCFG_SNMP_AUTH_SHA512 },
		{ "SHA512", NCFG_SNMP_AUTH_SHA512 },
	};
	size_t at;

	if (name && strcasecmp(name, "MD5") == 0) {
		ncfg_error_set(err, err_size,
		    "SNMP authentication `MD5` is refused: HMAC-MD5-96 rests on a hash broken for "
		    "collisions since 2004; use SHA-256, or SHA where the switch has nothing newer");
		return 0;
	}
	for (at = 0; name && at < sizeof(names) / sizeof(names[0]); at++) {
		if (strcasecmp(name, names[at].name) == 0) {
			*out = names[at].auth;
			return 1;
		}
	}
	ncfg_error_set(err, err_size,
	    "SNMP authentication `%s` is not one of SHA, SHA-224, SHA-256, SHA-384 or SHA-512",
	    name ? name : "");
	return 0;
}

int ncfg_snmp_priv_parse(const char *name, ncfg_snmp_priv_t *out, char *err, size_t err_size)
{
	if (name && (strcasecmp(name, "AES") == 0 || strcasecmp(name, "AES-128") == 0 ||
	                strcasecmp(name, "AES128") == 0)) {
		*out = NCFG_SNMP_PRIV_AES128;
		return 1;
	}
	if (name && (strcasecmp(name, "DES") == 0 || strcasecmp(name, "3DES") == 0)) {
		ncfg_error_set(err, err_size,
		    "SNMP privacy `%s` is refused: DES's 56-bit key is searched in a day; use AES",
		    name);
		return 0;
	}
	if (name && (strncasecmp(name, "AES-192", 7) == 0 || strncasecmp(name, "AES-256", 7) == 0 ||
	                strncasecmp(name, "AES192", 6) == 0 || strncasecmp(name, "AES256", 6) == 0)) {
		ncfg_error_set(err, err_size,
		    "SNMP privacy `%s` is a draft's, whose key extension agents do not agree on; use AES "
		    "(AES-128, RFC 3826)", name);
		return 0;
	}
	ncfg_error_set(err, err_size, "SNMP privacy `%s` is not AES", name ? name : "");
	return 0;
}

const char *ncfg_snmp_auth_name(ncfg_snmp_auth_t auth)
{
	switch (auth) {
	case NCFG_SNMP_AUTH_SHA1:
		return "SHA";
	case NCFG_SNMP_AUTH_SHA224:
		return "SHA-224";
	case NCFG_SNMP_AUTH_SHA256:
		return "SHA-256";
	case NCFG_SNMP_AUTH_SHA384:
		return "SHA-384";
	case NCFG_SNMP_AUTH_SHA512:
		return "SHA-512";
	case NCFG_SNMP_AUTH_NONE:
	default:
		return "none";
	}
}

size_t ncfg_snmp_auth_digest_length(ncfg_snmp_auth_t auth)
{
	switch (auth) {
	case NCFG_SNMP_AUTH_SHA1:
		return 20u;
	case NCFG_SNMP_AUTH_SHA224:
		return 28u;
	case NCFG_SNMP_AUTH_SHA256:
		return 32u;
	case NCFG_SNMP_AUTH_SHA384:
		return 48u;
	case NCFG_SNMP_AUTH_SHA512:
		return 64u;
	case NCFG_SNMP_AUTH_NONE:
	default:
		return 0u;
	}
}

/* RFC 3414 6.3.1 (12 octets) and RFC 7860 4.1's table. */
size_t ncfg_snmp_auth_mac_length(ncfg_snmp_auth_t auth)
{
	switch (auth) {
	case NCFG_SNMP_AUTH_SHA1:
		return 12u;
	case NCFG_SNMP_AUTH_SHA224:
		return 16u;
	case NCFG_SNMP_AUTH_SHA256:
		return 24u;
	case NCFG_SNMP_AUTH_SHA384:
		return 32u;
	case NCFG_SNMP_AUTH_SHA512:
		return 48u;
	case NCFG_SNMP_AUTH_NONE:
	default:
		return 0u;
	}
}

int ncfg_snmp_localize_key(ncfg_snmp_auth_t auth, const uint8_t *password, size_t password_length,
    const uint8_t *engine_id, size_t engine_id_length, uint8_t *out, char *err, size_t err_size)
{
	uint8_t      ku[NCFG_SNMP_DIGEST_MAX];
	const size_t length = ncfg_snmp_auth_digest_length(auth);
	int          ok;

	if (!length) {
		ncfg_error_set(err, err_size, "no authentication protocol to make a key with");
		return 0;
	}
	if (password_length < 8u) {
		ncfg_error_set(err, err_size,
		    "an SNMPv3 password of %zu bytes: RFC 3414 11.2 asks for at least 8, and agents "
		    "refuse shorter", password_length);
		return 0;
	}
	if (engine_id_length == 0u || engine_id_length > NCFG_SNMP_ENGINE_ID_MAX) {
		ncfg_error_set(err, err_size, "an engine ID of %zu bytes to localize a key to",
		    engine_id_length);
		return 0;
	}
	ok = ncfg_snmp_crypto_password_hash(auth, password, password_length, ku) &&
	    ncfg_snmp_crypto_hash3(auth, ku, length, engine_id, engine_id_length, ku, length, out);
	ncfg_snmp_crypto_forget(ku, sizeof(ku));
	if (!ok) {
		ncfg_error_set(err, err_size, "the %s key could not be derived", ncfg_snmp_auth_name(auth));
	}
	return ok;
}

/* Constant in the contents: every octet is looked at whatever the first one
 * that differs. */
static int same(const uint8_t *a, const uint8_t *b, size_t length)
{
	uint8_t diff = 0;
	size_t  at;

	for (at = 0; at < length; at++) {
		diff |= (uint8_t)(a[at] ^ b[at]);
	}
	return diff == 0u;
}

static void iv_of(const ncfg_snmp_usm_t *usm, int32_t boots, int32_t time_now, const uint8_t salt[8],
    uint8_t iv[16])
{
	(void)usm;
	iv[0] = (uint8_t)((uint32_t)boots >> 24);
	iv[1] = (uint8_t)((uint32_t)boots >> 16);
	iv[2] = (uint8_t)((uint32_t)boots >> 8);
	iv[3] = (uint8_t)boots;
	iv[4] = (uint8_t)((uint32_t)time_now >> 24);
	iv[5] = (uint8_t)((uint32_t)time_now >> 16);
	iv[6] = (uint8_t)((uint32_t)time_now >> 8);
	iv[7] = (uint8_t)time_now;
	memcpy(iv + 8, salt, 8u);
}

size_t ncfg_snmp_usm_wrap(ncfg_snmp_usm_t *usm, int32_t msg_id, uint8_t flags, int32_t boots,
    int32_t time_now, const ncfg_snmp_pdu_t *pdu, uint8_t *scratch, size_t scratch_size,
    uint8_t *out, size_t out_size, size_t *start, char *err, size_t err_size)
{
	size_t         scoped_start;
	size_t         scoped_length;
	const uint8_t *data;
	size_t         data_length;
	uint8_t        salt[8] = { 0 };
	size_t         auth_at = 0;
	size_t         length;
	const size_t   mac_length = (flags & NCFG_SNMP_FLAG_AUTH) ? ncfg_snmp_auth_mac_length(usm->auth) : 0u;

	/* The scoped PDU in the first half of SCRATCH, its ciphertext in the
	 * second: Mbed TLS's CFB does not encrypt in place. */
	const size_t half = scratch_size / 2u;

	scoped_length = ncfg_snmp_scoped_pdu_encode(usm->engine_id, usm->engine_id_length, pdu, scratch,
	    half, &scoped_start);
	if (!scoped_length) {
		ncfg_error_set(err, err_size, "the request does not fit in %u bytes", NCFG_SNMP_MESSAGE_MAX);
		return 0u;
	}
	data = scratch + scoped_start;
	data_length = scoped_length;
	if (flags & NCFG_SNMP_FLAG_PRIV) {
		uint8_t iv[16];
		size_t  at;

		usm->salt++;
		for (at = 0; at < 8u; at++) {
			salt[at] = (uint8_t)(usm->salt >> (56u - 8u * at));
		}
		iv_of(usm, boots, time_now, salt, iv);
		if (!ncfg_snmp_crypto_aes_cfb(1, usm->priv_key, iv, scratch + scoped_start, scoped_length,
		        scratch + half)) {
			ncfg_error_set(err, err_size, "AES-CFB refused to encrypt the request");
			return 0u;
		}
		data = scratch + half;
	}
	length = ncfg_snmp_v3_encode(msg_id, flags, usm->engine_id, usm->engine_id_length, boots,
	    time_now, usm->user, mac_length, salt, (flags & NCFG_SNMP_FLAG_PRIV) ? 8u : 0u, data,
	    data_length, (flags & NCFG_SNMP_FLAG_PRIV) != 0, out, out_size, start, &auth_at);
	if (!length) {
		ncfg_error_set(err, err_size, "the request does not fit in %u bytes", NCFG_SNMP_MESSAGE_MAX);
		return 0u;
	}
	if (mac_length) {
		uint8_t digest[NCFG_SNMP_DIGEST_MAX];

		if (!ncfg_snmp_crypto_hmac(usm->auth, usm->auth_key, ncfg_snmp_auth_digest_length(usm->auth),
		        out + *start, length, digest)) {
			ncfg_error_set(err, err_size, "HMAC-%s refused to sign the request",
			    ncfg_snmp_auth_name(usm->auth));
			return 0u;
		}
		memcpy(out + *start + auth_at, digest, mac_length);
	}
	return length;
}

int ncfg_snmp_usm_unwrap(ncfg_snmp_usm_t *usm, uint8_t *datagram, size_t length,
    const ncfg_snmp_message_t *message, uint8_t *scratch, size_t scratch_size,
    ncfg_snmp_pdu_t *pdu, char *err, size_t err_size)
{
	const uint8_t *scoped = message->data;
	size_t         scoped_length = message->data_length;
	const uint8_t *context;
	size_t         context_length;

	if (message->msg_flags & NCFG_SNMP_FLAG_AUTH) {
		uint8_t      carried[NCFG_SNMP_DIGEST_MAX];
		uint8_t      digest[NCFG_SNMP_DIGEST_MAX];
		const size_t mac_length = ncfg_snmp_auth_mac_length(usm->auth);
		uint8_t     *at;
		int          ok;

		if (usm->auth == NCFG_SNMP_AUTH_NONE || message->auth_params_length != mac_length) {
			ncfg_error_set(err, err_size,
			    "an authenticated message whose digest is %zu bytes, where %s's is %zu",
			    message->auth_params_length, ncfg_snmp_auth_name(usm->auth), mac_length);
			return 0;
		}
		/* The digest's own octets, zeroed in the datagram for the computation
		 * (RFC 3414 6.3.2 step 3). */
		at = datagram + (size_t)(message->auth_params - datagram);
		if (at < datagram || at + mac_length > datagram + length) {
			ncfg_error_set(err, err_size, "a digest outside the message");
			return 0;
		}
		memcpy(carried, at, mac_length);
		memset(at, 0, mac_length);
		ok = ncfg_snmp_crypto_hmac(usm->auth, usm->auth_key, ncfg_snmp_auth_digest_length(usm->auth),
		    datagram, length, digest);
		memcpy(at, carried, mac_length);
		if (!ok || !same(carried, digest, mac_length)) {
			ncfg_error_set(err, err_size,
			    "a message whose %s digest is wrong: not from the agent, or its key is not ours",
			    ncfg_snmp_auth_name(usm->auth));
			return 0;
		}
	}
	if (message->msg_flags & NCFG_SNMP_FLAG_PRIV) {
		uint8_t iv[16];

		if (!message->data_encrypted || message->priv_params_length != 8u ||
		    usm->priv == NCFG_SNMP_PRIV_NONE) {
			ncfg_error_set(err, err_size,
			    "an encrypted message without AES's eight octets of salt, or not encrypted");
			return 0;
		}
		if (message->data_length > scratch_size) {
			ncfg_error_set(err, err_size, "an encrypted scoped PDU of %zu bytes",
			    message->data_length);
			return 0;
		}
		iv_of(usm, message->engine_boots, message->engine_time, message->priv_params, iv);
		if (!ncfg_snmp_crypto_aes_cfb(0, usm->priv_key, iv, message->data, message->data_length,
		        scratch)) {
			ncfg_error_set(err, err_size, "AES-CFB refused to decrypt the response");
			return 0;
		}
		scoped = scratch;
		scoped_length = message->data_length;
	} else if (message->data_encrypted) {
		ncfg_error_set(err, err_size, "ciphertext in a message whose flags say it is in clear");
		return 0;
	}
	if (!ncfg_snmp_scoped_pdu_decode(scoped, scoped_length, &context, &context_length, pdu, err,
	        err_size)) {
		return 0;
	}
	return 1;
}

int ncfg_snmp_usm_timely(ncfg_snmp_engine_clock_t *clock, int32_t boots, int32_t time_said,
    int *updated, const char **why)
{
	*updated = 0;
	*why = NULL;
	if (boots < 0 || time_said < 0) {
		/* Both are 0..2147483647 (RFC 3414 2.2.2); a negative one is no clock. */
		*why = "a negative boots or time";
		return 0;
	}
	/* Step 7b 1: a later boots, or the same and a later time, is learned. */
	if (boots > clock->boots || (boots == clock->boots && time_said > clock->latest)) {
		clock->boots = boots;
		clock->latest = time_said;
		clock->time_now = time_said;
		*updated = 1;
	}
	/* Step 7b 2: then whether it is in the window. */
	if (clock->boots == INT32_MAX) {
		*why = "the agent's boots is at its ceiling, 2147483647, and its clock is latched";
		return 0;
	}
	if (boots < clock->boots) {
		*why = "its boots is lower than the agent's";
		return 0;
	}
	if ((int64_t)time_said < (int64_t)clock->time_now - 150) {
		*why = "its time is more than 150 s behind the agent's";
		return 0;
	}
	return 1;
}
