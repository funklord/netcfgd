/*
 * PEAPv0's inner EAP-MSCHAPv2 (`ncfg/peap.h`): the packets, compressed as PEAPv0
 * has them, and the state that decides what is believed. The cryptography is
 * `mschapv2.c`'s; this file sees no cryptographic library.
 */
#include "ncfg/peap.h"

#include "ncfg/log.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>

#define MSCHAPV2_CHALLENGE 1u
#define MSCHAPV2_RESPONSE  2u
#define MSCHAPV2_SUCCESS   3u
#define MSCHAPV2_FAILURE   4u
/* A Response's Value-Size: peer challenge, eight reserved, NT-Response, flags. */
#define MSCHAPV2_VALUE_LEN (NCFG_MSCHAPV2_CHALLENGE_LEN + 8u + NCFG_MSCHAPV2_NT_RESPONSE_LEN + 1u)

#define TLV_MANDATORY      0x80u
#define TLV_RESULT         3u
#define TLV_CRYPTO_BINDING 12u
#define TLV_SUCCESS        1u
#define TLV_FAILURE        2u

static ncfg_eap_tunnel_step_t fail(ncfg_peap_inner_t *inner, const char *format, ...)
{
	va_list args;

	va_start(args, format);
	(void)vsnprintf(inner->why, sizeof(inner->why), format, args);
	va_end(args);
	ncfg_log_emitf("station", NCFG_LOG_WARNING, "PEAP: %s", inner->why);
	inner->state = NCFG_PEAP_INNER_FAILED;
	return NCFG_EAP_TUNNEL_FAILED;
}

/* The kernel's, which blocks only before it has been seeded once after boot. */
static int kernel_random(void *context, uint8_t *out, size_t length)
{
	size_t had = 0;

	(void)context;
	while (had < length) {
		const ssize_t got = getrandom(out + had, length - had, 0);

		if (got < 0 && errno == EINTR) {
			continue;
		}
		if (got <= 0) {
			ncfg_log_emitf("station", NCFG_LOG_ERROR, "PEAP: no random bytes from the kernel "
			    "for MSCHAPv2's peer challenge: %s", got < 0 ? strerror(errno) : "it gave none");
			return 0;
		}
		had += (size_t)got;
	}
	return 1;
}

/* The name MSCHAPv2 hashes: the identity without a "DOMAIN\" before it (RFC 2759 4,
 * which sends the name whole and hashes the user's part), as wpa_supplicant does. */
static const char *username(const ncfg_peap_inner_t *inner, size_t *length)
{
	const char *slash = memchr(inner->identity, '\\', inner->identity_length);

	if (!slash) {
		*length = inner->identity_length;
		return inner->identity;
	}
	*length = inner->identity_length - (size_t)(slash + 1 - inner->identity);
	return slash + 1;
}

int ncfg_peap_inner_init(ncfg_peap_inner_t *inner, const char *identity, const char *password,
    size_t password_length)
{
	const size_t length = identity ? strlen(identity) : 0u;

	if (!inner) {
		return 0;
	}
	memset(inner, 0, sizeof(*inner));
	inner->random = kernel_random;
	if (length == 0u || length > NCFG_EAP_IDENTITY_MAX) {
		(void)fail(inner, "the inner identity is %s", length ? "longer than EAP carries" : "empty");
		return 0;
	}
	if (!ncfg_mschapv2_password_hash(password, password_length, inner->password_hash)) {
		(void)fail(inner, "the password is not UTF-8 of at most %u characters, which MSCHAPv2 "
		    "needs", NCFG_MSCHAPV2_PASSWORD_MAX);
		return 0;
	}
	memcpy(inner->identity, identity, length);
	inner->identity_length = length;
	return 1;
}

void ncfg_peap_inner_clear(ncfg_peap_inner_t *inner)
{
	if (inner) {
		explicit_bzero(inner, sizeof(*inner));
	}
}

/* An Extensions Response of STATUS for request ID, header and all. */
static size_t result_tlv(uint8_t id, unsigned status, uint8_t *out, size_t out_cap)
{
	static const size_t length = 4u + 1u + 6u;

	if (out_cap < length) {
		return 0;
	}
	out[0] = NCFG_EAP_CODE_RESPONSE;
	out[1] = id;
	out[2] = 0;
	out[3] = (uint8_t)length;
	out[4] = NCFG_EAP_TYPE_EXTENSIONS;
	out[5] = TLV_MANDATORY;
	out[6] = TLV_RESULT;
	out[7] = 0;
	out[8] = 2;
	out[9] = 0;
	out[10] = (uint8_t)status;
	return length;
}

static ncfg_eap_tunnel_step_t extensions(ncfg_peap_inner_t *inner, uint8_t id, const uint8_t *data,
    size_t length, uint8_t *out, size_t out_cap, size_t *out_length)
{
	int      have_result = 0;
	unsigned status = 0;

	while (length >= 4u) {
		const int      mandatory = (data[0] & TLV_MANDATORY) != 0;
		const unsigned type = (unsigned)(data[0] & 0x3fu) << 8 | data[1];
		const size_t   size = (size_t)data[2] << 8 | data[3];

		data += 4;
		length -= 4u;
		if (size > length) {
			return fail(inner, "a TLV of type %u claims %zu bytes where %zu are left", type, size,
			    length);
		}
		if (type == TLV_RESULT) {
			if (size < 2u) {
				return fail(inner, "the Result TLV is %zu bytes, too short for a status", size);
			}
			have_result = 1;
			status = (unsigned)data[0] << 8 | data[1];
		} else if (type == TLV_CRYPTO_BINDING) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "PEAP: the server offers crypto binding; "
			    "answered without it, the MSK staying the tunnel's");
		} else if (mandatory) {
			*out_length = result_tlv(id, TLV_FAILURE, out, out_cap);
			return fail(inner, "the server sent a mandatory TLV of type %u, which this station "
			    "does not know", type);
		} else {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "PEAP: a TLV of type %u, not mandatory, "
			    "passed over", type);
		}
		data += size;
		length -= size;
	}
	if (length) {
		return fail(inner, "%zu bytes after the last TLV, too few for another", length);
	}
	if (!have_result) {
		return fail(inner, "the Extensions request carries no Result TLV");
	}
	if (status != TLV_SUCCESS) {
		*out_length = result_tlv(id, TLV_FAILURE, out, out_cap);
		return fail(inner, "the server's Result is %s", status == TLV_FAILURE ? "Failure" :
		    "neither Success nor Failure");
	}
	if (inner->state != NCFG_PEAP_INNER_AUTHENTICATED) {
		*out_length = result_tlv(id, TLV_FAILURE, out, out_cap);
		return fail(inner, "the server's Result is Success, but it never proved it knows the "
		    "password: answered with Failure");
	}
	*out_length = result_tlv(id, TLV_SUCCESS, out, out_cap);
	if (!*out_length) {
		return fail(inner, "no room for the Result TLV in %zu bytes", out_cap);
	}
	inner->state = NCFG_PEAP_INNER_DONE;
	ncfg_log_emitf("station", NCFG_LOG_INFO, "PEAP: the server's Result is Success, and so is ours");
	return NCFG_EAP_TUNNEL_DONE;
}

static ncfg_eap_tunnel_step_t challenge(ncfg_peap_inner_t *inner, uint8_t ms_id, const uint8_t *data,
    size_t length, uint8_t *out, size_t out_cap, size_t *out_length)
{
	uint8_t      peer[NCFG_MSCHAPV2_CHALLENGE_LEN];
	uint8_t      nt_response[NCFG_MSCHAPV2_NT_RESPONSE_LEN];
	size_t       name_length;
	const char  *name = username(inner, &name_length);
	const size_t ms_length = 4u + 1u + MSCHAPV2_VALUE_LEN + inner->identity_length;
	int          ok;

	if (inner->state != NCFG_PEAP_INNER_BEGUN) {
		return fail(inner, "a second MSCHAPv2 challenge, after the first was answered");
	}
	/* Value-Size, then the challenge; the server's name after it is not used. */
	if (length < 1u || data[0] != NCFG_MSCHAPV2_CHALLENGE_LEN ||
	    length - 1u < NCFG_MSCHAPV2_CHALLENGE_LEN) {
		return fail(inner, "the MSCHAPv2 challenge is not sixteen bytes (Value-Size %u, %zu "
		    "bytes)", length ? (unsigned)data[0] : 0u, length ? length - 1u : 0u);
	}
	if (out_cap < 1u + ms_length) {
		return fail(inner, "no room for the MSCHAPv2 response in %zu bytes", out_cap);
	}
	if (!inner->random(inner->random_context, peer, sizeof(peer))) {
		return fail(inner, "no peer challenge, for want of random bytes");
	}
	ok = ncfg_mschapv2_nt_response(inner->password_hash, data + 1, peer, name, name_length,
	    nt_response) && ncfg_mschapv2_authenticator_response(inner->password_hash, nt_response, peer,
	    data + 1, name, name_length, inner->expected);
	if (ok) {
		out[0] = NCFG_EAP_TYPE_MSCHAPV2;
		out[1] = MSCHAPV2_RESPONSE;
		out[2] = ms_id;
		out[3] = (uint8_t)(ms_length >> 8);
		out[4] = (uint8_t)ms_length;
		out[5] = MSCHAPV2_VALUE_LEN;
		memcpy(out + 6, peer, sizeof(peer));
		memset(out + 6 + sizeof(peer), 0, 8u);
		memcpy(out + 6 + sizeof(peer) + 8, nt_response, sizeof(nt_response));
		out[6 + sizeof(peer) + 8 + sizeof(nt_response)] = 0; /* flags, reserved */
		memcpy(out + 6 + MSCHAPV2_VALUE_LEN, inner->identity, inner->identity_length);
		*out_length = 1u + ms_length;
	}
	explicit_bzero(peer, sizeof(peer));
	explicit_bzero(nt_response, sizeof(nt_response));
	if (!ok) {
		return fail(inner, "the MSCHAPv2 response could not be computed");
	}
	inner->state = NCFG_PEAP_INNER_CHALLENGED;
	ncfg_log_emitf("station", NCFG_LOG_INFO, "PEAP: MSCHAPv2 challenge %u answered", (unsigned)ms_id);
	return NCFG_EAP_TUNNEL_MORE;
}

/* TEXT, LENGTH bytes of the server's, as something a log line can carry. */
static void printable(const uint8_t *text, size_t length, char *out, size_t out_size)
{
	size_t put = 0;

	for (size_t i = 0; i < length && put + 1u < out_size; i++) {
		out[put++] = text[i] >= 0x20u && text[i] < 0x7fu ? (char)text[i] : '?';
	}
	out[put] = '\0';
}

static ncfg_eap_tunnel_step_t mschapv2(ncfg_peap_inner_t *inner, const uint8_t *data, size_t length,
    uint8_t *out, size_t out_cap, size_t *out_length)
{
	size_t said;

	/* OpCode, MS-CHAPv2-ID and MS-Length (RFC 2759 4, via draft-kamath-pppext-eap-mschapv2). */
	if (length < 4u) {
		return fail(inner, "an MSCHAPv2 request of %zu bytes, shorter than its header", length);
	}
	said = (size_t)data[2] << 8 | data[3];
	if (said != length) {
		/* wpa_supplicant's eap_workaround, on by default, passes it over the same way:
		 * servers have got it wrong, and what is read is bounded by what arrived. */
		ncfg_log_emitf("station", NCFG_LOG_INFO, "PEAP: MSCHAPv2's MS-Length says %zu where "
		    "%zu arrived; read as arrived", said, length);
	}
	switch (data[0]) {
	case MSCHAPV2_CHALLENGE:
		return challenge(inner, data[1], data + 4, length - 4u, out, out_cap, out_length);
	case MSCHAPV2_SUCCESS:
		if (inner->state != NCFG_PEAP_INNER_CHALLENGED) {
			return fail(inner, "MSCHAPv2 Success where no challenge was answered");
		}
		if (!ncfg_mschapv2_check_authenticator(inner->expected, data + 4, length - 4u)) {
			return fail(inner, "the server's MSCHAPv2 Success does not carry the authenticator "
			    "response: it does not know the password");
		}
		if (out_cap < 2u) {
			return fail(inner, "no room for the MSCHAPv2 success response in %zu bytes", out_cap);
		}
		/* Only the OpCode, as wpa_supplicant and RFC 2759's EAP form have it. */
		out[0] = NCFG_EAP_TYPE_MSCHAPV2;
		out[1] = MSCHAPV2_SUCCESS;
		*out_length = 2u;
		inner->state = NCFG_PEAP_INNER_AUTHENTICATED;
		ncfg_log_emitf("station", NCFG_LOG_INFO, "PEAP: the server proved it knows the password");
		return NCFG_EAP_TUNNEL_MORE;
	case MSCHAPV2_FAILURE: {
		char text[120];

		printable(data + 4, length - 4u, text, sizeof(text));
		return fail(inner, "the server refused the password (\"%s\")", text);
	}
	default:
		return fail(inner, "MSCHAPv2 OpCode %u, which this station does not answer", (unsigned)data[0]);
	}
}

ncfg_eap_tunnel_step_t ncfg_peap_inner_receive(ncfg_peap_inner_t *inner, const uint8_t *in,
    size_t in_length, uint8_t *out, size_t out_cap, size_t *out_length)
{
	const uint8_t *data;
	size_t         length;
	uint8_t        type;
	uint8_t        id = 0;
	int            whole;

	*out_length = 0;
	if (inner->state == NCFG_PEAP_INNER_FAILED) {
		return NCFG_EAP_TUNNEL_FAILED;
	}
	if (inner->state == NCFG_PEAP_INNER_DONE) {
		return fail(inner, "the server spoke inside the tunnel after the Result");
	}
	if (in_length == 0u) {
		return NCFG_EAP_TUNNEL_MORE; /* a record with nothing in it */
	}
	/* The two inner packets sent whole, told as hostapd's peer tells them. */
	whole = in_length >= 5u && in[0] == NCFG_EAP_CODE_REQUEST &&
	    ((in_length == 5u && in[2] == 0 && in[3] == 5u && in[4] == NCFG_EAP_TYPE_IDENTITY) ||
	    in[4] == NCFG_EAP_TYPE_EXTENSIONS);
	if (whole) {
		const size_t said = (size_t)in[2] << 8 | in[3];

		if (said < 5u || said > in_length) {
			return fail(inner, "an inner packet says it is %zu bytes where %zu arrived", said,
			    in_length);
		}
		id = in[1];
		type = in[4];
		data = in + 5;
		length = said - 5u;
	} else {
		type = in[0];
		data = in + 1;
		length = in_length - 1u;
	}
	switch (type) {
	case NCFG_EAP_TYPE_IDENTITY:
		if (inner->state != NCFG_PEAP_INNER_BEGUN) {
			return fail(inner, "the inner identity asked for after MSCHAPv2 began");
		}
		if (out_cap < 1u + inner->identity_length) {
			return fail(inner, "no room for the inner identity in %zu bytes", out_cap);
		}
		out[0] = NCFG_EAP_TYPE_IDENTITY;
		memcpy(out + 1, inner->identity, inner->identity_length);
		*out_length = 1u + inner->identity_length;
		ncfg_log_emitf("station", NCFG_LOG_INFO, "PEAP: the inner identity asked for, and given");
		return NCFG_EAP_TUNNEL_MORE;
	case NCFG_EAP_TYPE_MSCHAPV2:
		return mschapv2(inner, data, length, out, out_cap, out_length);
	case NCFG_EAP_TYPE_EXTENSIONS:
		if (!whole) {
			return fail(inner, "an Extensions request without its header");
		}
		return extensions(inner, id, data, length, out, out_cap, out_length);
	default:
		return fail(inner, "the server asks for inner method %u; this station runs MSCHAPv2 alone",
		    (unsigned)type);
	}
}
