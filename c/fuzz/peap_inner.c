/*
 * PEAPv0's inner EAP-MSCHAPv2 as a server sends it through the tunnel (`peap.h`).
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   The bytes are the server's, read before the server has proved it knows the
 *   password -- which is what the exchange is for -- into the station's process.
 *   0348 asks for it: no parser of frames is enabled that was not fuzzed.
 *
 * WHAT IS PUT IN THE WAY, AND WHAT IS NOT
 *   The cryptography is real and cheap, so nothing stands in for it but the peer
 *   challenge, fixed. A fuzzer cannot forge MSCHAPv2's Success, so one record shape
 *   asks the harness for the right one, built from what the peer expects: the
 *   Result TLV behind it is then reached as a server that knows the password but
 *   speaks badly would reach it.
 *
 * THE INPUT
 *   One byte whose low bit puts a domain before the identity, then records: two
 *   bytes of length, big-endian, and that many bytes, each one record out of the
 *   tunnel. A length of 0xffff is a record of none, standing for "MSCHAPv2 Success
 *   with the authenticator response the peer expects".
 *
 * THE INVARIANTS WORTH ASSERTING
 *   An answer fits OUT. Only that Success authenticates; only an Extensions request
 *   after it finishes, with a Result TLV of Success. A failed or finished exchange
 *   answers nothing more.
 */
#include "fuzz.h"

#include "ncfg/peap.h"

#include <stdlib.h>
#include <string.h>

#define OUT_CAP 600u

static int fixed_random(void *context, uint8_t *out, size_t length)
{
	(void)context;
	memset(out, 0x5c, length);
	return 1;
}

static const char hex[] = "0123456789ABCDEF";

static size_t right_success(const ncfg_peap_inner_t *inner, uint8_t *packet)
{
	size_t length = 0;

	packet[length++] = NCFG_EAP_TYPE_MSCHAPV2;
	packet[length++] = 3;
	packet[length++] = 0;
	packet[length++] = 0;
	packet[length++] = 4u + 2u + 40u;
	packet[length++] = 'S';
	packet[length++] = '=';
	for (size_t i = 0; i < NCFG_MSCHAPV2_AUTHENTICATOR_LEN; i++) {
		packet[length++] = (uint8_t)hex[inner->expected[i] >> 4];
		packet[length++] = (uint8_t)hex[inner->expected[i] & 15u];
	}
	return length;
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	ncfg_peap_inner_t inner;
	uint8_t           out[OUT_CAP];
	uint8_t           made[64];

	if (length == 0u) {
		return 0;
	}
	if (!ncfg_peap_inner_init(&inner, (data[0] & 1u) ? "CORP\\user" : "user", "password", 8u)) {
		abort(); /* a fixed identity and password are never refused */
	}
	inner.random = fixed_random;
	data++;
	length--;
	while (length >= 2u) {
		const ncfg_peap_inner_state_t before = inner.state;
		const size_t                  size = (size_t)data[0] << 8 | data[1];
		const uint8_t                *record;
		size_t                        record_length;
		size_t                        out_length = 0;
		ncfg_eap_tunnel_step_t        step;
		int                           harness = 0;

		data += 2;
		length -= 2u;
		if (size == 0xffffu) {
			record_length = right_success(&inner, made);
			record = made;
			harness = 1;
		} else {
			if (size > length) {
				break;
			}
			record = data;
			record_length = size;
			data += size;
			length -= size;
		}
		step = ncfg_peap_inner_receive(&inner, record, record_length, out, sizeof(out), &out_length);
		if (out_length > sizeof(out)) {
			abort();
		}
		if (inner.state == NCFG_PEAP_INNER_AUTHENTICATED && before != NCFG_PEAP_INNER_AUTHENTICATED &&
		    !harness) {
			abort(); /* authenticated by something other than the right Success */
		}
		if (step == NCFG_EAP_TUNNEL_DONE && (before != NCFG_PEAP_INNER_AUTHENTICATED ||
		    out_length != 11u || out[4] != NCFG_EAP_TYPE_EXTENSIONS || out[10] != 1u)) {
			abort(); /* finished other than by a Result of Success after the proof */
		}
		if ((before == NCFG_PEAP_INNER_FAILED || before == NCFG_PEAP_INNER_DONE) &&
		    (step != NCFG_EAP_TUNNEL_FAILED || out_length != 0u)) {
			abort(); /* an exchange that was over spoke again */
		}
		if ((step == NCFG_EAP_TUNNEL_FAILED) != (inner.state == NCFG_PEAP_INNER_FAILED)) {
			abort();
		}
	}
	ncfg_peap_inner_clear(&inner);
	return 0;
}
