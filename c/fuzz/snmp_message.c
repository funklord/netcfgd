/*
 * An SNMP agent's datagram (`ncfg/snmp.h`, project.md 10.1116): the message's
 * frame, then for v2c its PDU, for v3 its scoped PDU through USM's unwrap
 * under fixed keys -- which a fuzzer cannot sign for, so the digest's refusal
 * is what is exercised there, and the clear and encrypted readers behind it
 * by the unauthenticated flags. The invariants: a PDU read is one that can be
 * written again and read the same, nothing is read past the datagram (the
 * sanitizers' half), and RFC 3414 3.2 step 7b's rule, put any header's boots
 * and time, never sets the clock back and passes nothing outside its window.
 *
 * Input: the datagram.
 */
#include "fuzz.h"

#include "ncfg/snmp.h"

#include "../src/backend/snmp/usm_internal.h"

#include <stdlib.h>
#include <string.h>

static void round_trip(const ncfg_snmp_pdu_t *pdu)
{
	static uint8_t          out[1u << 18];
	static ncfg_snmp_pdu_t  again;
	size_t                  start = 0;
	size_t                  length = ncfg_snmp_pdu_encode(pdu, out, sizeof(out), &start);
	char                    err[160];
	size_t                  at;

	if (!length) {
		abort(); /* a PDU read is one that can be written */
	}
	if (!ncfg_snmp_pdu_decode(out + start, length, &again, err, sizeof(err)) ||
	    again.type != pdu->type || again.request_id != pdu->request_id ||
	    again.varbind_count != pdu->varbind_count) {
		abort(); /* and read back the same */
	}
	for (at = 0; at < pdu->varbind_count; at++) {
		if (ncfg_snmp_oid_compare(&again.varbinds[at].name, &pdu->varbinds[at].name) != 0 ||
		    again.varbinds[at].type != pdu->varbinds[at].type ||
		    again.varbinds[at].bytes_length != pdu->varbinds[at].bytes_length) {
			abort();
		}
	}
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static ncfg_snmp_pdu_t pdu;
	static uint8_t         scratch[NCFG_SNMP_DATAGRAM_MAX];
	static uint8_t         datagram[NCFG_SNMP_DATAGRAM_MAX];
	ncfg_snmp_message_t    message;
	ncfg_snmp_usm_t        usm;
	char                   err[200];

	if (length > sizeof(datagram)) {
		return 0;
	}
	memcpy(datagram, data, length);
	if (!ncfg_snmp_message_decode(datagram, length, &message, err, sizeof(err))) {
		return 0;
	}
	if (message.data < datagram || message.data + message.data_length > datagram + length) {
		abort(); /* the frame's data is inside the datagram */
	}
	if (message.version == 1) {
		if (ncfg_snmp_pdu_decode(message.data, message.data_length, &pdu, err, sizeof(err))) {
			round_trip(&pdu);
		}
		return 0;
	}
	{
		/* The rule as the session puts it, after a digest it cannot reach. */
		ncfg_snmp_engine_clock_t clock = { 5, 1000, 1100 };
		const char              *why;
		int                      updated;
		const int                timely = ncfg_snmp_usm_timely(&clock, message.engine_boots,
		    message.engine_time, &updated, &why);

		if (clock.boots < 5 || (clock.boots == 5 && clock.latest < 1000) ||
		    (updated && (clock.boots != message.engine_boots ||
		                    clock.latest != message.engine_time)) ||
		    (timely && (why || message.engine_boots != clock.boots || clock.boots == INT32_MAX ||
		                   (int64_t)message.engine_time < (int64_t)clock.time_now - 150)) ||
		    (!timely && !why)) {
			abort(); /* the clock moved back, or the window let through what is outside it */
		}
	}
	memset(&usm, 0, sizeof(usm));
	usm.auth = NCFG_SNMP_AUTH_SHA256;
	usm.priv = NCFG_SNMP_PRIV_AES128;
	memset(usm.auth_key, 0x11, sizeof(usm.auth_key));
	memset(usm.priv_key, 0x22, sizeof(usm.priv_key));
	if (ncfg_snmp_usm_unwrap(&usm, datagram, length, &message, scratch, sizeof(scratch), &pdu, err,
	        sizeof(err))) {
		if (memcmp(datagram, data, length) != 0) {
			abort(); /* the digest's zeroing is put back */
		}
		round_trip(&pdu);
	}
	return 0;
}
