/*
 * EAP's peer fed packets from the air (`ncfg/eap.h`, project.md 10.1105), through a
 * tunnel standing in for TLS whose answers the input chooses: how much it says,
 * and whether it goes on, finishes or fails. The invariants are what the station
 * relies on: no response longer than a packet or saying a length it does not
 * have, a response only ever a Response, and Success only after the method
 * finished.
 *
 * Input: the first byte picks the method, then records of a control byte (the
 * tunnel's next answer), a two-byte length and that many bytes of packet.
 */
#include "fuzz.h"

#include "ncfg/eap.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
	uint8_t control;
} stand_in_t;

static ncfg_eap_tunnel_step_t step(void *context, uint8_t version, const uint8_t *in, size_t in_length,
    uint8_t *out, size_t out_cap, size_t *out_length)
{
	const stand_in_t *tunnel = context;
	/* Up to three fragments' worth, to make ours go in pieces. */
	const size_t      say = (size_t)(tunnel->control >> 2) * 70u;

	(void)version;
	if (in_length > NCFG_EAP_MESSAGE_MAX || (in_length && !in)) {
		abort(); /* more than a message holds was given to TLS */
	}
	*out_length = say <= out_cap ? say : 0u;
	memset(out, 0x16, *out_length);
	switch (tunnel->control & 3u) {
	case 1u:
		return NCFG_EAP_TUNNEL_DONE;
	case 2u:
		return NCFG_EAP_TUNNEL_FAILED;
	default:
		return NCFG_EAP_TUNNEL_MORE;
	}
}

static int msk(void *context, uint8_t out[NCFG_EAP_MSK_LEN])
{
	(void)context;
	memset(out, 0x77, NCFG_EAP_MSK_LEN);
	return 1;
}

static void reset(void *context)
{
	(void)context;
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const uint8_t methods[3] = { NCFG_EAP_TYPE_TLS, NCFG_EAP_TYPE_TTLS, NCFG_EAP_TYPE_PEAP };
	static stand_in_t    tunnel_state;
	const ncfg_eap_tunnel_t tunnel = { step, msk, reset, &tunnel_state };
	ncfg_eap_peer_t      peer;
	ncfg_eap_outcome_t   out;
	uint8_t              key[NCFG_EAP_MSK_LEN];

	if (length == 0u) {
		return 0;
	}
	if (!ncfg_eap_peer_init(&peer, methods[data[0] % 3u], "anonymous@example.org", &tunnel)) {
		abort(); /* only memory could fail it */
	}
	data++;
	length--;
	while (length >= 3u) {
		const size_t size = (size_t)data[1] << 8 | data[2];

		tunnel_state.control = data[0];
		data += 3;
		length -= 3u;
		if (size > length) {
			break;
		}
		ncfg_eap_peer_receive(&peer, data, size, &out);
		if (out.response_length > sizeof(out.response)) {
			abort();
		}
		if (out.response_length) {
			const size_t declared = (size_t)out.response[2] << 8 | out.response[3];

			if (out.response_length < 5u || declared != out.response_length ||
			    out.response[0] != NCFG_EAP_CODE_RESPONSE) {
				abort(); /* a response that is not one */
			}
		}
		if (out.state == NCFG_EAP_SUCCEEDED && (!peer.finished || !ncfg_eap_peer_msk(&peer, key))) {
			abort(); /* a Success believed before the method finished */
		}
		if (peer.in_have > peer.in_total || peer.in_total > NCFG_EAP_MESSAGE_MAX ||
		    peer.out_sent > peer.out_length) {
			abort();
		}
		data += size;
		length -= size;
	}
	ncfg_eap_peer_free(&peer);
	return 0;
}
