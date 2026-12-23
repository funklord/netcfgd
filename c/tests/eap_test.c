/*
 * EAP's peer and the framing of a TLS-carrying method (`ncfg/eap.h`, project.md
 * 10.1105), through a tunnel that stands in for TLS: what it is given is kept, and
 * what it says is chosen by the test.
 */
#include "ncfg/eap.h"

#include <stdio.h>
#include <string.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

/* The stand-in: it says SAY bytes of 0x5a, then ENDS as told, and keeps what it was given. */
typedef struct {
	size_t                 say;
	ncfg_eap_tunnel_step_t ends;
	uint8_t                given[NCFG_EAP_MESSAGE_MAX];
	size_t                 given_length;
	int                    steps;
	int                    resets;
} stand_in_t;

static ncfg_eap_tunnel_step_t step(void *context, uint8_t version, const uint8_t *in, size_t in_length,
    uint8_t *out, size_t out_cap, size_t *out_length)
{
	stand_in_t *tunnel = context;

	(void)version;
	tunnel->steps++;
	if (in_length) {
		memcpy(tunnel->given, in, in_length);
	}
	tunnel->given_length = in_length;
	*out_length = tunnel->say <= out_cap ? tunnel->say : 0u;
	memset(out, 0x5a, *out_length);
	return tunnel->ends;
}

static int msk(void *context, uint8_t out[NCFG_EAP_MSK_LEN])
{
	(void)context;
	memset(out, 0x77, NCFG_EAP_MSK_LEN);
	return 1;
}

static void reset(void *context)
{
	((stand_in_t *)context)->resets++;
}

static stand_in_t tunnel_state;

static void peer_for(ncfg_eap_peer_t *peer, uint8_t method)
{
	const ncfg_eap_tunnel_t tunnel = { step, msk, reset, &tunnel_state };

	memset(&tunnel_state, 0, sizeof(tunnel_state));
	tunnel_state.ends = NCFG_EAP_TUNNEL_MORE;
	if (!ncfg_eap_peer_init(peer, method, "anonymous@example.org", &tunnel)) {
		printf("eap_test: no peer\n");
		failures++;
	}
}

/* A request of TYPE, ID, its DATA after it. */
static size_t request(uint8_t *packet, uint8_t id, uint8_t type, const uint8_t *data, size_t length)
{
	const size_t total = 5u + length;

	packet[0] = NCFG_EAP_CODE_REQUEST;
	packet[1] = id;
	packet[2] = (uint8_t)(total >> 8);
	packet[3] = (uint8_t)total;
	packet[4] = type;
	if (length) {
		memcpy(packet + 5, data, length);
	}
	return total;
}

static size_t declared(const ncfg_eap_outcome_t *out)
{
	return out->response_length >= 4u ? ((size_t)out->response[2] << 8) | out->response[3] : 0u;
}

static void identity_and_nak(void)
{
	ncfg_eap_peer_t    peer;
	ncfg_eap_outcome_t out;
	uint8_t            packet[64];
	const uint8_t      md5 = 4u;

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_IDENTITY, NULL, 0), &out);
	check(out.response_length == 5u + 21u && out.response[0] == NCFG_EAP_CODE_RESPONSE &&
	    out.response[1] == 1u && out.response[4] == NCFG_EAP_TYPE_IDENTITY &&
	    memcmp(out.response + 5, "anonymous@example.org", 21u) == 0 && declared(&out) == 26u,
	    "Identity is answered with the outer identity, never the inner one");
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, md5, &md5, 1u), &out);
	check(out.response_length == 6u && out.response[4] == NCFG_EAP_TYPE_NAK &&
	    out.response[5] == NCFG_EAP_TYPE_PEAP && out.state == NCFG_EAP_IDLE,
	    "a method that is not ours is answered with a Nak naming ours");
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, md5, &md5, 1u), &out);
	check(out.response_length == 6u && out.response[4] == NCFG_EAP_TYPE_NAK,
	    "  and a request repeated has the same answer again");
	ncfg_eap_peer_receive(&peer, packet, request(packet, 3, NCFG_EAP_TYPE_NOTIFICATION,
	    (const uint8_t *)"hello", 5u), &out);
	check(out.response_length == 5u && out.response[4] == NCFG_EAP_TYPE_NOTIFICATION,
	    "a Notification is acknowledged, empty");
	packet[0] = NCFG_EAP_CODE_REQUEST;
	packet[1] = 4u;
	packet[2] = 0u;
	packet[3] = 40u;
	packet[4] = NCFG_EAP_TYPE_IDENTITY;
	ncfg_eap_peer_receive(&peer, packet, 5u, &out);
	check(out.response_length == 0u && peer.state == NCFG_EAP_IDLE,
	    "a packet whose length says more than arrived is dropped, unanswered");
	ncfg_eap_peer_free(&peer);
}

/* The method run whole: our first flight in fragments, theirs in fragments, our
 * finish, and the Success. */
static void the_method_runs_whole(void)
{
	ncfg_eap_peer_t    peer;
	ncfg_eap_outcome_t out;
	uint8_t            packet[NCFG_EAP_PACKET_MAX + 16u];
	uint8_t            data[NCFG_EAP_PACKET_MAX];
	uint8_t            key[NCFG_EAP_MSK_LEN];
	uint8_t            expected[NCFG_EAP_MSK_LEN];
	size_t             sent = 0;
	int                fragments = 0;
	uint8_t            id = 10;
	uint8_t            flags;
	size_t             i;
	int                lengths_right = 1;

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	data[0] = NCFG_EAP_TLS_START | 1u; /* the server offering PEAPv1 */
	tunnel_state.say = 3000u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, id, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
	check(tunnel_state.steps == 1 && tunnel_state.given_length == 0u && out.state == NCFG_EAP_METHOD,
	    "the Start begins the tunnel, with nothing given");
	flags = out.response[5];
	check(out.response_length == 5u + 5u + NCFG_EAP_FRAGMENT && (flags & NCFG_EAP_TLS_LENGTH) &&
	    (flags & NCFG_EAP_TLS_MORE) && (flags & NCFG_EAP_TLS_VERSION) == 0u &&
	    out.response[6] == 0u && out.response[7] == 0u && out.response[8] == 0x0bu &&
	    out.response[9] == 0xb8u,
	    "our 3000 bytes go in pieces: the first says the total, More, and version 0");
	sent += NCFG_EAP_FRAGMENT;
	fragments = 1;
	while (sent < 3000u && fragments < 10) {
		data[0] = 0u;
		ncfg_eap_peer_receive(&peer, packet, request(packet, ++id, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
		flags = out.response[5];
		lengths_right = lengths_right && declared(&out) == out.response_length &&
		    !(flags & NCFG_EAP_TLS_LENGTH);
		sent += out.response_length - 6u;
		fragments++;
		if (sent < 3000u) {
			lengths_right = lengths_right && (flags & NCFG_EAP_TLS_MORE);
		}
	}
	check(sent == 3000u && fragments == 3 && lengths_right && !(flags & NCFG_EAP_TLS_MORE),
	    "  each acknowledgement brings the next, and the last has no More");

	/* Theirs: 2500 bytes in two pieces, the total on the first. */
	tunnel_state.say = 200u;
	data[0] = NCFG_EAP_TLS_LENGTH | NCFG_EAP_TLS_MORE;
	data[1] = 0;
	data[2] = 0;
	data[3] = 0x09u;
	data[4] = 0xc4u;
	for (i = 0; i < 1300u; i++) {
		data[5 + i] = (uint8_t)i;
	}
	ncfg_eap_peer_receive(&peer, packet, request(packet, ++id, NCFG_EAP_TYPE_PEAP, data, 1305u), &out);
	check(out.response_length == 6u && out.response[5] == 0u && tunnel_state.steps == 1,
	    "a fragment of theirs is acknowledged, and nothing is given to TLS yet");
	data[0] = 0u;
	for (i = 0; i < 1200u; i++) {
		data[1 + i] = (uint8_t)(1300u + i);
	}
	ncfg_eap_peer_receive(&peer, packet, request(packet, ++id, NCFG_EAP_TYPE_PEAP, data, 1201u), &out);
	lengths_right = tunnel_state.given_length == 2500u;
	for (i = 0; lengths_right && i < 2500u; i++) {
		lengths_right = tunnel_state.given[i] == (uint8_t)i;
	}
	check(tunnel_state.steps == 2 && lengths_right,
	    "  and the last gives TLS the whole message, in order");
	check(out.response_length == 6u + 200u && !(out.response[5] & NCFG_EAP_TLS_MORE),
	    "  whose answer fits one piece and goes whole");

	packet[0] = NCFG_EAP_CODE_SUCCESS;
	packet[1] = ++id;
	packet[2] = 0;
	packet[3] = 4;
	ncfg_eap_peer_receive(&peer, packet, 4u, &out);
	check(out.state == NCFG_EAP_FAILED && !ncfg_eap_peer_msk(&peer, key),
	    "a Success before the method finished is a Failure, with no keys");
	ncfg_eap_peer_free(&peer);

	/* Again, to the end. */
	peer_for(&peer, NCFG_EAP_TYPE_TTLS);
	data[0] = NCFG_EAP_TLS_START;
	tunnel_state.say = 100u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_TTLS, data, 1u), &out);
	tunnel_state.say = 0u;
	tunnel_state.ends = NCFG_EAP_TUNNEL_DONE;
	data[0] = 0u;
	data[1] = 0x16u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, NCFG_EAP_TYPE_TTLS, data, 2u), &out);
	check(out.response_length == 6u && peer.finished,
	    "a tunnel finished with nothing to say is acknowledged, flags alone");
	ncfg_eap_peer_receive(&peer, packet, request(packet, 3, NCFG_EAP_TYPE_TTLS, data, 2u), &out);
	check(out.state == NCFG_EAP_FAILED, "  and more of the method after it ends the exchange");
	ncfg_eap_peer_free(&peer);

	peer_for(&peer, NCFG_EAP_TYPE_TLS);
	data[0] = NCFG_EAP_TLS_START;
	tunnel_state.say = 100u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_TLS, data, 1u), &out);
	tunnel_state.ends = NCFG_EAP_TUNNEL_DONE;
	tunnel_state.say = 0u;
	data[0] = 0u;
	data[1] = 0x16u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, NCFG_EAP_TYPE_TLS, data, 2u), &out);
	packet[0] = NCFG_EAP_CODE_SUCCESS;
	packet[1] = 3;
	packet[2] = 0;
	packet[3] = 4;
	ncfg_eap_peer_receive(&peer, packet, 4u, &out);
	memset(expected, 0x77, sizeof(expected));
	check(out.state == NCFG_EAP_SUCCEEDED && ncfg_eap_peer_msk(&peer, key) &&
	    memcmp(key, expected, sizeof(key)) == 0,
	    "a Success after the method finished succeeds, and the MSK is the tunnel's");
	ncfg_eap_peer_free(&peer);
}

static void what_ends_an_exchange(void)
{
	ncfg_eap_peer_t    peer;
	ncfg_eap_outcome_t out;
	uint8_t            packet[NCFG_EAP_PACKET_MAX + 16u];
	uint8_t            data[64];

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	data[0] = 0u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
	check(out.state == NCFG_EAP_FAILED, "our method begun without its Start is refused");
	ncfg_eap_peer_free(&peer);

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	data[0] = NCFG_EAP_TLS_START;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
	data[0] = NCFG_EAP_TLS_LENGTH | NCFG_EAP_TLS_MORE;
	data[1] = 0;
	data[2] = 1;
	data[3] = 0x11u;
	data[4] = 0x70u; /* 70000 */
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, NCFG_EAP_TYPE_PEAP, data, 10u), &out);
	check(out.state == NCFG_EAP_FAILED, "a message longer than is taken is refused before it is kept");
	ncfg_eap_peer_free(&peer);

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	data[0] = NCFG_EAP_TLS_START;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
	data[0] = NCFG_EAP_TLS_LENGTH | NCFG_EAP_TLS_MORE;
	data[1] = 0;
	data[2] = 0;
	data[3] = 0;
	data[4] = 8u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, NCFG_EAP_TYPE_PEAP, data, 5u + 20u), &out);
	check(out.state == NCFG_EAP_FAILED, "a fragment past its message's total is refused");
	ncfg_eap_peer_free(&peer);

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	data[0] = NCFG_EAP_TLS_START;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
	data[0] = NCFG_EAP_TLS_MORE;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, NCFG_EAP_TYPE_PEAP, data, 5u), &out);
	check(out.state == NCFG_EAP_FAILED, "a message in fragments without its total is refused");
	ncfg_eap_peer_free(&peer);

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	data[0] = NCFG_EAP_TLS_START;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
	data[0] = 4u;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, 4u, data, 1u), &out);
	check(out.state == NCFG_EAP_FAILED, "another method asked for in the middle of ours ends it");
	ncfg_eap_peer_free(&peer);

	peer_for(&peer, NCFG_EAP_TYPE_PEAP);
	data[0] = NCFG_EAP_TLS_START;
	ncfg_eap_peer_receive(&peer, packet, request(packet, 1, NCFG_EAP_TYPE_PEAP, data, 1u), &out);
	ncfg_eap_peer_receive(&peer, packet, request(packet, 2, NCFG_EAP_TYPE_IDENTITY, NULL, 0), &out);
	check(out.state == NCFG_EAP_IDLE && tunnel_state.resets == 1 && out.response[4] == NCFG_EAP_TYPE_IDENTITY,
	    "Identity in the middle begins the exchange again, the tunnel made new");
	packet[0] = NCFG_EAP_CODE_FAILURE;
	packet[1] = 3;
	packet[2] = 0;
	packet[3] = 4;
	ncfg_eap_peer_receive(&peer, packet, 4u, &out);
	check(out.state == NCFG_EAP_FAILED, "a Failure ends it");
	ncfg_eap_peer_receive(&peer, packet, request(packet, 4, NCFG_EAP_TYPE_IDENTITY, NULL, 0), &out);
	check(out.response_length == 0u, "  and nothing is answered after");
	ncfg_eap_peer_free(&peer);
}

static void eapol(void)
{
	uint8_t       frame[16];
	const uint8_t body[4] = { 2, 1, 0, 4 };

	check(ncfg_eap_eapol(NCFG_EAPOL_EAP_PACKET, body, 4u, frame, sizeof(frame)) == 8u &&
	    frame[0] == 2u && frame[1] == 0u && frame[2] == 0u && frame[3] == 4u &&
	    memcmp(frame + 4, body, 4u) == 0,
	    "an EAP packet goes in an EAPOL frame of version 2, its length big-endian");
	check(ncfg_eap_eapol(NCFG_EAPOL_START, NULL, 0, frame, sizeof(frame)) == 4u && frame[1] == 1u,
	    "  and a Start is the header alone");
	check(ncfg_eap_eapol(NCFG_EAPOL_EAP_PACKET, body, 4u, frame, 7u) == 0u,
	    "  and none is written where it does not fit");
}

int main(void)
{
	ncfg_eap_peer_t         peer;
	const ncfg_eap_tunnel_t tunnel = { step, msk, reset, &tunnel_state };

	check(!ncfg_eap_peer_init(&peer, 4u, "x", &tunnel), "a peer is made for TLS, TTLS or PEAP alone");
	identity_and_nak();
	the_method_runs_whole();
	what_ends_an_exchange();
	eapol();
	if (failures) {
		printf("eap_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("eap_test: all checks passed\n");
	return 0;
}
