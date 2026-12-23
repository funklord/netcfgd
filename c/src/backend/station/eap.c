/*
 * EAP as the peer of an 802.1X authenticator: the packets, the peer's state and the
 * framing of a TLS-carrying method (`ncfg/eap.h`, project.md 10.1105). TLS and the
 * method inside it are the tunnel's; this file sees no TLS library, so a fuzz target
 * stands in for it.
 */
#include "ncfg/eap.h"

#include "ncfg/log.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void say(ncfg_eap_outcome_t *out, const char *format, ...)
{
	va_list args;

	va_start(args, format);
	(void)vsnprintf(out->why, sizeof(out->why), format, args);
	va_end(args);
}

/* The exchange over, and why: the station leaves rather than joining. */
static void fail(ncfg_eap_peer_t *peer, ncfg_eap_outcome_t *out, const char *format, ...)
{
	va_list args;

	va_start(args, format);
	(void)vsnprintf(out->why, sizeof(out->why), format, args);
	va_end(args);
	ncfg_log_emitf("station", NCFG_LOG_WARNING, "EAP: %s", out->why);
	peer->state = NCFG_EAP_FAILED;
	out->state = NCFG_EAP_FAILED;
	out->response_length = 0;
}

static int known_method(uint8_t method)
{
	return method == NCFG_EAP_TYPE_TLS || method == NCFG_EAP_TYPE_TTLS ||
	    method == NCFG_EAP_TYPE_PEAP;
}

static const char *method_name(uint8_t method)
{
	return method == NCFG_EAP_TYPE_TLS ? "EAP-TLS" : method == NCFG_EAP_TYPE_TTLS ? "TTLS" :
	    method == NCFG_EAP_TYPE_PEAP ? "PEAP" : "another method";
}

int ncfg_eap_peer_init(ncfg_eap_peer_t *peer, uint8_t method, const char *identity,
    const ncfg_eap_tunnel_t *tunnel)
{
	const size_t length = identity ? strlen(identity) : 0u;

	if (!peer) {
		return 0;
	}
	memset(peer, 0, sizeof(*peer));
	if (!known_method(method) || length > NCFG_EAP_IDENTITY_MAX || !tunnel || !tunnel->step ||
	    !tunnel->msk) {
		return 0;
	}
	peer->in = malloc(NCFG_EAP_MESSAGE_MAX);
	peer->out = malloc(NCFG_EAP_MESSAGE_MAX);
	if (!peer->in || !peer->out) {
		ncfg_eap_peer_free(peer);
		return 0;
	}
	peer->method = method;
	if (length) {
		memcpy(peer->identity, identity, length);
	}
	peer->identity_length = length;
	peer->tunnel = *tunnel;
	return 1;
}

void ncfg_eap_peer_free(ncfg_eap_peer_t *peer)
{
	if (!peer) {
		return;
	}
	free(peer->in);
	free(peer->out);
	peer->in = NULL;
	peer->out = NULL;
}

/* A response of TYPE, DATA after it, to request ID: into OUT, and kept for a repeat. */
static void respond(ncfg_eap_peer_t *peer, ncfg_eap_outcome_t *out, uint8_t id, uint8_t type,
    const uint8_t *data, size_t length)
{
	const size_t total = 5u + length;

	if (total > sizeof(out->response)) {
		fail(peer, out, "a response of %zu bytes does not fit a packet", total);
		return;
	}
	out->response[0] = NCFG_EAP_CODE_RESPONSE;
	out->response[1] = id;
	out->response[2] = (uint8_t)(total >> 8);
	out->response[3] = (uint8_t)total;
	out->response[4] = type;
	if (length) {
		memcpy(out->response + 5, data, length);
	}
	out->response_length = total;
	memcpy(peer->last_response, out->response, total);
	peer->last_response_length = total;
	peer->last_id = id;
	peer->answered = 1;
}

/* The next piece of ours, with its total on the first and More on all but the last. */
static void send_fragment(ncfg_eap_peer_t *peer, ncfg_eap_outcome_t *out, uint8_t id)
{
	uint8_t      body[NCFG_EAP_FRAGMENT + 5u];
	const size_t left = peer->out_length - peer->out_sent;
	const size_t take = left > NCFG_EAP_FRAGMENT ? NCFG_EAP_FRAGMENT : left;
	size_t       at = 1;

	body[0] = peer->version;
	if (left > NCFG_EAP_FRAGMENT) {
		body[0] |= NCFG_EAP_TLS_MORE;
		if (peer->out_sent == 0u) {
			body[0] |= NCFG_EAP_TLS_LENGTH;
			body[1] = (uint8_t)(peer->out_length >> 24);
			body[2] = (uint8_t)(peer->out_length >> 16);
			body[3] = (uint8_t)(peer->out_length >> 8);
			body[4] = (uint8_t)peer->out_length;
			at = 5;
		}
	}
	memcpy(body + at, peer->out + peer->out_sent, take);
	peer->out_sent += take;
	if (peer->out_sent == peer->out_length) {
		peer->out_length = 0;
		peer->out_sent = 0;
	}
	respond(peer, out, id, peer->method, body, at + take);
}

/* What the tunnel answered a whole message, or the start, with. */
static void stepped(ncfg_eap_peer_t *peer, ncfg_eap_outcome_t *out, uint8_t id,
    ncfg_eap_tunnel_step_t step)
{
	if (step == NCFG_EAP_TUNNEL_FAILED) {
		fail(peer, out, "%s failed inside its tunnel", method_name(peer->method));
		return;
	}
	if (step == NCFG_EAP_TUNNEL_DONE) {
		peer->finished = 1;
		say(out, "%s finished, with keys; waiting for the authenticator's Success",
		    method_name(peer->method));
	}
	if (peer->out_length > NCFG_EAP_MESSAGE_MAX) {
		fail(peer, out, "the tunnel wrote more than a message holds");
		return;
	}
	if (peer->out_length) {
		send_fragment(peer, out, id);
	} else {
		/* Nothing to say: an acknowledgement, the flags alone. */
		respond(peer, out, id, peer->method, &peer->version, 1u);
	}
}

static void method_begin(ncfg_eap_peer_t *peer, ncfg_eap_outcome_t *out, uint8_t id,
    const uint8_t *data, size_t length)
{
	ncfg_eap_tunnel_step_t step;

	if (length < 1u || !(data[0] & NCFG_EAP_TLS_START)) {
		fail(peer, out, "%s was begun without its Start", method_name(peer->method));
		return;
	}
	/* Version 0 of TTLS and PEAP, the one both carry everywhere; EAP-TLS has none. */
	peer->version = 0;
	peer->state = NCFG_EAP_METHOD;
	out->state = NCFG_EAP_METHOD;
	peer->in_have = 0;
	peer->in_total = 0;
	peer->out_length = 0;
	peer->out_sent = 0;
	step = peer->tunnel.step(peer->tunnel.context, peer->version, NULL, 0, peer->out,
	    NCFG_EAP_MESSAGE_MAX, &peer->out_length);
	say(out, "%s begun", method_name(peer->method));
	stepped(peer, out, id, step);
}

/* A request of our method, after its start: a fragment, a whole message, or an
 * acknowledgement of a fragment of ours. */
static void method_receive(ncfg_eap_peer_t *peer, ncfg_eap_outcome_t *out, uint8_t id,
    const uint8_t *data, size_t length)
{
	uint8_t        flags;
	size_t         at = 1;
	size_t         payload;
	ncfg_eap_tunnel_step_t step;

	if (length < 1u) {
		fail(peer, out, "a %s request without its flags", method_name(peer->method));
		return;
	}
	flags = data[0];
	if (flags & NCFG_EAP_TLS_START) {
		fail(peer, out, "%s was begun again in the middle of the exchange", method_name(peer->method));
		return;
	}
	if (flags & NCFG_EAP_TLS_LENGTH) {
		size_t total;

		if (length < 5u) {
			fail(peer, out, "a %s length flag without the length", method_name(peer->method));
			return;
		}
		total = ((size_t)data[1] << 24) | ((size_t)data[2] << 16) | ((size_t)data[3] << 8) | data[4];
		if (total == 0u || total > NCFG_EAP_MESSAGE_MAX) {
			fail(peer, out, "a %s message of %zu bytes, where at most %u are taken",
			    method_name(peer->method), total, NCFG_EAP_MESSAGE_MAX);
			return;
		}
		if (peer->in_have && total != peer->in_total) {
			fail(peer, out, "a %s message said %zu bytes, then %zu", method_name(peer->method),
			    peer->in_total, total);
			return;
		}
		peer->in_total = total;
		at = 5;
	}
	payload = length - at;
	if (payload == 0u && !(flags & NCFG_EAP_TLS_MORE) && peer->in_have == 0u) {
		/* An acknowledgement of a fragment of ours, or nothing to say. */
		if (peer->out_length) {
			send_fragment(peer, out, id);
		} else {
			respond(peer, out, id, peer->method, &peer->version, 1u);
		}
		return;
	}
	if (peer->out_length) {
		fail(peer, out, "the authenticator spoke before taking all of ours");
		return;
	}
	if (peer->in_have == 0u && !(flags & NCFG_EAP_TLS_LENGTH)) {
		if (flags & NCFG_EAP_TLS_MORE) {
			fail(peer, out, "a %s message in fragments without its total", method_name(peer->method));
			return;
		}
		peer->in_total = payload;
	}
	if (payload > peer->in_total - peer->in_have) {
		fail(peer, out, "a %s fragment past the message's %zu bytes", method_name(peer->method),
		    peer->in_total);
		return;
	}
	memcpy(peer->in + peer->in_have, data + at, payload);
	peer->in_have += payload;
	if (flags & NCFG_EAP_TLS_MORE) {
		respond(peer, out, id, peer->method, &peer->version, 1u);
		return;
	}
	if (peer->in_have != peer->in_total) {
		fail(peer, out, "a %s message ended at %zu of its %zu bytes", method_name(peer->method),
		    peer->in_have, peer->in_total);
		return;
	}
	if (peer->finished) {
		fail(peer, out, "%s said more after it had finished", method_name(peer->method));
		return;
	}
	step = peer->tunnel.step(peer->tunnel.context, peer->version, peer->in, peer->in_have,
	    peer->out, NCFG_EAP_MESSAGE_MAX, &peer->out_length);
	peer->in_have = 0;
	peer->in_total = 0;
	stepped(peer, out, id, step);
}

void ncfg_eap_peer_receive(ncfg_eap_peer_t *peer, const uint8_t *packet, size_t length,
    ncfg_eap_outcome_t *out)
{
	size_t  declared;
	uint8_t code;
	uint8_t id;
	uint8_t type;

	memset(out, 0, sizeof(*out));
	out->state = peer->state;
	if (peer->state == NCFG_EAP_SUCCEEDED || peer->state == NCFG_EAP_FAILED) {
		say(out, "the exchange is over");
		return;
	}
	/* RFC 3748 4.1: a packet whose length does not hold is dropped, unanswered. */
	if (!packet || length < 4u) {
		say(out, "a packet of %zu bytes is no EAP packet", length);
		return;
	}
	code = packet[0];
	id = packet[1];
	declared = ((size_t)packet[2] << 8) | packet[3];
	if (declared < 4u || declared > length) {
		say(out, "an EAP packet saying %zu bytes, of %zu", declared, length);
		return;
	}
	if (code == NCFG_EAP_CODE_SUCCESS) {
		if (peer->state == NCFG_EAP_METHOD && peer->finished) {
			peer->state = NCFG_EAP_SUCCEEDED;
			out->state = NCFG_EAP_SUCCEEDED;
			say(out, "%s succeeded", method_name(peer->method));
			return;
		}
		fail(peer, out, "a Success before %s had finished, which is no authentication",
		    method_name(peer->method));
		return;
	}
	if (code == NCFG_EAP_CODE_FAILURE) {
		fail(peer, out, "the authenticator refused (%s %s)", method_name(peer->method),
		    peer->finished ? "had finished" : "had not finished");
		return;
	}
	if (code != NCFG_EAP_CODE_REQUEST || declared < 5u) {
		say(out, "an EAP packet of code %u, which a peer does not answer", (unsigned)code);
		return;
	}
	/* A request repeated, as an authenticator does when our answer was lost: the
	 * same answer again, and nothing moved. */
	if (peer->answered && id == peer->last_id) {
		memcpy(out->response, peer->last_response, peer->last_response_length);
		out->response_length = peer->last_response_length;
		say(out, "request %u repeated: answered again", (unsigned)id);
		return;
	}
	type = packet[4];
	if (type == NCFG_EAP_TYPE_IDENTITY) {
		if (peer->state == NCFG_EAP_METHOD) {
			/* Begun again by the authenticator: the method starts afresh. */
			if (peer->tunnel.reset) {
				peer->tunnel.reset(peer->tunnel.context);
			}
			peer->finished = 0;
			peer->state = NCFG_EAP_IDLE;
			out->state = NCFG_EAP_IDLE;
			ncfg_log_emitf("station", NCFG_LOG_INFO, "EAP: the authenticator began again");
		}
		respond(peer, out, id, NCFG_EAP_TYPE_IDENTITY, (const uint8_t *)peer->identity,
		    peer->identity_length);
		say(out, "identity sent");
		return;
	}
	if (type == NCFG_EAP_TYPE_NOTIFICATION) {
		respond(peer, out, id, NCFG_EAP_TYPE_NOTIFICATION, NULL, 0);
		say(out, "a notification acknowledged");
		return;
	}
	if (type == peer->method) {
		if (peer->state == NCFG_EAP_IDLE) {
			method_begin(peer, out, id, packet + 5, declared - 5u);
		} else {
			method_receive(peer, out, id, packet + 5, declared - 5u);
		}
		return;
	}
	if (peer->state == NCFG_EAP_IDLE) {
		/* Proposed another: ours named instead (RFC 3748 5.3.1). */
		respond(peer, out, id, NCFG_EAP_TYPE_NAK, &peer->method, 1u);
		say(out, "method %u proposed, %s asked for instead", (unsigned)type,
		    method_name(peer->method));
		ncfg_log_emitf("station", NCFG_LOG_INFO, "EAP: method %u proposed, %s asked for instead",
		    (unsigned)type, method_name(peer->method));
		return;
	}
	fail(peer, out, "method %u asked for in the middle of %s", (unsigned)type,
	    method_name(peer->method));
}

int ncfg_eap_peer_msk(ncfg_eap_peer_t *peer, uint8_t msk[NCFG_EAP_MSK_LEN])
{
	if (!peer || peer->state != NCFG_EAP_SUCCEEDED) {
		return 0;
	}
	return peer->tunnel.msk(peer->tunnel.context, msk);
}

size_t ncfg_eap_eapol(uint8_t type, const uint8_t *body, size_t length, uint8_t *out,
    size_t out_cap)
{
	if (!out || length > 0xffffu || out_cap < 4u + length) {
		return 0;
	}
	/* Version 2, 802.1X-2004's, which every authenticator takes. */
	out[0] = 2u;
	out[1] = type;
	out[2] = (uint8_t)(length >> 8);
	out[3] = (uint8_t)length;
	if (length) {
		memcpy(out + 4, body, length);
	}
	return 4u + length;
}
