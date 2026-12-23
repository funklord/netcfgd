/*
 * EAP as the peer of an 802.1X authenticator (RFC 3748, RFC 4137), for netcfgd's
 * own station (decision 0348's fourth step, project.md 10.1105).
 *
 * WHAT IS HERE
 *   The packets and the peer's state: Identity answered with the outer identity,
 *   a method the authenticator proposes that is not ours answered with a Nak
 *   naming ours, Notification acknowledged, a repeated request answered with the
 *   same response, and Success believed only once the method has finished with
 *   keys. And the framing every TLS-carrying method shares (RFC 5216 3.1, which
 *   TTLS and PEAP take over): the flags, the total length, fragments of a long
 *   message acknowledged one by one, and ours sent the same way.
 * WHAT IS NOT
 *   TLS itself and what a method runs inside it, which are a tunnel this calls
 *   (`ncfg_eap_tunnel_t`) -- so a fuzz target stands in for TLS as it does for the
 *   station's other cryptography, and this file sees no TLS library. Nor EAPOL,
 *   the 802.1X frame round a packet, which `ncfg_eap_eapol` writes and the
 *   station reads.
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **A Success before the method has finished is a Failure** (RFC 4137 4.6,
 *   the "alternate indication" a rogue authenticator sends to skip the
 *   method): the keys would be whatever was left, and the station would join a
 *   network it never authenticated. **Lengths are the frame's, bounded**: the
 *   EAP length field against what arrived, a fragmented message's total against
 *   NCFG_EAP_MESSAGE_MAX before anything is kept, and the fragments against the
 *   total. **The method is ours, not the authenticator's**: once begun, a
 *   request of another method ends the exchange rather than following it.
 */
#ifndef NCFG_EAP_H
#define NCFG_EAP_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_EAP_CODE_REQUEST  1u
#define NCFG_EAP_CODE_RESPONSE 2u
#define NCFG_EAP_CODE_SUCCESS  3u
#define NCFG_EAP_CODE_FAILURE  4u

#define NCFG_EAP_TYPE_IDENTITY     1u
#define NCFG_EAP_TYPE_NOTIFICATION 2u
#define NCFG_EAP_TYPE_NAK          3u
#define NCFG_EAP_TYPE_TLS          13u
#define NCFG_EAP_TYPE_TTLS         21u
#define NCFG_EAP_TYPE_PEAP         25u

/* The flags of a TLS-carrying method's first byte (RFC 5216 3.1). */
#define NCFG_EAP_TLS_LENGTH    0x80u
#define NCFG_EAP_TLS_MORE      0x40u
#define NCFG_EAP_TLS_START     0x20u
#define NCFG_EAP_TLS_VERSION   0x07u

/* A whole TLS message reassembled: a server's certificate chain fits with room. */
#define NCFG_EAP_MESSAGE_MAX   65536u
/* Ours in pieces of this many bytes of TLS, as wpa_supplicant's fragment_size. */
#define NCFG_EAP_FRAGMENT      1398u
/* The longest packet either way: a fragment, its flags and length, and the header. */
#define NCFG_EAP_PACKET_MAX    (NCFG_EAP_FRAGMENT + 10u)
#define NCFG_EAP_IDENTITY_MAX  253u
/* The Master Session Key a method exports (RFC 5216 2.3); the PMK is its first 32. */
#define NCFG_EAP_MSK_LEN       64u

/* What a tunnel's step came to. */
typedef enum {
	NCFG_EAP_TUNNEL_MORE,   /* OUT to send, and more to come */
	NCFG_EAP_TUNNEL_DONE,   /* finished, with keys: OUT, possibly empty, is the last */
	NCFG_EAP_TUNNEL_FAILED  /* the handshake or what ran in it failed: said by the tunnel */
} ncfg_eap_tunnel_step_t;

/*
 * TLS, and what the method runs inside it, as this file takes it. STEP is given
 * a whole message of the authenticator's TLS, or nothing at the method's start,
 * and writes what TLS has to say back into OUT, up to OUT_CAP. MSK is asked only
 * after DONE. RESET makes it new, for an exchange begun again.
 */
typedef struct {
	ncfg_eap_tunnel_step_t (*step)(void *context, uint8_t version, const uint8_t *in,
	    size_t in_length, uint8_t *out, size_t out_cap, size_t *out_length);
	int  (*msk)(void *context, uint8_t msk[NCFG_EAP_MSK_LEN]);
	void (*reset)(void *context);
	void *context;
} ncfg_eap_tunnel_t;

typedef enum {
	NCFG_EAP_IDLE,       /* nothing asked yet, or only the identity */
	NCFG_EAP_METHOD,     /* our method begun */
	NCFG_EAP_SUCCEEDED,
	NCFG_EAP_FAILED
} ncfg_eap_state_t;

typedef struct {
	uint8_t           method;
	uint8_t           version; /* the TLS-carrying method's, agreed at its start */
	char              identity[NCFG_EAP_IDENTITY_MAX + 1u];
	size_t            identity_length;
	ncfg_eap_tunnel_t tunnel;
	ncfg_eap_state_t  state;
	int               finished; /* the tunnel said DONE */
	/* The last request answered and what was answered, for a repeat. */
	int               answered;
	uint8_t           last_id;
	uint8_t           last_response[NCFG_EAP_PACKET_MAX];
	size_t            last_response_length;
	/* The authenticator's message, reassembled, and its announced total. */
	uint8_t          *in;
	size_t            in_have;
	size_t            in_total;
	/* Ours, and how much of it is sent. */
	uint8_t          *out;
	size_t            out_length;
	size_t            out_sent;
} ncfg_eap_peer_t;

typedef struct {
	ncfg_eap_state_t state;
	uint8_t          response[NCFG_EAP_PACKET_MAX];
	size_t           response_length; /* 0: nothing to send */
	char             why[200];
} ncfg_eap_outcome_t;

/* A peer for METHOD (TLS, TTLS or PEAP) under the outer IDENTITY, through TUNNEL.
 * 1, or 0 where the method is none of those, the identity too long, or there is
 * no memory for the two message buffers. */
int ncfg_eap_peer_init(ncfg_eap_peer_t *peer, uint8_t method, const char *identity,
    const ncfg_eap_tunnel_t *tunnel);
void ncfg_eap_peer_free(ncfg_eap_peer_t *peer);

/* An EAP packet of the authenticator's, the body of an EAPOL EAP-Packet, taken;
 * what to answer is in OUT. */
void ncfg_eap_peer_receive(ncfg_eap_peer_t *peer, const uint8_t *packet, size_t length,
    ncfg_eap_outcome_t *out);

/* The MSK, once SUCCEEDED. 1, or 0. */
int ncfg_eap_peer_msk(ncfg_eap_peer_t *peer, uint8_t msk[NCFG_EAP_MSK_LEN]);

/* An EAPOL frame (802.1X-2010 11.3) of TYPE -- 0 an EAP packet, 1 a Start --
 * around BODY, into OUT. Its length, or 0 where OUT is too small. */
#define NCFG_EAPOL_EAP_PACKET 0u
#define NCFG_EAPOL_START      1u
size_t ncfg_eap_eapol(uint8_t type, const uint8_t *body, size_t length, uint8_t *out,
    size_t out_cap);

#endif
