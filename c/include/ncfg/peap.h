/*
 * PEAPv0's inner method, EAP-MSCHAPv2 (draft-kamath-pppext-peapv0, RFC 2759,
 * [MS-PEAP]), for netcfgd's own station (decision 0348): what the TLS tunnel of
 * `eap_tls.c` hands over once its handshake is done, and what it sends back into
 * the tunnel.
 *
 * WHAT ARRIVES, AND IN WHAT FORM
 *   PEAPv0 compresses the inner EAP: a Request is its type and data, the four bytes
 *   of code, identifier and length left off, and a Response is written the same way.
 *   Two exceptions keep their header, as hostapd and wpa_supplicant have them: an
 *   Extensions Request (type 33, the Result TLV that ends the exchange), which is
 *   answered with its header too, and an Identity Request sent whole -- FreeRADIUS
 *   does -- which is recognised by being exactly five bytes that say so.
 * THE EXCHANGE
 *   Identity, answered with the inner identity; an MSCHAPv2 Challenge, answered with
 *   a Response under a fresh peer challenge; the server's Success, believed only
 *   where its "S=" is the authenticator response this side computed, and answered;
 *   then the Result TLV, Success answered with Success and the exchange DONE.
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **A Result of Success before the server has proved itself is a Failure**: the
 *   server that skips MSCHAPv2's Success, or sends a wrong "S=", has not shown that
 *   it knows the password, which is the one thing that makes it this network's and
 *   not a stranger's with a certificate from the same CA. **The method is ours**: an
 *   inner request of any other method, a second challenge, or a mandatory TLV this
 *   side does not know ends the exchange. **Lengths are the packet's, bounded**:
 *   every field is read against what arrived and every answer against OUT_CAP.
 * WHAT IS NOT HERE
 *   Crypto binding. hostapd's server offers a Crypto-Binding TLV beside its Result
 *   and, at its default (`peap_crypto_binding=1`), accepts an answer without one, the
 *   MSK then being the tunnel's own; one set to require it refuses this station. The
 *   password is not kept: its NtPasswordHash is, cleared by ncfg_peap_inner_clear.
 */
#ifndef NCFG_PEAP_H
#define NCFG_PEAP_H

#include "ncfg/eap.h"
#include "ncfg/mschapv2.h"

#include <stddef.h>
#include <stdint.h>

#define NCFG_EAP_TYPE_MSCHAPV2   26u
#define NCFG_EAP_TYPE_EXTENSIONS 33u

typedef enum {
	NCFG_PEAP_INNER_BEGUN,         /* nothing asked yet but the identity */
	NCFG_PEAP_INNER_CHALLENGED,    /* our Response sent; the server's proof awaited */
	NCFG_PEAP_INNER_AUTHENTICATED, /* the server proved it knows the password */
	NCFG_PEAP_INNER_DONE,
	NCFG_PEAP_INNER_FAILED
} ncfg_peap_inner_state_t;

typedef struct {
	char                    identity[NCFG_EAP_IDENTITY_MAX + 1u];
	size_t                  identity_length;
	uint8_t                 password_hash[NCFG_MSCHAPV2_HASH_LEN];
	/* The authenticator response the server's Success must carry. */
	uint8_t                 expected[NCFG_MSCHAPV2_AUTHENTICATOR_LEN];
	ncfg_peap_inner_state_t state;
	/* The peer challenge's bytes: the kernel's, set by init; a test puts its own. */
	int                   (*random)(void *context, uint8_t *out, size_t length);
	void                   *random_context;
	char                    why[200];
} ncfg_peap_inner_t;

/* An inner method for IDENTITY and PASSWORD (UTF-8, PASSWORD_LENGTH bytes). 1, or 0
 * with WHY where the identity is empty or too long or the password is not UTF-8 or
 * longer than MSCHAPv2 hashes. */
int ncfg_peap_inner_init(ncfg_peap_inner_t *inner, const char *identity, const char *password,
    size_t password_length);

/* The plaintext of one record out of the tunnel, IN, taken; the answer, compressed
 * as it arrived, into OUT. MORE with OUT to send (where OUT_LENGTH is 0, nothing);
 * DONE with OUT the last; FAILED with WHY, and OUT, where not empty, a Result TLV
 * of Failure the tunnel may send before it gives up. */
ncfg_eap_tunnel_step_t ncfg_peap_inner_receive(ncfg_peap_inner_t *inner, const uint8_t *in,
    size_t in_length, uint8_t *out, size_t out_cap, size_t *out_length);

/* Everything secret wiped; INNER is then as new, to be initialised again. */
void ncfg_peap_inner_clear(ncfg_peap_inner_t *inner);

#endif
