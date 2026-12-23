/*
 * SAE, WPA3-Personal's authentication (IEEE 802.11-2020 12.4), on group 19:
 * the dragonfly exchange over NIST P-256 (project.md 10.1099, decision 0348's
 * third step).
 *
 * WHAT IS HERE
 *   The arithmetic of the exchange, in `sae_crypto.c`, which with `crypto.c`
 *   is the only file that sees Mbed TLS: the password element by hash to
 *   element (H2E, 12.4.4.2.3) or by hunting and pecking (12.4.4.2.2), the
 *   commit, the shared secret and the keys it gives, and the confirm. Every
 *   field and curve operation is the library's; what is written here is the
 *   protocol round them, as 0348 asks.
 *
 * WHAT IS NOT
 *   Frames, the state machine and anti-clogging tokens are the station's
 *   (`sae.c`), and nothing here speaks to a radio.
 *
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **The password does not show in time** (Dragonblood, CVE-2019-9494): hunting
 *   and pecking runs forty rounds whatever round found the element, tests
 *   each candidate's square root blinded by a random residue and non-residue,
 *   and selects with masks rather than branches. H2E has no loop at all.
 *   **A peer's commit is checked before it is used** (CVE-2019-9496 and the
 *   invalid-curve attack): its scalar lies strictly between 1 and the order,
 *   its element on the curve and not the identity, and a shared point at
 *   infinity is refused. **A commit reflected back is refused** by the caller,
 *   which compares it with its own.
 */
#ifndef NCFG_SAE_H
#define NCFG_SAE_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_SAE_GROUP          19u
#define NCFG_SAE_SCALAR_LEN     32u
#define NCFG_SAE_ELEMENT_LEN    64u /* x and y, big-endian, 32 bytes each */
#define NCFG_SAE_KCK_LEN        32u
#define NCFG_SAE_PMK_LEN        32u
#define NCFG_SAE_PMKID_LEN      16u
#define NCFG_SAE_CONFIRM_LEN    32u
#define NCFG_SAE_PASSWORD_MAX   256u

/* The password's own point for a network, PT (H2E): from the SSID and the
 * password alone, so it is the same for every access point of the network
 * and may be kept while the password stands. 1, or 0 where it cannot be. */
int ncfg_sae_pt(const uint8_t *ssid, size_t ssid_length, const char *password,
    size_t password_length, uint8_t pt[NCFG_SAE_ELEMENT_LEN]);

/* The password element between two addresses, from PT (H2E). */
int ncfg_sae_pwe_from_pt(const uint8_t pt[NCFG_SAE_ELEMENT_LEN], const uint8_t a[6],
    const uint8_t b[6], uint8_t pwe[NCFG_SAE_ELEMENT_LEN]);

/* The same by hunting and pecking, which an access point not offering H2E
 * asks for: forty rounds always, in constant time as far as the library's
 * field operations are. */
int ncfg_sae_pwe_hunt(const char *password, size_t password_length, const uint8_t a[6],
    const uint8_t b[6], uint8_t pwe[NCFG_SAE_ELEMENT_LEN]);

/* This side's commit: a random RAND kept for ncfg_sae_keys, and the scalar
 * and element sent. */
int ncfg_sae_commit(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], uint8_t rand[NCFG_SAE_SCALAR_LEN],
    uint8_t scalar[NCFG_SAE_SCALAR_LEN], uint8_t element[NCFG_SAE_ELEMENT_LEN]);

/* The same with RAND and MASK given, for a known-answer test (Annex J.10); never
 * for a real exchange, where both are fresh. */
int ncfg_sae_commit_from(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], const uint8_t rand[NCFG_SAE_SCALAR_LEN],
    const uint8_t mask[NCFG_SAE_SCALAR_LEN], uint8_t scalar[NCFG_SAE_SCALAR_LEN],
    uint8_t element[NCFG_SAE_ELEMENT_LEN]);

/* The peer's commit taken: checked (a scalar strictly between 1 and the order,
 * an element on the curve), the shared secret, and from it KCK, PMK and PMKID.
 * 0 where the peer's commit is not one, or the secret is the identity. */
int ncfg_sae_keys(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], const uint8_t rand[NCFG_SAE_SCALAR_LEN],
    const uint8_t own_scalar[NCFG_SAE_SCALAR_LEN], const uint8_t peer_scalar[NCFG_SAE_SCALAR_LEN],
    const uint8_t peer_element[NCFG_SAE_ELEMENT_LEN], uint8_t kck[NCFG_SAE_KCK_LEN],
    uint8_t pmk[NCFG_SAE_PMK_LEN], uint8_t pmkid[NCFG_SAE_PMKID_LEN]);

/* A confirm: HMAC-SHA256 under KCK over the send-confirm counter, little-endian,
 * then scalar 1, element 1, scalar 2, element 2. This side's sends its own
 * commit first; the peer's is checked with the two the other way round. */
int ncfg_sae_confirm(const uint8_t kck[NCFG_SAE_KCK_LEN], uint16_t send_confirm,
    const uint8_t scalar1[NCFG_SAE_SCALAR_LEN], const uint8_t element1[NCFG_SAE_ELEMENT_LEN],
    const uint8_t scalar2[NCFG_SAE_SCALAR_LEN], const uint8_t element2[NCFG_SAE_ELEMENT_LEN],
    uint8_t out[NCFG_SAE_CONFIRM_LEN]);

/* ------------------------------------------------------------------------ *
 * OWE, Opportunistic Wireless Encryption (RFC 8110; IEEE 802.11-2020 12.12), on
 * group 19: an open network's traffic encrypted by a Diffie-Hellman exchange in the
 * association (project.md 10.1102). Its arithmetic is here, beside SAE's, as it is
 * the same curve and library.
 * ------------------------------------------------------------------------ */

#define NCFG_OWE_PUBLIC_LEN 32u /* the x coordinate alone, as OWE's element carries it */

/* A fresh key pair: PRIVATE kept for ncfg_owe_pmk, PUBLIC sent. 1, or 0. */
int ncfg_owe_keypair(uint8_t private_key[NCFG_SAE_SCALAR_LEN], uint8_t public_x[NCFG_OWE_PUBLIC_LEN]);

/* The other side's public key taken (checked to be a point of the curve) -- the
 * access point's where OURS_IS_CLIENT, as a station's always is -- and from the shared
 * secret's x the PMK and PMKID (RFC 8110 4.4): prk = HKDF-Extract(C | A |
 * group, z), PMK = HKDF-Expand(prk, "OWE Key Generation", 32), PMKID the first 16
 * bytes of SHA-256(C | A). 0 where theirs is no point, or the secret the identity. */
int ncfg_owe_pmk(const uint8_t private_key[NCFG_SAE_SCALAR_LEN], const uint8_t client_x[NCFG_OWE_PUBLIC_LEN],
    const uint8_t ap_x[NCFG_OWE_PUBLIC_LEN], int ours_is_client, uint8_t pmk[NCFG_SAE_PMK_LEN],
    uint8_t pmkid[NCFG_SAE_PMKID_LEN]);

/* ------------------------------------------------------------------------ *
 * The exchange, as a station sees it (`sae.c`): frames and the state they move
 * ------------------------------------------------------------------------ */

/* The arithmetic above as the exchange takes it, so a fuzz target can stand in
 * for it as `ncfg_wpa_crypto_t` is stood in for. Each answers 1, or 0. */
typedef struct {
	int (*pwe_from_pt)(const uint8_t pt[NCFG_SAE_ELEMENT_LEN], const uint8_t a[6], const uint8_t b[6],
	    uint8_t pwe[NCFG_SAE_ELEMENT_LEN]);
	int (*pwe_hunt)(const char *password, size_t password_length, const uint8_t a[6],
	    const uint8_t b[6], uint8_t pwe[NCFG_SAE_ELEMENT_LEN]);
	int (*commit)(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], uint8_t rand[NCFG_SAE_SCALAR_LEN],
	    uint8_t scalar[NCFG_SAE_SCALAR_LEN], uint8_t element[NCFG_SAE_ELEMENT_LEN]);
	int (*keys)(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], const uint8_t rand[NCFG_SAE_SCALAR_LEN],
	    const uint8_t own_scalar[NCFG_SAE_SCALAR_LEN], const uint8_t peer_scalar[NCFG_SAE_SCALAR_LEN],
	    const uint8_t peer_element[NCFG_SAE_ELEMENT_LEN], uint8_t kck[NCFG_SAE_KCK_LEN],
	    uint8_t pmk[NCFG_SAE_PMK_LEN], uint8_t pmkid[NCFG_SAE_PMKID_LEN]);
	int (*confirm)(const uint8_t kck[NCFG_SAE_KCK_LEN], uint16_t send_confirm,
	    const uint8_t scalar1[NCFG_SAE_SCALAR_LEN], const uint8_t element1[NCFG_SAE_ELEMENT_LEN],
	    const uint8_t scalar2[NCFG_SAE_SCALAR_LEN], const uint8_t element2[NCFG_SAE_ELEMENT_LEN],
	    uint8_t out[NCFG_SAE_CONFIRM_LEN]);
} ncfg_sae_crypto_t;

/* Mbed TLS's, the functions above. */
const ncfg_sae_crypto_t *ncfg_sae_crypto(void);

/* Authentication frames' status codes the exchange reads or sends (9.4.1.9). */
#define NCFG_SAE_STATUS_SUCCESS          0u
#define NCFG_SAE_STATUS_TOKEN_REQUIRED   76u
#define NCFG_SAE_STATUS_GROUP_UNSUPPORTED 77u
#define NCFG_SAE_STATUS_HASH_TO_ELEMENT  126u

/* An anti-clogging token as long as an access point may make one. */
#define NCFG_SAE_TOKEN_MAX 64u
/* The largest body this side sends: a commit with a token in its container. */
#define NCFG_SAE_BODY_MAX (2u + NCFG_SAE_SCALAR_LEN + NCFG_SAE_ELEMENT_LEN + 3u + NCFG_SAE_TOKEN_MAX)
/* Tokens taken, and commits answered again, before the exchange is given up:
 * dot11RSNASAESync's default. */
#define NCFG_SAE_SYNC_MAX 5u

typedef enum {
	NCFG_SAE_NOTHING = 0,
	NCFG_SAE_COMMITTED,  /* our commit sent */
	NCFG_SAE_CONFIRMED,  /* theirs taken, our confirm sent */
	NCFG_SAE_ACCEPTED,   /* theirs checked: PMK and PMKID stand */
	NCFG_SAE_FAILED
} ncfg_sae_state_t;

typedef struct {
	const ncfg_sae_crypto_t *crypto;
	ncfg_sae_state_t         state;
	int                      h2e;
	uint8_t                  own[6];
	uint8_t                  peer[6];
	uint8_t                  pwe[NCFG_SAE_ELEMENT_LEN];
	uint8_t                  rand[NCFG_SAE_SCALAR_LEN];
	uint8_t                  scalar[NCFG_SAE_SCALAR_LEN];
	uint8_t                  element[NCFG_SAE_ELEMENT_LEN];
	uint8_t                  peer_scalar[NCFG_SAE_SCALAR_LEN];
	uint8_t                  peer_element[NCFG_SAE_ELEMENT_LEN];
	uint8_t                  kck[NCFG_SAE_KCK_LEN];
	uint8_t                  pmk[NCFG_SAE_PMK_LEN];
	uint8_t                  pmkid[NCFG_SAE_PMKID_LEN];
	uint8_t                  token[NCFG_SAE_TOKEN_MAX];
	size_t                   token_length;
	uint16_t                 send_confirm;
	unsigned                 sync;
} ncfg_sae_t;

typedef enum {
	NCFG_SAE_IGNORE = 0, /* nothing to send; the frame was not this exchange's */
	NCFG_SAE_SEND,       /* REPLY goes to the access point */
	NCFG_SAE_DONE,       /* accepted: SAE.pmk and SAE.pmkid stand */
	NCFG_SAE_FAIL        /* the exchange is over, WHY says why */
} ncfg_sae_verdict_t;

typedef struct {
	ncfg_sae_verdict_t verdict;
	uint16_t           seq;     /* of REPLY: 1 a commit, 2 a confirm */
	uint16_t           status;  /* of REPLY */
	uint8_t            reply[NCFG_SAE_BODY_MAX];
	size_t             reply_length;
	char               why[200];
} ncfg_sae_outcome_t;

/*
 * The exchange begun with the access point PEER: the password element from PT
 * where H2E (status 126), else by hunting and pecking from the password, and our
 * first commit in OUT. PT is NULL without H2E. SAE is zeroed first and holds no
 * pointer into the arguments.
 */
int ncfg_sae_begin(ncfg_sae_t *sae, const ncfg_sae_crypto_t *crypto, const char *password,
    size_t password_length, const uint8_t *pt, const uint8_t own[6], const uint8_t peer[6], int h2e,
    ncfg_sae_outcome_t *out);

/* An authentication frame of the access point's, its SEQ, STATUS and the BODY
 * after them, taken. */
void ncfg_sae_receive(ncfg_sae_t *sae, uint16_t seq, uint16_t status, const uint8_t *body,
    size_t length, ncfg_sae_outcome_t *out);

/* Every secret SAE holds, zeroed. */
void ncfg_sae_clear(ncfg_sae_t *sae);

#endif
