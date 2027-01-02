/*
 * wpa.h -- WPA2-Personal's key exchange, the station's side of it (0348, step 2).
 *
 * WHAT IT IS
 *   Frames in, frames and keys out. An EAPOL-Key frame from the access point is
 *   handed to `ncfg_wpa_receive`, which says what to send back and which keys to
 *   give the kernel, in that order. It opens no socket, reads no clock and keeps
 *   no list, so a test, a fuzzer and a daemon drive the same code.
 *
 * WHAT IT IS NOT
 *   **No cryptography.** The hash, the key derivation and the key unwrapping are
 *   the caller's, in `ncfg_wpa_crypto_t`, from a library with an audit history
 *   of its own: 0348's first condition. What is here is the protocol round them.
 *   Nor does it speak to the radio: CCMP is the kernel's.
 *
 * WHAT IT JOINS
 *   A network whose group and pairwise cipher are CCMP, by a passphrase
 *   (00-0F-AC:2). TKIP, SAE, 802.1X and a network that requires protected
 *   management frames are said to be none of it by `ncfg_wpa_offered`.
 *
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **A key is handed out once** (KRACK, CVE-2017-13077 to -13081). Giving the
 *   kernel a key it has starts the packet number over, and a number used twice
 *   gives away what was sent. So a message 3 sent again is answered again and
 *   installs nothing, pairwise or group, and a key is never read back from memory
 *   that was cleared. **A frame nobody signed changes nothing in force**: message
 *   1 has no MIC, so what it begins is held apart until a message 3 proves it.
 *   **The network is the one that was seen**: the elements message 3 carries have
 *   to be those of the beacon, byte for byte, or somebody took a cipher off it.
 */
#ifndef NCFG_WPA_H
#define NCFG_WPA_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_WPA_PMK_LEN 32u
#define NCFG_WPA_NONCE_LEN 32u
#define NCFG_WPA_TK_LEN 16u
/* An element's id, its length and at most 255 bytes. */
#define NCFG_WPA_ELEMENT_MAX 257u
/* A frame of this side's: the header, the descriptor and one element. */
#define NCFG_WPA_REPLY_MAX (4u + 95u + NCFG_WPA_ELEMENT_MAX)

/* Each answers 1, or 0 where it could not -- which for `key_unwrap` is also
 * where the wrapped bytes were not wrapped by that key. */
typedef struct {
	/* HMAC-SHA1, 20 bytes. */
	int (*hmac_sha1)(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
	    size_t length, uint8_t out[20]);
	/* RFC 3394 with a 128-bit key: LENGTH bytes in, LENGTH - 8 out. */
	int (*key_unwrap)(void *context, const uint8_t key[16], const uint8_t *wrapped, size_t length,
	    uint8_t *out);
	/* PBKDF2 over HMAC-SHA1, 4096 rounds, 32 bytes. */
	int (*pbkdf2_sha1)(void *context, const char *passphrase, size_t passphrase_length,
	    const uint8_t *ssid, size_t ssid_length, uint8_t out[NCFG_WPA_PMK_LEN]);
	int (*random)(void *context, uint8_t *out, size_t length);
	void *context;
	/* WPA3-Personal's (AKM 00-0F-AC:8, 10.1099), after the context so that a table
	 * of WPA2's alone leaves them NULL: HMAC-SHA256, 32 bytes, and AES-128-CMAC,
	 * 16. An exchange begun for AKM 8 with either NULL is refused. */
	int (*hmac_sha256)(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
	    size_t length, uint8_t out[32]);
	int (*aes_cmac)(void *context, const uint8_t key[16], const uint8_t *data, size_t length,
	    uint8_t out[16]);
	/* Fast transition's (AKM 00-0F-AC:4, 10.1112), last for the same reason: SHA-256,
	 * 32 bytes, for the names of its keys. An FT exchange with it NULL is refused. */
	int (*sha256)(void *context, const uint8_t *data, size_t length, uint8_t out[32]);
} ncfg_wpa_crypto_t;

/* The two ways in this side knows (9.4.2.24.3): a passphrase, and SAE. */
#define NCFG_WPA_AKM_PSK 2u
#define NCFG_WPA_AKM_SAE 8u
/* OWE's (10.1102): an open network's, keyed by Diffie-Hellman in the association. */
#define NCFG_WPA_AKM_OWE 18u
/* 802.1X's (10.1105), the PMK the first 32 bytes of EAP's MSK: AKM 1 keyed as a
 * passphrase's network is, and AKM 5 as SAE's, protected management frames required. */
#define NCFG_WPA_AKM_8021X        1u
#define NCFG_WPA_AKM_8021X_SHA256 5u
/* 802.11r's fast transition by a passphrase (10.1112, `ft.h`): AKM 4, keyed by the FT key
 * hierarchy from the passphrase's PMK, its frames of descriptor version 3. */
#define NCFG_WPA_AKM_FT_PSK 4u
/* And by SAE (10.1113): AKM 9, SAE's PMK as the key hierarchy's XXKey, its frames of
 * descriptor version 0, as SAE's are, and management frames protected always. */
#define NCFG_WPA_AKM_FT_SAE 9u
/* And by 802.1X (10.1212): AKM 3, the second 32 bytes of EAP's MSK as XXKey, its frames of
 * descriptor version 3, and management frames protected wherever the access point can. */
#define NCFG_WPA_AKM_FT_8021X 3u
/* An RSN extension element whole, as SAE's hash to element says it: id, length, a byte. */
#define NCFG_WPA_RSNX_MAX 8u
/* A management group key, BIP-CMAC-128's: 16 bytes, numbered 4 or 5. */
#define NCFG_WPA_IGTK_LEN 16u

/* Mbed TLS's, which this build links (10.1090): the table a station is handed. */
const ncfg_wpa_crypto_t *ncfg_wpa_crypto(void);

/* An EAPOL-Key frame, its fields pointing into the bytes it was read from. */
typedef struct {
	uint16_t       info;
	uint16_t       key_length;
	const uint8_t *replay;   /* 8 */
	const uint8_t *nonce;    /* 32 */
	const uint8_t *rsc;      /* 8 */
	const uint8_t *mic;      /* 16 */
	const uint8_t *data;
	size_t         data_length;
	size_t         length;   /* the whole frame, without what padded it */
} ncfg_wpa_frame_t;

#define NCFG_WPA_INFO_VERSION   0x0007u
#define NCFG_WPA_INFO_PAIRWISE  0x0008u
#define NCFG_WPA_INFO_INSTALL   0x0040u
#define NCFG_WPA_INFO_ACK       0x0080u
#define NCFG_WPA_INFO_MIC       0x0100u
#define NCFG_WPA_INFO_SECURE    0x0200u
#define NCFG_WPA_INFO_ERROR     0x0400u
#define NCFG_WPA_INFO_REQUEST   0x0800u
#define NCFG_WPA_INFO_ENCRYPTED 0x1000u
#define NCFG_WPA_INFO_SMK       0x2000u

/*
 * Read the bytes of one EAPOL frame, from the 802.1X header on. 1 with FRAME
 * filled in, or 0 where it is no EAPOL-Key frame of RSN's, or says it is longer
 * than it is. The fields are the sender's word until a MIC is checked.
 */
int ncfg_wpa_frame_read(const uint8_t *bytes, size_t length, ncfg_wpa_frame_t *frame);

/*
 * Whether a network is one this joins, from the RSN element of its beacon, id and
 * length included. 0 with why not in WHY, as the end of a sentence that
 * begins with the network.
 */
int ncfg_wpa_offered(const uint8_t *element, size_t length, char *why, size_t why_size);

/* The RSN element this side asks with, the one it has to repeat in message 2. Its
 * length; `out` holds NCFG_WPA_ELEMENT_MAX. */
size_t ncfg_wpa_element(uint8_t *out);

/* The same for SAE (10.1099): AKM 8, protected management frames capable and
 * required, and BIP-CMAC-128 for them. */
size_t ncfg_wpa_element_sae(uint8_t *out);

/* One of the elements above, LENGTH of it, with PMKID as its one PMKID (the PMKSA cache's,
 * 10.1139): its new length, or 0 for an element of another shape. */
size_t ncfg_wpa_element_pmkid(uint8_t *out, size_t length, const uint8_t pmkid[16]);

/* OWE's RSN element and offer check (10.1102), as SAE's are, AKM 18. */
size_t ncfg_wpa_element_owe(uint8_t *out);
int ncfg_wpa_offered_owe(const uint8_t *element, size_t length, char *why, size_t why_size);

/*
 * 802.1X's (10.1105): whether a beacon's RSN element offers it, CCMP both ways, and by
 * which AKM -- 5 where it is offered with protected management frames at least capable,
 * else 1 where they are not required. 1 with *AKM, or 0 with WHY. And the element this
 * side asks with for AKM: 1's as a passphrase's network's, 5's as SAE's.
 */
int ncfg_wpa_offered_eap(const uint8_t *element, size_t length, unsigned *akm, char *why, size_t why_size);
size_t ncfg_wpa_element_eap(uint8_t *out, unsigned akm);

/*
 * Fast transition's (10.1112, 10.1113): whether a beacon's RSN element offers AKM, FT-PSK's
 * 4 or FT-SAE's 9, with CCMP both ways -- and for AKM 9 protected management frames at
 * least capable. 1 with *MANAGEMENT whether the exchange protects them: always for AKM 9,
 * and for AKM 4 where the access point requires it; or 0 with WHY. And the element this
 * side asks with for AKM, SAE's where MANAGEMENT, with NAME as its one PMKID where it is
 * not NULL -- PMKR0Name in the authentication, PMKR1Name in the reassociation and message 2.
 */
int ncfg_wpa_offered_ft(const uint8_t *element, size_t length, unsigned akm, int *management, char *why,
    size_t why_size);
size_t ncfg_wpa_element_ft(uint8_t *out, unsigned akm, int management, const uint8_t *name);

/*
 * How one fast transition's exchanges are held (10.1113): AKM 4 or 9, whether management
 * frames are protected, and the RSNXE the association carried, whole -- SAE's hash to
 * element says it, and then it is in message 2 and the reassociation too -- or none.
 */
typedef struct {
	unsigned akm;
	int      management;
	uint8_t  rsnx[NCFG_WPA_RSNX_MAX];
	size_t   rsnx_length;
} ncfg_wpa_ft_way_t;

/* Whether a beacon's RSN element offers SAE this side can join: CCMP both ways,
 * AKM 8 among those offered, and protected management frames at least capable.
 * 1, or 0 with WHY. */
int ncfg_wpa_offered_sae(const uint8_t *element, size_t length, char *why, size_t why_size);

typedef struct {
	uint8_t kck[16];
	uint8_t kek[16];
	uint8_t tk[NCFG_WPA_TK_LEN];
	uint8_t anonce[NCFG_WPA_NONCE_LEN];
} ncfg_wpa_keys_t;

/* One association's exchange. Nothing in it is for a caller to read. */
typedef struct {
	const ncfg_wpa_crypto_t *crypto;
	uint8_t                  pmk[NCFG_WPA_PMK_LEN];
	uint8_t                  own[6];
	uint8_t                  theirs[6];
	uint8_t                  asked[NCFG_WPA_ELEMENT_MAX];
	size_t                   asked_length;
	uint8_t                  seen[NCFG_WPA_ELEMENT_MAX];
	size_t                   seen_length;
	uint8_t                  replay[8];
	int                      replay_known;
	uint8_t                  snonce[NCFG_WPA_NONCE_LEN];
	int                      snonce_known;
	ncfg_wpa_keys_t          begun;    /* what a message 1 began, proved by nothing yet */
	int                      has_begun;
	ncfg_wpa_keys_t          in_force;
	int                      has_keys;
	uint8_t                  group[4][NCFG_WPA_TK_LEN];
	int                      has_group[4];
	unsigned                 akm;      /* NCFG_WPA_AKM_*: PSK, SAE, OWE, 8021X, 8021X_SHA256 or an FT_ */
	int                      protect;  /* management frames protected: message 3 carries their key */
	uint8_t                  management[2][NCFG_WPA_IGTK_LEN]; /* by number, 4 and 5 */
	int                      has_management[2];
	/* AKM 4's and 9's (10.1112, 10.1113): the PMK above is PMK-R1, and message 3 must name it by
	 * PMKR1Name and repeat the mobility domain and FT elements the association answer
	 * carried. */
	uint8_t                  ft_r1_name[16];
	uint8_t                  ft_mobility[5];
	uint8_t                  ft_element[NCFG_WPA_ELEMENT_MAX];
	size_t                   ft_element_length;
} ncfg_wpa_t;

/* What a frame came to. */
typedef enum {
	NCFG_WPA_IGNORED,  /* nothing to do; `said` is why */
	NCFG_WPA_ANSWER,   /* send the reply, then give the kernel what `pairwise` and `group` say */
	NCFG_WPA_FAILED    /* leave the network: this is not the one that was seen, or the crypto failed */
} ncfg_wpa_verdict_t;

typedef struct {
	ncfg_wpa_verdict_t verdict;
	uint8_t            reply[NCFG_WPA_REPLY_MAX];
	size_t             reply_length;
	int                pairwise;                  /* a pairwise key to install, in `tk` */
	uint8_t            tk[NCFG_WPA_TK_LEN];
	int                group;                     /* a group key to install, in `gtk` */
	uint8_t            gtk[NCFG_WPA_TK_LEN];
	uint8_t            gtk_index;                 /* 1 to 3 */
	uint8_t            gtk_rsc[6];                /* where its packet numbers have got to */
	int                management;                /* a management group key, in `igtk` (AKM 8) */
	uint8_t            igtk[NCFG_WPA_IGTK_LEN];
	uint8_t            igtk_index;                /* 4 or 5 */
	uint8_t            igtk_pn[6];                /* its packet number, as the access point gave it */
	const char        *said;                      /* for the log: never a key, never NULL */
} ncfg_wpa_outcome_t;

/*
 * The key a passphrase and an SSID make: 8 to 63 printable characters, as
 * the standard has it, or the key itself as 64 hex digits. 1, or 0 with a sentence
 * that does not hold the passphrase.
 */
int ncfg_wpa_pmk(const ncfg_wpa_crypto_t *crypto, const char *passphrase, const uint8_t *ssid,
    size_t ssid_length, uint8_t out[NCFG_WPA_PMK_LEN], char *err, size_t err_size);

/*
 * Begin, for one association: ASKED the element the association was asked for
 * with, SEEN the one the access point's beacon carries. Begun afresh for each
 * association, since its replay counter is the association's.
 */
int ncfg_wpa_begin(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto,
    const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t own[6], const uint8_t theirs[6],
    const uint8_t *asked, size_t asked_length, const uint8_t *seen, size_t seen_length);

/*
 * The same for AKM, NCFG_WPA_AKM_PSK as ncfg_wpa_begin or NCFG_WPA_AKM_SAE, whose
 * PMK is SAE's (10.1099): its pairwise key by KDF-SHA256, its MIC by AES-128-CMAC,
 * its frames of descriptor version 0, and a management group key required in
 * message 3, protected management frames being required with it. OWE's (10.1102) is
 * SAE's with HMAC-SHA256 for the MIC. 802.1X's (10.1105): AKM 1 as the passphrase's,
 * and AKM 5 as SAE's but for its frames, of descriptor version 3.
 */
int ncfg_wpa_begin_akm(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto, unsigned akm,
    const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t own[6], const uint8_t theirs[6],
    const uint8_t *asked, size_t asked_length, const uint8_t *seen, size_t seen_length);

/*
 * AKM 4's or 9's, the first association in a mobility domain (10.1112, 10.1113): as
 * ncfg_wpa_begin_akm, WAY's AKM, PMK_R1 the key, R1_NAME its name, MOBILITY and FT the
 * association answer's mobility domain and FT elements, each whole. Message 2 carries the
 * association's RSN element with R1_NAME as its PMKID, then MOBILITY and FT, as 12.7.6.3
 * has it, and WAY's RSNXE where it has one; message 3 a management group key where WAY
 * protects management frames.
 */
int ncfg_wpa_begin_ft(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto, const ncfg_wpa_ft_way_t *way,
    const uint8_t pmk_r1[NCFG_WPA_PMK_LEN], const uint8_t r1_name[16], const uint8_t own[6],
    const uint8_t theirs[6], const uint8_t *seen, size_t seen_length, const uint8_t mobility[5],
    const uint8_t *ft, size_t ft_length);

/*
 * Logged in again on the association held (10.1213): PMK is the key from now on, for the 4-way
 * the access point begins next, and R1_NAME its name where the AKM is a fast transition's (the
 * PMK then PMK-R1), else NULL. The keys in force stay until that exchange changes them, and
 * the replay counter is the association's still. 1, or 0 where R1_NAME is not as the AKM has it.
 */
int ncfg_wpa_logged_in_again(ncfg_wpa_t *wpa, const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t *r1_name);

/*
 * After a fast transition to THEIRS (10.1112): its keys in force without a 4-way, KEYS
 * the transition's PTK, GTK the group key it carried, numbered GTK_INDEX, and IGTK the
 * management one where it carried one (NULL where not), numbered IGTK_INDEX; the exchange
 * begun afresh for that access point as ncfg_wpa_begin_ft, so that its later key frames
 * are read with those keys and none is installed twice. 1, or 0 where any of it cannot be.
 */
int ncfg_wpa_ft_moved(ncfg_wpa_t *wpa, const ncfg_wpa_crypto_t *crypto, const ncfg_wpa_ft_way_t *way,
    const uint8_t pmk_r1[NCFG_WPA_PMK_LEN], const uint8_t r1_name[16], const uint8_t own[6],
    const uint8_t theirs[6], const uint8_t *seen, size_t seen_length, const uint8_t mobility[5],
    const uint8_t *ft, size_t ft_length, const ncfg_wpa_keys_t *keys, const uint8_t gtk[NCFG_WPA_TK_LEN],
    uint8_t gtk_index, const uint8_t *igtk, uint8_t igtk_index);

/* One frame from the access point. OUT is written whole every time, and holds keys:
 * `ncfg_wpa_outcome_forget` when they have gone to the kernel. */
void ncfg_wpa_receive(ncfg_wpa_t *wpa, const uint8_t *bytes, size_t length, ncfg_wpa_outcome_t *out);

void ncfg_wpa_outcome_forget(ncfg_wpa_outcome_t *out);

/* Every key cleared. Nothing can be received until it is begun again. */
void ncfg_wpa_forget(ncfg_wpa_t *wpa);

#endif /* NCFG_WPA_H */
