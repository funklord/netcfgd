/*
 * ft.h -- 802.11r's fast transition, the station's side: by a passphrase, FT-PSK, and by
 * SAE, FT-SAE, each with management frames protected where its way says so (project.md
 * 10.1112 and 10.1113, 0348's fifth step).
 *
 * WHAT IT IS
 *   The key hierarchy (802.11-2020 12.7.1.7) and the elements of the two exchanges:
 *   the first association in a mobility domain, whose 4-way handshake `wpa.h` does with
 *   PMK-R1 as its PMK, and the transition itself -- an authentication of algorithm 2
 *   and a reassociation, each carrying an RSN, a mobility domain and an FT element, the
 *   second signed (13.8.4, 13.8.5). Bytes in, bytes and keys out: it opens no socket and
 *   keeps no list, so a test, a fuzzer and the station drive the same code.
 *
 * WHAT IT IS NOT
 *   **No cryptography**: HMAC-SHA256, SHA-256, AES-128-CMAC and the key unwrapping are
 *   `ncfg_wpa_crypto_t`'s, from Mbed TLS (0348's first condition). Nor over the
 *   distribution system: netcfgd's access points do it over the air (`ft_over_ds=0`).
 *
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **A key is handed out once** (KRACK's FT case): an exchange is spent when its keys
 *   are read out of the reassociation answer, its nonce cleared, and a second answer is
 *   refused, however well signed. **The answer is the one asked for**: its nonces, its
 *   key holders and its mobility domain are ours, and its MIC is checked before
 *   anything it carries is read.
 */
#ifndef NCFG_FT_H
#define NCFG_FT_H

#include "ncfg/wpa.h"

#include <stddef.h>
#include <stdint.h>

#define NCFG_FT_NAME_LEN 16u
#define NCFG_FT_R0KH_MAX 48u
/* An element whole: the mobility domain's id, length, its id and capability byte. */
#define NCFG_FT_MOBILITY_LEN 5u
/* The elements one transition frame of ours carries: an RSN element with a PMKID and a
 * management cipher, the mobility domain, an FT element with both key holders' names, and
 * an RSNXE. */
#define NCFG_FT_ELEMENTS_MAX \
	(44u + NCFG_FT_MOBILITY_LEN + 2u + 82u + 8u + 2u + NCFG_FT_R0KH_MAX + NCFG_WPA_RSNX_MAX)

/* What an FT element says (9.4.2.47), pointing into it. */
typedef struct {
	uint8_t        element_count; /* of the MIC control: how many elements the MIC covers */
	uint8_t        rsnx_used;
	const uint8_t *mic;           /* 16 */
	const uint8_t *anonce;        /* 32 */
	const uint8_t *snonce;        /* 32 */
	const uint8_t *r1kh;          /* 6, or NULL */
	const uint8_t *r0kh;          /* 1 to 48, or NULL */
	size_t         r0kh_length;
	const uint8_t *gtk;           /* the subelement's body: key info 2, length 1, RSC 8, the key wrapped */
	size_t         gtk_length;
	const uint8_t *igtk;          /* key id 2, IPN 6, length 1, the key wrapped */
	size_t         igtk_length;
} ncfg_ft_element_t;

/* ELEMENT whole, id and length included. 0 where it is no FT element or a subelement runs
 * past its end or names a key holder of a length the standard does not have. */
int ncfg_ft_element_read(const uint8_t *element, size_t length, ncfg_ft_element_t *out);

/* The elements of a management frame's body that FT reads, each whole. */
typedef struct {
	const uint8_t *rsn;
	size_t         rsn_length;
	const uint8_t *mobility;      /* 5 bytes */
	const uint8_t *ft;
	size_t         ft_length;
	const uint8_t *rsnx;
	size_t         rsnx_length;
	const uint8_t *ric;           /* the first RIC data element, which this side never asks for */
} ncfg_ft_elements_t;

/* 0 where an element runs past the end, or one of them is there twice. */
int ncfg_ft_elements_read(const uint8_t *body, size_t length, ncfg_ft_elements_t *out);

/* The RSN element's one PMKID, 1 with *NAME pointing at it; 0 where it has none or more. */
int ncfg_ft_rsn_name(const uint8_t *rsn, size_t length, const uint8_t **name);

/* Whether two RSN elements say the same once their PMKIDs are set aside: message 3's,
 * which names PMKR1Name, against the beacon's, which names none (12.7.6.4). */
int ncfg_ft_rsn_same(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length);

/* The first level of keys, held for as long as the mobility domain is: PMK-R0 and what
 * names it, what every PMK-R1 is made with, and the way every exchange of it is held. */
typedef struct {
	ncfg_wpa_ft_way_t way;
	uint8_t pmk_r0[NCFG_WPA_PMK_LEN];
	uint8_t r0_name[NCFG_FT_NAME_LEN];
	uint8_t mobility[NCFG_FT_MOBILITY_LEN]; /* the access point's element, whole */
	uint8_t r0kh[NCFG_FT_R0KH_MAX];
	size_t  r0kh_length;
	uint8_t own[6];                          /* S0KH-ID and S1KH-ID: this station's address */
} ncfg_ft_root_t;

/*
 * PMK-R0 and PMKR0Name from XXKEY (12.7.1.7.3) -- the passphrase's PMK for AKM 4, SAE's for
 * AKM 9, both by SHA-256: KDF-384 of it with "FT-R0" over the SSID, the mobility domain's id,
 * R0KH-ID and S0KH-ID -- held with WAY. 1, or 0 where the crypto refused, WAY is no fast
 * transition's, or a length is not the standard's.
 */
int ncfg_ft_root(const ncfg_wpa_crypto_t *crypto, const ncfg_wpa_ft_way_t *way,
    const uint8_t xxkey[NCFG_WPA_PMK_LEN], const uint8_t *ssid, size_t ssid_length,
    const uint8_t mobility[NCFG_FT_MOBILITY_LEN], const uint8_t *r0kh, size_t r0kh_length, const uint8_t own[6],
    ncfg_ft_root_t *out);

/* PMK-R1 and PMKR1Name for the access point R1KH (12.7.1.7.4). */
int ncfg_ft_r1(const ncfg_wpa_crypto_t *crypto, const ncfg_ft_root_t *root, const uint8_t r1kh[6],
    uint8_t pmk_r1[NCFG_WPA_PMK_LEN], uint8_t r1_name[NCFG_FT_NAME_LEN]);

/* The PTK of PMK_R1 (12.7.1.7.5): KDF-384 with "FT-PTK" over SNonce, ANonce, the BSSID and
 * this station's address, in that order -- KCK, KEK and TK, 16 bytes each, for CCMP. */
int ncfg_ft_ptk(const ncfg_wpa_crypto_t *crypto, const uint8_t pmk_r1[NCFG_WPA_PMK_LEN],
    const uint8_t snonce[NCFG_WPA_NONCE_LEN], const uint8_t anonce[NCFG_WPA_NONCE_LEN], const uint8_t bssid[6],
    const uint8_t own[6], ncfg_wpa_keys_t *out);

/*
 * One transition, from its authentication to its keys. Begun with a fresh SNonce for the
 * access point it moves to; spent once the keys are read out of the answer.
 */
typedef struct {
	const ncfg_wpa_crypto_t *crypto;
	const ncfg_ft_root_t    *root;
	uint8_t                  target[6];
	uint8_t                  snonce[NCFG_WPA_NONCE_LEN];
	uint8_t                  anonce[NCFG_WPA_NONCE_LEN];
	uint8_t                  r1kh[6];
	uint8_t                  pmk_r1[NCFG_WPA_PMK_LEN];
	uint8_t                  r1_name[NCFG_FT_NAME_LEN];
	ncfg_wpa_keys_t          keys;
	int                      answered;  /* the authentication's answer read */
	int                      spent;     /* the keys read out: nothing more is taken */
	uint8_t                  request[NCFG_FT_ELEMENTS_MAX]; /* the reassociation's elements, signed */
	size_t                   request_length;
} ncfg_ft_t;

/* What a reassociation answer gave: the group key, and the management one where it came. */
typedef struct {
	uint8_t gtk[NCFG_WPA_TK_LEN];
	uint8_t gtk_index;             /* 1 to 3 */
	uint8_t gtk_rsc[6];
	int     management;
	uint8_t igtk[NCFG_WPA_IGTK_LEN];
	uint8_t igtk_index;            /* 4 or 5 */
	uint8_t igtk_pn[6];
	uint8_t ft[NCFG_WPA_ELEMENT_MAX]; /* the answer's FT element whole, for message 2 of a later 4-way */
	size_t  ft_length;
} ncfg_ft_group_t;

/*
 * Begun for TARGET: a fresh SNonce, and the authentication's elements into OUT of CAP --
 * the RSN element naming PMKR0Name, the mobility domain, an FT element with the SNonce and
 * R0KH-ID (13.8.2), and the way's RSNXE where it has one. Their length, or 0 with WHY.
 */
size_t ncfg_ft_begin(ncfg_ft_t *ft, const ncfg_wpa_crypto_t *crypto, const ncfg_ft_root_t *root,
    const uint8_t target[6], uint8_t *out, size_t cap, char *why, size_t why_size);

/*
 * The authentication answer's elements, BODY after its six fixed bytes. Their PMKID is
 * PMKR0Name, their mobility domain ours, their SNonce and R0KH-ID ours, and they name
 * R1KH-ID and an ANonce; from those, PMK-R1 and the PTK, and the reassociation's elements
 * with their MIC (seq 5), in `request` -- the RSNXE among them, counted and said used,
 * where the way has one (13.8.4). 1, or 0 with WHY.
 */
int ncfg_ft_answered(ncfg_ft_t *ft, const uint8_t *body, size_t length, char *why, size_t why_size);

/*
 * The reassociation answer's elements: signed with the PTK's KCK (seq 6) over the elements
 * its MIC control counts, naming PMKR1Name, our mobility domain, our nonces and both key
 * holders; its group key unwrapped with the KEK into OUT, and its management group key,
 * which a way protecting management frames requires. The exchange is spent either way: a
 * second answer is refused. 1, or 0 with WHY.
 */
int ncfg_ft_finished(ncfg_ft_t *ft, const uint8_t *body, size_t length, ncfg_ft_group_t *out, char *why,
    size_t why_size);

/* Every key of FT, the exchange's or the root's, cleared. */
void ncfg_ft_forget(ncfg_ft_t *ft);
void ncfg_ft_root_forget(ncfg_ft_root_t *root);

#endif /* NCFG_FT_H */
