/*
 * sae_test.c -- SAE's arithmetic on group 19 (project.md 10.1099): IEEE 802.11-2020
 * Annex J.10's known answers, the two sides of an exchange agreeing, a peer's commit
 * that is not one refused; and the station's exchange (`sae.c`) against an access
 * point the test plays, with what ends one. What an access point makes of it is hull's.
 */
#include "ncfg/sae.h"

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

/* IEEE Std 802.11-2020, Annex J.10, as hostapd 2.10's module tests carry it. */
static const uint8_t addr1[6] = { 0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87 };
static const uint8_t addr2[6] = { 0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c };
static const char    password[] = "mekmitasdigoat";
static const uint8_t local_rand[32] = {
	0x99, 0x24, 0x65, 0xfd, 0x3d, 0xaa, 0x3c, 0x60, 0xaa, 0x65, 0x65, 0xb7, 0xf6, 0x2a, 0x2a, 0x7f,
	0x2e, 0x12, 0xdd, 0x12, 0xf1, 0x98, 0xfa, 0xf4, 0xfb, 0xed, 0x89, 0xd7, 0xff, 0x1a, 0xce, 0x94
};
static const uint8_t local_mask[32] = {
	0x95, 0x07, 0xa9, 0x0f, 0x77, 0x7a, 0x04, 0x4d, 0x6a, 0x08, 0x30, 0xb9, 0x1e, 0xa3, 0xd5, 0xdd,
	0x70, 0xbe, 0xce, 0x44, 0xe1, 0xac, 0xff, 0xb8, 0x69, 0x83, 0xb5, 0xe1, 0xbf, 0x9f, 0xb3, 0x22
};
/* The commit's body: the group, 19 little-endian, then the scalar and the element. */
static const uint8_t local_commit[98] = {
	0x13, 0x00, 0x2e, 0x2c, 0x0f, 0x0d, 0xb5, 0x24, 0x40, 0xad, 0x14, 0x6d, 0x96, 0x71, 0x14, 0xce,
	0x00, 0x5c, 0xe1, 0xea, 0xb0, 0xaa, 0x2c, 0x2e, 0x5c, 0x28, 0x71, 0xb7, 0x74, 0xf6, 0xc2, 0x57,
	0x5c, 0x65, 0xd5, 0xad, 0x9e, 0x00, 0x82, 0x97, 0x07, 0xaa, 0x36, 0xba, 0x8b, 0x85, 0x97, 0x38,
	0xfc, 0x96, 0x1d, 0x08, 0x24, 0x35, 0x05, 0xf4, 0x7c, 0x03, 0x53, 0x76, 0xd7, 0xac, 0x4b, 0xc8,
	0xd7, 0xb9, 0x50, 0x83, 0xbf, 0x43, 0x82, 0x7d, 0x0f, 0xc3, 0x1e, 0xd7, 0x78, 0xdd, 0x36, 0x71,
	0xfd, 0x21, 0xa4, 0x6d, 0x10, 0x91, 0xd6, 0x4b, 0x6f, 0x9a, 0x1e, 0x12, 0x72, 0x62, 0x13, 0x25,
	0xdb, 0xe1
};
static const uint8_t peer_commit[98] = {
	0x13, 0x00, 0x59, 0x1b, 0x96, 0xf3, 0x39, 0x7f, 0xb9, 0x45, 0x10, 0x08, 0x48, 0xe7, 0xb5, 0x50,
	0x54, 0x3b, 0x67, 0x20, 0xd8, 0x83, 0x37, 0xee, 0x93, 0xfc, 0x49, 0xfd, 0x6d, 0xf7, 0xe0, 0x8b,
	0x52, 0x23, 0xe7, 0x1b, 0x9b, 0xb0, 0x48, 0xd3, 0x87, 0x3f, 0x20, 0x55, 0x69, 0x53, 0xa9, 0x6c,
	0x91, 0x53, 0x6f, 0xd8, 0xee, 0x6c, 0xa9, 0xb4, 0xa6, 0x8a, 0x14, 0x8b, 0x05, 0x6a, 0x90, 0x9b,
	0xe0, 0x3e, 0x83, 0xae, 0x20, 0x8f, 0x60, 0xf8, 0xef, 0x55, 0x37, 0x85, 0x80, 0x74, 0xdb, 0x06,
	0x68, 0x70, 0x32, 0x39, 0x98, 0x62, 0x99, 0x9b, 0x51, 0x1e, 0x0a, 0x15, 0x52, 0xa5, 0xfe, 0xa3,
	0x17, 0xc2
};
static const uint8_t want_kck[32] = {
	0x1e, 0x73, 0x3f, 0x6d, 0x9b, 0xd5, 0x32, 0x56, 0x28, 0x73, 0x04, 0x33, 0x88, 0x31, 0xb0, 0x9a,
	0x39, 0x40, 0x6d, 0x12, 0x10, 0x17, 0x07, 0x3a, 0x5c, 0x30, 0xdb, 0x36, 0xf3, 0x6c, 0xb8, 0x1a
};
static const uint8_t want_pmk[32] = {
	0x4e, 0x4d, 0xfa, 0xb1, 0xa2, 0xdd, 0x8a, 0xc1, 0xa9, 0x17, 0x90, 0xf9, 0x53, 0xfa, 0xaa, 0x45,
	0x2a, 0xe5, 0xc6, 0x87, 0x3a, 0xb7, 0x5b, 0x63, 0x60, 0x5b, 0xa6, 0x63, 0xf8, 0xa7, 0xfe, 0x59
};
static const uint8_t want_pmkid[16] = {
	0x87, 0x47, 0xa6, 0x00, 0xee, 0xa3, 0xf9, 0xf2, 0x24, 0x75, 0xdf, 0x58, 0xca, 0x1e, 0x54, 0x98
};
/* H2E: SSID "byteme", the password with its identifier "psk4internet" -- HKDF-Extract's
 * input is the two end to end -- and two other addresses. */
static const uint8_t h2e_addr1[6] = { 0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e };
static const uint8_t h2e_addr2[6] = { 0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46 };
static const uint8_t want_h2e_pwe[64] = {
	0xc9, 0x30, 0x49, 0xb9, 0xe6, 0x40, 0x00, 0xf8, 0x48, 0x20, 0x16, 0x49, 0xe9, 0x99, 0xf2, 0xb5,
	0xc2, 0x2d, 0xea, 0x69, 0xb5, 0x63, 0x2c, 0x9d, 0xf4, 0xd6, 0x33, 0xb8, 0xaa, 0x1f, 0x6c, 0x1e,
	0x73, 0x63, 0x4e, 0x94, 0xb5, 0x3d, 0x82, 0xe7, 0x38, 0x3a, 0x8d, 0x25, 0x81, 0x99, 0xd9, 0xdc,
	0x1a, 0x5e, 0xe8, 0x26, 0x9d, 0x06, 0x03, 0x82, 0xcc, 0xbf, 0x33, 0xe6, 0x14, 0xff, 0x59, 0xa0
};

static void the_standards_answers(void)
{
	uint8_t pwe[64];
	uint8_t scalar[32];
	uint8_t element[64];
	uint8_t kck[32];
	uint8_t pmk[32];
	uint8_t pmkid[16];
	uint8_t pt[64];

	check(ncfg_sae_pwe_hunt(password, strlen(password), addr1, addr2, pwe),
	    "hunting and pecking finds a password element");
	check(ncfg_sae_commit_from(pwe, local_rand, local_mask, scalar, element) &&
	        memcmp(scalar, local_commit + 2, 32) == 0 && memcmp(element, local_commit + 34, 64) == 0,
	    "  and the commit is Annex J.10's, scalar and element");
	check(ncfg_sae_keys(pwe, local_rand, scalar, peer_commit + 2, peer_commit + 34, kck, pmk, pmkid),
	    "  the peer's commit is taken");
	check(memcmp(kck, want_kck, 32) == 0, "  and KCK is the standard's");
	check(memcmp(pmk, want_pmk, 32) == 0, "  and PMK");
	check(memcmp(pmkid, want_pmkid, 16) == 0, "  and PMKID");

	check(ncfg_sae_pt((const uint8_t *)"byteme", 6, "mekmitasdigoatpsk4internet", 26, pt) &&
	        ncfg_sae_pwe_from_pt(pt, h2e_addr1, h2e_addr2, pwe) && memcmp(pwe, want_h2e_pwe, 64) == 0,
	    "hash to element gives the standard's password element");
	check(ncfg_sae_pwe_from_pt(pt, h2e_addr2, h2e_addr1, pwe) && memcmp(pwe, want_h2e_pwe, 64) == 0,
	    "  whichever address is named first");
}

/* Two sides, each from its own random values, as an exchange is. */
static int exchange(const uint8_t pwe_a[64], const uint8_t pwe_b[64], uint8_t pmk_a[32], uint8_t pmk_b[32],
    int *confirmed)
{
	uint8_t rand_a[32], rand_b[32], scalar_a[32], scalar_b[32], element_a[64], element_b[64];
	uint8_t kck_a[32], kck_b[32], pmkid_a[16], pmkid_b[16], confirm_a[32], verify_b[32];

	if (!ncfg_sae_commit(pwe_a, rand_a, scalar_a, element_a) ||
	    !ncfg_sae_commit(pwe_b, rand_b, scalar_b, element_b) ||
	    !ncfg_sae_keys(pwe_a, rand_a, scalar_a, scalar_b, element_b, kck_a, pmk_a, pmkid_a) ||
	    !ncfg_sae_keys(pwe_b, rand_b, scalar_b, scalar_a, element_a, kck_b, pmk_b, pmkid_b) ||
	    !ncfg_sae_confirm(kck_a, 1, scalar_a, element_a, scalar_b, element_b, confirm_a) ||
	    !ncfg_sae_confirm(kck_b, 1, scalar_a, element_a, scalar_b, element_b, verify_b)) {
		return 0;
	}
	*confirmed = memcmp(confirm_a, verify_b, 32) == 0 && memcmp(pmkid_a, pmkid_b, 16) == 0;
	return 1;
}

static void two_sides_agree_only_on_one_password(void)
{
	static const uint8_t sta[6] = { 0x02, 0, 0, 0, 0, 0x01 };
	static const uint8_t ap[6] = { 0x02, 0, 0, 0, 0, 0x02 };
	uint8_t              pwe_a[64], pwe_b[64], pt[64], pmk_a[32], pmk_b[32];
	int                  confirmed = 0;

	check(ncfg_sae_pwe_hunt("correct horse", 13, sta, ap, pwe_a) &&
	        ncfg_sae_pwe_hunt("correct horse", 13, ap, sta, pwe_b) && memcmp(pwe_a, pwe_b, 64) == 0,
	    "the two sides hunt the same element");
	check(exchange(pwe_a, pwe_b, pmk_a, pmk_b, &confirmed) && memcmp(pmk_a, pmk_b, 32) == 0 &&
	        confirmed,
	    "  and reach one PMK, the station's confirm checked by the access point");
	check(ncfg_sae_pwe_hunt("correct horsf", 13, ap, sta, pwe_b) &&
	        exchange(pwe_a, pwe_b, pmk_a, pmk_b, &confirmed) && memcmp(pmk_a, pmk_b, 32) != 0 && !confirmed,
	    "  and with another password a confirm that does not check");
	check(ncfg_sae_pt((const uint8_t *)"house", 5, "correct horse", 13, pt) &&
	        ncfg_sae_pwe_from_pt(pt, sta, ap, pwe_a) && ncfg_sae_pwe_from_pt(pt, ap, sta, pwe_b) &&
	        exchange(pwe_a, pwe_b, pmk_a, pmk_b, &confirmed) && memcmp(pmk_a, pmk_b, 32) == 0 && confirmed,
	    "hash to element: one PMK from the network's PT");
}

static void a_commit_that_is_none_is_refused(void)
{
	/* r, P-256's order, big-endian. */
	static const uint8_t order[32] = {
		0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
	};
	uint8_t pwe[64], scalar[32], element[64], bad[32], off_curve[64], kck[32], pmk[32], pmkid[16];

	if (!check(ncfg_sae_pwe_hunt(password, strlen(password), addr1, addr2, pwe) &&
	            ncfg_sae_commit_from(pwe, local_rand, local_mask, scalar, element),
	        "a commit to answer")) {
		return;
	}
	memset(bad, 0, sizeof(bad));
	check(!ncfg_sae_keys(pwe, local_rand, scalar, bad, peer_commit + 34, kck, pmk, pmkid),
	    "a peer scalar of 0 is refused");
	bad[31] = 1;
	check(!ncfg_sae_keys(pwe, local_rand, scalar, bad, peer_commit + 34, kck, pmk, pmkid),
	    "  and of 1");
	check(!ncfg_sae_keys(pwe, local_rand, scalar, order, peer_commit + 34, kck, pmk, pmkid),
	    "  and of the order itself");
	memcpy(off_curve, peer_commit + 34, 64);
	off_curve[63] ^= 1u;
	check(!ncfg_sae_keys(pwe, local_rand, scalar, peer_commit + 2, off_curve, kck, pmk, pmkid),
	    "a peer element off the curve is refused (the invalid-curve attack)");
}

/* An access point, played by the test from the arithmetic itself: its element,
 * its commit, and the confirm it would send. */
typedef struct {
	uint8_t pwe[64], rand[32], scalar[32], element[64], kck[32], pmk[32], pmkid[16];
} ap_t;

static const uint8_t sta_mac[6] = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t ap_mac[6] = { 0x02, 0, 0, 0, 0, 0x02 };

static size_t ap_commit(const ap_t *ap, uint8_t body[98])
{
	body[0] = 19;
	body[1] = 0;
	memcpy(body + 2, ap->scalar, 32);
	memcpy(body + 34, ap->element, 64);
	return 98u;
}

static int ap_begin(ap_t *ap, int h2e, const char *pw)
{
	uint8_t pt[64];

	if (h2e) {
		return ncfg_sae_pt((const uint8_t *)"house", 5, pw, strlen(pw), pt) &&
		       ncfg_sae_pwe_from_pt(pt, ap_mac, sta_mac, ap->pwe) &&
		       ncfg_sae_commit(ap->pwe, ap->rand, ap->scalar, ap->element);
	}
	return ncfg_sae_pwe_hunt(pw, strlen(pw), ap_mac, sta_mac, ap->pwe) &&
	       ncfg_sae_commit(ap->pwe, ap->rand, ap->scalar, ap->element);
}

static int sta_begin(ncfg_sae_t *sae, int h2e, ncfg_sae_outcome_t *out)
{
	uint8_t pt[64];

	if (h2e && !ncfg_sae_pt((const uint8_t *)"house", 5, "correct horse", 13, pt)) {
		return 0;
	}
	return ncfg_sae_begin(sae, ncfg_sae_crypto(), "correct horse", 13, h2e ? pt : NULL, sta_mac, ap_mac,
	    h2e, out);
}

/* The whole exchange, the station's commit to the access point's confirm. */
static void the_exchange_runs_whole(int h2e)
{
	ncfg_sae_t         sae;
	ncfg_sae_outcome_t out;
	ap_t               ap;
	uint8_t            body[98];
	uint8_t            confirm[34];
	uint8_t            check_sta[32];
	const uint16_t     status = h2e ? 126u : 0u;
	char               what[96];

	(void)snprintf(what, sizeof(what), "%s: the station commits, status %u",
	    h2e ? "hash to element" : "hunting and pecking", (unsigned)status);
	if (!check(sta_begin(&sae, h2e, &out) && ap_begin(&ap, h2e, "correct horse") &&
	            out.verdict == NCFG_SAE_SEND && out.seq == 1u && out.status == status &&
	            out.reply_length == 98u && out.reply[0] == 19 && out.reply[1] == 0,
	        what)) {
		return;
	}
	check(ncfg_sae_keys(ap.pwe, ap.rand, ap.scalar, out.reply + 2, out.reply + 34, ap.kck, ap.pmk,
	          ap.pmkid),
	    "  and the access point takes it");
	ncfg_sae_receive(&sae, 1, status, body, ap_commit(&ap, body), &out);
	check(out.verdict == NCFG_SAE_SEND && out.seq == 2u && out.reply_length == 34u &&
	        out.reply[0] == 1 && out.reply[1] == 0,
	    "  its commit answered with confirm 1");
	check(ncfg_sae_confirm(ap.kck, 1, sae.scalar, sae.element, ap.scalar, ap.element, check_sta) &&
	        memcmp(check_sta, out.reply + 2, 32) == 0,
	    "  which the access point's own arithmetic checks");
	confirm[0] = 1;
	confirm[1] = 0;
	(void)ncfg_sae_confirm(ap.kck, 1, ap.scalar, ap.element, sae.scalar, sae.element, confirm + 2);
	ncfg_sae_receive(&sae, 2, 0, confirm, sizeof(confirm), &out);
	check(out.verdict == NCFG_SAE_DONE && sae.state == NCFG_SAE_ACCEPTED &&
	        memcmp(sae.pmk, ap.pmk, 32) == 0 && memcmp(sae.pmkid, ap.pmkid, 16) == 0,
	    "  and its confirm ends it with one PMK and PMKID");
	ncfg_sae_clear(&sae);
}

static void what_ends_an_exchange(void)
{
	ncfg_sae_t         sae;
	ncfg_sae_outcome_t out;
	ncfg_sae_outcome_t first;
	ap_t               ap;
	uint8_t            body[98];
	uint8_t            token[2 + 3 + 32];
	uint8_t            confirm[34];
	unsigned           times;

	/* Offered H2E and answered without it: refused, not followed. */
	(void)sta_begin(&sae, 1, &out);
	(void)ap_begin(&ap, 1, "correct horse");
	ncfg_sae_receive(&sae, 1, 0, body, ap_commit(&ap, body), &out);
	check(out.verdict == NCFG_SAE_FAIL && strstr(out.why, "refused rather than followed") != NULL,
	    "a commit made by hash to element answered with status 0 is refused (a downgrade)");

	/* Our own commit sent back. */
	(void)sta_begin(&sae, 0, &first);
	ncfg_sae_receive(&sae, 1, 0, first.reply, first.reply_length, &out);
	check(out.verdict == NCFG_SAE_FAIL && strstr(out.why, "reflection") != NULL,
	    "the station's own commit sent back is refused (reflection)");

	/* Another group, and the group refused. */
	(void)sta_begin(&sae, 0, &out);
	(void)ap_begin(&ap, 0, "correct horse");
	(void)ap_commit(&ap, body);
	body[0] = 20;
	ncfg_sae_receive(&sae, 1, 0, body, sizeof(body), &out);
	check(out.verdict == NCFG_SAE_FAIL && strstr(out.why, "group 20") != NULL,
	    "a commit in group 20 is refused");
	(void)sta_begin(&sae, 0, &out);
	ncfg_sae_receive(&sae, 1, 77, (const uint8_t *)"\x13\x00", 2, &out);
	check(out.verdict == NCFG_SAE_FAIL, "  and an access point taking no group 19 ends it");

	/* A commit short of its element. */
	(void)sta_begin(&sae, 0, &out);
	ncfg_sae_receive(&sae, 1, 0, body, 97, &out);
	check(out.verdict == NCFG_SAE_FAIL && strstr(out.why, "too short") != NULL,
	    "a commit a byte short is refused before it is read");

	/* A token: sent back between the group and the scalar, and under H2E in its
	 * container; asked for more than five times, the end. */
	(void)sta_begin(&sae, 0, &out);
	token[0] = 19;
	token[1] = 0;
	memset(token + 2, 0x5a, 32);
	ncfg_sae_receive(&sae, 1, 76, token, 34, &out);
	check(out.verdict == NCFG_SAE_SEND && out.seq == 1u && out.reply_length == 130u &&
	        memcmp(out.reply + 2, token + 2, 32) == 0,
	    "a token asked for is sent back between the group and the scalar");
	for (times = 0; times < 5u && out.verdict == NCFG_SAE_SEND; times++) {
		ncfg_sae_receive(&sae, 1, 76, token, 34, &out);
	}
	check(out.verdict == NCFG_SAE_FAIL, "  and asked for again and again, the exchange ends");
	(void)sta_begin(&sae, 1, &out);
	token[2] = 255;
	token[3] = 33;
	token[4] = 93;
	memset(token + 5, 0x5a, 32);
	ncfg_sae_receive(&sae, 1, 76, token, sizeof(token), &out);
	check(out.verdict == NCFG_SAE_SEND && out.reply_length == 98u + 35u && out.reply[98] == 255 &&
	        out.reply[100] == 93 && memcmp(out.reply + 101, token + 5, 32) == 0,
	    "  under hash to element, in its container after the element");

	/* A confirm that does not check, and a commit of ours not heard. */
	(void)sta_begin(&sae, 0, &out);
	(void)ap_begin(&ap, 0, "correct horse");
	ncfg_sae_receive(&sae, 1, 0, body, ap_commit(&ap, body), &out);
	ncfg_sae_receive(&sae, 1, 0, body, ap_commit(&ap, body), &out);
	check(out.verdict == NCFG_SAE_SEND && out.seq == 2u && out.reply[0] == 2,
	    "the access point's commit again is answered with confirm 2");
	memset(confirm, 0, sizeof(confirm));
	confirm[0] = 1;
	ncfg_sae_receive(&sae, 2, 0, confirm, sizeof(confirm), &out);
	check(out.verdict == NCFG_SAE_FAIL && sae.state == NCFG_SAE_FAILED,
	    "a confirm that does not check ends it");
	{
		size_t at;
		int    clear = 1;

		for (at = 0; at < sizeof(sae.pmk); at++) {
			clear &= sae.pmk[at] == 0;
		}
		check(clear, "  with no PMK left standing");
	}

	/* The wrong password, met at the confirm. */
	(void)sta_begin(&sae, 0, &out);
	(void)ap_begin(&ap, 0, "correct horsf");
	(void)ncfg_sae_keys(ap.pwe, ap.rand, ap.scalar, out.reply + 2, out.reply + 34, ap.kck, ap.pmk, ap.pmkid);
	ncfg_sae_receive(&sae, 1, 0, body, ap_commit(&ap, body), &out);
	confirm[0] = 1;
	confirm[1] = 0;
	(void)ncfg_sae_confirm(ap.kck, 1, ap.scalar, ap.element, sae.scalar, sae.element, confirm + 2);
	ncfg_sae_receive(&sae, 2, 0, confirm, sizeof(confirm), &out);
	check(out.verdict == NCFG_SAE_FAIL && strstr(out.why, "password") != NULL,
	    "another password is met at the confirm, and said");
}

/* OWE (10.1102): the two sides reach one PMK and PMKID, and a key that is no point
 * is refused. */
static void owe_agrees(void)
{
	uint8_t sta_priv[32], sta_x[32], ap_priv[32], ap_x[32];
	uint8_t pmk_a[32], pmk_b[32], id_a[16], id_b[16], bad[32];

	check(ncfg_owe_keypair(sta_priv, sta_x) && ncfg_owe_keypair(ap_priv, ap_x) &&
	        ncfg_owe_pmk(sta_priv, sta_x, ap_x, 1, pmk_a, id_a) && ncfg_owe_pmk(ap_priv, sta_x, ap_x, 0, pmk_b, id_b) &&
	        memcmp(pmk_a, pmk_b, 32) == 0 && memcmp(id_a, id_b, 16) == 0,
	    "OWE: the station and the access point reach one PMK and PMKID");
	memset(bad, 0xff, sizeof(bad)); /* past p: no coordinate at all */
	check(!ncfg_owe_pmk(sta_priv, sta_x, bad, 1, pmk_a, id_a), "  and a public key that is no point is refused");
}

int main(void)
{
	owe_agrees();
	the_standards_answers();
	two_sides_agree_only_on_one_password();
	a_commit_that_is_none_is_refused();
	the_exchange_runs_whole(0);
	the_exchange_runs_whole(1);
	what_ends_an_exchange();
	if (failures) {
		printf("sae_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("sae_test: all checks passed\n");
	return 0;
}
