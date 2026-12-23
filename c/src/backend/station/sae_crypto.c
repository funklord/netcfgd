/*
 * SAE's arithmetic on group 19, over Mbed TLS (ncfg/sae.h; project.md 10.1099).
 *
 * With `crypto.c` the only file that includes the library's headers. Every
 * field and curve operation below is Mbed TLS's: what is written here is the
 * order IEEE 802.11-2020 12.4 puts them in, checked against hostapd 2.10's
 * `sae.c` and `dragonfly.c` as a reference -- read, not copied.
 *
 * **Selection by mask, not by branch**, wherever the password decides:
 * `mbedtls_mpi_safe_cond_assign` is the library's constant-time select, and
 * the hunting loop runs its forty rounds whoever found the element. Point
 * multiplication is `mbedtls_ecp_mul` with this program's random source, which
 * is the library's blinded path. Two operations the library offers only in a
 * form it does not promise constant (`mbedtls_ecp_muladd`, used for a point
 * addition, and the field arithmetic of `mbedtls_mpi`) are said here rather
 * than hidden: hostapd's own builds over OpenSSL have the same two.
 */
#include "ncfg/sae.h"

#include "ncfg/log.h"

#include <mbedtls/bignum.h>
#include <mbedtls/ecp.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>

#include <errno.h>
#include <string.h>
#include <sys/random.h>

/* Forty rounds of hunting and pecking whatever round finds the element,
 * hostapd's and the REVmd figure for the ECC groups: the number a timing
 * observer would otherwise read off. */
#define HUNT_ROUNDS     40u
#define HUNT_ROUNDS_MAX 200u
#define LEN             32u

static int rng(void *context, unsigned char *out, size_t length)
{
	size_t had = 0;

	(void)context;
	while (had < length) {
		const ssize_t got = getrandom(out + had, length - had, 0);

		if (got < 0 && errno == EINTR) {
			continue;
		}
		if (got <= 0) {
			ncfg_log_emitf("station", NCFG_LOG_ERROR, "no random bytes from the kernel for "
			    "SAE: %s", got < 0 ? strerror(errno) : "it gave none");
			return MBEDTLS_ERR_ECP_RANDOM_FAILED;
		}
		had += (size_t)got;
	}
	return 0;
}

typedef struct {
	mbedtls_ecp_group group;
	mbedtls_mpi       a; /* p - 3: Mbed TLS keeps P-256's A as "-3", unstored */
} curve_t;

static int curve_open(curve_t *curve)
{
	mbedtls_ecp_group_init(&curve->group);
	mbedtls_mpi_init(&curve->a);
	return mbedtls_ecp_group_load(&curve->group, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
	       mbedtls_mpi_sub_int(&curve->a, &curve->group.P, 3) == 0;
}

static void curve_close(curve_t *curve)
{
	mbedtls_ecp_group_free(&curve->group);
	mbedtls_mpi_free(&curve->a);
}

/* (a * b) mod p, and the like: the library's, a step at a time. */
static int mulmod(mbedtls_mpi *out, const mbedtls_mpi *a, const mbedtls_mpi *b, const mbedtls_mpi *p)
{
	return mbedtls_mpi_mul_mpi(out, a, b) == 0 && mbedtls_mpi_mod_mpi(out, out, p) == 0;
}

static int addmod(mbedtls_mpi *out, const mbedtls_mpi *a, const mbedtls_mpi *b, const mbedtls_mpi *p)
{
	return mbedtls_mpi_add_mpi(out, a, b) == 0 && mbedtls_mpi_mod_mpi(out, out, p) == 0;
}

/* x^3 + a*x + b mod p. */
static int y_squared(const curve_t *curve, mbedtls_mpi *out, const mbedtls_mpi *x)
{
	mbedtls_mpi t;
	int         ok;

	mbedtls_mpi_init(&t);
	ok = mulmod(&t, x, x, &curve->group.P) && mulmod(&t, &t, x, &curve->group.P) &&
	     mulmod(out, &curve->a, x, &curve->group.P) && addmod(out, out, &t, &curve->group.P) &&
	     addmod(out, out, &curve->group.B, &curve->group.P);
	mbedtls_mpi_free(&t);
	return ok;
}

/* The square root of a residue: p = 3 mod 4 for P-256, so v^((p+1)/4). */
static int square_root(const curve_t *curve, mbedtls_mpi *out, const mbedtls_mpi *v)
{
	mbedtls_mpi e;
	int         ok;

	mbedtls_mpi_init(&e);
	ok = mbedtls_mpi_add_int(&e, &curve->group.P, 1) == 0 && mbedtls_mpi_shift_r(&e, 2) == 0 &&
	     mbedtls_mpi_exp_mod(out, v, &e, &curve->group.P, NULL) == 0;
	mbedtls_mpi_free(&e);
	return ok;
}

/* The Legendre symbol's test, v^((p-1)/2): 1 for a residue, p-1 for a
 * non-residue, 0 for 0. Answers 1 where V is a residue or zero. */
static int residue_or_zero(const curve_t *curve, const mbedtls_mpi *v, int *out)
{
	mbedtls_mpi e;
	mbedtls_mpi r;
	int         ok;

	mbedtls_mpi_init(&e);
	mbedtls_mpi_init(&r);
	ok = mbedtls_mpi_sub_int(&e, &curve->group.P, 1) == 0 && mbedtls_mpi_shift_r(&e, 1) == 0 &&
	     mbedtls_mpi_exp_mod(&r, v, &e, &curve->group.P, NULL) == 0;
	if (ok) {
		*out = mbedtls_mpi_cmp_int(&r, 1) == 0 || mbedtls_mpi_cmp_int(&r, 0) == 0;
	}
	mbedtls_mpi_free(&e);
	mbedtls_mpi_free(&r);
	return ok;
}

static int point_read(const curve_t *curve, mbedtls_ecp_point *point, const uint8_t xy[NCFG_SAE_ELEMENT_LEN])
{
	uint8_t encoded[1u + NCFG_SAE_ELEMENT_LEN];
	int     ok;

	encoded[0] = 0x04u;
	memcpy(encoded + 1, xy, NCFG_SAE_ELEMENT_LEN);
	ok = mbedtls_ecp_point_read_binary(&curve->group, point, encoded, sizeof(encoded)) == 0 &&
	     mbedtls_ecp_check_pubkey(&curve->group, point) == 0;
	mbedtls_platform_zeroize(encoded, sizeof(encoded));
	return ok;
}

static int point_write(const curve_t *curve, const mbedtls_ecp_point *point, uint8_t xy[NCFG_SAE_ELEMENT_LEN])
{
	uint8_t encoded[1u + NCFG_SAE_ELEMENT_LEN];
	size_t  length = 0;
	int     ok;

	ok = mbedtls_ecp_is_zero((mbedtls_ecp_point *)point) == 0 &&
	     mbedtls_ecp_point_write_binary(&curve->group, point, MBEDTLS_ECP_PF_UNCOMPRESSED, &length,
	         encoded, sizeof(encoded)) == 0 &&
	     length == sizeof(encoded);
	if (ok) {
		memcpy(xy, encoded + 1, NCFG_SAE_ELEMENT_LEN);
	}
	mbedtls_platform_zeroize(encoded, sizeof(encoded));
	return ok;
}

/* (x, y) to (x, p - y), the inverse, on the encoding: Mbed TLS keeps a point's
 * coordinates its own. */
static int negate(const curve_t *curve, uint8_t xy[NCFG_SAE_ELEMENT_LEN])
{
	mbedtls_mpi y;
	int         ok;

	mbedtls_mpi_init(&y);
	ok = mbedtls_mpi_read_binary(&y, xy + LEN, LEN) == 0 &&
	     mbedtls_mpi_sub_mpi(&y, &curve->group.P, &y) == 0 &&
	     mbedtls_mpi_write_binary(&y, xy + LEN, LEN) == 0;
	mbedtls_mpi_free(&y);
	return ok;
}

/* P + Q, by the library's m*P + n*Q with m = n = 1. */
static int point_add(const curve_t *curve, mbedtls_ecp_point *out, const mbedtls_ecp_point *p,
    const mbedtls_ecp_point *q)
{
	mbedtls_mpi one;
	int         ok;

	mbedtls_mpi_init(&one);
	ok = mbedtls_mpi_lset(&one, 1) == 0 &&
	     mbedtls_ecp_muladd((mbedtls_ecp_group *)&curve->group, out, &one, p, &one, q) == 0;
	mbedtls_mpi_free(&one);
	return ok;
}

static const mbedtls_md_info_t *sha256(void)
{
	return mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
}

/* HMAC-SHA256 over several pieces, which HKDF-Extract and the confirm are. */
static int hmac_pieces(const uint8_t *key, size_t key_length, const uint8_t *const *piece,
    const size_t *length, size_t count, uint8_t out[LEN])
{
	mbedtls_md_context_t md;
	size_t               at;
	int                  ok;

	mbedtls_md_init(&md);
	ok = sha256() && mbedtls_md_setup(&md, sha256(), 1) == 0 &&
	     mbedtls_md_hmac_starts(&md, key, key_length) == 0;
	for (at = 0; ok && at < count; at++) {
		ok = mbedtls_md_hmac_update(&md, piece[at], length[at]) == 0;
	}
	ok = ok && mbedtls_md_hmac_finish(&md, out) == 0;
	mbedtls_md_free(&md);
	return ok;
}

/*
 * IEEE 802.11's KDF-Hash-Length over HMAC-SHA256 (12.7.1.6.2):
 * HMAC(K, i || label || context || length), i and the length in bits each two
 * bytes little-endian, i from 1, until BITS bits; the last byte's spare low
 * bits are the caller's to shift away.
 */
static int kdf_sha256(const uint8_t key[LEN], const char *label, const uint8_t *context,
    size_t context_length, uint8_t *out, size_t bits)
{
	const size_t bytes = (bits + 7u) / 8u;
	uint8_t      counter[2];
	uint8_t      length[2];
	uint8_t      block[LEN];
	size_t       done = 0;
	uint16_t     i = 1;

	length[0] = (uint8_t)(bits & 0xffu);
	length[1] = (uint8_t)(bits >> 8);
	while (done < bytes) {
		const uint8_t *piece[4];
		size_t         sizes[4];
		const size_t   take = bytes - done < LEN ? bytes - done : LEN;

		counter[0] = (uint8_t)(i & 0xffu);
		counter[1] = (uint8_t)(i >> 8);
		piece[0] = counter;
		sizes[0] = 2u;
		piece[1] = (const uint8_t *)label;
		sizes[1] = strlen(label);
		piece[2] = context;
		sizes[2] = context_length;
		piece[3] = length;
		sizes[3] = 2u;
		if (!hmac_pieces(key, LEN, piece, sizes, 4u, block)) {
			mbedtls_platform_zeroize(block, sizeof(block));
			return 0;
		}
		memcpy(out + done, block, take);
		done += take;
		i++;
	}
	mbedtls_platform_zeroize(block, sizeof(block));
	return 1;
}

/* MAX(a, b) || MIN(a, b), the order 12.4 hashes two addresses in. */
static void addresses(const uint8_t a[6], const uint8_t b[6], uint8_t out[12])
{
	const int a_first = memcmp(a, b, 6) > 0;

	memcpy(out, a_first ? a : b, 6);
	memcpy(out + 6, a_first ? b : a, 6);
}

/*
 * Simplified SWU (12.4.4.2.3, RFC 9380's map) for P-256, z = -10, every
 * choice by mask. U is reduced modulo p; OUT is a point on the curve.
 */
static int sswu(const curve_t *curve, const mbedtls_mpi *u, mbedtls_ecp_point *out)
{
	const mbedtls_mpi *p = &curve->group.P;
	mbedtls_mpi        z, u2, t1, t2, m, t, x1a, x1b, x1, gx1, x2, gx2, v, x, y, ny, e;
	uint8_t            ubytes[LEN];
	uint8_t            ybytes[LEN];
	uint8_t            xy[NCFG_SAE_ELEMENT_LEN];
	int                ok;
	int                m_zero = 0;
	int                qr = 0;
	unsigned char      same;

	mbedtls_mpi_init(&z);   mbedtls_mpi_init(&u2);  mbedtls_mpi_init(&t1);  mbedtls_mpi_init(&t2);
	mbedtls_mpi_init(&m);   mbedtls_mpi_init(&t);   mbedtls_mpi_init(&x1a); mbedtls_mpi_init(&x1b);
	mbedtls_mpi_init(&x1);  mbedtls_mpi_init(&gx1); mbedtls_mpi_init(&x2);  mbedtls_mpi_init(&gx2);
	mbedtls_mpi_init(&v);   mbedtls_mpi_init(&x);   mbedtls_mpi_init(&y);   mbedtls_mpi_init(&ny);
	mbedtls_mpi_init(&e);
	ok = mbedtls_mpi_sub_int(&z, p, 10) == 0 &&          /* z = -10 mod p */
	     mulmod(&u2, u, u, p) &&                         /* u^2 */
	     mulmod(&t1, &z, &u2, p) &&                      /* z*u^2 */
	     mulmod(&t2, &t1, &t1, p) &&
	     addmod(&m, &t1, &t2, p);                        /* m = z^2*u^4 + z*u^2 */
	if (ok) {
		m_zero = mbedtls_mpi_cmp_int(&m, 0) == 0;
	}
	/* t = m^(p-2): the inverse, and 0 for m = 0 with no branch to tell. */
	ok = ok && mbedtls_mpi_sub_int(&e, p, 2) == 0 && mbedtls_mpi_exp_mod(&t, &m, &e, p, NULL) == 0 &&
	     /* x1a = b / (z*a) */
	     mulmod(&t1, &z, &curve->a, p) && mbedtls_mpi_inv_mod(&t1, &t1, p) == 0 &&
	     mulmod(&x1a, &curve->group.B, &t1, p) &&
	     /* x1b = (-b/a) * (1 + t) */
	     mbedtls_mpi_sub_mpi(&t1, p, &curve->group.B) == 0 &&
	     mbedtls_mpi_inv_mod(&t2, &curve->a, p) == 0 && mulmod(&t1, &t1, &t2, p) &&
	     mbedtls_mpi_add_int(&t2, &t, 1) == 0 && mbedtls_mpi_mod_mpi(&t2, &t2, p) == 0 &&
	     mulmod(&x1b, &t1, &t2, p) &&
	     /* x1 = CSEL(m == 0, x1a, x1b) */
	     mbedtls_mpi_copy(&x1, &x1b) == 0 &&
	     mbedtls_mpi_safe_cond_assign(&x1, &x1a, (unsigned char)m_zero) == 0 &&
	     y_squared(curve, &gx1, &x1) &&
	     /* x2 = z*u^2*x1 */
	     mulmod(&t1, &z, &u2, p) && mulmod(&x2, &t1, &x1, p) && y_squared(curve, &gx2, &x2) &&
	     residue_or_zero(curve, &gx1, &qr) &&
	     /* v, x = CSEL(gx1 a residue, (gx1, x1), (gx2, x2)) */
	     mbedtls_mpi_copy(&v, &gx2) == 0 &&
	     mbedtls_mpi_safe_cond_assign(&v, &gx1, (unsigned char)qr) == 0 &&
	     mbedtls_mpi_copy(&x, &x2) == 0 &&
	     mbedtls_mpi_safe_cond_assign(&x, &x1, (unsigned char)qr) == 0 &&
	     square_root(curve, &y, &v) &&
	     mbedtls_mpi_write_binary(u, ubytes, LEN) == 0 && mbedtls_mpi_write_binary(&y, ybytes, LEN) == 0 &&
	     /* y = CSEL(LSB(u) == LSB(y), y, p - y) */
	     mbedtls_mpi_sub_mpi(&ny, p, &y) == 0;
	if (ok) {
		same = (unsigned char)(((ubytes[LEN - 1u] ^ ybytes[LEN - 1u]) & 1u) ^ 1u);
		ok = mbedtls_mpi_safe_cond_assign(&ny, &y, same) == 0 &&
		     mbedtls_mpi_write_binary(&x, xy, LEN) == 0 &&
		     mbedtls_mpi_write_binary(&ny, xy + LEN, LEN) == 0 && point_read(curve, out, xy);
	}
	mbedtls_platform_zeroize(ubytes, sizeof(ubytes));
	mbedtls_platform_zeroize(ybytes, sizeof(ybytes));
	mbedtls_platform_zeroize(xy, sizeof(xy));
	mbedtls_mpi_free(&z);   mbedtls_mpi_free(&u2);  mbedtls_mpi_free(&t1);  mbedtls_mpi_free(&t2);
	mbedtls_mpi_free(&m);   mbedtls_mpi_free(&t);   mbedtls_mpi_free(&x1a); mbedtls_mpi_free(&x1b);
	mbedtls_mpi_free(&x1);  mbedtls_mpi_free(&gx1); mbedtls_mpi_free(&x2);  mbedtls_mpi_free(&gx2);
	mbedtls_mpi_free(&v);   mbedtls_mpi_free(&x);   mbedtls_mpi_free(&y);   mbedtls_mpi_free(&ny);
	mbedtls_mpi_free(&e);
	return ok;
}

int ncfg_sae_pt(const uint8_t *ssid, size_t ssid_length, const char *password,
    size_t password_length, uint8_t pt[NCFG_SAE_ELEMENT_LEN])
{
	/* len = olen(p) + ceil(olen(p)/2): 48 bytes, reduced mod p, so u is
	 * near uniform. */
	static const char *const labels[2] = { "SAE Hash to Element u1 P1", "SAE Hash to Element u2 P2" };
	curve_t           curve;
	mbedtls_ecp_point point[2];
	mbedtls_ecp_point sum;
	mbedtls_mpi       u;
	uint8_t           seed[LEN];
	uint8_t           value[LEN + LEN / 2u];
	size_t            at;
	int               ok;

	if (!ssid || ssid_length > 32u || !password || password_length == 0u ||
	    password_length > NCFG_SAE_PASSWORD_MAX || !curve_open(&curve)) {
		return 0;
	}
	mbedtls_ecp_point_init(&point[0]);
	mbedtls_ecp_point_init(&point[1]);
	mbedtls_ecp_point_init(&sum);
	mbedtls_mpi_init(&u);
	/* pwd-seed = HKDF-Extract(ssid, password) */
	ok = mbedtls_hkdf_extract(sha256(), ssid, ssid_length, (const unsigned char *)password,
	         password_length, seed) == 0;
	for (at = 0; ok && at < 2u; at++) {
		ok = mbedtls_hkdf_expand(sha256(), seed, LEN, (const unsigned char *)labels[at],
		         strlen(labels[at]), value, sizeof(value)) == 0 &&
		     mbedtls_mpi_read_binary(&u, value, sizeof(value)) == 0 &&
		     mbedtls_mpi_mod_mpi(&u, &u, &curve.group.P) == 0 && sswu(&curve, &u, &point[at]);
	}
	ok = ok && point_add(&curve, &sum, &point[0], &point[1]) && point_write(&curve, &sum, pt);
	mbedtls_platform_zeroize(seed, sizeof(seed));
	mbedtls_platform_zeroize(value, sizeof(value));
	mbedtls_ecp_point_free(&point[0]);
	mbedtls_ecp_point_free(&point[1]);
	mbedtls_ecp_point_free(&sum);
	mbedtls_mpi_free(&u);
	curve_close(&curve);
	if (!ok) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "SAE: no password element from the network's "
		    "password (hash to element)");
	}
	return ok;
}

int ncfg_sae_pwe_from_pt(const uint8_t pt[NCFG_SAE_ELEMENT_LEN], const uint8_t a[6],
    const uint8_t b[6], uint8_t pwe[NCFG_SAE_ELEMENT_LEN])
{
	static const uint8_t zero[LEN];
	curve_t              curve;
	mbedtls_ecp_point    base;
	mbedtls_ecp_point    out;
	mbedtls_mpi          val;
	mbedtls_mpi          order_less;
	uint8_t              both[12];
	uint8_t              hash[LEN];
	int                  ok;

	if (!pt || !a || !b || !pwe || !curve_open(&curve)) {
		return 0;
	}
	mbedtls_ecp_point_init(&base);
	mbedtls_ecp_point_init(&out);
	mbedtls_mpi_init(&val);
	mbedtls_mpi_init(&order_less);
	addresses(a, b, both);
	/* val = H(0^n, MAX || MIN) mod (r - 1) + 1, PWE = val * PT */
	ok = point_read(&curve, &base, pt) &&
	     mbedtls_hkdf_extract(sha256(), zero, sizeof(zero), both, sizeof(both), hash) == 0 &&
	     mbedtls_mpi_read_binary(&val, hash, sizeof(hash)) == 0 &&
	     mbedtls_mpi_sub_int(&order_less, &curve.group.N, 1) == 0 &&
	     mbedtls_mpi_mod_mpi(&val, &val, &order_less) == 0 && mbedtls_mpi_add_int(&val, &val, 1) == 0 &&
	     mbedtls_ecp_mul(&curve.group, &out, &val, &base, rng, NULL) == 0 &&
	     point_write(&curve, &out, pwe);
	mbedtls_platform_zeroize(hash, sizeof(hash));
	mbedtls_ecp_point_free(&base);
	mbedtls_ecp_point_free(&out);
	mbedtls_mpi_free(&val);
	mbedtls_mpi_free(&order_less);
	curve_close(&curve);
	return ok;
}

int ncfg_sae_pwe_hunt(const char *password, size_t password_length, const uint8_t a[6],
    const uint8_t b[6], uint8_t pwe[NCFG_SAE_ELEMENT_LEN])
{
	curve_t       curve;
	mbedtls_mpi   qr, qnr, r, candidate, ysq, blinded, found_x, x, y, ny, e, check;
	uint8_t       both[12];
	uint8_t       prime[LEN];
	uint8_t       stub[NCFG_SAE_PASSWORD_MAX];
	uint8_t       base[NCFG_SAE_PASSWORD_MAX];
	uint8_t       seed[LEN];
	uint8_t       value[LEN];
	uint8_t       xy[NCFG_SAE_ELEMENT_LEN];
	uint8_t       ybytes[LEN];
	unsigned char found = 0;
	unsigned char seed_odd = 0;
	unsigned      counter;
	int           ok;

	if (!password || password_length == 0u || password_length > NCFG_SAE_PASSWORD_MAX || !a || !b ||
	    !pwe || !curve_open(&curve)) {
		return 0;
	}
	mbedtls_mpi_init(&qr);        mbedtls_mpi_init(&qnr);     mbedtls_mpi_init(&r);
	mbedtls_mpi_init(&candidate); mbedtls_mpi_init(&ysq);     mbedtls_mpi_init(&blinded);
	mbedtls_mpi_init(&found_x);   mbedtls_mpi_init(&x);       mbedtls_mpi_init(&y);
	mbedtls_mpi_init(&ny);        mbedtls_mpi_init(&e);       mbedtls_mpi_init(&check);
	addresses(a, b, both);
	ok = mbedtls_mpi_write_binary(&curve.group.P, prime, LEN) == 0 && rng(NULL, stub, password_length) == 0;
	/* A residue and a non-residue at random, to blind each round's test. */
	while (ok && (mbedtls_mpi_cmp_int(&qr, 0) == 0 || mbedtls_mpi_cmp_int(&qnr, 0) == 0)) {
		int residue = 0;

		ok = mbedtls_mpi_random(&r, 1, &curve.group.P, rng, NULL) == 0 &&
		     residue_or_zero(&curve, &r, &residue);
		if (ok && residue && mbedtls_mpi_cmp_int(&qr, 0) == 0) {
			ok = mbedtls_mpi_copy(&qr, &r) == 0;
		} else if (ok && !residue && mbedtls_mpi_cmp_int(&qnr, 0) == 0) {
			ok = mbedtls_mpi_copy(&qnr, &r) == 0;
		}
	}
	for (counter = 1; ok && (counter <= HUNT_ROUNDS || !found) && counter <= HUNT_ROUNDS_MAX; counter++) {
		const uint8_t *piece[2];
		size_t         sizes[2];
		uint8_t        round = (uint8_t)counter;
		unsigned char  in_range;
		unsigned char  is_residue;
		int            residue = 0;
		int            odd;
		size_t         i;

		/* The real password until one is found, a random one after, so every
		 * round costs the same. */
		for (i = 0; i < password_length; i++) {
			base[i] = (uint8_t)((stub[i] & (uint8_t)(0u - found)) |
			                    ((uint8_t)password[i] & (uint8_t)~(0u - found)));
		}
		piece[0] = base;
		sizes[0] = password_length;
		piece[1] = &round;
		sizes[1] = 1u;
		/* pwd-seed = H(MAX || MIN, base || counter);
		 * pwd-value = KDF-256(pwd-seed, "SAE Hunting and Pecking", p) */
		ok = hmac_pieces(both, sizeof(both), piece, sizes, 2u, seed) &&
		     kdf_sha256(seed, "SAE Hunting and Pecking", prime, LEN, value, 256u) &&
		     mbedtls_mpi_read_binary(&candidate, value, LEN) == 0;
		if (!ok) {
			break;
		}
		in_range = (unsigned char)(mbedtls_mpi_cmp_mpi(&candidate, &curve.group.P) < 0);
		/* Blinded: (y^2 * r^2 * qr or qnr), by r's parity, and the symbol read
		 * against what that choice would make it. */
		ok = y_squared(&curve, &ysq, &candidate) &&
		     mbedtls_mpi_random(&r, 1, &curve.group.P, rng, NULL) == 0 &&
		     mulmod(&blinded, &ysq, &r, &curve.group.P) && mulmod(&blinded, &blinded, &r, &curve.group.P);
		if (!ok) {
			break;
		}
		odd = mbedtls_mpi_get_bit(&r, 0);
		ok = mbedtls_mpi_copy(&check, &qnr) == 0 &&
		     mbedtls_mpi_safe_cond_assign(&check, &qr, (unsigned char)odd) == 0 &&
		     mulmod(&blinded, &blinded, &check, &curve.group.P) &&
		     residue_or_zero(&curve, &blinded, &residue);
		if (!ok) {
			break;
		}
		/* odd r: times a residue, so a residue stays one; even: times a
		 * non-residue, so a residue becomes a non-residue. */
		is_residue = (unsigned char)((odd ? residue : !residue) & in_range);
		ok = mbedtls_mpi_safe_cond_assign(&found_x, &candidate, (unsigned char)(is_residue & !found)) == 0;
		seed_odd = (unsigned char)((seed_odd & found) | ((seed[LEN - 1u] & 1u) & (unsigned char)!found));
		found = (unsigned char)(found | is_residue);
	}
	ok = ok && found && y_squared(&curve, &y, &found_x) && square_root(&curve, &y, &y) &&
	     mbedtls_mpi_sub_mpi(&ny, &curve.group.P, &y) == 0 &&
	     mbedtls_mpi_write_binary(&y, ybytes, LEN) == 0;
	if (ok) {
		/* y's parity is the seed's: y, or p - y */
		const unsigned char same = (unsigned char)(((ybytes[LEN - 1u] & 1u) ^ seed_odd) ^ 1u);

		ok = mbedtls_mpi_safe_cond_assign(&ny, &y, same) == 0 &&
		     mbedtls_mpi_write_binary(&found_x, xy, LEN) == 0 &&
		     mbedtls_mpi_write_binary(&ny, xy + LEN, LEN) == 0;
		if (ok) {
			mbedtls_ecp_point point;

			mbedtls_ecp_point_init(&point);
			ok = point_read(&curve, &point, xy);
			mbedtls_ecp_point_free(&point);
			if (ok) {
				memcpy(pwe, xy, sizeof(xy));
			}
		}
	}
	if (!found) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "SAE: hunting and pecking found no element in "
		    "%u rounds", HUNT_ROUNDS_MAX);
	}
	mbedtls_platform_zeroize(base, sizeof(base));
	mbedtls_platform_zeroize(stub, sizeof(stub));
	mbedtls_platform_zeroize(seed, sizeof(seed));
	mbedtls_platform_zeroize(value, sizeof(value));
	mbedtls_platform_zeroize(xy, sizeof(xy));
	mbedtls_platform_zeroize(ybytes, sizeof(ybytes));
	mbedtls_mpi_free(&qr);        mbedtls_mpi_free(&qnr);     mbedtls_mpi_free(&r);
	mbedtls_mpi_free(&candidate); mbedtls_mpi_free(&ysq);     mbedtls_mpi_free(&blinded);
	mbedtls_mpi_free(&found_x);   mbedtls_mpi_free(&x);       mbedtls_mpi_free(&y);
	mbedtls_mpi_free(&ny);        mbedtls_mpi_free(&e);       mbedtls_mpi_free(&check);
	curve_close(&curve);
	return ok;
}

/* scalar = (rand + mask) mod r; COMMIT-ELEMENT = inverse(mask * PWE). */
static int commit_of(const curve_t *curve, const mbedtls_ecp_point *base, const mbedtls_mpi *r,
    const mbedtls_mpi *mask, uint8_t scalar[NCFG_SAE_SCALAR_LEN], uint8_t element[NCFG_SAE_ELEMENT_LEN])
{
	mbedtls_ecp_point out;
	mbedtls_mpi       sum;
	int               ok;

	mbedtls_ecp_point_init(&out);
	mbedtls_mpi_init(&sum);
	ok = addmod(&sum, r, mask, &curve->group.N) && mbedtls_mpi_cmp_int(&sum, 1) > 0 &&
	     mbedtls_ecp_mul((mbedtls_ecp_group *)&curve->group, &out, mask, base, rng, NULL) == 0 &&
	     point_write(curve, &out, element) && negate(curve, element) &&
	     mbedtls_mpi_write_binary(&sum, scalar, NCFG_SAE_SCALAR_LEN) == 0;
	mbedtls_ecp_point_free(&out);
	mbedtls_mpi_free(&sum);
	return ok;
}

int ncfg_sae_commit(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], uint8_t rand[NCFG_SAE_SCALAR_LEN],
    uint8_t scalar[NCFG_SAE_SCALAR_LEN], uint8_t element[NCFG_SAE_ELEMENT_LEN])
{
	curve_t           curve;
	mbedtls_ecp_point base;
	mbedtls_mpi       r;
	mbedtls_mpi       mask;
	int               ok;
	int               tries;

	if (!pwe || !rand || !scalar || !element || !curve_open(&curve)) {
		return 0;
	}
	mbedtls_ecp_point_init(&base);
	mbedtls_mpi_init(&r);
	mbedtls_mpi_init(&mask);
	ok = point_read(&curve, &base, pwe);
	/* 1 < rand, mask < r, and the scalar > 1: drawn again where it is not. */
	for (tries = 0; ok && tries < 100; tries++) {
		ok = mbedtls_mpi_random(&r, 2, &curve.group.N, rng, NULL) == 0 &&
		     mbedtls_mpi_random(&mask, 2, &curve.group.N, rng, NULL) == 0;
		if (ok && commit_of(&curve, &base, &r, &mask, scalar, element)) {
			break;
		}
	}
	ok = ok && tries < 100 && mbedtls_mpi_write_binary(&r, rand, NCFG_SAE_SCALAR_LEN) == 0;
	mbedtls_ecp_point_free(&base);
	mbedtls_mpi_free(&r);
	mbedtls_mpi_free(&mask);
	curve_close(&curve);
	return ok;
}

int ncfg_sae_commit_from(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], const uint8_t rand[NCFG_SAE_SCALAR_LEN],
    const uint8_t mask[NCFG_SAE_SCALAR_LEN], uint8_t scalar[NCFG_SAE_SCALAR_LEN],
    uint8_t element[NCFG_SAE_ELEMENT_LEN])
{
	curve_t           curve;
	mbedtls_ecp_point base;
	mbedtls_mpi       r;
	mbedtls_mpi       m;
	int               ok;

	if (!pwe || !rand || !mask || !scalar || !element || !curve_open(&curve)) {
		return 0;
	}
	mbedtls_ecp_point_init(&base);
	mbedtls_mpi_init(&r);
	mbedtls_mpi_init(&m);
	ok = point_read(&curve, &base, pwe) && mbedtls_mpi_read_binary(&r, rand, NCFG_SAE_SCALAR_LEN) == 0 &&
	     mbedtls_mpi_read_binary(&m, mask, NCFG_SAE_SCALAR_LEN) == 0 &&
	     commit_of(&curve, &base, &r, &m, scalar, element);
	mbedtls_ecp_point_free(&base);
	mbedtls_mpi_free(&r);
	mbedtls_mpi_free(&m);
	curve_close(&curve);
	return ok;
}

int ncfg_sae_keys(const uint8_t pwe[NCFG_SAE_ELEMENT_LEN], const uint8_t rand[NCFG_SAE_SCALAR_LEN],
    const uint8_t own_scalar[NCFG_SAE_SCALAR_LEN], const uint8_t peer_scalar[NCFG_SAE_SCALAR_LEN],
    const uint8_t peer_element[NCFG_SAE_ELEMENT_LEN], uint8_t kck[NCFG_SAE_KCK_LEN],
    uint8_t pmk[NCFG_SAE_PMK_LEN], uint8_t pmkid[NCFG_SAE_PMKID_LEN])
{
	static const uint8_t zero[LEN];
	curve_t              curve;
	mbedtls_ecp_point    base;
	mbedtls_ecp_point    element;
	mbedtls_ecp_point    shared;
	mbedtls_mpi          r;
	mbedtls_mpi          own;
	mbedtls_mpi          peer;
	mbedtls_mpi          sum;
	uint8_t              k[NCFG_SAE_ELEMENT_LEN];
	uint8_t              keyseed[LEN];
	uint8_t              context[LEN];
	uint8_t              keys[NCFG_SAE_KCK_LEN + NCFG_SAE_PMK_LEN];
	int                  ok;

	if (!pwe || !rand || !own_scalar || !peer_scalar || !peer_element || !kck || !pmk || !pmkid ||
	    !curve_open(&curve)) {
		return 0;
	}
	mbedtls_ecp_point_init(&base);
	mbedtls_ecp_point_init(&element);
	mbedtls_ecp_point_init(&shared);
	mbedtls_mpi_init(&r);
	mbedtls_mpi_init(&own);
	mbedtls_mpi_init(&peer);
	mbedtls_mpi_init(&sum);
	ok = point_read(&curve, &base, pwe) && mbedtls_mpi_read_binary(&r, rand, NCFG_SAE_SCALAR_LEN) == 0 &&
	     mbedtls_mpi_read_binary(&own, own_scalar, NCFG_SAE_SCALAR_LEN) == 0 &&
	     mbedtls_mpi_read_binary(&peer, peer_scalar, NCFG_SAE_SCALAR_LEN) == 0;
	/* The peer's commit is one: 1 < scalar < r, an element on the curve. */
	if (ok && (mbedtls_mpi_cmp_int(&peer, 1) <= 0 || mbedtls_mpi_cmp_mpi(&peer, &curve.group.N) >= 0)) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "SAE: the peer's commit scalar is not between "
		    "1 and the order; refused");
		ok = 0;
	} else if (ok && !point_read(&curve, &element, peer_element)) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "SAE: the peer's commit element is not a point "
		    "of the curve; refused");
		ok = 0;
	}
	/* K = rand * (peer-scalar * PWE + PEER-ELEMENT), refused at infinity */
	ok = ok && mbedtls_ecp_mul(&curve.group, &shared, &peer, &base, rng, NULL) == 0 &&
	     point_add(&curve, &shared, &shared, &element) && mbedtls_ecp_is_zero(&shared) == 0 &&
	     mbedtls_ecp_mul(&curve.group, &shared, &r, &shared, rng, NULL) == 0;
	if (ok && mbedtls_ecp_is_zero(&shared) != 0) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "SAE: the shared secret is the identity; refused");
		ok = 0;
	}
	/* keyseed = H(0^32, k); KCK || PMK = KDF-512(keyseed, "SAE KCK and PMK",
	 * (own + peer) mod r); PMKID its first 16 bytes */
	ok = ok && point_write(&curve, &shared, k) &&
	     mbedtls_hkdf_extract(sha256(), zero, sizeof(zero), k, LEN, keyseed) == 0 &&
	     addmod(&sum, &own, &peer, &curve.group.N) && mbedtls_mpi_write_binary(&sum, context, LEN) == 0 &&
	     kdf_sha256(keyseed, "SAE KCK and PMK", context, LEN, keys, 8u * sizeof(keys));
	if (ok) {
		memcpy(kck, keys, NCFG_SAE_KCK_LEN);
		memcpy(pmk, keys + NCFG_SAE_KCK_LEN, NCFG_SAE_PMK_LEN);
		memcpy(pmkid, context, NCFG_SAE_PMKID_LEN);
	}
	mbedtls_platform_zeroize(k, sizeof(k));
	mbedtls_platform_zeroize(keyseed, sizeof(keyseed));
	mbedtls_platform_zeroize(keys, sizeof(keys));
	mbedtls_ecp_point_free(&base);
	mbedtls_ecp_point_free(&element);
	mbedtls_ecp_point_free(&shared);
	mbedtls_mpi_free(&r);
	mbedtls_mpi_free(&own);
	mbedtls_mpi_free(&peer);
	mbedtls_mpi_free(&sum);
	curve_close(&curve);
	return ok;
}

int ncfg_sae_confirm(const uint8_t kck[NCFG_SAE_KCK_LEN], uint16_t send_confirm,
    const uint8_t scalar1[NCFG_SAE_SCALAR_LEN], const uint8_t element1[NCFG_SAE_ELEMENT_LEN],
    const uint8_t scalar2[NCFG_SAE_SCALAR_LEN], const uint8_t element2[NCFG_SAE_ELEMENT_LEN],
    uint8_t out[NCFG_SAE_CONFIRM_LEN])
{
	uint8_t        counter[2];
	const uint8_t *piece[5];
	size_t         sizes[5];

	if (!kck || !scalar1 || !element1 || !scalar2 || !element2 || !out) {
		return 0;
	}
	counter[0] = (uint8_t)(send_confirm & 0xffu);
	counter[1] = (uint8_t)(send_confirm >> 8);
	piece[0] = counter;
	sizes[0] = 2u;
	piece[1] = scalar1;
	sizes[1] = NCFG_SAE_SCALAR_LEN;
	piece[2] = element1;
	sizes[2] = NCFG_SAE_ELEMENT_LEN;
	piece[3] = scalar2;
	sizes[3] = NCFG_SAE_SCALAR_LEN;
	piece[4] = element2;
	sizes[4] = NCFG_SAE_ELEMENT_LEN;
	return hmac_pieces(kck, NCFG_SAE_KCK_LEN, piece, sizes, 5u, out);
}

/* ---- OWE (10.1102) ---- */

int ncfg_owe_keypair(uint8_t private_key[NCFG_SAE_SCALAR_LEN], uint8_t public_x[NCFG_OWE_PUBLIC_LEN])
{
	curve_t           curve;
	mbedtls_mpi       d;
	mbedtls_ecp_point q;
	uint8_t           xy[NCFG_SAE_ELEMENT_LEN];
	int               ok;

	if (!private_key || !public_x || !curve_open(&curve)) {
		return 0;
	}
	mbedtls_mpi_init(&d);
	mbedtls_ecp_point_init(&q);
	ok = mbedtls_ecp_gen_privkey(&curve.group, &d, rng, NULL) == 0 &&
	     mbedtls_ecp_mul(&curve.group, &q, &d, &curve.group.G, rng, NULL) == 0 && point_write(&curve, &q, xy) &&
	     mbedtls_mpi_write_binary(&d, private_key, NCFG_SAE_SCALAR_LEN) == 0;
	if (ok) {
		memcpy(public_x, xy, NCFG_OWE_PUBLIC_LEN);
	}
	mbedtls_platform_zeroize(xy, sizeof(xy));
	mbedtls_mpi_free(&d);
	mbedtls_ecp_point_free(&q);
	curve_close(&curve);
	return ok;
}

int ncfg_owe_pmk(const uint8_t private_key[NCFG_SAE_SCALAR_LEN], const uint8_t client_x[NCFG_OWE_PUBLIC_LEN],
    const uint8_t ap_x[NCFG_OWE_PUBLIC_LEN], int ours_is_client, uint8_t pmk[NCFG_SAE_PMK_LEN],
    uint8_t pmkid[NCFG_SAE_PMKID_LEN])
{
	const uint8_t    *peer_x = ours_is_client ? ap_x : client_x;
	static const char info[] = "OWE Key Generation";
	curve_t           curve;
	mbedtls_mpi       d, x, y;
	mbedtls_ecp_point peer;
	mbedtls_ecp_point shared;
	uint8_t           xy[NCFG_SAE_ELEMENT_LEN];
	uint8_t           z[NCFG_SAE_ELEMENT_LEN];
	uint8_t           salt[2u * NCFG_OWE_PUBLIC_LEN + 2u];
	uint8_t           prk[LEN];
	uint8_t           digest[LEN];
	int               ok;

	if (!private_key || !client_x || !ap_x || !pmk || !pmkid || !curve_open(&curve)) {
		return 0;
	}
	mbedtls_mpi_init(&d);
	mbedtls_mpi_init(&x);
	mbedtls_mpi_init(&y);
	mbedtls_ecp_point_init(&peer);
	mbedtls_ecp_point_init(&shared);
	/* Their point from its x: either y gives the same x of the shared point, and an x
	 * whose y^2 is no square is no point, refused by point_read. */
	ok = mbedtls_mpi_read_binary(&x, peer_x, NCFG_OWE_PUBLIC_LEN) == 0 &&
	     mbedtls_mpi_cmp_mpi(&x, &curve.group.P) < 0 && y_squared(&curve, &y, &x) && square_root(&curve, &y, &y) &&
	     mbedtls_mpi_write_binary(&x, xy, LEN) == 0 && mbedtls_mpi_write_binary(&y, xy + LEN, LEN) == 0;
	if (ok && !point_read(&curve, &peer, xy)) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "OWE: the other side's public key is not a point of "
		    "the curve; refused");
		ok = 0;
	}
	ok = ok && mbedtls_mpi_read_binary(&d, private_key, NCFG_SAE_SCALAR_LEN) == 0 &&
	     mbedtls_ecp_mul(&curve.group, &shared, &d, &peer, rng, NULL) == 0 && point_write(&curve, &shared, z);
	if (ok) {
		/* prk = HKDF-Extract(C | A | group, z); PMK = HKDF-Expand(prk, info, 32) */
		memcpy(salt, client_x, NCFG_OWE_PUBLIC_LEN);
		memcpy(salt + NCFG_OWE_PUBLIC_LEN, ap_x, NCFG_OWE_PUBLIC_LEN);
		salt[2u * NCFG_OWE_PUBLIC_LEN] = (uint8_t)(NCFG_SAE_GROUP & 0xffu);
		salt[2u * NCFG_OWE_PUBLIC_LEN + 1u] = (uint8_t)(NCFG_SAE_GROUP >> 8);
		ok = mbedtls_hkdf_extract(sha256(), salt, sizeof(salt), z, LEN, prk) == 0 &&
		     mbedtls_hkdf_expand(sha256(), prk, LEN, (const unsigned char *)info, sizeof(info) - 1u, pmk,
		         NCFG_SAE_PMK_LEN) == 0 &&
		     mbedtls_sha256(salt, 2u * NCFG_OWE_PUBLIC_LEN, digest, 0) == 0;
		if (ok) {
			memcpy(pmkid, digest, NCFG_SAE_PMKID_LEN);
		}
	}
	mbedtls_platform_zeroize(z, sizeof(z));
	mbedtls_platform_zeroize(prk, sizeof(prk));
	mbedtls_platform_zeroize(xy, sizeof(xy));
	mbedtls_mpi_free(&d);
	mbedtls_mpi_free(&x);
	mbedtls_mpi_free(&y);
	mbedtls_ecp_point_free(&peer);
	mbedtls_ecp_point_free(&shared);
	curve_close(&curve);
	return ok;
}

static const ncfg_sae_crypto_t mbedtls_sae = { ncfg_sae_pwe_from_pt, ncfg_sae_pwe_hunt, ncfg_sae_commit,
	ncfg_sae_keys, ncfg_sae_confirm };

const ncfg_sae_crypto_t *ncfg_sae_crypto(void)
{
	return &mbedtls_sae;
}
