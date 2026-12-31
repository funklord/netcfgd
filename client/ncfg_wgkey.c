/*
 * ncfg_wgkey.c -- a WireGuard key pair, `ncfg_wgadd.h`'s one call that needs a
 * curve. Not in `libncfg_client.a`, so that what links that needs no Monocypher:
 * `ncfg` and the window have it by fuzznet, and compile this themselves.
 */
#include "ncfg_wgadd.h"

#include "../monocypher/src/monocypher.h"

#include <sys/random.h>

int ncfg_wgadd_key(unsigned char secret[NCFG_WGADD_KEY], unsigned char open[NCFG_WGADD_KEY])
{
	size_t had = 0;

	while (had < NCFG_WGADD_KEY) {
		const ssize_t got = getrandom(secret + had, NCFG_WGADD_KEY - had, 0);

		if (got <= 0) {
			crypto_wipe(secret, NCFG_WGADD_KEY);
			return 0;
		}
		had += (size_t)got;
	}
	/* As `wg genkey` clamps one, so that the two write the same key. */
	secret[0] &= 248u;
	secret[31] = (unsigned char)((secret[31] & 127u) | 64u);
	crypto_x25519_public_key(open, secret);
	return 1;
}
