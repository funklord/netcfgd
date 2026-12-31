/*
 * An OpenVPN file, which goes among this machine's secrets and to openvpn as root.
 *
 * Besides memory: the secret is the file's own bytes, the drop-in is the same
 * whatever the file says, and what is said of the file is printable, so that a
 * name in it cannot steer the terminal it is shown on.
 */
#include "fuzz.h"

#include "ncfg_ovpn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void broken(const char *text, const char *why)
{
	(void)fprintf(stderr, "%s:\n%s\n", why, text);
	abort();
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const char plain[] = "device vpn0 {\n\topenvpn {\n\t\tconfig = \"@secret:vpn0\"\n\t}\n}\n"
	    "interface vpn0 {\n\tenabled = false\n\tconfig = \"reported\"\n}\n";
	char          *text = ncfg_fuzz_text(data, length);
	ncfg_wgquick_t taken;
	char           err[512] = "";
	char           left[256];
	char          *without;
	char          *again;
	const char    *at;

	if (!text) {
		return 0;
	}
	(void)ncfg_ovpn_is(text);
	/* As netcfgd reads the secret, any NUL with it; and what is left out leaves
	 * a file that is allowed and has nothing more to leave out. */
	(void)ncfg_ovpn_allowed((const char *)data, length, err, sizeof(err));
	for (at = err; *at; at++) {
		if ((unsigned char)*at < 0x20u || (unsigned char)*at > 0x7eu) {
			broken(err, "a refusal that quotes the file");
		}
	}
	without = ncfg_ovpn_without(text, left, sizeof(left));
	if (without) {
		if (!ncfg_ovpn_allowed(without, strlen(without), err, sizeof(err)) || !left[0] ||
		    strlen(without) >= strlen(text)) {
			broken(text, "left out, and refused still");
		}
		again = ncfg_ovpn_without(without, left, sizeof(left));
		if (again) {
			broken(text, "left out twice");
		}
		free(without);
	}
	(void)ncfg_ovpn_asks_login(text);
	if (ncfg_ovpn_take("vpn0", text, NULL, NULL, &taken, err, sizeof(err))) {
		if (taken.secret_count != 1u || strcmp(taken.secrets[0].value, text) != 0) {
			broken(text, "kept, and not as it came");
		}
		if (!ncfg_ovpn_allowed(text, strlen(text), err, sizeof(err))) {
			broken(text, "kept, and netcfgd would not start it");
		}
		if (strlen(taken.text) < sizeof(plain) ||
		    strcmp(taken.text + strlen(taken.text) - (sizeof(plain) - 1u), plain) != 0) {
			broken(taken.text, "a drop-in the file had a say in");
		}
		for (at = taken.notes; *at; at++) {
			if (((unsigned char)*at < 0x20u && (*at != '\n' || at[1])) || (unsigned char)*at > 0x7eu) {
				broken(taken.notes, "a byte that has no business on a terminal");
			}
		}
		ncfg_wgquick_free(&taken);
	}
	/* A login's name goes inside a string of the grammar. */
	if (length < 200u && ncfg_ovpn_take("vpn0", "client\n", text, "x", &taken, err, sizeof(err))) {
		int quoted = 0;

		for (at = taken.text; *at; at++) {
			if (*at == '\\') {
				at++;
			} else if (*at == '"') {
				quoted = !quoted;
			} else if (*at == '\n' && quoted) {
				broken(taken.text, "a string left open by a login's name");
			}
		}
		ncfg_wgquick_free(&taken);
	}
	free(text);
	return 0;
}
