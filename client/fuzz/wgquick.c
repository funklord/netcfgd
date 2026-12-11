/*
 * A `wg-quick` file, which is somebody else's text becoming this machine's
 * configuration, by root's hand.
 *
 * Besides memory, one thing has to hold: whatever the file says, what comes out
 * is the blocks this reader writes and no others. So the output is walked as the
 * grammar would be: strings closed on their line, with no escape in them, blocks
 * closed, and each outermost one a `device`, an `interface` or a `rule`. A hook
 * would show here as a block or a key nobody here writes.
 */
#include "fuzz.h"

#include "ncfg_wgquick.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void broken(const char *text, const char *why)
{
	(void)fprintf(stderr, "%s:\n%s\n", why, text);
	abort();
}

static void walk(const char *text)
{
	const char *at = text;
	int         depth = 0;

	while (*at) {
		const char *end = at + strcspn(at, "\n");
		int         quoted = 0;

		if (depth == 0 && *at != '#' && strncmp(at, "device ", 7) != 0 &&
		    strncmp(at, "interface ", 10) != 0 && strncmp(at, "rule ", 5) != 0) {
			broken(text, "a block nobody here writes");
		}
		for (; at < end; at++) {
			if (*at == '"') {
				quoted = !quoted;
			} else if (*at == '\\' || (unsigned char)*at >= 0x7fu ||
			    ((unsigned char)*at < 0x20u && *at != '\t')) {
				broken(text, "a byte that has no business there");
			} else if (!quoted && *at == '{') {
				depth++;
			} else if (!quoted && *at == '}' && --depth < 0) {
				broken(text, "a block closed twice");
			}
		}
		if (quoted) {
			broken(text, "a string left open");
		}
		at += *at == '\n';
	}
	if (depth != 0) {
		broken(text, "a block left open");
	}
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	char          *text = ncfg_fuzz_text(data, length);
	ncfg_wgquick_t tunnel;
	char           name[16];
	char           err[512] = "";

	if (!text) {
		return 0;
	}
	(void)ncfg_wgquick_name_of(text, name, sizeof(name));
	if (ncfg_wgquick_read("wg0", text, &tunnel, err, sizeof(err))) {
		if (!tunnel.text || tunnel.secret_count == 0u) {
			broken(text, "taken, with nothing to show");
		}
		walk(tunnel.text);
		ncfg_wgquick_free(&tunnel);
	}
	free(text);
	return 0;
}
