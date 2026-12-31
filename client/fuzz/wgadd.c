/*
 * A drop-in as a daemon, perhaps another host's, gives it, into which a window
 * puts one more peer.
 *
 * Besides memory: what comes back is the text with the peer in it once and not
 * a byte of it otherwise changed, and doing it twice is refused.
 */
#include "fuzz.h"

#include "ncfg_wgadd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const char peer[] = "\t\tpeer \"phone\" { }\n";
	char             *text = ncfg_fuzz_text(data, length);
	char             *into;
	char             *again;
	char              err[256] = "";
	char              address[64];
	size_t            same = 0;
	size_t            added;

	if (!text) {
		return 0;
	}
	(void)ncfg_wgadd_public(text, address, sizeof(address));
	into = ncfg_wgadd_into(text, "wg0", "phone", peer, err, sizeof(err));
	if (into) {
		added = strlen(into) - strlen(text);
		while (text[same] && text[same] == into[same]) {
			same++;
		}
		/* Bytes alike by chance put the split too far on, never too early. */
		while (same > 0u && strcmp(text + same, into + same + added) != 0) {
			same--;
		}
		/* The peer, and a line's end where the block closed on a line of its own. */
		if (added < sizeof(peer) - 1u || added > sizeof(peer) || !strstr(into, peer) ||
		    strcmp(text + same, into + same + added) != 0) {
			(void)fprintf(stderr, "more than the peer changed:\n%s\n", into);
			abort();
		}
		again = ncfg_wgadd_into(into, "wg0", "phone", peer, err, sizeof(err));
		if (again) {
			(void)fprintf(stderr, "a second of that name:\n%s\n", again);
			abort();
		}
		free(into);
	}
	free(text);
	return 0;
}
