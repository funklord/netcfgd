/*
 * A configuration's backup, which is a tar from a stick, a mail or another host
 * (10.1164), read by `ncfg config restore`, the window, and netcfgd for its own.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   Whatever is accepted holds only names that stay under the directory they are put in,
 *   each once and in order, within the bounds, and no text with a NUL in it; and written
 *   again as an archive it reads back as the same set.
 */
#include "fuzz.h"

#include "ncfg_snapshot.h"

#include <stdlib.h>
#include <string.h>

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	ncfg_snapshot_t set = { NULL, 0 };
	ncfg_snapshot_t again = { NULL, 0 };
	char            err[256];
	size_t          total = 0;
	size_t          at;
	size_t          size;
	char           *bytes;

	if (!ncfg_snapshot_untar((const char *)data, length, &set, err, sizeof(err))) {
		if (set.at || set.count) {
			abort(); /* refused, and something kept */
		}
		return 0;
	}
	for (at = 0; at < set.count; at++) {
		const char *file = set.at[at].file;

		if (!ncfg_snapshot_name_ok(file, NULL, 0) || file[0] == '/' || strstr(file, "../") ||
		    strcmp(file, "..") == 0) {
			abort();
		}
		if (at > 0u && strcmp(set.at[at - 1u].file, file) >= 0) {
			abort();
		}
		if (strlen(set.at[at].text) != set.at[at].length) {
			abort();
		}
		total += set.at[at].length;
	}
	if (set.count > NCFG_SNAPSHOT_FILES_MAX || total > NCFG_SNAPSHOT_BYTES_MAX) {
		abort();
	}
	bytes = ncfg_snapshot_tar(&set, 1, &size, err, sizeof(err));
	if (bytes) { /* a name of 101 bytes with no slash is the one that has no tar */
		if (!ncfg_snapshot_untar(bytes, size, &again, err, sizeof(err)) ||
		    !ncfg_snapshot_same(&set, &again)) {
			abort();
		}
	}
	free(ncfg_snapshot_difference(&set, &again));
	free(bytes);
	ncfg_snapshot_free(&set);
	ncfg_snapshot_free(&again);
	return 0;
}
