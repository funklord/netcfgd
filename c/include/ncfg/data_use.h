/*
 * data_use.h -- how much of its monthly allowance an uplink has carried
 * (`data_limit`, project.md 10.1190).
 *
 * WHAT IS KEPT, AND WHY IT LOSES NOTHING
 *   The kernel counts a link's bytes from the moment the link is made, so a
 *   month is the sum of what that counter grew by. A record holds the sum and
 *   where the counter stood, with the boot and the index of the link it was read
 *   from: the same two again, and the difference is what was carried since, also
 *   over a restart of the daemon. Another boot or another link, and the whole
 *   counter is.
 */
#ifndef NCFG_DATA_USE_H
#define NCFG_DATA_USE_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/document.h"

#define NCFG_DATA_USE_MAX 16u

typedef struct {
	char     interface[32];
	/* When this count began: the day the month starts over, or the first look. */
	int64_t  since;
	uint64_t used;
	uint64_t counter;
	unsigned index;
	char     boot[40];
	/* The link is away, and what it had carried is in the file. Not written. */
	int      away;
} ncfg_data_use_t;

typedef struct {
	ncfg_data_use_t at[NCFG_DATA_USE_MAX];
	size_t          count;
	int             read;
	/* When the file was last written. */
	int64_t         kept_at;
} ncfg_data_uses_t;

/* The first `day` of a month to begin after `since`, at local midnight; the last of a month
 * too short to have it. */
int64_t ncfg_data_use_next(int64_t since, int day);

/*
 * One reading of the link's counter taken into the record, an empty one begun by it. 1 where the
 * record is another than its file can be brought up to: a new month, boot or link.
 */
int ncfg_data_use_advance(ncfg_data_use_t *use, uint64_t counter, unsigned index, const char *boot,
    int64_t now, int day);

/* Whole hundredths of the limit, as many as there are. */
unsigned ncfg_data_use_percent(uint64_t used, int64_t limit);

/* `41.2 GB`, in the decimal units a data plan is sold in. */
void ncfg_data_use_words(uint64_t bytes, char *out, size_t out_size);

/* The file of `run_dir`'s daemon, and what it is written from. A line not understood is left out. */
void ncfg_data_uses_read(const char *run_dir, ncfg_data_uses_t *out);
int  ncfg_data_uses_write(const char *run_dir, const ncfg_data_uses_t *uses, char *err, size_t err_size);

/*
 * Look at every interface of `document` with a `data_limit`, and keep what they come to: at once
 * where a record began or passed a step worth saying, and else hourly, for the sake of a router's
 * flash. `warning` gets the alarm's `LEVEL SENTENCE` for the one furthest gone, or "".
 */
void ncfg_data_uses_look(const char *run_dir, const ncfg_document_t *document, ncfg_data_uses_t *uses,
    int64_t now, char *warning, size_t warning_size);

/* What one interface has carried, as `ncfg explain` says it; 0 where it has no limit. */
int ncfg_data_use_says(const char *run_dir, const ncfg_document_t *document, const char *interface,
    int64_t now, char *out, size_t out_size);

#endif /* NCFG_DATA_USE_H */
