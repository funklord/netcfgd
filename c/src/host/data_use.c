/*
 * data_use.c -- an uplink's bytes this month, against its `data_limit` (project.md 10.1190).
 *
 * The daemon alone writes the file. `ncfg explain` reads it and adds what the counter has grown by
 * since, so its answer is this moment's and it needs nothing of the daemon.
 */
#include "ncfg/data_use.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/link_counters.h"
#include "ncfg/log.h"
#include "ncfg/state.h"

#include "host_internal.h"

#include <errno.h>
#include <inttypes.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define LEAF        "data-use"
#define KEEP_EVERY  3600
#define FILE_MAX    (NCFG_DATA_USE_MAX * 256u)

static int days_in(int year, int month)
{
	static const int days[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
	const int        leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;

	return days[month] + (month == 1 && leap ? 1 : 0);
}

int64_t ncfg_data_use_next(int64_t since, int day)
{
	const time_t from = (time_t)since;
	struct tm    at;
	int          year;
	int          month;
	int          tried;

	if (!localtime_r(&from, &at)) {
		return INT64_MAX;
	}
	year = at.tm_year + 1900;
	month = at.tm_mon;
	for (tried = 0; tried < 3; tried++) {
		struct tm begins;
		time_t    when;

		memset(&begins, 0, sizeof(begins));
		begins.tm_year = year - 1900;
		begins.tm_mon = month;
		begins.tm_mday = day > days_in(year, month) ? days_in(year, month) : day;
		begins.tm_isdst = -1;
		when = mktime(&begins);
		if (when != (time_t)-1 && when > from) {
			return (int64_t)when;
		}
		month++;
		if (month == 12) {
			month = 0;
			year++;
		}
	}
	return INT64_MAX;
}

int ncfg_data_use_advance(ncfg_data_use_t *use, uint64_t counter, unsigned index, const char *boot,
    int64_t now, int day)
{
	const int same = use->index == index && strcmp(use->boot, boot) == 0;
	int       began = 0;

	if (use->since == 0) {
		/* What the link carried before anybody counted is no part of this month's. */
		use->since = now;
		use->used = 0u;
		began = 1;
	} else {
		/* A clock behind the record -- a router's before it has asked the time -- starts nothing
		 * over: the next month is after `since`, and `now` is not. */
		if (now >= ncfg_data_use_next(use->since, day)) {
			int64_t begins = use->since;
			int64_t next = ncfg_data_use_next(begins, day);
			int     months;

			for (months = 0; next <= now && months < 1200; months++) {
				begins = next;
				next = ncfg_data_use_next(begins, day);
			}
			use->since = begins;
			use->used = 0u;
			began = 1;
		}
		use->used += same && counter >= use->counter ? counter - use->counter : counter;
	}
	use->counter = counter;
	if (!same) {
		use->index = index;
		(void)snprintf(use->boot, sizeof(use->boot), "%s", boot);
		began = 1;
	}
	return began;
}

unsigned ncfg_data_use_percent(uint64_t used, int64_t limit)
{
	uint64_t percent;

	if (limit <= 0) {
		return 0u;
	}
	percent = used > UINT64_MAX / 100u ? used / ((uint64_t)limit / 100u + 1u) :
	    used * 100u / (uint64_t)limit;
	return percent > 100000u ? 100000u : (unsigned)percent;
}

void ncfg_data_use_words(uint64_t bytes, char *out, size_t out_size)
{
	static const struct {
		const char *unit;
		uint64_t    size;
	} units[] = { { "TB", 1000000000000u }, { "GB", 1000000000u }, { "MB", 1000000u }, { "kB", 1000u } };
	size_t at;

	for (at = 0; at < sizeof(units) / sizeof(units[0]); at++) {
		if (bytes >= units[at].size) {
			const uint64_t tenths = bytes / (units[at].size / 10u);

			if (tenths % 10u == 0u) {
				(void)snprintf(out, out_size, "%" PRIu64 " %s", tenths / 10u, units[at].unit);
			} else {
				(void)snprintf(out, out_size, "%" PRIu64 ".%" PRIu64 " %s", tenths / 10u, tenths % 10u,
				    units[at].unit);
			}
			return;
		}
	}
	(void)snprintf(out, out_size, "%" PRIu64 " bytes", bytes);
}

static int file_of(const char *run_dir, char *dir, size_t dir_size, char *path, size_t path_size)
{
	int written;

	if (!ncfg_state_kept_dir(run_dir, dir, dir_size)) {
		return 0;
	}
	written = snprintf(path, path_size, "%s/%s", dir, LEAF);
	return written > 0 && (size_t)written < path_size;
}

void ncfg_data_uses_read(const char *run_dir, ncfg_data_uses_t *out)
{
	char   dir[1024];
	char   path[1100];
	char  *text;
	char  *line;
	char  *rest = NULL;
	size_t length = 0;

	memset(out, 0, sizeof(*out));
	out->read = 1;
	if (!file_of(run_dir, dir, sizeof(dir), path, sizeof(path))) {
		return;
	}
	text = ncfg_host_read_file(path, &length, FILE_MAX);
	if (!text) {
		return;
	}
	for (line = strtok_r(text, "\n", &rest); line && out->count < NCFG_DATA_USE_MAX;
	    line = strtok_r(NULL, "\n", &rest)) {
		ncfg_data_use_t *one = &out->at[out->count];

		memset(one, 0, sizeof(*one));
		if (sscanf(line, "%31s %" SCNd64 " %" SCNu64 " %" SCNu64 " %u %39s", one->interface, &one->since,
		    &one->used, &one->counter, &one->index, one->boot) == 6 && one->since > 0) {
			out->count++;
		} else {
			ncfg_log_emitf("data", NCFG_LOG_WARNING, "a line of %s is not a count of what a link has "
			    "carried, and is left out: %.80s", path, line);
		}
	}
	free(text);
}

int ncfg_data_uses_write(const char *run_dir, const ncfg_data_uses_t *uses, char *err, size_t err_size)
{
	char       dir[1024];
	char       path[1100];
	ncfg_buf_t text;
	size_t     at;
	int        ok;

	if (!file_of(run_dir, dir, sizeof(dir), path, sizeof(path))) {
		ncfg_error_set(err, err_size, "the path to keep it at is too long");
		return 0;
	}
	if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
		ncfg_error_set(err, err_size, "%s: %s", dir, strerror(errno));
		return 0;
	}
	ncfg_buf_init(&text, 0);
	for (at = 0; at < uses->count; at++) {
		const ncfg_data_use_t *one = &uses->at[at];

		ncfg_buf_addf(&text, "%s %" PRId64 " %" PRIu64 " %" PRIu64 " %u %s\n", one->interface, one->since,
		    one->used, one->counter, one->index, one->boot);
	}
	if (text.failed) {
		ncfg_error_set(err, err_size, "out of memory");
		ok = 0;
	} else {
		ok = ncfg_write_atomically(path, text.data ? (const void *)text.data : "", text.length,
		    NCFG_RUN_FILE_MODE, err, err_size);
	}
	ncfg_buf_free(&text);
	return ok;
}

static ncfg_data_use_t *use_of(ncfg_data_uses_t *uses, const char *interface)
{
	size_t at;

	for (at = 0; at < uses->count; at++) {
		if (strcmp(uses->at[at].interface, interface) == 0) {
			return &uses->at[at];
		}
	}
	return NULL;
}

static int limited(const ncfg_document_t *document, const char *interface)
{
	size_t at;

	for (at = 0; document && at < document->interface_count; at++) {
		if (document->interfaces[at].data_limit.has &&
		    strcmp(document->interfaces[at].name, interface) == 0) {
			return 1;
		}
	}
	return 0;
}

static int day_of(const ncfg_interface_t *interface)
{
	return interface->data_limit_day.has ? (int)interface->data_limit_day.value : 1;
}

static void date_words(int64_t when, char *out, size_t out_size)
{
	const time_t at = (time_t)when;
	struct tm    day;

	if (!localtime_r(&at, &day) || strftime(out, out_size, "%Y-%m-%d", &day) == 0u) {
		(void)snprintf(out, out_size, "an unknown day");
	}
}

/* What of the limit is worth saying: 0, 80, 90 or 100. A step and not the figure, so that the
 * alarm is said three times a month and not for each hundredth. */
static unsigned step_of(uint64_t used, int64_t limit)
{
	const unsigned percent = ncfg_data_use_percent(used, limit);

	return percent >= 100u ? 100u : percent >= 90u ? 90u : percent >= 80u ? 80u : 0u;
}

void ncfg_data_uses_look(const char *run_dir, const ncfg_document_t *document, ncfg_data_uses_t *uses,
    int64_t now, char *warning, size_t warning_size)
{
	char     err[NCFG_ERROR_MAX] = "";
	char    *boot = NULL;
	unsigned worst = 0u;
	int      keep = 0;
	size_t   at;

	if (warning_size > 0u) {
		warning[0] = '\0';
	}
	if (!uses->read) {
		ncfg_data_uses_read(run_dir, uses);
		uses->kept_at = now;
	}
	/* Nobody asks for it any more: gone, or a limit set again next year would go on from it. Not
	 * without a document, which says nothing about what is wanted. */
	for (at = 0; document && at < uses->count;) {
		if (limited(document, uses->at[at].interface)) {
			at++;
			continue;
		}
		ncfg_log_emitf("data", NCFG_LOG_NOTE, "%s has no `data_limit` now, so what it has carried is "
		    "forgotten", uses->at[at].interface);
		memmove(&uses->at[at], &uses->at[at + 1u], (uses->count - at - 1u) * sizeof(uses->at[0]));
		uses->count--;
		keep = 1;
	}
	for (at = 0; document && at < document->interface_count; at++) {
		const ncfg_interface_t *interface = &document->interfaces[at];
		ncfg_data_use_t        *use;
		ncfg_link_counters_t    counters;
		unsigned                index;
		unsigned                before;
		unsigned                step;

		if (!interface->data_limit.has) {
			continue;
		}
		use = use_of(uses, interface->name);
		index = if_nametoindex(interface->name);
		if (index != 0u && ncfg_link_counters_read(interface->name, &counters, err, sizeof(err))) {
			if (!boot && !(boot = ncfg_state_boot_id())) {
				continue;
			}
			if (!use) {
				if (uses->count == NCFG_DATA_USE_MAX || strlen(interface->name) >= sizeof(use->interface)) {
					continue;
				}
				use = &uses->at[uses->count++];
				memset(use, 0, sizeof(*use));
				(void)snprintf(use->interface, sizeof(use->interface), "%s", interface->name);
			}
			before = step_of(use->used, interface->data_limit.value);
			boot[strcspn(boot, " \t\r\n")] = '\0';
			use->away = 0;
			keep |= ncfg_data_use_advance(use, counters.rx_bytes + counters.tx_bytes, index, boot, now,
			    day_of(interface));
			keep |= step_of(use->used, interface->data_limit.value) != before;
		} else if (use && index == 0u && !use->away) {
			/* Its counter went with it, so what is known of it is written now. The next of the
			 * name has another index, and this very one renamed back has not. */
			use->away = 1;
			keep = 1;
		}
		step = use ? step_of(use->used, interface->data_limit.value) : 0u;
		if (step > worst) {
			char limit[32];
			char over[32];

			worst = step;
			ncfg_data_use_words((uint64_t)interface->data_limit.value, limit, sizeof(limit));
			date_words(ncfg_data_use_next(use->since, day_of(interface)), over, sizeof(over));
			if (step == 100u) {
				(void)snprintf(warning, warning_size, "error %.32s has carried all of the %s it is given a "
				    "month; the count starts over on %s", interface->name, limit, over);
			} else {
				(void)snprintf(warning, warning_size, "warning %.32s has carried %u%% of the %s it is given "
				    "a month; the count starts over on %s", interface->name, step, limit, over);
			}
		}
	}
	free(boot);
	if (keep || (uses->count > 0u && (now - uses->kept_at >= KEEP_EVERY || now < uses->kept_at))) {
		uses->kept_at = now;
		if (!ncfg_data_uses_write(run_dir, uses, err, sizeof(err))) {
			ncfg_log_emitf("data", NCFG_LOG_WARNING, "what the uplinks have carried this month could not "
			    "be kept, and a reboot loses it: %s", err);
		}
	}
}

int ncfg_data_use_says(const char *run_dir, const ncfg_document_t *document, const char *interface,
    int64_t now, char *out, size_t out_size)
{
	const ncfg_interface_t *found = NULL;
	ncfg_data_uses_t        uses;
	ncfg_data_use_t        *use;
	ncfg_link_counters_t    counters;
	char                    why[NCFG_ERROR_MAX];
	char                    used[32];
	char                    limit[32];
	char                    since[32];
	char                    over[32];
	size_t                  at;

	for (at = 0; document && at < document->interface_count; at++) {
		if (strcmp(document->interfaces[at].name, interface) == 0) {
			found = &document->interfaces[at];
		}
	}
	if (!found || !found->data_limit.has) {
		return 0;
	}
	ncfg_data_use_words((uint64_t)found->data_limit.value, limit, sizeof(limit));
	ncfg_data_uses_read(run_dir, &uses);
	use = use_of(&uses, interface);
	if (!use) {
		(void)snprintf(out, out_size, "may carry %s a month, and nothing is counted yet: netcfgd counts "
		    "while it runs and the link is there", limit);
		return 1;
	}
	if (ncfg_link_counters_read(interface, &counters, why, sizeof(why))) {
		char *boot = ncfg_state_boot_id();

		if (boot) {
			boot[strcspn(boot, " \t\r\n")] = '\0';
			(void)ncfg_data_use_advance(use, counters.rx_bytes + counters.tx_bytes,
			    if_nametoindex(interface), boot, now, day_of(found));
		}
		free(boot);
	}
	ncfg_data_use_words(use->used, used, sizeof(used));
	date_words(use->since, since, sizeof(since));
	date_words(ncfg_data_use_next(use->since, day_of(found)), over, sizeof(over));
	(void)snprintf(out, out_size, "%s of the %s a month carried since %s, %u%%; starts over on %s", used,
	    limit, since, ncfg_data_use_percent(use->used, found->data_limit.value), over);
	return 1;
}
