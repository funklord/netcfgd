/*
 * data_use_test.c -- a month's bytes out of a counter that starts over with every boot and every
 * link (project.md 10.1190).
 */
#include "ncfg/base.h"
#include "ncfg/data_use.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAILED: %s\n", what);
		failures++;
	}
}

static int64_t at(int year, int month, int day, int hour)
{
	struct tm when;

	memset(&when, 0, sizeof(when));
	when.tm_year = year - 1900;
	when.tm_mon = month - 1;
	when.tm_mday = day;
	when.tm_hour = hour;
	when.tm_isdst = -1;
	return (int64_t)mktime(&when);
}

static void months(void)
{
	check(ncfg_data_use_next(at(2026, 1, 10, 9), 1) == at(2026, 2, 1, 0), "a month ends on the first");
	check(ncfg_data_use_next(at(2026, 1, 10, 9), 15) == at(2026, 1, 15, 0), "  or on the plan's day");
	check(ncfg_data_use_next(at(2026, 1, 15, 0), 15) == at(2026, 2, 15, 0), "  which is not its own end");
	check(ncfg_data_use_next(at(2026, 12, 20, 0), 15) == at(2027, 1, 15, 0), "  over a new year");
	check(ncfg_data_use_next(at(2027, 1, 31, 0), 31) == at(2027, 2, 28, 0), "  in a month without it, its last");
	check(ncfg_data_use_next(at(2028, 1, 31, 0), 31) == at(2028, 2, 29, 0), "  leap years too");
	check(ncfg_data_use_next(at(2027, 2, 28, 0), 31) == at(2027, 3, 31, 0), "  and is back the month after");
}

static void counting(void)
{
	ncfg_data_use_t use;

	memset(&use, 0, sizeof(use));
	check(ncfg_data_use_advance(&use, 5000u, 3u, "a", at(2026, 1, 10, 9), 1) && use.used == 0u,
	    "what went before is not counted");
	check(!ncfg_data_use_advance(&use, 7000u, 3u, "a", at(2026, 1, 10, 10), 1) && use.used == 2000u,
	    "what goes after is");
	check(ncfg_data_use_advance(&use, 100u, 4u, "a", at(2026, 1, 11, 9), 1) && use.used == 2100u,
	    "a link made again counts from nothing");
	check(ncfg_data_use_advance(&use, 9000u, 4u, "b", at(2026, 1, 12, 9), 1) && use.used == 11100u,
	    "  and so does another boot, however far its counter");
	check(!ncfg_data_use_advance(&use, 10u, 4u, "b", at(2026, 1, 12, 10), 1) && use.used == 11110u,
	    "  and a driver that put it to nothing");
	check(!ncfg_data_use_advance(&use, 20u, 4u, "b", at(1970, 1, 2, 0), 1) && use.used == 11120u,
	    "a clock not set yet starts nothing over");
	check(ncfg_data_use_advance(&use, 50u, 4u, "b", at(2026, 4, 20, 9), 15) && use.used == 30u &&
	    use.since == at(2026, 4, 15, 0), "after months away the count is this month's");
	check(ncfg_data_use_percent(40u, 50) == 80u && ncfg_data_use_percent(UINT64_MAX, 1) >= 100u &&
	    ncfg_data_use_percent(1u, 0) == 0u, "and is so much of the limit");
}

static void words(void)
{
	char out[32];

	ncfg_data_use_words(41250000000u, out, sizeof(out));
	check(strcmp(out, "41.2 GB") == 0, "bytes are said as a plan says them");
	ncfg_data_use_words(50000000000u, out, sizeof(out));
	check(strcmp(out, "50 GB") == 0, "  whole ones without a tenth");
	ncfg_data_use_words(999u, out, sizeof(out));
	check(strcmp(out, "999 bytes") == 0, "  and few as they are");
}

static void keeping(void)
{
	char             dir[] = "/tmp/ncfg-data-XXXXXX";
	char             path[128];
	char             err[NCFG_ERROR_MAX] = "";
	char             warning[256];
	ncfg_data_uses_t uses;
	ncfg_data_uses_t again;
	ncfg_interface_t interface;
	ncfg_document_t  document;
	FILE            *file;

	if (!mkdtemp(dir)) {
		check(0, "a directory to keep it in");
		return;
	}
	(void)setenv("NCFG_STATE_DIR", dir, 1);
	memset(&uses, 0, sizeof(uses));
	uses.count = 1u;
	(void)snprintf(uses.at[0].interface, sizeof(uses.at[0].interface), "wwan0");
	(void)snprintf(uses.at[0].boot, sizeof(uses.at[0].boot), "%s", "4d7f5b8e-0000-4000-8000-0123456789ab");
	uses.at[0].since = at(2026, 1, 1, 0);
	uses.at[0].used = 41250000000u;
	uses.at[0].counter = 12u;
	uses.at[0].index = 7u;
	check(ncfg_data_uses_write(NULL, &uses, err, sizeof(err)), "it is kept");
	ncfg_data_uses_read(NULL, &again);
	check(again.count == 1u && again.at[0].used == 41250000000u && again.at[0].index == 7u &&
	    strcmp(again.at[0].boot, uses.at[0].boot) == 0, "  and read as it was");

	/* No link of that name here: what it carried stands, and is told of. */
	memset(&interface, 0, sizeof(interface));
	memset(&document, 0, sizeof(document));
	interface.name = (char *)(uintptr_t)"wwan0";
	interface.data_limit.has = 1;
	interface.data_limit.value = 50000000000;
	document.interfaces = &interface;
	document.interface_count = 1u;
	ncfg_data_uses_look(NULL, &document, &again, at(2026, 1, 20, 0), warning, sizeof(warning));
	check(strcmp(warning, "warning wwan0 has carried 80% of the 50 GB it is given a month; the count "
	    "starts over on 2026-02-01") == 0, "four fifths of it is told of");
	interface.data_limit.value = 40000000000;
	ncfg_data_uses_look(NULL, &document, &again, at(2026, 1, 20, 0), warning, sizeof(warning));
	check(strncmp(warning, "error wwan0 has carried all of the 40 GB", 40u) == 0, "  and all of it");
	interface.data_limit.value = 100000000000;
	ncfg_data_uses_look(NULL, &document, &again, at(2026, 1, 20, 0), warning, sizeof(warning));
	check(!warning[0], "  and less is not");
	ncfg_data_uses_look(NULL, NULL, &again, at(2026, 1, 20, 0), warning, sizeof(warning));
	check(again.count == 1u, "a configuration that does not compile forgets nothing");
	interface.data_limit.has = 0;
	ncfg_data_uses_look(NULL, &document, &again, at(2026, 1, 20, 0), warning, sizeof(warning));
	ncfg_data_uses_read(NULL, &again);
	check(again.count == 0u, "a limit taken away takes its count with it");

	(void)snprintf(path, sizeof(path), "%s/data-use", dir);
	file = fopen(path, "w");
	if (file) {
		(void)fputs("half a li\nwan0 1767225600 5 5 2 b\n", file);
		(void)fclose(file);
	}
	ncfg_data_uses_read(NULL, &again);
	check(again.count == 1u && again.at[0].used == 5u, "a damaged line costs that line");
	(void)unlink(path);
	check(rmdir(dir) == 0, "nothing else was written");
}

int main(void)
{
	(void)setenv("TZ", "Europe/Stockholm", 1);
	tzset();
	months();
	counting();
	words();
	keeping();
	if (failures) {
		return 1;
	}
	printf("data_use_test: all checks passed\n");
	return 0;
}
