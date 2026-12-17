/*
 * replaced.c -- taking the firewall netcfgd's replaced out of force, and
 * putting it back (project.md 10.1057).
 *
 * THE ORDER IS THE POINT
 *   Back first, then out. What is taken out is on disk before it is gone from
 *   the kernel, and what is put back is in the kernel before it is gone from
 *   disk. Cut short anywhere, the rules are in one of the two, and the next
 *   apply finds the difference and finishes it.
 */
#include "ncfg/service.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/log.h"
#include "ncfg/replaced.h"
#include "ncfg/rules.h"
#include "ncfg/state.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IPTABLES    4 /* the holders iptables has; the fifth is nft itself */

/* What has been kept, "" where nothing has. NULL on out of memory, or for a
 * file that is there and cannot be read: writing over it would lose it. */
static char *load(const char *path, char *err, size_t err_size)
{
	FILE  *file = fopen(path, "re");
	char  *text = NULL;
	size_t room = 0;

	if (!file) {
		if (errno != ENOENT) {
			ncfg_error_set(err, err_size, "could not read %s: %s", path, strerror(errno));
			return NULL;
		}
		return strdup("");
	}
	if (getdelim(&text, &room, '\0', file) < 0) {
		free(text);
		text = strdup("");
	}
	(void)fclose(file);
	return text;
}

static int store(const char *path, const char *records, char *err, size_t err_size)
{
	if (records[0] == '\0') {
		if (unlink(path) != 0 && errno != ENOENT) {
			ncfg_error_set(err, err_size, "could not remove %s: %s", path, strerror(errno));
			return 0;
		}
		return 1;
	}
	return ncfg_write_atomically(path, records, strlen(records), 0600u, err, err_size);
}

/* `nftables:inet/filter` into its two words. */
static int table_words(const char *entry, char *family, char *table, size_t size)
{
	const char *slash = strchr(entry, '/');

	if (strncmp(entry, "nftables:", 9u) != 0 || !slash) {
		return 0;
	}
	(void)snprintf(family, size, "%.*s", (int)(slash - entry - 9), entry + 9);
	(void)snprintf(table, size, "%s", slash + 1);
	return 1;
}

/* The listing under a table's record, for nft to load. */
static char *listing_of(const char *records, const char *family, const char *table)
{
	char        head[192];
	const char *at;
	const char *end;

	(void)snprintf(head, sizeof(head), "@ nftables %s %s -\n", family, table);
	at = strstr(records, head);
	if (!at) {
		return NULL;
	}
	at += strlen(head);
	end = strncmp(at, "@ ", 2u) == 0 ? at : strstr(at, "\n@ ");
	return end ? strndup(at, (size_t)(end - at) + (end == at ? 0u : 1u)) : strdup(at);
}

static int has(const char *const *entries, size_t count, const char *entry)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(entries[at], entry) == 0) {
			return 1;
		}
	}
	return 0;
}

static int put_back(const char *path, const char *proc_root, char **records,
    const char *const *entries, size_t count, char *err, size_t err_size)
{
	char     **kept = NULL;
	size_t     kept_count = 0;
	ncfg_buf_t left;
	size_t     at;
	int        holder;
	int        going = 0;
	int        ok = ncfg_replaced_entries(*records, &kept, &kept_count);

	for (at = 0; at < kept_count; at++) {
		going = going || !has(entries, count, kept[at]);
	}
	for (holder = 0; ok && going && holder < IPTABLES; holder++) {
		char     **lines = NULL;
		size_t     line_count = 0;
		ncfg_buf_t script;

		ncfg_buf_init(&script, 0);
		ok = ncfg_rules_read((ncfg_rules_holder_t)holder, proc_root, &lines, &line_count, err,
		        err_size) &&
		    ncfg_replaced_put_back(*records, (ncfg_rules_holder_t)holder,
		        (const char *const *)lines, line_count, entries, count, &script);
		if (ok && script.length) {
			ok = ncfg_rules_write((ncfg_rules_holder_t)holder, ncfg_buf_text(&script), err,
			    err_size);
		}
		ncfg_buf_free(&script);
		ncfg_rules_free(lines, line_count);
	}
	for (at = 0; ok && at < kept_count; at++) {
		char  family[64];
		char  table[64];
		char *there = NULL;
		char *listing;

		if (has(entries, count, kept[at]) ||
		    !table_words(kept[at], family, table, sizeof(table))) {
			continue;
		}
		/* Loaded again by its own service meanwhile: that one stands. */
		ok = ncfg_rules_table_read(family, table, &there, err, err_size);
		if (ok && !there) {
			listing = listing_of(*records, family, table);
			ok = !listing || ncfg_rules_table_load(listing, err, err_size);
			free(listing);
		}
		free(there);
	}
	ncfg_buf_init(&left, 0);
	if (ok && going) {
		ok = ncfg_replaced_keep(*records, entries, count, &left) &&
		    store(path, ncfg_buf_text(&left), err, err_size);
		if (ok) {
			free(*records);
			*records = strdup(ncfg_buf_text(&left));
			ok = *records != NULL;
			ncfg_log_emitf("firewall", NCFG_LOG_NOTE,
			    "the rules netcfgd's firewall had replaced are in force again");
		}
	}
	ncfg_buf_free(&left);
	ncfg_rules_free(kept, kept_count);
	return ok;
}

/* `fresh`'s records that `records` does not hold already: the first that was
 * taken out is the one to go back to, not what a boot has loaded since. */
static int add_new(ncfg_buf_t *records, const char *fresh, ncfg_rules_holder_t holder)
{
	char **entries = NULL;
	size_t count = 0;
	size_t at;
	int    ok = ncfg_replaced_entries(fresh, &entries, &count);

	for (at = 0; ok && at < count; at++) {
		const char *one = entries[at];

		if (!ncfg_replaced_holds(ncfg_buf_text(records), holder, one)) {
			ok = ncfg_replaced_keep(fresh, &one, 1u, records);
		}
	}
	ncfg_rules_free(entries, count);
	return ok;
}

int ncfg_service_firewall_replaces(const char *run_dir, const char *proc_root,
    const char *const *entries, size_t count, char *err, size_t err_size)
{
	char       dir[512];
	char       path[512 + 32];
	char      *records;
	char      *scripts[IPTABLES] = { NULL, NULL, NULL, NULL };
	ncfg_buf_t all;
	size_t     at;
	int        holder;
	int        ok;

	ncfg_error_set(err, err_size, "out of memory");
	if (!ncfg_state_kept_dir(run_dir, dir, sizeof(dir))) {
		ncfg_error_set(err, err_size, "the state directory does not fit a path");
		return 0;
	}
	(void)snprintf(path, sizeof(path), "%s/%s", dir, NCFG_REPLACED_FILE);
	records = load(path, err, err_size);
	if (!records) {
		return 0;
	}
	if (!put_back(path, proc_root, &records, entries, count, err, err_size)) {
		free(records);
		return 0;
	}
	ncfg_buf_init(&all, 0);
	ncfg_buf_addf(&all, "%s", records);
	ok = 1;
	for (holder = 0; ok && count && holder < IPTABLES; holder++) {
		char     **lines = NULL;
		size_t     line_count = 0;
		ncfg_buf_t script;
		ncfg_buf_t fresh;

		ncfg_buf_init(&script, 0);
		ncfg_buf_init(&fresh, 0);
		ok = ncfg_rules_read((ncfg_rules_holder_t)holder, proc_root, &lines, &line_count, err,
		        err_size) &&
		    ncfg_replaced_take_out((ncfg_rules_holder_t)holder, (const char *const *)lines,
		        line_count, entries, count, &script, &fresh) &&
		    add_new(&all, ncfg_buf_text(&fresh), (ncfg_rules_holder_t)holder);
		if (ok && script.length) {
			scripts[holder] = strdup(ncfg_buf_text(&script));
			ok = scripts[holder] != NULL;
		}
		ncfg_buf_free(&script);
		ncfg_buf_free(&fresh);
		ncfg_rules_free(lines, line_count);
	}
	for (at = 0; ok && at < count; at++) {
		char  family[64];
		char  table[64];
		char *listing = NULL;

		if (!table_words(entries[at], family, table, sizeof(table)) ||
		    ncfg_replaced_holds(ncfg_buf_text(&all), NCFG_RULES_NFTABLES, entries[at])) {
			continue;
		}
		ok = ncfg_rules_table_read(family, table, &listing, err, err_size);
		if (ok && listing) {
			ncfg_replaced_record_table(entries[at], listing, &all);
		}
		free(listing);
	}
	if (ok && strcmp(ncfg_buf_text(&all), records) != 0) {
		ok = !ncfg_buf_failed(&all) && store(path, ncfg_buf_text(&all), err, err_size);
	}
	for (holder = 0; ok && holder < IPTABLES; holder++) {
		if (scripts[holder]) {
			ok = ncfg_rules_write((ncfg_rules_holder_t)holder, scripts[holder], err, err_size);
		}
	}
	for (at = 0; ok && at < count; at++) {
		char  family[64];
		char  table[64];
		char *listing = NULL;

		if (!table_words(entries[at], family, table, sizeof(table))) {
			continue;
		}
		ok = ncfg_rules_table_read(family, table, &listing, err, err_size) &&
		    (!listing || ncfg_rules_table_delete(family, table, err, err_size));
		if (!ok && listing && strstr(listing, "flags owner")) {
			ncfg_error_set(err, err_size, "the table `%s %s` belongs to a running program, and nobody "
			    "else may take it out: stop that program, and it goes", family, table);
		}
		free(listing);
	}
	/* Touched even where the records did not change, since the observer reads
	 * iptables afresh when this file's time moves. */
	if (ok && all.length && strcmp(ncfg_buf_text(&all), records) == 0) {
		ok = store(path, ncfg_buf_text(&all), err, err_size);
	}
	for (holder = 0; holder < IPTABLES; holder++) {
		free(scripts[holder]);
	}
	ncfg_buf_free(&all);
	free(records);
	if (ok && err && err_size) {
		err[0] = '\0';
	}
	return ok;
}
