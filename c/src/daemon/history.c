/*
 * history.c -- the configurations that stood, kept to go back to (`ncfg/daemon.h`,
 * project.md 10.1164).
 *
 * The revert of a window undoes the change just made; this is for the one made
 * yesterday. A snapshot each, in the directory that outlives a reboot, with when and who
 * in its name rather than in the archive: an archive that named a user would give that
 * user the files when root unpacks it.
 */
#include "ncfg/daemon.h"

#include "ncfg/hooks.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/state.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PATH_ROOM 1400u

static int history_dir(const char *run_dir, char *out, size_t out_size)
{
	char kept[1024];
	int  written;

	if (!ncfg_state_kept_dir(run_dir, kept, sizeof(kept))) {
		return 0;
	}
	written = snprintf(out, out_size, "%s/history", kept);
	return written > 0 && (size_t)written < out_size;
}

/* NUMBER.TIME.WHO.tar, `-` for nobody. 0 for a name that is not one. */
static int read_leaf(const char *leaf, ncfg_history_entry_t *out)
{
	unsigned long number;
	long long     when;
	const char   *who;
	const char   *end;
	char         *at;

	if (!isdigit((unsigned char)leaf[0]) || strlen(leaf) >= sizeof(out->leaf)) {
		return 0;
	}
	errno = 0;
	number = strtoul(leaf, &at, 10);
	if (*at != '.' || !isdigit((unsigned char)at[1]) || number == 0ul || number > 0xfffffffful) {
		return 0;
	}
	when = strtoll(at + 1, &at, 10);
	if (*at != '.' || errno != 0) {
		return 0;
	}
	who = at + 1;
	end = strrchr(who, '.');
	if (!end || strcmp(end, ".tar") != 0 || end == who ||
	    (size_t)(end - who) >= sizeof(out->who)) {
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->number = (unsigned)number;
	out->time = (int64_t)when;
	if (strncmp(who, "-.", 2u) != 0) {
		memcpy(out->who, who, (size_t)(end - who));
	}
	memcpy(out->leaf, leaf, strlen(leaf) + 1u);
	return 1;
}

static void remove_kept(const char *dir, const ncfg_history_entry_t *entry)
{
	char path[PATH_ROOM];

	(void)snprintf(path, sizeof(path), "%s/%s", dir, entry->leaf);
	if (unlink(path) == 0) {
		ncfg_log_emitf("config", NCFG_LOG_NOTE, "the kept configuration %u is dropped for newer ones",
		    entry->number);
	}
}

/* Newest first. One more than is kept fits, so that the oldest is seen to be dropped;
 * past that the older are not listed, and nobody but another program put them there. */
static void insert(ncfg_history_t *out, const ncfg_history_entry_t *entry)
{
	const size_t room = sizeof(out->at) / sizeof(out->at[0]);
	size_t       at = 0;

	while (at < out->count && out->at[at].number > entry->number) {
		at++;
	}
	if (at == room) {
		return;
	}
	if (out->count < room) {
		out->count++;
	}
	memmove(&out->at[at + 1u], &out->at[at], (out->count - at - 1u) * sizeof(out->at[0]));
	out->at[at] = *entry;
}

void ncfg_history_list(const char *run_dir, ncfg_history_t *out)
{
	char                 dir[PATH_ROOM - 200u];
	DIR                 *open;
	const struct dirent *found;

	out->count = 0;
	open = history_dir(run_dir, dir, sizeof(dir)) ? opendir(dir) : NULL;
	while (open && (found = readdir(open)) != NULL) {
		ncfg_history_entry_t entry;
		struct stat          about;

		if (read_leaf(found->d_name, &entry) &&
		    fstatat(dirfd(open), found->d_name, &about, AT_SYMLINK_NOFOLLOW) == 0 &&
		    S_ISREG(about.st_mode)) {
			entry.size = (size_t)about.st_size;
			insert(out, &entry);
		}
	}
	if (open) {
		(void)closedir(open);
	}
}

static int load(const char *run_dir, const ncfg_history_entry_t *entry, ncfg_snapshot_t *out,
    char *err, size_t err_size)
{
	char dir[PATH_ROOM - 200u];
	char path[PATH_ROOM];

	out->at = NULL;
	out->count = 0;
	if (!history_dir(run_dir, dir, sizeof(dir))) {
		ncfg_error_set(err, err_size, "the directory they are kept in does not fit a path");
		return 0;
	}
	(void)snprintf(path, sizeof(path), "%s/%s", dir, entry->leaf);
	return ncfg_snapshot_load(path, out, err, err_size);
}

int ncfg_history_read(const char *run_dir, unsigned number, ncfg_snapshot_t *out, char *err,
    size_t err_size)
{
	ncfg_history_t list;
	size_t         at;

	out->at = NULL;
	out->count = 0;
	ncfg_history_list(run_dir, &list);
	for (at = 0; at < list.count; at++) {
		if (list.at[at].number == number) {
			return load(run_dir, &list.at[at], out, err, err_size);
		}
	}
	ncfg_error_set(err, err_size, "no configuration is kept as number %u; `ncfg config history` "
	    "lists those that are", number);
	return 0;
}

/* Whether the files compile to STOOD, hooks and all: an edit made after the change was
 * applied has not stood, and is kept when it does. */
static int files_say(const ncfg_daemon_state_t *state, const ncfg_document_t *stood)
{
	ncfg_config_sources_t sources = { 0 };
	ncfg_lower_diags_t    diags = { 0 };
	ncfg_pending_hooks_t *hooks;
	ncfg_document_t      *document = NULL;
	char                  a[NCFG_DAEMON_HASH_MAX];
	char                  b[NCFG_DAEMON_HASH_MAX];
	char                  why[NCFG_ERROR_MAX];
	int                   same = 0;

	/* Where the hooks would be written, which the document says, and never written. */
	hooks = ncfg_pending_hooks_new(state->paths.run, why, sizeof(why));
	if (hooks && ncfg_config_load_with_profile(state->paths.factory, state->paths.config, &sources,
	        why, sizeof(why))) {
		document = ncfg_config_compile(&sources, ncfg_pending_hooks_sink(hooks), &diags, why,
		    sizeof(why));
	}
	if (document) {
		same = ncfg_daemon_document_hash(document, a, why, sizeof(why)) &&
		    ncfg_daemon_document_hash(stood, b, why, sizeof(why)) && strcmp(a, b) == 0;
	}
	ncfg_document_free(document);
	ncfg_lower_diags_free(&diags);
	ncfg_config_sources_free(&sources);
	ncfg_pending_hooks_free(hooks);
	return same;
}

static void drop_old(const char *run_dir, const char *dir)
{
	ncfg_history_t list;
	size_t         total = 0;
	size_t         at;

	ncfg_history_list(run_dir, &list);
	for (at = 0; at < list.count; at++) {
		total += list.at[at].size;
		if (at >= NCFG_HISTORY_KEPT || (at > 0u && total > NCFG_HISTORY_BYTES_MAX)) {
			remove_kept(dir, &list.at[at]);
		}
	}
}

/* 1 where it is kept or need not be; 0 with a sentence. */
static int keep(ncfg_daemon_state_t *state, const ncfg_document_t *stood, char *err, size_t err_size)
{
	char            dir[PATH_ROOM - 200u];
	char            path[PATH_ROOM];
	ncfg_history_t  list;
	ncfg_snapshot_t now = { NULL, 0 };
	ncfg_snapshot_t newest = { NULL, 0 };
	const time_t    when = time(NULL);
	const unsigned  mode = 0600u;
	int             ok = 1;

	if (!files_say(state, stood)) {
		ncfg_log_emitf("config", NCFG_LOG_NOTE, "the configuration's files have changed since what "
		    "is in force was read from them, so they are not kept as one that stood");
		return 1;
	}
	if (!history_dir(state->paths.run, dir, sizeof(dir))) {
		ncfg_error_set(err, err_size, "the directory they are kept in does not fit a path");
		return 0;
	}
	if (!ncfg_snapshot_take(state->paths.config, state->paths.factory, &now, NULL, err, err_size)) {
		return 0;
	}
	ncfg_history_list(state->paths.run, &list);
	/* One that cannot be read is one these differ from. */
	if (now.count > 0u && (list.count == 0u ||
	        !load(state->paths.run, &list.at[0], &newest, err, err_size) ||
	        !ncfg_snapshot_same(&now, &newest))) {
		const unsigned number = list.count > 0u ? list.at[0].number + 1u : 1u;

		(void)snprintf(path, sizeof(path), "%s/%06u.%lld.%s.tar", dir, number, (long long)when,
		    state->changed_by[0] ? state->changed_by : "-");
		ok = ncfg_snapshot_save(path, &now, (int64_t)when, mode, NULL, err, err_size);
		if (ok) {
			(void)chmod(dir, 0700);
			ncfg_log_emitf("config", NCFG_LOG_NOTE, "this configuration stands and is kept as number "
			    "%u, %zu files, changed by %s", number, now.count,
			    state->changed_by[0] ? state->changed_by : "hand");
			drop_old(state->paths.run, dir);
		}
	}
	ncfg_snapshot_free(&newest);
	ncfg_snapshot_free(&now);
	return ok;
}

void ncfg_history_stood(ncfg_daemon_state_t *state, const ncfg_document_t *stood)
{
	char why[NCFG_ERROR_MAX] = "";

	if (state->paths.config && stood && !keep(state, stood, why, sizeof(why))) {
		ncfg_log_emitf("config", NCFG_LOG_WARNING, "this configuration stands, and could not be kept "
		    "to go back to later: %s", why);
	}
	state->changed_by[0] = '\0';
}

/* The names in either that the other has not, or has otherwise. */
static void write_changed(ncfg_json_writer_t *writer, const ncfg_snapshot_t *set,
    const ncfg_snapshot_t *before)
{
	size_t at;

	for (at = 0; at < set->count; at++) {
		const ncfg_snapshot_file_t *file = &set->at[at];
		const ncfg_snapshot_file_t *old = ncfg_snapshot_find(before, file->file);

		if (!old || old->length != file->length || memcmp(old->text, file->text, file->length) != 0) {
			ncfg_json_write_string_bytes(writer, file->file, strlen(file->file));
		}
	}
	for (at = 0; at < before->count; at++) {
		if (!ncfg_snapshot_find(set, before->at[at].file)) {
			ncfg_json_write_string_bytes(writer, before->at[at].file, strlen(before->at[at].file));
		}
	}
}

int ncfg_history_encode(const char *run_dir, int undo, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_json_writer_t writer;
	ncfg_history_t     list;
	ncfg_snapshot_t    set = { NULL, 0 };
	char               why[NCFG_ERROR_MAX];
	size_t             at;

	ncfg_history_list(run_dir, &list);
	ncfg_json_write_init(&writer, out);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_string(&writer, "response", "config_history");
	ncfg_json_write_key(&writer, "snapshots");
	ncfg_json_write_array_begin(&writer);
	if (list.count > 0u && !load(run_dir, &list.at[0], &set, why, sizeof(why))) {
		ncfg_log_emitf("config", NCFG_LOG_WARNING, "a kept configuration cannot be read: %s", why);
	}
	for (at = 0; at < list.count; at++) {
		ncfg_snapshot_t before = { NULL, 0 };

		if (at + 1u < list.count && !load(run_dir, &list.at[at + 1u], &before, why, sizeof(why))) {
			ncfg_log_emitf("config", NCFG_LOG_WARNING, "a kept configuration cannot be read: %s", why);
		}
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_int(&writer, "number", (int64_t)list.at[at].number);
		ncfg_json_write_member_int(&writer, "time", list.at[at].time);
		if (list.at[at].who[0]) {
			ncfg_json_write_member_string(&writer, "who", list.at[at].who);
		}
		ncfg_json_write_key(&writer, "files");
		ncfg_json_write_array_begin(&writer);
		write_changed(&writer, &set, &before);
		ncfg_json_write_array_end(&writer);
		ncfg_json_write_object_end(&writer);
		ncfg_snapshot_free(&set);
		set = before;
	}
	ncfg_snapshot_free(&set);
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_member_bool(&writer, "undo", undo ? 1 : 0);
	ncfg_json_write_object_end(&writer);
	if (!ncfg_json_write_done(&writer)) {
		out->failed = 1;
		ncfg_error_set(err, err_size, "the kept configurations could not be written out");
		return 0;
	}
	return 1;
}
