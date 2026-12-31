/*
 * guard.c -- a change somebody asked for through the daemon, until it is known
 * that it did not cut them off (doc/decision/0343).
 *
 * Two halves. **What a request replaced under `conf.d`** is kept in the run
 * directory until the change stands, so that a window which closes unconfirmed
 * puts the files back with the machine: without it a reverted change was still
 * on disk, and the next boot came up cut off. **And where the request came
 * from another host**, that host has to be heard from again after the change.
 */
#include "ncfg/daemon.h"

#include "ncfg/config.h"
#include "ncfg/log.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ABSENT ".absent"
/* The whole configuration as a restore found it; a drop-in's name has no dot first. */
#define WHOLE ".whole.tar"

/* How long after saying that it will report back a client has to write. */
#define ANNOUNCED_SECONDS 30

static int64_t now_seconds(void)
{
	struct timespec now = { 0, 0 };

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (int64_t)now.tv_sec;
}

static char *read_text(const char *path)
{
	FILE  *file = fopen(path, "re");
	char  *text = NULL;
	size_t room = 0;

	if (!file) {
		return NULL;
	}
	if (getdelim(&text, &room, '\0', file) < 0) {
		free(text);
		text = strdup(""); /* an empty file is a file */
	}
	(void)fclose(file);
	return text;
}

static const char *leaf_of(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash ? slash + 1 : path;
}

static int is_drop_in(const char *path)
{
	return strstr(path, "/conf.d/") != NULL;
}

void ncfg_guard_look(const ncfg_daemon_state_t *state, ncfg_guard_look_t *out)
{
	char   err[NCFG_ERROR_MAX];
	size_t at;

	memset(out, 0, sizeof(*out));
	if (!ncfg_config_writable_files(state->paths.config, &out->paths, &out->count, err,
	        sizeof(err))) {
		out->count = 0;
		return;
	}
	out->texts = calloc(out->count + 1u, sizeof(*out->texts));
	for (at = 0; out->texts && at < out->count; at++) {
		out->texts[at] = is_drop_in(out->paths[at]) ? read_text(out->paths[at]) : NULL;
	}
}

void ncfg_guard_look_free(ncfg_guard_look_t *look)
{
	size_t at;

	for (at = 0; look->texts && at < look->count; at++) {
		free(look->texts[at]);
	}
	free(look->texts);
	ncfg_config_paths_free(look->paths, look->count);
	memset(look, 0, sizeof(*look));
}

static const char *text_in(const ncfg_guard_look_t *look, const char *path)
{
	size_t at;

	for (at = 0; look->texts && at < look->count; at++) {
		if (strcmp(look->paths[at], path) == 0) {
			return look->texts[at];
		}
	}
	return NULL;
}

/* Keep what PATH held before, where nothing was kept for it yet: the first is
 * what stood before the window, and a second edit inside it is not. */
static void keep_old(const ncfg_daemon_state_t *state, const char *path, const char *text)
{
	char kept[1200], none[1210], err[NCFG_ERROR_MAX];

	(void)snprintf(kept, sizeof(kept), "%s/undo", state->paths.run);
	(void)mkdir(kept, 0700);
	(void)snprintf(kept, sizeof(kept), "%s/undo/" WHOLE, state->paths.run);
	if (access(kept, F_OK) == 0) {
		return; /* A restore in this window kept all of them already. */
	}
	(void)snprintf(kept, sizeof(kept), "%s/undo/%s", state->paths.run, leaf_of(path));
	(void)snprintf(none, sizeof(none), "%s" ABSENT, kept);
	if (access(kept, F_OK) == 0 || access(none, F_OK) == 0) {
		return;
	}
	if (!ncfg_config_write_atomically(text ? kept : none, text ? text : "",
	        text ? strlen(text) : 0u, 0600, NULL, err, sizeof(err))) {
		ncfg_log_emitf("confirm", NCFG_LOG_WARNING, "what %s held could not be kept, so a "
		    "revert leaves the new one: %s", path, err);
	}
}

void ncfg_guard_take_back(const ncfg_daemon_state_t *state, ncfg_guard_look_t *before)
{
	ncfg_guard_look_t after;
	char              err[NCFG_ERROR_MAX];
	size_t            at;

	ncfg_guard_look(state, &after);
	for (at = 0; at < after.count; at++) {
		if (is_drop_in(after.paths[at]) && !text_in(before, after.paths[at])) {
			(void)unlink(after.paths[at]);
		}
	}
	for (at = 0; at < before->count; at++) {
		const char *old = before->texts ? before->texts[at] : NULL;
		const char *now = text_in(&after, before->paths[at]);

		if (is_drop_in(before->paths[at]) && old && (!now || strcmp(now, old) != 0) &&
		    !ncfg_config_write_atomically(before->paths[at], old, strlen(old), 0644, NULL, err,
		        sizeof(err))) {
			ncfg_log_emitf("config", NCFG_LOG_ERROR, "a refused change could not be taken back: "
			    "%s", err);
		}
	}
	ncfg_guard_look_free(&after);
	ncfg_guard_look_free(before);
}

void ncfg_guard_changed(ncfg_daemon_state_t *state, ncfg_guard_look_t *before, int remote)
{
	ncfg_guard_look_t after;
	size_t            at;
	int               any = 0;

	ncfg_guard_look(state, &after);
	for (at = 0; at < after.count; at++) {
		const char *old = text_in(before, after.paths[at]);
		const char *now = after.texts ? after.texts[at] : NULL;

		if (is_drop_in(after.paths[at]) && now && (!old || strcmp(old, now) != 0)) {
			keep_old(state, after.paths[at], old);
			any = 1;
		}
	}
	for (at = 0; at < before->count; at++) {
		if (is_drop_in(before->paths[at]) && before->texts && before->texts[at] &&
		    !text_in(&after, before->paths[at])) {
			keep_old(state, before->paths[at], before->texts[at]);
			any = 1;
		}
	}
	ncfg_guard_look_free(&after);
	ncfg_guard_look_free(before);
	if (!any) {
		state->guard_window = 0;
	}
	if (any) {
		ncfg_guard_restored(state, remote);
	}
}

void ncfg_guard_restored(ncfg_daemon_state_t *state, int remote)
{
	state->guard_undone = 0;
	state->guard_pending = 1;
	state->guard_remote = state->guard_remote ||
	    (remote && now_seconds() < state->guard_announced);
	/* Asked for again after a revert refused it, it is tried again: the
	 * refusal is against what nobody asked for. */
	free(state->rejected);
	state->rejected = NULL;
}

int ncfg_guard_keep_whole(const ncfg_daemon_state_t *state, const ncfg_snapshot_t *now, int *made,
    char *err, size_t err_size)
{
	char path[1200];

	*made = 0;
	(void)snprintf(path, sizeof(path), "%s/undo", state->paths.run);
	(void)mkdir(path, 0700);
	(void)snprintf(path, sizeof(path), "%s/undo/" WHOLE, state->paths.run);
	if (access(path, F_OK) == 0) {
		return 1;
	}
	*made = ncfg_snapshot_save(path, now, (int64_t)time(NULL), 0600u, NULL, err, err_size);
	return *made;
}

void ncfg_guard_forget_whole(const ncfg_daemon_state_t *state)
{
	char path[1200];

	(void)snprintf(path, sizeof(path), "%s/undo/" WHOLE, state->paths.run);
	(void)unlink(path);
}

/* What a restore replaced, put back; before the drop-ins, which were kept earlier. */
static void put_whole_back(const ncfg_daemon_state_t *state)
{
	char            path[1200], err[NCFG_ERROR_MAX];
	ncfg_snapshot_t then = { NULL, 0 };
	ncfg_snapshot_t now = { NULL, 0 };

	(void)snprintf(path, sizeof(path), "%s/undo/" WHOLE, state->paths.run);
	if (access(path, F_OK) != 0) {
		return;
	}
	if (ncfg_snapshot_load(path, &then, err, sizeof(err)) &&
	    ncfg_snapshot_take(state->paths.config, state->paths.factory, &now, NULL, err, sizeof(err)) &&
	    ncfg_snapshot_put(state->paths.config, &now, &then, NULL, err, sizeof(err))) {
		ncfg_log_emitf("confirm", NCFG_LOG_NOTE, "revert: the %zu files of the configuration are as "
		    "they were before the restore", then.count);
	} else {
		ncfg_log_emitf("confirm", NCFG_LOG_ERROR, "the configuration from before the restore could "
		    "not be put back, so the next start of netcfgd has the restored one: %s", err);
	}
	ncfg_snapshot_free(&then);
	ncfg_snapshot_free(&now);
}

/* Every file kept, handed to `each`; the directory goes with them. */
static void drain(const ncfg_daemon_state_t *state, int restore)
{
	char           dir[1100], path[1400], to[1400], err[NCFG_ERROR_MAX];
	DIR           *kept;
	struct dirent *entry;

	if (restore) {
		put_whole_back(state);
	}
	ncfg_guard_forget_whole(state);
	(void)snprintf(dir, sizeof(dir), "%s/undo", state->paths.run);
	kept = opendir(dir);
	if (!kept) {
		return;
	}
	while ((entry = readdir(kept)) != NULL) {
		const size_t length = strlen(entry->d_name);
		const size_t mark = sizeof(ABSENT) - 1u;
		const int    none = length > mark &&
		    strcmp(entry->d_name + length - mark, ABSENT) == 0;

		if (entry->d_name[0] == '.') {
			continue;
		}
		(void)snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
		if (restore) {
			char *text = none ? NULL : read_text(path);

			(void)snprintf(to, sizeof(to), "%s/conf.d/%.*s", state->paths.config,
			    (int)(none ? length - mark : length), entry->d_name);
			if (none ? unlink(to) != 0 && errno != ENOENT
			         : !text || !ncfg_config_write_atomically(to, text, strlen(text), 0644,
			               NULL, err, sizeof(err))) {
				ncfg_log_emitf("confirm", NCFG_LOG_ERROR, "%s could not be put back, so the "
				    "next start of netcfgd has the change that was undone", to);
			} else {
				ncfg_log_emitf("confirm", NCFG_LOG_NOTE, "revert: %s %s", to,
				    none ? "is taken away again" : "holds what it held before");
			}
			free(text);
		}
		(void)unlink(path);
	}
	(void)closedir(kept);
	(void)rmdir(dir);
}

void ncfg_guard_stands(ncfg_daemon_state_t *state)
{
	drain(state, 0);
	state->guard_pending = 0;
	state->guard_remote = 0;
	state->guard_window = 0;
	state->guard_reach = 0;
	state->guard_heard = 0;
}

void ncfg_guard_undo(ncfg_daemon_state_t *state)
{
	drain(state, 1);
	ncfg_guard_stands(state);
	state->changed_by[0] = '\0';
	state->guard_undone = 1;
}

void ncfg_guard_armed(ncfg_daemon_state_t *state, int reach)
{
	state->guard_pending = 0;
	state->guard_remote = 0;
	state->guard_window = 0;
	state->guard_reach = reach;
	state->guard_heard = 0;
}

ncfg_guard_reached_t ncfg_guard_reached(ncfg_daemon_state_t *state, int window_open, int64_t times)
{
	state->guard_announced = now_seconds() + ANNOUNCED_SECONDS;
	if (state->guard_pending) {
		return NCFG_REACHED_NOT_YET;
	}
	if (!window_open) {
		return state->guard_undone ? NCFG_REACHED_UNDONE : NCFG_REACHED_NOTHING;
	}
	if (!state->guard_reach) {
		return NCFG_REACHED_A_PERSONS;
	}
	if (state->guard_heard == 0 || times <= state->guard_heard) {
		state->guard_heard = state->guard_heard ? state->guard_heard : times;
		return NCFG_REACHED_ONCE;
	}
	return NCFG_REACHED_KEEP;
}
