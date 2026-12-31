/*
 * snapshot.c -- the configuration's files taken, judged and put back as one
 * (`ncfg/snapshot.h`).
 */
#include "config_internal.h"
#include "host_internal.h"

#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/log.h"
#include "ncfg/secrets.h"
#include "ncfg/snapshot.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAIN_FILE "netcfgd.conf"

/* What is after PREFIX in TEXT, or NULL where it does not begin so. */
static const char *after(const char *text, const char *prefix)
{
	const size_t length = strlen(prefix);

	return strncmp(text, prefix, length) == 0 ? text + length : NULL;
}

ncfg_snapshot_kind_t ncfg_snapshot_kind_of(const char *file)
{
	const char *rest;
	const char *slash;

	if (!ncfg_snapshot_name_ok(file, NULL, 0)) {
		return NCFG_SNAPSHOT_NOTHING;
	}
	if (strcmp(file, MAIN_FILE) == 0) {
		return NCFG_SNAPSHOT_MAIN;
	}
	/* A credential is never in one, and a file that says it is one is not put there. */
	if (after(file, "secrets/") || strcmp(file, "secrets") == 0) {
		return NCFG_SNAPSHOT_NOTHING;
	}
	rest = after(file, "probe/");
	if (rest) {
		return ncfg_secret_name_usable(rest, NULL, 0) ? NCFG_SNAPSHOT_PROBE : NCFG_SNAPSHOT_NOTHING;
	}
	rest = after(file, "conf.d/");
	if (rest && !strchr(rest, '/') && ncfg_config_is_conf(rest)) {
		return NCFG_SNAPSHOT_DROP_IN;
	}
	rest = after(file, "profile/");
	slash = rest ? strchr(rest, '/') : NULL;
	if (slash && !strchr(slash + 1, '/') && ncfg_config_is_conf(slash + 1)) {
		return NCFG_SNAPSHOT_PROFILE;
	}
	return NCFG_SNAPSHOT_NAMED;
}

/* ------------------------------------------------------------------------ *
 * Taking one
 * ------------------------------------------------------------------------ */

static void leave_out(ncfg_buf_t *left_out, const char *path, const char *why)
{
	ncfg_log_emitf("config", NCFG_LOG_NOTE, "%s is not in the configuration's snapshot: it %s", path,
	    why);
	if (left_out) {
		ncfg_buf_addf(left_out, "%s %s\n", path, why);
	}
}

/* One file into the set. A configuration file that cannot be is an error; one that is
 * only NAMED, or a program, is left out and said. */
static int take_file(ncfg_snapshot_t *out, const char *config_dir, const char *file, int must,
    ncfg_buf_t *left_out, char *err, size_t err_size)
{
	struct stat about;
	char        why[NCFG_ERROR_MAX];
	char       *path = ncfg_host_join(config_dir, file, err, err_size);
	char       *text = NULL;
	size_t      length = 0;
	int         ok = 0;

	if (!path) {
		return 0;
	}
	if (stat(path, &about) != 0 || !S_ISREG(about.st_mode)) {
		(void)snprintf(why, sizeof(why), "is not a file that is there");
	} else if (about.st_size > (off_t)NCFG_SNAPSHOT_BYTES_MAX) {
		(void)snprintf(why, sizeof(why), "is larger than a snapshot, %u bytes",
		    NCFG_SNAPSHOT_BYTES_MAX);
	} else if (!(text = ncfg_host_read_file(path, &length, NCFG_SNAPSHOT_BYTES_MAX))) {
		(void)snprintf(why, sizeof(why), "could not be read: %s", strerror(errno));
	} else {
		ok = ncfg_snapshot_add(out, file, text, length, (unsigned)(about.st_mode & 0777), why,
		    sizeof(why));
	}
	free(text);
	if (!ok && must) {
		ncfg_error_set(err, err_size, "%s: %s", path, why);
	} else if (!ok) {
		leave_out(left_out, path, why);
		ok = 1;
	}
	free(path);
	return ok;
}

/* The files of CONFIG_DIR/LEAF by the names WANTED accepts, each as LEAF/NAME. */
static int take_directory(ncfg_snapshot_t *out, const char *config_dir, const char *leaf,
    ncfg_snapshot_kind_t wanted, ncfg_buf_t *left_out, char *err, size_t err_size)
{
	char                *path = ncfg_host_join(config_dir, leaf, err, err_size);
	DIR                 *open;
	const struct dirent *entry;
	int                  ok = path != NULL;

	open = path ? opendir(path) : NULL;
	while (open && ok && (entry = readdir(open)) != NULL) {
		char        file[PATH_MAX];
		struct stat about;

		if (entry->d_name[0] == '.' && !ncfg_config_is_conf(entry->d_name)) {
			continue;
		}
		if ((size_t)snprintf(file, sizeof(file), "%s/%s", leaf, entry->d_name) >= sizeof(file) ||
		    ncfg_snapshot_kind_of(file) != wanted ||
		    fstatat(dirfd(open), entry->d_name, &about, 0) != 0 || !S_ISREG(about.st_mode)) {
			continue;
		}
		ok = take_file(out, config_dir, file, wanted != NCFG_SNAPSHOT_PROBE, left_out, err, err_size);
	}
	if (open) {
		(void)closedir(open);
	}
	free(path);
	return ok;
}

static int take_profiles(ncfg_snapshot_t *out, const char *config_dir, ncfg_buf_t *left_out,
    char *err, size_t err_size)
{
	char                *path = ncfg_host_join(config_dir, "profile", err, err_size);
	DIR                 *open;
	const struct dirent *entry;
	int                  ok = path != NULL;

	open = path ? opendir(path) : NULL;
	while (open && ok && (entry = readdir(open)) != NULL) {
		char leaf[NAME_MAX + 16];

		if (entry->d_name[0] != '.') {
			(void)snprintf(leaf, sizeof(leaf), "profile/%s", entry->d_name);
			ok = take_directory(out, config_dir, leaf, NCFG_SNAPSHOT_PROFILE, left_out, err, err_size);
		}
	}
	if (open) {
		(void)closedir(open);
	}
	free(path);
	return ok;
}

/*
 * PATH, which the configuration names, where it lies under CONFIG_DIR. By where it is
 * rather than how it is written: `conf.d/../site.conf` is `site.conf`.
 */
static int take_named(ncfg_snapshot_t *out, const char *config_dir, const char *path,
    ncfg_buf_t *left_out, char *err, size_t err_size)
{
	char        home[PATH_MAX];
	char        real[PATH_MAX];
	const char *file = after(path, config_dir);
	size_t      length;

	while (file && *file == '/') {
		file++;
	}
	if (file && ncfg_snapshot_find(out, file)) {
		return 1;
	}
	if (!realpath(config_dir, home) || !realpath(path, real)) {
		leave_out(left_out, path, "is not a file that is there");
		return 1;
	}
	length = strlen(home);
	if (strncmp(real, home, length) != 0 || real[length] != '/') {
		leave_out(left_out, path, "is outside the configuration's directory");
		return 1;
	}
	file = real + length + 1u;
	if (ncfg_snapshot_find(out, file)) {
		return 1;
	}
	if (ncfg_snapshot_kind_of(file) != NCFG_SNAPSHOT_NAMED) {
		leave_out(left_out, path, "is not one a snapshot holds");
		return 1;
	}
	return take_file(out, config_dir, file, 0, left_out, err, err_size);
}

/* Whether PATH is in DIR, as it is written. */
static int is_under(const char *path, const char *dir)
{
	const char *rest = dir && dir[0] ? after(path, dir) : NULL;

	return rest && (*rest == '/' || dir[strlen(dir) - 1u] == '/');
}

int ncfg_snapshot_take(const char *config_dir, const char *factory_dir, ncfg_snapshot_t *out,
    ncfg_buf_t *left_out, char *err, size_t err_size)
{
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document = NULL;
	char                **paths = NULL;
	char                  why[NCFG_ERROR_MAX];
	size_t                count = 0;
	size_t                at;
	size_t                one;
	int                   ok;

	out->at = NULL;
	out->count = 0;
	ok = ncfg_config_writable_files(config_dir, &paths, &count, err, err_size);
	for (at = 0; ok && at < count; at++) {
		const char *leaf = strrchr(paths[at], '/');
		const char *file = after(paths[at], config_dir);

		while (file && *file == '/') {
			file++;
		}
		ok = take_file(out, config_dir, file ? file : leaf ? leaf + 1 : paths[at], 1, left_out, err,
		    err_size);
	}
	ncfg_config_paths_free(paths, count);
	ok = ok && take_profiles(out, config_dir, left_out, err, err_size) &&
	    take_directory(out, config_dir, "probe", NCFG_SNAPSHOT_PROBE, left_out, err, err_size);
	/* What they name. A configuration that does not load has its own files all the same. */
	if (ok && ncfg_config_load_with_profile(factory_dir, config_dir, &sources, why, sizeof(why))) {
		document = ncfg_config_compile_for_reading(&sources, why, sizeof(why));
		for (at = 0; ok && at < sources.count; at++) {
			if (!is_under(sources.at[at].name, factory_dir) || is_under(sources.at[at].name, config_dir)) {
				ok = take_named(out, config_dir, sources.at[at].name, left_out, err, err_size);
			}
		}
	}
	/* A list elsewhere is somebody else's, fetched or put there; only one kept with the
	 * configuration is the configuration's. */
	for (at = 0; ok && document && at < document->host_list_count; at++) {
		for (one = 0; ok && one < document->host_lists[at].file_count; one++) {
			if (is_under(document->host_lists[at].file[one], config_dir)) {
				ok = take_named(out, config_dir, document->host_lists[at].file[one], left_out, err,
				    err_size);
			}
		}
	}
	for (at = 0; ok && document && at < document->block_list_count; at++) {
		for (one = 0; ok && one < document->block_lists[at].file_count; one++) {
			if (is_under(document->block_lists[at].file[one], config_dir)) {
				ok = take_named(out, config_dir, document->block_lists[at].file[one], left_out, err,
				    err_size);
			}
		}
	}
	ncfg_document_free(document);
	ncfg_config_sources_free(&sources);
	if (!ok) {
		ncfg_snapshot_free(out);
	}
	return ok;
}

const char *ncfg_snapshot_private(const ncfg_snapshot_t *set)
{
	size_t at;

	for (at = 0; at < set->count; at++) {
		const ncfg_snapshot_kind_t kind = ncfg_snapshot_kind_of(set->at[at].file);

		if ((set->at[at].mode & 0004u) == 0u && kind != NCFG_SNAPSHOT_MAIN &&
		    kind != NCFG_SNAPSHOT_DROP_IN) {
			return set->at[at].file;
		}
	}
	return NULL;
}

/* ------------------------------------------------------------------------ *
 * Judging one
 * ------------------------------------------------------------------------ */

/* DIR/FILE in OUT, which holds PATH_MAX; 0 where it does not fit. */
static int path_in(char *out, const char *dir, const char *file)
{
	const int written = snprintf(out, PATH_MAX, "%s/%s", dir, file);

	return written > 0 && written < PATH_MAX;
}

/* The directory PATH lies in, made. */
static int make_room(const char *path, int *denied, char *err, size_t err_size)
{
	char *directory = strdup(path);
	char *slash = directory ? strrchr(directory, '/') : NULL;
	int   ok = slash != NULL;

	if (ok) {
		*slash = '\0';
		ok = ncfg_host_make_write_directory(directory, (mode_t)0755, denied, err, err_size);
	} else {
		ncfg_error_set(err, err_size, "out of memory");
	}
	free(directory);
	return ok;
}

static int stage(const char *path, const ncfg_snapshot_file_t *file, char *err, size_t err_size)
{
	int fd;
	int ok;

	if (!make_room(path, NULL, err, err_size)) {
		return 0;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, (mode_t)0600);
	ok = fd >= 0 && write(fd, file->text, file->length) == (ssize_t)file->length;
	if (!ok) {
		ncfg_error_set(err, err_size, "it could not be staged to be looked at: %s", strerror(errno));
	}
	if (fd >= 0) {
		(void)close(fd);
	}
	return ok;
}

/* What `stage` made under DIRECTORY, by the names it was made by, and the directories
 * those are in, each gone once it is empty. */
static void unstage(const char *directory, const ncfg_snapshot_t *set)
{
	size_t at;

	for (at = 0; at < set->count; at++) {
		char  path[PATH_MAX];
		char *slash;

		if (!path_in(path, directory, set->at[at].file)) {
			continue;
		}
		(void)unlink(path);
		while ((slash = strrchr(path, '/')) != NULL && (size_t)(slash - path) > strlen(directory)) {
			*slash = '\0';
			(void)rmdir(path);
		}
	}
	(void)rmdir(directory);
}

/* SAID with every STAGED in it spelt CONFIG_DIR: the file somebody has is not the one
 * that was looked at. */
static void spell(const char *said, const char *staged, const char *config_dir, char *err,
    size_t err_size)
{
	char        out[NCFG_ERROR_MAX] = "";
	size_t      length = 0;
	const char *at = said;
	const char *found;

	while ((found = strstr(at, staged)) != NULL && length < sizeof(out)) {
		length += (size_t)snprintf(out + length, sizeof(out) - length, "%.*s%s", (int)(found - at), at,
		    config_dir);
		at = found + strlen(staged);
	}
	if (length < sizeof(out)) {
		(void)snprintf(out + length, sizeof(out) - length, "%s", at);
	}
	ncfg_error_set(err, err_size, "%s", out);
}

static int names_file(char *const *files, size_t count, const char *config_dir, const char *file)
{
	size_t at;

	for (at = 0; at < count; at++) {
		const char *rest = is_under(files[at], config_dir) ? after(files[at], config_dir) : NULL;

		while (rest && *rest == '/') {
			rest++;
		}
		if (rest && strcmp(rest, file) == 0) {
			return 1;
		}
	}
	return 0;
}

/* Whether the configuration itself names FILE: an archive may bring no other. */
static int is_named(const ncfg_config_sources_t *sources, const ncfg_document_t *document,
    const char *config_dir, const char *staged, const char *file)
{
	char   wanted[PATH_MAX];
	char   path[PATH_MAX];
	char   real[PATH_MAX];
	size_t at;

	if (path_in(path, staged, file) && realpath(path, wanted)) {
		for (at = 0; at < sources->count; at++) {
			if (realpath(sources->at[at].name, real) && strcmp(real, wanted) == 0) {
				return 1;
			}
		}
	}
	for (at = 0; at < document->host_list_count; at++) {
		if (names_file(document->host_lists[at].file, document->host_lists[at].file_count, config_dir,
		        file)) {
			return 1;
		}
	}
	for (at = 0; at < document->block_list_count; at++) {
		if (names_file(document->block_lists[at].file, document->block_lists[at].file_count,
		        config_dir, file)) {
			return 1;
		}
	}
	return 0;
}

ncfg_document_t *ncfg_snapshot_try(const char *config_dir, const char *factory_dir,
    const char *scratch, const ncfg_snapshot_t *set, char *err, size_t err_size)
{
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document = NULL;
	char                  staged[PATH_MAX];
	char                  why[NCFG_ERROR_MAX] = "";
	size_t                at;
	int                   any = 0;
	int                   ok = 1;

	for (at = 0; at < set->count; at++) {
		const ncfg_snapshot_kind_t kind = ncfg_snapshot_kind_of(set->at[at].file);

		if (kind == NCFG_SNAPSHOT_NOTHING) {
			ncfg_error_set(err, err_size, "`%s` is not a file of a configuration's",
			    set->at[at].file);
			return NULL;
		}
		any |= kind == NCFG_SNAPSHOT_MAIN || kind == NCFG_SNAPSHOT_DROP_IN;
	}
	if (!any) {
		ncfg_error_set(err, err_size, "it holds neither netcfgd.conf nor anything in conf.d, so it is "
		    "no configuration; `ncfg reset` is what leaves a machine without one");
		return NULL;
	}
	if (snprintf(staged, sizeof(staged), "%s/restore.XXXXXX", scratch) >= (int)sizeof(staged) - 256 ||
	    !mkdtemp(staged)) {
		ncfg_error_set(err, err_size, "there is nowhere under %s to look at it first: %s", scratch,
		    strerror(errno));
		return NULL;
	}
	for (at = 0; ok && at < set->count; at++) {
		char path[PATH_MAX];

		ok = path_in(path, staged, set->at[at].file) && stage(path, &set->at[at], why, sizeof(why));
	}
	/* `include "/etc/netcfgd/site.conf"` is the one of this set, not the one there now. */
	sources.moved_from = config_dir;
	sources.moved_to = staged;
	if (ok && ncfg_config_load_with_profile(factory_dir, staged, &sources, why, sizeof(why))) {
		document = ncfg_config_compile_for_reading(&sources, why, sizeof(why));
	}
	for (at = 0; document && at < set->count; at++) {
		if (ncfg_snapshot_kind_of(set->at[at].file) == NCFG_SNAPSHOT_NAMED &&
		    !is_named(&sources, document, config_dir, staged, set->at[at].file)) {
			(void)snprintf(why, sizeof(why), "`%s` is in it, and nothing in its configuration names it",
			    set->at[at].file);
			ncfg_document_free(document);
			document = NULL;
		}
	}
	ncfg_config_sources_free(&sources);
	unstage(staged, set);
	if (!document) {
		spell(why, staged, config_dir, err, err_size);
	}
	return document;
}

/* ------------------------------------------------------------------------ *
 * Putting one back
 * ------------------------------------------------------------------------ */

static int differs(const ncfg_snapshot_file_t *file, const ncfg_snapshot_t *from)
{
	const ncfg_snapshot_file_t *other = ncfg_snapshot_find(from, file->file);

	return !other || other->length != file->length ||
	    memcmp(other->text, file->text, file->length) != 0;
}

/* What a file is written with where it is not there to keep its own: never one that
 * others may write, whatever an archive says. */
static unsigned mode_for(const ncfg_snapshot_file_t *file)
{
	if (ncfg_snapshot_kind_of(file->file) == NCFG_SNAPSHOT_PROBE) {
		return 0755u;
	}
	return file->mode ? (file->mode & 0644u) | 0600u : 0644u;
}

static int put_all(const char *config_dir, const ncfg_snapshot_t *now, const ncfg_snapshot_t *then,
    int *denied, char *err, size_t err_size)
{
	char        path[PATH_MAX];
	struct stat about;
	size_t      at;

	for (at = 0; at < then->count; at++) {
		const ncfg_snapshot_file_t *file = &then->at[at];

		if (!differs(file, now)) {
			continue;
		}
		if (!path_in(path, config_dir, file->file) || !make_room(path, denied, err, err_size) ||
		    !ncfg_config_write_atomically(path, file->text, file->length,
		        lstat(path, &about) == 0 ? (unsigned)(about.st_mode & 0777) : mode_for(file), denied,
		        err, err_size)) {
			return 0;
		}
	}
	for (at = 0; at < now->count; at++) {
		if (ncfg_snapshot_find(then, now->at[at].file)) {
			continue;
		}
		if (!path_in(path, config_dir, now->at[at].file)) {
			continue;
		}
		if (unlink(path) != 0 && errno != ENOENT) {
			if (denied) {
				*denied = errno == EACCES || errno == EPERM || errno == EROFS;
			}
			ncfg_error_set(err, err_size, "%s could not be taken away: %s", path, strerror(errno));
			return 0;
		}
		if (ncfg_snapshot_kind_of(now->at[at].file) == NCFG_SNAPSHOT_PROFILE) {
			/* A profile is its directory (0151): an empty one is still listed. */
			*strrchr(path, '/') = '\0';
			(void)rmdir(path);
		}
	}
	return 1;
}

int ncfg_snapshot_put(const char *config_dir, const ncfg_snapshot_t *now,
    const ncfg_snapshot_t *then, int *denied, char *err, size_t err_size)
{
	const ncfg_snapshot_t *const both[] = { then, now };
	char                         why[NCFG_ERROR_MAX];
	size_t                       which;
	size_t                       at;

	if (denied) {
		*denied = 0;
	}
	for (which = 0; which < 2u; which++) {
		for (at = 0; at < both[which]->count; at++) {
			const ncfg_snapshot_file_t *file = &both[which]->at[at];
			char                        path[PATH_MAX];
			struct stat                 about;

			if (which == 0u ? !differs(file, now) : ncfg_snapshot_find(then, file->file) != NULL) {
				continue;
			}
			if (!path_in(path, config_dir, file->file)) {
				ncfg_error_set(err, err_size, "`%s` does not fit in a path", file->file);
				return 0;
			}
			if (lstat(path, &about) == 0 && !S_ISREG(about.st_mode)) {
				ncfg_error_set(err, err_size, "%s is %s, so nothing was changed: what it stands for is "
				    "kept somewhere else, and is changed there", path,
				    S_ISLNK(about.st_mode) ? "a link" : "not a plain file");
				return 0;
			}
		}
	}
	if (put_all(config_dir, now, then, denied, err, err_size)) {
		return 1;
	}
	if (!put_all(config_dir, then, now, NULL, why, sizeof(why))) {
		ncfg_log_emitf("config", NCFG_LOG_ERROR, "a restore that failed could not be taken back whole, "
		    "so the configuration is part one and part the other: %s", why);
	}
	return 0;
}

int ncfg_snapshot_save(const char *path, const ncfg_snapshot_t *set, int64_t when, unsigned mode,
    size_t *size, char *err, size_t err_size)
{
	size_t length = 0;
	char  *bytes = ncfg_snapshot_tar(set, when, &length, err, err_size);
	int    ok;

	ok = bytes && ncfg_host_write_atomically(path, bytes, length, (mode_t)mode, err, err_size);
	free(bytes);
	if (ok && size) {
		*size = length;
	}
	return ok;
}

int ncfg_snapshot_load(const char *path, ncfg_snapshot_t *out, char *err, size_t err_size)
{
	char   why[NCFG_ERROR_MAX];
	size_t length = 0;
	char  *bytes = ncfg_host_read_file(path, &length, NCFG_SNAPSHOT_TAR_MAX + 1u);
	int    ok;

	out->at = NULL;
	out->count = 0;
	if (!bytes) {
		ncfg_error_set(err, err_size, "%s could not be read: %s", path, strerror(errno));
		return 0;
	}
	ok = ncfg_snapshot_untar(bytes, length, out, why, sizeof(why));
	free(bytes);
	if (!ok) {
		ncfg_error_set(err, err_size, "%s is not a configuration's backup: %s", path, why);
	}
	return ok;
}
