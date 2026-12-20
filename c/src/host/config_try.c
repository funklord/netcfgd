/*
 * config_try.c -- the configuration as it would be with some drop-ins changed, read
 * and compiled with nothing written (`ncfg_config_try`).
 *
 * `ncfg_config_install_drop_in` writes the file and takes it back where the whole does
 * not compile, which is right for one file kept at once. Files held for an instant
 * (`together.h`) are to be judged minutes before any of them is on disk, and all
 * together: each alone may not compile.
 */
#include "config_internal.h"
#include "host_internal.h"

#include "ncfg/base.h"
#include "ncfg/config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void forget(ncfg_config_file_t *file)
{
	free(file->name);
	free(file->text);
}

/* PATH's place in the set: where it is, *FOUND 1, or where it would be read. Drop-ins
 * are read in the order of their names, after the main file and what is before it. */
static size_t place_of(const ncfg_config_sources_t *sources, const char *conf_d, const char *path,
    int *found)
{
	const size_t length = strlen(conf_d);
	size_t       at;
	size_t       place = 0;

	*found = 0;
	for (at = 0; at < sources->count; at++) {
		const char *name = sources->at[at].name;

		if (strcmp(name, path) == 0) {
			*found = 1;
			return at;
		}
		if (strncmp(name, conf_d, length) != 0 || name[length] != '/' || strcmp(name, path) < 0) {
			place = at + 1u;
		}
	}
	return place;
}

static int change(ncfg_config_sources_t *sources, const char *conf_d,
    const ncfg_config_change_t *wanted, char *path, char *err, size_t err_size)
{
	ncfg_config_file_t made = { NULL, NULL, 0 };
	int                found;
	const size_t       at = place_of(sources, conf_d, path, &found);

	if (!wanted->text) {
		free(path);
		if (!found) {
			ncfg_error_set(err, err_size, "there is no `%s` here to take away", wanted->name);
			return 0;
		}
		forget(&sources->at[at]);
		sources->count--;
		memmove(&sources->at[at], &sources->at[at + 1u],
		    (sources->count - at) * sizeof(*sources->at));
		return 1;
	}
	made.name = path;
	made.text = strdup(wanted->text);
	made.length = strlen(wanted->text);
	if (made.text && !found && sources->count == sources->capacity) {
		const size_t        room = sources->capacity ? sources->capacity * 2u : 8u;
		ncfg_config_file_t *grown = realloc(sources->at, room * sizeof(*grown));

		if (grown) {
			sources->at = grown;
			sources->capacity = room;
		} else {
			free(made.text);
			made.text = NULL;
		}
	}
	if (!made.text) {
		free(path);
		ncfg_error_set(err, err_size, "out of memory trying a configuration");
		return 0;
	}
	if (found) {
		forget(&sources->at[at]);
	} else {
		memmove(&sources->at[at + 1u], &sources->at[at], (sources->count - at) * sizeof(*sources->at));
		sources->count++;
	}
	sources->at[at] = made;
	return 1;
}

ncfg_document_t *ncfg_config_try(const char *config_dir, const char *factory_dir,
    const ncfg_config_change_t *changes, size_t count, char *err, size_t err_size)
{
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document = NULL;
	char                 *chosen = ncfg_config_drop_in_path(config_dir, NCFG_PROFILE_DROP_IN, err, err_size);
	char                 *conf_d = ncfg_host_join(config_dir, "conf.d", err, err_size);
	size_t                at;
	int                   ok = chosen && conf_d;

	/* A profile is read after the drop-ins and wins over them, so the change would be
	 * kept and do nothing; and folding it is a change of its own to make. */
	if (ok && access(chosen, F_OK) == 0) {
		ncfg_error_set(err, err_size, "a profile is chosen on this host, and it would override the "
		    "change: `ncfg profile unset` there first");
		ok = 0;
	}
	ok = ok && ncfg_config_load_with_profile(factory_dir, config_dir, &sources, err, err_size);
	for (at = 0; ok && at < count; at++) {
		char *path = ncfg_config_drop_in_path(config_dir, changes[at].name, err, err_size);

		ok = path && change(&sources, conf_d, &changes[at], path, err, err_size);
	}
	if (ok) {
		document = ncfg_config_compile_for_reading(&sources, err, err_size);
	}
	ncfg_config_sources_free(&sources);
	free(conf_d);
	free(chosen);
	return document;
}
