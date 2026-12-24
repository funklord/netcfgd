/*
 * record.c -- what netcfgd made on a UniFi controller, kept where a reboot
 * leaves it (project.md 10.1114).
 *
 * WHY A RECORD, AND WHY NOT IN /run
 *   netcfgd deletes from a controller only what it created there: a network
 *   somebody made in the controller's pages, and named the same as one a
 *   block once named, is not netcfgd's to take away. The controller cannot
 *   say who made what -- every object's `metadata.origin` is USER_DEFINED,
 *   whoever the user was -- so netcfgd keeps its own word for it. It outlives
 *   a reboot, as the objects on the controller do; /run would forget them and
 *   leave them nobody's.
 *
 *   KEPT_DIR/unifi/NAME, one line an object: its kind, a tab, its name.
 *   Names have no control byte in them -- the compiler refuses one -- so a
 *   line is always one object.
 */
#include "ncfg/unifi.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/state.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define RECORD_MAX (256u * 1024u)

static int record_path(const char *run_dir, const char *controller, char *path, size_t size,
    char *dir, size_t dir_size)
{
	char kept[512];

	if (!ncfg_state_kept_dir(run_dir, kept, sizeof(kept)) || !controller ||
	    strchr(controller, '/') || controller[0] == '.' || controller[0] == '\0') {
		return 0;
	}
	return (size_t)snprintf(dir, dir_size, "%s/unifi", kept) < dir_size &&
	    (size_t)snprintf(path, size, "%s/unifi/%s", kept, controller) < size;
}

static void lines_free(char **lines, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		free(lines[at]);
	}
	free(lines);
}

int ncfg_unifi_owned_read(const char *run_dir, const char *controller, char ***lines,
    size_t *count)
{
	char   path[600];
	char   dir[560];
	char   line[512];
	FILE  *in;
	char **list = NULL;
	size_t had = 0;
	size_t total = 0;

	*lines = NULL;
	*count = 0;
	if (!record_path(run_dir, controller, path, sizeof(path), dir, sizeof(dir))) {
		return 1;
	}
	in = fopen(path, "re");
	if (!in) {
		return 1;
	}
	while (fgets(line, sizeof(line), in)) {
		size_t length = strlen(line);
		char **grown;
		char  *tab;

		total += length;
		if (total > RECORD_MAX) {
			break;
		}
		while (length && (line[length - 1u] == '\n' || line[length - 1u] == '\r')) {
			line[--length] = '\0';
		}
		tab = strchr(line, '\t');
		if (!tab || tab == line || tab[1] == '\0') {
			continue;
		}
		*tab = ' ';
		grown = realloc(list, (had + 1u) * sizeof(*list));
		if (!grown) {
			lines_free(list, had);
			(void)fclose(in);
			return 0;
		}
		list = grown;
		list[had] = strdup(line);
		if (!list[had]) {
			lines_free(list, had);
			(void)fclose(in);
			return 0;
		}
		had++;
	}
	(void)fclose(in);
	*lines = list;
	*count = had;
	return 1;
}

int ncfg_unifi_owned_change(const char *run_dir, const char *controller, const char *kind,
    const char *name, int add, char *err, size_t err_size)
{
	char       path[600];
	char       dir[560];
	char       wanted[512];
	char     **lines = NULL;
	size_t     count = 0;
	size_t     at;
	ncfg_buf_t text;
	int        present = 0;
	int        ok;

	if (!record_path(run_dir, controller, path, sizeof(path), dir, sizeof(dir))) {
		ncfg_error_set(err, err_size, "there is nowhere to keep what netcfgd made on unifi %s",
		    controller ? controller : "");
		return 0;
	}
	if ((size_t)snprintf(wanted, sizeof(wanted), "%s %s", kind, name) >= sizeof(wanted)) {
		ncfg_error_set(err, err_size, "unifi %s: `%s` is too long a name to keep", controller,
		    name);
		return 0;
	}
	if (!ncfg_unifi_owned_read(run_dir, controller, &lines, &count)) {
		ncfg_error_set(err, err_size, "out of memory reading what netcfgd made on unifi %s",
		    controller);
		return 0;
	}
	ncfg_buf_init(&text, RECORD_MAX);
	for (at = 0; at < count; at++) {
		const char *space = strchr(lines[at], ' ');

		if (strcmp(lines[at], wanted) == 0) {
			present = 1;
			if (!add) {
				continue;
			}
		}
		ncfg_buf_add(&text, lines[at], (size_t)(space - lines[at]));
		ncfg_buf_addf(&text, "\t%s\n", space + 1);
	}
	lines_free(lines, count);
	if (add == present) {
		ncfg_buf_free(&text);
		return 1;
	}
	if (add) {
		ncfg_buf_addf(&text, "%s\t%s\n", kind, name);
	}
	if (ncfg_buf_failed(&text)) {
		ncfg_buf_free(&text);
		ncfg_error_set(err, err_size, "unifi %s: what netcfgd made there is past %u bytes",
		    controller, RECORD_MAX);
		return 0;
	}
	if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
		char kept[512];

		/* The kept directory itself, the first time anything keeps a
		 * thing in it. */
		if (ncfg_state_kept_dir(run_dir, kept, sizeof(kept))) {
			(void)mkdir(kept, 0755);
		}
		if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
			ncfg_error_set(err, err_size, "%s could not be made: %s", dir, strerror(errno));
			ncfg_buf_free(&text);
			return 0;
		}
	}
	ok = ncfg_write_atomically(path, text.data ? text.data : "", text.length, 0600u, err,
	    err_size);
	ncfg_buf_free(&text);
	if (ok) {
		ncfg_log_emitf("unifi", NCFG_LOG_INFO, "unifi %s: %s `%s` is %s what netcfgd made there",
		    controller, kind, name, add ? "now among" : "no longer among");
	}
	return ok;
}
