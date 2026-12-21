/*
 * estate_keys.c -- the keys of one host's configuration that are the estate's,
 * as that host's daemon reads them (project.md 10.1085).
 *
 * WHY COMPILED AND RENDERED, AND NOT READ FILE BY FILE
 *   A host's configuration is its main file and its drop-ins, merged: a later
 *   file wins a scalar key, and `override` replaces a block whole (merge.c).
 *   Walking each file and keeping the last value of each key gets the first
 *   right and the second wrong -- a key written only in the block an
 *   `override` replaced would still be counted as there. So the files go
 *   through the pipeline the daemon uses, merge, lower and check, and what is
 *   compared is the document rendered back to text, which `walk.h` says is how
 *   a document is walked. Two hosts that say the same thing in different files,
 *   or with different spacing, then read the same.
 *
 *   Nothing is written: hooks go to the sink that writes nothing, as every
 *   read-only compile here does.
 */
#include "ncfg/config.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/hooks.h"
#include "ncfg/lower.h"
#include "ncfg/parse.h"
#include "ncfg/render.h"
#include "ncfg/scope.h"
#include "ncfg/walk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEY_MAX   512u
#define VALUE_MAX 2048u

typedef struct {
	ncfg_estate_key_fn said;
	void              *ctx;
	int                going;
} keys_t;

/* `text` of `length` into `out` on one line: printable ASCII as it is, a
 * quote or a backslash escaped, anything else as \xNN -- a label can be an
 * SSID, which is any 32 bytes. Cut where `out` is full; a key that long is
 * no configuration anybody wrote. */
static void one_line(const char *text, size_t length, char *out, size_t out_size, int quoted)
{
	static const char hex[] = "0123456789abcdef";
	size_t            at;
	size_t            put = 0u;
	int               space = 0;

	for (at = 0u; at < length && put + 5u < out_size; at++) {
		const unsigned char c = (unsigned char)text[at];

		if (!quoted && (c == ' ' || c == '\t' || c == '\n' || c == '\r')) {
			/* A value rendered across lines reads as one, its runs of
			 * blanks one space. */
			space = put > 0u;
			continue;
		}
		if (space) {
			out[put++] = ' ';
			space = 0;
		}
		if (quoted && (c == '"' || c == '\\')) {
			out[put++] = '\\';
			out[put++] = (char)c;
		} else if (quoted && (c < 0x20u || c > 0x7eu)) {
			out[put++] = '\\';
			out[put++] = 'x';
			out[put++] = hex[c >> 4];
			out[put++] = hex[c & 0x0fu];
		} else {
			out[put++] = (char)c;
		}
	}
	out[put] = '\0';
}

static int visit(void *ctx, const ncfg_walk_item_t *item)
{
	keys_t *keys = ctx;
	char    label[200];
	char    key[KEY_MAX];
	char    value[VALUE_MAX];

	if (!item->path || !item->path[0]) {
		return 1;
	}
	/* A key the walk would not let travel as a record -- a path, a key with no
	 * wire number yet -- is compared all the same: what is compared is text
	 * this host was shown already, and a configuration that compiles holds no
	 * passphrase (lower.c refuses one written out). Its scope is asked, the
	 * walk giving one only with a record. */
	if ((item->what == NCFG_WALK_EMIT ? item->scope : ncfg_scope_of(item->block, item->path)) !=
	    NCFG_SCOPE_ESTATE) {
		return 1;
	}
	label[0] = '\0';
	if (item->label) {
		char inner[180];

		one_line(item->label, item->label_len, inner, sizeof(inner), 1);
		(void)snprintf(label, sizeof(label), " \"%s\"", inner);
	}
	(void)snprintf(key, sizeof(key), "%s%s %s", item->block_name ? item->block_name : "?", label,
	    item->path);
	one_line(item->value, item->value_len, value, sizeof(value), 0);
	keys->going = keys->said(keys->ctx, key, value);
	return keys->going;
}

int ncfg_config_estate_keys(const ncfg_config_text_t *files, size_t count,
    ncfg_estate_key_fn said, void *ctx, char *err, size_t err_size)
{
	ncfg_ast_file_t   **parsed = NULL;
	ncfg_source_t      *sources = NULL;
	ncfg_document_t    *document = NULL;
	ncfg_lower_diags_t  diags = { 0 };
	ncfg_buf_t          text;
	ncfg_unrenderable_t missing;
	keys_t              keys;
	char                why[NCFG_ERROR_MAX];
	size_t              at;
	int                 ok = 0;

	ncfg_buf_init(&text, 0);
	ncfg_unrenderable_init(&missing);
	if (!said || (count > 0u && !files)) {
		ncfg_error_set(err, err_size, "nothing to read the estate's keys from");
		goto done;
	}
	parsed = calloc(count ? count : 1u, sizeof(*parsed));
	sources = calloc(count ? count : 1u, sizeof(*sources));
	if (!parsed || !sources) {
		ncfg_error_set(err, err_size, "out of memory reading %zu files", count);
		goto done;
	}
	for (at = 0u; at < count; at++) {
		why[0] = '\0';
		if (!ncfg_parse(files[at].text ? files[at].text : "", files[at].length, &parsed[at], NULL,
		        why, sizeof(why))) {
			ncfg_error_set(err, err_size, "%s: %s", files[at].name, why);
			goto done;
		}
		sources[at].name = files[at].name;
		sources[at].file = parsed[at];
	}
	why[0] = '\0';
	document = ncfg_compile(sources, count, ncfg_hook_sink_unwritten(), &diags, why, sizeof(why));
	if (!document) {
		ncfg_error_set(err, err_size, "it does not compile: %s",
		    diags.count ? diags.at[0].message : why);
		goto done;
	}
	if (!ncfg_render(document, NULL, &text, &missing, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "it cannot be written out to compare: %s",
		    missing.count ? missing.items[0] : why);
		goto done;
	}
	keys.said = said;
	keys.ctx = ctx;
	keys.going = 1;
	if (!ncfg_walk(ncfg_buf_text(&text), strlen(ncfg_buf_text(&text)), visit, &keys, why,
	        sizeof(why))) {
		ncfg_error_set(err, err_size, "what it renders does not read back: %s", why);
		goto done;
	}
	ok = 1;
done:
	ncfg_buf_free(&text);
	ncfg_unrenderable_free(&missing);
	ncfg_document_free(document);
	ncfg_lower_diags_free(&diags);
	for (at = 0u; parsed && at < count; at++) {
		ncfg_ast_file_free(parsed[at]);
	}
	free(parsed);
	free(sources);
	return ok;
}

typedef struct {
	char *err;
	size_t err_size;
	int    refused;
} only_t;

static int only_estate(void *ctx, const ncfg_walk_item_t *item)
{
	only_t *only = ctx;
	char    label[200];

	if ((item->what == NCFG_WALK_EMIT ? item->scope : ncfg_scope_of(item->block, item->path)) ==
	        NCFG_SCOPE_ESTATE &&
	    item->withheld != NCFG_WITHHELD_UNKNOWN_BLOCK && item->withheld != NCFG_WITHHELD_PROGRAM) {
		return 1;
	}
	label[0] = '\0';
	if (item->label) {
		char inner[180];

		one_line(item->label, item->label_len, inner, sizeof(inner), 1);
		(void)snprintf(label, sizeof(label), " \"%s\"", inner);
	}
	ncfg_error_set(only->err, only->err_size,
	    "line %zu: `%s%s%s%s` is %s, and the estate's file says only what every host shares -- "
	    "networks, access points, zones, the resolvers",
	    item->span.line, item->block_name ? item->block_name : "?", label,
	    item->path && item->path[0] ? " " : "", item->path ? item->path : "",
	    item->withheld == NCFG_WITHHELD_UNKNOWN_BLOCK ? "a block this netcfgd does not know"
	    : item->withheld == NCFG_WITHHELD_PROGRAM     ? "a program or a path, which never travels"
	                                                  : "each host's own");
	only->refused = 1;
	return 0;
}

int ncfg_config_estate_only(const char *text, size_t length, char *err, size_t err_size)
{
	only_t only = { err, err_size, 0 };
	char   why[NCFG_ERROR_MAX];

	why[0] = '\0';
	if (!ncfg_walk(text ? text : "", text ? length : 0u, only_estate, &only, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "it does not read: %s", why);
		return 0;
	}
	return !only.refused;
}

int ncfg_config_estate_take(const char *config_dir, const char *factory_dir, const char *text,
    size_t length, int *changed, char *err, size_t err_size)
{
	char   *path = NULL;
	char   *had = NULL;
	char    why[NCFG_ERROR_MAX];
	FILE   *file;
	size_t  read = 0u;
	int     ok;

	if (changed) {
		*changed = 0;
	}
	if (!ncfg_config_estate_only(text, length, err, err_size)) {
		return 0;
	}
	if (memchr(text, '\0', length)) {
		ncfg_error_set(err, err_size, "it holds a NUL byte, which no configuration does");
		return 0;
	}
	/* The same bytes again write nothing, and so start no reload. */
	path = ncfg_config_drop_in_path(config_dir, NCFG_ESTATE_DROP_IN, why, sizeof(why));
	if (path && (file = fopen(path, "r")) != NULL) {
		had = malloc(length + 2u);
		read = had ? fread(had, 1u, length + 1u, file) : 0u;
		(void)fclose(file);
		if (had && read == length && memcmp(had, text, length) == 0) {
			free(had);
			free(path);
			return 1;
		}
	}
	free(had);
	free(path);
	{
		char *copy = malloc(length + 1u);

		if (!copy) {
			ncfg_error_set(err, err_size, "out of memory");
			return 0;
		}
		memcpy(copy, text, length);
		copy[length] = '\0';
		ok = ncfg_config_install_drop_in(config_dir, factory_dir, NCFG_ESTATE_DROP_IN, copy, 1,
		    NULL, NULL, err, err_size);
		free(copy);
	}
	if (ok && changed) {
		*changed = 1;
	}
	return ok;
}
