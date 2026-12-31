/*
 * snapshot.c -- `ncfg config history`, `restore` and `backup`: the whole configuration at
 * a time (project.md 10.1164).
 *
 * The daemon is asked where one is listening, here or on another host, and otherwise the
 * files are worked on directly, as every writing verb does (0127). A backup is one tar,
 * so what reads it on the day it is wanted is any `tar`, and it holds no secret: what a
 * restore finds no secret for is named, since no file says it.
 */
#include "subcommand_internal.h"

#include "cli_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/config.h"
#include "ncfg/daemon.h"
#include "ncfg/snapshot.h"
#include "ncfg/state.h"
#include "ncfg_fuzznet.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* How long a restore may be undone where nobody said (`--confirm-within`). */
#define RESTORE_SECONDS 60

typedef struct {
	char socket[NCFG_CLI_PATH_MAX];
	char config[NCFG_CLI_PATH_MAX];
	char factory[NCFG_CLI_PATH_MAX];
	char run[NCFG_CLI_PATH_MAX];
	int  asks; /* a daemon answers; else this process reads the files */
} place_t;

static int find_place(const ncfg_cli_options_t *options, place_t *out, char *err, size_t err_size)
{
	if (options->at && ncfg_fuzznet_target_is_many(options->at)) {
		ncfg_error_set(err, err_size, "each host has a configuration of its own, so this is one "
		    "host's at a time: `--at HOST`");
		return 0;
	}
	if (!ncfg_cli_daemon_socket(options, out->socket, sizeof(out->socket))) {
		ncfg_error_set(err, err_size, "the run directory makes a socket path too long to connect to");
		return 0;
	}
	(void)ncfg_config_resolve_dir(options->config_dir, out->config, sizeof(out->config));
	(void)ncfg_config_resolve_factory_dir(options->factory_dir, out->factory, sizeof(out->factory));
	(void)ncfg_state_resolve_dir(options->run_dir, out->run, sizeof(out->run));
	out->asks = options->at || ncfg_cli_daemon_listening(out->socket);
	return 1;
}

/* REQUEST asked, and an answer of KIND, or 0 with the sentence that came instead. */
static int ask_for(const place_t *place, const ncfg_proto_request_t *request,
    ncfg_proto_response_kind_t kind, ncfg_proto_message_t *out, char *err, size_t err_size)
{
	if (!ncfg_cli_ask(place->socket, request, out, err, err_size)) {
		return 0;
	}
	if (out->kind != NCFG_PROTO_MESSAGE_RESPONSE || out->u.response.kind != kind) {
		(void)ncfg_cli_describe_answer(&out->u.response, err, err_size);
		ncfg_proto_message_free(out);
		return 0;
	}
	return 1;
}

static int get_history(const place_t *place, ncfg_proto_message_t *out, char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           line;
	int                  ok;

	if (place->asks) {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_CONFIG_HISTORY;
		return ask_for(place, &request, NCFG_PROTO_RESP_CONFIG_HISTORY, out, err, err_size);
	}
	/* As the daemon would write it, so that there is one way to read it. */
	ncfg_buf_init(&line, 0);
	ok = ncfg_history_encode(place->run, 0, &line, err, err_size) &&
	    ncfg_proto_response_read(ncfg_buf_text(&line), line.length, out, err, err_size);
	ncfg_buf_free(&line);
	return ok;
}

/* The one kept as NUMBER, or what is there now for 0. LEFT_OUT may be NULL. */
static int get_snapshot(const place_t *place, unsigned number, ncfg_snapshot_t *out,
    ncfg_buf_t *left_out, char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t answer;
	char                 why[NCFG_ERROR_MAX];
	size_t               at;
	int                  ok = 1;

	if (!place->asks) {
		return number > 0u ? ncfg_history_read(place->run, number, out, err, err_size)
		                   : ncfg_snapshot_take(place->config, place->factory, out, left_out, err,
		                         err_size);
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_SNAPSHOT;
	request.u.snapshot.present = number > 0u;
	request.u.snapshot.value = (int64_t)number;
	if (!ask_for(place, &request, NCFG_PROTO_RESP_CONFIGS, &answer, err, err_size)) {
		return 0;
	}
	for (at = 0; ok && at < answer.u.response.u.configs.count; at++) {
		const ncfg_proto_config_file_t *file = &answer.u.response.u.configs.items[at];
		char                            name[NCFG_SNAPSHOT_NAME_MAX + 2u];

		(void)ncfg_cli_text(file->file, name, sizeof(name));
		ok = ncfg_snapshot_add(out, name, file->text.bytes, file->text.length, 0u, why, sizeof(why));
	}
	for (at = 0; left_out && at < answer.u.response.u.configs.left_out.count; at++) {
		const ncfg_proto_str_t *line = &answer.u.response.u.configs.left_out.items[at];

		ncfg_buf_addf(left_out, "%.*s\n", (int)line->length, line->bytes);
	}
	ncfg_proto_message_free(&answer);
	if (!ok) {
		ncfg_error_set(err, err_size, "the answer cannot be used: %s", why);
		ncfg_snapshot_free(out);
	}
	return ok;
}

static void note_secret(ncfg_buf_t *names, const char *name, size_t length, int wanted,
    size_t used_by)
{
	if (wanted && used_by > 0u) {
		ncfg_buf_addf(names, "%.*s\n", (int)length, name);
	}
}

/* The secrets the configuration there now asks for, a line each: all of them, or those that
 * machine has not. What cannot be found out leaves what was done done, and is said. */
static void find_secrets(const place_t *place, int all, ncfg_buf_t *names)
{
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document = NULL;
	ncfg_secret_entry_t  *entries = NULL;
	ncfg_proto_request_t  request;
	ncfg_proto_message_t  answer;
	char                  why[NCFG_ERROR_MAX] = "";
	size_t                count = 0;
	size_t                at;

	if (place->asks) {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_SECRET_LIST;
		if (ask_for(place, &request, NCFG_PROTO_RESP_SECRETS, &answer, why, sizeof(why))) {
			for (at = 0; at < answer.u.response.u.secrets.count; at++) {
				const ncfg_proto_secret_t *one = &answer.u.response.u.secrets.items[at];

				note_secret(names, one->name.bytes, one->name.length, all || !one->stored,
				    one->used_by.count);
			}
			ncfg_proto_message_free(&answer);
			return;
		}
	} else if (ncfg_config_load_with_profile(place->factory, place->config, &sources, why,
	               sizeof(why)) &&
	    (document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, why,
	         sizeof(why))) != NULL &&
	    ncfg_secret_list(place->config, document, &entries, &count, why, sizeof(why))) {
		for (at = 0; at < count; at++) {
			note_secret(names, entries[at].name, strlen(entries[at].name), all || !entries[at].stored,
			    entries[at].used_by_count);
		}
	}
	ncfg_secret_entries_free(entries, count);
	ncfg_document_free(document);
	ncfg_config_sources_free(&sources);
	if (why[0]) {
		(void)fprintf(stderr, "ncfg: which secrets it asks for could not be found out: %s\n", why);
	}
}

/* PATH, or standard input for `-`. */
static int read_backup(const char *path, ncfg_snapshot_t *out, char *err, size_t err_size)
{
	char   why[NCFG_ERROR_MAX];
	char  *bytes;
	size_t length;
	int    ok;

	if (strcmp(path, "-") != 0) {
		return ncfg_snapshot_load(path, out, err, err_size);
	}
	bytes = malloc(NCFG_SNAPSHOT_TAR_MAX + 1u);
	if (!bytes) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	length = fread(bytes, 1u, NCFG_SNAPSHOT_TAR_MAX + 1u, stdin);
	ok = ncfg_snapshot_untar(bytes, length, out, why, sizeof(why));
	free(bytes);
	if (!ok) {
		ncfg_error_set(err, err_size, "what came in is not a configuration's backup: %s", why);
	}
	return ok;
}

/* All digits and not 0: one that is kept. A file so named is `./3`. */
static unsigned number_in(const char *text)
{
	unsigned value = 0u;
	size_t   at;

	for (at = 0; text[at]; at++) {
		if (!isdigit((unsigned char)text[at]) || at >= 9u) {
			return 0u;
		}
		value = value * 10u + (unsigned)(text[at] - '0');
	}
	return value;
}

/* ------------------------------------------------------------------------ *
 * history
 * ------------------------------------------------------------------------ */

static void say_history(const ncfg_proto_response_t *answer)
{
	size_t at;
	size_t one;

	if (answer->u.history.count == 0u) {
		ncfg_out_line("no configuration has been kept yet: netcfgd keeps one each time a change to it "
		    "comes to stand");
		return;
	}
	for (at = 0; at < answer->u.history.count; at++) {
		const ncfg_proto_kept_t *kept = &answer->u.history.items[at];
		const time_t             when = (time_t)kept->time;
		struct tm                parts;
		char                     clock[32] = "?";
		char                     who[NCFG_HISTORY_WHO_MAX];

		if (localtime_r(&when, &parts)) {
			(void)strftime(clock, sizeof(clock), "%Y-%m-%d %H:%M", &parts);
		}
		(void)ncfg_cli_text(kept->who, who, sizeof(who));
		ncfg_out_writef("%4lld  %s  %-16s ", (long long)kept->number, clock,
		    who[0] ? who : "edited by hand");
		for (one = 0; one < kept->files.count && one < 6u; one++) {
			ncfg_out_writef(" %.*s", (int)kept->files.items[one].length, kept->files.items[one].bytes);
		}
		if (one < kept->files.count) {
			ncfg_out_writef(" and %zu more", kept->files.count - one);
		}
		ncfg_out_line("");
	}
}

static int say_history_json(const ncfg_proto_response_t *answer, char *err, size_t err_size)
{
	ncfg_json_writer_t writer;
	ncfg_buf_t         out;
	size_t             at;
	size_t             one;
	int                ok;

	ncfg_buf_init(&out, 0);
	ncfg_json_write_init(&writer, &out);
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < answer->u.history.count; at++) {
		const ncfg_proto_kept_t *kept = &answer->u.history.items[at];

		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_int(&writer, "number", kept->number);
		ncfg_json_write_member_int(&writer, "time", kept->time);
		if (kept->who.bytes) {
			ncfg_json_write_key(&writer, "who");
			ncfg_json_write_string_bytes(&writer, kept->who.bytes, kept->who.length);
		}
		ncfg_json_write_key(&writer, "files");
		ncfg_json_write_array_begin(&writer);
		for (one = 0; one < kept->files.count; one++) {
			ncfg_json_write_string_bytes(&writer, kept->files.items[one].bytes,
			    kept->files.items[one].length);
		}
		ncfg_json_write_array_end(&writer);
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ok = ncfg_cli_say_json(&writer, "the kept configurations", err, err_size);
	ncfg_buf_free(&out);
	return ok;
}

static int show(const place_t *place, const ncfg_cli_options_t *options, const char *which, char *err,
    size_t err_size)
{
	const unsigned     number = number_in(which);
	ncfg_snapshot_t    now = { NULL, 0 };
	ncfg_snapshot_t    then = { NULL, 0 };
	ncfg_json_writer_t writer;
	ncfg_buf_t         out;
	char              *difference = NULL;
	int                ok;

	if (number == 0u) {
		ncfg_error_set(err, err_size, "`ncfg config history show` takes a number `ncfg config history` "
		    "lists");
		return 0;
	}
	ok = get_snapshot(place, number, &then, NULL, err, err_size) &&
	    get_snapshot(place, 0u, &now, NULL, err, err_size);
	if (ok) {
		difference = ncfg_snapshot_difference(&now, &then);
		ok = difference != NULL;
		if (!ok) {
			ncfg_error_set(err, err_size, "out of memory");
		}
	}
	if (ok && options->json) {
		ncfg_buf_init(&out, 0);
		ncfg_json_write_init(&writer, &out);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_int(&writer, "number", (int64_t)number);
		ncfg_json_write_member_string(&writer, "difference", difference);
		ncfg_json_write_object_end(&writer);
		ok = ncfg_cli_say_json(&writer, "the difference", err, err_size);
		ncfg_buf_free(&out);
	} else if (ok && !difference[0]) {
		ncfg_out_writef("configuration %u is the one there is now\n", number);
	} else if (ok) {
		ncfg_out_writef("restoring configuration %u:\n\n%s", number, difference);
	}
	free(difference);
	ncfg_snapshot_free(&now);
	ncfg_snapshot_free(&then);
	return ok;
}

static int history(const ncfg_cli_options_t *options, const char **rest, size_t count, char *err,
    size_t err_size)
{
	ncfg_proto_message_t answer;
	place_t              place;
	int                  ok = 1;

	if (count > 0u && (strcmp(rest[0], "show") != 0 || count != 2u)) {
		ncfg_error_set(err, err_size, "it is `ncfg config history`, or `ncfg config history show N`");
		return 0;
	}
	if (!find_place(options, &place, err, err_size)) {
		return 0;
	}
	if (count > 0u) {
		return show(&place, options, rest[1], err, err_size);
	}
	if (!get_history(&place, &answer, err, err_size)) {
		return 0;
	}
	if (options->json) {
		ok = say_history_json(&answer.u.response, err, err_size);
	} else {
		say_history(&answer.u.response);
	}
	ncfg_proto_message_free(&answer);
	return ok;
}

/* ------------------------------------------------------------------------ *
 * backup
 * ------------------------------------------------------------------------ */

static int backup(const ncfg_cli_options_t *options, const char **rest, size_t count, char *err,
    size_t err_size)
{
	const char     *path = count == 1u ? rest[0] : NULL;
	ncfg_snapshot_t set = { NULL, 0 };
	ncfg_buf_t      left_out;
	struct stat     about;
	place_t         place;
	char           *bytes = NULL;
	size_t          length = 0;
	int             ok;

	if (!path) {
		ncfg_error_set(err, err_size, "`ncfg config backup` takes the file to write, or `-` for "
		    "standard output");
		return 0;
	}
	if (strcmp(path, "-") == 0 && isatty(STDOUT_FILENO)) {
		ncfg_error_set(err, err_size, "a backup is a tar, which a terminal cannot show; give a file, or "
		    "send standard output to one");
		return 0;
	}
	if (strcmp(path, "-") != 0 && !options->replace && lstat(path, &about) == 0) {
		ncfg_error_set(err, err_size, "%s is there already; --replace writes over it", path);
		return 0;
	}
	if (!find_place(options, &place, err, err_size)) {
		return 0;
	}
	ncfg_buf_init(&left_out, 0);
	ok = get_snapshot(&place, 0u, &set, &left_out, err, err_size);
	if (ok && set.count == 0u) {
		ncfg_error_set(err, err_size, "there is no configuration there to back up");
		ok = 0;
	}
	if (ok && strcmp(path, "-") == 0) {
		bytes = ncfg_snapshot_tar(&set, (int64_t)time(NULL), &length, err, err_size);
		ok = bytes != NULL;
		if (ok && (fwrite(bytes, 1u, length, stdout) != length || fflush(stdout) != 0)) {
			ncfg_error_set(err, err_size, "the backup could not be written out: %s", strerror(errno));
			ok = 0;
		}
		free(bytes);
	} else if (ok) {
		/* What a configuration says of a network is its owner's to show. */
		ok = ncfg_snapshot_save(path, &set, (int64_t)time(NULL), 0600u, NULL, err, err_size);
	}
	if (ok) {
		/* On the error stream, as standard output may be the archive itself. */
		ncfg_buf_t secrets;

		ncfg_buf_init(&secrets, 0);
		find_secrets(&place, 1, &secrets);
		(void)fprintf(stderr, "%zu files are in the backup. No secret is: keep those another way, or "
		    "set them again after a restore\n%s", set.count,
		    secrets.length > 0u ? ncfg_buf_text(&secrets) : "");
		ncfg_buf_free(&secrets);
		if (left_out.length > 0u) {
			(void)fprintf(stderr, "not in it either:\n%s", ncfg_buf_text(&left_out));
		}
	}
	ncfg_buf_free(&left_out);
	ncfg_snapshot_free(&set);
	return ok;
}

/* ------------------------------------------------------------------------ *
 * restore
 * ------------------------------------------------------------------------ */

typedef struct {
	const char *file;
	const char *what;
} change_t;

/* What becomes of each file; at most every file of both. */
static size_t changes_between(const ncfg_snapshot_t *now, const ncfg_snapshot_t *then, change_t *out)
{
	size_t count = 0;
	size_t at;

	for (at = 0; at < then->count; at++) {
		const ncfg_snapshot_file_t *new = &then->at[at];
		const ncfg_snapshot_file_t *old = ncfg_snapshot_find(now, new->file);

		if (!old || old->length != new->length || memcmp(old->text, new->text, new->length) != 0) {
			out[count].file = new->file;
			out[count++].what = old ? "changed" : "there again";
		}
	}
	for (at = 0; at < now->count; at++) {
		if (!ncfg_snapshot_find(then, now->at[at].file)) {
			out[count].file = now->at[at].file;
			out[count++].what = "removed";
		}
	}
	return count;
}

static int say_restored(const ncfg_cli_options_t *options, const place_t *place, unsigned number,
    const change_t *changes, size_t count, int64_t window, const ncfg_buf_t *missing, char *err,
    size_t err_size)
{
	const char *names = ncfg_buf_text(missing);
	size_t      at;

	if (options->json) {
		ncfg_json_writer_t writer;
		ncfg_buf_t         out;
		int                ok;

		ncfg_buf_init(&out, 0);
		ncfg_json_write_init(&writer, &out);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_key(&writer, "changed");
		ncfg_json_write_array_begin(&writer);
		for (at = 0; at < count; at++) {
			ncfg_json_write_string_bytes(&writer, changes[at].file, strlen(changes[at].file));
		}
		ncfg_json_write_array_end(&writer);
		ncfg_json_write_key(&writer, "missing_secrets");
		ncfg_json_write_array_begin(&writer);
		while (*names) {
			const size_t length = strcspn(names, "\n");

			ncfg_json_write_string_bytes(&writer, names, length);
			names += length + 1u;
		}
		ncfg_json_write_array_end(&writer);
		if (window > 0) {
			ncfg_json_write_member_int(&writer, "confirm", window);
		}
		ncfg_json_write_object_end(&writer);
		ok = ncfg_cli_say_json(&writer, "what the restore did", err, err_size);
		ncfg_buf_free(&out);
		return ok;
	}
	if (count == 0u) {
		ncfg_out_line("that is the configuration there is now, so nothing was changed");
	} else if (number > 0u) {
		ncfg_out_writef("configuration %u is restored, %zu file%s:\n", number, count,
		    count == 1u ? "" : "s");
	} else {
		ncfg_out_writef("the backup is restored, %zu file%s:\n", count, count == 1u ? "" : "s");
	}
	for (at = 0; at < count; at++) {
		ncfg_out_writef("  %s %s\n", changes[at].file, changes[at].what);
	}
	if (count > 0u && !place->asks) {
		ncfg_out_writef("nothing is listening on %s, so the files were written directly\n",
		    place->socket);
	}
	if (names[0]) {
		ncfg_out_line("it asks for secrets that are not on that machine; `ncfg secret set NAME` for "
		    "each:");
		while (*names) {
			const size_t length = strcspn(names, "\n");

			ncfg_out_writef("  %.*s\n", (int)length, names);
			names += length + 1u;
		}
	}
	if (count > 0u && window > 0) {
		char host[NCFG_CLI_TEXT_MAX];

		(void)ncfg_cli_at_words(options, host, sizeof(host));
		ncfg_out_writef("all of it goes back in %lld seconds unless you run `ncfg confirm%s`; `ncfg "
		    "revert%s` does so now\n", (long long)window, host, host);
	}
	return 1;
}

/* Sent whole, or by its number, with the window it is to have; what that is in WINDOW. */
static int send_restore(const ncfg_cli_options_t *options, const place_t *place, unsigned number,
    const ncfg_snapshot_t *then, int64_t *window, char *err, size_t err_size)
{
	ncfg_proto_snapshot_file_t *files = NULL;
	ncfg_proto_request_t        request;
	ncfg_proto_message_t        kept;
	size_t                      at;
	int                         ok;

	*window = options->confirm.has ? options->confirm.value : RESTORE_SECONDS;
	if (!options->confirm.has) {
		/* A machine that has applied nothing yet, as one with a new disk, has nothing to go
		 * back to; one asked for by name is refused there instead. */
		if (!get_history(place, &kept, err, err_size)) {
			return 0;
		}
		*window = kept.u.response.u.history.undo ? *window : 0;
		ncfg_proto_message_free(&kept);
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_RESTORE;
	request.u.restore.confirm.present = *window > 0;
	request.u.restore.confirm.value = *window;
	if (number > 0u) {
		request.u.restore.number.present = 1;
		request.u.restore.number.value = (int64_t)number;
		return ncfg_cli_ask_ok(place->socket, &request, err, err_size);
	}
	files = calloc(then->count + 1u, sizeof(*files));
	if (!files) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	for (at = 0; at < then->count; at++) {
		files[at].file = ncfg_proto_str(then->at[at].file);
		files[at].text = ncfg_proto_str(then->at[at].text);
	}
	request.u.restore.files = files;
	request.u.restore.file_count = then->count;
	ok = ncfg_cli_ask_ok(place->socket, &request, err, err_size);
	free(files);
	return ok;
}

/* With no daemon: the files judged and written by this process. */
static int restore_here(const ncfg_cli_options_t *options, const place_t *place,
    const ncfg_snapshot_t *now, const ncfg_snapshot_t *then, char *err, size_t err_size)
{
	const char      *scratch = getenv("TMPDIR");
	ncfg_document_t *document;
	char             why[NCFG_ERROR_MAX];
	int              denied = 0;

	if (options->confirm.has && options->confirm.value > 0) {
		ncfg_error_set(err, err_size, "no netcfgd is running to undo this if it is not confirmed, so "
		    "nothing was changed; leave --confirm-within out");
		return 0;
	}
	if (!ncfg_cli_may_write_here(options, place->socket, err, err_size)) {
		return 0;
	}
	document = ncfg_snapshot_try(place->config, place->factory, scratch && scratch[0] ? scratch : "/tmp",
	    then, why, sizeof(why));
	if (!document) {
		ncfg_error_set(err, err_size, "nothing was changed: %s", why);
		return 0;
	}
	ncfg_document_free(document);
	if (!ncfg_snapshot_put(place->config, now, then, &denied, why, sizeof(why))) {
		ncfg_cli_refused_locally(denied, why, place->socket, err, err_size);
		return 0;
	}
	return 1;
}

static int restore(const ncfg_cli_options_t *options, const char **rest, size_t count, char *err,
    size_t err_size)
{
	const char     *which = count == 1u ? rest[0] : NULL;
	const unsigned  number = which ? number_in(which) : 0u;
	ncfg_snapshot_t now = { NULL, 0 };
	ncfg_snapshot_t then = { NULL, 0 };
	change_t       *changes = NULL;
	ncfg_buf_t      missing;
	place_t         place;
	size_t          changed = 0;
	int64_t         window = 0;
	int             ok;

	if (!which) {
		ncfg_error_set(err, err_size, "`ncfg config restore` takes a number `ncfg config history` "
		    "lists, or a file `ncfg config backup` wrote, `-` for standard input");
		return 0;
	}
	if (!find_place(options, &place, err, err_size)) {
		return 0;
	}
	ncfg_buf_init(&missing, 0);
	ok = (number > 0u ? get_snapshot(&place, number, &then, NULL, err, err_size)
	                  : read_backup(which, &then, err, err_size)) &&
	    get_snapshot(&place, 0u, &now, NULL, err, err_size);
	if (ok) {
		changes = calloc(now.count + then.count + 1u, sizeof(*changes));
		ok = changes != NULL;
		if (!ok) {
			ncfg_error_set(err, err_size, "out of memory");
		}
	}
	if (ok) {
		changed = changes_between(&now, &then, changes);
	}
	if (ok && changed > 0u) {
		ok = place.asks ? send_restore(options, &place, number, &then, &window, err, err_size)
		                : restore_here(options, &place, &now, &then, err, err_size);
	}
	if (ok) {
		find_secrets(&place, 0, &missing);
		ok = say_restored(options, &place, number, changes, changed, window, &missing, err, err_size);
	}
	free(changes);
	ncfg_buf_free(&missing);
	ncfg_snapshot_free(&now);
	ncfg_snapshot_free(&then);
	return ok;
}

int ncfg_cli_config_whole(const ncfg_cli_options_t *options, const char *verb, const char **rest,
    size_t count, char *err, size_t err_size)
{
	return strcmp(verb, "history") == 0 ? history(options, rest, count, err, err_size)
	    : strcmp(verb, "backup") == 0   ? backup(options, rest, count, err, err_size)
	                                    : restore(options, rest, count, err, err_size);
}
