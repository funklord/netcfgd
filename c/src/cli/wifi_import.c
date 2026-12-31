/*
 * wifi_import.c -- `ncfg wifi import`: the wireless networks NetworkManager, iwd,
 * wpa_supplicant or ifupdown saved on this machine, taken with their passphrases
 * (project.md 10.1187).
 *
 *   ncfg wifi import                what there is, and why any of it would be left
 *   ncfg wifi import take [NAME...] make them netcfgd's, all or those named
 *
 * Through the daemon where one runs. Where none does it is done here, by whoever may read
 * those programs' files, since a laptop's networks have to be there before netcfgd is
 * switched to (0127).
 */
#include "subcommand_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/config.h"
#include "ncfg/json_write.h"
#include "ncfg/wifi_import.h"

#include <stdlib.h>
#include <string.h>

static int is(ncfg_proto_str_t text, const char *word)
{
	return text.length == strlen(word) && memcmp(text.bytes, word, text.length) == 0;
}

static int say_json(const ncfg_proto_saved_t *items, size_t count, char *err, size_t err_size)
{
	ncfg_buf_t         text;
	ncfg_json_writer_t writer;
	size_t             at;
	int                ok;

	ncfg_buf_init(&text, 0);
	ncfg_json_write_init(&writer, &text);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_key(&writer, "networks");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < count; at++) {
		const struct {
			const char      *name;
			ncfg_proto_str_t value;
		} members[] = { { "name", items[at].name }, { "from", items[at].from },
			{ "security", items[at].security }, { "state", items[at].state },
			{ "why", items[at].why } };
		size_t of;

		ncfg_json_write_object_begin(&writer);
		for (of = 0; of < sizeof(members) / sizeof(members[0]); of++) {
			if (members[of].value.bytes) {
				ncfg_json_write_key(&writer, members[of].name);
				ncfg_json_write_string_bytes(&writer, members[of].value.bytes,
				    members[of].value.length);
			}
		}
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_object_end(&writer);
	ok = ncfg_json_write_done(&writer);
	if (ok) {
		ncfg_out_line(ncfg_buf_text(&text));
	} else {
		ncfg_error_set(err, err_size, "out of memory writing the networks as JSON");
	}
	ncfg_buf_free(&text);
	return ok;
}

/* Those in STATE under a heading, each with where it is from and why. How many. */
static size_t say_those(const ncfg_proto_saved_t *items, size_t count, const char *state,
    const char *heading)
{
	size_t said = 0;
	size_t at;

	for (at = 0; at < count; at++) {
		char name[256];
		char why[NCFG_ERROR_MAX * 2u] = "";

		if (!is(items[at].state, state)) {
			continue;
		}
		if (said++ == 0) {
			ncfg_out_writef("%s\n", heading);
		}
		(void)ncfg_fuzznet_shown(items[at].name.bytes, items[at].name.length, name, sizeof(name));
		if (items[at].why.bytes) {
			(void)ncfg_fuzznet_shown(items[at].why.bytes, items[at].why.length, why, sizeof(why));
		}
		ncfg_out_writef("  %s (%.*s%s)%s%s\n", name, (int)items[at].from.length, items[at].from.bytes,
		    is(items[at].security, "open") && !why[0] ? ", no passphrase" : "", why[0] ? ": " : "", why);
	}
	return said;
}

/* What there is, or what came of taking it. 1 where nothing asked for was refused. */
static int say(const ncfg_cli_options_t *options, const ncfg_proto_saved_t *items, size_t count,
    int take, char *err, size_t err_size)
{
	char   at[NCFG_CLI_TEXT_MAX];
	size_t refused = 0;
	size_t one;

	for (one = 0; one < count; one++) {
		refused += is(items[one].state, "refused") ? 1u : 0u;
	}
	(void)ncfg_cli_at_words(options, at, sizeof(at));
	if (options->json) {
		if (!say_json(items, count, err, err_size)) {
			return 0;
		}
	} else if (count == 0) {
		ncfg_out_line("no other program has wireless networks saved here");
	} else if (take) {
		if (say_those(items, count, "taken", "taken, with their passphrases:") > 0) {
			ncfg_out_writef("\nnetcfgd joins them with the radios it manages, which `ncfg wifi radios%s` "
			    "lists. What had them still has them.\n", at);
		} else if (refused == 0) {
			ncfg_out_line("there was none to take that is not here already");
		}
		(void)say_those(items, count, "refused", "not taken:");
	} else {
		size_t fresh = say_those(items, count, "new", "can be taken, with their passphrases:");

		(void)say_those(items, count, "here", "here already:");
		(void)say_those(items, count, "left", "left where they are:");
		if (fresh > 0) {
			ncfg_out_writef("\n`ncfg wifi import take%s` takes %s, `ncfg wifi import take NAME...%s` "
			    "those named.\n", at, fresh == 1u ? "it" : "them all", at);
		}
	}
	if (refused > 0) {
		ncfg_error_set(err, err_size, "%zu could not be taken", refused);
		return 0;
	}
	return 1;
}

/* No daemon: read and written by this process. */
static int here(const ncfg_cli_options_t *options, const char *socket, const char **names,
    size_t name_count, int take, char *err, size_t err_size)
{
	char                config_dir[NCFG_CLI_PATH_MAX];
	char                factory_dir[NCFG_CLI_PATH_MAX];
	const char         *root = getenv("NCFG_SAVED_WIFI_ROOT");
	ncfg_document_t    *document = NULL;
	ncfg_wifi_import_t  import;
	ncfg_proto_saved_t *items;
	size_t              unreadable = 0;
	size_t              at;
	int                 ok;

	if ((take && !ncfg_cli_may_write_here(options, socket, err, err_size)) ||
	    !ncfg_cli_current(options, &document, err, err_size)) {
		return 0;
	}
	ok = ncfg_wifi_import_read(root ? root : "", document, &import, &unreadable, err, err_size);
	ncfg_document_free(document);
	if (!ok) {
		return 0;
	}
	if (unreadable > 0 && import.count == 0) {
		ncfg_error_set(err, err_size, "the networks other programs saved here are for root to read, and "
		    "netcfgd is not running: run this as root");
		ncfg_wifi_import_free(&import);
		return 0;
	}
	(void)ncfg_config_resolve_dir(options->config_dir, config_dir, sizeof(config_dir));
	(void)ncfg_config_resolve_factory_dir(options->factory_dir, factory_dir, sizeof(factory_dir));
	items = calloc(import.count + 1u, sizeof(*items));
	if (!items) {
		ncfg_error_set(err, err_size, "out of memory listing the networks");
	}
	ok = items && (!take || ncfg_wifi_import_take(&import, config_dir, factory_dir, names, name_count,
	    err, err_size));
	for (at = 0; ok && at < import.count; at++) {
		items[at].name = ncfg_proto_str(import.items[at].id);
		items[at].from = ncfg_proto_str(import.items[at].from);
		items[at].security = ncfg_proto_str(ncfg_wifi_found_security(&import.items[at]));
		items[at].state = ncfg_proto_str(ncfg_wifi_found_word(import.items[at].state));
		if (import.items[at].why) {
			items[at].why = ncfg_proto_str(import.items[at].why);
		}
	}
	ok = ok && say(options, items, import.count, take, err, err_size);
	free(items);
	ncfg_wifi_import_free(&import);
	return ok;
}

int ncfg_cli_wifi_import(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	ncfg_proto_str_t    *names;
	char                 socket[NCFG_CLI_PATH_MAX];
	const int            take = count >= 1u && strcmp(positional[0], "take") == 0;
	size_t               at;
	int                  ok;

	if (count >= 1u && !take) {
		ncfg_error_set(err, err_size, "`ncfg wifi import` lists the networks other programs saved "
		    "here, and `ncfg wifi import take [NAME...]` takes them, or those named");
		return 0;
	}
	if (!ncfg_cli_daemon_socket(options, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "the run directory makes a socket path too long to connect to");
		return 0;
	}
	if (!options->at && !ncfg_cli_daemon_listening(socket)) {
		return here(options, socket, positional + take, count - (size_t)take, take, err, err_size);
	}
	names = calloc(count + 1u, sizeof(*names));
	if (!names) {
		ncfg_error_set(err, err_size, "out of memory asking for the networks");
		return 0;
	}
	for (at = 1; at < count; at++) {
		names[at - 1u] = ncfg_proto_str(positional[at]);
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_IMPORT;
	request.u.wifi_import.take = take ? 1u : 0u;
	request.u.wifi_import.names.items = names;
	request.u.wifi_import.names.count = take ? count - 1u : 0u;
	ok = ncfg_cli_ask(socket, &request, &message, err, err_size);
	free(names);
	if (!ok) {
		return 0;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_WIFI_IMPORT) {
		(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
		ok = 0;
	} else {
		ok = say(options, message.u.response.u.wifi_import.items,
		    message.u.response.u.wifi_import.count, take, err, err_size);
	}
	ncfg_proto_message_free(&message);
	return ok;
}
