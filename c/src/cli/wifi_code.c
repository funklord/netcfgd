/*
 * wifi_code.c -- `ncfg wifi code NAME [KEY]`: a network as the code a phone's
 * camera joins by (project.md 10.1156).
 *
 * NAME is a `network` block's or an `access_point` block's; KEY one of an access
 * point's own passwords. What the code says is the document's, and the
 * passphrase in it is asked of the daemon by `secret_get` like `ncfg secret
 * get`'s: whoever may not be shown it there is refused here by the same gate, in
 * its words (0328). An open network has none, and is anybody's to share.
 */
#include "subcommand_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/node.h"

#include "../../../client/ncfg_wifi_code.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* What there is to share under a name. */
typedef struct {
	const ncfg_ssid_t           *ssid;
	const ncfg_security_t       *security;
	const ncfg_access_point_t   *point; /* NULL for a network joined */
	int                          hidden;
} shared_t;

/* The names there are, for somebody who gave one there is not. */
static void say_names(const ncfg_document_t *document, const char *name, char *err, size_t err_size)
{
	ncfg_buf_t names;
	size_t     at;

	ncfg_buf_init(&names, 0);
	for (at = 0; at < document->network_count; at++) {
		ncfg_buf_add_text(&names, names.length ? ", " : "");
		ncfg_buf_add_text(&names, document->networks[at].id);
	}
	for (at = 0; at < document->access_point_count; at++) {
		ncfg_buf_add_text(&names, names.length ? ", " : "");
		ncfg_buf_add_text(&names, document->access_points[at].id);
	}
	if (names.length > 0u) {
		ncfg_error_set(err, err_size, "no network or access point is called `%s`; there is %.300s",
		    name, ncfg_buf_text(&names));
	} else {
		ncfg_error_set(err, err_size, "no network or access point is called `%s`, and the "
		    "configuration has none", name);
	}
	ncfg_buf_free(&names);
}

static int find(const ncfg_document_t *document, const char *name, shared_t *out)
{
	size_t at;

	memset(out, 0, sizeof(*out));
	for (at = 0; at < document->network_count; at++) {
		if (strcmp(document->networks[at].id, name) == 0) {
			out->ssid = &document->networks[at].ssid;
			out->security = &document->networks[at].security;
			out->hidden = document->networks[at].hidden;
			return 1;
		}
	}
	for (at = 0; at < document->access_point_count; at++) {
		if (strcmp(document->access_points[at].id, name) == 0) {
			out->point = &document->access_points[at];
			out->ssid = &out->point->ssid;
			out->security = &out->point->security;
			out->hidden = out->point->hidden;
			return 1;
		}
	}
	return 0;
}

/* The reference to the passphrase, NULL and 1 for a network with none. */
static int reference_of(const shared_t *shared, const char *name, const char *key,
    const ncfg_secret_ref_t **out, char *err, size_t err_size)
{
	size_t at;

	*out = NULL;
	if (key) {
		for (at = 0; shared->point && at < shared->point->key_count; at++) {
			if (strcmp(shared->point->keys[at].name, key) == 0) {
				*out = &shared->point->keys[at].passphrase;
				return 1;
			}
		}
		ncfg_error_set(err, err_size, "`%s` has no password called `%s`", name, key);
		return 0;
	}
	switch (shared->security->kind) {
	case NCFG_SECURITY_OPEN:
	case NCFG_SECURITY_OWE:
		return 1;
	case NCFG_SECURITY_PSK:
		*out = &shared->security->psk.passphrase;
		return 1;
	default:
		ncfg_error_set(err, err_size, "on `%s` each person logs in as themselves (802.1X), so there "
		    "is no one code that lets a phone in", name);
		return 0;
	}
}

static int show(const char *text, const char *name, int open, const ncfg_cli_options_t *options,
    char *err, size_t err_size)
{
	static uint8_t     modules[32768];
	ncfg_json_writer_t writer;
	ncfg_buf_t         out;
	size_t             size = 0;
	int                ok;

	if (options->json) {
		ncfg_buf_init(&out, 0);
		ncfg_json_write_init(&writer, &out);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "name", name);
		ncfg_json_write_member_string(&writer, "code", text);
		ncfg_json_write_object_end(&writer);
		ok = ncfg_cli_say_json(&writer, "the code", err, err_size);
		if (out.data) {
			explicit_bzero(out.data, out.capacity);
		}
		ncfg_buf_free(&out);
		return ok;
	}
	if (!ncfg_node_qr(text, modules, sizeof(modules), &size)) {
		ncfg_error_set(err, err_size, "the code would not fit");
		return 0;
	}
	ncfg_cli_pair_draw(stdout, modules, size);
	explicit_bzero(modules, sizeof(modules));
	ncfg_out_writef("\nA phone's camera joins `%s` by this.%s\n", name,
	    open ? "" : " It holds the passphrase, so whoever\nscans it has that too.");
	return 1;
}

int ncfg_cli_wifi_code(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	const ncfg_secret_ref_t *reference = NULL;
	const char              *key = count == 2u ? positional[1] : NULL;
	ncfg_document_t         *document;
	ncfg_wifi_code_t         code;
	shared_t                 shared;
	char                     text[NCFG_WIFI_CODE_MAX];
	char                    *value = NULL;
	int                      ok;

	if (count == 0u || count > 2u) {
		ncfg_error_set(err, err_size, "usage: ncfg wifi code NAME [KEY], where NAME is a `network` "
		    "or an `access_point` block's, and KEY one of an access point's own passwords");
		return 0;
	}
	document = ncfg_cli_compile_to_read(options, err, err_size);
	if (!document) {
		return 0;
	}
	memset(&code, 0, sizeof(code));
	ok = find(document, positional[0], &shared);
	if (!ok) {
		say_names(document, positional[0], err, err_size);
	}
	ok = ok && reference_of(&shared, positional[0], key, &reference, err, err_size);
	if (ok && reference && reference->provider != (int)NCFG_SECRET_PROVIDER_FILE) {
		ncfg_error_set(err, err_size, "the passphrase of `%s` is not in netcfgd's own store but the "
		    "`%s` provider's, which netcfgd does not show", positional[0],
		    ncfg_secret_provider_word(reference->provider));
		ok = 0;
	}
	ok = ok && (!reference ||
	    ncfg_cli_secret_value(options, reference->name, &value, err, err_size));
	if (ok && value && strlen(value) >= sizeof(code.passphrase)) {
		ncfg_error_set(err, err_size, "what is stored for `%s` is longer than any passphrase",
		    positional[0]);
		ok = 0;
	}
	if (ok) {
		ncfg_log_emitf("cli", NCFG_LOG_VERBOSE, "sharing the network `%s` as a code: %s, %s",
		    positional[0], shared.point ? "an access point here" : "one this machine joins",
		    value ? "with its passphrase" : "with none");
		memcpy(code.ssid, shared.ssid->bytes, shared.ssid->length);
		code.ssid_size = shared.ssid->length;
		code.hidden = shared.hidden;
		code.security = value ? NCFG_WIFI_CODE_WPA : NCFG_WIFI_CODE_OPEN;
		(void)snprintf(code.passphrase, sizeof(code.passphrase), "%s", value ? value : "");
		ok = ncfg_wifi_code_write(&code, text, sizeof(text), err, err_size) &&
		    show(text, positional[0], value == NULL, options, err, err_size);
		explicit_bzero(text, sizeof(text));
	}
	ncfg_wifi_code_wipe(&code);
	ncfg_cli_forget(value);
	ncfg_document_free(document);
	return ok;
}
