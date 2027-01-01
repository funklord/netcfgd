/*
 * api.c -- the Integration API's calls, and the bodies netcfgd sends
 * (project.md 10.1114).
 *
 * A PUT REPLACES THE WHOLE OBJECT, SO AN UPDATE IS WRITTEN OVER WHAT IS THERE
 *   The API's update of a network or a WiFi broadcast takes the whole object,
 *   and a member left out is a member set to its default. A body built only
 *   from what the block says would therefore turn off everything somebody set
 *   in the controller's pages -- a blackout schedule, mDNS, a rate table. So
 *   an update is the controller's own object, as it answered a moment before,
 *   with the members the block manages written over it; and `id`, `metadata`
 *   and a network's `default`, which the controller answers and does not
 *   take, are left out (measured: they are exactly what the details of
 *   10.1.84 and 11.1.65 have and their create and update bodies lack).
 *
 * A NEW OBJECT GETS THE CONTROLLER'S USUAL DEFAULTS
 *   For what the block does not say: enabled, not hidden, on 2.4 and 5 GHz,
 *   with 802.11v's BSS transition on and the rest off, and WPA3's SAE timings
 *   at 5 seconds. Version 10.4 began to require two members of a new
 *   broadcast that 10.1 to 10.3 do not know, so the version says whether
 *   they are sent.
 */
#include "unifi_internal.h"

#include "ncfg/base.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg_json.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))

/* One page of a list: the API's own maximum. */
#define PAGE_LIMIT 200u

int ncfg_unifi_version_parse(const char *text, int *major, int *minor, int *patch)
{
	long        parts[3] = { 0, 0, 0 };
	const char *at = text;
	int         count = 0;

	if (!text || !isdigit((unsigned char)*at)) {
		return 0;
	}
	while (count < 3 && isdigit((unsigned char)*at)) {
		char *end = NULL;

		parts[count++] = strtol(at, &end, 10);
		if (!end || parts[count - 1] > 100000) {
			return 0;
		}
		at = end;
		if (*at != '.') {
			break;
		}
		at++;
	}
	*major = (int)parts[0];
	*minor = (int)parts[1];
	if (patch) {
		*patch = (int)parts[2];
	}
	return count >= 2;
}

/* ------------------------------------------------------------------------ *
 * Copying what the controller answered
 * ------------------------------------------------------------------------ */

static void copy_members_except(const ncfg_json_doc_t *doc, uint32_t object,
    const char *const *skip, size_t skip_count, ncfg_json_writer_t *writer);

/* One value of `doc` written again, as it was. The reader's depth bound is
 * this recursion's. */
static void copy_value(const ncfg_json_doc_t *doc, uint32_t node, ncfg_json_writer_t *writer)
{
	const char *text;
	size_t      length;
	uint32_t    at;
	uint32_t    count;

	switch (ncfg_json_type(doc, node)) {
	case NCFG_JSON_NULL:
		ncfg_json_write_null(writer);
		return;
	case NCFG_JSON_BOOL:
		ncfg_json_write_bool(writer, ncfg_json_bool(doc, node, 0));
		return;
	case NCFG_JSON_NUMBER:
		text = ncfg_json_number_text(doc, node, &length);
		ncfg_json_write_number_text(writer, text, length);
		return;
	case NCFG_JSON_STRING:
		text = ncfg_json_string(doc, node, &length);
		ncfg_json_write_string_bytes(writer, text, length);
		return;
	case NCFG_JSON_ARRAY:
		ncfg_json_write_array_begin(writer);
		count = ncfg_json_count(doc, node);
		for (at = 0; at < count; at++) {
			copy_value(doc, ncfg_json_at(doc, node, at), writer);
		}
		ncfg_json_write_array_end(writer);
		return;
	case NCFG_JSON_OBJECT:
		ncfg_json_write_object_begin(writer);
		copy_members_except(doc, node, NULL, 0, writer);
		ncfg_json_write_object_end(writer);
		return;
	}
}

/* Each member of `object` but those in `skip`, written into an object the
 * caller has opened. Members with names past 127 bytes are not the API's. */
static void copy_members_except(const ncfg_json_doc_t *doc, uint32_t object,
    const char *const *skip, size_t skip_count, ncfg_json_writer_t *writer)
{
	const ncfg_json_node_t *parent = ncfg_json_node(doc, object);
	uint32_t                index;
	uint32_t                at;

	if (!parent || parent->type != NCFG_JSON_OBJECT) {
		return;
	}
	index = parent->first_child;
	for (at = 0; at < parent->child_count; at++) {
		const char *key;
		size_t      key_length;
		char        name[128];
		size_t      which;
		int         skipped = 0;

		key = ncfg_json_key(doc, index, &key_length);
		if (key && key_length < sizeof(name)) {
			memcpy(name, key, key_length);
			name[key_length] = '\0';
			for (which = 0; which < skip_count; which++) {
				skipped = skipped || strcmp(name, skip[which]) == 0;
			}
			if (!skipped) {
				ncfg_json_write_key(writer, name);
				copy_value(doc, index, writer);
			}
		}
		index = ncfg_json_node(doc, index)->next_sibling;
	}
}

/* ------------------------------------------------------------------------ *
 * The connection and its calls
 * ------------------------------------------------------------------------ */

/* The controller's own sentence out of an error body, or the status alone. */
static void say_refusal(const char *name, const char *method, const char *path, int status,
    const ncfg_buf_t *body, char *err, size_t err_size)
{
	char             message[200];
	ncfg_json_doc_t *doc = body->length ? ncfg_json_parse(body->data, body->length, NULL, 0) : NULL;

	/* Network 8.2.93, the application without UniFi OS, answers so (10.1115). */
	if (status == 404 && strcmp(path, "info") == 0) {
		ncfg_json_free(doc);
		ncfg_error_set(err, err_size, "unifi %s: the controller has no Integration API (404): "
		    "it needs UniFi OS with Network %d.%d or later, and an older Network, or one "
		    "installed without UniFi OS, has none", name, NCFG_UNIFI_VERSION_MIN_MAJOR,
		    NCFG_UNIFI_VERSION_MIN_MINOR);
		return;
	}
	message[0] = '\0';
	if (doc) {
		(void)ncfg_json_copy_member(doc, ncfg_json_root(doc), "message", message,
		    sizeof(message));
		ncfg_json_free(doc);
	}
	ncfg_error_set(err, err_size, "unifi %s: %s /v1/%s answered %d%s%s%s", name, method, path,
	    status, message[0] ? " (" : "", message, message[0] ? ")" : "");
}

int ncfg_unifi_call(ncfg_unifi_client_t *client, const char *method, const char *path,
    const char *body, ncfg_buf_t *out, char *err, size_t err_size)
{
	const ncfg_unifi_transport_t *transport = ncfg_unifi_transport();
	char                          full[512];
	int                           status = 0;

	if ((size_t)snprintf(full, sizeof(full), "%s/v1/%s", NCFG_UNIFI_API_BASE, path) >=
	    sizeof(full)) {
		ncfg_error_set(err, err_size, "unifi %s: a path too long to ask", client->block->name);
		return 0;
	}
	if (!transport->request(client->connection, method, full, ncfg_secret_expose(client->key),
	        body, body ? strlen(body) : 0u, &status, out, err, err_size)) {
		ncfg_log_emitf("unifi", NCFG_LOG_WARNING, "unifi %s: %s /v1/%s was not answered: %s",
		    client->block->name, method, path, err);
		return 0;
	}
	ncfg_log_emitf("unifi", strcmp(method, "GET") == 0 ? NCFG_LOG_VERBOSE : NCFG_LOG_INFO,
	    "unifi %s: %s /v1/%s answered %d", client->block->name, method, path, status);
	if (status < 200 || status > 299) {
		say_refusal(client->block->name, method, path, status, out, err, err_size);
		return 0;
	}
	return 1;
}

static void strings_free(char **items, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
}

int ncfg_unifi_list(ncfg_unifi_client_t *client, const char *path, char ***items, size_t *count,
    char *err, size_t err_size)
{
	char  **list = NULL;
	size_t  had = 0;
	int64_t total = -1;

	*items = NULL;
	*count = 0;
	for (;;) {
		char             page[400];
		ncfg_buf_t       body;
		ncfg_json_doc_t *doc;
		uint32_t         data;
		uint32_t         at;
		uint32_t         got;

		(void)snprintf(page, sizeof(page), "%s%soffset=%zu&limit=%u", path,
		    strchr(path, '?') ? "&" : "?", had, PAGE_LIMIT);
		ncfg_buf_init(&body, NCFG_HTTP_BODY_MAX);
		if (!ncfg_unifi_call(client, "GET", page, NULL, &body, err, err_size)) {
			ncfg_buf_free(&body);
			strings_free(list, had);
			return 0;
		}
		doc = ncfg_json_parse(body.data ? body.data : "", body.length, err, err_size);
		ncfg_buf_free(&body);
		if (!doc) {
			strings_free(list, had);
			return 0;
		}
		data = ncfg_json_member(doc, ncfg_json_root(doc), "data");
		total = ncfg_json_int(doc, ncfg_json_member(doc, ncfg_json_root(doc), "totalCount"), -1);
		if (ncfg_json_type(doc, data) != NCFG_JSON_ARRAY) {
			ncfg_error_set(err, err_size, "unifi %s: /v1/%s answered no `data` list",
			    client->block->name, path);
			ncfg_json_free(doc);
			strings_free(list, had);
			return 0;
		}
		got = ncfg_json_count(doc, data);
		if (had + got > NCFG_UNIFI_LIST_MAX) {
			ncfg_error_set(err, err_size, "unifi %s: /v1/%s lists more than %u, past which a "
			    "plan from it would be from half a list", client->block->name, path,
			    NCFG_UNIFI_LIST_MAX);
			ncfg_json_free(doc);
			strings_free(list, had);
			return 0;
		}
		for (at = 0; at < got; at++) {
			ncfg_buf_t         text;
			ncfg_json_writer_t writer;
			char             **grown = realloc(list, (had + 1u) * sizeof(*list));

			if (!grown) {
				ncfg_error_set(err, err_size, "out of memory listing /v1/%s", path);
				ncfg_json_free(doc);
				strings_free(list, had);
				return 0;
			}
			list = grown;
			ncfg_buf_init(&text, NCFG_HTTP_BODY_MAX);
			ncfg_json_write_init(&writer, &text);
			copy_value(doc, ncfg_json_at(doc, data, at), &writer);
			if (!ncfg_json_write_done(&writer)) {
				ncfg_buf_free(&text);
				ncfg_error_set(err, err_size, "unifi %s: an element of /v1/%s could not be kept",
				    client->block->name, path);
				ncfg_json_free(doc);
				strings_free(list, had);
				return 0;
			}
			list[had++] = ncfg_buf_take(&text, NULL);
			if (!list[had - 1u]) {
				ncfg_error_set(err, err_size, "out of memory listing /v1/%s", path);
				ncfg_json_free(doc);
				strings_free(list, had - 1u);
				return 0;
			}
		}
		ncfg_json_free(doc);
		if (got == 0u || (total >= 0 && (int64_t)had >= total) || (total < 0 && got < PAGE_LIMIT)) {
			break;
		}
	}
	*items = list;
	*count = had;
	return 1;
}

void ncfg_unifi_disconnect(ncfg_unifi_client_t *client)
{
	if (!client) {
		return;
	}
	if (client->connection) {
		ncfg_unifi_transport()->close(client->connection);
	}
	ncfg_secret_free(client->key);
	memset(client, 0, sizeof(*client));
}

int ncfg_unifi_connect(const ncfg_unifi_t *block, const ncfg_secret_resolver_t *secrets,
    ncfg_unifi_client_t *client, char *err, size_t err_size)
{
	const ncfg_unifi_transport_t *transport = ncfg_unifi_transport();
	ncfg_secret_error_t           why = NCFG_SECRET_OK;
	char                          said[NCFG_ERROR_MAX];
	ncfg_buf_t                    body;
	ncfg_json_doc_t              *doc;
	char                        **sites = NULL;
	size_t                        site_count = 0;
	size_t                        at;

	memset(client, 0, sizeof(*client));
	client->block = block;
	said[0] = '\0';
	client->key = ncfg_secret_resolve(secrets, &block->api_key, &why, said, sizeof(said));
	if (!client->key) {
		ncfg_error_set(err, err_size, "unifi %s: its key could not be read: %s", block->name,
		    said);
		return 0;
	}
	if (ncfg_secret_is_empty(client->key)) {
		ncfg_error_set(err, err_size, "unifi %s: its key is empty", block->name);
		ncfg_unifi_disconnect(client);
		return 0;
	}
	client->connection = transport->open(transport->context, block->url, block->certificate, err,
	    err_size);
	if (!client->connection) {
		ncfg_unifi_disconnect(client);
		return 0;
	}
	ncfg_buf_init(&body, NCFG_HTTP_BODY_MAX);
	if (!ncfg_unifi_call(client, "GET", "info", NULL, &body, err, err_size)) {
		ncfg_buf_free(&body);
		ncfg_unifi_disconnect(client);
		return 0;
	}
	doc = ncfg_json_parse(body.data ? body.data : "", body.length, said, sizeof(said));
	ncfg_buf_free(&body);
	if (!doc) {
		/* While UniFi Network starts, the console answers its API's paths
		 * with 200 and its own HTML page (measured on UniFi OS Server
		 * 6.0.24): not an answer, and not a version. */
		ncfg_error_set(err, err_size, "unifi %s: the controller answered /v1/info with something "
		    "that is not the API's: UniFi Network is still starting, or this is not its "
		    "console", block->name);
		ncfg_unifi_disconnect(client);
		return 0;
	}
	(void)ncfg_json_copy_member(doc, ncfg_json_root(doc), "applicationVersion", client->version,
	    sizeof(client->version));
	ncfg_json_free(doc);
	if (!ncfg_unifi_version_parse(client->version, &client->major, &client->minor, NULL)) {
		ncfg_error_set(err, err_size, "unifi %s: the controller did not say which Network it "
		    "runs", block->name);
		ncfg_unifi_disconnect(client);
		return 0;
	}
	if (client->major < NCFG_UNIFI_VERSION_MIN_MAJOR ||
	    (client->major == NCFG_UNIFI_VERSION_MIN_MAJOR &&
	        client->minor < NCFG_UNIFI_VERSION_MIN_MINOR)) {
		ncfg_error_set(err, err_size, "unifi %s: the controller runs Network %s, and its "
		    "Integration API sets networks and WiFi from %d.%d", block->name, client->version,
		    NCFG_UNIFI_VERSION_MIN_MAJOR, NCFG_UNIFI_VERSION_MIN_MINOR);
		ncfg_unifi_disconnect(client);
		return 0;
	}
	if (!ncfg_unifi_list(client, "sites", &sites, &site_count, err, err_size)) {
		ncfg_unifi_disconnect(client);
		return 0;
	}
	/* A site is named twice: `internalReference`, "default", which is what
	 * the controller's own URLs say, and `name`, "Default", which its pages
	 * show. Either is taken, the first first. */
	for (int pass = 0; pass < 2 && !client->site_id[0]; pass++) {
		for (at = 0; at < site_count && !client->site_id[0]; at++) {
			ncfg_json_doc_t *site = ncfg_json_parse(sites[at], strlen(sites[at]), NULL, 0);
			char             name[128];

			if (!site) {
				continue;
			}
			name[0] = '\0';
			(void)ncfg_json_copy_member(site, ncfg_json_root(site),
			    pass == 0 ? "internalReference" : "name", name, sizeof(name));
			if (strcmp(name, block->site) == 0) {
				char reference[64];

				(void)ncfg_json_copy_member(site, ncfg_json_root(site), "id", client->site_id,
				    sizeof(client->site_id));
				reference[0] = '\0';
				(void)ncfg_json_copy_member(site, ncfg_json_root(site), "internalReference",
				    reference, sizeof(reference));
				/* Only a word that cannot change the path it goes into. */
				if (reference[0] && strspn(reference, "abcdefghijklmnopqrstuvwxyz"
				                                      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") ==
				                        strlen(reference)) {
					(void)snprintf(client->site_reference, sizeof(client->site_reference), "%s",
					    reference);
				}
			}
			ncfg_json_free(site);
		}
	}
	strings_free(sites, site_count);
	if (!client->site_id[0]) {
		ncfg_error_set(err, err_size, "unifi %s: the controller has no site `%s`", block->name,
		    block->site);
		ncfg_unifi_disconnect(client);
		return 0;
	}
	ncfg_log_emitf("unifi", NCFG_LOG_VERBOSE, "unifi %s: Network %s, site %s is %s", block->name,
	    client->version, block->site, client->site_id);
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Bodies
 * ------------------------------------------------------------------------ */

const char *ncfg_unifi_security_word(const ncfg_security_t *security)
{
	switch (security->kind) {
	case NCFG_SECURITY_PSK:
		return security->psk.proto == NCFG_PSK_PROTO_WPA2   ? "WPA2_PERSONAL"
		     : security->psk.proto == NCFG_PSK_PROTO_WPA3   ? "WPA3_PERSONAL"
		                                                    : "WPA2_WPA3_PERSONAL";
	case NCFG_SECURITY_OPEN:
	case NCFG_SECURITY_OWE:
		return "OPEN";
	default:
		return NULL;
	}
}

static ncfg_json_doc_t *parse_current(const char *current, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc;

	if (!current) {
		return NULL;
	}
	doc = ncfg_json_parse(current, strlen(current), err, err_size);
	if (doc && ncfg_json_type(doc, ncfg_json_root(doc)) != NCFG_JSON_OBJECT) {
		ncfg_json_free(doc);
		ncfg_error_set(err, err_size, "the controller's object is not an object");
		return NULL;
	}
	return doc;
}

static int finish(ncfg_json_writer_t *writer, ncfg_buf_t *out, char *err, size_t err_size)
{
	if (!ncfg_json_write_done(writer)) {
		const char *why = ncfg_json_write_failure(writer);

		ncfg_error_set(err, err_size, "a request body could not be written: %s",
		    why ? why : "out of memory");
		ncfg_buf_free(out);
		ncfg_buf_init(out, 0);
		return 0;
	}
	return 1;
}

int ncfg_unifi_vlan_body(const ncfg_unifi_vlan_t *vlan, const char *current, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	static const char *const managed[] = { "id", "metadata", "default", "name", "vlanId",
		"enabled", "management" };
	ncfg_json_writer_t       writer;
	ncfg_json_doc_t         *doc = parse_current(current, err, err_size);
	char                     management[32];

	if (current && !doc) {
		return 0;
	}
	ncfg_json_write_init(&writer, out);
	ncfg_json_write_object_begin(&writer);
	(void)snprintf(management, sizeof(management), "UNMANAGED");
	if (doc) {
		/* An adopted network keeps who manages it: a gateway's stays the
		 * gateway's, with its addresses and its DHCP. */
		char said[32];

		said[0] = '\0';
		(void)ncfg_json_copy_member(doc, ncfg_json_root(doc), "management", said, sizeof(said));
		if (said[0]) {
			(void)snprintf(management, sizeof(management), "%s", said);
		}
		copy_members_except(doc, ncfg_json_root(doc), managed, COUNT_OF(managed), &writer);
	}
	ncfg_json_write_member_string(&writer, "management", management);
	ncfg_json_write_member_string(&writer, "name", vlan->name);
	ncfg_json_write_member_int(&writer, "vlanId", vlan->id);
	if (vlan->enabled.has) {
		ncfg_json_write_member_bool(&writer, "enabled", vlan->enabled.value);
	} else if (doc) {
		ncfg_json_write_member_bool(&writer, "enabled",
		    ncfg_json_bool(doc, ncfg_json_member(doc, ncfg_json_root(doc), "enabled"), 1));
	} else {
		ncfg_json_write_member_bool(&writer, "enabled", 1);
	}
	ncfg_json_write_object_end(&writer);
	ncfg_json_free(doc);
	return finish(&writer, out, err, err_size);
}

/* A managed switch: the block's word where it has one, else the
 * controller's, else the default a new network gets. */
static void member_choice(ncfg_json_writer_t *writer, const char *name, ncfg_optbool_t chosen,
    const ncfg_json_doc_t *doc, uint32_t object, int fresh)
{
	uint32_t was = doc ? ncfg_json_member(doc, object, name) : NCFG_JSON_NONE;

	if (chosen.has) {
		ncfg_json_write_member_bool(writer, name, chosen.value);
	} else if (was != NCFG_JSON_NONE && ncfg_json_type(doc, was) == NCFG_JSON_BOOL) {
		ncfg_json_write_member_bool(writer, name, ncfg_json_bool(doc, was, fresh));
	} else if (!doc) {
		ncfg_json_write_member_bool(writer, name, fresh);
	}
}

static void write_security(ncfg_json_writer_t *writer, const ncfg_unifi_access_point_t *point,
    const char *passphrase, const ncfg_json_doc_t *doc, uint32_t object)
{
	static const char *const managed[] = { "type", "passphrase", "fastRoamingEnabled",
		"encryption", "wpa3FastRoamingEnabled" };
	const char *word = ncfg_unifi_security_word(&point->security);
	uint32_t    was = doc ? ncfg_json_member(doc, object, "securityConfiguration") : NCFG_JSON_NONE;
	int         same = was != NCFG_JSON_NONE &&
	    ncfg_json_string_equals(doc, ncfg_json_member(doc, was, "type"), word);
	const int   psk = point->security.kind == NCFG_SECURITY_PSK;
	const int   wpa3 = psk && point->security.psk.proto != NCFG_PSK_PROTO_WPA2;
	const int   mixed = psk && point->security.psk.proto == NCFG_PSK_PROTO_WPA2_WPA3;

	ncfg_json_write_key(writer, "securityConfiguration");
	ncfg_json_write_object_begin(writer);
	if (same) {
		/* Its PMF, its rekey interval, its RADIUS MAC check: the
		 * controller's, kept. */
		copy_members_except(doc, was, managed, COUNT_OF(managed), writer);
	} else {
		if (wpa3) {
			ncfg_json_write_key(writer, "saeConfiguration");
			ncfg_json_write_object_begin(writer);
			ncfg_json_write_member_int(writer, "anticloggingThresholdSeconds", 5);
			ncfg_json_write_member_int(writer, "syncTimeSeconds", 5);
			ncfg_json_write_object_end(writer);
		}
		if (mixed || (psk && !wpa3)) {
			ncfg_json_write_member_string(writer, "pmfMode", "OPTIONAL");
		}
	}
	ncfg_json_write_member_string(writer, "type", word);
	if (psk) {
		/* No passphrase is an inverse's: the controller's own is kept,
		 * since a revert has no other to put back. */
		if (passphrase) {
			ncfg_json_write_member_string(writer, "passphrase", passphrase);
		} else if (same && ncfg_json_member(doc, was, "passphrase") != NCFG_JSON_NONE) {
			ncfg_json_write_key(writer, "passphrase");
			copy_value(doc, ncfg_json_member(doc, was, "passphrase"), writer);
		}
		/* Always said: the schema calls it optional, and a real controller
		 * (Network 10.6.109) refuses a standard WPA network without it --
		 * "WPA security combined with standard WiFi requires fast roaming
		 * setting" (tests/hull/unifi). */
		if (point->fast_roaming.has) {
			ncfg_json_write_member_bool(writer, "fastRoamingEnabled", point->fast_roaming.value);
		} else if (same && ncfg_json_member(doc, was, "fastRoamingEnabled") != NCFG_JSON_NONE) {
			ncfg_json_write_key(writer, "fastRoamingEnabled");
			copy_value(doc, ncfg_json_member(doc, was, "fastRoamingEnabled"), writer);
		} else {
			ncfg_json_write_member_bool(writer, "fastRoamingEnabled", 0);
		}
		if (mixed) {
			/* "can be enabled only if the default fast roaming is". */
			int on = point->fast_roaming.has ? point->fast_roaming.value : 0;

			if (!point->fast_roaming.has && same) {
				on = ncfg_json_bool(doc, ncfg_json_member(doc, was, "wpa3FastRoamingEnabled"), 0);
			}
			ncfg_json_write_member_bool(writer, "wpa3FastRoamingEnabled", on);
		}
	} else if (point->security.kind == NCFG_SECURITY_OWE) {
		ncfg_json_write_member_string(writer, "encryption", "ENHANCED_OPEN");
	}
	ncfg_json_write_object_end(writer);
}

int ncfg_unifi_access_point_body(const ncfg_unifi_access_point_t *point, const char *network_id,
    const char *passphrase, int major, int minor, const char *current, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	static const char *const managed[] = { "id", "metadata", "name", "type", "enabled",
		"hideName", "network", "broadcastingFrequenciesGHz", "bssTransitionEnabled",
		"clientIsolationEnabled", "securityConfiguration" };
	ncfg_json_writer_t       writer;
	ncfg_json_doc_t         *doc = parse_current(current, err, err_size);
	uint32_t                 root = doc ? ncfg_json_root(doc) : NCFG_JSON_NONE;
	size_t                   at;

	if (current && !doc) {
		return 0;
	}
	if (!ncfg_unifi_security_word(&point->security)) {
		ncfg_error_set(err, err_size, "access point %s has a security the controller is not "
		    "given by this API", point->name);
		ncfg_json_free(doc);
		return 0;
	}
	ncfg_json_write_init(&writer, out);
	ncfg_json_write_object_begin(&writer);
	if (doc) {
		char type[32];

		type[0] = '\0';
		copy_members_except(doc, root, managed, COUNT_OF(managed), &writer);
		(void)ncfg_json_copy_member(doc, root, "type", type, sizeof(type));
		ncfg_json_write_member_string(&writer, "type", type[0] ? type : "STANDARD");
	} else {
		ncfg_json_write_member_string(&writer, "type", "STANDARD");
		ncfg_json_write_member_bool(&writer, "advertiseDeviceName", 0);
		ncfg_json_write_member_bool(&writer, "arpProxyEnabled", 0);
		ncfg_json_write_member_bool(&writer, "multicastToUnicastConversionEnabled", 0);
		ncfg_json_write_member_bool(&writer, "uapsdEnabled", 0);
		if (major > 10 || (major == 10 && minor >= 4)) {
			ncfg_json_write_member_bool(&writer, "channel2gLockedTo6", 0);
			ncfg_json_write_member_bool(&writer, "dtimPeriod2gLockedTo3", 0);
		}
	}
	ncfg_json_write_member_string(&writer, "name", point->name);
	member_choice(&writer, "enabled", point->enabled, doc, root, 1);
	member_choice(&writer, "hideName", point->hidden, doc, root, 0);
	member_choice(&writer, "bssTransitionEnabled", point->steering, doc, root, 1);
	member_choice(&writer, "clientIsolationEnabled", point->isolate_stations, doc, root, 0);
	ncfg_json_write_key(&writer, "network");
	ncfg_json_write_object_begin(&writer);
	if (network_id) {
		ncfg_json_write_member_string(&writer, "type", "SPECIFIC");
		ncfg_json_write_member_string(&writer, "networkId", network_id);
	} else {
		ncfg_json_write_member_string(&writer, "type", "NATIVE");
	}
	ncfg_json_write_object_end(&writer);
	ncfg_json_write_key(&writer, "broadcastingFrequenciesGHz");
	if (point->band_count) {
		ncfg_json_write_array_begin(&writer);
		for (at = 0; at < point->band_count; at++) {
			ncfg_json_write_number_text(&writer, point->bands[at], strlen(point->bands[at]));
		}
		ncfg_json_write_array_end(&writer);
	} else if (doc && ncfg_json_member(doc, root, "broadcastingFrequenciesGHz") != NCFG_JSON_NONE) {
		copy_value(doc, ncfg_json_member(doc, root, "broadcastingFrequenciesGHz"), &writer);
	} else {
		ncfg_json_write_array_begin(&writer);
		ncfg_json_write_number_text(&writer, "2.4", 3u);
		ncfg_json_write_number_text(&writer, "5", 1u);
		ncfg_json_write_array_end(&writer);
	}
	write_security(&writer, point, passphrase, doc, root);
	ncfg_json_write_object_end(&writer);
	ncfg_json_free(doc);
	return finish(&writer, out, err, err_size);
}
