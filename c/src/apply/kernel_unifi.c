/*
 * kernel_unifi.c -- `unifi.set` and `unifi.delete`: one VLAN or WiFi network
 * on a UniFi controller, over its Integration API (project.md 10.1114).
 *
 * THE OP NAMES AN OBJECT, AND THE BLOCK SAYS WHAT IT IS
 *   An op carries the controller's block name, the kind of object and its
 *   name -- never the key, never a passphrase -- and is carried out against
 *   the document being applied: its block says where the controller is, how
 *   it is recognised, which secret is its key and what the object is to be.
 *   An inverse says the last in `fields` instead, which is what was observed
 *   before, so a revert puts it back as it was.
 *
 * WHAT IS THERE IS READ AGAIN FIRST
 *   The object is looked up by name and read in full at the moment it is
 *   changed, so the update is written over what the controller holds now and
 *   not over a minute-old observation of it (`api.c` says why it has to be).
 *
 * WHAT NETCFGD MAKES IT KEEPS A NOTE OF
 *   An object created is added to the record of what netcfgd made there, and
 *   one deleted is taken out of it; the planner deletes only what the record
 *   holds. A record that could not be written is said and does not fail the
 *   op, which did change the controller.
 */
#include "kernel_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/observe.h"
#include "ncfg/unifi.h"
#include "ncfg_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const ncfg_unifi_t *find_block(const ncfg_document_t *document, const char *name)
{
	size_t at;

	for (at = 0; document && name && at < document->unifi_count; at++) {
		if (strcmp(document->unifis[at].name, name) == 0) {
			return &document->unifis[at];
		}
	}
	return NULL;
}

/* The id of the element of `items` named NAME, into `id`; 1 where found. */
static int id_by_name(char **items, size_t count, const char *name, char *id, size_t id_size)
{
	size_t at;

	id[0] = '\0';
	for (at = 0; at < count && !id[0]; at++) {
		ncfg_json_doc_t *doc = ncfg_json_parse(items[at], strlen(items[at]), NULL, 0);

		if (!doc) {
			continue;
		}
		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, ncfg_json_root(doc), "name"),
		        name)) {
			(void)ncfg_json_copy_member(doc, ncfg_json_root(doc), "id", id, id_size);
		}
		ncfg_json_free(doc);
	}
	return id[0] != '\0';
}

/* An id is the controller's UUID, and goes into a path as it is. */
static int id_plain(const char *id)
{
	size_t at;

	for (at = 0; id[at]; at++) {
		const char one = id[at];

		if (!((one >= '0' && one <= '9') || (one >= 'a' && one <= 'z') ||
		        (one >= 'A' && one <= 'Z') || one == '-')) {
			return 0;
		}
	}
	return at > 0u;
}

static void items_free(char **items, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
}

/* An optional switch out of an inverse's fields. */
static void field_choice(const ncfg_json_doc_t *doc, uint32_t root, const char *name,
    ncfg_optbool_t *out)
{
	uint32_t member = ncfg_json_member(doc, root, name);

	if (ncfg_json_type(doc, member) == NCFG_JSON_BOOL) {
		out->has = 1;
		out->value = ncfg_json_bool(doc, member, 0);
	}
}

/* An inverse's VLAN: its id and whether it was on. */
static int vlan_from_fields(const char *fields, const char *name, ncfg_unifi_vlan_t *out,
    char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(fields, strlen(fields), err, err_size);

	memset(out, 0, sizeof(*out));
	if (!doc) {
		return 0;
	}
	out->name = (char *)name;
	out->id = ncfg_json_int(doc, ncfg_json_member(doc, ncfg_json_root(doc), "id"), 0);
	field_choice(doc, ncfg_json_root(doc), "enabled", &out->enabled);
	ncfg_json_free(doc);
	if (out->id < 2 || out->id > 4009) {
		ncfg_error_set(err, err_size, "unifi vlan %s: the VLAN to put back is not one", name);
		return 0;
	}
	return 1;
}

/* An inverse's WiFi network, into `out`, which owns its strings after. */
static int access_point_from_fields(const char *fields, const char *name,
    ncfg_unifi_access_point_t *out, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(fields, strlen(fields), err, err_size);
	uint32_t         root;
	uint32_t         bands;
	uint32_t         at;
	char             word[40];
	char             vlan[200];

	memset(out, 0, sizeof(*out));
	if (!doc) {
		return 0;
	}
	root = ncfg_json_root(doc);
	field_choice(doc, root, "enabled", &out->enabled);
	field_choice(doc, root, "hidden", &out->hidden);
	field_choice(doc, root, "steering", &out->steering);
	field_choice(doc, root, "isolate_stations", &out->isolate_stations);
	field_choice(doc, root, "fast_roaming", &out->fast_roaming);
	vlan[0] = '\0';
	(void)ncfg_json_copy_member(doc, root, "vlan", vlan, sizeof(vlan));
	out->vlan = vlan[0] ? strdup(vlan) : NULL;
	bands = ncfg_json_member(doc, root, "bands");
	for (at = 0; at < ncfg_json_count(doc, bands); at++) {
		size_t      length = 0;
		const char *text = ncfg_json_string(doc, ncfg_json_at(doc, bands, at), &length);
		char      **grown;

		if (!text || length > 8u) {
			continue;
		}
		grown = realloc(out->bands, (out->band_count + 1u) * sizeof(*grown));
		if (!grown) {
			break;
		}
		out->bands = grown;
		out->bands[out->band_count] = strndup(text, length);
		if (out->bands[out->band_count]) {
			out->band_count++;
		}
	}
	word[0] = '\0';
	(void)ncfg_json_copy_member(doc, root, "security", word, sizeof(word));
	ncfg_json_free(doc);
	out->name = strdup(name);
	if (strcmp(word, "OPEN") == 0) {
		out->security.kind = NCFG_SECURITY_OPEN;
	} else if (strcmp(word, "OWE") == 0) {
		out->security.kind = NCFG_SECURITY_OWE;
	} else if (strcmp(word, "WPA2_PERSONAL") == 0 || strcmp(word, "WPA3_PERSONAL") == 0 ||
	    strcmp(word, "WPA2_WPA3_PERSONAL") == 0) {
		out->security.kind = NCFG_SECURITY_PSK;
		out->security.psk.proto = word[3] == '3' ? NCFG_PSK_PROTO_WPA3
		                        : word[4] == '_' && word[5] == 'W' ? NCFG_PSK_PROTO_WPA2_WPA3
		                                                           : NCFG_PSK_PROTO_WPA2;
	} else {
		ncfg_error_set(err, err_size, "unifi access point %s: its security `%s` is not one "
		    "netcfgd puts back", name, word);
		return 0;
	}
	return out->name != NULL;
}

static void access_point_release(ncfg_unifi_access_point_t *point)
{
	size_t at;

	free(point->name);
	free(point->vlan);
	for (at = 0; at < point->band_count; at++) {
		free(point->bands[at]);
	}
	free(point->bands);
	memset(point, 0, sizeof(*point));
}

static void record(const ncfg_kernel_world_t *world, const ncfg_op_t *op, int add)
{
	char why[NCFG_ERROR_MAX];

	if (!ncfg_unifi_owned_change(world->run_dir, op->u.unifi.controller, op->u.unifi.object,
	        op->u.unifi.name, add, why, sizeof(why))) {
		ncfg_log_emitf("unifi", NCFG_LOG_WARNING, "unifi %s: %s `%s` was %s, and the record of "
		    "what netcfgd made there could not say so: %s", op->u.unifi.controller,
		    op->u.unifi.object, op->u.unifi.name, add ? "made" : "taken away", why);
	}
}

/* Create, update or delete one object of `collection` ("networks" or
 * "wifi/broadcasts"), whose existing elements are `items`. `body_for` NULL
 * deletes. */
static int change(const ncfg_kernel_world_t *world, ncfg_unifi_client_t *client,
    const ncfg_op_t *op, const char *collection, char **items, size_t count,
    int (*body_for)(void *context, const char *current, ncfg_buf_t *out, char *err,
        size_t err_size),
    void *context, char *err, size_t err_size)
{
	char       id[64];
	char       path[256];
	ncfg_buf_t current;
	ncfg_buf_t body;
	ncfg_buf_t answer;
	int        found = id_by_name(items, count, op->u.unifi.name, id, sizeof(id));
	int        ok;

	if (found && !id_plain(id)) {
		ncfg_error_set(err, err_size, "unifi %s: %s `%s` has an id that is not one",
		    op->u.unifi.controller, op->u.unifi.object, op->u.unifi.name);
		return 0;
	}
	if (!body_for) {
		if (!found) {
			ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: %s `%s` is not there to take away",
			    op->u.unifi.controller, op->u.unifi.object, op->u.unifi.name);
			record(world, op, 0);
			return 1;
		}
		(void)snprintf(path, sizeof(path), "sites/%s/%s/%s", client->site_id, collection, id);
		ncfg_buf_init(&answer, NCFG_HTTP_BODY_MAX);
		ok = ncfg_unifi_call(client, "DELETE", path, NULL, &answer, err, err_size);
		ncfg_buf_free(&answer);
		if (ok) {
			ncfg_log_emitf("unifi", NCFG_LOG_INFO, "unifi %s: %s `%s` taken away",
			    op->u.unifi.controller, op->u.unifi.object, op->u.unifi.name);
			record(world, op, 0);
		}
		return ok;
	}
	ncfg_buf_init(&current, NCFG_HTTP_BODY_MAX);
	if (found) {
		(void)snprintf(path, sizeof(path), "sites/%s/%s/%s", client->site_id, collection, id);
		if (!ncfg_unifi_call(client, "GET", path, NULL, &current, err, err_size)) {
			ncfg_buf_free(&current);
			return 0;
		}
	} else {
		(void)snprintf(path, sizeof(path), "sites/%s/%s", client->site_id, collection);
	}
	ncfg_buf_init(&body, NCFG_HTTP_BODY_MAX);
	ok = body_for(context, found ? ncfg_buf_text(&current) : NULL, &body, err, err_size);
	if (current.data) {
		explicit_bzero(current.data, current.length);
	}
	ncfg_buf_free(&current);
	if (ok) {
		ncfg_buf_init(&answer, NCFG_HTTP_BODY_MAX);
		ok = ncfg_unifi_call(client, found ? "PUT" : "POST", path, ncfg_buf_text(&body), &answer,
		    err, err_size);
		if (answer.data) {
			explicit_bzero(answer.data, answer.length);
		}
		ncfg_buf_free(&answer);
	}
	if (body.data) {
		explicit_bzero(body.data, body.length);
	}
	ncfg_buf_free(&body);
	if (ok) {
		ncfg_log_emitf("unifi", NCFG_LOG_INFO, "unifi %s: %s `%s` %s", op->u.unifi.controller,
		    op->u.unifi.object, op->u.unifi.name, found ? "updated" : "made");
		if (!found) {
			record(world, op, 1);
		}
	}
	return ok;
}

typedef struct {
	const ncfg_unifi_vlan_t *vlan;
} vlan_context_t;

static int vlan_body(void *context, const char *current, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	const vlan_context_t *c = context;

	return ncfg_unifi_vlan_body(c->vlan, current, out, err, err_size);
}

typedef struct {
	const ncfg_unifi_access_point_t *point;
	const char                      *network_id;
	const char                      *passphrase;
	int                              major;
	int                              minor;
} point_context_t;

static int point_body(void *context, const char *current, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	const point_context_t *c = context;

	if (!current && c->point->security.kind == NCFG_SECURITY_PSK && !c->passphrase) {
		ncfg_error_set(err, err_size, "access point %s cannot be made again without its "
		    "passphrase, which a revert does not have", c->point->name);
		return 0;
	}
	return ncfg_unifi_access_point_body(c->point, c->network_id, c->passphrase, c->major,
	    c->minor, current, out, err, err_size);
}

static int do_vlan(const ncfg_kernel_world_t *world, const ncfg_unifi_t *block,
    ncfg_unifi_client_t *client, const ncfg_op_t *op, char **networks, size_t network_count,
    char *err, size_t err_size)
{
	ncfg_unifi_vlan_t        from_fields;
	const ncfg_unifi_vlan_t *vlan = NULL;
	vlan_context_t           context;
	size_t                   at;

	if (op->kind == NCFG_OP_UNIFI_DELETE) {
		return change(world, client, op, "networks", networks, network_count, NULL, NULL, err,
		    err_size);
	}
	if (op->u.unifi.fields) {
		if (!vlan_from_fields(op->u.unifi.fields, op->u.unifi.name, &from_fields, err,
		        err_size)) {
			return 0;
		}
		vlan = &from_fields;
	}
	for (at = 0; !vlan && at < block->vlan_count; at++) {
		if (strcmp(block->vlans[at].name, op->u.unifi.name) == 0) {
			vlan = &block->vlans[at];
		}
	}
	if (!vlan) {
		ncfg_error_set(err, err_size, "unifi %s has no vlan `%s` to make", block->name,
		    op->u.unifi.name);
		return 0;
	}
	context.vlan = vlan;
	return change(world, client, op, "networks", networks, network_count, vlan_body, &context,
	    err, err_size);
}

static int do_access_point(const ncfg_kernel_world_t *world, const ncfg_unifi_t *block,
    ncfg_unifi_client_t *client, const ncfg_op_t *op, char **networks, size_t network_count,
    char *err, size_t err_size)
{
	ncfg_unifi_access_point_t        from_fields;
	const ncfg_unifi_access_point_t *point = NULL;
	ncfg_secret_t                   *passphrase = NULL;
	point_context_t                  context;
	char                             path[128];
	char                             network_id[64];
	char                           **broadcasts = NULL;
	size_t                           broadcast_count = 0;
	size_t                           at;
	int                              ok;

	memset(&from_fields, 0, sizeof(from_fields));
	(void)snprintf(path, sizeof(path), "sites/%s/wifi/broadcasts", client->site_id);
	if (!ncfg_unifi_list(client, path, &broadcasts, &broadcast_count, err, err_size)) {
		return 0;
	}
	if (op->kind == NCFG_OP_UNIFI_DELETE) {
		ok = change(world, client, op, "wifi/broadcasts", broadcasts, broadcast_count, NULL,
		    NULL, err, err_size);
		items_free(broadcasts, broadcast_count);
		return ok;
	}
	if (op->u.unifi.fields) {
		if (!access_point_from_fields(op->u.unifi.fields, op->u.unifi.name, &from_fields, err,
		        err_size)) {
			access_point_release(&from_fields);
			items_free(broadcasts, broadcast_count);
			return 0;
		}
		point = &from_fields;
	}
	for (at = 0; !point && at < block->access_point_count; at++) {
		if (strcmp(block->access_points[at].name, op->u.unifi.name) == 0) {
			point = &block->access_points[at];
		}
	}
	ok = point != NULL;
	if (!ok) {
		ncfg_error_set(err, err_size, "unifi %s has no access_point `%s` to make", block->name,
		    op->u.unifi.name);
	}
	network_id[0] = '\0';
	if (ok && point->vlan && !id_by_name(networks, network_count, point->vlan, network_id,
	        sizeof(network_id))) {
		ncfg_error_set(err, err_size, "unifi %s: access point %s is on vlan `%s`, which the "
		    "controller does not have", block->name, point->name, point->vlan);
		ok = 0;
	}
	/* The passphrase is the block's, from the store, and only for a set
	 * the document asked for: an inverse keeps the controller's. */
	if (ok && !op->u.unifi.fields && point->security.kind == NCFG_SECURITY_PSK) {
		ncfg_secret_resolver_t fallback;
		char                   why[NCFG_ERROR_MAX];

		memset(&fallback, 0, sizeof(fallback));
		why[0] = '\0';
		passphrase = ncfg_secret_resolve(world->secrets ? world->secrets : &fallback,
		    &point->security.psk.passphrase, NULL, why, sizeof(why));
		if (!passphrase) {
			ncfg_error_set(err, err_size, "unifi %s: access point %s's passphrase could not be "
			    "read: %s", block->name, point->name, why);
			ok = 0;
		} else if (ncfg_secret_length(passphrase) < 8u || ncfg_secret_length(passphrase) > 63u) {
			ncfg_error_set(err, err_size, "unifi %s: access point %s's passphrase is %zu "
			    "characters, and WPA takes 8 to 63", block->name, point->name,
			    ncfg_secret_length(passphrase));
			ok = 0;
		}
	}
	if (ok) {
		context.point = point;
		context.network_id = network_id[0] ? network_id : NULL;
		context.passphrase = passphrase ? ncfg_secret_expose(passphrase) : NULL;
		context.major = client->major;
		context.minor = client->minor;
		ok = change(world, client, op, "wifi/broadcasts", broadcasts, broadcast_count, point_body,
		    &context, err, err_size);
	}
	ncfg_secret_free(passphrase);
	access_point_release(&from_fields);
	items_free(broadcasts, broadcast_count);
	return ok;
}

int ncfg_kernel_unifi_op(const ncfg_kernel_world_t *world, const ncfg_op_t *op, char *err,
    size_t err_size)
{
	const ncfg_unifi_t    *block;
	ncfg_unifi_client_t    client;
	ncfg_secret_resolver_t fallback;
	char                   path[128];
	char                 **networks = NULL;
	size_t                 network_count = 0;
	int                    ok;

	if (!op->u.unifi.controller || !op->u.unifi.object || !op->u.unifi.name) {
		ncfg_error_set(err, err_size, "a %s names no controller or no object",
		    op->kind == NCFG_OP_UNIFI_SET ? "unifi.set" : "unifi.delete");
		return 0;
	}
	block = find_block(world ? world->document : NULL, op->u.unifi.controller);
	if (!block) {
		ncfg_error_set(err, err_size, "unifi %s is not in the document being applied, so "
		    "nothing says where it is or how it is recognised", op->u.unifi.controller);
		return 0;
	}
	memset(&fallback, 0, sizeof(fallback));
	if (!ncfg_unifi_connect(block, world->secrets ? world->secrets : &fallback, &client, err,
	        err_size)) {
		return 0;
	}
	(void)snprintf(path, sizeof(path), "sites/%s/networks", client.site_id);
	ok = ncfg_unifi_list(&client, path, &networks, &network_count, err, err_size);
	if (ok && strcmp(op->u.unifi.object, "vlan") == 0) {
		ok = do_vlan(world, block, &client, op, networks, network_count, err, err_size);
	} else if (ok && strcmp(op->u.unifi.object, "access_point") == 0) {
		ok = do_access_point(world, block, &client, op, networks, network_count, err, err_size);
	} else if (ok) {
		ncfg_error_set(err, err_size, "unifi %s: `%s` is not a kind of object netcfgd sets",
		    block->name, op->u.unifi.object);
		ok = 0;
	}
	items_free(networks, network_count);
	ncfg_unifi_disconnect(&client);
	/* Whatever happened, what the controller holds is to be asked again. */
	ncfg_observe_unifi_forget(block->name);
	return ok;
}
