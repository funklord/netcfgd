/*
 * private.c -- a UniFi controller's private API, read only (project.md
 * 10.1115, `ncfg/unifi_private.h`).
 *
 * THERE IS NO WRITE PATH
 *   Every request this file makes goes through `ask`, which takes one of
 *   three fixed paths by number and sends GET with no body: no method, no path
 *   and no body can be handed in. Nothing here calls `ncfg_unifi_call`,
 *   which takes a method. unifi_test reads this file for any other method's
 *   name and records every request an observation sends, so a write added
 *   later fails a test before it reaches a controller.
 *
 * NOT GIVEN IS NOT ZERO
 *   The controller's own types drift: unpoller's structs for the same
 *   fields (github.com/unpoller/unifi, uap.go, types.go) read most numbers as
 *   "FlexInt", a number or a string of one, and the booleans as "FlexBool".
 *   So a number is taken as a JSON integer or a string of digits, a boolean
 *   as true, false, 0 or 1, and a string only as a string; anything else --
 *   absent, null, an object, a fraction, out of range -- is not given, -1 or
 *   NULL. A misread is worse than a blank.
 *
 * WHERE EACH FIELD COMES FROM
 *   The paths: `stat/device` (the Art-of-WiFi PHP client 1.1.101,
 *   `list_devices`), `rest/networkconf` (its `list_networkconf`),
 *   `rest/portconf` (its `list_portconf`, and go-unifi's GET of it), under
 *   `/proxy/network/api/s/SITE/` on UniFi OS (the community wiki,
 *   ubntwiki.com, "All API endpoints need to be prefixed with
 *   /proxy/network"). The members, each named by Network 10.6.109's own
 *   classes (its ace.jar, com/ubnt/data, read on the test rig 2026-12-25)
 *   and by unpoller's structs:
 *     - a device: `mac`, `name`, `radio_table_stats`, `vap_table`,
 *       `port_table`, `port_overrides`;
 *     - radio_table_stats: `radio`, `channel`, `num_sta`, `cu_total`;
 *     - vap_table: `bssid`, `essid`, `radio`, `channel`, `num_sta`;
 *     - port_table: `port_idx`, `name`, `up`, `speed`, `port_poe`,
 *       `poe_mode`, `poe_power`, `portconf_id`;
 *     - port_overrides: `port_idx`, `portconf_id`, `native_networkconf_id`,
 *       `tagged_vlan_mgmt` (auto, block_all, custom, as 10.6.109's
 *       api/fields/Device.json allows), `tagged_networkconf_ids`,
 *       `excluded_networkconf_ids`;
 *     - networkconf: `_id`, `name`. Its `_id` is what a port names; its
 *       `external_id` is the Integration API's id (measured on the rig);
 *     - portconf, a port profile: `_id`, `name`, and the same four network
 *       members as an override (10.6.109's api/fields/PortConf.json, and
 *       go-unifi's PortProfile, generated from the same files of 9.0.114).
 *   The radio words ng, na, 6e and ad are 10.6.109's Device.json's.
 *
 * A PORT'S NETWORKS: ITS OVERRIDE'S, ELSE ITS PROFILE'S
 *   An override that carries any of the four network members is what the
 *   port does, and `networks_from` says "override". One that carries none
 *   leaves the port to a profile: the override's own `portconf_id` where it
 *   names one, else the port's in `port_table`; `networks_from` is then the
 *   profile's name. A profile the site's list has not, or no profile named,
 *   leaves the networks not given and `networks_from` NULL.
 */
#include "unifi_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/unifi_private.h"
#include "ncfg_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The longest string member kept: a name, a MAC, a word. */
#define TEXT_MAX 256u

/* ------------------------------------------------------------------------ *
 * The one request
 * ------------------------------------------------------------------------ */

typedef enum {
	ASK_DEVICES,
	ASK_NETWORKS,
	ASK_PROFILES
} ask_t;

/* GET of one of three fixed paths, nothing sent with it: 1 with the status
 * and body, 0 where nothing was answered. */
static int ask(ncfg_unifi_client_t *client, ask_t what, int *status, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	static const char *const paths[] = { "stat/device", "rest/networkconf", "rest/portconf" };
	const ncfg_unifi_transport_t *transport = ncfg_unifi_transport();
	char                          full[256];

	(void)snprintf(full, sizeof(full), NCFG_UNIFI_PRIVATE_BASE "%s/%s", client->site_reference,
	    paths[what]);
	if (!transport->request(client->connection, "GET", full, ncfg_secret_expose(client->key),
	        NULL, 0u, status, out, err, err_size)) {
		ncfg_log_emitf("unifi", NCFG_LOG_WARNING, "unifi %s: GET %s was not answered: %s",
		    client->block->name, full, err);
		return 0;
	}
	ncfg_log_emitf("unifi", NCFG_LOG_VERBOSE, "unifi %s: GET %s answered %d",
	    client->block->name, full, *status);
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Reading a member, or not
 * ------------------------------------------------------------------------ */

typedef struct {
	const ncfg_json_doc_t *doc;
	size_t                 not_given; /* members asked for and not read */
} reader_t;

/* A string member, copied; NULL where it is not a string of a sane length. */
static char *text_of(reader_t *r, uint32_t object, const char *name, int *failed)
{
	size_t      length = 0;
	const char *text = ncfg_json_string(r->doc, ncfg_json_member(r->doc, object, name), &length);
	char       *copy;

	if (!text || length == 0u || length > TEXT_MAX || memchr(text, '\0', length)) {
		r->not_given++;
		return NULL;
	}
	copy = malloc(length + 1u);
	if (!copy) {
		*failed = 1;
		return NULL;
	}
	memcpy(copy, text, length);
	copy[length] = '\0';
	return copy;
}

/* An integer in LOW..HIGH, as a JSON integer or a string of digits; -1 for
 * anything else. */
static int64_t number_of(reader_t *r, uint32_t object, const char *name, int64_t low,
    int64_t high)
{
	uint32_t    node = ncfg_json_member(r->doc, object, name);
	int64_t     value = -1;
	size_t      length = 0;
	const char *text;

	if (ncfg_json_type(r->doc, node) == NCFG_JSON_NUMBER) {
		value = ncfg_json_int(r->doc, node, -1);
	} else if ((text = ncfg_json_string(r->doc, node, &length)) != NULL && length > 0u &&
	           length <= 9u && strspn(text, "0123456789") == length) {
		value = 0;
		for (size_t at = 0; at < length; at++) {
			value = value * 10 + (text[at] - '0');
		}
	} else {
		r->not_given++;
		return -1;
	}
	if (value < low || value > high) {
		r->not_given++;
		return -1;
	}
	return value;
}

/* A boolean: true, false, 1, 0, "true", "false"; -1 for anything else. */
static int64_t truth_of(reader_t *r, uint32_t object, const char *name)
{
	uint32_t node = ncfg_json_member(r->doc, object, name);

	switch (ncfg_json_type(r->doc, node)) {
	case NCFG_JSON_BOOL:
		return ncfg_json_bool(r->doc, node, 0);
	case NCFG_JSON_NUMBER: {
		int64_t value = ncfg_json_int(r->doc, node, -1);

		if (value == 0 || value == 1) {
			return value;
		}
		break;
	}
	case NCFG_JSON_STRING:
		if (ncfg_json_string_equals(r->doc, node, "true")) {
			return 1;
		}
		if (ncfg_json_string_equals(r->doc, node, "false")) {
			return 0;
		}
		break;
	default:
		break;
	}
	r->not_given++;
	return -1;
}

/* Watts as the controller wrote them, "2.45", from a string or a number of
 * digits and at most one point; NULL for anything else. */
static char *watts_of(reader_t *r, uint32_t object, const char *name, int *failed)
{
	uint32_t    node = ncfg_json_member(r->doc, object, name);
	size_t      length = 0;
	const char *text = ncfg_json_string(r->doc, node, &length);
	char       *copy;
	const char *point;

	if (!text) {
		text = ncfg_json_number_text(r->doc, node, &length);
	}
	if (!text || length == 0u || length > 12u || strspn(text, "0123456789.") < length ||
	    text[0] == '.') {
		r->not_given++;
		return NULL;
	}
	point = memchr(text, '.', length);
	if (point && memchr(point + 1, '.', length - (size_t)(point + 1 - text))) {
		r->not_given++;
		return NULL;
	}
	copy = malloc(length + 1u);
	if (!copy) {
		*failed = 1;
		return NULL;
	}
	memcpy(copy, text, length);
	copy[length] = '\0';
	return copy;
}

/* The band a radio's word stands for, or NULL for a word this does not know. */
static const char *band_of(const char *radio)
{
	static const char *const words[][2] = { { "ng", "2.4" }, { "na", "5" }, { "6e", "6" },
		{ "ad", "60" } };

	for (size_t at = 0; radio && at < sizeof(words) / sizeof(words[0]); at++) {
		if (strcmp(radio, words[at][0]) == 0) {
			return words[at][1];
		}
	}
	return NULL;
}

static char *copy_text(const char *text, int *failed)
{
	char *copy;

	if (!text) {
		return NULL;
	}
	copy = strdup(text);
	if (!copy) {
		*failed = 1;
	}
	return copy;
}

/* Room for one more row of SIZE bytes at *ROWS, zeroed: NULL past the
 * ceiling (with *FULL set) or where memory ran out (*FAILED). */
static void *grow(void **rows, size_t *count, size_t size, int *full, int *failed)
{
	char *grown;

	if (*count >= NCFG_UNIFI_PRIVATE_ROWS_MAX) {
		*full = 1;
		return NULL;
	}
	grown = realloc(*rows, (*count + 1u) * size);
	if (!grown) {
		*failed = 1;
		return NULL;
	}
	*rows = grown;
	memset(grown + *count * size, 0, size);
	return grown + (*count)++ * size;
}

/* ------------------------------------------------------------------------ *
 * The networks, by the ids a port names them with
 * ------------------------------------------------------------------------ */

typedef struct {
	const ncfg_json_doc_t *doc;
	uint32_t               data; /* NCFG_JSON_NONE where there is no list */
} networks_t;

/* An answer's `data` list, where it is `{"meta":{"rc":"ok"},"data":[...]}`;
 * DOC NULL in the result otherwise. Port profiles are kept the same way. */
static networks_t list_of(const ncfg_json_doc_t *doc)
{
	networks_t list = { NULL, NCFG_JSON_NONE };

	if (doc && ncfg_json_string_equals(doc, ncfg_json_member(doc, ncfg_json_member(doc,
	               ncfg_json_root(doc), "meta"), "rc"), "ok")) {
		list.data = ncfg_json_member(doc, ncfg_json_root(doc), "data");
		list.doc = ncfg_json_type(doc, list.data) == NCFG_JSON_ARRAY ? doc : NULL;
	}
	return list;
}

/* The entry of LIST whose `_id` is ID, or NCFG_JSON_NONE. */
static uint32_t entry_by_id(const networks_t *list, const char *id)
{
	uint32_t count = list->doc ? ncfg_json_count(list->doc, list->data) : 0u;

	for (uint32_t at = 0; at < count; at++) {
		uint32_t one = ncfg_json_at(list->doc, list->data, at);

		if (ncfg_json_string_equals(list->doc, ncfg_json_member(list->doc, one, "_id"), id)) {
			return one;
		}
	}
	return NCFG_JSON_NONE;
}

/* The name of network ID, or NULL: one the list does not hold is not given. */
static const char *network_name(const networks_t *networks, const char *id, char *out,
    size_t out_size)
{
	uint32_t one = entry_by_id(networks, id);

	if (one != NCFG_JSON_NONE &&
	    ncfg_json_copy_member(networks->doc, one, "name", out, out_size) > 0u) {
		return out;
	}
	return NULL;
}

/* A list of network ids, as names, into *NAMES. An id not named is left
 * out and counted. */
static void network_names(reader_t *r, const networks_t *networks, uint32_t object,
    const char *member, char ***names, size_t *count, int *failed)
{
	/* R's document is the one OBJECT is in: the device's or the profiles'. */
	uint32_t list = ncfg_json_member(r->doc, object, member);
	uint32_t total = ncfg_json_type(r->doc, list) == NCFG_JSON_ARRAY ? ncfg_json_count(r->doc,
	                                                                        list) : 0u;

	if (list != NCFG_JSON_NONE && ncfg_json_type(r->doc, list) != NCFG_JSON_ARRAY) {
		r->not_given++;
		return;
	}
	for (uint32_t at = 0; at < total && at < 4096u && !*failed; at++) {
		size_t      length = 0;
		const char *id = ncfg_json_string(r->doc, ncfg_json_at(r->doc, list, at), &length);
		char        key[64];
		char        name[TEXT_MAX + 1u];
		char      **grown;

		if (!id || length == 0u || length >= sizeof(key)) {
			r->not_given++;
			continue;
		}
		memcpy(key, id, length);
		key[length] = '\0';
		if (!network_name(networks, key, name, sizeof(name))) {
			r->not_given++;
			continue;
		}
		grown = realloc(*names, (*count + 1u) * sizeof(*grown));
		if (!grown) {
			*failed = 1;
			return;
		}
		*names = grown;
		if (!((*names)[*count] = strdup(name))) {
			*failed = 1;
			return;
		}
		(*count)++;
	}
}

/* An array, or nothing; a member of another type is not given. */
static int is_list(reader_t *r, uint32_t node)
{
	if (ncfg_json_type(r->doc, node) == NCFG_JSON_ARRAY) {
		return 1;
	}
	if (node != NCFG_JSON_NONE) {
		r->not_given++;
	}
	return 0;
}

/* ------------------------------------------------------------------------ *
 * The rows of one device
 * ------------------------------------------------------------------------ */

typedef struct {
	reader_t               r;
	const networks_t      *networks;
	const networks_t      *profiles;
	ncfg_observed_unifi_t *seen;
	const char            *mac;
	const char            *name;
	int                    full;
	int                    failed;
} device_t;

static void read_radios(device_t *d, uint32_t device)
{
	uint32_t list = ncfg_json_member(d->r.doc, device, "radio_table_stats");

	if (!is_list(&d->r, list)) {
		return;
	}
	for (uint32_t at = 0; at < ncfg_json_count(d->r.doc, list) && !d->failed; at++) {
		uint32_t                     one = ncfg_json_at(d->r.doc, list, at);
		ncfg_observed_unifi_radio_t *row;

		if (ncfg_json_type(d->r.doc, one) != NCFG_JSON_OBJECT) {
			d->r.not_given++;
			continue;
		}
		row = grow((void **)&d->seen->radios, &d->seen->radio_count, sizeof(*row), &d->full,
		    &d->failed);
		if (!row) {
			return;
		}
		row->device = copy_text(d->mac, &d->failed);
		row->device_name = copy_text(d->name, &d->failed);
		row->radio = text_of(&d->r, one, "radio", &d->failed);
		row->band = copy_text(band_of(row->radio), &d->failed);
		row->channel = number_of(&d->r, one, "channel", 0, 1000);
		row->clients = number_of(&d->r, one, "num_sta", 0, 100000);
		row->utilisation = number_of(&d->r, one, "cu_total", 0, 100);
	}
}

static void read_bssids(device_t *d, uint32_t device)
{
	uint32_t list = ncfg_json_member(d->r.doc, device, "vap_table");

	if (!is_list(&d->r, list)) {
		return;
	}
	for (uint32_t at = 0; at < ncfg_json_count(d->r.doc, list) && !d->failed; at++) {
		uint32_t                     one = ncfg_json_at(d->r.doc, list, at);
		ncfg_observed_unifi_bssid_t *row;

		if (ncfg_json_type(d->r.doc, one) != NCFG_JSON_OBJECT) {
			d->r.not_given++;
			continue;
		}
		row = grow((void **)&d->seen->bssids, &d->seen->bssid_count, sizeof(*row), &d->full,
		    &d->failed);
		if (!row) {
			return;
		}
		row->device = copy_text(d->mac, &d->failed);
		row->device_name = copy_text(d->name, &d->failed);
		row->bssid = text_of(&d->r, one, "bssid", &d->failed);
		row->essid = text_of(&d->r, one, "essid", &d->failed);
		row->radio = text_of(&d->r, one, "radio", &d->failed);
		row->band = copy_text(band_of(row->radio), &d->failed);
		row->channel = number_of(&d->r, one, "channel", 0, 1000);
		row->clients = number_of(&d->r, one, "num_sta", 0, 100000);
	}
}

/* The device's override for port INDEX, or NCFG_JSON_NONE. */
static uint32_t override_for(const device_t *d, uint32_t device, int64_t index)
{
	uint32_t list = ncfg_json_member(d->r.doc, device, "port_overrides");

	if (index < 0 || ncfg_json_type(d->r.doc, list) != NCFG_JSON_ARRAY) {
		return NCFG_JSON_NONE;
	}
	for (uint32_t at = 0; at < ncfg_json_count(d->r.doc, list); at++) {
		uint32_t one = ncfg_json_at(d->r.doc, list, at);
		uint32_t idx = ncfg_json_member(d->r.doc, one, "port_idx");

		if (ncfg_json_type(d->r.doc, idx) == NCFG_JSON_NUMBER &&
		    ncfg_json_int(d->r.doc, idx, -1) == index) {
			return one;
		}
	}
	return NCFG_JSON_NONE;
}

/* Whether OBJECT says anything of a port's networks itself. */
static int carries_networks(const ncfg_json_doc_t *doc, uint32_t object)
{
	static const char *const members[] = { "native_networkconf_id", "tagged_vlan_mgmt",
		"tagged_networkconf_ids", "excluded_networkconf_ids" };

	for (size_t at = 0; object != NCFG_JSON_NONE && at < sizeof(members) / sizeof(members[0]);
	     at++) {
		if (ncfg_json_member(doc, object, members[at]) != NCFG_JSON_NONE) {
			return 1;
		}
	}
	return 0;
}

/* A port's networks out of OBJECT -- an override or a profile, in R's
 * document -- named through the site's networks. */
static void read_networks(device_t *d, reader_t *r, uint32_t object,
    ncfg_observed_unifi_port_t *row)
{
	char  id[64];
	char  name[TEXT_MAX + 1u];
	char *word = text_of(r, object, "tagged_vlan_mgmt", &d->failed);

	/* Only the words this knows: another is not given. */
	if (word && strcmp(word, "auto") != 0 && strcmp(word, "block_all") != 0 &&
	    strcmp(word, "custom") != 0) {
		free(word);
		word = NULL;
		r->not_given++;
	}
	row->tagging = word;
	id[0] = '\0';
	(void)ncfg_json_copy_member(r->doc, object, "native_networkconf_id", id, sizeof(id));
	row->native = copy_text(id[0] ? network_name(d->networks, id, name, sizeof(name)) : NULL,
	    &d->failed);
	if (!row->native) {
		r->not_given++;
	}
	network_names(r, d->networks, object, "tagged_networkconf_ids", &row->tagged,
	    &row->tagged_count, &d->failed);
	network_names(r, d->networks, object, "excluded_networkconf_ids", &row->excluded,
	    &row->excluded_count, &d->failed);
}

/* A port whose override says nothing of its networks, or that has none:
 * the profile OVERRIDE names, else the one its PORT entry names. */
static void follow_profile(device_t *d, uint32_t override, uint32_t port,
    ncfg_observed_unifi_port_t *row)
{
	char     id[64];
	uint32_t profile;
	reader_t r;

	id[0] = '\0';
	if (override != NCFG_JSON_NONE) {
		(void)ncfg_json_copy_member(d->r.doc, override, "portconf_id", id, sizeof(id));
	}
	if (!id[0]) {
		(void)ncfg_json_copy_member(d->r.doc, port, "portconf_id", id, sizeof(id));
	}
	if (!id[0]) {
		d->r.not_given++;
		return;
	}
	profile = entry_by_id(d->profiles, id);
	if (profile == NCFG_JSON_NONE ||
	    ncfg_json_type(d->profiles->doc, profile) != NCFG_JSON_OBJECT) {
		/* Not read, or the site's list has not this one: not given. */
		d->r.not_given++;
		return;
	}
	r.doc = d->profiles->doc;
	r.not_given = 0;
	row->networks_from = text_of(&r, profile, "name", &d->failed);
	if (!row->networks_from) {
		row->networks_from = copy_text("a profile with no name", &d->failed);
	}
	read_networks(d, &r, profile, row);
	d->r.not_given += r.not_given;
}

static void read_ports(device_t *d, uint32_t device)
{
	uint32_t list = ncfg_json_member(d->r.doc, device, "port_table");

	if (!is_list(&d->r, list)) {
		return;
	}
	for (uint32_t at = 0; at < ncfg_json_count(d->r.doc, list) && !d->failed; at++) {
		uint32_t                    one = ncfg_json_at(d->r.doc, list, at);
		uint32_t                    override;
		ncfg_observed_unifi_port_t *row;

		if (ncfg_json_type(d->r.doc, one) != NCFG_JSON_OBJECT) {
			d->r.not_given++;
			continue;
		}
		row = grow((void **)&d->seen->ports, &d->seen->port_count, sizeof(*row), &d->full,
		    &d->failed);
		if (!row) {
			return;
		}
		row->device = copy_text(d->mac, &d->failed);
		row->device_name = copy_text(d->name, &d->failed);
		row->port = number_of(&d->r, one, "port_idx", 0, 1000);
		row->name = text_of(&d->r, one, "name", &d->failed);
		row->link = truth_of(&d->r, one, "up");
		row->speed = number_of(&d->r, one, "speed", 0, 1000000);
		row->poe_capable = truth_of(&d->r, one, "port_poe");
		if (row->poe_capable == 1) {
			row->poe_mode = text_of(&d->r, one, "poe_mode", &d->failed);
			row->poe_watts = watts_of(&d->r, one, "poe_power", &d->failed);
		}
		override = override_for(d, device, row->port);
		if (carries_networks(d->r.doc, override)) {
			row->networks_from = copy_text("override", &d->failed);
			read_networks(d, &d->r, override, row);
		} else {
			follow_profile(d, override, one, row);
		}
	}
}

int ncfg_unifi_private_parse(const char *devices, size_t devices_length, const char *networks,
    size_t networks_length, const char *profiles, size_t profiles_length,
    ncfg_observed_unifi_t *seen, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(devices ? devices : "", devices ? devices_length : 0u,
	    NULL, 0);
	ncfg_json_doc_t *names = networks ? ncfg_json_parse(networks, networks_length, NULL, 0) : NULL;
	ncfg_json_doc_t *conf = profiles ? ncfg_json_parse(profiles, profiles_length, NULL, 0) : NULL;
	networks_t       known = list_of(names);
	networks_t       profile_list = list_of(conf);
	device_t         d;
	uint32_t         data;
	uint32_t         at;

	if (!doc || ncfg_json_type(doc, ncfg_json_root(doc)) != NCFG_JSON_OBJECT ||
	    !ncfg_json_string_equals(doc, ncfg_json_member(doc, ncfg_json_member(doc,
	        ncfg_json_root(doc), "meta"), "rc"), "ok") ||
	    ncfg_json_type(doc, ncfg_json_member(doc, ncfg_json_root(doc), "data")) !=
	        NCFG_JSON_ARRAY) {
		ncfg_error_set(err, err_size, "stat/device answered something that is not "
		    "{\"meta\":{\"rc\":\"ok\"},\"data\":[...]}");
		ncfg_json_free(doc);
		ncfg_json_free(names);
		ncfg_json_free(conf);
		return 0;
	}
	memset(&d, 0, sizeof(d));
	d.r.doc = doc;
	d.networks = &known;
	d.profiles = &profile_list;
	d.seen = seen;
	data = ncfg_json_member(doc, ncfg_json_root(doc), "data");
	for (at = 0; at < ncfg_json_count(doc, data) && !d.failed && !d.full; at++) {
		uint32_t device = ncfg_json_at(doc, data, at);
		char    *mac;
		char    *name;

		if (ncfg_json_type(doc, device) != NCFG_JSON_OBJECT) {
			d.r.not_given++;
			continue;
		}
		mac = text_of(&d.r, device, "mac", &d.failed);
		name = text_of(&d.r, device, "name", &d.failed);
		d.mac = mac;
		d.name = name;
		read_radios(&d, device);
		read_bssids(&d, device);
		read_ports(&d, device);
		free(mac);
		free(name);
	}
	ncfg_json_free(doc);
	ncfg_json_free(names);
	ncfg_json_free(conf);
	if (d.failed) {
		ncfg_error_set(err, err_size, "out of memory reading the private API's rows");
		return -1;
	}
	if (d.full) {
		ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: more than %u rows of one kind; the "
		    "rest are not read", seen->name ? seen->name : "?", NCFG_UNIFI_PRIVATE_ROWS_MAX);
	}
	ncfg_log_emitf("unifi", NCFG_LOG_VERBOSE, "unifi %s: %zu radio(s), %zu BSSID(s), %zu "
	    "port(s) read; %zu member(s) not given in the shape this reads",
	    seen->name ? seen->name : "?", seen->radio_count, seen->bssid_count, seen->port_count,
	    d.r.not_given);
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Asking
 * ------------------------------------------------------------------------ */

int ncfg_unifi_private_reads(int major, int minor)
{
	const long version = (long)major * 1000L + minor;

	return version >= NCFG_UNIFI_PRIVATE_FROM_MAJOR * 1000L + NCFG_UNIFI_PRIVATE_FROM_MINOR &&
	       version < NCFG_UNIFI_PRIVATE_BEFORE_MAJOR * 1000L + NCFG_UNIFI_PRIVATE_BEFORE_MINOR;
}

/* "not read: " and the reason, into the observation and the log. */
static int not_read(ncfg_observed_unifi_t *seen, const char *why)
{
	char note[NCFG_ERROR_MAX + 16];

	(void)snprintf(note, sizeof(note), "not read: %s", why);
	ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: the private API's rows were %s",
	    seen->name ? seen->name : "?", note);
	free(seen->private_note);
	seen->private_note = strdup(note);
	return seen->private_note != NULL;
}

/* The controller's own word for a refusal: `meta.msg`, or `error.message`. */
static void refusal(int status, const ncfg_buf_t *body, char *out, size_t out_size)
{
	ncfg_json_doc_t *doc = body->length ? ncfg_json_parse(body->data, body->length, NULL, 0) : NULL;
	char             said[160];

	said[0] = '\0';
	if (doc) {
		uint32_t root = ncfg_json_root(doc);

		if (!ncfg_json_copy_member(doc, ncfg_json_member(doc, root, "meta"), "msg", said,
		        sizeof(said))) {
			(void)ncfg_json_copy_member(doc, ncfg_json_member(doc, root, "error"), "message",
			    said, sizeof(said));
		}
		ncfg_json_free(doc);
	}
	(void)snprintf(out, out_size, "stat/device answered %d%s%s%s", status, said[0] ? " (" : "",
	    said, said[0] ? ")" : "");
}

int ncfg_unifi_private_read(ncfg_unifi_client_t *client, ncfg_observed_unifi_t *seen)
{
	char       why[NCFG_ERROR_MAX];
	char       networks_err[NCFG_ERROR_MAX];
	ncfg_buf_t devices;
	ncfg_buf_t networks;
	ncfg_buf_t profiles;
	int        status = 0;
	int        named = 0;
	int        profiled = 0;
	int        got;

	seen->private_read = 0;
	if (!ncfg_unifi_private_reads(client->major, client->minor)) {
		(void)snprintf(why, sizeof(why), "Network %s is not one this reads (it reads %d.%d up "
		    "to %d.%d)", client->version, NCFG_UNIFI_PRIVATE_FROM_MAJOR,
		    NCFG_UNIFI_PRIVATE_FROM_MINOR, NCFG_UNIFI_PRIVATE_BEFORE_MAJOR,
		    NCFG_UNIFI_PRIVATE_BEFORE_MINOR);
		return not_read(seen, why);
	}
	if (!client->site_reference[0]) {
		return not_read(seen, "the site gave no name the private API's paths take");
	}
	why[0] = '\0';
	ncfg_buf_init(&devices, NCFG_HTTP_BODY_MAX);
	if (!ask(client, ASK_DEVICES, &status, &devices, why, sizeof(why))) {
		ncfg_buf_free(&devices);
		return not_read(seen, why[0] ? why : "stat/device was not answered");
	}
	if (status < 200 || status > 299) {
		refusal(status, &devices, why, sizeof(why));
		ncfg_buf_free(&devices);
		return not_read(seen, why);
	}
	networks_err[0] = '\0';
	ncfg_buf_init(&networks, NCFG_HTTP_BODY_MAX);
	if (ask(client, ASK_NETWORKS, &status, &networks, networks_err, sizeof(networks_err)) &&
	    status >= 200 && status <= 299) {
		named = 1;
	} else {
		ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: rest/networkconf was not read (%d); "
		    "a port's networks are not named", seen->name, status);
	}
	networks_err[0] = '\0';
	status = 0;
	ncfg_buf_init(&profiles, NCFG_HTTP_BODY_MAX);
	if (ask(client, ASK_PROFILES, &status, &profiles, networks_err, sizeof(networks_err)) &&
	    status >= 200 && status <= 299) {
		profiled = 1;
	} else {
		ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: rest/portconf was not read (%d); "
		    "a port that follows its profile has no networks given", seen->name, status);
	}
	got = ncfg_unifi_private_parse(devices.data, devices.length, named ? networks.data : NULL,
	    named ? networks.length : 0u, profiled ? profiles.data : NULL,
	    profiled ? profiles.length : 0u, seen, why, sizeof(why));
	ncfg_buf_free(&devices);
	ncfg_buf_free(&networks);
	ncfg_buf_free(&profiles);
	if (got < 0) {
		return 0;
	}
	if (got == 0) {
		return not_read(seen, why);
	}
	seen->private_read = 1;
	if (!named || !profiled) {
		free(seen->private_note);
		seen->private_note = strdup(!named ? "read, but the site's networks were not, so no "
		                                     "port's networks are named"
		                                   : "read, but the site's port profiles were not, so "
		                                     "a port that follows its profile has no networks "
		                                     "given");
		return seen->private_note != NULL;
	}
	return 1;
}
