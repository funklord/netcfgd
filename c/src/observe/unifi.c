/*
 * unifi.c -- each UniFi controller a `unifi` block names, as its Integration
 * API answers (project.md 10.1114).
 *
 * WHAT IS ASKED
 *   The site's networks, all of them -- a WiFi network names one by its id,
 *   and a VLAN another network already has is a refusal waiting to happen --
 *   and of the WiFi networks only those the block names or netcfgd made,
 *   each read in full, since the list leaves out what is compared: its
 *   bands, its network, its security. A controller that cannot be reached is
 *   a sentence in `problem`, never a failure of the observation: this host's
 *   own network is still observed, and planned, while the controller is off.
 *
 * A PASSPHRASE IS COMPARED, NOT KEPT
 *   A broadcast's details carry its passphrase. It is compared with what the
 *   store holds for the block, in constant time, and only `passphrase_matches`
 *   is kept: the answer's buffer is wiped, so the observation -- printed by
 *   `ncfg status`, written to /run -- holds nothing secret.
 *
 * ASKED AT MOST ONCE A MINUTE, BUT AFTER EVERY CHANGE
 *   The daemon observes on every netlink event, and a controller is several
 *   HTTPS requests away. So what a controller answered is kept for
 *   CACHE_MS against what it was asked about -- its address, pin, site and
 *   the names and security the block gives -- and forgotten at once when an
 *   apply changes anything there (`ncfg_observe_unifi_forget`), so the pass
 *   after an apply sees what it did. A drift somebody makes in the
 *   controller's pages is seen within the minute.
 *
 * WHAT A WINDOW IS SHOWN BESIDES (10.1123)
 *   Whether the controller presented the certificate the block pins -- and
 *   which one it presented where it did not, so a person can compare it with
 *   the controller's own pages -- and the site's devices from the devices
 *   list, one request more: a client has no key to ask the controller with.
 *   A devices list that is refused is a `devices_problem`, never an
 *   unreached controller: the plan does not read it.
 *
 * AND WHAT ONLY THE PRIVATE API SAYS, READ ONLY (10.1115)
 *   Each radio's clients and load, each BSSID's network, each switch port as
 *   it stands, from `unifi_private.h`: two GETs more a minute, on a Network
 *   this reads, and otherwise a `private_note` saying why not. The plan reads
 *   none of it either.
 */
#include "ncfg/observe.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/sha256.h"
#include "ncfg/unifi.h"
#include "ncfg/unifi_private.h"
#include "ncfg_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CACHE_MS      60000
#define CACHE_ENTRIES 8u

typedef struct {
	char                  key[NCFG_SHA256_HEX_SIZE];
	int64_t               at;
	int                   used;
	ncfg_observed_unifi_t value;
} cache_entry_t;

static cache_entry_t cache[CACHE_ENTRIES];

static int64_t now_ms(void)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

void ncfg_observe_unifi_forget(const char *name)
{
	size_t at;

	for (at = 0; at < CACHE_ENTRIES; at++) {
		if (cache[at].used && (!name || (cache[at].value.name &&
		                                    strcmp(cache[at].value.name, name) == 0))) {
			ncfg_observed_unifi_release(&cache[at].value);
			memset(&cache[at], 0, sizeof(cache[at]));
		}
	}
}

/* What the answer depends on, as one digest: the block's address, pin, site
 * and key reference, and each WiFi network's name, security and passphrase
 * reference -- so a block changed is a block asked again. */
static void cache_key(const ncfg_unifi_t *block, const char *run_dir, char out[NCFG_SHA256_HEX_SIZE])
{
	ncfg_buf_t text;
	size_t     at;

	ncfg_buf_init(&text, 0);
	ncfg_buf_addf(&text, "%s\n%s\n%s\n%s\n%s\n%s\n", block->name, block->url, block->certificate,
	    block->site, block->api_key.name ? block->api_key.name : "", run_dir ? run_dir : "");
	for (at = 0; at < block->access_point_count; at++) {
		const ncfg_unifi_access_point_t *point = &block->access_points[at];

		ncfg_buf_addf(&text, "%s\n%d\n%s\n", point->name, point->security.kind,
		    point->security.kind == NCFG_SECURITY_PSK && point->security.psk.passphrase.name
		        ? point->security.psk.passphrase.name : "");
	}
	ncfg_sha256_hex(text.data ? text.data : "", text.length, out);
	ncfg_buf_free(&text);
}

static char *dup_member(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	uint32_t    member = ncfg_json_member(doc, object, name);
	size_t      length = 0;
	const char *text = ncfg_json_string(doc, member, &length);
	char       *copy;

	if (!text || memchr(text, '\0', length)) {
		return NULL;
	}
	copy = malloc(length + 1u);
	if (copy) {
		memcpy(copy, text, length);
		copy[length] = '\0';
	}
	return copy;
}

static int named_by_block(const ncfg_unifi_t *block, const char *name)
{
	size_t at;

	for (at = 0; at < block->access_point_count; at++) {
		if (strcmp(block->access_points[at].name, name) == 0) {
			return 1;
		}
	}
	return 0;
}

static int owned_access_point(const ncfg_observed_unifi_t *seen, const char *name)
{
	size_t at;

	for (at = 0; at < seen->owned_count; at++) {
		if (strncmp(seen->owned[at], "access_point ", 13) == 0 &&
		    strcmp(seen->owned[at] + 13, name) == 0) {
			return 1;
		}
	}
	return 0;
}

/* The network a WiFi network is on, by the id the controller gives it. */
static char *network_name(const ncfg_observed_unifi_t *seen, const char *id)
{
	size_t at;

	for (at = 0; id && at < seen->vlan_count; at++) {
		if (seen->vlans[at].id && strcmp(seen->vlans[at].id, id) == 0) {
			return strdup(seen->vlans[at].name);
		}
	}
	/* An id this site's list does not have: said as itself, so the plan
	 * compares it with a name and finds it differs. */
	return id ? strdup(id) : NULL;
}

/* Two byte strings the same, without stopping at the first difference. */
static int same_bytes(const char *a, size_t a_length, const char *b, size_t b_length)
{
	unsigned char difference = (unsigned char)(a_length != b_length);
	size_t        shorter = a_length < b_length ? a_length : b_length;
	size_t        at;

	for (at = 0; at < shorter; at++) {
		difference |= (unsigned char)(a[at] ^ b[at]);
	}
	return difference == 0u;
}

static int compare_text(const void *left, const void *right)
{
	return strcmp(*(char *const *)left, *(char *const *)right);
}

/* One WiFi network's details into `point`; its passphrase compared with the
 * store's where the block gives it one. */
static int read_access_point(ncfg_unifi_client_t *client, const ncfg_unifi_t *block,
    const ncfg_secret_resolver_t *secrets, const ncfg_observed_unifi_t *seen, const char *id,
    ncfg_observed_unifi_access_point_t *point, char *err, size_t err_size)
{
	char             path[256];
	ncfg_buf_t       body;
	ncfg_json_doc_t *doc;
	uint32_t         root;
	uint32_t         security;
	uint32_t         network;
	uint32_t         bands;
	uint32_t         at;
	size_t           which;

	(void)snprintf(path, sizeof(path), "sites/%s/wifi/broadcasts/%s", client->site_id, id);
	ncfg_buf_init(&body, NCFG_HTTP_BODY_MAX);
	if (!ncfg_unifi_call(client, "GET", path, NULL, &body, err, err_size)) {
		ncfg_buf_free(&body);
		return 0;
	}
	doc = ncfg_json_parse(body.data ? body.data : "", body.length, err, err_size);
	if (body.data) {
		explicit_bzero(body.data, body.length);
	}
	ncfg_buf_free(&body);
	if (!doc) {
		return 0;
	}
	root = ncfg_json_root(doc);
	point->enabled = ncfg_json_bool(doc, ncfg_json_member(doc, root, "enabled"), 0);
	point->hidden = ncfg_json_bool(doc, ncfg_json_member(doc, root, "hideName"), 0);
	point->steering = ncfg_json_bool(doc, ncfg_json_member(doc, root, "bssTransitionEnabled"), 0);
	point->isolate_stations = ncfg_json_bool(doc, ncfg_json_member(doc, root,
	    "clientIsolationEnabled"), 0);
	point->passphrase_matches = -1;
	network = ncfg_json_member(doc, root, "network");
	if (ncfg_json_string_equals(doc, ncfg_json_member(doc, network, "type"), "SPECIFIC")) {
		char *id_text = dup_member(doc, network, "networkId");

		point->vlan = network_name(seen, id_text);
		free(id_text);
	}
	bands = ncfg_json_member(doc, root, "broadcastingFrequenciesGHz");
	for (at = 0; at < ncfg_json_count(doc, bands); at++) {
		size_t      length = 0;
		const char *text = ncfg_json_number_text(doc, ncfg_json_at(doc, bands, at), &length);
		char      **grown;

		if (!text || length > 8u) {
			continue;
		}
		grown = realloc(point->bands, (point->band_count + 1u) * sizeof(*grown));
		if (!grown) {
			ncfg_json_free(doc);
			return 0;
		}
		point->bands = grown;
		point->bands[point->band_count] = strndup(text, length);
		if (!point->bands[point->band_count]) {
			ncfg_json_free(doc);
			return 0;
		}
		point->band_count++;
	}
	if (point->band_count > 1u) {
		qsort(point->bands, point->band_count, sizeof(*point->bands), compare_text);
	}
	security = ncfg_json_member(doc, root, "securityConfiguration");
	point->security = dup_member(doc, security, "type");
	point->fast_roaming = ncfg_json_bool(doc, ncfg_json_member(doc, security,
	    "fastRoamingEnabled"), 0);
	if (point->security && strcmp(point->security, "OPEN") == 0 &&
	    ncfg_json_string_equals(doc, ncfg_json_member(doc, security, "encryption"),
	        "ENHANCED_OPEN")) {
		free(point->security);
		point->security = strdup("OWE");
	}
	for (which = 0; which < block->access_point_count; which++) {
		const ncfg_unifi_access_point_t *wanted = &block->access_points[which];
		size_t                           length = 0;
		const char                      *theirs;
		ncfg_secret_t                   *ours;
		char                             why[NCFG_ERROR_MAX];

		if (strcmp(wanted->name, point->name) != 0 ||
		    wanted->security.kind != NCFG_SECURITY_PSK) {
			continue;
		}
		theirs = ncfg_json_string(doc, ncfg_json_member(doc, security, "passphrase"), &length);
		why[0] = '\0';
		ours = secrets ? ncfg_secret_resolve(secrets, &wanted->security.psk.passphrase, NULL, why,
		    sizeof(why)) : NULL;
		if (theirs && ours) {
			point->passphrase_matches = same_bytes(theirs, length, ncfg_secret_expose(ours),
			    ncfg_secret_length(ours));
		} else if (!theirs) {
			/* A controller that does not answer it is one whose passphrase
			 * is not to be compared: said, not guessed. */
			ncfg_log_emitf("unifi", NCFG_LOG_VERBOSE, "unifi %s: %s's passphrase was not "
			    "answered, so it is not compared", block->name, point->name);
		} else {
			ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: %s's passphrase was not compared: "
			    "%s", block->name, point->name, why[0] ? why : "no secret store was given");
		}
		ncfg_secret_free(ours);
	}
	ncfg_json_free(doc);
	return 1;
}

/* Whether the controller was shown to be the one pinned. CONNECTED is a
 * handshake that held to the pin, which is a match whatever the transport. */
static void note_certificate(const ncfg_unifi_t *block, int connected, ncfg_observed_unifi_t *seen)
{
	char pin[NCFG_UNIFI_PIN_SIZE];

	seen->certificate_matches = connected ? 1 : -1;
	free(seen->presented);
	seen->presented = NULL;
	if (!ncfg_unifi_presented(block->url, pin)) {
		return;
	}
	seen->presented = strdup(pin);
	if (!connected) {
		seen->certificate_matches = block->certificate && strcmp(pin, block->certificate) == 0;
	}
	if (!seen->certificate_matches) {
		ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: %s presented %s, and the block pins %s",
		    block->name, block->url, pin, block->certificate ? block->certificate : "nothing");
	}
}

/* The site's devices, from the list alone: name, model, state, firmware. A
 * list refused is said in `devices_problem`; 0 only where memory ran out. */
static int read_devices(ncfg_unifi_client_t *client, ncfg_observed_unifi_t *seen)
{
	char    path[128];
	char    err[NCFG_ERROR_MAX];
	char  **items = NULL;
	size_t  count = 0;
	size_t  at;
	int     ok = 1;

	err[0] = '\0';
	(void)snprintf(path, sizeof(path), "sites/%s/devices", client->site_id);
	if (!ncfg_unifi_list(client, path, &items, &count, err, sizeof(err))) {
		ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "unifi %s: its devices were not listed: %s",
		    seen->name, err);
		seen->devices_problem = strdup(err[0] ? err : "the devices list was not answered");
		return seen->devices_problem != NULL;
	}
	if (count) {
		seen->devices = calloc(count, sizeof(*seen->devices));
		ok = seen->devices != NULL;
	}
	for (at = 0; ok && at < count; at++) {
		ncfg_json_doc_t              *doc = ncfg_json_parse(items[at], strlen(items[at]), NULL, 0);
		ncfg_observed_unifi_device_t *one;
		uint32_t                      root;

		if (!doc) {
			continue;
		}
		root = ncfg_json_root(doc);
		one = &seen->devices[seen->device_count++];
		one->name = dup_member(doc, root, "name");
		one->model = dup_member(doc, root, "model");
		one->mac_address = dup_member(doc, root, "macAddress");
		one->address = dup_member(doc, root, "ipAddress");
		one->state = dup_member(doc, root, "state");
		one->firmware = dup_member(doc, root, "firmwareVersion");
		one->firmware_updatable = ncfg_json_bool(doc, ncfg_json_member(doc, root,
		    "firmwareUpdatable"), 0);
		ncfg_json_free(doc);
	}
	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
	ncfg_log_emitf("unifi", NCFG_LOG_VERBOSE, "unifi %s: %zu device(s) listed", seen->name,
	    seen->device_count);
	return ok;
}

static int observe_one(const ncfg_unifi_t *block, const ncfg_secret_resolver_t *secrets,
    const char *run_dir, ncfg_observed_unifi_t *seen)
{
	ncfg_unifi_client_t client;
	char                err[NCFG_ERROR_MAX];
	char              **items = NULL;
	size_t              count = 0;
	size_t              at;

	seen->certificate_matches = -1;
	seen->name = strdup(block->name);
	if (!seen->name || !ncfg_unifi_owned_read(run_dir, block->name, &seen->owned,
	        &seen->owned_count)) {
		return 0;
	}
	err[0] = '\0';
	if (!secrets) {
		seen->problem = strdup("the controller's key is in the secret store, and this "
		    "observation was given none");
		return seen->problem != NULL;
	}
	if (!ncfg_unifi_connect(block, secrets, &client, err, sizeof(err))) {
		note_certificate(block, 0, seen);
		seen->problem = strdup(err);
		ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "%s", err);
		return seen->problem != NULL;
	}
	note_certificate(block, 1, seen);
	seen->version = strdup(client.version);
	{
		char path[128];

		(void)snprintf(path, sizeof(path), "sites/%s/networks", client.site_id);
		if (!ncfg_unifi_list(&client, path, &items, &count, err, sizeof(err))) {
			goto unreached;
		}
	}
	for (at = 0; at < count; at++) {
		ncfg_json_doc_t            *doc = ncfg_json_parse(items[at], strlen(items[at]), NULL, 0);
		ncfg_observed_unifi_vlan_t *grown;
		ncfg_observed_unifi_vlan_t *one;

		if (!doc) {
			continue;
		}
		grown = realloc(seen->vlans, (seen->vlan_count + 1u) * sizeof(*grown));
		if (!grown) {
			ncfg_json_free(doc);
			goto oom;
		}
		seen->vlans = grown;
		one = &seen->vlans[seen->vlan_count];
		memset(one, 0, sizeof(*one));
		one->name = dup_member(doc, ncfg_json_root(doc), "name");
		one->id = dup_member(doc, ncfg_json_root(doc), "id");
		one->management = dup_member(doc, ncfg_json_root(doc), "management");
		one->vlan_id = ncfg_json_int(doc, ncfg_json_member(doc, ncfg_json_root(doc), "vlanId"), 0);
		one->enabled = ncfg_json_bool(doc, ncfg_json_member(doc, ncfg_json_root(doc), "enabled"),
		    0);
		ncfg_json_free(doc);
		if (!one->name) {
			free(one->id);
			free(one->management);
			continue;
		}
		if (one->vlan_id < 0 || one->vlan_id > 4095) {
			one->vlan_id = 0;
		}
		seen->vlan_count++;
	}
	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
	items = NULL;
	count = 0;
	{
		char path[128];

		(void)snprintf(path, sizeof(path), "sites/%s/wifi/broadcasts", client.site_id);
		if (!ncfg_unifi_list(&client, path, &items, &count, err, sizeof(err))) {
			goto unreached;
		}
	}
	for (at = 0; at < count; at++) {
		ncfg_json_doc_t                    *doc = ncfg_json_parse(items[at], strlen(items[at]), NULL,
		    0);
		ncfg_observed_unifi_access_point_t *grown;
		ncfg_observed_unifi_access_point_t *one;
		char                               *name;
		char                               *id;

		if (!doc) {
			continue;
		}
		name = dup_member(doc, ncfg_json_root(doc), "name");
		id = dup_member(doc, ncfg_json_root(doc), "id");
		ncfg_json_free(doc);
		if (!name || !id || (!named_by_block(block, name) && !owned_access_point(seen, name))) {
			free(name);
			free(id);
			continue;
		}
		grown = realloc(seen->access_points, (seen->access_point_count + 1u) * sizeof(*grown));
		if (!grown) {
			free(name);
			free(id);
			goto oom;
		}
		seen->access_points = grown;
		one = &seen->access_points[seen->access_point_count++];
		memset(one, 0, sizeof(*one));
		one->name = name;
		one->id = id;
		if (!read_access_point(&client, block, secrets, seen, id, one, err, sizeof(err))) {
			goto unreached;
		}
	}
	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
	if (!read_devices(&client, seen) || !ncfg_unifi_private_read(&client, seen)) {
		ncfg_unifi_disconnect(&client);
		return 0;
	}
	seen->reached = 1;
	ncfg_unifi_disconnect(&client);
	return 1;

unreached:
	/* Half an answer is no answer: a plan from it would create what is
	 * there and miss what is not. */
	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
	ncfg_unifi_disconnect(&client);
	{
		ncfg_observed_unifi_t empty;
		char                **owned = seen->owned;
		size_t                owned_count = seen->owned_count;
		char                 *name = seen->name;

		seen->owned = NULL;
		seen->owned_count = 0;
		seen->name = NULL;
		ncfg_observed_unifi_release(seen);
		memset(&empty, 0, sizeof(empty));
		*seen = empty;
		seen->name = name;
		seen->owned = owned;
		seen->owned_count = owned_count;
		/* It was the controller pinned: the handshake held. */
		note_certificate(block, 1, seen);
	}
	seen->problem = strdup(err[0] ? err : "the controller stopped answering");
	ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "%s", seen->problem ? seen->problem : err);
	return seen->problem != NULL;

oom:
	for (at = 0; at < count; at++) {
		free(items[at]);
	}
	free(items);
	ncfg_unifi_disconnect(&client);
	return 0;
}

int ncfg_observe_unifi(ncfg_observed_t *observed, const ncfg_document_t *desired,
    const ncfg_secret_resolver_t *secrets, const char *run_dir, char *err, size_t err_size)
{
	size_t at;

	if (!desired || desired->unifi_count == 0u) {
		return 1;
	}
	observed->unifis = calloc(desired->unifi_count, sizeof(*observed->unifis));
	if (!observed->unifis) {
		ncfg_error_set(err, err_size, "out of memory observing the UniFi controllers");
		return 0;
	}
	for (at = 0; at < desired->unifi_count; at++) {
		const ncfg_unifi_t    *block = &desired->unifis[at];
		ncfg_observed_unifi_t *seen = &observed->unifis[observed->unifi_count];
		char                   key[NCFG_SHA256_HEX_SIZE];
		const int64_t          now = now_ms();
		size_t                 slot;
		size_t                 oldest = 0;
		int                    hit = 0;

		cache_key(block, run_dir, key);
		for (slot = 0; slot < CACHE_ENTRIES; slot++) {
			if (cache[slot].used && strcmp(cache[slot].key, key) == 0 &&
			    now - cache[slot].at < CACHE_MS) {
				if (!ncfg_observed_unifi_copy(&cache[slot].value, seen)) {
					ncfg_error_set(err, err_size, "out of memory observing unifi %s",
					    block->name);
					return 0;
				}
				hit = 1;
				break;
			}
		}
		if (hit) {
			observed->unifi_count++;
			continue;
		}
		if (!observe_one(block, secrets, run_dir, seen)) {
			ncfg_observed_unifi_release(seen);
			ncfg_error_set(err, err_size, "out of memory observing unifi %s", block->name);
			return 0;
		}
		observed->unifi_count++;
		/* Only an answer is kept: a controller that did not answer is asked
		 * again on the next pass, as it may be back. */
		if (!seen->reached) {
			continue;
		}
		for (slot = 0; slot < CACHE_ENTRIES; slot++) {
			if (!cache[slot].used) {
				oldest = slot;
				break;
			}
			if (cache[slot].at < cache[oldest].at) {
				oldest = slot;
			}
		}
		if (cache[oldest].used) {
			ncfg_observed_unifi_release(&cache[oldest].value);
		}
		memset(&cache[oldest], 0, sizeof(cache[oldest]));
		if (ncfg_observed_unifi_copy(seen, &cache[oldest].value)) {
			(void)snprintf(cache[oldest].key, sizeof(cache[oldest].key), "%s", key);
			cache[oldest].at = now;
			cache[oldest].used = 1;
		}
	}
	return 1;
}
