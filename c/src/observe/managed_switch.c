/*
 * managed_switch.c -- the managed switches the document names, read over
 * SNMP for the observation (project.md 10.1117).
 *
 * NOT ON THE LOOP
 *   A switch is a network away, and the daemon observes on its loop at every
 *   reconcile pass. So what is read of each switch is kept here, and the
 *   observation takes it: up to 30 s old as it is, and older as it is while a
 *   thread of its own reads the switch again. A switch nothing has read yet
 *   is read where the observation asks -- once, and bounded by the engine's
 *   timeout, a second and one retry -- which is also what `ncfg` does every
 *   time, being a process that observes once. An apply keeps what it read
 *   last, so the plan after it sees the switch as the apply left it.
 *
 *   A switch that does not answer is kept too, as a note, so that one that is
 *   off costs one timeout every 30 s and not one a pass.
 *
 *   What its ports hear over LLDP is read with the rest (10.1123), so that a
 *   client sees it without reading the switch itself: a window has no secret
 *   store to read one with. A switch whose LLDP cannot be read keeps its
 *   state, and the reason is its `neighbours_note`; an apply's read keeps the
 *   neighbours heard before it, since an apply reads no LLDP.
 */
#include "ncfg/managed_switch.h"
#include "ncfg/observe.h"

#include "ncfg/log.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOG "switch"
/* How long what was read stands before it is read again. */
#define FRESH_SECONDS 30
#define KEPT_MAX      64u

typedef struct {
	char             name[65];
	char             key[512];
	int              reachable;
	char             note[NCFG_ERROR_MAX];
	ncfg_msw_state_t state;      /* empty where unreachable */
	ncfg_msw_neighbour_t *neighbours;
	size_t           neighbour_count;
	char             neighbours_note[NCFG_ERROR_MAX + 64];
	time_t           read_at;
	int              refreshing;
} kept_t;

static pthread_mutex_t kept_lock = PTHREAD_MUTEX_INITIALIZER;
static kept_t          kept[KEPT_MAX];
static size_t          kept_count;
static int             background;

static time_t now_seconds(void)
{
	struct timespec spec;

	clock_gettime(CLOCK_MONOTONIC, &spec);
	return spec.tv_sec;
}

void ncfg_observe_managed_switch_background(int on)
{
	pthread_mutex_lock(&kept_lock);
	background = on;
	pthread_mutex_unlock(&kept_lock);
}

static int state_copy(ncfg_msw_state_t *out, const ncfg_msw_state_t *in)
{
	*out = *in;
	out->ports = NULL;
	out->vlans = NULL;
	if (in->port_count) {
		out->ports = malloc(in->port_count * sizeof(*out->ports));
		if (!out->ports) {
			memset(out, 0, sizeof(*out));
			return 0;
		}
		memcpy(out->ports, in->ports, in->port_count * sizeof(*out->ports));
	}
	if (in->vlan_count) {
		out->vlans = malloc(in->vlan_count * sizeof(*out->vlans));
		if (!out->vlans) {
			free(out->ports);
			memset(out, 0, sizeof(*out));
			return 0;
		}
		memcpy(out->vlans, in->vlans, in->vlan_count * sizeof(*out->vlans));
	}
	return 1;
}

/* The slot for NAME, made where there is none; under the lock. */
static kept_t *slot_for(const char *name)
{
	size_t at;

	for (at = 0; at < kept_count; at++) {
		if (strcmp(kept[at].name, name) == 0) {
			return &kept[at];
		}
	}
	if (kept_count >= KEPT_MAX || strlen(name) >= sizeof(kept[0].name)) {
		return NULL;
	}
	memset(&kept[kept_count], 0, sizeof(kept[0]));
	snprintf(kept[kept_count].name, sizeof(kept[0].name), "%s", name);
	return &kept[kept_count++];
}

static ncfg_msw_neighbour_t *neighbours_copy(const ncfg_msw_neighbour_t *in, size_t count)
{
	ncfg_msw_neighbour_t *out;

	if (!in || !count) {
		return NULL;
	}
	out = malloc(count * sizeof(*out));
	if (out) {
		memcpy(out, in, count * sizeof(*out));
	}
	return out;
}

/* NEIGHBOURS NULL with KEEP_HEARD keeps what the slot heard before: an
 * apply's read has no LLDP in it. */
static void keep(const char *name, const char *key, int reachable, const char *note,
    const ncfg_msw_state_t *state, const ncfg_msw_neighbour_t *neighbours, size_t neighbour_count,
    const char *neighbours_note, int keep_heard)
{
	kept_t *slot;

	pthread_mutex_lock(&kept_lock);
	slot = slot_for(name);
	if (slot) {
		if (!keep_heard) {
			free(slot->neighbours);
			slot->neighbours = neighbours_copy(neighbours, neighbour_count);
			slot->neighbour_count = slot->neighbours ? neighbour_count : 0u;
			snprintf(slot->neighbours_note, sizeof(slot->neighbours_note), "%s",
			    neighbours_note ? neighbours_note : "");
		}
		ncfg_msw_state_free(&slot->state);
		snprintf(slot->key, sizeof(slot->key), "%s", key);
		slot->reachable = reachable;
		snprintf(slot->note, sizeof(slot->note), "%s", note ? note : "");
		if (!state || !state_copy(&slot->state, state)) {
			memset(&slot->state, 0, sizeof(slot->state));
			slot->reachable = reachable && !state;
		}
		slot->read_at = now_seconds();
		slot->refreshing = 0;
	}
	pthread_mutex_unlock(&kept_lock);
}

void ncfg_observe_managed_switch_remember(const ncfg_managed_switch_t *sw, const ncfg_msw_state_t *state)
{
	char key[512];

	if (sw && sw->name && ncfg_msw_key(sw, key, sizeof(key))) {
		keep(sw->name, key, 1, NULL, state, NULL, 0, NULL, 1);
	}
}

/* One switch read, and what was read kept. */
static void read_one(const ncfg_managed_switch_t *sw, const ncfg_secret_resolver_t *secrets,
    const char *key)
{
	ncfg_snmp_session_t  *session;
	ncfg_msw_state_t      state;
	ncfg_msw_neighbour_t *neighbours = NULL;
	size_t                neighbour_count = 0;
	char                  why[NCFG_ERROR_MAX];
	char                  heard[NCFG_ERROR_MAX + 64];
	char                  lldp_err[NCFG_ERROR_MAX];

	why[0] = '\0';
	session = ncfg_msw_connect(sw, secrets, why, sizeof(why));
	if (!session) {
		keep(sw->name, key, 0, why, NULL, NULL, 0, NULL, 0);
		return;
	}
	if (!ncfg_msw_read(session, sw->name, &state, why, sizeof(why))) {
		ncfg_log_emitf(LOG, NCFG_LOG_WARNING, "switch `%s` at %s could not be read: %s", sw->name,
		    sw->address, why);
		keep(sw->name, key, 0, why, NULL, NULL, 0, NULL, 0);
	} else {
		heard[0] = lldp_err[0] = '\0';
		if (!ncfg_msw_neighbours(session, sw->name, &state, &neighbours, &neighbour_count, heard,
		        sizeof(heard), lldp_err, sizeof(lldp_err))) {
			ncfg_log_emitf(LOG, NCFG_LOG_NOTE, "switch `%s` at %s: its LLDP neighbours could not "
			    "be read: %s", sw->name, sw->address, lldp_err);
			(void)snprintf(heard, sizeof(heard), "its LLDP neighbours could not be read: %s",
			    lldp_err);
			neighbours = NULL;
			neighbour_count = 0;
		} else {
			ncfg_log_emitf(LOG, NCFG_LOG_VERBOSE, "switch `%s` at %s: %zu LLDP neighbour(s)%s%s",
			    sw->name, sw->address, neighbour_count, heard[0] ? "; " : "", heard);
		}
		keep(sw->name, key, 1, NULL, &state, neighbours, neighbour_count, heard, 0);
		free(neighbours);
		ncfg_msw_state_free(&state);
	}
	ncfg_snmp_close(session);
}

/* ------------------------------------------------------------------------ *
 * Reading again off the loop
 * ------------------------------------------------------------------------ */

/* What the thread needs, copied: the block's strings outlive no document. */
typedef struct {
	ncfg_managed_switch_t  sw;
	ncfg_secret_ref_t      refs[3];
	ncfg_secret_resolver_t secrets;
	char                  *secrets_dir;
	char                   key[512];
} refresh_t;

static char *dup_or_null(const char *text)
{
	return text ? strdup(text) : NULL;
}

static void refresh_free(refresh_t *job)
{
	free(job->sw.name);
	free(job->sw.address);
	free(job->sw.snmp_version);
	free(job->sw.snmp_user);
	free(job->sw.snmp_auth);
	free(job->sw.snmp_privacy);
	for (size_t at = 0; at < 3u; at++) {
		free(job->refs[at].name);
	}
	free(job->secrets_dir);
	free(job);
}

static void *refresh_thread(void *context)
{
	refresh_t *job = context;

	read_one(&job->sw, &job->secrets, job->key);
	refresh_free(job);
	return NULL;
}

static void copy_ref(refresh_t *job, size_t at, const ncfg_secret_ref_t *in, ncfg_secret_ref_t **out)
{
	*out = NULL;
	if (in) {
		job->refs[at] = *in;
		job->refs[at].name = dup_or_null(in->name);
		*out = &job->refs[at];
	}
}

static void refresh_later(const ncfg_managed_switch_t *sw, const ncfg_secret_resolver_t *secrets,
    const char *key)
{
	refresh_t     *job = calloc(1, sizeof(*job));
	pthread_t      thread;
	pthread_attr_t attributes;

	if (!job) {
		return;
	}
	job->sw.name = dup_or_null(sw->name);
	job->sw.address = dup_or_null(sw->address);
	job->sw.port = sw->port;
	job->sw.snmp_version = dup_or_null(sw->snmp_version);
	job->sw.snmp_user = dup_or_null(sw->snmp_user);
	job->sw.snmp_auth = dup_or_null(sw->snmp_auth);
	job->sw.snmp_privacy = dup_or_null(sw->snmp_privacy);
	copy_ref(job, 0, sw->auth_secret, &job->sw.auth_secret);
	copy_ref(job, 1, sw->privacy_secret, &job->sw.privacy_secret);
	copy_ref(job, 2, sw->community_secret, &job->sw.community_secret);
	if (secrets) {
		job->secrets = *secrets;
		job->secrets_dir = dup_or_null(secrets->secrets_dir);
		job->secrets.secrets_dir = job->secrets_dir;
		job->secrets.materialise_dir = NULL;
	}
	snprintf(job->key, sizeof(job->key), "%s", key);
	if (pthread_attr_init(&attributes) != 0) {
		refresh_free(job);
		return;
	}
	(void)pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
	if (pthread_create(&thread, &attributes, refresh_thread, job) != 0) {
		ncfg_log_emitf(LOG, NCFG_LOG_WARNING, "switch `%s`: no thread to read it again on", sw->name);
		refresh_free(job);
		pthread_mutex_lock(&kept_lock);
		{
			kept_t *slot = slot_for(sw->name);

			if (slot) {
				slot->refreshing = 0;
			}
		}
		pthread_mutex_unlock(&kept_lock);
	}
	pthread_attr_destroy(&attributes);
}

/* ------------------------------------------------------------------------ *
 * Into the observation
 * ------------------------------------------------------------------------ */

static char *line_of(const ncfg_msw_state_t *state, const ncfg_msw_vlan_t *vlan)
{
	ncfg_buf_t text;
	char      *copy;

	ncfg_buf_init(&text, 0);
	ncfg_msw_vlan_text(state, vlan, &text);
	copy = strdup(ncfg_buf_text(&text));
	ncfg_buf_free(&text);
	return copy;
}

static int push_string(char ***array, size_t *count, char *text)
{
	char **grown;

	if (!text) {
		return 0;
	}
	grown = realloc(*array, (*count + 1u) * sizeof(*grown));
	if (!grown) {
		free(text);
		return 0;
	}
	*array = grown;
	(*array)[(*count)++] = text;
	return 1;
}

/* Whether the block names this port, so that a port no bridge has is kept. */
static int block_names_port(const ncfg_managed_switch_t *sw, const char *name)
{
	size_t at;

	for (at = 0; at < sw->port_count; at++) {
		if (strcmp(sw->ports[at].name, name) == 0) {
			return 1;
		}
	}
	for (at = 0; at < sw->uplink_count; at++) {
		if (strcmp(sw->uplinks[at], name) == 0) {
			return 1;
		}
	}
	return 0;
}

static int record_of(const ncfg_managed_switch_t *sw, const kept_t *slot, time_t now,
    ncfg_observed_managed_switch_t *out)
{
	const ncfg_msw_state_t *state = &slot->state;
	size_t                  at;
	const char             *save;

	memset(out, 0, sizeof(*out));
	out->name = strdup(sw->name);
	if (!out->name) {
		return 0;
	}
	out->age = now > slot->read_at ? (int64_t)(now - slot->read_at) : 0;
	out->reachable = slot->reachable;
	if (!slot->reachable) {
		out->note = strdup(slot->note[0] ? slot->note : "it did not answer");
		return out->note != NULL;
	}
	out->standard_vlans = state->standard_vlans;
	if (!(out->object_id = strdup(state->object_id)) || !(out->system_name = strdup(state->system_name)) ||
	    !(out->location = strdup(state->location)) || !(out->contact = strdup(state->contact))) {
		return 0;
	}
	save = ncfg_msw_save_known(state->object_id);
	if (save && !(out->save_known = strdup(save))) {
		return 0;
	}
	for (at = 0; at < state->vlan_count; at++) {
		const ncfg_msw_vlan_t *vlan = &state->vlans[at];

		if (!push_string(&out->vlans, &out->vlan_count, line_of(state, vlan))) {
			return 0;
		}
		if (vlan->name[0]) {
			char named[80];

			snprintf(named, sizeof(named), "%u: %s", vlan->vid, vlan->name);
			if (!push_string(&out->vlan_names, &out->vlan_name_count, strdup(named))) {
				return 0;
			}
		}
	}
	for (at = 0; at < state->port_count; at++) {
		const ncfg_msw_port_t       *port = &state->ports[at];
		ncfg_observed_switch_port_t *grown;
		ncfg_observed_switch_port_t *one;

		if (!port->name[0] || (!port->bridge_port && !block_names_port(sw, port->name))) {
			continue;
		}
		grown = realloc(out->ports, (out->port_count + 1u) * sizeof(*grown));
		if (!grown) {
			return 0;
		}
		out->ports = grown;
		one = &out->ports[out->port_count++];
		memset(one, 0, sizeof(*one));
		one->name = strdup(port->name);
		one->alias = strdup(port->alias);
		one->enabled = port->enabled;
		one->poe = port->poe;
		one->pvid = port->pvid;
		one->link = port->link;
		if (!one->name || !one->alias) {
			return 0;
		}
	}
	if (slot->neighbours_note[0] && !(out->neighbours_note = strdup(slot->neighbours_note))) {
		return 0;
	}
	if (slot->neighbour_count) {
		out->neighbours = calloc(slot->neighbour_count, sizeof(*out->neighbours));
		if (!out->neighbours) {
			return 0;
		}
	}
	for (at = 0; at < slot->neighbour_count; at++) {
		const ncfg_msw_neighbour_t       *heard = &slot->neighbours[at];
		ncfg_observed_switch_neighbour_t *one = &out->neighbours[out->neighbour_count++];

		if (!(one->port = strdup(heard->local_port)) ||
		    !(one->system_name = strdup(heard->system_name)) ||
		    !(one->port_id = strdup(heard->port_id)) ||
		    !(one->port_description = strdup(heard->port_description)) ||
		    !(one->chassis = strdup(heard->chassis))) {
			return 0;
		}
	}
	return 1;
}

int ncfg_observe_managed_switches(ncfg_observed_t *observed, const ncfg_document_t *desired,
    const ncfg_secret_resolver_t *secrets, char *err, size_t err_size)
{
	size_t at;

	if (!desired || desired->managed_switch_count == 0u) {
		return 1;
	}
	observed->managed_switches = calloc(desired->managed_switch_count,
	    sizeof(*observed->managed_switches));
	if (!observed->managed_switches) {
		ncfg_error_set(err, err_size, "out of memory observing the managed switches");
		return 0;
	}
	for (at = 0; at < desired->managed_switch_count; at++) {
		const ncfg_managed_switch_t *sw = &desired->managed_switches[at];
		char                         key[512];
		kept_t                       copy;
		kept_t                      *slot;
		time_t                       now = now_seconds();
		int                          have = 0;
		int                          stale = 1;
		int                          later = 0;

		if (!ncfg_msw_key(sw, key, sizeof(key))) {
			continue;
		}
		pthread_mutex_lock(&kept_lock);
		slot = slot_for(sw->name);
		if (slot && slot->read_at && strcmp(slot->key, key) == 0) {
			have = 1;
			stale = now - slot->read_at >= FRESH_SECONDS;
			if (stale && background && !slot->refreshing) {
				slot->refreshing = 1;
				later = 1;
			}
		}
		pthread_mutex_unlock(&kept_lock);
		if (!have || (stale && !background)) {
			read_one(sw, secrets, key);
		} else if (later) {
			refresh_later(sw, secrets, key);
		}
		pthread_mutex_lock(&kept_lock);
		slot = slot_for(sw->name);
		memset(&copy, 0, sizeof(copy));
		if (slot) {
			copy = *slot;
			if (!state_copy(&copy.state, &slot->state)) {
				memset(&copy.state, 0, sizeof(copy.state));
				copy.reachable = 0;
			}
			copy.neighbours = neighbours_copy(slot->neighbours, slot->neighbour_count);
			copy.neighbour_count = copy.neighbours ? slot->neighbour_count : 0u;
		}
		pthread_mutex_unlock(&kept_lock);
		if (!slot) {
			snprintf(copy.note, sizeof(copy.note), "more switches than this keeps");
		}
		if (!record_of(sw, &copy, now_seconds(), &observed->managed_switches[at])) {
			free(copy.neighbours);
			ncfg_msw_state_free(&copy.state);
			observed->managed_switch_count = at + 1u;
			ncfg_error_set(err, err_size, "out of memory observing switch `%s`", sw->name);
			return 0;
		}
		observed->managed_switch_count = at + 1u;
		free(copy.neighbours);
		ncfg_msw_state_free(&copy.state);
	}
	return 1;
}
