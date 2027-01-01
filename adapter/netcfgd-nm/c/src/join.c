/* join.c -- a new network joined from a desktop's menu. See `join.h`. */
#include "nmc/join.h"

#include "nmc/accesspoint.h"
#include "nmc/agent.h"
#include "nmc/authorize.h"
#include "nmc/block.h"
#include "nmc/state.h"
#include "nmc/store.h"
#include "nmc/uuid.h"

#include <ncfg_client.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define AGENT_PATH      "/org/freedesktop/NetworkManager/SecretAgent"
#define AGENT_INTERFACE "org.freedesktop.NetworkManager.SecretAgent"
/* A person is waiting: `ALLOW_INTERACTION` and `USER_REQUESTED`. */
#define AGENT_FLAGS     0x5u

#define TYPING_SECONDS  180
/* Several people at one machine, or one who clicked twice. */
#define WAITING_MAX     4u

/* One network on its way to being joined. */
typedef struct {
	nmc_state_t     *state;
	char             device[64];
	unsigned         device_number;
	char             ssid[72];  /* hex, as netcfgd has it */
	char             name[256]; /* what a person calls it */
	char             id[256];   /* the saved network's; "" for one still to be added */
	char             key_mgmt[48];
	char             password[128];
	nmc_join_kind_t  kind;
	int              hidden;
	int              with_result; /* the call is `...2`, whose answer has a third part */
} join_t;

/* A join whose password is being typed. */
typedef struct {
	int              used;
	join_t           join;
	DBusMessage     *call;
	DBusPendingCall *pending;
	time_t           until;
} waiting_t;

static waiting_t the_waiting[WAITING_MAX];

static time_t now_seconds(void)
{
	struct timespec at;

	return clock_gettime(CLOCK_MONOTONIC, &at) == 0 ? at.tv_sec : 0;
}

nmc_join_kind_t nmc_join_kind(const char *key_mgmt, int has_password, int heard, int secured,
    int enterprise, int owe)
{
	if (strncmp(key_mgmt, "wpa-eap", 7u) == 0 || strcmp(key_mgmt, "ieee8021x") == 0) {
		return NMC_JOIN_ENTERPRISE;
	}
	if (strcmp(key_mgmt, "owe") == 0) {
		return NMC_JOIN_OWE;
	}
	if (has_password || strcmp(key_mgmt, "wpa-psk") == 0 || strcmp(key_mgmt, "sae") == 0) {
		return NMC_JOIN_PASSWORD;
	}
	if (heard && enterprise) {
		return NMC_JOIN_ENTERPRISE;
	}
	if (heard && owe) {
		return NMC_JOIN_OWE;
	}
	return heard && secured ? NMC_JOIN_PASSWORD : NMC_JOIN_OPEN;
}

static void hex_of(const unsigned char *bytes, size_t length, char *out, size_t size)
{
	size_t at;

	out[0] = '\0';
	for (at = 0u; at < length && at * 2u + 3u <= size; at++) {
		(void)snprintf(out + at * 2u, size - at * 2u, "%02x", bytes[at]);
	}
}

static size_t bytes_of(const char *hex, unsigned char *out, size_t size)
{
	size_t at;

	for (at = 0u; at < size && hex[at * 2u] && hex[at * 2u + 1u]; at++) {
		const char pair[3] = { hex[at * 2u], hex[at * 2u + 1u], '\0' };

		out[at] = (unsigned char)strtoul(pair, NULL, 16);
	}
	return at;
}

/* The saved network of this SSID, or NULL. */
static const ncfg_saved_network_t *saved_as(nmc_state_t *state, const char *ssid)
{
	const ncfg_saved_networks_t *saved = nmc_state_saved(state);
	size_t                       at;

	for (at = 0u; saved && at < saved->count; at++) {
		if (saved->items[at].ssid && strcmp(saved->items[at].ssid, ssid) == 0) {
			return &saved->items[at];
		}
	}
	return NULL;
}

/* The access point at `path`, or with none the loudest heard of `ssid`. */
static const nmc_ap_slot_t *access_point(nmc_state_t *state, const char *path, const char *ssid)
{
	nmc_aps_t           *heard = state->access_points;
	const nmc_ap_slot_t *best = NULL;
	const char          *tail = path ? strrchr(path, '/') : NULL;
	size_t               at;

	if (!heard) {
		return NULL;
	}
	if (tail && tail[1]) {
		return nmc_aps_resolve_for_bus(tail + 1, heard);
	}
	(void)nmc_aps_refresh(heard);
	for (at = 0u; ssid[0] && at < heard->count; at++) {
		const nmc_ap_slot_t *one = &heard->slots[at];

		if (one->present && strcmp(one->ssid_hex, ssid) == 0 &&
		    (!best || one->signal > best->signal)) {
			best = one;
		}
	}
	return best;
}

/* Saves the network where it is new, joins it, and fills the reply. */
static int finish(join_t *join, DBusMessage *reply, char *err, size_t err_size)
{
	ncfg_client_t              *client = nmc_state_client(join->state);
	const ncfg_saved_network_t *saved;
	const char                 *path;
	char                        profile[96];
	char                        active[96];
	const char                 *profile_path = profile;
	const char                 *active_path = active;
	DBusMessageIter             out;
	DBusMessageIter             nothing;

	if (!client) {
		(void)snprintf(err, err_size, "netcfgd is not answering");
		return 0;
	}
	if (join->id[0] && join->password[0]) {
		if (!ncfg_client_wifi_password(client, join->id, join->password, err, err_size)) {
			return 0;
		}
	} else if (!join->id[0]) {
		ncfg_network_t wanted;

		memset(&wanted, 0, sizeof(wanted));
		wanted.ssid = join->ssid;
		wanted.passphrase = join->kind == NMC_JOIN_PASSWORD ? join->password : NULL;
		wanted.proto = strcmp(join->key_mgmt, "sae") == 0 ? "wpa3" : NULL;
		wanted.owe = join->kind == NMC_JOIN_OWE;
		wanted.hidden = join->hidden;
		wanted.metric = -1;
		if (!ncfg_client_wifi_add(client, &wanted, err, err_size)) {
			return 0;
		}
	}
	/* What was asked before the write is out of date. */
	nmc_window_end();
	nmc_window_begin();
	if (!join->id[0]) {
		saved = saved_as(join->state, join->ssid);
		if (!saved || !saved->id) {
			(void)snprintf(err, err_size,
			    "`%s` was saved and netcfgd does not report it", join->name);
			return 0;
		}
		(void)snprintf(join->id, sizeof(join->id), "%s", saved->id);
	}
	path = nmc_connections_path_of((nmc_connections_t *)join->state->connections,
	    NMC_PROFILE_NETWORK, join->id);
	if (!path) {
		(void)snprintf(err, err_size, "netcfgd reports no network `%s`", join->id);
		return 0;
	}
	(void)snprintf(profile, sizeof(profile), "%s", path);
	if (!ncfg_client_wifi_connect(client, join->device, join->id, err, err_size)) {
		return 0;
	}
	/* By the device's number, which is where the activation will be. */
	(void)snprintf(active, sizeof(active), "/org/freedesktop/NetworkManager/ActiveConnection/%u",
	    join->device_number);
	dbus_message_iter_init_append(reply, &out);
	if (!dbus_message_iter_append_basic(&out, DBUS_TYPE_OBJECT_PATH, &profile_path) ||
	    !dbus_message_iter_append_basic(&out, DBUS_TYPE_OBJECT_PATH, &active_path)) {
		return 0;
	}
	if (!join->with_result) {
		return 1;
	}
	return dbus_message_iter_open_container(&out, DBUS_TYPE_ARRAY, "{sv}", &nothing) &&
	    dbus_message_iter_close_container(&out, &nothing) ? 1 : 0;
}

/* ------------------------------------------------------ asking for the password */

static int put_pair(DBusMessageIter *pairs, const char *key, const char *value)
{
	DBusMessageIter entry;
	DBusMessageIter variant;

	return dbus_message_iter_open_container(pairs, DBUS_TYPE_DICT_ENTRY, NULL, &entry) &&
	    dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &key) &&
	    dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "s", &variant) &&
	    dbus_message_iter_append_basic(&variant, DBUS_TYPE_STRING, &value) &&
	    dbus_message_iter_close_container(&entry, &variant) &&
	    dbus_message_iter_close_container(pairs, &entry);
}

static int put_ssid(DBusMessageIter *pairs, const char *hex)
{
	static const char   *const KEY = "ssid";
	unsigned char        bytes[32];
	const unsigned char *at = bytes;
	const int            length = (int)bytes_of(hex, bytes, sizeof(bytes));
	DBusMessageIter      entry;
	DBusMessageIter      variant;
	DBusMessageIter      array;

	return dbus_message_iter_open_container(pairs, DBUS_TYPE_DICT_ENTRY, NULL, &entry) &&
	    dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &KEY) &&
	    dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "ay", &variant) &&
	    dbus_message_iter_open_container(&variant, DBUS_TYPE_ARRAY, "y", &array) &&
	    dbus_message_iter_append_fixed_array(&array, DBUS_TYPE_BYTE, &at, length) &&
	    dbus_message_iter_close_container(&variant, &array) &&
	    dbus_message_iter_close_container(&entry, &variant) &&
	    dbus_message_iter_close_container(pairs, &entry);
}

static int open_group(DBusMessageIter *groups, const char *name, DBusMessageIter *entry,
    DBusMessageIter *pairs)
{
	return dbus_message_iter_open_container(groups, DBUS_TYPE_DICT_ENTRY, NULL, entry) &&
	    dbus_message_iter_append_basic(entry, DBUS_TYPE_STRING, &name) &&
	    dbus_message_iter_open_container(entry, DBUS_TYPE_ARRAY, "{sv}", pairs);
}

static int close_group(DBusMessageIter *groups, DBusMessageIter *entry, DBusMessageIter *pairs)
{
	return dbus_message_iter_close_container(entry, pairs) &&
	    dbus_message_iter_close_container(groups, entry);
}

/*
 * The question, `a{sa{sv}}osasu`. An agent makes an NMConnection of the first part and
 * refuses one that does not verify, so it has a type, an id, a uuid and an SSID though
 * nothing of it is saved yet. Its path is a number no profile is given.
 */
static DBusMessage *question(const join_t *join, const char *agent)
{
	static const char *const GROUP = "802-11-wireless-security";
	static const char *const PATH = NMC_SETTINGS_PATH "/0";
	const dbus_uint32_t      flags = AGENT_FLAGS;
	DBusMessage             *ask =
	    dbus_message_new_method_call(agent, AGENT_PATH, AGENT_INTERFACE, "GetSecrets");
	DBusMessageIter          args;
	DBusMessageIter          groups;
	DBusMessageIter          entry;
	DBusMessageIter          pairs;
	DBusMessageIter          hints;
	char                     identity[300];
	char                     uuid[40];

	if (!ask) {
		return NULL;
	}
	(void)snprintf(identity, sizeof(identity), "network:%s", join->id[0] ? join->id : join->name);
	nmc_uuid_of(identity, uuid, sizeof(uuid));
	dbus_message_iter_init_append(ask, &args);
	if (dbus_message_iter_open_container(&args, DBUS_TYPE_ARRAY, "{sa{sv}}", &groups) &&
	    open_group(&groups, "connection", &entry, &pairs) &&
	    put_pair(&pairs, "id", join->name) && put_pair(&pairs, "uuid", uuid) &&
	    put_pair(&pairs, "type", "802-11-wireless") && close_group(&groups, &entry, &pairs) &&
	    open_group(&groups, "802-11-wireless", &entry, &pairs) &&
	    put_ssid(&pairs, join->ssid) && close_group(&groups, &entry, &pairs) &&
	    open_group(&groups, GROUP, &entry, &pairs) &&
	    put_pair(&pairs, "key-mgmt",
	        strcmp(join->key_mgmt, "sae") == 0 ? "sae" : "wpa-psk") &&
	    close_group(&groups, &entry, &pairs) &&
	    dbus_message_iter_close_container(&args, &groups) &&
	    dbus_message_iter_append_basic(&args, DBUS_TYPE_OBJECT_PATH, &PATH) &&
	    dbus_message_iter_append_basic(&args, DBUS_TYPE_STRING, &GROUP) &&
	    dbus_message_iter_open_container(&args, DBUS_TYPE_ARRAY, "s", &hints) &&
	    dbus_message_iter_close_container(&args, &hints) &&
	    dbus_message_iter_append_basic(&args, DBUS_TYPE_UINT32, &flags)) {
		return ask;
	}
	dbus_message_unref(ask);
	return NULL;
}

/* The caller's own agent where it has one, as NetworkManager prefers, or the first. */
static const char *agent_for(const nmc_agents_t *agents, const char *caller)
{
	size_t at;

	for (at = 0u; agents && caller && at < agents->count; at++) {
		if (strcmp(agents->at[at].bus_name, caller) == 0) {
			return agents->at[at].bus_name;
		}
	}
	return agents && agents->count > 0u ? agents->at[0].bus_name : NULL;
}

static void forget(waiting_t *waiting)
{
	if (waiting->pending) {
		dbus_pending_call_unref(waiting->pending);
	}
	if (waiting->call) {
		dbus_message_unref(waiting->call);
	}
	explicit_bzero(waiting, sizeof(*waiting));
}

/* Answers the kept call: with `err` as its refusal, or with the join. */
static void answer(DBusConnection *connection, waiting_t *waiting, int joined, DBusMessage *reply,
    const char *err)
{
	DBusMessage *sent = joined ? reply
	                           : nmc_refusal(waiting->call, DBUS_ERROR_FAILED, err);

	if (sent) {
		(void)dbus_connection_send(connection, sent, NULL);
	}
	if (sent && sent != reply) {
		dbus_message_unref(sent);
	}
	forget(waiting);
}

static void answered(DBusPendingCall *pending, void *context)
{
	DBusConnection *connection = context;
	waiting_t      *waiting = NULL;
	DBusMessage    *said;
	DBusMessage    *reply = NULL;
	char            err[NMC_ERROR_MAX] = "";
	size_t          at;
	int             joined = 0;

	for (at = 0u; at < WAITING_MAX; at++) {
		if (the_waiting[at].used && the_waiting[at].pending == pending) {
			waiting = &the_waiting[at];
		}
	}
	if (!waiting) {
		return;
	}
	said = dbus_pending_call_steal_reply(pending);
	if (!said || dbus_message_get_type(said) == DBUS_MESSAGE_TYPE_ERROR) {
		(void)snprintf(err, sizeof(err), "no password was given for `%s`, so it was not joined "
		    "and nothing was saved", waiting->join.name);
	} else if (!nmc_block_passphrase_in(said, waiting->join.password,
	        sizeof(waiting->join.password))) {
		(void)snprintf(err, sizeof(err), "the desktop answered without a password for `%s`",
		    waiting->join.name);
	} else {
		reply = dbus_message_new_method_return(waiting->call);
		/* Outside any dispatch of ours, which is what opens one otherwise. */
		nmc_window_begin();
		joined = reply && finish(&waiting->join, reply, err, sizeof(err));
		nmc_window_end();
	}
	answer(connection, waiting, joined, reply, err);
	if (reply) {
		dbus_message_unref(reply);
	}
	if (said) {
		dbus_message_unref(said);
	}
}

static int ask_for_password(DBusConnection *connection, DBusMessage *call, const join_t *join,
    char *err, size_t err_size)
{
	const char  *agent = agent_for(join->state->agents, dbus_message_get_sender(call));
	waiting_t   *waiting = NULL;
	DBusMessage *ask;
	size_t       at;

	if (!agent) {
		(void)snprintf(err, err_size,
		    "`%s` needs a password, and none was given: there is no desktop here to ask for "
		    "one", join->name);
		return 0;
	}
	for (at = 0u; at < WAITING_MAX && !waiting; at++) {
		waiting = the_waiting[at].used ? NULL : &the_waiting[at];
	}
	if (!waiting) {
		(void)snprintf(err, err_size, "%u passwords are being asked for already", WAITING_MAX);
		return 0;
	}
	ask = question(join, agent);
	if (!ask || !dbus_connection_send_with_reply(connection, ask, &waiting->pending,
	        DBUS_TIMEOUT_INFINITE) || !waiting->pending) {
		if (ask) {
			dbus_message_unref(ask);
		}
		waiting->pending = NULL;
		(void)snprintf(err, err_size, "the desktop could not be asked for a password");
		return 0;
	}
	dbus_message_unref(ask);
	waiting->used = 1;
	waiting->join = *join;
	waiting->call = dbus_message_ref(call);
	waiting->until = now_seconds() + TYPING_SECONDS;
	if (!dbus_pending_call_set_notify(waiting->pending, answered, connection, NULL)) {
		dbus_pending_call_cancel(waiting->pending);
		forget(waiting);
		(void)snprintf(err, err_size, "no memory to wait for a password");
		return 0;
	}
	return NMC_ANSWERS_LATER;
}

void nmc_join_tick(DBusConnection *connection)
{
	size_t at;

	for (at = 0u; at < WAITING_MAX; at++) {
		waiting_t *waiting = &the_waiting[at];

		if (waiting->used && now_seconds() >= waiting->until) {
			dbus_pending_call_cancel(waiting->pending);
			answer(connection, waiting, 0, NULL,
			    "nobody gave a password within three minutes, so nothing was joined");
		}
	}
}

/* -------------------------------------------------------------------- the call */

/* What is to be joined and by which radio, from the call's three arguments. */
static int understood(DBusMessage *call, nmc_state_t *state, const nmc_block_asked_t *asked,
    join_t *join, char *err, size_t err_size)
{
	nmc_store_t                *store = (nmc_store_t *)state->store;
	const ncfg_saved_network_t *saved;
	const nmc_ap_slot_t        *heard;
	const nmc_device_slot_t    *device = NULL;
	const char                 *device_path = "/";
	const char                 *heard_path = "/";
	const char                 *tail;
	DBusMessageIter             args;

	if (dbus_message_iter_init(call, &args) && dbus_message_iter_next(&args)) {
		dbus_message_iter_get_basic(&args, &device_path);
		if (dbus_message_iter_next(&args)) {
			dbus_message_iter_get_basic(&args, &heard_path);
		}
	}
	(void)nmc_store_refresh(store);
	tail = strrchr(device_path, '/');
	if (tail && tail[1]) {
		device = nmc_store_resolve(store, tail + 1);
	}
	hex_of(asked->ssid, asked->ssid_length, join->ssid, sizeof(join->ssid));
	heard = access_point(state, heard_path, join->ssid);
	if (!device && heard && state->access_points) {
		/* No device named: the radio that heard it. */
		const char *path =
		    nmc_store_path_for(store, ((nmc_aps_t *)state->access_points)->interface);

		device = path ? nmc_store_resolve(store, strrchr(path, '/') + 1) : NULL;
	}
	if (!device || !device->name) {
		(void)snprintf(err, err_size, "%s is not a radio netcfgd knows about", device_path);
		return 0;
	}
	if (!join->ssid[0] && heard) {
		(void)snprintf(join->ssid, sizeof(join->ssid), "%s", heard->ssid_hex);
	}
	if (!join->ssid[0]) {
		(void)snprintf(err, err_size,
		    "this names no network: neither an SSID nor an access point that was heard. "
		    "netcfgd-nm adds wireless networks; anything else is configured in /etc/netcfgd");
		return 0;
	}
	join->state = state;
	join->device_number = device->number;
	(void)snprintf(join->device, sizeof(join->device), "%s", device->name);
	(void)snprintf(join->key_mgmt, sizeof(join->key_mgmt), "%s", asked->key_mgmt);
	(void)snprintf(join->password, sizeof(join->password), "%s", asked->password);
	join->hidden = asked->hidden;
	join->kind = nmc_join_kind(asked->key_mgmt, asked->password[0] != '\0', heard != NULL,
	    heard ? heard->secured : 0, heard ? heard->enterprise : 0, heard ? heard->owe : 0);
	saved = saved_as(state, join->ssid);
	if (saved && saved->id) {
		(void)snprintf(join->id, sizeof(join->id), "%s", saved->id);
	}
	(void)snprintf(join->name, sizeof(join->name), "%s",
	    heard && heard->name[0] ? heard->name : asked->id[0] ? asked->id : join->ssid);
	return 1;
}

/* Whether the options of `...2` leave the network to be kept, as they do unsaid. */
static int is_kept(DBusMessage *call)
{
	DBusMessageIter args;
	DBusMessageIter options;
	size_t          at;

	if (!dbus_message_iter_init(call, &args)) {
		return 1;
	}
	for (at = 0u; at < 3u; at++) {
		(void)dbus_message_iter_next(&args);
	}
	if (dbus_message_iter_get_arg_type(&args) != DBUS_TYPE_ARRAY) {
		return 1;
	}
	dbus_message_iter_recurse(&args, &options);
	while (dbus_message_iter_get_arg_type(&options) == DBUS_TYPE_DICT_ENTRY) {
		DBusMessageIter entry;
		DBusMessageIter value;
		const char     *key = "";
		const char     *text = "";

		dbus_message_iter_recurse(&options, &entry);
		dbus_message_iter_get_basic(&entry, &key);
		if (strcmp(key, "persist") == 0 && dbus_message_iter_next(&entry) &&
		    dbus_message_iter_get_arg_type(&entry) == DBUS_TYPE_VARIANT) {
			dbus_message_iter_recurse(&entry, &value);
			if (dbus_message_iter_get_arg_type(&value) == DBUS_TYPE_STRING) {
				dbus_message_iter_get_basic(&value, &text);
			}
			return strcmp(text, "disk") == 0;
		}
		(void)dbus_message_iter_next(&options);
	}
	return 1;
}

static int join_new(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    nmc_state_t *state, int with_result, char *err, size_t err_size)
{
	nmc_block_asked_t asked;
	join_t            join;
	int               done = 0;

	memset(&join, 0, sizeof(join));
	if (!state || !state->store || !state->connections) {
		(void)snprintf(err, err_size, "no state to join against");
		return 0;
	}
	if (!nmc_permitted(connection, call, state, NMC_TIER_LAPTOP, err, err_size)) {
		return 0;
	}
	join.with_result = with_result;
	if (with_result && !is_kept(call)) {
		(void)snprintf(err, err_size, "netcfgd keeps its networks in files, so it joins none that is "
		    "to be forgotten again: this asked for one that is not kept on disk");
		return 0;
	}
	nmc_block_asked(call, &asked);
	if (nmc_block_joins(call, err, err_size) &&
	    understood(call, state, &asked, &join, err, err_size)) {
		char wanted[96] = "";

		if (join.id[0]) {
			/* Saved already: joined as it is, or with the password it was
			 * waiting for. */
			nmc_agents_credential_wanted(state, join.id, wanted, sizeof(wanted));
			done = wanted[0] && !join.password[0]
			    ? ask_for_password(connection, call, &join, err, err_size)
			    : finish(&join, reply, err, err_size);
		} else if (join.kind == NMC_JOIN_ENTERPRISE && !asked.more) {
			(void)snprintf(err, err_size,
			    "`%s` is joined with a login or a certificate, and none was given. `ncfg wifi "
			    "add` and netcfgd's own window take one", join.name);
		} else if (asked.more) {
			/* More than a name and a password is configuration. */
			char path[96];

			done = nmc_settings_add(connection, call, state, path, sizeof(path), err,
			    err_size);
			if (done) {
				const ncfg_saved_network_t *saved;

				nmc_window_end();
				nmc_window_begin();
				saved = saved_as(state, join.ssid);
				if (saved && saved->id) {
					(void)snprintf(join.id, sizeof(join.id), "%s", saved->id);
				}
				explicit_bzero(join.password, sizeof(join.password));
				done = finish(&join, reply, err, err_size);
			}
		} else if (join.kind == NMC_JOIN_PASSWORD && !join.password[0]) {
			done = ask_for_password(connection, call, &join, err, err_size);
		} else {
			done = finish(&join, reply, err, err_size);
		}
	}
	explicit_bzero(&asked, sizeof(asked));
	explicit_bzero(&join, sizeof(join));
	return done;
}

int nmc_join_new(DBusConnection *connection, DBusMessage *call, DBusMessage *reply, void *object,
    char *err, size_t err_size)
{
	return join_new(connection, call, reply, object, 0, err, err_size);
}

int nmc_join_new2(DBusConnection *connection, DBusMessage *call, DBusMessage *reply, void *object,
    char *err, size_t err_size)
{
	return join_new(connection, call, reply, object, 1, err, err_size);
}
