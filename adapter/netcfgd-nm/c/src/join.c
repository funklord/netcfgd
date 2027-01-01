/* join.c -- a new network joined from a desktop's menu. See `join.h`. */
#include "nmc/join.h"

#include "nmc/accesspoint.h"
#include "nmc/agent.h"
#include "nmc/authorize.h"
#include "nmc/block.h"
#include "nmc/state.h"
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
/* `REQUEST_NEW`: what it has stored already was not taken. */
#define AGENT_FLAG_NEW  0x2u

#define TYPING_SECONDS  180
/*
 * A client gives up on a call after 25 s, and nm-applet then shows a failure over the very
 * dialog somebody is typing in. So the call is answered by then, and the join goes on. A
 * join itself may take 20 s, so one that starts later than a few is answered before it.
 */
#define ANSWER_SECONDS  18
#define PROMPT_SECONDS  4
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
	int              activation;  /* the call is `ActivateConnection`, answered by one path */
	/* The secret a saved network names, "" for none, and whether netcfgd lacks it. Who
	 * holds `root` may have it stored by that name; anybody else, as the password of a
	 * network netcfgd wrote itself. */
	char             credential[96];
	int              lacks;
	int              may_configure;
} join_t;

/* What came of trying. */
typedef enum {
	JOIN_FAILED = 0,
	JOIN_DONE,
	/* The password was not the network's. One added for this is gone again. */
	JOIN_WRONG_PASSWORD
} outcome_t;

/* A join whose password is being typed. */
typedef struct {
	int              used;
	join_t           join;
	DBusMessage     *call; /* NULL once it is answered */
	DBusPendingCall *pending;
	time_t           since;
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

/* The reply to a call of `join`'s kind, `profile` being "/" where it is not known yet. */
static int fill(DBusMessage *reply, const join_t *join, const char *profile)
{
	char            active[96];
	const char     *active_path = active;
	DBusMessageIter out;
	DBusMessageIter nothing;

	/* By the device's number, which is where the activation will be. */
	(void)snprintf(active, sizeof(active), "/org/freedesktop/NetworkManager/ActiveConnection/%u",
	    join->device_number);
	dbus_message_iter_init_append(reply, &out);
	if (!join->activation &&
	    !dbus_message_iter_append_basic(&out, DBUS_TYPE_OBJECT_PATH, &profile)) {
		return 0;
	}
	if (!dbus_message_iter_append_basic(&out, DBUS_TYPE_OBJECT_PATH, &active_path)) {
		return 0;
	}
	if (!join->with_result) {
		return 1;
	}
	return dbus_message_iter_open_container(&out, DBUS_TYPE_ARRAY, "{sv}", &nothing) &&
	    dbus_message_iter_close_container(&out, &nothing);
}

/* Answers a kept call, once: with `err` as its refusal, or with `profile`. */
static void answer(DBusConnection *connection, waiting_t *waiting, const char *profile,
    const char *err)
{
	DBusMessage *sent;

	if (!waiting->call) {
		if (!profile) {
			(void)fprintf(stderr, "netcfgd-nm: joining `%s`: %s\n", waiting->join.name, err);
		}
		return;
	}
	sent = profile ? dbus_message_new_method_return(waiting->call)
	               : nmc_refusal(waiting->call, DBUS_ERROR_FAILED, err);
	if (sent && (!profile || fill(sent, &waiting->join, profile))) {
		(void)dbus_connection_send(connection, sent, NULL);
	}
	if (sent) {
		dbus_message_unref(sent);
	}
	dbus_message_unref(waiting->call);
	waiting->call = NULL;
}

/* Saves what was learnt: a new network, or the password of one there is. */
static int saved_now(join_t *join, ncfg_client_t *client, char *err, size_t err_size)
{
	ncfg_network_t wanted;

	if (join->id[0]) {
		if (!join->password[0]) {
			return 1;
		}
		if (join->lacks && join->may_configure) {
			/* Never over one that is there (0042): it came since it was looked for. */
			return ncfg_client_secret_put(client, join->credential, join->password, 0, err,
			    err_size);
		}
		if (ncfg_client_wifi_password(client, join->id, join->password, err, err_size)) {
			return 1;
		}
		/* A network written by hand, whose secret may be another's too: over the one
		 * that was refused, for who may. A name with a colon is another store's. */
		return join->may_configure && join->credential[0] && !strchr(join->credential, ':') &&
		    ncfg_client_secret_put(client, join->credential, join->password, 1, err, err_size);
	}
	memset(&wanted, 0, sizeof(wanted));
	wanted.ssid = join->ssid;
	wanted.passphrase = join->kind == NMC_JOIN_PASSWORD ? join->password : NULL;
	wanted.proto = strcmp(join->key_mgmt, "sae") == 0 ? "wpa3" : NULL;
	wanted.owe = join->kind == NMC_JOIN_OWE;
	wanted.hidden = join->hidden;
	wanted.metric = -1;
	return ncfg_client_wifi_add(client, &wanted, err, err_size);
}

/*
 * Saves the network where it is new and joins it, its profile's path in `profile`.
 * `waiting` is the call it is for where that was kept, answered before a join that
 * would outlast its caller's patience; NULL where the caller answers.
 */
static outcome_t finish(DBusConnection *connection, join_t *join, waiting_t *waiting, char *profile,
    size_t profile_size, char *err, size_t err_size)
{
	ncfg_client_t              *client = nmc_state_client(join->state);
	const ncfg_saved_network_t *saved;
	const char                 *path;
	const int                   is_new = !join->id[0];

	if (!client) {
		(void)snprintf(err, err_size, "netcfgd is not answering");
		return JOIN_FAILED;
	}
	if (!saved_now(join, client, err, err_size)) {
		return JOIN_FAILED;
	}
	join->lacks = 0;
	/* What was asked before the write is out of date. */
	nmc_window_end();
	nmc_window_begin();
	if (is_new) {
		saved = saved_as(join->state, join->ssid);
		if (!saved || !saved->id) {
			(void)snprintf(err, err_size,
			    "`%s` was saved and netcfgd does not report it", join->name);
			return JOIN_FAILED;
		}
		(void)snprintf(join->id, sizeof(join->id), "%s", saved->id);
	}
	path = nmc_connections_path_of((nmc_connections_t *)join->state->connections,
	    NMC_PROFILE_NETWORK, join->id);
	if (!path) {
		(void)snprintf(err, err_size, "netcfgd reports no network `%s`", join->id);
		return JOIN_FAILED;
	}
	(void)snprintf(profile, profile_size, "%s", path);
	if (waiting && now_seconds() - waiting->since >= PROMPT_SECONDS) {
		answer(connection, waiting, profile, err);
		dbus_connection_flush(connection);
	}
	if (ncfg_client_wifi_connect(client, join->device, join->id, err, err_size)) {
		return JOIN_DONE;
	}
	if (!ncfg_client_wifi_password_refused(err)) {
		return JOIN_FAILED;
	}
	if (is_new) {
		char why[NMC_ERROR_MAX] = "";

		/* Nothing is kept of a password that was mistyped: kept, the network would
		 * be one a menu shows as saved and can never join. */
		if (ncfg_client_wifi_forget(client, join->id, why, sizeof(why))) {
			join->id[0] = '\0';
		}
		nmc_window_end();
		nmc_window_begin();
	}
	return JOIN_WRONG_PASSWORD;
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
 * nothing of it may be saved yet. Its path is then a number no profile is given.
 */
static DBusMessage *question(const join_t *join, const char *agent, int again)
{
	static const char *const GROUP = "802-11-wireless-security";
	const char              *known = join->id[0]
	    ? nmc_connections_path_of((nmc_connections_t *)join->state->connections,
	          NMC_PROFILE_NETWORK, join->id)
	    : NULL;
	const char              *path = known ? known : NMC_SETTINGS_PATH "/0";
	const dbus_uint32_t      flags = AGENT_FLAGS | (again ? AGENT_FLAG_NEW : 0u);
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
	    dbus_message_iter_append_basic(&args, DBUS_TYPE_OBJECT_PATH, &path) &&
	    dbus_message_iter_append_basic(&args, DBUS_TYPE_STRING, &GROUP) &&
	    dbus_message_iter_open_container(&args, DBUS_TYPE_ARRAY, "s", &hints) &&
	    dbus_message_iter_close_container(&args, &hints) &&
	    dbus_message_iter_append_basic(&args, DBUS_TYPE_UINT32, &flags)) {
		return ask;
	}
	dbus_message_unref(ask);
	return NULL;
}

/*
 * The caller's own agent where it has one, as NetworkManager prefers, or another. Never
 * nmcli's own: it registers one for the length of its call, and without `--ask` that has
 * nobody to ask (0107).
 */
static const char *agent_for(const nmc_agents_t *agents, const char *caller)
{
	const char *other = NULL;
	size_t      at;

	for (at = 0u; agents && at < agents->count; at++) {
		if (strncmp(agents->at[at].identifier, "nmcli", 5u) == 0) {
			continue;
		}
		if (caller && strcmp(agents->at[at].bus_name, caller) == 0) {
			return agents->at[at].bus_name;
		}
		other = other ? other : agents->at[at].bus_name;
	}
	return other;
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

static void answered(DBusPendingCall *pending, void *context);

/* Puts the question for `waiting` to `agent`. 0 with `err`, and nothing pending. */
static int ask(DBusConnection *connection, waiting_t *waiting, const char *agent, int again,
    char *err, size_t err_size)
{
	DBusMessage *asked = question(&waiting->join, agent, again);

	waiting->pending = NULL;
	if (asked && dbus_connection_send_with_reply(connection, asked, &waiting->pending,
	        DBUS_TIMEOUT_INFINITE) && waiting->pending) {
		if (dbus_pending_call_set_notify(waiting->pending, answered, connection, NULL)) {
			dbus_message_unref(asked);
			waiting->until = now_seconds() + TYPING_SECONDS;
			return 1;
		}
		dbus_pending_call_cancel(waiting->pending);
		dbus_pending_call_unref(waiting->pending);
		waiting->pending = NULL;
	}
	if (asked) {
		dbus_message_unref(asked);
	}
	(void)snprintf(err, err_size, "the desktop could not be asked for a password");
	return 0;
}

static void answered(DBusPendingCall *pending, void *context)
{
	DBusConnection *connection = context;
	waiting_t      *waiting = NULL;
	DBusMessage    *said;
	char            err[NMC_ERROR_MAX] = "";
	char            profile[96] = "";
	char            agent[64] = "";
	outcome_t       outcome = JOIN_FAILED;
	size_t          at;

	for (at = 0u; at < WAITING_MAX; at++) {
		if (the_waiting[at].used && the_waiting[at].pending == pending) {
			waiting = &the_waiting[at];
		}
	}
	if (!waiting) {
		return;
	}
	said = dbus_pending_call_steal_reply(pending);
	dbus_pending_call_unref(waiting->pending);
	waiting->pending = NULL;
	if (!said || dbus_message_get_type(said) == DBUS_MESSAGE_TYPE_ERROR) {
		(void)snprintf(err, sizeof(err), "the secret agent did not supply a passphrase for `%s`, "
		    "so it was not joined and nothing was saved", waiting->join.name);
	} else if (!nmc_block_passphrase_in(said, waiting->join.password,
	        sizeof(waiting->join.password))) {
		(void)snprintf(err, sizeof(err), "the secret agent answered without a passphrase for `%s`",
		    waiting->join.name);
	} else {
		(void)snprintf(agent, sizeof(agent), "%s", dbus_message_get_sender(said));
		/* Outside any dispatch of ours, which is what opens one otherwise. */
		nmc_window_begin();
		outcome = finish(connection, &waiting->join, waiting, profile, sizeof(profile), err,
		    sizeof(err));
		nmc_window_end();
	}
	if (said) {
		dbus_message_unref(said);
	}
	/* Mistyped, it is asked for again, until it is right or the dialog is put away. */
	if (outcome == JOIN_WRONG_PASSWORD && ask(connection, waiting, agent, 1, err, sizeof(err))) {
		return;
	}
	answer(connection, waiting, outcome == JOIN_DONE ? profile : NULL, err);
	forget(waiting);
}

/* Keeps `call` and asks for the password `join` lacks. */
static int ask_for_password(DBusConnection *connection, DBusMessage *call, const join_t *join,
    const char *agent, int again, char *err, size_t err_size)
{
	waiting_t *waiting = NULL;
	size_t     at;

	for (at = 0u; at < WAITING_MAX && !waiting; at++) {
		waiting = the_waiting[at].used ? NULL : &the_waiting[at];
	}
	if (!waiting) {
		(void)snprintf(err, err_size, "%u passwords are being asked for already", WAITING_MAX);
		return 0;
	}
	waiting->used = 1;
	waiting->join = *join;
	waiting->call = dbus_message_ref(call);
	waiting->since = now_seconds();
	if (!ask(connection, waiting, agent, again, err, err_size)) {
		forget(waiting);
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
			answer(connection, waiting, NULL,
			    "nobody gave a password within three minutes, so nothing was joined");
			forget(waiting);
		} else if (waiting->used && waiting->call &&
		    now_seconds() - waiting->since >= ANSWER_SECONDS) {
			answer(connection, waiting, "/", "");
		}
	}
}

/* Joins, or asks for the password it takes, whose own agent `call`'s sender may be. */
static int join_or_ask(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    join_t *join, int lacks_password, char *err, size_t err_size)
{
	const char *agent = agent_for(join->state->agents, dbus_message_get_sender(call));
	char        profile[96] = "";

	if (lacks_password && agent) {
		return ask_for_password(connection, call, join, agent, 0, err, err_size);
	}
	if (lacks_password && !join->id[0]) {
		(void)snprintf(err, err_size,
		    "`%s` needs a password, and none was given: there is no desktop here to ask for "
		    "one", join->name);
		return 0;
	}
	/* One that is saved goes on with nobody to ask: netcfgd's own sentence names the
	 * secret that is missing and the command that stores it. */
	switch (finish(connection, join, NULL, profile, sizeof(profile), err, err_size)) {
	case JOIN_DONE:
		return fill(reply, join, profile);
	case JOIN_WRONG_PASSWORD:
		if (agent && join->kind == NMC_JOIN_PASSWORD) {
			return ask_for_password(connection, call, join, agent, 1, err, err_size);
		}
		return 0;
	default:
		return 0;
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
		(void)snprintf(join->credential, sizeof(join->credential), "%s",
		    saved->credential ? saved->credential : "");
	}
	(void)snprintf(join->name, sizeof(join->name), "%s",
	    heard && heard->name[0] ? heard->name : asked->id[0] ? asked->id : join->ssid);
	return 1;
}

static int lacks_credential(nmc_state_t *state, const char *id)
{
	char name[96];

	nmc_agents_credential_wanted(state, id, name, sizeof(name));
	return name[0] != '\0';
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
	char              unused[NMC_ERROR_MAX];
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
	join.may_configure = nmc_permitted(connection, call, state, NMC_TIER_ROOT, unused,
	    sizeof(unused));
	if (with_result && !is_kept(call)) {
		(void)snprintf(err, err_size, "netcfgd keeps its networks in files, so it joins none that is "
		    "to be forgotten again: this asked for one that is not kept on disk");
		return 0;
	}
	nmc_block_asked(call, &asked);
	if (nmc_block_joins(call, err, err_size) &&
	    understood(call, state, &asked, &join, err, err_size)) {
		if (join.id[0]) {
			/* Saved already: joined as it is, or with the password it was
			 * waiting for. */
			join.lacks = lacks_credential(state, join.id);
			done = join_or_ask(connection, call, reply, &join,
			    join.lacks && !join.password[0], err, err_size);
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
				join.kind = NMC_JOIN_ENTERPRISE;
				done = join_or_ask(connection, call, reply, &join, 0, err, err_size);
			}
		} else {
			done = join_or_ask(connection, call, reply, &join,
			    join.kind == NMC_JOIN_PASSWORD && !join.password[0], err, err_size);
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

int nmc_join_saved(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    nmc_state_t *state, const nmc_device_slot_t *device, const char *id, char *err, size_t err_size)
{
	const ncfg_saved_networks_t *saved = nmc_state_saved(state);
	join_t                       join;
	char                         unused[NMC_ERROR_MAX];
	size_t                       at;
	int                          done;

	memset(&join, 0, sizeof(join));
	join.state = state;
	join.activation = 1;
	join.device_number = device->number;
	join.kind = NMC_JOIN_OPEN;
	(void)snprintf(join.device, sizeof(join.device), "%s", device->name);
	(void)snprintf(join.id, sizeof(join.id), "%s", id);
	(void)snprintf(join.name, sizeof(join.name), "%s", id);
	for (at = 0u; saved && at < saved->count; at++) {
		const ncfg_saved_network_t *one = &saved->items[at];

		if (one->id && strcmp(one->id, id) == 0) {
			(void)snprintf(join.ssid, sizeof(join.ssid), "%s", one->ssid ? one->ssid : "");
			(void)snprintf(join.credential, sizeof(join.credential), "%s",
			    one->credential ? one->credential : "");
			if (one->security && strcmp(one->security, "psk") == 0) {
				join.kind = NMC_JOIN_PASSWORD;
			}
		}
	}
	join.may_configure = nmc_permitted(connection, call, state, NMC_TIER_ROOT, unused,
	    sizeof(unused));
	join.lacks = lacks_credential(state, id);
	done = join_or_ask(connection, call, reply, &join, join.lacks, err, err_size);
	explicit_bzero(&join, sizeof(join));
	return done;
}
