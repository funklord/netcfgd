/*
 * manager.c -- `org.freedesktop.NetworkManager` at the manager path.
 *
 * Twenty-four properties, every one declared even where this build's answer is
 * an empty list. **That is the point rather than a shortcut.** A client reads
 * the introspection document to decide what to ask, and libnm asks for most of
 * these at startup: a property declared and answering "nothing" is a shim
 * being honest, while one absent from the document is a shim libnm treats as
 * not being NetworkManager at all.
 *
 * WHERE THE ANSWERS COME FROM
 *   Three kinds. A constant, because NM's value is one and the shim's is the
 *   same -- `Capabilities` is empty for a thing with no NM plugins.
 *   A deliberate lie, which is `Version`: clients gate on it, design section
 *   9.3 says so, and `org.netcfgd.Compat` is where the truth is told.
 *   And netcfgd's own answer, through the client.
 *
 *   A property of the third kind whose answer needs a daemon that is not there
 *   returns NM's word for "unknown" rather than a D-Bus error. An error would
 *   put a dialog on a desktop for a daemon that is restarting.
 */
#include "nmc/manager.h"
#include "nmc/agent.h"
#include "nmc/join.h"
#include "nmc/store.h"
#include "nmc/active.h"
#include "nmc/device.h"
/* `ActivateConnection` resolves a connection path to a profile and authorizes
 * its caller before acting. */
#include "nmc/settings.h"
#include "nmc/authorize.h"

#include <stdio.h>
#include <string.h>

/* The version of NetworkManager being impersonated. `manager.rs`'s constant. */
#define NMC_CLAIMED_VERSION "1.44.0"

/* NM's own enumerations, by the numbers libnm reads. `enums.rs`. */
#define NM_STATE_UNKNOWN           0u
#define NM_STATE_DISCONNECTED      20u
#define NM_STATE_CONNECTED_GLOBAL  70u
#define NM_CONNECTIVITY_UNKNOWN    0u
#define NM_CONNECTIVITY_PORTAL     2u
#define NM_CONNECTIVITY_FULL       4u

/* ------------------------------------------------------------- appenders */

static int say_string(DBusMessageIter *into, const char *text)
{
	return dbus_message_iter_append_basic(into, DBUS_TYPE_STRING, &text) ? 1 : 0;
}

static int say_path(DBusMessageIter *into, const char *path)
{
	return dbus_message_iter_append_basic(into, DBUS_TYPE_OBJECT_PATH, &path) ? 1 : 0;
}

static int put_device_path(DBusMessageIter *into, const char *path)
{
	return dbus_message_iter_append_basic(into, DBUS_TYPE_OBJECT_PATH, &path) ? 1 : 0;
}

static int say_u32(DBusMessageIter *into, dbus_uint32_t value)
{
	return dbus_message_iter_append_basic(into, DBUS_TYPE_UINT32, &value) ? 1 : 0;
}

static int say_bool(DBusMessageIter *into, int yes)
{
	dbus_bool_t value = yes ? TRUE : FALSE;

	return dbus_message_iter_append_basic(into, DBUS_TYPE_BOOLEAN, &value) ? 1 : 0;
}

/* An array of `signature` with nothing in it, which several of these are. */
static int say_empty(DBusMessageIter *into, const char *signature)
{
	DBusMessageIter array;

	if (!dbus_message_iter_open_container(into, DBUS_TYPE_ARRAY, signature, &array)) {
		return 0;
	}
	return dbus_message_iter_close_container(into, &array) ? 1 : 0;
}

/* ------------------------------------------------- what netcfgd answers */

/*
 * The connectivity rung, or no answer.
 *
 * Returns 1 having filled `rung`, or 0 where netcfgd could not be asked --
 * which the two callers turn into NM's `UNKNOWN` rather than into an error.
 */
static int rung_now(nmc_state_t *state, ncfg_rung_t *rung, int *portal)
{
	ncfg_client_t      *client = nmc_state_client(state);
	ncfg_connectivity_t answer;
	char                err[256] = "";

	if (!client) {
		return 0;
	}
	memset(&answer, 0, sizeof(answer));
	if (!ncfg_client_connectivity(client, &answer, err, sizeof(err))) {
		return 0;
	}
	*rung = answer.rung;
	if (portal) {
		*portal = answer.portal_url && answer.portal_url[0];
	}
	/* The strings in it are the library's to free and this wants none of
	 * them, so it is freed immediately rather than at the end of a scope
	 * that might grow a return in the middle. */
	ncfg_connectivity_free(&answer);
	return 1;
}

dbus_uint32_t nmc_manager_state_now(nmc_state_t *state)
{
	ncfg_rung_t rung = ncfg_rung_offline;

	if (!rung_now(state, &rung, NULL)) {
		/* A netcfgd that cannot be reached is NM's UNKNOWN. A confident
		 * DISCONNECTED would put a permanent warning on a desktop whose
		 * network is fine and whose daemon is restarting. */
		return NM_STATE_UNKNOWN;
	}
	/*
	 * `CONNECTED_GLOBAL` rather than `_SITE` once routed: netcfgd tells the
	 * two apart only where a probe is configured, and claiming the lesser
	 * one would put a warning triangle on every working desktop --
	 * `manager.rs` argues this at length and the argument is unchanged.
	 */
	return rung >= ncfg_rung_routed ? NM_STATE_CONNECTED_GLOBAL : NM_STATE_DISCONNECTED;
}

static int say_state(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	(void)err;
	(void)err_size;
	return say_u32(into, nmc_manager_state_now(object));
}

static int say_connectivity(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	ncfg_rung_t rung = ncfg_rung_offline;
	int         portal = 0;

	(void)err;
	(void)err_size;
	if (!rung_now(object, &rung, &portal)) {
		return say_u32(into, NM_CONNECTIVITY_UNKNOWN);
	}
	/* **A captive portal netcfgd found** (project.md 10.1029) is NM's own
	 * `PORTAL`, which a desktop's applet turns into its sign-in prompt: the
	 * concept is netcfgd's, so this is the shim projecting it, not NM's
	 * model pressing in (constraint 6). */
	if (portal) {
		return say_u32(into, NM_CONNECTIVITY_PORTAL);
	}
	/* `FULL` only for a rung a probe confirmed. Everything below it is
	 * UNKNOWN and not `LIMITED`: netcfgd has not measured limited. */
	return say_u32(into, rung == ncfg_rung_online ? NM_CONNECTIVITY_FULL
	                                              : NM_CONNECTIVITY_UNKNOWN);
}

/* ------------------------------------------------------- the constants */

static int say_version(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	(void)object;
	(void)err;
	(void)err_size;
	/* The lie, said once, where clients gate on it. The truth is
	 * `org.netcfgd.Compat.ClaimedNetworkManagerVersion`. */
	return say_string(into, NMC_CLAIMED_VERSION);
}

/*
 * The same version packed as libnm reads it.
 *
 * `(major << 16) | (minor << 8) | micro`, then a 1 -- `manager.rs`'s
 * `version_info`, whose own test asserts the packing matches the string. Two
 * places saying one version is how they disagree, so this derives from the
 * same macro rather than carrying 0x012c00 as a literal.
 */
static int say_version_info(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	DBusMessageIter array;
	dbus_uint32_t   packed[2];
	unsigned        major = 0;
	unsigned        minor = 0;
	unsigned        micro = 0;

	(void)object;
	(void)err;
	(void)err_size;
	if (sscanf(NMC_CLAIMED_VERSION, "%u.%u.%u", &major, &minor, &micro) != 3) {
		return 0;
	}
	packed[0] = (dbus_uint32_t)((major << 16) | (minor << 8) | micro);
	packed[1] = 1u;
	if (!dbus_message_iter_open_container(into, DBUS_TYPE_ARRAY, "u", &array)) {
		return 0;
	}
	(void)dbus_message_iter_append_basic(&array, DBUS_TYPE_UINT32, &packed[0]);
	(void)dbus_message_iter_append_basic(&array, DBUS_TYPE_UINT32, &packed[1]);
	return dbus_message_iter_close_container(into, &array) ? 1 : 0;
}

#define NMC_CONST_U32(name, value)                                                            \
	static int name(DBusMessageIter *into, void *object, char *err, size_t err_size)      \
	{                                                                                     \
		(void)object;                                                                 \
		(void)err;                                                                    \
		(void)err_size;                                                               \
		return say_u32(into, (value));                                                \
	}

#define NMC_CONST_BOOL(name, value)                                                           \
	static int name(DBusMessageIter *into, void *object, char *err, size_t err_size)      \
	{                                                                                     \
		(void)object;                                                                 \
		(void)err;                                                                    \
		(void)err_size;                                                               \
		return say_bool(into, (value));                                               \
	}

#define NMC_CONST_EMPTY(name, signature)                                                      \
	static int name(DBusMessageIter *into, void *object, char *err, size_t err_size)      \
	{                                                                                     \
		(void)object;                                                                 \
		(void)err;                                                                    \
		(void)err_size;                                                               \
		return say_empty(into, (signature));                                          \
	}

/* What a software centre asks before a large download (10.1185). */
static int say_metered(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	(void)err;
	(void)err_size;
	return say_u32(into, nmc_metered(nmc_state_links(object), nmc_state_saved(object), NULL));
}

/* No NM plugins, so no capabilities. An empty list is exact. */
NMC_CONST_EMPTY(say_capabilities, "u")
/* netcfgd's commit-confirm is not reachable through this interface. Empty is
 * the truthful answer to "which checkpoints exist here"; an error is not. */
NMC_CONST_EMPTY(say_checkpoints, "o")
/*
 * The active connections: one per device that holds an address.
 *
 * The same list as `Devices` filtered, rather than a store of its own -- a
 * device carrying traffic IS an active connection here, and keeping a second
 * list would be a second thing able to disagree with the first.
 */
static int say_active_connections(DBusMessageIter *into, void *object, char *err,
    size_t err_size)
{
	nmc_state_t    *state = object;
	nmc_store_t    *store = state ? (nmc_store_t *)state->store : NULL;
	DBusMessageIter array;
	const char     *names[256];
	size_t          count = 0u;
	size_t          at;

	(void)err;
	(void)err_size;
	if (!dbus_message_iter_open_container(into, DBUS_TYPE_ARRAY, "o", &array)) {
		return 0;
	}
	if (store) {
		count = nmc_store_enumerate_for_bus(names, sizeof(names) / sizeof(names[0]),
		    store);
	}
	for (at = 0u; at < count; at++) {
		char               path[96];
		nmc_device_slot_t *slot = nmc_store_resolve(store, names[at]);

		if (!slot) {
			continue;
		}
		/*
		 * **One question, one answer.** This had its own test -- "has any
		 * address" -- which is true of every link with IPv6 the moment it
		 * comes up, so a link with nothing but an `fe80::` was listed here
		 * while the device beside it said `DISCONNECTED`, and a tunnel was
		 * listed with no profile to name. `nmc_active_exists` is what the
		 * device's own property and the subtree's resolve ask too.
		 */
		if (!nmc_active_exists(slot)) {
			continue;
		}
		(void)snprintf(path, sizeof(path),
		    "/org/freedesktop/NetworkManager/ActiveConnection/%s", names[at]);
		if (!put_device_path(&array, path)) {
			break;
		}
	}
	return dbus_message_iter_close_container(into, &array) ? 1 : 0;
}

/*
 * Every device netcfgd reports, as object paths.
 *
 * `Devices` and `AllDevices` answer the same list, and `GetDevices` and
 * `GetAllDevices` answer it through the same function -- because a client that
 * asks two ways and is told different things has caught the shim lying. NM
 * distinguishes the two by realness, and every device netcfgd reports is real
 * enough to configure, which is the distinction that matters here.
 */
static int say_device_paths(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	nmc_state_t    *state = object;
	nmc_store_t    *store = state ? (nmc_store_t *)state->store : NULL;
	DBusMessageIter array;
	const char     *names[256];
	size_t          count = 0u;
	size_t          at;

	(void)err;
	(void)err_size;
	if (!dbus_message_iter_open_container(into, DBUS_TYPE_ARRAY, "o", &array)) {
		return 0;
	}
	if (store) {
		count = nmc_store_enumerate_for_bus(names, sizeof(names) / sizeof(names[0]),
		    store);
	}
	for (at = 0u; at < count; at++) {
		char path[96];

		(void)snprintf(path, sizeof(path),
		    "/org/freedesktop/NetworkManager/Devices/%s", names[at]);
		if (!put_device_path(&array, path)) {
			break;
		}
	}
	return dbus_message_iter_close_container(into, &array) ? 1 : 0;
}
/*
 * netcfgd has DNS policy and it is nothing like NM's global configuration
 * blob. Empty says "nothing set here", which is true of THIS INTERFACE;
 * writing netcfgd's policy into NM's shape is the foreign model leaking
 * inward that design section 9.2 forbids.
 */
NMC_CONST_EMPTY(say_global_dns, "{sv}")
NMC_CONST_BOOL(say_startup, 0)
NMC_CONST_BOOL(say_networking_enabled, 1)

/* NM's `NMRadioFlags`: which kinds of radio this machine has. */
#define NM_RADIO_FLAG_WLAN 0x1u
#define NM_RADIO_FLAG_WWAN 0x2u

static int say_radio_flags(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	const ncfg_links_t *links = nmc_state_links(object);
	dbus_uint32_t       flags = 0u;
	size_t              at;

	(void)err;
	(void)err_size;
	for (at = 0u; links && at < links->count; at++) {
		if (links->items[at].wireless) {
			flags |= NM_RADIO_FLAG_WLAN;
		}
		if (links->items[at].category && strcmp(links->items[at].category, "modem") == 0) {
			flags |= NM_RADIO_FLAG_WWAN;
		}
	}
	return say_u32(into, flags);
}

/*
 * The two switches of a desktop's Wi-Fi menu (10.1198). Both said yes whatever
 * the radios were, so a menu showed Wi-Fi on in flight mode, and setting the
 * first was refused as read-only.
 */
static int say_wireless_enabled(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	(void)err;
	(void)err_size;
	return say_bool(into, !nmc_wifi_off(nmc_state_links(object), NCFG_RADIO_OFF_SOFT));
}

static int say_wireless_hw_enabled(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	(void)err;
	(void)err_size;
	return say_bool(into, !nmc_wifi_off(nmc_state_links(object), NCFG_RADIO_OFF_HARD));
}

/* Turned by whoever holds `laptop`, as `ncfg wifi on` is. */
static int set_wireless_enabled(DBusConnection *connection, DBusMessage *call, DBusMessageIter *from,
    void *object, char *err, size_t err_size)
{
	nmc_state_t   *state = object;
	ncfg_client_t *client;
	dbus_bool_t    on = FALSE;

	if (dbus_message_iter_get_arg_type(from) != DBUS_TYPE_BOOLEAN) {
		snprintf(err, err_size, "WirelessEnabled is true or false");
		return 0;
	}
	dbus_message_iter_get_basic(from, &on);
	if (!nmc_permitted(connection, call, state, NMC_TIER_LAPTOP, err, err_size)) {
		return 0;
	}
	client = nmc_state_client(state);
	if (!client) {
		snprintf(err, err_size, "netcfgd is not answering");
		return 0;
	}
	return ncfg_client_wifi_switch(client, on ? 1 : 0, err, err_size) ? 1 : 0;
}
NMC_CONST_BOOL(say_wwan_enabled, 0)
NMC_CONST_BOOL(say_wwan_hw_enabled, 0)
/* netcfgd probes when a document asks it to; it has no NM-style global check
 * to offer or to toggle, so both are false and the URI is empty. */
NMC_CONST_BOOL(say_check_available, 0)
NMC_CONST_BOOL(say_check_enabled, 0)

static int say_check_uri(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	(void)object;
	(void)err;
	(void)err_size;
	return say_string(into, "");
}

static int say_no_path(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	(void)object;
	(void)err;
	(void)err_size;
	/* NM's "no object" is the root path and not an empty string, which is
	 * not a valid object path and would make libnm reject the reply. */
	return say_path(into, "/");
}

/*
 * The activation the machine reaches the internet by (10.1199), which a desktop
 * draws its icon from: with none named, one that is online is drawn as off.
 * NULL where there is no way out, or it is by a link with no profile to name.
 */
static const nmc_device_slot_t *primary_slot(nmc_state_t *state)
{
	nmc_store_t       *store = state ? (nmc_store_t *)state->store : NULL;
	const ncfg_link_t *out = state ? nmc_way_out(nmc_state_links(state)) : NULL;
	const char        *names[256];
	size_t             count;
	size_t             at;

	if (!store || !out || !out->name) {
		return NULL;
	}
	count = nmc_store_enumerate_for_bus(names, sizeof(names) / sizeof(names[0]), store);
	for (at = 0u; at < count; at++) {
		const nmc_device_slot_t *slot = nmc_store_resolve(store, names[at]);

		if (slot && slot->name && strcmp(slot->name, out->name) == 0) {
			return nmc_active_exists(slot) ? slot : NULL;
		}
	}
	return NULL;
}

static int say_primary(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	const nmc_device_slot_t *slot = primary_slot(object);
	char                     path[96];

	(void)err;
	(void)err_size;
	if (!slot) {
		return say_path(into, "/");
	}
	(void)snprintf(path, sizeof(path), "/org/freedesktop/NetworkManager/ActiveConnection/%u",
	    slot->number);
	return say_path(into, path);
}

static int say_primary_type(DBusMessageIter *into, void *object, char *err, size_t err_size)
{
	const nmc_device_slot_t *slot = primary_slot(object);

	(void)err;
	(void)err_size;
	return say_string(into, slot ? nmc_active_type_of(slot) : "");
}

/* ----------------------------------------------------------- the methods */

static int get_devices(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    void *object, char *err, size_t err_size)
{
	DBusMessageIter out;

	(void)connection;
	(void)call;
	dbus_message_iter_init_append(reply, &out);
	/* The method and the property answer from one function, because a client
	 * that asks both and is told different things has caught the shim
	 * lying. */
	return say_device_paths(&out, object, err, err_size);
}

/*
 * `GetDeviceByIpIface`: the name a person types, to the path a client holds.
 *
 * **Through the store, which is the only thing that knows the numbers.** A path
 * computed from a position in the device list would be a second numbering, and
 * the store's whole contract is that a number is never reused -- so a client
 * holding `/Devices/1` keeps holding it. `nmc_store_path_for` is the lookup
 * `say_device_paths` already builds its answer from.
 *
 * It was missing, and it is not a small omission: `tests/live/nm.sh` resolves
 * every device it then reads properties off this way, so fourteen checks about
 * bridges, vlans and tunnels were failing on an empty path rather than on
 * anything those devices said.
 */
static int get_device_by_name(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    void *object, char *err, size_t err_size)
{
	nmc_state_t *state = object;
	nmc_store_t *store = state ? (nmc_store_t *)state->store : NULL;
	const char  *name = NULL;
	const char  *path;

	(void)connection;
	if (!dbus_message_get_args(call, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID)) {
		snprintf(err, err_size, "this takes one interface name");
		return 0;
	}
	/* The store is refreshed by the enumeration the device list already does,
	 * and a name netcfgd has stopped reporting has a slot that is not present
	 * -- which `nmc_store_path_for` answers NULL for, as it should: a client
	 * asking for a device that has gone wants to be told so. */
	(void)nmc_store_enumerate_for_bus(NULL, 0u, store);
	path = nmc_store_path_for(store, name);
	if (!path) {
		snprintf(err, err_size, "netcfgd reports no interface called %s",
		    name ? name : "");
		return 0;
	}
	return dbus_message_append_args(reply, DBUS_TYPE_OBJECT_PATH, &path,
	           DBUS_TYPE_INVALID)
	    ? 1
	    : 0;
}

/*
 * `state`, the method, beside `State`, the property.
 *
 * NM serves both and older clients call the lowercase method, so a shim with
 * only the property is one those clients read as a daemon that does not work.
 * One function behind both, for `get_devices`' reason.
 */
static int state_method(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    void *object, char *err, size_t err_size)
{
	DBusMessageIter out;

	(void)connection;
	(void)call;
	(void)err;
	(void)err_size;
	dbus_message_iter_init_append(reply, &out);
	return say_state(&out, object, err, err_size);
}

/*
 * What whoever asks may do (10.1199). An applet greys out what it is not told
 * `yes` of, and everything where nothing answers, as nm-applet does its "Enable
 * Wi-Fi". Never `auth`, which offers a password prompt: who holds a tier
 * is the `control` block's to say, and no password changes it.
 */
static int get_permissions(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    void *object, char *err, size_t err_size)
{
	/* `NMC_TIER_*`, or one of these. */
	enum { NOBODY = -1, ANYBODY = -2 };
	static const struct {
		const char *name;
		int         tier;
	} WHAT[] = {
		{ "enable-disable-wifi", NMC_TIER_LAPTOP },
		{ "network-control", NMC_TIER_LAPTOP },
		{ "settings.modify.own", NMC_TIER_ROOT },
		{ "settings.modify.system", NMC_TIER_ROOT },
		{ "wifi.scan", ANYBODY },
		/* What this shim has no call for, whoever asks. */
		{ "enable-disable-network", NOBODY },
		{ "enable-disable-wwan", NOBODY },
		{ "enable-disable-wimax", NOBODY },
		{ "enable-disable-statistics", NOBODY },
		{ "enable-disable-connectivity-check", NOBODY },
		{ "sleep-wake", NOBODY },
		{ "wifi.share.protected", NOBODY },
		{ "wifi.share.open", NOBODY },
		{ "settings.modify.hostname", NOBODY },
		{ "settings.modify.global-dns", NOBODY },
		{ "reload", NOBODY },
		{ "checkpoint-rollback", NOBODY }
	};
	DBusMessageIter out;
	DBusMessageIter array;
	char            why[NMC_ERROR_MAX] = "";
	int             holds[2];
	size_t          at;

	(void)err;
	(void)err_size;
	holds[NMC_TIER_LAPTOP] =
	    nmc_permitted(connection, call, object, NMC_TIER_LAPTOP, why, sizeof(why));
	holds[NMC_TIER_ROOT] = nmc_permitted(connection, call, object, NMC_TIER_ROOT, why, sizeof(why));
	dbus_message_iter_init_append(reply, &out);
	if (!dbus_message_iter_open_container(&out, DBUS_TYPE_ARRAY, "{ss}", &array)) {
		return 0;
	}
	for (at = 0u; at < sizeof(WHAT) / sizeof(WHAT[0]); at++) {
		DBusMessageIter entry;
		char            name[96];

		(void)snprintf(name, sizeof(name), "org.freedesktop.NetworkManager.%s", WHAT[at].name);
		if (!dbus_message_iter_open_container(&array, DBUS_TYPE_DICT_ENTRY, NULL, &entry) ||
		    !say_string(&entry, name) ||
		    !say_string(&entry, WHAT[at].tier == ANYBODY ||
		            (WHAT[at].tier != NOBODY && holds[WHAT[at].tier])
		        ? "yes" : "no") ||
		    !dbus_message_iter_close_container(&array, &entry)) {
			return 0;
		}
	}
	return dbus_message_iter_close_container(&out, &array) ? 1 : 0;
}

/* A desktop asks as its sign-in window closes. netcfgd goes on probing by itself,
 * so what it knows now is the answer, and a change is signalled as ever. */
static int check_connectivity(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    void *object, char *err, size_t err_size)
{
	DBusMessageIter out;

	(void)connection;
	(void)call;
	dbus_message_iter_init_append(reply, &out);
	return say_connectivity(&out, object, err, err_size);
}

/* ------------------------------------------------------------ the tables */

static const nmc_property_t PROPERTIES[] = {
	{ "Version", "s", NMC_READ, say_version, NULL },
	{ "VersionInfo", "au", NMC_READ, say_version_info, NULL },
	{ "State", "u", NMC_READ, say_state, NULL },
	{ "Connectivity", "u", NMC_READ, say_connectivity, NULL },
	{ "Devices", "ao", NMC_READ, say_device_paths, NULL },
	{ "AllDevices", "ao", NMC_READ, say_device_paths, NULL },
	{ "Checkpoints", "ao", NMC_READ, say_checkpoints, NULL },
	{ "ActiveConnections", "ao", NMC_READ, say_active_connections, NULL },
	{ "PrimaryConnection", "o", NMC_READ, say_primary, NULL },
	{ "PrimaryConnectionType", "s", NMC_READ, say_primary_type, NULL },
	{ "ActivatingConnection", "o", NMC_READ, say_no_path, NULL },
	{ "Startup", "b", NMC_READ, say_startup, NULL },
	{ "NetworkingEnabled", "b", NMC_READ, say_networking_enabled, NULL },
	{ "WirelessEnabled", "b", NMC_READWRITE, say_wireless_enabled, set_wireless_enabled },
	{ "WirelessHardwareEnabled", "b", NMC_READ, say_wireless_hw_enabled, NULL },
	{ "WwanEnabled", "b", NMC_READ, say_wwan_enabled, NULL },
	{ "WwanHardwareEnabled", "b", NMC_READ, say_wwan_hw_enabled, NULL },
	{ "ConnectivityCheckAvailable", "b", NMC_READ, say_check_available, NULL },
	{ "ConnectivityCheckEnabled", "b", NMC_READ, say_check_enabled, NULL },
	{ "ConnectivityCheckUri", "s", NMC_READ, say_check_uri, NULL },
	{ "Metered", "u", NMC_READ, say_metered, NULL },
	{ "Capabilities", "au", NMC_READ, say_capabilities, NULL },
	{ "RadioFlags", "u", NMC_READ, say_radio_flags, NULL },
	{ "GlobalDnsConfiguration", "a{sv}", NMC_READ, say_global_dns, NULL }
};

/*
 * The tail of an object path, which is what both stores resolve by.
 *
 * NM's paths end in a number this process assigned, so a path from another
 * implementation -- or one a client invented -- resolves to nothing and is
 * refused by name rather than matched loosely.
 */
static const char *path_tail(const char *path)
{
	const char *slash;

	if (!path || path[0] == '\0') {
		return NULL;
	}
	slash = strrchr(path, '/');
	return (slash && slash[1] != '\0') ? slash + 1 : NULL;
}

/*
 * `ActivateConnection`, ported from `manager.rs`.
 *
 * **Authorized first, then acted on, and the order is the whole of it.** This
 * is the first write this shim carries out, behind a gate that was written,
 * tested and deciding with nothing behind it -- `settings.c` says why that
 * order matters: an unauthorized caller gets the answer that will still be
 * right once writing works, and doing it the other way round means the
 * authorization arrives untested on the day the write does, "which is exactly
 * how 0264's unauthorized method came to exist". netcfgd authorizes its socket
 * PEER, which is this adapter, so asking netcfgd would answer for the more
 * privileged of the two; `nmc_permitted` asks the BUS who called.
 *
 * **For a `network` block this is `ncfg wifi connect` reached over D-Bus**,
 * with 0013's boundary intact: it joins what the configuration already
 * describes and cannot create anything. The join goes through netcfgd's own
 * verb rather than a path of the shim's own, which keeps that boundary in one
 * place and is what `nm.sh` checks by watching for `ADD_NETWORK` beside
 * `SELECT_NETWORK` in the supplicant's log.
 *
 * **An `interface` block is not activated.** netcfgd brings interfaces up
 * because the configuration says to, so one already up is the state being
 * asked for and answers success; one that is down gets the reason, which beats
 * failing at something already true or pretending to have acted.
 *
 * **`specific_object` is accepted and ignored**, as in the Rust: netcfgd's
 * socket has no argument for preferring one access point, `ncfg wifi connect`
 * names a `network` block and lets the supplicant choose the BSS, and pinning
 * one is a `bssid` in the configuration where it belongs. Taking the argument
 * and saying so keeps a client's call valid.
 *
 * **Not ported: the secret-agent question** `manager.rs` asks before
 * connecting. Without it a network whose passphrase refers to a file that is
 * not there fails in netcfgd rather than being asked about first, which is a
 * worse message and not a worse outcome.
 */
static int activate_connection(DBusConnection *connection, DBusMessage *call,
    DBusMessage *reply, void *object, char *err, size_t err_size)
{
	nmc_state_t                 *state = object;
	nmc_store_t                 *store = state ? (nmc_store_t *)state->store : NULL;
	nmc_connections_t           *profiles =
	    state ? (nmc_connections_t *)state->connections : NULL;
	const char                  *profile_path = NULL;
	const char                  *device_path = NULL;
	const char                  *specific = NULL;
	nmc_connection_slot_t       *profile;
	nmc_device_slot_t           *device;
	char                         why[NMC_ERROR_MAX] = "";
	char                         path[96];
	const char                  *answer = path;
	ncfg_client_t               *client;

	if (!dbus_message_get_args(call, NULL, DBUS_TYPE_OBJECT_PATH, &profile_path,
	        DBUS_TYPE_OBJECT_PATH, &device_path, DBUS_TYPE_OBJECT_PATH, &specific,
	        DBUS_TYPE_INVALID)) {
		snprintf(err, err_size, "this takes a connection, a device and a specific object");
		return 0;
	}
	(void)specific;
	if (!state || !store || !profiles) {
		snprintf(err, err_size, "no state to activate against");
		return 0;
	}
	/* Before anything is resolved, so an unauthorized caller learns nothing
	 * about which paths exist. */
	if (!nmc_permitted(connection, call, state, NMC_TIER_LAPTOP, err, err_size)) {
		return 0;
	}
	/* Refreshed before resolving, for `get_device_by_name`'s reason: a path
	 * whose slot netcfgd has stopped reporting is refused rather than
	 * answered from a stale list. */
	(void)nmc_connections_refresh(profiles);
	(void)nmc_store_enumerate_for_bus(NULL, 0u, store);
	profile = nmc_connections_resolve_for_bus(path_tail(profile_path), profiles);
	if (!profile) {
		snprintf(err, err_size, "%s is not a netcfgd profile",
		    profile_path ? profile_path : "");
		return 0;
	}
	device = nmc_store_resolve(store, path_tail(device_path));
	if (!device) {
		snprintf(err, err_size,
		    "%s is not a device netcfgd knows about. Activating a profile needs to be "
		    "told which interface to use",
		    device_path ? device_path : "");
		return 0;
	}
	if (profile->kind == NMC_PROFILE_INTERFACE) {
		if (!nmc_device_up_of(device)) {
			snprintf(err, err_size,
			    "netcfgd brings `%s` up from the configuration, not on request. It is "
			    "currently down, which means the configuration says so or the last "
			    "apply failed -- `ncfg plan` will say which",
			    profile->id ? profile->id : "");
			return 0;
		}
	} else {
		char wanted[96] = "";

		client = nmc_state_client(state);
		if (!client) {
			snprintf(err, err_size, "netcfgd is not answering");
			return 0;
		}
		/*
		 * **A credential netcfgd does not hold is one an agent can be asked
		 * for**, which is design section 9.3's whole point and 0031's bridge:
		 * the value goes to the secret provider and the configuration keeps
		 * its `@secret:` reference. Asked before the join rather than after
		 * it fails, because netcfgd's refusal is the end of the attempt --
		 * there is no retry to hang the prompt off.
		 *
		 * **Nobody to ask is not a failure.** On a machine with no desktop
		 * the activation goes ahead and fails on netcfgd's own terms, which
		 * says `secret `X` was not found` and names the command that stores
		 * one -- a shim that invented a complaint about missing agents would
		 * send an operator looking for a desktop problem.
		 */
		nmc_agents_credential_wanted(state, profile->id, wanted, sizeof(wanted));
		if (wanted[0] != '\0' &&
		    nmc_agents_supply((nmc_agents_t *)state->agents, connection, state,
		        dbus_message_get_sender(call), profile, wanted,
		        nmc_permitted(connection, call, state, NMC_TIER_ROOT, why, sizeof(why)), why,
		        sizeof(why)) < 0) {
			/* An agent was asked and refused, which is a person pressing
			 * cancel. Its sentence is the useful one and the activation is
			 * not attempted: a half-written credential for a network nobody
			 * joined is worse than no credential. */
			snprintf(err, err_size, "%s", why);
			return 0;
		}
		if (!ncfg_client_wifi_connect(client, device->name, profile->id, err, err_size)) {
			return 0;
		}
	}
	/*
	 * The activation this produced, by the device's own number, which is what
	 * `device.c` answers for `ActiveConnection` and what the manager lists.
	 * netcfgd applies asynchronously, so the object may not exist for another
	 * moment; the path a client is handed is the one that will appear.
	 */
	(void)snprintf(path, sizeof(path), "/org/freedesktop/NetworkManager/ActiveConnection/%u",
	    device->number);
	if (!dbus_message_append_args(reply, DBUS_TYPE_OBJECT_PATH, &answer, DBUS_TYPE_INVALID)) {
		snprintf(err, err_size, "could not answer with the activation path");
		return 0;
	}
	return 1;
}

/*
 * `DeactivateConnection`, ported from `manager.rs`.
 *
 * **A write, so authorized the same way and in the same order** as
 * `ActivateConnection` above: the bus is asked who called, before any path is
 * resolved.
 *
 * **A network activation is taken down through netcfgd's own disconnect.** An
 * `interface` one is refused, and the refusal is the useful part rather than a
 * limitation: netcfgd brings an interface up because the configuration says
 * it should, so a request to take it down is one the next reconcile would
 * undo. Saying that, and naming the edit that would really do it, beats
 * appearing to act for a second and a half.
 *
 * `nmc_active_profile_of` decides which, and is promoted from `active.c`
 * rather than reimplemented here: the nuance that an `interface` block counts
 * only where it is actually served as a profile is what a second copy would
 * lose, and a radio that has joined nothing has no profile at all.
 */
static int deactivate_connection(DBusConnection *connection, DBusMessage *call,
    DBusMessage *reply, void *object, char *err, size_t err_size)
{
	nmc_state_t        *state = object;
	nmc_store_t        *store = state ? (nmc_store_t *)state->store : NULL;
	const char         *active_path = NULL;
	nmc_device_slot_t  *device;
	nmc_profile_kind_t  kind = NMC_PROFILE_INTERFACE;
	char                id[256] = "";
	ncfg_client_t      *client;

	(void)reply;
	if (!dbus_message_get_args(call, NULL, DBUS_TYPE_OBJECT_PATH, &active_path,
	        DBUS_TYPE_INVALID)) {
		snprintf(err, err_size, "this takes one active connection");
		return 0;
	}
	if (!state || !store) {
		snprintf(err, err_size, "no state to deactivate against");
		return 0;
	}
	if (!nmc_permitted(connection, call, state, NMC_TIER_LAPTOP, err, err_size)) {
		return 0;
	}
	(void)nmc_store_enumerate_for_bus(NULL, 0u, store);
	device = nmc_store_resolve(store, path_tail(active_path));
	/*
	 * **`nmc_active_exists` as well as a resolving path**, because the active
	 * subtree's own resolve asks both: a device netcfgd knows about with no
	 * activation on it has no object at this path, and a client deactivating
	 * one wants to be told that rather than have netcfgd disconnect a radio
	 * that had joined nothing.
	 */
	if (!device || !nmc_active_exists(device)) {
		snprintf(err, err_size, "%s is not an active connection",
		    active_path ? active_path : "");
		return 0;
	}
	if (!nmc_active_profile_of(device, &kind, id, sizeof(id))) {
		snprintf(err, err_size,
		    "netcfgd reports no profile for what is active on %s, so there is nothing "
		    "named to take down",
		    device->name ? device->name : "");
		return 0;
	}
	if (kind == NMC_PROFILE_INTERFACE) {
		snprintf(err, err_size,
		    "`%s` is up because /etc/netcfgd says it should be. Taking it down means "
		    "changing that -- `enabled = false` on the interface, then `ncfg apply` -- "
		    "rather than a request that the next reconcile would undo",
		    device->name ? device->name : id);
		return 0;
	}
	client = nmc_state_client(state);
	if (!client) {
		snprintf(err, err_size, "netcfgd is not answering");
		return 0;
	}
	return ncfg_client_wifi_disconnect(client, device->name, err, err_size) ? 1 : 0;
}

static const nmc_method_t METHODS[] = {
	{ "GetDevices", "", "ao", get_devices },
	{ "GetAllDevices", "", "ao", get_devices },
	{ "GetDeviceByIpIface", "s", "o", get_device_by_name },
	{ "ActivateConnection", "ooo", "o", activate_connection },
	{ "AddAndActivateConnection", "a{sa{sv}}oo", "oo", nmc_join_new },
	{ "AddAndActivateConnection2", "a{sa{sv}}ooa{sv}", "ooa{sv}", nmc_join_new2 },
	{ "DeactivateConnection", "o", "", deactivate_connection },
	{ "GetPermissions", "", "a{ss}", get_permissions },
	{ "CheckConnectivity", "", "u", check_connectivity },
	/* Lowercase, which is NM's spelling for this one and not a slip. */
	{ "state", "", "u", state_method }
};

/*
 * NM's own signals on this interface.
 *
 * Declared and not yet emitted, which is the honest half: a client reads the
 * introspection document to decide whether to subscribe, so a signal nobody
 * declared is a signal nobody waits for. `PropertiesChanged` IS emitted and is
 * not declared here -- it belongs to `org.freedesktop.DBus.Properties`, which
 * `bus.c` publishes for every object.
 */
static const nmc_signal_t SIGNALS[] = {
	/* A device appearing or going. Emitting these needs the device set
	 * diffed, which `nmc_watch_poll` does for properties and not yet for the
	 * list -- so `Devices` changing is what a client currently sees. */
	{ "DeviceAdded", "o" },
	{ "DeviceRemoved", "o" },
	/* NM's manager state, the same value `State` carries. */
	{ "StateChanged", "u" },
	/* NM emits this when its permission set changes. netcfgd's authorization
	 * is a document, so this will fire when `control` changes. */
	{ "CheckPermissions", "" }
};

const nmc_interface_t nmc_manager_interface = {
	.name = "org.freedesktop.NetworkManager",
	.properties = PROPERTIES,
	.property_count = sizeof(PROPERTIES) / sizeof(PROPERTIES[0]),
	.methods = METHODS,
	.method_count = sizeof(METHODS) / sizeof(METHODS[0]),
	.signals = SIGNALS,
	.signal_count = sizeof(SIGNALS) / sizeof(SIGNALS[0])
};
