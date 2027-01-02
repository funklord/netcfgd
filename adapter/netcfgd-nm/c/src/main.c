/*
 * main.c -- claim the name and answer.
 *
 * `main.rs`'s shape: the system bus by default, `--session` for a test, and
 * the name claimed with DO_NOT_QUEUE so that a second shim fails loudly
 * instead of waiting behind the first.
 */
#include "nmc/bus.h"
#include "nmc/compat.h"
#include "nmc/manager.h"
#include "nmc/device.h"
#include "nmc/store.h"
#include "nmc/subtypes.h"
#include "nmc/emit.h"
#include "nmc/settings.h"
#include "nmc/ipconfig.h"
#include "nmc/active.h"
#include "nmc/accesspoint.h"
#include "nmc/agent.h"
#include "nmc/join.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>

/* VERSION's, which the top `make version-check` holds this to. */
#define NETCFGD_NM_VERSION "0.99-005"

#define NMC_BUS_NAME     "org.freedesktop.NetworkManager"
#define NMC_MANAGER_PATH "/org/freedesktop/NetworkManager"
#define NMC_DEVICES_PATH "/org/freedesktop/NetworkManager/Devices"
#define NMC_IP4_PATH      "/org/freedesktop/NetworkManager/IP4Config"
#define NMC_IP6_PATH      "/org/freedesktop/NetworkManager/IP6Config"
#define NMC_ACTIVE_PATH   "/org/freedesktop/NetworkManager/ActiveConnection"
#define NMC_AP_PATH       "/org/freedesktop/NetworkManager/AccessPoint"
#define NMC_AGENT_PATH    "/org/freedesktop/NetworkManager/AgentManager"

static void asked_to_stop(int signal_number)
{
	(void)signal_number;
	nmc_bus_stop();
}

/* What the tick needs: the connection to send on, and what to look at. */
typedef struct {
	DBusConnection     *connection;
	nmc_watch_t        *watch;
	nmc_store_t        *store;
	nmc_connections_t  *connections;
	nmc_aps_t          *aps;
	const nmc_object_t *manager;
	/* Which device this tick looks at. See `beat`. */
	size_t              cursor;
} heartbeat_t;

/*
 * **One device per tick, round-robin, and that is a defect fix rather than a
 * refinement.**
 *
 * This used to sweep everything every wake. With no cache, every property is
 * socket round trips -- and as the interfaces landed, one sweep grew past ten
 * devices times thirty-one properties times three calls each. A sweep then took
 * longer than the tick, `dbus_connection_read_write_dispatch` never ran, and
 * **the shim answered nothing at all**: a `Register` call sat until its client
 * gave up, and so did every property read.
 *
 * It was latent from the day the poll was added and became visible only when
 * enough interfaces existed to cross one second. It also means the measurement
 * that said "no signals in eight seconds on a converged machine" (10.390) was
 * taken on a loop that may already have been starving, which is why the
 * detector has a direct test and not only that observation.
 *
 * So a tick looks at ONE device and moves on. A full sweep takes as many
 * seconds as there are devices, which is the right trade for change
 * notification: a client learns within N seconds instead of never.
 *
 * **The manager is looked at in every tick** (10.1199): whether the machine is
 * online, its Wi-Fi is off or the network is paid for is what a person is waiting
 * to see, and it was told after every device had had its turn -- 31 seconds on a
 * machine with nine links. Its two dozen properties share the lists this tick's
 * window has fetched already.
 *
 * The real fix is one fetch per tick shared by every getter, which is the cache
 * `emit.rs` keeps -- and it belongs with the next slice rather than inside a
 * bisect.
 */
/*
 * One object's appearance or departure, said to both audiences.
 *
 * `nmc_bus_announce` is what libnm reads to learn the object exists at all;
 * `nmc_emit_path` is NM's own signal on the owning object, which a client that
 * already has a cache watches. **Every membership change needs both** -- 10.398
 * emitted only the second, and a device that went stayed in `nmcli device` for
 * ever.
 *
 * The departed object's interfaces cannot be asked of it: by the time anybody
 * notices, the slot resolves to nothing. `interfaces` is therefore the caller's
 * to supply, and for a device that means the set it had -- which is why a
 * removal is announced with the subtree's plain list rather than with
 * `interfaces_for`, whose answer depends on facts that have gone.
 */
static void announce_object(heartbeat_t *beat_on, const char *path,
    const nmc_interface_t *const *interfaces, void *data, const char *owner,
    const char *interface, const char *member, int added)
{
	nmc_object_t object;

	object.path = path;
	object.interfaces = interfaces;
	object.data = data;
	nmc_bus_announce(beat_on->connection, &object, added);
	nmc_emit_path(beat_on->connection, owner, interface, member, path);
}

/*
 * The membership signals: what appeared and what went.
 *
 * **Every tick rather than round-robin**, because each is one windowed fetch and
 * because a device appearing is the event a client most wants promptly -- a
 * cable going in should not wait for the cursor to come round.
 *
 * NM emits these on the manager and the settings object, and the access point
 * ones on the radio whose scan they came from. The path matters: a client
 * subscribes per object.
 */
static void announce_membership(heartbeat_t *beat_on)
{
	const char *names[256];
	const char *added[64];
	const char *gone[64];
	size_t      count;
	size_t      added_count = 0u;
	size_t      gone_count = 0u;
	size_t      at;
	char        path[96];

	count = nmc_store_enumerate_for_bus(names, sizeof(names) / sizeof(names[0]),
	    beat_on->store);
	if (nmc_watch_set(beat_on->watch, "devices", names, count, added, &added_count, gone,
	        &gone_count, sizeof(added) / sizeof(added[0]))) {
		for (at = 0u; at < added_count; at++) {
			nmc_device_slot_t *slot = nmc_store_resolve(beat_on->store, added[at]);

			(void)snprintf(path, sizeof(path), "%s/%s", NMC_DEVICES_PATH, added[at]);
			announce_object(beat_on, path,
			    slot ? nmc_device_interfaces_for(slot) : NULL, slot,
			    NMC_MANAGER_PATH, "org.freedesktop.NetworkManager", "DeviceAdded",
			    1);
		}
		for (at = 0u; at < gone_count; at++) {
			/* The device's own interface, which every device served whatever
			 * its subtype: the slot is gone, so its subtype cannot be asked
			 * and a client drops the object on the path alone. */
			static const nmc_interface_t *const WAS[] = { &nmc_device_interface,
				NULL };

			(void)snprintf(path, sizeof(path), "%s/%s", NMC_DEVICES_PATH, gone[at]);
			announce_object(beat_on, path, WAS, NULL, NMC_MANAGER_PATH,
			    "org.freedesktop.NetworkManager", "DeviceRemoved", 0);
		}
	}

	count = nmc_connections_enumerate_for_bus(names, sizeof(names) / sizeof(names[0]),
	    beat_on->connections);
	if (nmc_watch_set(beat_on->watch, "connections", names, count, added, &added_count, gone,
	        &gone_count, sizeof(added) / sizeof(added[0]))) {
		static const nmc_interface_t *const AS_CONNECTION[] = {
			&nmc_connection_interface, NULL
		};

		for (at = 0u; at < added_count; at++) {
			(void)snprintf(path, sizeof(path), "%s/%s", NMC_SETTINGS_PATH, added[at]);
			announce_object(beat_on, path, AS_CONNECTION,
			    nmc_connections_resolve_for_bus(added[at], beat_on->connections),
			    NMC_SETTINGS_PATH, "org.freedesktop.NetworkManager.Settings",
			    "NewConnection", 1);
		}
		for (at = 0u; at < gone_count; at++) {
			(void)snprintf(path, sizeof(path), "%s/%s", NMC_SETTINGS_PATH, gone[at]);
			announce_object(beat_on, path, AS_CONNECTION, NULL, NMC_SETTINGS_PATH,
			    "org.freedesktop.NetworkManager.Settings", "ConnectionRemoved", 0);
		}
	}

	/*
	 * The access point signals go on the RADIO's path and not the manager's,
	 * and the radio is found rather than assumed: a machine with no wifi has
	 * none, and emitting on a device that is not a radio would be a signal on
	 * an interface that device does not serve.
	 */
	count = nmc_aps_enumerate_for_bus(names, sizeof(names) / sizeof(names[0]),
	    beat_on->aps);
	if (nmc_watch_set(beat_on->watch, "aps", names, count, added, &added_count, gone,
	        &gone_count, sizeof(added) / sizeof(added[0]))) {
		/*
		 * Found by lookup rather than assumed: the scan store already
		 * records which radio it asked, and the store already knows that
		 * name's path. Building one here would be a second answer to a
		 * question something else owns.
		 */
		const char *radio = nmc_store_path_for(beat_on->store,
		    beat_on->aps->interface);

		if (radio) {
			static const nmc_interface_t *const AS_AP[] = {
				&nmc_accesspoint_interface, NULL
			};

			for (at = 0u; at < added_count; at++) {
				(void)snprintf(path, sizeof(path), "%s/%s", NMC_AP_PATH,
				    added[at]);
				announce_object(beat_on, path, AS_AP,
				    nmc_aps_resolve_for_bus(added[at], beat_on->aps), radio,
				    "org.freedesktop.NetworkManager.Device.Wireless",
				    "AccessPointAdded", 1);
			}
			for (at = 0u; at < gone_count; at++) {
				(void)snprintf(path, sizeof(path), "%s/%s", NMC_AP_PATH,
				    gone[at]);
				announce_object(beat_on, path, AS_AP, NULL, radio,
				    "org.freedesktop.NetworkManager.Device.Wireless",
				    "AccessPointRemoved", 0);
			}
		}
	}
}

/*
 * `StateChanged`, which carries what the state WAS.
 *
 * A `PropertiesChanged` on `State` says only where it got to, and "went to
 * disconnected" and "has been disconnected" are then the same message. NM's
 * signal carries both, so the old value is kept for it -- which the property
 * detector cannot supply, since it overwrites what it remembered.
 *
 * The reason is 0, `NM_DEVICE_STATE_REASON_NONE`: netcfgd gives none, and
 * guessing which of NM's forty applied would be worse than saying nothing.
 */
static void announce_state(heartbeat_t *beat_on, const char *path, const char *interface,
    const char *key, unsigned long now, int with_reason)
{
	unsigned long was = 0u;
	dbus_uint32_t values[3];

	if (!nmc_watch_number(beat_on->watch, key, now, &was)) {
		return;
	}
	values[0] = (dbus_uint32_t)now;
	values[1] = (dbus_uint32_t)was;
	values[2] = 0u;
	nmc_emit_numbers(beat_on->connection, path, interface, "StateChanged", values,
	    with_reason ? 3u : 1u);
}

/*
 * One scan somebody asked for, performed where the loop can afford to wait.
 *
 * **`ncfg_client_wifi_scan` rather than the windowed accessor**, which would
 * answer from this tick's cache if a property read had already filled it. The
 * window exists so that one dispatch does not fetch the same list twice; a
 * request is for a FRESH sweep, and serving it from a cache would make
 * `RequestScan` a no-op exactly when a client had reason to ask.
 *
 * **The failure goes to stderr and no further.** By the time this runs the
 * caller has had its reply -- that is what a request means -- so there is
 * nobody to return a message to, and netcfgd's own sentence is the useful
 * thing to keep. A scan that found nothing and a scan that could not run both
 * arrive at a client as an unchanged access point list, which is the one
 * honest cost of NM's shape here.
 */
static void sweep(nmc_device_slot_t *slot)
{
	/* The slot carries the state, which is how every getter reaches the
	 * client: the heartbeat holds the stores rather than the state itself. */
	ncfg_client_t *client = slot ? nmc_state_client(slot->state) : NULL;
	ncfg_scan_t    scan;
	char           problem[NMC_ERROR_MAX] = "";

	if (!client || !slot || !slot->name) {
		return;
	}
	memset(&scan, 0, sizeof(scan));
	if (!ncfg_client_wifi_scan(client, slot->name, &scan, problem, sizeof(problem))) {
		(void)fprintf(stderr, "netcfgd-nm: the scan asked for on %s was refused: %s\n",
		    slot->name, problem);
		return;
	}
	ncfg_scan_free(&scan);
}

static void beat(void *context)
{
	heartbeat_t *beat_on = context;
	const char  *names[256];
	size_t       count;
	size_t       which;
	size_t       at;

	/* The poll reads the same properties a dispatch does, so it wants the
	 * same window -- otherwise one tick would be the sixty-two fetches that
	 * starved this loop in the first place. */
	nmc_window_begin();
	count = nmc_store_enumerate_for_bus(names, sizeof(names) / sizeof(names[0]),
	    beat_on->store);
	if (beat_on->cursor >= count) {
		beat_on->cursor = 0u;
	}
	announce_membership(beat_on);
	/*
	 * **Every pending scan on every tick, rather than one device per tick.**
	 * The cursor below exists because reading one device's thirty-one
	 * properties is expensive; testing a flag is not, and a client that asked
	 * for a scan should not wait a second for each device ahead of it in the
	 * round-robin. Nothing happens here on a machine where nobody asked.
	 */
	for (at = 0u; at < count; at++) {
		nmc_device_slot_t *slot = nmc_store_resolve(beat_on->store, names[at]);

		if (nmc_store_take_scan(slot)) {
			sweep(slot);
		}
	}
	nmc_join_tick(beat_on->connection);
	(void)nmc_watch_poll(beat_on->watch, beat_on->connection, beat_on->manager);
	/* The manager's own state, which NM emits as one `u`. */
	announce_state(beat_on, NMC_MANAGER_PATH, "org.freedesktop.NetworkManager",
	    "manager.state", nmc_manager_state_now(beat_on->manager->data), 0);
	which = beat_on->cursor++;
	if (which < count) {
		char               path[96];
		nmc_device_slot_t *slot = nmc_store_resolve(beat_on->store, names[which]);
		nmc_object_t       device;

		if (!slot) {
			nmc_window_end();
			return;
		}
		(void)snprintf(path, sizeof(path), "/org/freedesktop/NetworkManager/Devices/%s",
		    names[which]);
		device.path = path;
		device.interfaces = nmc_device_interfaces_for(slot);
		device.data = slot;
		if (device.interfaces) {
			char key[160];

			(void)nmc_watch_poll(beat_on->watch, beat_on->connection, &device);
			/* This device's own transition, keyed on its path so two
			 * devices cannot share a remembered state. */
			(void)snprintf(key, sizeof(key), "%s.state", path);
			announce_state(beat_on, path,
			    "org.freedesktop.NetworkManager.Device", key,
			    nmc_device_state_now(slot), 1);
		}
	}
	nmc_window_end();
}

static void usage(void)
{
	printf("netcfgd-nm -- serve org.freedesktop.NetworkManager from netcfgd\n"
	    "\n"
	    "  netcfgd-nm [--session]\n"
	    "\n"
	    "  --session   claim the name on the session bus instead (for testing)\n"
	    "  --version   print the version and exit\n");
}

int main(int argc, char **argv)
{
	int                    session = 0;
	DBusError              problem;
	DBusConnection        *connection;
	int                    claimed;
	char                   err[NMC_ERROR_MAX] = "";
	nmc_state_t            state;
	nmc_store_t            store;
	nmc_connections_t      connections;
	nmc_aps_t              aps;
	nmc_agents_t           agents;
	nmc_watch_t           *watch;
	heartbeat_t            heartbeat;
	const nmc_interface_t *device_interfaces[] = { &nmc_device_interface, NULL };
	const nmc_interface_t *settings_interfaces[] = { &nmc_settings_interface, NULL };
	const nmc_interface_t *connection_interfaces[] = { &nmc_connection_interface, NULL };
	const nmc_interface_t *ip4_interfaces[] = { &nmc_ip4config_interface, NULL };
	const nmc_interface_t *ip6_interfaces[] = { &nmc_ip6config_interface, NULL };
	const nmc_interface_t *active_interfaces[] = { &nmc_active_interface, NULL };
	const nmc_interface_t *ap_interfaces[] = { &nmc_accesspoint_interface, NULL };
	const nmc_interface_t *agent_interfaces[] = { &nmc_agentmanager_interface, NULL };
	/* Both at the manager path, which is where NM serves its own and where
	 * 0264's policy gate expects to find `org.netcfgd.Compat`. */
	const nmc_interface_t *manager_interfaces[] = { &nmc_manager_interface,
		&nmc_compat_interface, NULL };
	const nmc_object_t     objects[] = {
		{ NMC_MANAGER_PATH, manager_interfaces, &state },
		/* Its own path, as NM serves it, and its data is the registry
		 * rather than the state -- `Register` and `Unregister` are about the
		 * registry and nothing else. What reads it from elsewhere reaches it
		 * through the state, which is `state.agents` below. */
		{ NMC_AGENT_PATH, agent_interfaces, &agents }
	};

	nmc_state_init(&state, NULL);
	/* Before anything serves: `ActivateConnection` reaches the registry
	 * through the state, which is how a method on one object asks about
	 * another's. */
	state.agents = &agents;
	nmc_store_init(&store, &state);
	nmc_connections_init(&connections, &state);
	nmc_aps_init(&aps, &state);
	nmc_agents_init(&agents);
	state.store = (struct nmc_store *)&store;
	state.connections = (struct nmc_connections *)&connections;
	state.access_points = &aps;
	watch = nmc_watch_new();
	if (!watch) {
		fprintf(stderr, "netcfgd-nm: no memory to watch for changes\n");
		return 1;
	}

	if (argc > 1) {
		if (strcmp(argv[1], "--session") == 0) {
			session = 1;
		} else if (strcmp(argv[1], "--help") == 0) {
			usage();
			return 0;
		} else if (strcmp(argv[1], "--version") == 0) {
			printf("netcfgd-nm %s\n", NETCFGD_NM_VERSION);
			return 0;
		} else {
			fprintf(stderr, "netcfgd-nm: unknown option `%s`\n", argv[1]);
			usage();
			return 2;
		}
	}

	/* So a stop is a stop and not a kill: the loop unregisters its paths. */
	(void)signal(SIGINT, asked_to_stop);
	(void)signal(SIGTERM, asked_to_stop);

	/*
	 * **Ask netcfgd before the name is claimed.**
	 *
	 * A shim owning `org.freedesktop.NetworkManager` while unable to answer
	 * anything is worse than one that is not running: a client finds a daemon
	 * and gets errors from it, rather than finding none and saying so -- and
	 * having found one, it stops looking for an alternative.
	 *
	 * `nmc_store_refresh` is the probe rather than `nmc_state_client`, because
	 * opening a client is not asking it anything: it answers 0 only where
	 * netcfgd could not be asked, which is exactly the condition. The work is
	 * not wasted either -- the device numbers exist before the first client
	 * call rather than being assigned inside it.
	 *
	 * `tests/live/nm.sh` greps for these words, so the wording is a contract
	 * with the acceptance test and not decoration. The Rust shim refused here
	 * in the same words, which is where the contract came from; 0276 retired
	 * that program and the test is what holds it now.
	 */
	nmc_window_begin();
	if (!nmc_store_refresh(&store)) {
		nmc_window_end();
		fprintf(stderr,
		    "netcfgd-nm: netcfgd did not answer on %s\n"
		    "netcfgd-nm:   refusing to claim %s without it\n",
		    state.socket_path ? state.socket_path : ncfg_client_default_socket(),
		    NMC_BUS_NAME);
		return 1;
	}
	nmc_window_end();

	dbus_error_init(&problem);
	connection = dbus_bus_get(session ? DBUS_BUS_SESSION : DBUS_BUS_SYSTEM, &problem);
	if (!connection) {
		fprintf(stderr, "netcfgd-nm: cannot reach the %s bus: %s\n",
		    session ? "session" : "system",
		    dbus_error_is_set(&problem) ? problem.message : "no reason given");
		dbus_error_free(&problem);
		return 1;
	}
	/*
	 * **Not `dbus_connection_set_exit_on_disconnect`'s default.** libdbus
	 * calls `exit()` on a disconnect unless told otherwise, which would
	 * take the shim down past its own cleanup -- and the loop already
	 * treats a lost bus as an orderly end.
	 */
	dbus_connection_set_exit_on_disconnect(connection, FALSE);

	/*
	 * Before the name is claimed, so no agent can register into a registry
	 * that is not yet watching for it going away.
	 */
	if (!nmc_agents_watch(&agents, connection, err, sizeof(err))) {
		fprintf(stderr, "netcfgd-nm: %s\n", err);
		return 1;
	}

	claimed = dbus_bus_request_name(connection, NMC_BUS_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE,
	    &problem);
	if (claimed != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
		fprintf(stderr,
		    "netcfgd-nm: cannot claim %s: %s\n"
		    "netcfgd-nm:   Stop NetworkManager first, or the other shim: only "
		    "one process owns a bus name.\n",
		    NMC_BUS_NAME,
		    dbus_error_is_set(&problem) ? problem.message : "the name is taken");
		dbus_error_free(&problem);
		return 1;
	}
	dbus_error_free(&problem);

	{
		/* Designated, so a member added to `nmc_subtree_t` cannot
		 * silently shift what these mean -- which it just did. */
		const nmc_subtree_t subtrees[] = {
			{ .prefix = NMC_DEVICES_PATH,
			    .interfaces = device_interfaces,
			    .interfaces_for = nmc_device_interfaces_for,
			    .resolve = nmc_store_resolve_for_bus,
			    .enumerate = nmc_store_enumerate_for_bus,
			    .context = &store },
			/* One interface for every connection, so no
			 * `interfaces_for`: a saved network is a saved network. */
			{ .prefix = NMC_SETTINGS_PATH,
			    /* The prefix serves `...Settings` and each child a
			     * `...Settings.Connection`, which is NM's shape and
			     * is why one path cannot be both an object and a
			     * fallback. */
			    .root_interfaces = settings_interfaces,
			    .root_data = &state,
			    .interfaces = connection_interfaces,
			    .resolve = nmc_connections_resolve_for_bus,
			    .enumerate = nmc_connections_enumerate_for_bus,
			    .context = &connections },
			/*
			 * All three keyed by the DEVICE's number and resolving
			 * through its store, because netcfgd has one addressing
			 * and one active thing per interface -- so a second
			 * numbering would be a second thing able to disagree
			 * about which config belongs to which device.
			 */
			{ .prefix = NMC_IP4_PATH,
			    .interfaces = ip4_interfaces,
			    .resolve = nmc_store_resolve_for_bus,
			    .enumerate = nmc_store_enumerate_for_bus,
			    .context = &store },
			{ .prefix = NMC_IP6_PATH,
			    .interfaces = ip6_interfaces,
			    .resolve = nmc_store_resolve_for_bus,
			    .enumerate = nmc_store_enumerate_for_bus,
			    .context = &store },
			{ .prefix = NMC_ACTIVE_PATH,
			    .interfaces = active_interfaces,
			    /* Filtered, unlike the two above: an IP config exists
			     * for any addressed device, and an activation needs a
			     * profile as well -- see `nmc_active_exists`. */
			    .resolve = nmc_active_resolve_for_bus,
			    .enumerate = nmc_store_enumerate_for_bus,
			    .context = &store },
			/* The one family NOT keyed by a device: a scan result's
			 * identity is its BSSID, so it has a store of its own. */
			{ .prefix = NMC_AP_PATH,
			    .interfaces = ap_interfaces,
			    .resolve = nmc_aps_resolve_for_bus,
			    .enumerate = nmc_aps_enumerate_for_bus,
			    .context = &aps }
		};

		heartbeat.connection = connection;
		heartbeat.watch = watch;
		heartbeat.store = &store;
		heartbeat.connections = &connections;
		heartbeat.aps = &aps;
		heartbeat.manager = &objects[0];
		heartbeat.cursor = 0u;
		if (!nmc_bus_serve(connection, objects, sizeof(objects) / sizeof(objects[0]),
		        subtrees, sizeof(subtrees) / sizeof(subtrees[0]), beat, &heartbeat, err,
		        sizeof(err))) {
			fprintf(stderr, "netcfgd-nm: %s\n", err);
			nmc_watch_free(watch);
			nmc_agents_unwatch(&agents, connection);
			nmc_agents_free(&agents);
			nmc_aps_free(&aps);
			nmc_connections_free(&connections);
			nmc_store_free(&store);
			nmc_state_free(&state);
			return 1;
		}
	}
	nmc_watch_free(watch);
	nmc_agents_unwatch(&agents, connection);
	nmc_agents_free(&agents);
	nmc_aps_free(&aps);
	nmc_connections_free(&connections);
	nmc_store_free(&store);
	nmc_state_free(&state);
	return 0;
}
