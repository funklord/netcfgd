/*
 * nmc/accesspoint.h -- scan results as NM's access point objects.
 *
 * WHY THIS STORE KEYS ON THE BSSID
 *   A scan result list is the most volatile thing this shim serves: it is
 *   reordered by signal on every scan and entries come and go as a person walks
 *   about. The device and connection stores key on a name that does not move;
 *   here the only stable identity is the **BSSID**, which is one radio's MAC and
 *   is what a client is really pointing at when it holds `/AccessPoint/7`.
 *
 *   Keyed on anything else and the paths would be a lie within a second: on the
 *   SSID, and two radios of one network share an object; on the list position,
 *   and every path changes when somebody walks across a room.
 *
 * WHAT A STALE SCAN MEANS HERE
 *   `ncfg_scan_t.stale` says why results are the previous scan's. The list is
 *   still served -- last-known is what a client shows while scanning -- and
 *   `LastSeen` is what tells it how old. Hiding a stale list would blank a
 *   network chooser every time a scan was busy.
 */
#ifndef NMC_ACCESSPOINT_H
#define NMC_ACCESSPOINT_H

#include "nmc/state.h"
#include "nmc/bus.h"

#include <stddef.h>

typedef struct {
	char         bssid[32];
	unsigned     number;
	char         label[12];
	/* The whole object path, built once when the slot is made. A getter
	 * answering with a path cannot build one into a buffer of its own: the
	 * pointer has to outlive the call. */
	char         path[64];
	int          present;
	/* Copied out of the scan, because the scan is freed before a property is
	 * ever read: a getter holding a pointer into it would be reading freed
	 * memory a second later. */
	char         ssid_hex[72];
	char         name[128];
	int          frequency;
	int          signal;
	int          secured;
	int          enterprise;
	int          owe;
	nmc_state_t *state;
} nmc_ap_slot_t;

typedef struct {
	nmc_ap_slot_t *slots;
	size_t         count;
	size_t         capacity;
	unsigned       next;
	nmc_state_t   *state;
	/* Which radio was scanned last: `nmc_ap_radio`. */
	char           interface[64];
} nmc_aps_t;

void nmc_aps_init(nmc_aps_t *store, nmc_state_t *state);
void nmc_aps_free(nmc_aps_t *store);
int  nmc_aps_refresh(nmc_aps_t *store);

/*
 * The path of the access point `interface` is associated with, or NULL.
 *
 * Asked of the supplicant through netcfgd and joined on the BSSID, which is the
 * only identity that holds still: a radio can be on a network the document does
 * not describe, and two radios of one network share an SSID.
 */
const char *nmc_aps_active_path(nmc_aps_t *store, const char *interface);

void  *nmc_aps_resolve_for_bus(const char *tail, void *context);
size_t nmc_aps_enumerate_for_bus(const char **names, size_t max, void *context);

extern const nmc_interface_t nmc_accesspoint_interface;

/*
 * The radio whose access points are shown: the one in use (`ncfg_radio_main`), else the
 * first device the document manages as Wi-Fi, which is what a link the kernel does not call
 * a radio is. NULL where there is none.
 */
const char *nmc_ap_radio(const ncfg_links_t *links, const ncfg_devices_t *devices);

/* dBm as NM's percentage, exposed for its test. */
unsigned char nmc_ap_strength(int dbm);

/*
 * `RsnFlags` for one access point: what the scan saw, and what the document says
 * where it names this network.
 *
 * `written` is `ncfg_saved_network_t.security` -- "psk", "eap", "open", "owe" --
 * or NULL for a network the document does not name, and `proto` is the PSK
 * generation beside it. Exposed because the flag values are a ladder of
 * single-bit constants that a test can only check by their SUM: three of them
 * were wrong, one colliding with another, and no per-flag assertion would have
 * found it.
 */
dbus_uint32_t nmc_ap_flags_of(int secured, int enterprise, int owe, const char *written,
    const char *proto);

#endif /* NMC_ACCESSPOINT_H */
