/*
 * wds.h -- a station radio's four-address (WDS) mode, asked and set over
 * nl80211.
 *
 * WHY IT IS HERE
 *   A repeater bridges a second LAN through somebody else's access point, and
 *   the kernel will not put a three-address station in a bridge at all --
 *   measured, `ip link set wlan1 master br` left the bridge without it and
 *   nothing crossed. Four-address mode is the radio's own setting, `4addr` in
 *   `iw`, and it is read and written here: `NL80211_ATTR_4ADDR` on an
 *   interface (doc/journal.md 10.587 item 4). It can be changed while the station
 *   is up and associated, which a vm measured, so it needs no link cycle; what
 *   it must precede is the radio joining its bridge.
 *
 * THE NUMBERS ARE THE KERNEL'S
 *   From <linux/nl80211.h>, for `genl.h`'s reason.
 */
#ifndef NCFG_WDS_H
#define NCFG_WDS_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/genl.h"

/* An interface name and its NUL. */
#define NCFG_WDS_NAME_MAX 16

/* One interface as `GET_INTERFACE` describes it. */
typedef struct {
	uint32_t index;
	char     name[NCFG_WDS_NAME_MAX];
	/* Whether the reply carried `4ADDR` at all, and what it said. */
	int      has_four_address;
	int      four_address;
	/* The radio it is on (`NL80211_ATTR_WIPHY`), which is what `wiphy.h`'s
	 * capabilities are keyed by; `has_wiphy` 0 where the reply did not say. */
	int      has_wiphy;
	uint32_t wiphy;
	/* `NL80211_ATTR_IFTYPE`: a mesh point is the one asked for its peers
	 * (`mesh_peer.h`); `has_iftype` 0 where the reply did not say. */
	int      has_iftype;
	uint32_t iftype;
	/* The network a station is joined to (`NL80211_ATTR_SSID`), which the kernel
	 * says only while it is; `ssid_length` 0 where it is not. */
	uint8_t  ssid[32];
	size_t   ssid_length;
} ncfg_wds_interface_t;

/* A dump of every wireless interface, to a family resolved. */
int ncfg_wds_interfaces_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    char *err, size_t err_size);

/* One interface out of a reply payload, the generic netlink header first.
 * Refused without an index or a name. */
int ncfg_wds_interface_parse(const void *payload, size_t length, ncfg_wds_interface_t *out,
    char *err, size_t err_size);

/*
 * `SET_INTERFACE` turning four-address mode on or off on a station.
 *
 * The type is sent as a station's, which `SET_INTERFACE` requires and which is
 * the only mode four-address applies to here: an access point takes
 * four-address stations through hostapd's `wds_sta` instead.
 */
/* Join the open network SSID (`NL80211_CMD_CONNECT`, no keys), or with no SSID
 * leave the one joined (`NL80211_CMD_DISCONNECT`), as netcfgd's own station (0348). */
int ncfg_wds_join_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *ssid, size_t ssid_length, uint32_t seq, char *err, size_t err_size);

/* What a station radio has heard (`NL80211_CMD_GET_SCAN` dump, the kernel's list of
 * networks seen lately), and a fresh look asked for (`TRIGGER_SCAN`). */
int ncfg_wds_heard_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size);
int ncfg_wds_scan_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size);
/* One network heard: its SSID, `*length` 0 for one that does not say its name. */
int ncfg_wds_heard_parse(const void *payload, size_t length, uint8_t ssid[32],
    size_t *ssid_length, char *err, size_t err_size);

/* A station's power saving (10.1184): asked, which one that has none to say answers with an
 * error; read, 0 where the reply does not carry it; and set. */
int ncfg_wds_power_save_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size);
int ncfg_wds_power_save_parse(const void *payload, size_t length, int *on, char *err,
    size_t err_size);
int ncfg_wds_set_power_save_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    uint32_t index, int on, uint32_t seq, char *err, size_t err_size);

int ncfg_wds_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    int on, uint32_t seq, char *err, size_t err_size);

#endif /* NCFG_WDS_H */
