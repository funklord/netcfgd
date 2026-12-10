/*
 * ethtool.h -- the offloads, over ethtool's generic netlink family.
 *
 * WHY THERE IS NO IOCTL HERE
 *   Decision 0016 said this needed "an `unsafe` ioctl outside `netcfgd-sys` or
 *   generic netlink family resolution". The second was built for WireGuard at
 *   M4, so the cost is already paid and `SIOCETHTOOL` is not needed: the
 *   `ethtool` family has existed since Linux 5.6 and does everything the ioctl
 *   does. In this port that means genl.h resolves the family and this module
 *   only builds messages -- there is no descriptor in this file at all.
 *
 * THE WHOLE ETHTOOL BLOCK, EACH PART ONLY ONCE A REAL DRIVER TOOK IT
 *   Each part of the `ethtool` block came here only once a real driver had
 *   been written to and read back. The reason is verification, not effort:
 *   every netlink defect this project has shipped -- the WireGuard flags
 *   attribute, the nftables meta key, the qdisc rate unit -- was found by
 *   writing to a real kernel and reading it back, and none of them would have
 *   been found by writing an encoder carefully.
 *
 *   **The link modes on 2026-11-20** (project.md 10.877): a veth refuses
 *   every link-modes set, but virtio-net takes speed and duplex with
 *   autonegotiation off, and a hull vm has one -- a real driver, read back
 *   through sysfs in `tests/hull/link-modes`. **The ring sizes the same day**
 *   (10.881): virtio-net resizes a ring where it has queue reset, which it has
 *   on PCI and not on a microvm's MMIO. **Wake-on-LAN on 2026-11-24** (10.917):
 *   virtio answers it `EOPNOTSUPP`, qemu's e1000 has no power management for
 *   its driver to wake through, and e1000e and igb say no modes at all; qemu's
 *   RTL8139C+ under `8139cp` keeps what it is told, read back by the old
 *   ioctl in `tool/vm/payload/wol.sh`.
 *
 * FEATURES ARE NAMED, NOT NUMBERED
 *   The kernel's bit indices are not stable across versions and are not a wire
 *   contract; the names are. Sending `ETHTOOL_A_BITSET_BIT_NAME` lets the
 *   kernel do the lookup, which also makes a feature the driver has never heard
 *   of a clean failure rather than the wrong bit being set.
 *
 * TWO BITSETS, AND THEY MEAN OPPOSITE THINGS
 *   This is the part that goes wrong, and it goes wrong silently in both
 *   directions:
 *
 *     * `ACTIVE` comes back as a **no-mask** bitset, which is a *list*: a bit
 *       that appears is on, and one that does not is off. Reading it as a mask
 *       bitset and looking for `BIT_VALUE` finds nothing and reports every
 *       feature disabled.
 *     * What goes out is a **mask** bitset, deliberately without `NOMASK`: it
 *       says "change exactly these and leave everything else alone". The
 *       no-mask form would mean "this is the complete set of enabled
 *       features", which would turn off every offload the document does not
 *       mention.
 *
 *   And within a mask bitset there is no "false" encoding: `BIT_VALUE` is a
 *   flag, so present means on and absent means off. Writing a zero-valued
 *   `BIT_VALUE` would read as on.
 *
 * THE NUMBERS ARE THE KERNEL'S
 *   `ETHTOOL_MSG_FEATURES_GET`, the `ETHTOOL_A_*` attributes and
 *   `ETH_GSTRING_LEN` come from <linux/ethtool_netlink.h>. The Rust spells the
 *   command out with a warning beside it -- twelve, not ten, because ten is
 *   `ETHTOOL_MSG_WOL_SET` and a features payload sent there is a bare `EINVAL`
 *   that reads exactly like a malformed bitset, which is where an hour went.
 *   Taking the enum removes the possibility rather than warning about it, and
 *   `ethtool_test.c` checks the two commands against the numbers that hour
 *   produced.
 */
#ifndef NCFG_ETHTOOL_H
#define NCFG_ETHTOOL_H

#include <stddef.h>
#include <stdint.h>

#include <linux/ethtool.h>
#include <linux/ethtool_netlink.h>

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/genl.h"

/* The family to resolve through genl.h before anything here can be sent. */
#define NCFG_ETHTOOL_FAMILY "ethtool"

/* `ETH_GSTRING_LEN`, the terminator included: the kernel's own bound on a
 * feature name. A longer one cannot name a feature that exists. */
#define NCFG_ETHTOOL_NAME_MAX ETH_GSTRING_LEN

/* `IFNAMSIZ`, written out for the reason wire.h gives about `linux/if.h`. */
#define NCFG_ETHTOOL_DEVICE_MAX 16u

/* One feature, and whether it is wanted on. */
typedef struct {
	const char *name;
	int         on;
} ncfg_ethtool_feature_t;

/*
 * Feature names, sorted and without duplicates.
 *
 * Sorted on insertion rather than at the end, because a reply is folded in one
 * payload at a time and there is no point at which a caller could be relied on
 * to say "that was the last one". Duplicates are dropped for the same reason
 * the Rust's `dedup` exists: the kernel may describe one device in more than
 * one message.
 */
typedef struct {
	char **items;
	size_t count;
	size_t capacity;
} ncfg_ethtool_names_t;

/* Release what it holds, and leave it usable and empty. Freeing one that was
 * never filled in is nothing. */
void ncfg_ethtool_names_free(ncfg_ethtool_names_t *names);

/* Whether a name is in the set. */
int ncfg_ethtool_names_has(const ncfg_ethtool_names_t *names, const char *name);

/*
 * Ask which features a device has on.
 *
 * `family` is what genl.h resolved for `NCFG_ETHTOOL_FAMILY`; `ENOENT` from
 * that lookup means this kernel predates the netlink interface, which is Linux
 * 5.6.
 */
int ncfg_ethtool_features_get_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, uint32_t seq, char *err, size_t err_size);

/*
 * Turn features on or off by name.
 *
 * Every name in `wanted` is sent, on ones with a `BIT_VALUE` flag and off ones
 * without -- see the header comment, where absent means off and there is no
 * other spelling for it.
 *
 * A name longer than `NCFG_ETHTOOL_NAME_MAX` is refused here rather than sent.
 * That is a divergence from the Rust, which sends it and lets the kernel answer
 * `EINVAL`: the errno is the same one a malformed bitset produces, and "the
 * name `...` is too long to be a feature" is a sentence an operator can act on.
 */
int ncfg_ethtool_features_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, const ncfg_ethtool_feature_t *wanted, size_t count, uint32_t seq,
    char *err, size_t err_size);

/*
 * Fold one `FEATURES_GET` reply payload into the set of active features.
 *
 * A payload with no `ACTIVE` bitset adds nothing and is not a failure: the
 * kernel answers with more than one message for some devices, and only one of
 * them carries it. A payload that is not a generic netlink message at all, or
 * whose attributes do not make sense, is a refusal with a sentence.
 *
 * A bitset that is not a no-mask one adds nothing either, and that is the check
 * the Rust makes for the same reason: in a mask bitset a listed bit means "this
 * bit is being talked about", not "this bit is on". Nothing here sends one, so
 * reading it as a list would be wrong rather than merely useless.
 */
/*
 * Which of a `FEATURES_GET` reply's bitsets to read.
 *
 * The reply carries four -- `HW`, `WANTED`, `ACTIVE` and `NOCHANGE` -- and
 * netcfgd reads two. `ACTIVE` is what the device is doing; `WANTED` is what it
 * was last asked for, which is the bitset a `set_features` writes. **Where the
 * two disagree, a request did not take**, and that is the one thing an
 * observation cannot learn from either on its own.
 *
 * `HW` and `NOCHANGE` are deliberately not here. They say *why* a feature
 * cannot move -- the device does not support it, or the kernel never changes
 * it -- and the planner's question is only *whether*, which the two above
 * answer between them. A reader that added them would be keeping two facts to
 * decide one.
 */
typedef enum {
	NCFG_ETHTOOL_BITSET_ACTIVE,
	NCFG_ETHTOOL_BITSET_WANTED
} ncfg_ethtool_bitset_t;

int ncfg_ethtool_bitset_merge(ncfg_ethtool_names_t *out, const void *payload, size_t length,
    ncfg_ethtool_bitset_t which, char *err, size_t err_size);

/* `ncfg_ethtool_bitset_merge` for the active set, which is every caller that
 * predates there being a second one. */
int ncfg_ethtool_active_merge(ncfg_ethtool_names_t *out, const void *payload, size_t length,
    char *err, size_t err_size);

/* ------------------------------------------------------------------------ *
 * Link modes: autonegotiation, speed and duplex
 * ------------------------------------------------------------------------ */

/*
 * What a `LINKMODES_GET` reply says about a device.
 *
 * `known` is 0 until a reply carrying the three has been folded in: most
 * virtual devices answer `EOPNOTSUPP`, and a device that never answered is not
 * a device at 0 Mb/s. `speed` is Mb/s, 0 where the kernel said
 * `SPEED_UNKNOWN` (no carrier); `duplex` is `DUPLEX_HALF`, `DUPLEX_FULL`, or
 * -1 for `DUPLEX_UNKNOWN`.
 *
 * **What is advertised, beside what was agreed**, from the reply's list of
 * modes: `advertises` is 1 where it carried one, `advertises_autoneg` whether
 * negotiating is among them, and `advertised_speed` the speed every mode on
 * offer has, 0 where they differ or there is none. It is what `autoneg on`
 * with a `speed` sets, and the only place it can be read back: a ConnectX-3
 * offers 56 Gb/s alone when told to, and says its autonegotiation is *off*
 * while no cable is in, though it still offers it (project.md 10.966).
 */
typedef struct {
	int      known;
	int      autoneg;
	uint32_t speed;
	int      duplex;
	int      advertises;
	int      advertises_autoneg;
	uint32_t advertised_speed;
	/* It offers that one speed and has others. */
	int      restricted;
} ncfg_ethtool_link_modes_t;

/*
 * What a `LINKMODES_SET` asks for. Each field may be left alone: `autoneg`
 * and `duplex` -1, `speed` 0. A request leaving all three alone is refused,
 * as an empty offload set is: it would acknowledge work nobody did.
 *
 * **Verified against virtio-net**, which takes speed and duplex with
 * autonegotiation off and nothing else (`ethtool_virtdev_set_link_ksettings`),
 * in a hull guest -- the first real driver this encoder met, since a veth
 * refuses every link-modes set (project.md 10.877).
 */
typedef struct {
	int      autoneg;
	uint32_t speed;
	int      duplex;
} ncfg_ethtool_link_modes_set_t;

int ncfg_ethtool_link_modes_get_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, uint32_t seq, char *err, size_t err_size);

int ncfg_ethtool_link_modes_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, const ncfg_ethtool_link_modes_set_t *wanted, uint32_t seq, char *err,
    size_t err_size);

/* Fold one `LINKMODES_GET` reply payload in. A payload without the three adds
 * nothing and is not a failure; one that will not decode is. */
int ncfg_ethtool_link_modes_merge(ncfg_ethtool_link_modes_t *out, const void *payload,
    size_t length, char *err, size_t err_size);

/* ------------------------------------------------------------------------ *
 * Ring sizes
 * ------------------------------------------------------------------------ */

/*
 * What a `RINGS_GET` reply says: the receive and transmit ring sizes and the
 * largest each may be. `known` 0 until a reply carrying the two sizes was
 * read -- a device with no rings answers `EOPNOTSUPP` -- and a maximum of 0
 * where the device did not say one (project.md 10.881).
 */
typedef struct {
	int      known;
	uint32_t rx;
	uint32_t tx;
	uint32_t rx_max;
	uint32_t tx_max;
} ncfg_ethtool_rings_t;

int ncfg_ethtool_rings_get_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, uint32_t seq, char *err, size_t err_size);

/* `rx` and `tx` of 0 leave that ring alone; both 0 is refused. */
int ncfg_ethtool_rings_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, uint32_t rx, uint32_t tx, uint32_t seq, char *err, size_t err_size);

int ncfg_ethtool_rings_merge(ncfg_ethtool_rings_t *out, const void *payload, size_t length,
    char *err, size_t err_size);

/* ------------------------------------------------------------------------ *
 * Wake-on-LAN
 * ------------------------------------------------------------------------ */

/* What a `WOL_GET` reply says: the modes the device supports and the ones on,
 * as `WAKE_*` bits. `known` 0 until a reply carrying the modes was read. */
typedef struct {
	int      known;
	uint32_t supported;
	uint32_t active;
} ncfg_ethtool_wol_t;

int ncfg_ethtool_wol_get_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, uint32_t seq, char *err, size_t err_size);

/* Sets each mode of `NCFG_WOL_MANAGED` (document.h) on or off as `modes`
 * says; one outside that set is refused. */
int ncfg_ethtool_wol_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    const char *device, uint32_t modes, uint32_t seq, char *err, size_t err_size);

int ncfg_ethtool_wol_merge(ncfg_ethtool_wol_t *out, const void *payload, size_t length,
    char *err, size_t err_size);

#endif /* NCFG_ETHTOOL_H */
