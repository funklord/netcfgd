/*
 * swconfig.h -- a router's switch as OpenWrt's swconfig describes it: the
 * requests and the replies, as bytes.
 *
 * WHAT IT IS FOR
 *   A router's built-in switch keeps its WAN port apart from its LAN ports by
 *   VLANs (project.md 10.1093). Where the switch has a driver of the older
 *   kind -- `esw_rt3050` on the MT7628, `ar8216`, `b53` before DSA -- its ports
 *   are not network interfaces and rtnetlink cannot see them. swconfig is the
 *   kernel's interface to them instead: a generic netlink family, `switch`,
 *   whose attributes each driver names for itself and lists on request.
 *
 * HOW A SWITCH IS ADDRESSED
 *   By the number `GET_SWITCH` gives it, beside its name -- `switch0`, which
 *   is what OpenWrt's configuration names -- and its driver's alias (`rt305x`
 *   on the LinkIt, read there 2026-12-22). An attribute is addressed by a number too: the core's
 *   own -- a VLAN's `ports`, `apply`, `reset` -- are fixed, from 0x1000; a
 *   driver's, `enable_vlan` among them, are its list's order, so they are found
 *   by name in `LIST_GLOBAL`'s answer rather than assumed.
 *
 * THE NUMBERS ARE THE KERNEL'S
 *   From OpenWrt's include/uapi/linux/switch.h and drivers/net/phy/swconfig.c
 *   (openwrt-25.12), which Debian's kernel headers do not carry; read
 *   2026-12-22. They are an ABI: OpenWrt's `swconfig` program depends on them
 *   as this does.
 */
#ifndef NCFG_SWCONFIG_H
#define NCFG_SWCONFIG_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/genl.h"

#define NCFG_SWCONFIG_FAMILY "switch"

enum {
	NCFG_SWCONFIG_ATTR_TYPE = 1,
	NCFG_SWCONFIG_ATTR_ID,
	NCFG_SWCONFIG_ATTR_DEV_NAME,
	NCFG_SWCONFIG_ATTR_ALIAS,
	NCFG_SWCONFIG_ATTR_NAME,
	NCFG_SWCONFIG_ATTR_VLANS,
	NCFG_SWCONFIG_ATTR_PORTS,
	NCFG_SWCONFIG_ATTR_PORTMAP,
	NCFG_SWCONFIG_ATTR_CPU_PORT,
	NCFG_SWCONFIG_ATTR_OP_ID,
	NCFG_SWCONFIG_ATTR_OP_TYPE,
	NCFG_SWCONFIG_ATTR_OP_NAME,
	NCFG_SWCONFIG_ATTR_OP_PORT,
	NCFG_SWCONFIG_ATTR_OP_VLAN,
	NCFG_SWCONFIG_ATTR_OP_VALUE_INT,
	NCFG_SWCONFIG_ATTR_OP_VALUE_STR,
	NCFG_SWCONFIG_ATTR_OP_VALUE_PORTS,
	NCFG_SWCONFIG_ATTR_OP_VALUE_LINK,
	NCFG_SWCONFIG_ATTR_OP_DESCRIPTION,
	NCFG_SWCONFIG_ATTR_PORT
};

enum {
	NCFG_SWCONFIG_CMD_GET_SWITCH = 1,
	NCFG_SWCONFIG_CMD_NEW_ATTR,
	NCFG_SWCONFIG_CMD_LIST_GLOBAL,
	NCFG_SWCONFIG_CMD_GET_GLOBAL,
	NCFG_SWCONFIG_CMD_SET_GLOBAL,
	NCFG_SWCONFIG_CMD_LIST_PORT,
	NCFG_SWCONFIG_CMD_GET_PORT,
	NCFG_SWCONFIG_CMD_SET_PORT,
	NCFG_SWCONFIG_CMD_LIST_VLAN,
	NCFG_SWCONFIG_CMD_GET_VLAN,
	NCFG_SWCONFIG_CMD_SET_VLAN
};

/* An attribute's value type, as `LIST_*` says it. */
typedef enum {
	NCFG_SWCONFIG_TYPE_UNSPEC = 0,
	NCFG_SWCONFIG_TYPE_INT,
	NCFG_SWCONFIG_TYPE_STRING,
	NCFG_SWCONFIG_TYPE_PORTS,
	NCFG_SWCONFIG_TYPE_LINK,
	NCFG_SWCONFIG_TYPE_NOVAL
} ncfg_swconfig_type_t;

/* A port in a VLAN's list: SWITCH_PORT_ID and SWITCH_PORT_FLAG_TAGGED. */
#define NCFG_SWCONFIG_PORT_ID     1
#define NCFG_SWCONFIG_PORT_TAGGED 2

/* The core's own attributes, numbered from SWITCH_ATTR_DEFAULTS_OFFSET. */
#define NCFG_SWCONFIG_GLOBAL_APPLY 0x1000u
#define NCFG_SWCONFIG_GLOBAL_RESET 0x1001u
#define NCFG_SWCONFIG_VLAN_PORTS   0x1000u

/* IFNAMSIZ, for the switch's name and the alias the driver gives. */
#define NCFG_SWCONFIG_NAME_MAX 16u

/* More than any switch swconfig drives has: the MT7628's has 7, ar8327 7. */
#define NCFG_SWCONFIG_PORTS_MAX 32u

typedef struct {
	uint32_t id;
	char     device[NCFG_SWCONFIG_NAME_MAX];
	char     alias[NCFG_SWCONFIG_NAME_MAX];
	char     driver[64];
	uint32_t vlans;
	uint32_t ports;
	uint32_t cpu_port;
} ncfg_swconfig_switch_t;

typedef struct {
	uint32_t             id;
	ncfg_swconfig_type_t type;
	char                 name[64];
} ncfg_swconfig_attr_t;

typedef struct {
	uint32_t id;
	int      tagged;
} ncfg_swconfig_port_t;

typedef struct {
	ncfg_swconfig_port_t ports[NCFG_SWCONFIG_PORTS_MAX];
	size_t               count;
} ncfg_swconfig_ports_t;

/* `GET_SWITCH` as a dump: every switch, one reply each. */
int ncfg_swconfig_switches_request(ncfg_buf_t *out, const ncfg_genl_family_t *family,
    uint32_t seq, char *err, size_t err_size);
int ncfg_swconfig_switch_parse(const void *payload, size_t length, ncfg_swconfig_switch_t *out,
    char *err, size_t err_size);

/* `LIST_GLOBAL` or `LIST_VLAN` of one switch: one reply message per attribute. */
int ncfg_swconfig_list_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    uint32_t switch_id, int command, char *err, size_t err_size);
int ncfg_swconfig_attr_parse(const void *payload, size_t length, ncfg_swconfig_attr_t *out,
    char *err, size_t err_size);

/*
 * `GET_GLOBAL` (vlan ignored) or `GET_VLAN` of one attribute, and its answer:
 * an integer, or a port list into `ports`. A reply holding neither is refused.
 */
int ncfg_swconfig_get_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    uint32_t switch_id, int command, uint32_t vlan, uint32_t attr_id, char *err, size_t err_size);
int ncfg_swconfig_value_parse(const void *payload, size_t length, uint32_t *integer,
    ncfg_swconfig_ports_t *ports, int *is_ports, char *err, size_t err_size);

/*
 * `SET_GLOBAL` or `SET_VLAN`: an integer, a port list, or neither (`apply`,
 * `reset`), as the attribute's type wants. `ports` NULL and `integer` NULL is
 * the last.
 */
int ncfg_swconfig_set_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t seq,
    uint32_t switch_id, int command, uint32_t vlan, uint32_t attr_id, const uint32_t *integer,
    const ncfg_swconfig_ports_t *ports, char *err, size_t err_size);

/*
 * A port list as OpenWrt writes it: numbers, a `t` after a tagged one, apart
 * by spaces -- "0 2 3 4 6t". Each port once, below NCFG_SWCONFIG_PORTS_MAX.
 * `format` writes the same, ports in the order held.
 */
int ncfg_swconfig_ports_parse(const char *text, ncfg_swconfig_ports_t *out, char *err,
    size_t err_size);
void ncfg_swconfig_ports_format(const ncfg_swconfig_ports_t *ports, char *out, size_t out_size);

/* The same ports, tagged alike, in any order. */
int ncfg_swconfig_ports_equal(const ncfg_swconfig_ports_t *a, const ncfg_swconfig_ports_t *b);

/*
 * Where the table netcfgd last set on switch NAME is kept: RUN_DIR/swconfig/NAME,
 * one line a VLAN, in the document's spelling. In the run directory, so a
 * reboot -- after which the switch holds what the start loaded -- empties it
 * and the next plan sets the table again. 1 with the path; 0 where it does not
 * fit or the name could climb out of the directory.
 */
int ncfg_swconfig_applied_path(const char *run_dir, const char *name, char *out, size_t out_size);

#endif
