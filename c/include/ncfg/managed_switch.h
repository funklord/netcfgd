/*
 * managed_switch.h -- a managed Ethernet switch, read and set over SNMP
 * (project.md 10.1117).
 *
 * WHAT IT IS FOR
 *   A `managed_switch` block names a switch that cannot run netcfgd and says
 *   what its VLANs, ports and system strings are to be; the host whose
 *   document holds the block reads the switch and sets it, over the SNMP
 *   engine of 10.1116. This is the half that speaks to the switch: one
 *   switch's state read from its MIBs, and moved to a wanted state in an
 *   order switches accept.
 *
 * THE MIBS ARE THE STANDARD ONES
 *   Q-BRIDGE-MIB (RFC 4363) for VLANs and PVIDs, BRIDGE-MIB for which
 *   interface a bridge port is, IF-MIB for names, aliases, admin state and link,
 *   POWER-ETHERNET-MIB (RFC 3621) for PoE, SNMPv2-MIB for the system
 *   strings. Writable Q-BRIDGE is the norm on HPE ProCurve, FASTPATH
 *   (Netgear M-series, Ubiquiti EdgeSwitch) and older Radlan smart switches;
 *   Cisco Catalyst and TP-Link JetStream configure VLANs only through their
 *   own MIBs, and are not served here (10.1117 names them next). A switch
 *   that refuses the standard tables is said to, by its sysObjectID.
 *
 * PORTS ARE NAMED BY THE SWITCH'S ifName
 *   As the switch's own walk reports them -- "1", "0/3", "gi1/0/4" -- and
 *   mapped here to the bridge port Q-BRIDGE's PortLists number and the PoE
 *   index. A VLAN's ports are written as `swconfig`'s are (10.1094): its VID,
 *   a colon, the ports, `t` after a tagged one -- "10: 1 2 3 24t".
 *
 * IT BLOCKS
 *   Every call here waits on the network. The daemon calls it off its loop
 *   (observe/managed_switch.c keeps what was read); `ncfg` waits.
 */
#ifndef NCFG_MANAGED_SWITCH_H
#define NCFG_MANAGED_SWITCH_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/secrets.h"
#include "ncfg/snmp.h"

/* The most ports and VLANs one switch's state holds: a 48-port switch with
 * its LAGs and interfaces is a few hundred interfaces. */
#define NCFG_MSW_PORTS_MAX 1024u
#define NCFG_MSW_VLANS_MAX 4094u
/* A PortList's octets: 4096 bridge ports. */
#define NCFG_MSW_PORTLIST_MAX 512u
#define NCFG_MSW_NAME_MAX  65u   /* an ifName, as this keeps it */
#define NCFG_MSW_ALIAS_MAX 65u   /* ifAlias is up to 64 octets */
#define NCFG_MSW_VLAN_NAME_MAX 33u
#define NCFG_MSW_TEXT_MAX 256u   /* sysName, sysLocation, sysContact */

typedef struct {
	char     name[NCFG_MSW_NAME_MAX];
	uint32_t if_index;
	uint32_t bridge_port; /* 0: not a bridge port */
	char     alias[NCFG_MSW_ALIAS_MAX];
	int      enabled;     /* ifAdminStatus up 1, down 0; -1 unread */
	int      link;        /* ifOperStatus up 1, no link 0; -1 unread or unknown */
	int      poe;         /* pethPsePortAdminEnable 1 or 0; -1 no PoE row */
	uint32_t poe_group;
	uint32_t poe_index;
	uint32_t pvid;        /* 0 where the port has no dot1qPvid */
} ncfg_msw_port_t;

typedef struct {
	uint32_t vid;
	char     name[NCFG_MSW_VLAN_NAME_MAX];
	uint8_t  egress[NCFG_MSW_PORTLIST_MAX];
	uint8_t  untagged[NCFG_MSW_PORTLIST_MAX];
	int      row_status;  /* RFC 2579: active 1 */
} ncfg_msw_vlan_t;

typedef struct {
	char             object_id[160]; /* sysObjectID, dotted */
	char             system_name[NCFG_MSW_TEXT_MAX];
	char             location[NCFG_MSW_TEXT_MAX];
	char             contact[NCFG_MSW_TEXT_MAX];
	/* Whether dot1qVlanStaticTable answered with rows: a switch with none
	 * does not take VLANs over the standard MIB. */
	int              standard_vlans;
	/* The PortList length the agent writes, in octets. */
	size_t           list_length;
	ncfg_msw_port_t *ports;
	size_t           port_count;
	ncfg_msw_vlan_t *vlans;   /* by VID */
	size_t           vlan_count;
} ncfg_msw_state_t;

/* How to reach a switch, and the secrets as bytes the caller resolved. */
typedef struct {
	const char       *name;       /* the block's label, for messages */
	const char       *address;
	uint16_t          port;       /* 0: 161 */
	int               version;    /* 2 or 3 */
	const char       *user;
	ncfg_snmp_auth_t  auth;
	ncfg_snmp_priv_t  priv;
	const uint8_t    *auth_password;
	size_t            auth_password_length;
	const uint8_t    *priv_password;
	size_t            priv_password_length;
	const uint8_t    *community;
	size_t            community_length;
	int               timeout_ms; /* 0: 1000 */
	int               retries;    /* 0: 1 */
} ncfg_msw_target_t;

/*
 * What a switch is to become. Each line is the document's spelling, so the
 * plan's op carries them as they are:
 *   vlans       "VID: PORTS" for a VLAN to hold exactly those ports, or "VID:"
 *               for one that must not exist;
 *   vlan_names  "VID: NAME";
 *   ports       "NAME\tE\tP\tA": E and P each "-" (left as it is), "0" or "1"
 *               for admin state and PoE, A "-" or "=" and the alias.
 * NULL strings among system_name, location and contact are left as they are.
 */
typedef struct {
	const char *const *vlans;
	size_t             vlan_count;
	const char *const *vlan_names;
	size_t             vlan_name_count;
	const char *const *ports;
	size_t             port_count;
	const char        *system_name;
	const char        *location;
	const char        *contact;
	int                save;
} ncfg_msw_want_t;

ncfg_snmp_session_t *ncfg_msw_open(const ncfg_msw_target_t *target, char *err, size_t err_size);

/* Everything above, read. 1, or 0 with ERR; *OUT freed with ncfg_msw_state_free. */
int  ncfg_msw_read(ncfg_snmp_session_t *session, const char *name, ncfg_msw_state_t *out, char *err,
    size_t err_size);
void ncfg_msw_state_free(ncfg_msw_state_t *state);

const ncfg_msw_port_t *ncfg_msw_port_named(const ncfg_msw_state_t *state, const char *name);
const ncfg_msw_vlan_t *ncfg_msw_vlan(const ncfg_msw_state_t *state, uint32_t vid);
/* A VLAN as "VID: PORTS", ports by name in bridge-port order, `t` after a
 * tagged one; a VLAN with no port is "VID:". */
void ncfg_msw_vlan_text(const ncfg_msw_state_t *state, const ncfg_msw_vlan_t *vlan, ncfg_buf_t *out);

/* PortList bits: octet 1 holds ports 1..8, its most significant bit port 1. */
int  ncfg_msw_bit(const uint8_t *list, uint32_t port);
void ncfg_msw_bit_set(uint8_t *list, uint32_t port, int on);

/*
 * One "VID: PORTS" line, as the document and the op spell it. *VID, and each
 * port's name and whether tagged, into NAMES/TAGGED (up to CAP). "VID:" gives
 * *ABSENT 1 and no ports. 1, or 0 with ERR.
 */
int ncfg_msw_parse_vlan(const char *line, uint32_t *vid, int *absent, char (*names)[NCFG_MSW_NAME_MAX],
    int *tagged, size_t cap, size_t *count, char *err, size_t err_size);

/*
 * Move the switch to WANT, in the order switches accept, one SetRequest a
 * step and the state read again after each: VLANs created, named, new
 * members added tagged, PVIDs, old untagged memberships left, untagged set,
 * members not wanted removed, VLANs destroyed; then aliases, PoE and admin
 * state, the system strings, and a save where asked and known. STATE is the
 * switch as last read, and is the switch as read at the end on return. 1, or
 * 0 with ERR naming the step and what the switch said.
 */
int ncfg_msw_converge(ncfg_snmp_session_t *session, const char *name, ncfg_msw_state_t *state,
    const ncfg_msw_want_t *want, char *err, size_t err_size);

/*
 * A `managed_switch` block's switch reached (connect.c): its secret
 * references resolved through SECRETS, a session opened, the secrets dropped.
 * NULL with ERR, which names references and never values.
 */
ncfg_snmp_session_t *ncfg_msw_connect(const ncfg_managed_switch_t *sw,
    const ncfg_secret_resolver_t *secrets, char *err, size_t err_size);
/* What an apply read last of SW's switch, kept for the observation that follows
 * it (observe/managed_switch.c), so the plan after an apply sees the switch as
 * the apply left it. */
void ncfg_observe_managed_switch_remember(const ncfg_managed_switch_t *sw,
    const ncfg_msw_state_t *state);
/* What identifies the switch a block reaches -- address, port, version, user
 * -- so that what was read of one is not taken for another's. */
int ncfg_msw_key(const ncfg_managed_switch_t *sw, char *out, size_t out_size);

/*
 * The save a switch of this sysObjectID is known to have -- "agentSaveConfig
 * (FASTPATH)" and the like -- or NULL where none is known. Read from vendor
 * documents, untested on the hardware (10.1117).
 */
const char *ncfg_msw_save_known(const char *object_id);

/*
 * WHAT THE SWITCH HEARS ON ITS PORTS (lldp.c, project.md 10.1118)
 *   LLDP-MIB's remote table (IEEE 802.1AB-2005, 1.0.8802.1.1.2), or
 *   LLDP-V2-MIB's (802.1AB-2009, 1.3.111.2.802.1.1.13) where the first answers
 *   nothing: one row for each neighbour a port heard, read only. A local port
 *   is named by the switch's ifName, as the rest of this file names ports.
 */
#define NCFG_MSW_NEIGHBOURS_MAX 1024u
#define NCFG_MSW_LLDP_ID_MAX    160u /* an ID of up to 255 octets, shown shortened */

typedef struct {
	/* The local port's ifName, or "lldp port N" where the switch's tables do
	 * not say which interface its LLDP port N is. */
	char     local_port[NCFG_MSW_NAME_MAX];
	uint32_t local_number;   /* lldpRemLocalPortNum, or lldpV2RemLocalIfIndex */
	uint32_t remote_index;   /* lldpRemIndex */
	char     chassis[NCFG_MSW_LLDP_ID_MAX];  /* by its subtype: "mac 02:..." */
	char     port_id[NCFG_MSW_LLDP_ID_MAX];
	char     port_description[NCFG_MSW_TEXT_MAX];
	char     system_name[NCFG_MSW_TEXT_MAX];
	int      version;        /* 1 for LLDP-MIB, 2 for LLDP-V2-MIB */
} ncfg_msw_neighbour_t;

/*
 * Every neighbour the switch's LLDP agent holds, sorted by local port and
 * remote index, into *OUT (freed by the caller with free()). STATE, as
 * ncfg_msw_read gave it, names the local ports; NULL leaves them numbered.
 * A switch with neither MIB has none: 1 with *COUNT 0, and the reason in
 * NOTE where one is given. 1, or 0 with ERR.
 */
int ncfg_msw_neighbours(ncfg_snmp_session_t *session, const char *name, const ncfg_msw_state_t *state,
    ncfg_msw_neighbour_t **out, size_t *count, char *note, size_t note_size, char *err, size_t err_size);

/*
 * An LLDP chassis or port ID as text, by its subtype (LldpChassisIdSubtype
 * when CHASSIS, else LldpPortIdSubtype): "mac 02:00:00:00:00:01", "ip
 * 192.0.2.7", "name eth0", "local 17", ... and "hex ..." for what the subtype
 * does not make text of. Bounded by OUT_SIZE.
 */
void ncfg_msw_lldp_id_text(int chassis, int64_t subtype, const uint8_t *bytes, size_t length, char *out,
    size_t out_size);

#endif
