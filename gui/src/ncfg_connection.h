/*
 * ncfg_connection.h -- the C client, wrapped for Qt.
 *
 * WHERE THE SEAM IS
 *   gui/project.md sec 3: connection handling, framing, the reader and the
 *   models behind interfaces/wifi/plan are in client/, in C, because a second
 *   frontend would want all of it and none of it is visual. This file is the
 *   thin layer on the Qt side of that seam: it turns the C model structs into
 *   the types a widget can use, and owns nothing else.
 *
 *   If a function here grows logic that is not "call the C layer and convert",
 *   it is on the wrong side and belongs below. The first commit walked the
 *   `status` JSON here, which was exactly that mistake; the models moved down
 *   and this file lost the walking rather than keeping it as a precedent.
 *
 * WHY NOT QLocalSocket
 *   Qt has a perfectly good unix socket class, and using it would mean the
 *   framing, the reader and the request vocabulary living here in C++ -- where
 *   an ncurses client, an Android service or a headless probe could not reach
 *   them. The transport being replaceable later (an encrypted datagram one is
 *   sec 6) is the other half: the swap happens in client/, and nothing in this
 *   directory should notice.
 */
#ifndef NCFG_CONNECTION_H
#define NCFG_CONNECTION_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QStringList>
#include <QObject>
#include <QString>

#include <functional>
#include <memory>

extern "C" {
#include "ncfg_client.h"
}

/* One row of the devices table. Qt types because it is on this side of the
 * seam; the names are netcfgd's own so that a reader of both sees one word per
 * concept. */
/*
 * The daemon's own answer to "are we connected, and to what".
 *
 * Rendered, never recomputed: `rung` and `connected` are the daemon's, and a
 * screen that second-guessed either would be the fifth copy of a rule 0243
 * exists to have one of.
 */
/* Whether a link of this category survives a filter set to `wanted`.
 *
 * Beside the row type it is about, and a free function rather than a member,
 * so it can be checked without a daemon, a window or a row -- which is the
 * only way its two awkward cases get exercised at all. See the definition.
 */
/* One row of the link list: the union of what the machine has and what the
 * document names. See ncfg_client.h for why that is two sets and not one. */
struct ncfg_inventory_row {
	QString name;
	QString category;
	/* "present", "absent" or "unknown". Three values: a hidden network cannot
	 * be found by looking, so "not in the scan" is not evidence about one, and
	 * unknown must never be drawn as absent. */
	QString presence;
	bool    configured = false;
	/* "interface" or "network": which block this row is, and so what
	 * configuring it means. A list that mixed the two without saying which
	 * sent one to the other's dialog. */
	QString subject;
	/* The radio a wifi network is running on, or empty. A network is not
	 * hardware; it runs on whichever radio joined it. */
	QString carrier;
	/* The linksets deciding about this link, joined with ", ", or empty.
	 * A member is not an independent link while its set is choosing. */
	QString sets;
	/* The bridge or bond the document makes this a port of, or empty. A
	 * port has no block of its own, so `configured` is false for it. */
	QString master;
};

bool ncfg_link_shows(const QString &category, const QString &wanted);
/* "yes", "no", or "port of br0": the links table's `configured` cell. */
QString ncfg_configured_word(bool configured, const QString &master);

/* Where one member of a linkset stands, as a view draws it. */
struct ncfg_linkset_member_row {
	QString name;
	/* What carries it: itself for an interface, the radio for a wifi network,
	 * the inner winner for a nested set. Empty where nothing does. */
	QString interface;
	/* Empty for a member that could be used, and otherwise the daemon's own
	 * word for why it cannot: "no carrier", "unjoined", "probe failed". */
	QString ineligible;
	/* Lower wins; negative where the document ranks this member against
	 * nothing. 0 is a legal metric and the strongest one. */
	int     metric = -1;
};

/* One linkset: a named group of links with one of them in use.
 *
 * The members are in the document's order, which is their ranking where two
 * metrics cannot tell them apart -- so a view redraws the list as it arrives
 * and never sorts it. */
struct ncfg_linkset_row {
	QString name;
	/* The member in use, and the link it is running on. Both empty for a set
	 * with nothing usable in it. */
	QString active;
	QString interface;
	QList<ncfg_linkset_member_row> members;
};

/* Which editor the row called `name` calls for: "network" or "interface".
 *
 * Beside `ncfg_link_shows` and for the same reason -- the decision is one
 * lookup and a default, and both of those are wrong in ways a window cannot
 * show you. See the definition.
 */
QString ncfg_link_subject(const QList<ncfg_inventory_row> &rows, const QString &name);

/* What a group's row says in place of a link state: which member it is using.
 *
 * Beside `ncfg_link_subject` and for the same reason -- a group is not a
 * kernel device and has no state of its own, so what this cell says is a
 * judgement rather than a field, and both of its wrong answers ("blank" and
 * "using something that lost") are invisible in a screenshot.
 */
QString ncfg_linkset_standing(const QList<ncfg_linkset_row> &sets, const QString &name);

/* One sentence naming what a group chose and what is wrong with the members it
 * did not choose.
 *
 * **The losers are the answer.** Which member is in use is in the row already;
 * "why am I on the modem" is answered by what is wrong with everything better,
 * and that is the sentence this builds.
 */
QString ncfg_linkset_why(const QList<ncfg_linkset_row> &sets, const QString &name);

struct ncfg_connectivity_row {
	ncfg_rung_t rung = ncfg_rung_offline;
	bool        connected = false;
	/* Empty where nothing is carrying traffic: there is no main link then. */
	QString     interface;
	/* The `network` block's id for an associated radio, the interface's own
	 * name otherwise. What to put in a tooltip. */
	QString     label;
	bool        wireless = false;
	/* A captive portal in the way (10.1029): where, and the operator's check
	 * URL, which brings up its sign-in. Empty where none stands. */
	QString     portal_interface;
	QString     portal_url;
	/* The first thing that keeps the machine from the internet (10.1152): the
	 * step, "none" where nothing is seen broken, and the daemon's own words
	 * for what it is and what to do. Empty from a daemon that does not say. */
	QString     step;
	QString     what;
	QString     advice;
};

/* `ncfg_saved_elsewhere_t`. */
struct ncfg_saved_elsewhere_row {
	QString name;
	QString from;
	QString security;
	QString state;
	QString why;
};

struct ncfg_link_row {
	QString name;
	QString kind;
	QString state;
	QString mac;
	/* The card behind it (10.1035): empty on a virtual link. */
	QString vendor;
	QString model;
	QString driver;
	/* What is using it now (10.1041), the daemon's lines joined with "; ";
	 * empty for nothing. */
	QString in_use;
	QString addresses;
	/* The prefixes an upstream delegated over this link, comma-joined;
	 * empty where none. */
	QString delegated;
	/* A tunnel turned on that stays down here (10.1186), as `ncfg_link_t` has it. */
	QString held_off;
	QString held_off_at;
	int     mtu = 0;
	/* Whether the wifi tab should offer this one. Answered below the seam so
	 * that the rule lives with the other models rather than in a table. */
	bool    wireless = false;
	/* The one radio of several that the tray is about, as `ncfg_link_t` has it. */
	bool    main_radio = false;
	/* What kind of thing this link is, as the daemon decided: "ethernet",
	 * "wifi", "bridge", "tunnel", ... Empty from a daemon that does not report
	 * one, which the filter treats as "show it" rather than as a fault.
	 *
	 * Not worked out here, and that is the point: `kind` is empty for every
	 * real card, so wired, wireless and loopback are one value there, and the
	 * rule also needs the document to know a modem. One rule in the daemon
	 * beats three in three front ends, where the wrong one drops rows from a
	 * filtered list without saying so. */
	QString category;
	/* Whether a default route in the main table leaves through this link.
	 * The last thing observable without sending a packet, and the reason the
	 * tray can say "connected" rather than "associated". */
	bool    default_route = false;
	/* The configured network this radio joined, empty where there is none.
	 * The document's id, resolved by netcfgd rather than here: a network
	 * named by BSSID has no SSID a screen could match on. It is also what
	 * decides this link's route metric (0153). */
	QString network;
	/* What the driver negotiated: Mb/s, 0 where unknown, and "full", "half"
	 * or "" (10.922). */
	int     speed = 0;
	QString duplex;
};

/*
 * The state cell for a link: its word, and the speed the driver negotiated
 * where it says one -- `up, 1000 Mb/s`, `up, 100 Mb/s half`. Full duplex is
 * not said, being what every link a person meets is; half is, being the
 * mismatch worth seeing. In the state cell rather than a column of its own,
 * because a new column is what truncated the MAC once.
 */
QString ncfg_link_state_shown(const ncfg_link_row &link);

/*
 * The addresses cell for a link: its addresses, and what an upstream
 * delegated over it, said as delegated rather than mixed in -- a delegated
 * prefix is not an address on this link, it is what the router hands on.
 */
QString ncfg_link_addresses_shown(const ncfg_link_row &link);
/* A config file's string, quoted and escaped as its lexer reads one. */
QString ncfg_config_quoted(const QString &text);
/* Why a tunnel that is on is down where this machine is (10.1186), a few words for a menu
 * or a table; empty where none is held off. */
QString ncfg_link_held_off_shown(const ncfg_link_row &link);

/*
 * The hardware cell for a link (10.1035): who made its card and what it is,
 * short -- "Mellanox MT27520 Family [ConnectX-3 Pro]" -- and in `*full`, for a
 * tooltip, the names as the database has them and the driver. Empty on a
 * virtual link.
 */
QString ncfg_link_hardware_shown(const ncfg_link_row &link, QString *full = nullptr);
/* What uses a link, short for a cell ("nfs server (2)", "nfs mount"), with
 * every line and what it means for an apply in `full`. Empty for nothing. */
QString ncfg_link_in_use_shown(const ncfg_link_row &link, QString *full = nullptr);

/*
 * One saved wireless network, as the document describes it.
 *
 * Separate from `ncfg_access_point_row`, which is what a scan found: a
 * configured network out of range appears in this list and in no scan, which
 * is exactly the case that had nowhere to be shown.
 */
/*
 * One link-detection script, as netcfgd sees it.
 *
 * `editable` is whether netcfgd would overwrite this file. A shipped example
 * is not edited in place: an edit becomes a copy in /etc of the same name,
 * which shadows it.
 */
struct ncfg_probe_row {
	QString name;
	QString directory;
	QString text;
	bool    editable = false;
};

/*
 * One profile the machine could be switched to.
 *
 * `shipped` says it came from the factory directory rather than /etc. An
 * operator's copy of a shipped profile reads as theirs, because theirs is
 * what layers on top.
 */
struct ncfg_profile_row {
	QString name;
	bool    shipped = false;
	/* What choosing it does, in a sentence; empty where it says nothing. */
	QString about;
};

/*
 * One modem device: what the document asks for, and what is in force.
 *
 * `sim` and `selected` are separate because they answer different questions.
 * The first is the operator's ordered preference and never moves on its own;
 * the second is where netcfgd has got to, which changes when a probe says a
 * source does not work. A view showing only one of them would either not say
 * what was asked for, or describe a machine that is not the machine.
 */
/* A SIM source and the card a helper read while the module was on it. The
 * ICCID is the only reliable way to tell which source a muxed board is
 * reading -- the mux sits outside the module, so it cannot be asked. */
struct ncfg_sim_card {
	QString source;
	QString iccid;
};

struct ncfg_modem_row {
	QString     device;
	QStringList sim;
	QString     selected;
	QString     apn;
	/* netcfgd has moved the selection and the link has not been cycled yet:
	 * it wants the other SIM rather than being on it. */
	bool        cycle_pending = false;
	/* "yes" on another operator's network, "held" kept from it, or empty. */
	QString     roaming;
	/* Not one per entry in `sim`: a source netcfgd has never been on has no
	 * card, because learning what is in the other socket costs a switch. */
	QList<ncfg_sim_card> cards;
};

/*
 * One person who may log in to the estate's networks (project.md 10.954).
 * `attributes` is whole, as fuzznet keeps it: a VLAN changed here keeps what
 * another consumer wrote beside it.
 */
struct ncfg_login_row {
	QString principal; /* `login:alice` */
	QString attributes;
	int     vlan = 0; /* 0 for none */

	/* `alice` for the estate's own kind, whose source goes without saying;
	 * any other principal whole. */
	QString name() const;
	/* The attributes that are not the VLAN. */
	QString others() const;
	/* The principal a typed name means; false for none or one too long. */
	static bool principal_for(const QString &typed, QString *out);
};

/* A device's certificate, which logs its person in with no password (10.956). */
struct ncfg_login_device_row {
	QString principal;
	QString print; /* its SHA-256, 64 digits: what fuzznet knows it by */
	QString label; /* which device, or empty */
};

/*
 * One station associated with an access point netcfgd runs (project.md
 * 10.603): who, from the lease netcfgd's own DHCP server gave it where it gave
 * one, and how well it is connected. A number hostapd could not read is -1 or
 * absent, never a zero nobody measured.
 */
struct ncfg_station_row {
	QString   address;
	QString   hostname;
	QString   ipv4;
	/* Who it logged in as, where the access point asks a RADIUS server
	 * (10.948); empty elsewhere. */
	QString   user;
	bool      authorized = false;
	/* On the access point's list, read under `access_control`. */
	bool      listed = false;
	bool      has_signal = false;
	int       signal = 0;
	long long connected_seconds = -1;
	long long inactive_msec = -1;
	long long rx_bytes = -1;
	long long tx_bytes = -1;

	/* What is surprising about this station under `policy`, in the words
	 * `ncfg wifi clients` uses: a listed station is expected under
	 * `allow` and should be impossible under `deny`, so the same flag is
	 * the anomaly under one policy and the normal case under the other.
	 * Empty for a station with nothing to say about it. */
	bool anomalous(const QString &policy) const
	{
		return (policy == QLatin1String("deny") && listed) ||
		    (policy == QLatin1String("allow") && !listed);
	}
	QString state(const QString &policy) const
	{
		if (policy == QLatin1String("deny") && listed) {
			return QStringLiteral("on the deny list and still connected");
		}
		if (policy == QLatin1String("allow") && !listed) {
			return QStringLiteral("not on the allow list and still connected");
		}
		if (!authorized) {
			return QStringLiteral("associated, not authorized");
		}
		return QString();
	}
};

/* One routing rule. `selector` is the matching half as one string: a rule with
 * six of the eight selectors set is unreadable as six columns, most of them
 * empty on every other row. */
struct ncfg_rule_row {
	QString id;
	int     priority = 0;
	QString family;
	/* The selectors joined, for the column. The fields below are the same
	 * facts as themselves, for the editor -- parsing the phrase back apart
	 * would be a second reader of one thing. */
	QString selector;
	QString action;
	QString table;
	QString from;
	QString to;
	QString iif;
	QString oif;
	/* -1 where the document states none. 0 is a legal mark and a legal prefix
	 * length -- `suppress_prefixlength = 0` is the rule that drops a table's
	 * default route, which is the commonest use of it. */
	int     fwmark = -1;
	int     fwmask = -1;
	int     suppress_prefixlength = -1;
	bool    l3mdev = false;
	/* `invert = true`: matches what the selectors do not. */
	bool    invert = false;
};

/* One firewall rule (0294), as the editor carries it. Lists are their members
 * as separate strings; `protocol` is `any` where the rule names none, and
 * `stations` holds a host list as `@host_list:NAME`, as the key is written. */
struct ncfg_firewall_rule_row {
	QString     name;
	QString     action;
	QString     protocol;
	QList<int>  ports;
	/* "LOW-HIGH" each (0331), written after the single ports. */
	QStringList port_ranges;
	QStringList from;
	QStringList to;
	QString     interface;
	QString     out_interface;
	QStringList states;
	QStringList stations;
	/* The schedule as written (10.663), empty where the rule has none. */
	QString     hours;
	QStringList days;
	bool        translated = false;
	/* `over` (10.885): a drop's per-source rate, "8/900s", empty for none;
	 * or bytes a second per address as the language writes it, "5mbit",
	 * counted per destination where `over_by_destination` (10.1009). */
	QString     over;
	bool        over_by_destination = false;
	/* `log = true` (0330). */
	bool        log = false;
	/* `reset = true` (0332). */
	bool        reset = false;
	/* ICMP types (0333), as numbers. */
	QList<int>  icmp_types;
	/* What the packet must not be (0345), as the document keeps each list:
	 * ports and ranges as text, ICMP types as numbers, protocols as words. */
	QStringList not_from;
	QStringList not_to;
	QStringList not_ports;
	QStringList not_interfaces;
	QStringList not_out_interfaces;
	QStringList not_mac;
	QList<int>  not_icmp_types;
	QStringList not_protocols;
	/* Source ports and the ones excluded (10.997), "N" or "LOW-HIGH". */
	QStringList source_ports;
	QStringList not_source_ports;
	/* A reject's answer (10.998), empty for port-unreachable. */
	QString     reject_with;
	QString     to_type; /* local, broadcast or multicast, 10.1062 */
	/* TCP flags that must be set, and clear (10.999). */
	QStringList tcp_flags;
	QStringList not_tcp_flags;
	/* A rate for the whole rule, within or past it (10.1000). */
	QString     limit;
	QString     limit_over;
	/* `ct count over N` per source, 0 for none (10.1001). */
	int         connections_over = 0;
	/* Who sent it, and who it must not be (10.1002). */
	QString     user;
	QString     group;
	QStringList not_users;
	QStringList not_groups;
	/* Marks and DSCP matched and set (0346); a DSCP -1 for none. */
	QString     mark;
	QString     ct_mark;
	int         dscp = -1;
	QString     set_mark;
	QString     set_ct_mark;
	QString     set_class; /* `DEVICE:CLASS`, 10.1008 */
	QString     jump;      /* where a jump or goto goes, 10.1011 */
	bool        restore_mark = false;
	bool        save_mark = false;
	int         set_dscp = -1;
	bool        notrack = false;
	bool        spoofed = false; /* the reverse-path check, 10.1013 */
};

/* One slot (0340), carried so a Save keeps it: the tab has no editor for
 * one yet. `timeout` is seconds, 0 for none. */
struct ncfg_firewall_slot_row {
	QString name;
	QString action;
	QString match;
	long    timeout = 0;
};

struct ncfg_firewall_chain_row {
	QString                       policy;
	QList<ncfg_firewall_rule_row> rules;
	/* Not `slots`, which Qt defines as a macro. */
	QList<ncfg_firewall_slot_row> slot_list;
};

/* `present` false where the document has no `firewall` block, which is not
 * three chains accepting everything: netcfgd then writes no filter chains. */
struct ncfg_firewall_settings {
	bool                    present = false;
	ncfg_firewall_chain_row input;
	ncfg_firewall_chain_row forward;
	ncfg_firewall_chain_row output;
	/* The mangle chains (0346): written where the document has them, or
	 * where a rule or a dropping policy is put there. */
	bool                    has_prerouting = false;
	ncfg_firewall_chain_row prerouting;
	bool                    has_postrouting = false;
	ncfg_firewall_chain_row postrouting;
	/* The presets used (0341). Their rules are in the chains, named
	 * `PRESET/RULE`, and are written by the preset, not by a Save here. */
	QStringList             presets;
	/* What it took the place of (10.1057), written back as it was. */
	QStringList             replaces;
	/* The firewall's own chains (10.1011), by name: rules, no policy. */
	struct own_chain {
		QString                 name;
		ncfg_firewall_chain_row chain;
	};
	QList<own_chain>        own_chains;
};

/* What filters this machine besides netcfgd (10.1034). */
struct ncfg_firewall_elsewhere_rows {
	QStringList neighbours;
	QStringList input_droppers;
	QStringList forward_droppers;
	QStringList legacy4;
	QStringList legacy6;
};

/* One host list (10.591): its name and its members, as written. */
struct ncfg_host_list_row {
	QString     name;
	QStringList mac;
	/* Its addresses and networks (10.1005). */
	QStringList addresses;
	/* The files more are read from and their pins (10.1017), kept as read. */
	QStringList files;
	QStringList sha256;
};

/* One zone (10.927, 10.928): the zones it reaches, and each client's cap as
 * written, empty where none. */
struct ncfg_zone_row {
	QString     name;
	QStringList reach;
	QString     client_limit;
	QStringList hosts; /* by address, wherever they are (10.930) */
	QStringList clients; /* by MAC, followed through their leases (10.934) */
};

/*
 * A managed switch this host sets (10.1117, 10.1123): the block, and beside it
 * what the daemon last read of the switch. Secrets are references,
 * "@secret:NAME". What the block leaves to the switch is a `has_` false or a
 * choice of -1, never an empty value, so a Save writes back only what it read.
 */
struct ncfg_switch_port_block_row {
	QString name;
	bool    has_alias = false;
	QString alias;
	int     enabled = -1; /* -1 leaves it, else 0 or 1 */
	int     poe = -1;
};

struct ncfg_switch_port_seen_row {
	QString name;
	QString alias;
	int     enabled = -1; /* ifAdminStatus 1, 0, -1 unread */
	int     link = -1;    /* ifOperStatus 1, 0, -1 */
	int     poe = -1;     /* 1, 0, -1 none */
	int     pvid = 0;
};

struct ncfg_switch_neighbour_row {
	QString port;
	QString system_name;
	QString port_id;
	QString port_description;
	QString chassis;
};

struct ncfg_managed_switch_row {
	QString     name;
	QString     address;
	int         port = 0;
	QString     snmp_version;
	QString     snmp_user;
	QString     snmp_auth;
	QString     snmp_privacy;
	QString     auth_secret;
	QString     privacy_secret;
	QString     community_secret;
	bool        has_system_name = false;
	QString     system_name;
	bool        has_location = false;
	QString     location;
	bool        has_contact = false;
	QString     contact;
	QStringList vlans;      /* "VID: PORTS", `t` after a tagged one */
	QStringList vlan_names; /* "VID: NAME" */
	int         management_vlan = 0;
	QStringList uplinks;
	QList<ncfg_switch_port_block_row> ports;
	bool        save = false;

	bool        observed = false;
	bool        reachable = false;
	QString     note;
	int         age = 0;
	QString     object_id;
	QString     seen_system_name;
	QString     seen_location;
	QString     seen_contact;
	bool        standard_vlans = false;
	QString     save_known;
	QStringList seen_vlans;
	QStringList seen_vlan_names;
	QList<ncfg_switch_port_seen_row> seen_ports;
	QList<ncfg_switch_neighbour_row> neighbours;
	QString     neighbours_note;
};

/* A UniFi controller this host sets (10.1114, 10.1123), the same way. */
struct ncfg_unifi_vlan_row {
	QString name;
	int     id = 0;
	int     enabled = -1;
};

struct ncfg_unifi_access_point_row {
	QString     name;
	QString     vlan;       /* empty: the native network */
	QStringList bands;
	int         enabled = -1;
	int         hidden = -1;
	int         fast_roaming = -1;
	int         steering = -1;
	int         isolate_stations = -1;
	QString     security;   /* open, owe or psk */
	QString     passphrase; /* a psk's, "@secret:NAME" */
	QString     proto;      /* a psk's: wpa2, wpa3, or wpa2+wpa3 or empty for the default */
};

struct ncfg_unifi_network_seen_row {
	QString name;
	QString management;
	int     vlan_id = 0;
	bool    enabled = false;
};

struct ncfg_unifi_broadcast_seen_row {
	QString name;
	QString security;
	QString vlan;
	QString bands;
	bool    enabled = false;
	bool    hidden = false;
	bool    steering = false;
	bool    isolate_stations = false;
	bool    fast_roaming = false;
	int     passphrase_matches = -1;
};

struct ncfg_unifi_device_seen_row {
	QString name;
	QString model;
	QString mac_address;
	QString address;
	QString state;
	QString firmware;
	bool    firmware_updatable = false;
};

/* The private API's rows, read only (10.1115): an empty string and -1 are
 * what the controller did not give. */
struct ncfg_unifi_radio_seen_row {
	QString device;
	QString device_name;
	QString radio;
	QString band;
	int     channel = -1;
	int     clients = -1;
	int     utilisation = -1;
};

struct ncfg_unifi_bssid_seen_row {
	QString device;
	QString device_name;
	QString bssid;
	QString essid;
	QString radio;
	QString band;
	int     channel = -1;
	int     clients = -1;
};

struct ncfg_unifi_port_seen_row {
	QString     device;
	QString     device_name;
	int         port = -1;
	QString     name;
	int         link = -1;
	int         speed = -1;
	int         poe_capable = -1;
	QString     poe_mode;
	QString     poe_watts;
	QString     networks_from; /* "override", or the port profile's name */
	QString     native;
	QString     tagging;
	QStringList tagged;
	QStringList excluded;
};

struct ncfg_unifi_row {
	QString name;
	QString url;
	QString api_key;
	QString certificate;
	QString site;
	QList<ncfg_unifi_vlan_row>         vlans;
	QList<ncfg_unifi_access_point_row> access_points;

	bool        observed = false;
	bool        reached = false;
	QString     problem;
	QString     version;
	int         certificate_matches = -1; /* 1, 0, -1 cannot say */
	QString     presented;
	QList<ncfg_unifi_network_seen_row>   networks;
	QList<ncfg_unifi_broadcast_seen_row> broadcasts;
	QList<ncfg_unifi_device_seen_row>    devices;
	QString     devices_problem;
	QStringList owned;
	bool        private_read = false;
	QString     private_note;
	QList<ncfg_unifi_radio_seen_row> radios;
	QList<ncfg_unifi_bssid_seen_row> bssids;
	QList<ncfg_unifi_port_seen_row>  ports;
};

/* One 802.11s mesh (10.588). `channel` -1 where unset; `credential` the
 * reference as written; `unmodelled` what the editor cannot carry. */
struct ncfg_mesh_row {
	QString id;
	QString device;
	int     channel = -1;
	QString band;
	QString security;
	QString credential;
	QString unmodelled;
};

/* One block list (0305): lists space-joined. */
struct ncfg_block_list_row {
	QString name;
	QString domain;
	QString file;
	QString url;
	QString allow;
};

/* One local DNS record (0303): lists space-joined, text empty and numbers
 * -1 where unset. */
struct ncfg_dns_record_row {
	QString name;
	QString address;
	QString cname;
	QString mx;
	int     preference = -1;
	QString txt;
	QString srv;
	int     port = -1;
	int     priority = -1;
	int     weight = -1;
	QString forward;
};

/* One lease a netcfgd DHCP server holds (0303). `expires` a Unix time, 0
 * for never; `mac` empty for a DHCPv6 lease. */
/* One written rule's counters, its kernel rules summed (10.901). */
/* iptables' firewall as a `firewall` block: empty `text` where there is
 * nothing to take over; what has no equal, "RULE -- WHY" each; and what to know
 * before deciding. */
struct ncfg_firewall_import_rows {
	QString     text;
	QString     name; /* the drop-in to store it as: `firewall`, or `translation` (10.1066) */
	QStringList left;
	QStringList notes;
};

/* One line of the daemon's log (10.1167). */
struct ncfg_log_row {
	qint64  at_ms = 0;
	QString level;
	QString subsystem;
	QString text;
};

/* What one device moved over the internet (10.1177). No address is the machine itself. */
struct ncfg_traffic_row {
	QString address;
	QString mac;
	QString name;
	qint64  down = 0;
	qint64  up = 0;
	qint64  connections = 0;
};

struct ncfg_traffic_look {
	qint64                  over_ms = 0; /* 0: nothing to compare with yet */
	qint64                  uncounted = 0;
	QList<ncfg_traffic_row> devices;
};

struct ncfg_firewall_count_row {
	qulonglong packets = 0;
	qulonglong bytes = 0;
	/* A slot's members (0340), empty for a rule. */
	QStringList members;
};

struct ncfg_lease_row {
	QString   interface;
	QString   address;
	QString   mac;
	QString   hostname;
	long long expires = 0;
};

/* One reservation of a DHCP server's, and the interface that serves it. */
struct ncfg_reserved_row {
	QString interface;
	QString name;
	QString mac;
	QString address;
};

/* One port UPnP has mapped for a client (10.675). */
struct ncfg_mapping_row {
	QString   protocol;
	long long external_port = 0;
	QString   address;
	long long internal_port = 0;
	long long expires = 0;
	QString   description;
};

struct ncfg_bluetooth_row {
	QString id;
	QString address;
	QString profile;
	bool    autoconnect = false;
};

/* One hook, flattened across interfaces: a hook belongs to an interface, but
 * the question is "what runs on this machine, and when". */
struct ncfg_hook_row {
	QString interface;
	QString phase;
	QString path;
};

/* One hook script: the program, rather than the reference to it.
 *
 * The row above is what the document says and is all a list needs. This is
 * what the file holds, which is what an editor needs and what no document
 * carries -- a document that could hold shell would be remote code execution
 * with extra steps, so the compiler materialises the body and keeps the path.
 *
 * `readable` false means netcfgd could not open the file it names. The text is
 * then empty, which is **not** a hook with nothing in it: writing that back
 * would delete somebody's script. */
struct ncfg_hook_script {
	/* Whose hook it is: an interface's, or a network's -- exactly one is set,
	 * which is how an editor never takes the other's for its own. */
	QString interface;
	QString network;
	QString phase;
	QString path;
	QString text;
	bool    readable = false;
};

/* The host-wide policy: the `global` block, minus the dns half the dns view
 * already owns. Rendered strings rather than typed values, because these have
 * little in common beyond living in one block. */
struct ncfg_globals {
	QString networking;
	QString profile;
	QString hostname;
	QString on_drift;
	int     confirm = 0;
	QString control_view;
	QString control_laptop;
	QString control_root;
	/* Each user's grant (0347): "NAME TIER" or "NAME TIER estate". */
	QStringList control_users;
	bool    remote_view = false;
	bool    remote_laptop = false;
	bool    remote_root = false;
	/* How far a visitor goes (10.1047), empty where unwritten: none. */
	QString remote_visitors;
	/* The pinned country (0296), empty where it follows the machine. */
	QString regdom;
	/* UPnP (0310): the uplink, empty where it is off, and the LAN
	 * interfaces as the client joins them, "lan0, lan1". */
	QString upnp_uplink;
	QString upnp_lan;
	/* A provider's television (10.1178): from where, empty for off, and to where. */
	QString     iptv_uplink;
	QStringList iptv_lan;
	/* The uplink whose /64 is shared (10.1179), and with which networks. */
	QString     ipv6_relay_uplink;
	QStringList ipv6_relay_lan;
	/* The networks mDNS is carried between (10.1176); none is off. */
	QStringList mdns_between;
	/* Flow offload (0319): "software", "hardware", empty for off. */
	QString flow_offload;
	/* What may not change (10.550), and what counts as connected (0243):
	 * the requirement's word and the interfaces not counted. */
	QStringList locked;
	QString     connectivity_requires;
	QStringList connectivity_ignore;
	/* What keeps a link from being cut (10.1042): -1 where no choice is
	 * made and the default (on) stands, else 0 or 1. */
	int in_use_nfs = -1;
	int in_use_ssh = -1;
	int in_use_estate = -1;
};

/*
 * One interface's configuration, as far as the dialog can show it.
 *
 * `unmodelled` names the keys a form of these fields cannot carry. It is the
 * field the dialog checks before writing: a block composed from the rest and
 * saved over one containing any of them would delete what it could not show.
 */
/* One way an interface gets an address. `address` is the CIDR for a `static`
 * source and empty for every other kind. */
struct ncfg_address_source_row {
	QString source;
	QString address;
	/* What the language writes after the head -- `preferred_lft 600`,
	 * `pd pd_length 56` -- carried so a Save writes it back (10.615). */
	QString options;
};

/* One route, as the editor's three columns carry it. */
struct ncfg_route_row {
	QString destination;
	QString via;
	/* -1 where the document states none: 0 is a legal metric, and the
	 * strongest one. */
	int     metric = -1;
	/* A preferred source address, a table other than main (-1), and
	 * `onlink` (10.615). */
	QString src;
	qint64  table = -1;
	bool    onlink = false;
};

/* An interface's own name resolution. Empty `mode` means it states none and
 * the host-wide policy answers (0007). */
struct ncfg_dns_scope_row {
	QString mode;
	/* As the language writes them, `address:port#name`. */
	QString servers;
	QString search;
	QString domains;
	/* "" where the scope states none. */
	QString transport;
	QString dnssec;
	/* The global mode, which delivers a scope that has none of its own. */
	QString host_mode;
};

struct ncfg_interface_config {
	bool    present = false;
	/* How it gets addresses, in the document's order -- a list rather than
	 * one word, because the model's own word for it is a list and collapsing
	 * it made every composition the collapse did not name unrepresentable. */
	QList<ncfg_address_source_row> sources;
	QList<ncfg_route_row>          routes;
	ncfg_dns_scope_row             dns;
	/* "", "reconcile", "report" or "ignore". */
	QString on_drift;
	int     preference = -1;
	bool    enabled = true;
	bool    forwarding = false;
	bool    nat = false;
	/* `clamp_mss = true` (0334). */
	bool    clamp_mss = false;
	QString probe_command;
	QString probe_args;
	/* -1 where the document states none, which is "follow the default"
	 * rather than its value (10.767); `probe_require_lease` is -1, 0 or 1. */
	int     probe_interval = -1;
	int     probe_timeout = -1;
	int     probe_down_after = -1;
	int     probe_up_after = -1;
	int     probe_hold_down = -1;
	int     probe_require_lease = -1;
	/* A DHCP server on it (10.608): `dhcp_range` "A-B" or empty for the
	 * default, `dhcp_lease` -1 for the default, `dhcp_dns` space-joined. */
	bool    dhcp_server = false;
	QString dhcp_range;
	int     dhcp_lease = -1;
	QString dhcp_dns;
	bool    dhcp_dns_forward = false;
	/* The network's DNS answered here wherever it is sent (0305). */
	bool    dhcp_dns_intercept = false;
	/* The standard options (0303), empty where unset; `dhcp_ntp`
	 * space-joined. */
	QString dhcp_gateway;
	QString dhcp_domain;
	QString dhcp_ntp;
	QString dhcp_boot_file;
	QString dhcp_boot_server;
	QString dhcp_tftp_server;
	QString dhcp_wpad;
	/* DHCPv6 as "::A-::B", empty for none (0303). */
	QString dhcp_range6;
	/* A relay's servers, space-joined, empty for none (0303). */
	QString dhcp_relay;
	/* The block lists the server applies, space-joined (0305). */
	QString dhcp_block;
	/* The server's reservations, and the ports forwarded from this interface
	 * (10.612). */
	struct reservation {
		QString name;
		QString mac;
		QString address;
	};
	QList<reservation> reservations;
	/* Its custom options (0303): `kind` the type's word, `value` as the
	 * language writes it. */
	struct dhcp_option {
		QString name;
		int     code = 0;
		QString kind;
		QString value;
	};
	QList<dhcp_option> dhcp_options;
	struct forward {
		QString name;
		QString protocol;
		int     port = 0;
		int     port_last = 0; /* a range's last port, 10.1006 */
		QString to;            /* "@self" for this host, 10.1006 */
		int     to_port = -1; /* -1: the same port */
		int     hairpin = -1; /* -1: unset, which is on */
		QString from;         /* empty: anyone (0336) */
	};
	QList<forward> port_forwards;
	QString ipv6_token;
	QString zone;
	/* The places a tunnel is not wanted at (10.1186). */
	QStringList away_from;
	/* "50GB" or empty, and the day it starts over or 0 (10.1190). */
	QString     data_limit;
	int         data_limit_day = 0;
	QString nat_address; /* empty: a masquerade (10.1007) */
	bool    nat_ipv4_only = false; /* IPv6 goes out as it is (10.1071) */
	QString guard;
	/* Wired 802.1X (0008), as a network's: references and certificates as
	 * the language writes them. */
	bool    dot1x = false;
	QString dot1x_method;
	QString dot1x_identity;
	QString dot1x_anonymous_identity;
	QString dot1x_phase2;
	QString dot1x_domain_suffix_match;
	QString dot1x_ca_cert;
	QString dot1x_client_cert;
	QString dot1x_private_key;
	QString dot1x_password;
	/* Router advertisements (0009), as the client reads them. */
	bool    advertise = false;
	QString advertise_backend;
	QString advertise_prefixes;
	bool    advertise_managed = false;
	bool    advertise_other = false;
	bool    advertise_dns = true;
	int     advertise_lifetime = -1;
	QString unmodelled;
};

/* One access point this machine offers, and whether it is on the air.
 *
 * **The other half of wifi.** A `network` block is somewhere this machine
 * joins; an `access_point` block is a network it runs -- netcfgd generates
 * hostapd's configuration and starts it. `started_band` and `started_channel`
 * are what hostapd actually took, which is not always what the block asks for:
 * a channel can be refused and hostapd then chooses. */
struct ncfg_access_point_config {
	/* "wpa2", "wpa3", or empty for both -- the default, which the
	 * document spells "wpa2_wpa3". */
	QString proto;
	QString id;
	QString name;
	QString ssid;
	QString device;
	QString security;
	QString credential;
	QString band;
	QString regdom;
	/* -1 where the document names none; 0 is not a channel. */
	int     channel = -1;
	bool    hidden = false;
	/* "allow", "deny", or empty for one that talks to everyone. */
	QString acl_policy;
	QString stations;
	bool    running = false;
	bool    answering = false;
	QString started_band;
	int     started_channel = -1;
	/* The radio's shape and what it tells stations (10.607). `width` in MHz,
	 * -1 for the channel's own; `steering_signal` 0 for no threshold. */
	int     width = -1;
	bool    neighbour_reports = false;
	bool    wds = false;
	/* Its stations kept from one another, for a guest network (10.648). */
	bool    isolate_stations = false;
	/* A device without a keyboard may join by its button (10.1183). */
	bool    join_button = false;
	bool    steering = false;
	int     steering_signal = 0;
	bool    steering_band = false;
	/* Fast roaming, its domain and the key's reference as written, and the
	 * neighbours listed by hand (10.612); a neighbour's channel -1 unset. */
	bool    fast_roaming = false;
	QString mobility_domain;
	QString roaming_key;
	QList<QPair<QString, int>> neighbours;
	/* Its own passwords (10.935): name, the passphrase's reference, zone. */
	QList<QStringList> keys;
	/* A RADIUS access point's server, port (-1 for the default) and VLANs as
	 * `ID=BRIDGE` words (10.947, 10.950, 10.952); the secret is `credential`. */
	QString radius_server;
	int     radius_port = -1;
	QString radius_vlans;
	QString client_ca; /* a `login`'s: who signs the devices' certificates */
	/* What the access point dialog has no field for, comma-joined; empty for
	 * one it can write back whole (doc/journal.md 10.606). */
	QString unmodelled;
};

/* One device: the hardware, and netcfgd's policy about it. A device is what
 * has to exist before a link can; a link is where the networking is
 * configured. */
struct ncfg_device_row {
	QString name;
	bool    present = false;
	bool    configured = false;
	QString kind;
	bool    managed = true;
	QString mac;
	int     mtu = 0;
	/* "wifi", "modem" or empty: which extra policy block it carries. */
	QString policy;
	/* What holds a workplace's VPN says of it (10.1215), as the daemon words it. */
	QString said;
	/* A person signs in to it each time (10.1217). */
	bool    by_person = false;
};

/* DEVICE's `said` for a person, empty where it is up or is no workplace's VPN. REFUSED is set
 * where it waits for somebody, as after a login that was turned down. */
QString ncfg_vpn_said_shown(const ncfg_device_row &device, bool *refused = nullptr);

/* One `WireGuard` peer, as a form carries it. A public key is a peer's
 * identity rather than a secret; a preshared key is a `@secret:` reference. */
struct ncfg_wg_peer_row {
	QString name;
	QString public_key;
	QString endpoint;
	QString allowed_ips;
	QString preshared_key;
	int     keepalive = 0;
};

/* A run of VLANs on a bridge port, as the `vlans` list writes one: `10` or
 * `20-30`. The document holds one entry per id, and consecutive ones with the
 * same flags are joined back into the range somebody wrote. */
struct ncfg_bridge_vlan_row {
	QString vids;
	bool    pvid = false;
	bool    untagged = false;
};

/* One device's configuration, as far as a form can show it. */
struct ncfg_device_config {
	bool    present = false;
	bool    managed = true;
	QString on_unmanage;
	/* What kind of link this device is, and the fields that kind needs. A
	 * virtual link is made here or it is made by hand. */
	QString kind;
	QString members;
	bool    stp = false;
	/* A bridge's spanning-tree timing, seconds but `bridge_priority`; -1 for
	 * none stated. */
	int     forward_delay = -1;
	int     hello_time = -1;
	int     max_age = -1;
	int     ageing_time = -1;
	int     bridge_priority = -1;
	bool    vlan_filtering = false;
	QString bond_mode;
	int     miimon = 0;
	/* The member used whenever it has link; empty for none. */
	QString bond_primary;
	QString parent;
	int     vlan_id = -1;
	QString vlan_protocol;
	QString peer;
	QString macvlan_mode;
	int     vrf_table = 0;
	QString tunnel_mode;
	QString tunnel_rule; /* a provider's, for "map-e" and "lw4o6" */
	QString local;
	QString remote;
	int     vxlan_id = -1;
	int     port = 0;
	int     ttl = 0;
	int     tunnel_key = -1;
	/* wireguard. `private_key` is a reference -- `@secret:wg0` -- and never
	 * the material, so this window shows and rewrites it without holding a
	 * key. */
	QString private_key;
	int     listen_port = 0;
	int     fwmark = 0;
	QList<ncfg_wg_peer_row> peers;
	/* pppoe and openvpn, which share a login. `password` is a reference and
	 * `config` is the path to the operator's own `.ovpn`, which netcfgd hands
	 * to OpenVPN and never reads (0046). */
	QString username;
	QString password;
	QString service;
	QString ac;
	QString config;
	/* tun and tap: who may attach, and which of the two it is. The kernel
	 * reports both as `tun`, so the mode comes from the document. */
	QString owner;
	QString group;
	QString tun_mode;
	/* xfrm (0323): the SAs' id, 0 where none, the updown's account, and
	 * strongSwan's connection and child (10.864). */
	qint64  xfrm_if_id = 0;
	QString report_writer;
	QString xfrm_connection;
	QString xfrm_child;
	/* openconnect, a workplace's VPN (10.1215); the last three are paths. */
	QString server;
	QString vpn_protocol;
	QString server_pin;
	QString ca_cert;
	QString client_cert;
	QString key_file;
	/* A radio's phy, empty for any other kind. */
	QString phy;
	/* Queueing. The rates are bits/s, exactly as the document holds them, so
	 * a rate finer than the form's kbit survives a save (10.613). The ingress
	 * rate lives on the `ifb` netcfgd synthesised and is joined back here. */
	QString qdisc_kind;
	qint64  bandwidth_bits = 0;
	qint64  ingress_bandwidth_bits = 0;
	/* An htb tree's classes and default (10.1008). Rates in bits; a ceiling
	 * of 0, a priority of -1 and an empty parent or queue are unwritten. */
	struct qdisc_class {
		QString name;
		QString parent;
		qint64  rate_bits = 0;
		qint64  ceil_bits = 0;
		int     priority = -1;
		QString queue;
	};
	QList<qdisc_class> qdisc_classes;
	QString            qdisc_default;
	/* The bridge or bond this is a port of, and the VLANs it carries there.
	 * `master_by_members` where the master's own `members` says so, which is
	 * where it is then edited. */
	QString master;
	bool    master_by_members = false;
	/* Kept from the bridge's other isolated ports (10.912). */
	bool    isolated = false;
	QList<ncfg_bridge_vlan_row> vlans;
	int     mtu = 0;
	QString mac;
	/* ethtool. A toggle is three-valued: unmanaged, on, off. */
	int     autoneg = 0;
	int     speed = 0;
	QString duplex;
	QString wol;
	int     rx_ring = 0;
	int     tx_ring = 0;
	int     gro = 0;
	int     gso = 0;
	int     tso = 0;
	int     rx_checksum = 0;
	int     tx_checksum = 0;
	bool    has_wifi = false;
	QString wifi_backend;
	bool    wifi_autoconnect = true;
	QString powersave;
	QString mac_policy;
	bool    scan_randomization = false;
	bool    wds = false;
	QString regdom;
	QString portal_check;
	bool    has_modem = false;
	QString sim;
	QString apn;
	/* The SIM PIN's secret, by name; empty for none (10.1045). */
	QString sim_pin;
	/* "lease", "context", or empty where the document does not say, which
	 * follows the default -- the lease's (10.1103). */
	QString resolvers;
	/* "yes", "no", or empty where the document does not say, which allows
	 * data on another operator's network (10.1197). */
	QString roaming;
	QString unmodelled;
};

/* One credential, by name and never by value. */
/* One statement in an explanation, as a view draws it. */
/* One configuration file, as a view draws it. */
struct ncfg_config_row {
	/* What `config_delete` calls it. Empty for `netcfgd.conf`. */
	QString name;
	/* `netcfgd.conf` or `conf.d/thing.conf`, relative to the config dir. */
	QString file;
	QString text;
	bool    removable = false;
};

/* One configuration that stood, kept whole (10.1164). */
struct ncfg_past_config_row {
	qint64      number = 0;
	qint64      time = 0; /* seconds since the epoch */
	QString     who;      /* empty where the files were edited by hand */
	QStringList files;    /* what differed from the one before */
};

struct ncfg_explain_row {
	/* `desired`, `observed`, `ownership`, `guard`, `drift`, `next`. Not an
	 * enum: the daemon owns this vocabulary and a client that mapped it to a
	 * fixed set would drop a topic added later rather than showing it. */
	QString topic;
	QString detail;
	/* Empty where the fact has no place -- "the kernel says so" is a source
	 * with nothing to open. */
	QString source;
};

struct ncfg_secret_row {
	QString name;
	bool    stored = false;
	/* The blocks that refer to it, joined. Empty for a stored secret nothing
	 * uses, which is a credential left behind. */
	QString used_by;
};

struct ncfg_saved_network_row {
	QString id;
	QString name;
	QString ssid;
	QString security;
	/* The PSK generation this network pins -- "wpa2", "wpa3" -- or empty for
	 * one that accepts both, and for every kind that is not a PSK. Carried so
	 * that an editor can put the combo back where the document had it: a
	 * dialog that cannot restore this writes a block without it, and a network
	 * that refused WPA2 quietly starts accepting it again. */
	QString proto;
	/* The secret this network refers to, or empty where it needs none. A
	 * reference rather than a presence: the document says what the network
	 * wants, not whether the file is there. */
	QString credential;
	/* Lower wins. Negative where the document ranks this network against
	 * nothing -- 0 is a legal metric and the strongest one, so an absent
	 * metric must not arrive as 0. */
	int     metric = -1;
	bool    autoconnect = false;
	bool    hidden = false;
	bool    metered = false;
	/* The network's own addressing, every source in order, as an interface's
	 * is: it was one choice of `dhcp` or `dhcp6`, and anything more was
	 * refused (10.615). Empty leaves addressing to the interface. */
	QList<ncfg_address_source_row> sources;
	/* How many hooks it declares; the scripts come from `hook_scripts`. */
	int hook_count = 0;
	/* Pinned access points, space-joined; roaming; and the network's own
	 * routes and resolution, which apply while it is joined (10.612). */
	QString bssid;
	bool    roam = false;
	int     roam_signal = -70;
	int     roam_interval = 30;
	int     roam_slow_interval = 300;
	QList<ncfg_route_row> routes;
	QString dns_mode;
	QString dns_servers;
	QString dns_search;
	QString dns_domains;
	QString dns_transport;
	QString dns_dnssec;
	QString dns_host_mode;
	/* The credential's reference as the language writes it --
	 * `@secret:home`, `@secret:keyring:eduroam` -- or empty (10.611). */
	QString credential_reference;
	/* An enterprise network's 802.1X, each empty where unset; certificates
	 * as the language writes them, a path or an `@secret:` reference. */
	QString eap_method;
	QString identity;
	QString anonymous_identity;
	QString phase2;
	QString domain_suffix_match;
	QString ca_cert;
	QString client_cert;
	QString private_key;
	/* What the network dialog has no field for, comma-joined; empty for a
	 * network it can write back whole (doc/journal.md 10.606). */
	QString unmodelled;
};

/*
 * How name resolution is configured, and whether it is in effect.
 *
 * `mode` is "none" unless a document says otherwise, and "none" means netcfgd
 * does not touch resolution -- a correct default that is invisible until a
 * screen shows it.
 */
struct ncfg_dns_row {
	QString     mode;
	QStringList servers;
	QStringList search;
	/* The routing domains as the language writes them, `~` before an
	 * exclusive one. */
	QString     domains;
	/* "" where the block states none. */
	QString     transport;
	QString     dnssec;
	bool        managing = false;
	/* What the global block holds that the tab cannot write back, empty for
	 * nothing: the tab refuses to save over it. */
	QString     unmodelled;

	/* One sentence for a screen, composed here so the tray and any pane
	 * cannot drift into two descriptions of one setting. */
	QString summary() const;
};

/*
 * One action of a plan, with its reason attached and not beside it.
 *
 * `field`, `desired` and `observed` are in the same struct as `op` because
 * project.md constraint 7 is that netcfgd is not a black box: a screen that
 * could hold an action without its reason would eventually show one. Keeping
 * them together means the only way to draw an action is to have the reason in
 * hand.
 */
struct ncfg_action_row {
	qlonglong id = 0;
	QString   op;
	QString   interface;
	QString   field;
	QString   desired;
	QString   observed;
	bool      reversible = true;
};

/* A warning, a refusal or a stranded credential. One shape for three lists
 * because they are one thing to the reader -- something the operator has to
 * know -- differing only in how hard they stop the apply, which is the list a
 * row is in rather than a field on it. */
struct ncfg_note_row {
	QString message;
	QString interface;
	QString detail;
	/* Two remedies, because they are two answers: `remedy` is the config
	 * change that makes the situation not arise, `consent` the flag that
	 * proceeds anyway. Shown in that order for the reason `ncfg` prints them
	 * in it -- a flag offered first reads as the fix. */
	QString remedy;
	QString consent;
	/* What the refused action would have been. Empty for a warning and for a
	 * stranded credential, neither of which is a dropped action. */
	QString field;
	QString desired;
	QString observed;
};

struct ncfg_plan_data {
	QList<ncfg_action_row> actions;
	QList<ncfg_note_row>   warnings;
	QList<ncfg_note_row>   refusals;
	QList<ncfg_note_row>   stranded;

	/* A plan with a refusal in it is a plan that will not run. The screen
	 * asks this rather than counting the list itself, so that "is this a
	 * stop" has one answer in one place. */
	bool blocked() const { return !refusals.isEmpty(); }
};

/* One line of what an apply did. `outcome` is the daemon's own word -- "done",
 * "failed", "skipped" -- because a client that renamed them would make two
 * vocabularies for one thing. */
struct ncfg_record_row {
	qlonglong id = 0;
	QString   op;
	QString   interface;
	QString   outcome;
	QString   detail;
};

/*
 * One access point a scan found.
 *
 * `display` is what a row shows and is built below the seam's rules rather than
 * by the table: a network whose SSID is not valid UTF-8 has no text name at all,
 * and one that is hidden has a name that is genuinely empty. Those are different
 * networks and a table that printed both as blank would merge them, so the
 * distinction is resolved once, here, into something a cell can hold.
 *
 * `configured` is the network id and empty means the configuration has no
 * `network` block for it. That is the difference between an entry this client
 * can join and one that needs a config file written first (0013, 0069) -- shown
 * rather than discovered by pressing a button and being refused.
 */
/* One radio, as the daemon reports it. */
struct ncfg_radio_row {
	QString name;
	bool    activated = false;
	bool    supplicant = false;

	/* The sentence a view shows, so that the three clients say the same
	 * thing about the same condition -- the reason `display` exists on a
	 * scan row rather than being formatted per widget. */
	QString state() const
	{
		if (activated) {
			return supplicant ? QStringLiteral("netcfgd's")
			          : QStringLiteral("netcfgd's, but no supplicant is answering");
		}
		return supplicant
		    ? QStringLiteral("another manager's -- stop it before activating this radio")
		    : QStringLiteral("not activated");
	}
};

struct ncfg_access_point_row {
	QString bssid;
	QString ssid; /* hex, the canonical name */
	/* The SSID as text, and whether one was sent: what
	 * `ncfg_join_choices` labels by, so the tray hands the rule the scan
	 * rather than a display string with the cases already folded in. */
	QString name;
	bool    named = false;
	QString display;
	QString configured;
	int     frequency = 0;
	int     signal = 0;
	bool    secured = false;
	/* The credential is 802.1X rather than a passphrase. Decides which
	 * fields the add dialog shows, so that a corporate network is not met
	 * with a box asking for a password it does not have. */
	bool    enterprise = false;
	/* Encrypted with no credential at all, which is not the same as open and
	 * is not what `secured` means. An access point doing opportunistic
	 * wireless encryption asks for nothing, so `secured` is false for it and
	 * for a genuinely open network alike -- and joining them is not the same
	 * thing. 0227. */
	bool    owe = false;

	bool joinable() const { return !configured.isEmpty(); }
};

/* What a radio is doing. `state` is the supplicant's own word, kept rather than
 * translated so that this window and every other tool on the machine say the
 * same thing about the same condition. */
struct ncfg_wifi_status_row {
	QString interface;
	QString state;
	QString display;
	QString bssid;
	QString network;
	/* Empty unless rfkill has the radio off, and then the daemon's sentence
	 * saying where and what clears it. */
	QString blocked;
	/* Empty unless netcfgd's own station holds the radio, and then its
	 * sentence: a passphrase refused, none of its networks heard. */
	QString own_station;
	/* The networks the supplicant has given up on after repeated failures
	 * (`[TEMP-DISABLED]`), by name. Not the ones merely turned off: those
	 * are a choice somebody made, and this line is for what went wrong. */
	QStringList given_up;

	/*
	 * The one line that says what a radio is doing.
	 *
	 * On the struct rather than in a view because two things draw it -- the
	 * wifi tab and the tray -- and a second copy is how three clients came to
	 * spell one access point's name three ways. One spelling, one place.
	 *
	 * An associated radio whose network the document does not name is called
	 * out rather than hidden: after 0015 the supplicant holds no profiles of
	 * its own, so something else put it there, and a client that said nothing
	 * would hide the only sign of it.
	 */
	QString summary() const;
};

/* One event off a monitor stream. `raw` travels with the rest because an event
 * netcfgd grows a field for should not become invisible to a client built
 * before it. */
struct ncfg_event_row {
	QString kind;
	QString interface;
	QString summary;
	QString raw;
};

/* What the operator has agreed to, beyond the plan itself.
 *
 * Two lists and never one switch, because the daemon asks two questions: an
 * operator who accepted a brief outage on one interface has not agreed to leave
 * a private key on another. `ncfg` spells them `--allow-disruption IFACE` and
 * `--strand-credentials DEV`, both repeatable and "deliberately not a blanket
 * --force" -- and a single checkbox marked "override refusals" would be exactly
 * the blanket that wording rules out.
 *
 * Each entry names the one interface or device the operator ticked. */
struct ncfg_consent_rows {
	QStringList disrupt;
	QStringList strand;

	bool isEmpty() const { return disrupt.isEmpty() && strand.isEmpty(); }
};

/* What came of letting somebody in (10.1077). */
struct ncfg_let_in {
	bool    done = false;
	QString name;
	QString password; /* empty where they had a login already */
	QString code;
	QString note;
	QString why; /* refused */
};

/* The clients a connection's reads off the window's thread use, kept between
 * reads; in ncfg_connection.cpp. */
struct ncfg_readers;

class ncfg_connection : public QObject {
	Q_OBJECT

public:
	explicit ncfg_connection(QObject *parent = nullptr);
	~ncfg_connection() override;

	/* `socket_path` empty means the default -- $NCFG_RUN_DIR or the
	 * installed location, resolved by the C layer so that this client and
	 * `ncfg` cannot disagree about which daemon they are talking to. */
	bool open(const QString &socket_path, QString *error);
	/*
	 * Another node of the estate, `key` in hex (`--at`, doc/journal.md 10.698):
	 * every request asked of that node through this user's host and
	 * judged by its `remote` block. A reopen reopens the node, never the
	 * default socket -- which would be this machine, shown as the other.
	 */
	bool open_at(const QString &key, QString *error);
	/* The node's key, or empty for this machine's daemon on a socket. A
	 * monitor stream is this machine's, so a view that streams asks this
	 * first and does not subscribe while another node is shown. */
	QString node() const;
	void close();
	/*
	 * Whether this connection can still be asked anything.
	 *
	 * **Not `client != nullptr`, which is what it was.** That says a client
	 * was made, and netcfgd is restarted by every package upgrade -- which
	 * closes the socket and leaves the pointer alone. The C client knows which
	 * failures were the transport rather than the daemon saying no, and this
	 * is that answer.
	 */
	bool is_open() const;
	/*
	 * Reopen where the socket died, and say whether anything happened.
	 *
	 * Called from the window's refresh, which is the one place that runs on
	 * its own: a client whose daemon was restarted underneath it would
	 * otherwise report an error from every view until the operator noticed
	 * and started the program again. A connection that is fine, or one that
	 * was never opened, is left exactly as it is.
	 */
	bool reopen_if_broken(QString *error = nullptr);

	/* Which machine this is. A client that can configure a router across the
	 * room must never leave the operator unsure whose network it is about to
	 * change (gui/project.md sec 4), so the window shows this. It is also
	 * what a monitor stream is opened against, since that takes a connection
	 * of its own. */
	QString where() const;

	/*
	 * Each of these returns false and fills `error` with the daemon's own
	 * words when the daemon refused, and with the C layer's when it could
	 * not be reached. The two are not distinguished here on purpose: the
	 * caller shows the sentence either way, and a refusal already names the
	 * tier that would have been needed (0013) -- a screen that replaced it
	 * with wording of its own would throw away the one part that says what
	 * to do about it.
	 */
	bool links(QList<ncfg_link_row> *out, QString *error);
	bool connectivity(ncfg_connectivity_row *out, QString *error);
	bool inventory(QList<ncfg_inventory_row> *out, QString *error);
	/* What each linkset chose, and what it chose it from.
	 *
	 * Empty where the configuration declares no set. **The daemon's answer,
	 * not this window's**: a failover two programs work out separately is one
	 * they can disagree about, and the disagreement looks like a machine that
	 * cannot decide which link it is on (0248). */
	bool linksets(QList<ncfg_linkset_row> *out, QString *error);
	bool plan(ncfg_plan_data *out, QString *error);

	/*
	 * The wireless half, on one named interface.
	 *
	 * A scan blocks for as long as the radio takes to visit its channels,
	 * which on real hardware is seconds. It is called from the pane's own
	 * action rather than from a timer for that reason: a window that scanned
	 * on a refresh tick would freeze on a cadence nobody asked for.
	 *
	 * `wifi_connect` names a network by its id in the document and carries no
	 * credential, which is not this class being careful -- it is the only
	 * shape the socket offers (0013), and the reason no passphrase can leak
	 * through a client. Joining a network the configuration does not describe
	 * is writing a file (0069) and is not available here at all.
	 */
	/*
	 * The 802.1X half of an add, in this layer's own types.
	 *
	 * Every certificate is the **name of a secret the daemon already holds**
	 * and never a path: a path would be an instruction to open a file as
	 * root, which is privileged, and there is no field here one could go in.
	 * Storing one is `ncfg secret set NAME < file` at a terminal -- the C
	 * client has no secret_put call, so this window can name a certificate
	 * and cannot put one there.
	 *
	 * Empty means "not given". `method` and `identity` are the two the daemon
	 * requires.
	 */
	struct eap_request {
		QString method;
		QString identity;
		QString anonymous_identity;
		QString phase2;
		QString ca_cert;
		QString client_cert;
		/* From a university's file (10.1188): the server's names, `;` between them,
		 * and the CA itself as PEM in place of `ca_cert`. */
		QString server_names;
		QString ca_certificate;
	};

	/*
	 * Add a network, and store its credential through the daemon.
	 *
	 * The only call here that carries a secret, and it carries it one way:
	 * the daemon writes it through the provider and the config keeps an
	 * `@secret:` reference, so nothing reads one back (0029, 0031). Needs
	 * the `laptop` tier, which 0124 moved it to: a request carrying an SSID
	 * and a credential is not what `root` exists to bound. A refusal names
	 * the tier that would have been needed.
	 *
	 * `ssid` is lowercase hex because an SSID is arbitrary octets --
	 * `ncfg_access_point_row::ssid` is exactly this, so a row from a scan
	 * can be handed straight in.
	 *
	 * `eap` is null for an ordinary network. With one, `proto` must be empty:
	 * it pins the generation protecting a passphrase and an enterprise
	 * network negotiates its own, and the daemon refuses the pair rather
	 * than picking.
	 */
	/* `owe` is an encrypted network with no credential (0227): passphrase
	 * and proto empty and eap null beside it. Last and defaulted, because it
	 * is the one member every other caller leaves out. */
	bool wifi_add(const QString &ssid, const QString &id, const QString &passphrase,
	          const QString &proto, bool hidden, const eap_request *eap,
	          QString *error, bool owe = false);

	/*
	 * Store a credential under a name, which is how a certificate gets to
	 * where an `eap` block can refer to it.
	 *
	 * **`root`, while wifi_add() is `laptop`**, so a window may be able to add
	 * a network and not to do this. The difference is the blast radius of the
	 * name: an add writes a secret it also names and refuses if either the
	 * network file or the secret is already there, and this writes any name
	 * the configuration might refer to. Ask tiers() before offering it --
	 * a refusal after the operator has chosen a file is a refusal that wasted
	 * their time.
	 *
	 * Inbound only. Nothing here reads a secret back (0029, 0031).
	 */
	bool secret_put(const QString &name, const QString &value, bool replace, QString *error);

	/*
	 * The radios this machine has, and what netcfgd is doing about each.
	 *
	 * Three states rather than two, and the third is the one that traps
	 * somebody: not activated with a supplicant answering means another
	 * manager holds the radio -- netcfgd declines those rather than taking
	 * them, so an Activate button on that row would do nothing and say
	 * little. A view showing these should say who to stop.
	 */
	bool radios(QList<ncfg_radio_row> *out, QString *error);

	/* Take a radio on, or hand it back. `laptop` tier: what it writes is a
	 * `device` block, but what crosses is a name and a flag, which can name
	 * no hook and no path. */
	bool set_radio(const QString &interface, bool activate, QString *error);

	/* Group the cable and the wifi as `uplink` (10.1038). The daemon writes
	 * it from its own document, and refuses a machine that routes for
	 * others, in a sentence that says so. `laptop` tier: nothing crosses. */
	bool make_uplink(QString *error);

	/* Call a sleeping device to switch itself on (10.1189). */
	bool wake(const QString &device, const QString &interface, QString *error);

	/* The wireless networks other programs saved on the machine (10.1187), and with `take`
	 * those `names` lists made netcfgd's first. */
	bool wifi_import(bool take, const QStringList &names, QList<ncfg_saved_elsewhere_row> *out,
	    QString *error);

	/* The join button of the access point on `interface`, pressed or only asked about: what
	 * came of it, as `ncfg_client_wifi_button` says it (10.1183). */
	bool wifi_button(const QString &interface, bool press, QString *state, QString *station,
	    QString *error);

	/* Share the internet over a wifi this machine runs (10.1163), taken back in
	 * `seconds` unless confirm() is called. The daemon composes it, and says in
	 * words why where it cannot. `admin` tier: it writes the firewall. */
	bool wifi_share(const QString &name, const QString &password, bool guests, unsigned seconds,
	    QString *error);

	/* Somebody from outside let in, to view (10.1077): begun with a name, and
	 * what came of it asked for with none. Said once. */
	bool let_visitor_in(const QString &name, ncfg_let_in *out, QString *error);
	/* The daemon has gone from under this connection. */
	bool is_broken() const;

	/* Bring an IPsec tunnel up or take it down (10.864): the daemon asks
	 * strongSwan for what the tunnel's `xfrm` block names, and this returns
	 * once it has asked -- the tunnel's addresses say when it is up. `wifi`
	 * tier, for set_radio's reason. */
	bool set_tunnel(const QString &interface, bool activate, QString *error);
	/* Take in a WireGuard VPN as its provider hands it out, a `wg-quick` file's
	 * TEXT, as the tunnel NAME: `ncfg tunnel add` (project.md 10.975). It is off
	 * afterwards. `left_out` gets a line for each thing in it not taken, or that an
	 * OpenVPN one (10.1157) refers to and does not have. USER is empty, or an
	 * OpenVPN login's name. */
	bool add_tunnel(const QString &name, const QByteArray &text, const QString &user,
	    const QString &password, QString *left_out, QString *error);
	/* And away again, with what it stored: `ncfg tunnel remove`. */
	bool remove_tunnel(const QString &name, QString *error);
	/* An address of the host's that is reached from anywhere, or empty where it
	 * has none, as behind a home router. Nothing is asked of anybody else. */
	QString outside_address();
	/* One more device on a WireGuard tunnel served here (project.md 10.1158):
	 * its peer written, and then its own file in `config`, with the private key,
	 * `secret`, that is kept nowhere. `dns` may be empty. */
	bool add_tunnel_device(const QString &tunnel, const QString &name,
	    const unsigned char *secret, const unsigned char *open_key, const QString &endpoint,
	    const QString &dns, bool everything, QString *config, QString *addresses,
	    QString *error);
	/* A firewall slot's member written live (0340); `lifetime` empty for the
	 * slot's own. */
	bool set_slot_member(const QString &slot, const QString &address, bool add,
	    const QString &lifetime, QString *error);

	/*
	 * Scan, and say through `stale` why the results are the previous scan's.
	 *
	 * **"Nothing is in range" and "netcfgd could not scan" are different
	 * answers.** The daemon waits for the supplicant's scan-completion event
	 * and says so when it did not arrive; a view that showed the list without
	 * the reason would show the second answer as the first, with an empty
	 * table reading as an empty room. `stale` is empty when the results are
	 * fresh, which is the ordinary case.
	 */
	bool wifi_scan(const QString &interface, QList<ncfg_access_point_row> *out, QString *stale,
	               QString *error);
	bool wifi_status(const QString &interface, ncfg_wifi_status_row *out, QString *error);
	bool wifi_connect(const QString &interface, const QString &network, QString *error);
	bool wifi_disconnect(const QString &interface, QString *error);
	/* Every Wi-Fi radio on, or off as flight mode has it (10.1196). */
	bool wifi_switch(bool on, QString *error);
	/* Forget a saved network: its block, and its credential with it when
	 * nothing else refers to one. `laptop` tier, like adding it.
	 *
	 * **`add`'s mirror, which this class did not have.** What existed was
	 * `config_put`, so a view could write a network and had nothing to remove
	 * one with short of naming `wifi-<id>` -- netcfgd's own filing, which is
	 * exactly what 0127 keeps out of a client. */
	bool wifi_forget(const QString &id, QString *error);
	/* Whether a join's `error` is that the password was wrong (10.1201). */
	static bool password_refused(const QString &error);
	/* Another password for a network that is here (10.1191). */
	bool wifi_password(const QString &id, const QString &password, QString *error);

	/* Remove a stored credential, by name.
	 *
	 * **`root`, and the protocol says that is the whole of what guards it.**
	 * There is no `replace` to withhold and no second question, because
	 * replacing is recoverable by whoever knows the value and removing is not
	 * (0042) -- so a view offering this owns the confirmation. Ask `tiers()`
	 * before offering it at all. */
	bool secret_delete(const QString &name, QString *error);
	/* One stored credential's value (0328): the `root` tier on this machine
	 * only -- the daemon refuses it from off the machine whatever `remote`
	 * opens, so a view offers it only where `tiers().root` holds and `node()`
	 * is empty. */
	bool secret_get(const QString &name, QString *value, QString *error);

	/* Why is this interface the way it is. Needs `view`.
	 *
	 * **The question no other client of this daemon can answer.** `links()`
	 * says what is; this says which line of which file asked for it, what the
	 * kernel reports, and what netcfgd would do next. A window with the first
	 * and not the second is a prettier `ip addr`. */
	bool explain(const QString &interface, QList<ncfg_explain_row> *out, QString *error);
	/* Why the internet is slow (10.1195). With LOOKING set the look has begun, and its
	 * answer is asked for two seconds later. */
	bool explain_slow(QList<ncfg_explain_row> *out, bool *looking, QString *error);
	bool saved_networks(QList<ncfg_saved_network_row> *out, QString *error);
	bool dns(ncfg_dns_row *out, QString *error);
	/*
	 * Write a configuration drop-in by name.
	 *
	 * Admin, and the daemon refuses text granting more than configuring a
	 * network however this is called. The GUI composes the block rather than
	 * taking one typed in: a text box wired straight to this would be 0117's
	 * remote code execution with a nicer font.
	 */
	bool config_put(const QString &name, const QString &text, bool replace, QString *error);
	/* The same, undone with the file unless confirm() follows in `seconds`. */
	bool config_put_confirmed(const QString &name, const QString &text, bool replace,
	    unsigned seconds, QString *error);
	/* The firewall the machine runs in iptables, as netcfgd's (10.1057). */
	bool firewall_import(ncfg_firewall_import_rows *out, QString *error);
	/* The latest lines of the daemon's log, oldest first (10.1167). Needs `root`. */
	bool log(QList<ncfg_log_row> *out, QString *error);
	/* Since the last time anybody asked, the most first (10.1177). */
	bool traffic(ncfg_traffic_look *out, QString *error);
	/* Take a drop-in away, by the name it was stored under. Needs `root`.
	 *
	 * **No view offers this yet**, and that is deliberate: the window writes
	 * drop-ins from dialogs and lists them nowhere, so a button would have
	 * nothing to point at. What it has is a caller -- a probe that writes a
	 * drop-in and has to leave the machine as it found it, which is the whole
	 * reason the call exists before the view does. */
	bool config_delete(const QString &name, QString *error);
	/* Every configuration file netcfgd reads, in the order it reads them.
	 * Needs `view`.
	 *
	 * **The order is the point, not a detail of the listing.** A later file
	 * overrides an earlier one, so the sequence is the answer to "which of
	 * these two won" -- which is why a view draws them in it rather than
	 * sorting by name. */
	bool configs(QList<ncfg_config_row> *out, QString *error);
	/* The past ones, the newest first; `undo`, whether a restore now could be
	 * undone by itself. Needs `view` (10.1165). */
	bool config_history(QList<ncfg_past_config_row> *out, bool *undo, QString *error);
	/* What going back to the one kept as `number`, or for 0 to `backup`, would
	 * change, as text; empty for nothing. */
	bool config_difference(qint64 number, const QByteArray &backup, QString *out, QString *error);
	/* The configuration there is now, as a tar, and what it has not in it. */
	bool config_backup(QByteArray *out, QStringList *left_out, QString *error);
	/* `number`, or for 0 `backup`, put back; undone unless confirm() follows in
	 * `seconds`, 0 for no window. Needs `root`. */
	bool config_restore(qint64 number, const QByteArray &backup, unsigned seconds, QString *error);
	/*
	 * Whether an existing block is one a client may change: false where the
	 * drop-in named for it is among the configuration files, true where it is
	 * not -- so the block was written somewhere else, by hand (10.778).
	 *
	 * **Hand-written blocks stay read-only to clients**, design section 9.4,
	 * which decision 0030 enforced for the NetworkManager shim by the same
	 * test: the file a client writes is named for the block, so its absence
	 * is the answer and nothing has to remember who wrote what. Without it a
	 * dialog opened on `interface eth0` from `netcfgd.conf` took every edit
	 * and then refused the save with the compiler's "already defined".
	 *
	 * Asked only of a block that exists: a new one has no file yet and is
	 * the client's to write. False where the daemon cannot be asked, so a
	 * blip leaves a dialog editable rather than read-only for no reason.
	 */
	bool written_by_hand(const QString &drop_in);
	/*
	 * Write a link-detection script, through the daemon.
	 *
	 * Needs root on this machine, not merely `root`: a probe is a program
	 * netcfgd runs as root on an interval. A gui running as an ordinary user
	 * gets a refusal saying so, which is the right answer -- and the reason
	 * this goes over the socket at all is 0127, a client cannot write system
	 * files.
	 */
	bool probe_put(const QString &name, const QString &text, bool replace, QString *error);
	/*
	 * The link-detection scripts, from the daemon.
	 *
	 * Asked rather than read off this machine's disk: a client only ever talks
	 * to netcfgd, and these files belong to the machine netcfgd runs on. A gui
	 * listing its own /etc would show the operator's laptop while configuring
	 * a remote machine.
	 */
	bool probes(QList<ncfg_probe_row> *out, QString *error);
	/*
	 * The profiles, and which one is chosen, from the daemon.
	 *
	 * `chosen` is empty when none is, which is the default and is not a
	 * profile called "none": it means the machine runs its own configuration.
	 *
	 * Asked rather than read off this machine's disk, for the reason `probes`
	 * gives -- a gui listing its own /etc/netcfgd/profile would offer to
	 * switch a remote machine to a profile that machine does not have.
	 */
	bool profiles(QList<ncfg_profile_row> *out, QString *chosen, QString *error);
	/*
	 * The modem devices, their SIM order, and which source is in use.
	 *
	 * From the daemon rather than assembled here, for the reason `probes`
	 * gives and one more: the order is in the document and the choice is
	 * runtime state under /run, so a client joining them would be a second
	 * copy of a rule that belongs to the daemon.
	 */
	bool modems(QList<ncfg_modem_row> *out, QString *error);
	/*
	 * The stations associated with the access point on `interface`, and which
	 * way its list reads ("allow", "deny" or empty) in `policy`. `view`,
	 * and what it shows is other people's devices -- see the socket
	 * protocol's own warning about that tier.
	 */
	bool stations(const QString &interface, QList<ncfg_station_row> *out, QString *policy,
	    QString *error);
	/* The estate's logins, asked of this machine's fuzznet node, which answers
	 * the `root` tier; refused for a window opened on another host. */
	bool logins(QList<ncfg_login_row> *out, QString *error);
	bool login_save(const ncfg_login_row &login, QString *error);
	bool login_password(const QString &principal, const QString &password, QString *error);
	bool login_remove(const QString &principal, QString *error);
	/* Everybody's, and whose the certificate in `file` is from now on. */
	bool login_devices(QList<ncfg_login_device_row> *out, QString *error);
	bool login_device_add(const QString &principal, const QString &file, const QString &label,
	    QString *error);
	bool login_device_remove(const QString &print, QString *error);
	/* Whether a host that may check a password can be asked from this machine
	 * now (10.963); true where fuzznet did not say. */
	bool login_password_askable();
	/* The routing rules the configuration declares -- what was asked for,
	 * rather than what the kernel currently has, which is drift's question. */
	bool rules(QList<ncfg_rule_row> *out, QString *error);
	/* The firewall the configuration declares, whole, for the view that
	 * writes the block back whole. */
	bool firewall(ncfg_firewall_settings *out, QString *error);
	/* What each installed rule has matched since netcfgd last replaced its
	 * table (10.901), keyed `chain/name`, from the observation. */
	bool firewall_counts(QHash<QString, ncfg_firewall_count_row> *out, QString *error);
	/* What filters this machine besides netcfgd (10.1034): other programs'
	 * nftables chains at its hooks, which of them drop by default, and what
	 * legacy iptables holds, as lines -- from the observation. */
	bool firewall_elsewhere(ncfg_firewall_elsewhere_rows *out, QString *error);
	/* The host lists the configuration declares, for the tab that edits
	 * them. */
	bool host_lists(QList<ncfg_host_list_row> *out, QString *error);
	/* The zones the configuration declares, for the tab that edits them. */
	bool zones(QList<ncfg_zone_row> *out, QString *error);
	/* The managed switches and UniFi controllers the configuration names, each
	 * with what the daemon last observed of it (10.1123). */
	bool managed_switches(QList<ncfg_managed_switch_row> *out, QString *error);
	bool unifis(QList<ncfg_unifi_row> *out, QString *error);
	/* The certificate the controller at `url` presents to the daemon's host,
	 * "sha256:...": `ncfg unifi fingerprint`, asked of the daemon. A network
	 * round trip of up to the daemon's 3 s: never on the window's thread. */
	bool unifi_fingerprint(const QString &url, QString *certificate, QString *error);
	/* The meshes the configuration declares, for the tab that edits them. */
	bool meshes(QList<ncfg_mesh_row> *out, QString *error);
	/* The local DNS records the configuration declares (0303). */
	bool dns_records(QList<ncfg_dns_record_row> *out, QString *error);
	/* The block lists the configuration declares (0305). */
	bool block_lists(QList<ncfg_block_list_row> *out, QString *error);
	/* The leases netcfgd's DHCP servers hold, from the observation (0303). */
	bool leases(QList<ncfg_lease_row> *out, QString *error);
	/* Every DHCP server's reservations, in one request. */
	bool reservations(QList<ncfg_reserved_row> *out, QString *error);
	/* The ports UPnP has mapped for clients, from the observation. */
	bool upnp_mappings(QList<ncfg_mapping_row> *out, QString *error);
	bool bluetooth(QList<ncfg_bluetooth_row> *out, QString *error);
	/* Every hook on every interface, in interface order. */
	bool hooks(QList<ncfg_hook_row> *out, QString *error);
	/*
	 * The same hooks with their scripts, which needs `root`.
	 *
	 * A heavier tier than the listing, and deliberately: this returns a
	 * program netcfgd runs as root, from a file kept at 0700 because nobody
	 * else needs to read it. A view that shows what runs and when calls
	 * `hooks`; this is for the editor, which is `root` to save anyway.
	 */
	bool hook_scripts(QList<ncfg_hook_script> *out, QString *error);
	/* The host-wide policy the configuration declares. */
	bool globals(ncfg_globals *out, QString *error);
	bool interface_config(const QString &interface, ncfg_interface_config *out, QString *error);
	/* Every device: the union of what the kernel has and what the document
	 * describes, for the reason the link inventory is a union (0246). */
	bool devices(QList<ncfg_device_row> *out, QString *error);
	/* Every access point the configuration describes, with what is running
	 * joined on. Empty for a machine that offers none. */
	bool access_points(QList<ncfg_access_point_config> *out, QString *error);
	/* One device's configuration, defaults where the document has no block. */
	bool device_config(const QString &device, ncfg_device_config *out, QString *error);
	/* The credentials this machine holds, by name. Never by value: there is
	 * no field that could carry one. */
	bool secrets(QList<ncfg_secret_row> *out, QString *error);
	/* `@secret:NAME` for each stored secret, sorted, for a key that names one
	 * to offer them; empty where the daemon will not list them to this
	 * connection. */
	QStringList stored_secret_references();
	/* The radios whose device says `wifi { backend = "netcfgd" }`: joined by
	 * netcfgd's own station, which leaves some 802.1X networks unjoined
	 * (10.1105). Empty where none does, or the daemon would not say. One
	 * `show` per radio, so for a dialog being opened, not for a refresh. */
	QStringList own_station_radios();
	/* The links the daemon observes, by name, for a key that names one to
	 * offer them; empty where it would not say. */
	QStringList link_names();
	/* Write what this machine is running into a profile, and select it.
	 * Needs `root`. */
	bool profile_save(const QString &name, bool replace, QString *error);
	/*
	 * Choose a profile, or stop using one with an empty name. Needs `root`.
	 *
	 * A verb rather than a write of netcfgd's own filename, so the gui never
	 * spells it. The network is reconfigured as soon as this returns -- the
	 * daemon reconciles a changed configuration on its own -- so ask first.
	 */
	bool profile_set(const QString &name, QString *error);
	/* Delete a profile that `profile_save` made (10.801). Needs `root`; the
	 * daemon refuses the one in use, a shipped one, and one written by hand. */
	bool profile_delete(const QString &name, QString *error);

	/*
	 * Apply, with a confirm window in seconds or 0 for none.
	 *
	 * The window is an argument rather than a policy for the reason the C
	 * header gives: a change can cut off the person making it, and neither
	 * "always arm one" nor "never arm one" is right for every apply. The
	 * screen asks, and passes the answer through.
	 *
	 * `consent` is the same shape of argument and for a stronger version of
	 * the same reason: the plan says what is refused and this says which of
	 * those the person at the screen agreed to, and the two must not be one
	 * value. An empty one is the ordinary apply.
	 */
	bool apply(unsigned confirm_seconds, const ncfg_consent_rows &consent,
	       QList<ncfg_record_row> *out, QString *error);
	/*
	 * What this connection may do, asked once at the handshake.
	 *
	 * Three independent answers rather than a level: netcfgd's tiers are three
	 * group memberships, and a machine may grant `root` to a group the
	 * operator is in while `wifi` goes to one they are not.
	 *
	 * A daemon that does not answer -- one older than the field -- grants
	 * nothing here, and the caller decides what to make of that. This window
	 * treats "could not tell" as permitted: the daemon refusing produces a
	 * sentence naming the tier that was needed, and a greyed-out button
	 * produces nothing at all.
	 */
	ncfg_tiers_t tiers();

	/* The machine's own commit-confirm window in seconds, or 0 if its
	 * configuration names none. Asked rather than assumed: a client with a
	 * default of its own would disagree with `ncfg apply` on the same machine
	 * about how long an operator has to confirm. */
	unsigned confirm_default();

	bool confirm(QString *error);
	bool revert(QString *error);

	/*
	 * **Reads off the window's thread** (10.1110). A pane's read is a round trip
	 * to the daemon, through fuzznet to another machine where the window is on
	 * one, and the stations view once stood 5.9 s on the window's thread while
	 * the daemon answered slowly. So a read is made on a client of its own, in
	 * the thread pool, and what it came to is handed back (`pane_read.h`).
	 *
	 * **What the client shares is decided here, on the window's thread**: which
	 * socket reaches another node, and whether it is root's, is this process's
	 * record of the estate, written by the estate's look (10.1104). `reader()`
	 * takes it now; `read_with` runs in the pool and reads nothing shared.
	 *
	 * A client per read at once, not this connection's own: `ncfg_client_t` is
	 * one request at a time, and the window's own requests -- every write -- go
	 * on using it here. The readers' clients are kept between reads, at most a
	 * few, so a read costs no connect and a fuzznet that did not answer is not
	 * tried again by each (the client's `fuzznet_after`); a reopen or a move to
	 * another node closes them, and one handed back after it is closed.
	 */
	struct reader_spec {
		QString                       path;
		QString                       node;
		QByteArray                    route;
		bool                          via_root = false;
		quint64                       opened = 0;
		std::shared_ptr<ncfg_readers> readers;
	};
	reader_spec reader() const;
	/* Runs `read` against a connection like this one, on the calling thread,
	 * which is the pool's. False where no client could be had: `read` is run all
	 * the same, unconnected, and says `not connected` as this one would. */
	static bool read_with(const reader_spec &spec, const std::function<void(ncfg_connection &)> &read);
	/* Counts every open, reopen and close: a read asked before the count moved
	 * was of another connection, and its answer is not this one's. */
	quint64 opened_count() const;

private:
	std::shared_ptr<ncfg_readers> readers;
	void readers_moved();

	ncfg_client_t *client = nullptr;
	QString        path;
	QString        node_key;
	/* Where it was, after a reopen that failed: what the next one tries. */
	QString        lost;
	bool           lost_node = false;
};

#endif /* NCFG_CONNECTION_H */
