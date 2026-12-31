/*
 * plan.h -- diff(desired, observed) -> an ordered list of typed actions.
 *
 * WHAT THIS MODULE IS FOR
 *   Not being a black box is what netcfgd sells, and this is where "what will
 *   change?" becomes an answerable question. Two properties are load-bearing
 *   and are tested rather than asserted:
 *
 *     * **An already-correct system produces an empty plan.** Zero actions,
 *       nothing touched. That is the normal case, not the edge case.
 *     * **Applying a plan twice produces an empty second plan.** A pass that
 *       adds something and removes it again on the next reconcile is the
 *       failure this module is arranged to make visible.
 *
 *   The safety property that outranks both: **nothing foreign is ever
 *   removed.** Only objects carrying netcfgd's own tag may be deleted to
 *   satisfy the desired state, and the single place that is decided is
 *   `ncfg_ownership_may_remove` in `observed.h` (decision 0002).
 *
 * WHAT A PLAN OWNS, AND WHAT IT BORROWS
 *   **Every string, every list and every route and rule in a plan is the
 *   plan's own**, interned when the action was added and freed by
 *   `ncfg_plan_free`. A caller builds an op on the stack pointing at whatever
 *   it has to hand and never thinks about lifetimes again.
 *
 *   **Four values are borrowed rather than copied**, and they are named here
 *   because a borrow nobody wrote down is a use-after-free waiting for a
 *   caller who kept the plan: an interface kind, a DNS policy, a WireGuard
 *   peer list and a routing rule list. Each is a deep tree the document
 *   already holds, each reaches a plan exactly as the document spells it, and
 *   a deep copy of all four would be a second reading of the model to keep in
 *   step with the first. **So a plan must not outlive the document it was
 *   built from.** That is true of every caller in this project -- a plan is
 *   built, written or applied, and dropped, inside one call -- and it is a
 *   divergence from the Rust, where `Op` owns everything it carries.
 *
 * THE ID SENTINEL
 *   `ncfg_plan_add` answers `NCFG_PLAN_NO_ACTION` for an action that was not
 *   emitted -- a guard refused it, or the device is unmanaged. Callers
 *   accumulate ids into dependency lists, so the sentinel would otherwise
 *   travel into a plan as a dependency on action 4294967295; it is dropped
 *   where dependency lists are built rather than at each call site, because a
 *   site added later would not know to ask. The Rust records this as a defect
 *   that shipped: guarding a bridge member made the bridge's `link.up` and
 *   `addr.add` depend on an action that did not exist (0097).
 *
 * ERRORS
 *   base.h's convention throughout: 1 or 0, and a sentence.
 */
#ifndef NCFG_PLAN_H
#define NCFG_PLAN_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/observed.h"
#include "ncfg/value.h"

/* ------------------------------------------------------------------------ *
 * The action taxonomy
 * ------------------------------------------------------------------------ */

/*
 * What an action does.
 *
 * **The whole taxonomy is here even where this build emits only part of it.**
 * It is the vocabulary the control socket speaks, and a reader comparing this
 * against the Rust's `Op` should find the same list rather than the subset
 * that happens to match what the port has reached. `doc/schema/plan.json`
 * carries one sample of each, and `plan_test.c` writes all forty-eight back.
 */
typedef enum {
	NCFG_OP_LINK_CREATE,
	NCFG_OP_LINK_DELETE,
	NCFG_OP_LINK_SET_MTU,
	NCFG_OP_LINK_SET_MAC,
	NCFG_OP_LINK_SET_MASTER,
	NCFG_OP_LINK_UNSET_MASTER,
	NCFG_OP_LINK_UP,
	NCFG_OP_LINK_DOWN,
	NCFG_OP_ADDR_ADD,
	NCFG_OP_ADDR_DEL,
	NCFG_OP_ROUTE_ADD,
	NCFG_OP_ROUTE_DEL,
	NCFG_OP_BACKEND_START,
	NCFG_OP_BACKEND_STOP,
	NCFG_OP_BACKEND_RELOAD,
	NCFG_OP_BRIDGE_VLAN_ADD,
	NCFG_OP_BRIDGE_VLAN_DEL,
	NCFG_OP_WIFI_SET_PROFILES,
	NCFG_OP_WIFI_ASSOCIATE,
	NCFG_OP_WIFI_DISASSOCIATE,
	NCFG_OP_WIFI_SET_REGDOM,
	NCFG_OP_ACCESS_CONTROL_ADD,
	NCFG_OP_ACCESS_CONTROL_DEL,
	/* An 802.11k neighbour given to, or taken from, a running hostapd over
	 * its control socket (10.595). */
	NCFG_OP_NEIGHBOUR_ADD,
	NCFG_OP_NEIGHBOUR_DEL,
	/* A BSS transition request to one station (10.595 item 2). */
	NCFG_OP_STATION_STEER,
	NCFG_OP_LINK_SET_BOND,
	NCFG_OP_LINK_SET_BRIDGE,
	NCFG_OP_LINK_SET_MACVLAN,
	NCFG_OP_LINK_SET_TUNNEL,
	NCFG_OP_LINK_SET_VXLAN,
	NCFG_OP_WG_SET_DEVICE,
	NCFG_OP_WG_SET_PEERS,
	NCFG_OP_DNS_APPLY,
	NCFG_OP_LINK_SET_OFFLOADS,
	/* Autonegotiation, speed and duplex, over ethtool (project.md 10.877). */
	NCFG_OP_LINK_SET_LINK_MODES,
	/* Receive and transmit ring sizes, over ethtool (project.md 10.881). */
	NCFG_OP_LINK_SET_RINGS,
	/* A station radio's four-address (WDS) mode, over nl80211 (10.587). */
	NCFG_OP_LINK_SET_WDS,
	/* A station radio's power saving, over nl80211 (10.1184): `u.set_wds`, the same two. */
	NCFG_OP_WIFI_SET_POWER_SAVE,
	/* netcfgd's own station (0348): join an open network, or leave. */
	NCFG_OP_WIFI_JOIN,
	/* And a fresh look at what it hears, where nothing it may join was heard;
	 * `u.wifi_join.name` alone. */
	NCFG_OP_WIFI_SCAN,
	/* A bridge port's isolation (`IFLA_BRPORT_ISOLATED`, 10.912). */
	NCFG_OP_LINK_SET_ISOLATED,
	/* Wake-on-LAN, over ethtool (project.md 10.917). */
	NCFG_OP_LINK_SET_WOL,
	NCFG_OP_LINK_SET_IPV6_TOKEN,
	NCFG_OP_RULE_ADD,
	NCFG_OP_RULE_DEL,
	NCFG_OP_QDISC_SET,
	NCFG_OP_QDISC_RESET,
	NCFG_OP_INGRESS_REDIRECT,
	NCFG_OP_INGRESS_REDIRECT_CLEAR,
	NCFG_OP_SYSCTL_SET_FORWARDING,
	NCFG_OP_SYSCTL_SET_PRIVACY,
	NCFG_OP_SYSCTL_SET_ACCEPT_RA,
	NCFG_OP_HOSTNAME_SET,
	NCFG_OP_NFTABLES_REPLACE,
	NCFG_OP_FIREWALL_REPLACES,
	NCFG_OP_HOOK_RUN,
	NCFG_OP_COMMIT_ARM,
	NCFG_OP_COMMIT_CONFIRM,
	NCFG_OP_COMMIT_REVERT,
	/* A router's switch's whole VLAN table (10.1094). Last, so that every
	 * kind before it keeps its number. */
	NCFG_OP_SWCONFIG_SET,
	/* A managed switch moved to what its block says (10.1117). After it the
	 * UniFi ops, last. */
	NCFG_OP_MANAGED_SWITCH_SET,
	/* One object on a UniFi controller made as the document says, and one
	 * taken away (10.1114). Last, so that every kind before them keeps its
	 * number. */
	NCFG_OP_UNIFI_SET,
	NCFG_OP_UNIFI_DELETE
} ncfg_op_kind_t;

/* One driver offload and the state it is being moved to. */
typedef struct {
	/* The kernel's own spelling, e.g. `rx-checksum`. */
	const char *name;
	int         wanted;
} ncfg_offload_t;

/*
 * An action's payload.
 *
 * A union rather than one flat struct with fifty members: the Rust this
 * replaces is an enum, and a reader checking that the two carry the same
 * fields can do it arm by arm. Every `const char *` in here is the plan's own
 * (see the note at the top); the four pointers into the model are not.
 */
typedef struct {
	int kind; /* ncfg_op_kind_t */
	union {
		/* `{ "name": ... }` and nothing else. Nine ops share the shape. */
		struct {
			const char *name;
		} named;
		/* `swconfig.set`: switch NAME's VLANs on or off, and its table, each
		 * entry "VID: PORTS" -- the whole of it, set after a reset (10.1094). */
		struct {
			const char        *name;
			int                vlans_on;
			const char *const *vlans;
			size_t             count;
		} swconfig;
		/*
		 * `managed_switch.set` (10.1117): switch NAME, reached as it says --
		 * address, port, SNMP version, user and words, and its secrets by
		 * reference, never by value, so that a revert reaches a switch whose
		 * block is gone -- moved to its VLANs, names and ports as
		 * ncfg/managed_switch.h's `ncfg_msw_want_t` spells them.
		 */
		struct {
			const char        *name;
			const char        *address;
			int64_t            port;
			const char        *version;
			const char        *user;
			const char        *auth;
			const char        *privacy;
			const char        *auth_secret;      /* "provider:name", or NULL */
			const char        *privacy_secret;
			const char        *community_secret;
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
		} managed_switch;
		/* `unifi.set` and `unifi.delete` (10.1114): on the controller of
		 * the `unifi` block CONTROLLER, the `vlan` or `access_point` NAME.
		 * A set with `fields` NULL makes it as the document's block says;
		 * with `fields`, as they say -- netcfgd's own JSON of the members
		 * it manages, never a secret, which is what an inverse puts back. */
		struct {
			const char *controller;
			const char *object;
			const char *name;
			const char *fields;
		} unifi;
		struct {
			const char                  *name;
			/* Borrowed from the document. */
			const ncfg_interface_kind_t *kind;
		} link_create;
		struct {
			const char *name;
			int64_t     mtu;
		} set_mtu;
		struct {
			const char *name;
			const char *mac;
		} set_mac;
		struct {
			const char *name;
			const char *master;
		} set_master;
		/*
		 * Whether the mode is part of this.
		 *
		 * It can only be on a bond with no members: the kernel answers
		 * `ENOTEMPTY` otherwise and rejects the whole message, so a request
		 * carrying a mode it will not take also fails to set the monitoring
		 * interval beside it. The planner knows which case this is and says
		 * so here rather than leaving the executor to ask.
		 */
		struct {
			const char *name;
			int         mode;
		} set_bond;
		struct {
			const char *name;
			const char *token;
		} set_ipv6_token;
		struct {
			const char           *name;
			const ncfg_offload_t *features;
			size_t                feature_count;
		} set_offloads;
		/* -1 for autoneg or duplex, 0 for speed: leave it as it is. */
		struct {
			const char *name;
			int         autoneg;
			uint32_t    speed;
			int         duplex; /* DUPLEX_HALF or DUPLEX_FULL */
		} set_link_modes;
		/* 0 for either: leave that ring as it is. */
		struct {
			const char *name;
			uint32_t    rx;
			uint32_t    tx;
		} set_rings;
		struct {
			const char *name;
			int         on;
		} set_wds;
		/* The network's id, and its SSID in lowercase hex; both NULL to leave
		 * the one joined. */
		struct {
			const char *name;
			const char *network;
			const char *ssid;
		} wifi_join;
		/* The same shape: a port and whether it is isolated. */
		struct {
			const char *name;
			int         on;
		} set_isolated;
		/* `WAKE_*` bits, each of `NCFG_WOL_MANAGED` on or off as said. */
		struct {
			const char *name;
			uint32_t    modes;
		} set_wol;
		struct {
			const char   *iface;
			const char   *addr;
			ncfg_optint_t preferred_lifetime;
			ncfg_optint_t valid_lifetime;
		} addr_add;
		struct {
			const char *iface;
			const char *addr;
		} addr_del;
		struct {
			const char         *iface;
			const ncfg_route_t *route;
		} route;
		struct {
			int         kind; /* ncfg_backend_kind_t */
			const char *iface;
		} backend;
		struct {
			const char *iface;
			int64_t     vid;
			int         pvid;
			int         untagged;
			int         on_self;
		} bridge_vlan;
		struct {
			const char        *device;
			const char *const *profiles;
			size_t             profile_count;
		} set_profiles;
		struct {
			const char *device;
			const char *network_id;
		} associate;
		struct {
			const char *device;
		} device;
		struct {
			const char *device;
			const char *country;
		} regdom;
		struct {
			const char *iface;
			int         list; /* ncfg_acl_policy_t */
			const char *station;
		} access_control;
		/* hostapd's own spelling of an entry, as `SHOW_NEIGHBOR` prints one:
		 * the BSSID, the SSID as hex, the report element as hex. A removal
		 * carries the whole entry too, so its inverse can put it back. */
		struct {
			const char *iface;
			const char *bssid;
			const char *ssid;
			const char *nr;
		} neighbour;
		/*
		 * `target` is the BSSID the station is moved to, from the access
		 * point's own neighbour list; NULL is every neighbour on that list,
		 * the station to choose. `imminent` is disassociation imminent:
		 * the station is disassociated if it does not go.
		 */
		struct {
			const char *iface;
			const char *station;
			const char *target;
			int         imminent;
		} steer;
		struct {
			const char   *iface;
			/* A reference, never a key: a plan goes to /run and over the
			 * socket, and constraint 5 holds for both. */
			const char   *private_key_ref;
			ncfg_optint_t listen_port;
			ncfg_optint_t fwmark;
		} wg_device;
		struct {
			const char           *iface;
			/* Borrowed from the document. */
			const ncfg_wg_peer_t *peers;
			size_t                peer_count;
		} wg_peers;
		struct {
			/* An interface name, or `globals`. */
			const char              *scope;
			/* Borrowed from the document, or from the observer. */
			const ncfg_dns_policy_t *policy;
		} dns;
		struct {
			const ncfg_routing_rule_t *rule;
		} rule;
		struct {
			const char   *iface;
			/* The scheduler, as the kernel spells it. */
			const char   *kind;
			ncfg_optint_t bandwidth_bits;
			int           ingress;
			/* `cake` told to find hosts behind NAT, on a link netcfgd
			 * masquerades out of or the ifb shaping one's ingress. */
			int           nat;
			/* An htb tree, as `ncfg_qdisc_tree_text` writes it
			 * (10.1008); NULL for any other scheduler. */
			const char   *tree;
		} qdisc;
		struct {
			const char *iface;
		} iface;
		struct {
			const char *iface;
			const char *target;
		} redirect;
		struct {
			const char *iface;
			int         enabled;
		} forwarding;
		struct {
			const char *iface;
			int         prefer_temporary;
		} privacy;
		struct {
			const char *iface;
			/* `2` to accept, `1` to hand the interface back. Never `0`. */
			int64_t     value;
		} accept_ra;
		/*
		 * netcfgd's whole nftables table, replaced in one transaction
		 * (0294): the NAT chain's uplinks and layer one's firewall, carried
		 * together because the table is replaced whole and a replacement
		 * that left either out would delete it (10.592).
		 */
		struct {
			/* Sorted. Empty, with no firewall, removes the table. */
			const char *const     *uplinks;
			size_t                 uplink_count;
			/* NULL is a document with no `firewall` block. The plan owns
			 * its copy. */
			const ncfg_firewall_t *firewall;
			/* The port forwards (0298), by interface then name. The plan
			 * owns the array and interns its strings. */
			const ncfg_forward_rule_t *forwards;
			size_t                     forward_count;
			/* Flow offload (0319): `has` where the table carries a
			 * flowtable, its value an `ncfg_flow_offload_t`, over these
			 * devices, sorted and interned. */
			ncfg_optint_t              offload;
			const char *const         *offload_devices;
			size_t                     offload_device_count;
			/* MSS clamping (0334): the interfaces whose forwarded TCP
			 * has its MSS clamped, sorted and interned. */
			const char *const         *clamp;
			size_t                     clamp_count;
		} nftables;
		/*
		 * The other firewalls' chains that are to be out of force, and no
		 * others (10.1057): what is listed is taken out and kept, and
		 * what was kept and is not listed is put back. So one op is its
		 * own inverse, with the list as it was. Interned.
		 */
		struct {
			const char *const *entries;
			size_t             count;
		} replaces;
		struct {
			const char *iface;
			int         phase; /* ncfg_hook_phase_t */
			const char *path;
			/* A lease's address or a carrier's `up`/`down`, for the phases
			 * that are events rather than lifecycle points. NULL otherwise. */
			const char *value;
		} hook;
		struct {
			int64_t window_seconds;
		} commit_arm;
		struct {
			const char *to_document_hash;
		} commit_revert;
	} u;
} ncfg_op_t;

/* A stable short name, for logs, for `ncfg plan` and for the wire tag. */
const char *ncfg_op_name(const ncfg_op_t *op);

/*
 * Whether this action can interrupt traffic on the interface it touches.
 *
 * A guard blocks the disruptive ones (decision 0010). The list is wider than
 * "removes the link" on purpose: changing the address on an interface carrying
 * an NFS mount breaks it exactly as thoroughly as downing it, and enslaving an
 * interface to a bridge moves its addresses.
 */
int ncfg_op_is_disruptive(const ncfg_op_t *op);

/*
 * Whether this op configures the whole host rather than one interface.
 *
 * `ncfg_op_interface` answering NULL is not the same question. The daemon's
 * drift loop restricts a plan to the interfaces that opted into reconciling,
 * so anything answering NULL was dropped -- and a `resolv.conf` another
 * resolver had overwritten could never be put back (0165), nor netcfgd's
 * nftables table once OpenWrt's `fw4 flush` had deleted it, nor a policy rule
 * (0318). Deliberately a list rather than "names no interface": the three
 * commit ops also name none and must never be swept into a drift pass.
 */
int ncfg_op_is_host_wide_config(const ncfg_op_t *op);

/* Which interface this acts on, where it acts on one, and NULL otherwise. */
const char *ncfg_op_interface(const ncfg_op_t *op);

/*
 * The object this action acts on, as a key that is the same across re-plans.
 *
 * **Three records asked for this from three directions**, which is why it is
 * one function rather than three: 0287 needs a rule's standing to attach to
 * the same row in a list after a re-plan, 0289 needs a guard's subject to be
 * something better than a string compared against an interface name, and 0290
 * needs a lock to name the value it refuses to let netcfgd set.
 *
 * `class:scope` or `class:scope/detail`, where the class is the **object**
 * rather than the action -- `link.up` and `link.down` share `link:eth0`,
 * because they are two things done to one object, while `link.set_mtu` is
 * `mtu:eth0`, because an MTU is a value somebody may own separately from the
 * link that carries it. The scope is the interface, or `host` for the things
 * that belong to the machine.
 *
 * **The detail is only as fine as netcfgd can name today**, and where it is
 * absent the subject is coarser than a lock might eventually want: a backend
 * is named by its kind, a route by its destination, a routing rule by its
 * priority -- which `document.h` already calls the thing it is "selected by
 * across the whole system" -- and a hook by its phase. An op whose object
 * netcfgd cannot name finer than its interface says so by having no detail,
 * rather than by inventing a number nothing else uses.
 *
 * 1 with `out` filled. 0 for a kind with no subject, or a buffer too small --
 * and the buffer is checked rather than truncated, because a truncated key
 * that happens to match another is worse than a refusal.
 */
#define NCFG_OP_SUBJECT_MAX 192u
int ncfg_op_subject(const ncfg_op_t *op, char *out, size_t out_size);

/*
 * Whether `length` bytes at `name` are a subject class this build knows.
 *
 * **For catching a lock that protects nothing.** `global { locked = [...] }`
 * takes subject keys as strings, so `mut:eth0` is a plausible-looking entry
 * that matches no action ever -- protection an operator believes in. The
 * class is the half that can be checked without knowing the machine: an
 * interface that does not exist yet is a reasonable thing to lock in advance,
 * and a class that does not exist is a typo or a document from a newer
 * netcfgd.
 *
 * Answered by walking the op kinds rather than from a second list, so the
 * classes this knows are exactly the classes `ncfg_op_subject` can produce
 * and the two cannot drift.
 */
int ncfg_op_subject_class_known(const char *name, size_t length);

/* ------------------------------------------------------------------------ *
 * What an action carries besides the op
 * ------------------------------------------------------------------------ */

/*
 * Which desired field differs from which observed field, and how.
 *
 * Carried on every action so that `ncfg plan` can say *why* rather than only
 * *what*. An action list without reasons is a black box with extra steps.
 */
typedef struct {
	/* NULL where the action names no interface. */
	const char *interface;
	/* A dotted path into the document, for example `addressing[0]`. */
	const char *field;
	/* The desired value, rendered, or `<absent>`. */
	const char *desired;
	/* The observed value, rendered, or `<absent>`. */
	const char *observed;
} ncfg_reason_t;

/*
 * One line saying what an action does and why: `<op> <iface>  <field>:
 * <desired> (was <observed>)`.
 *
 * Takes the op NAME rather than the op, because the three things that render
 * an action hold different shapes of it -- a plan holds `ncfg_op_t`, a journal
 * record and a refusal hold the name already copied -- and a renderer taking
 * the name serves all three. `NCFG_DESCRIBE_MAX` is the ceiling, and
 * truncation shows.
 *
 * It was a `static` in `cli/plan.c` until the apply loop needed the same line
 * for the log. A second copy would have been two renderings of one fact, which
 * drift apart in the direction nobody notices: the operator reading `ncfg
 * apply` and the operator reading the journal would be told the same action in
 * two wordings, and neither would be wrong.
 */
#define NCFG_DESCRIBE_MAX 1024
const char *ncfg_action_describe(const char *op, const ncfg_reason_t *reason, char *out,
    size_t out_size);

/* One step of a plan. */
typedef struct {
	/* Position in the plan, and the handle `depends_on` refers to. */
	uint32_t        id;
	ncfg_op_t       op;
	ncfg_reason_t   reason;
	const uint32_t *depends_on;
	size_t          depends_count;
	/* How to undo it. `has_inverse == 0` means irreversible, and the plan
	 * carries a warning saying commit-confirm will not revert it. */
	int             has_inverse;
	ncfg_op_t       inverse;
} ncfg_action_t;

/* Something the operator should know that is not an action. */
typedef struct {
	const char *message;
	/* NULL where it concerns no single interface. */
	const char *interface;
} ncfg_warning_t;

/*
 * An action netcfgd declined to plan, and why.
 *
 * First-class rather than a warning string, because "what did it decline?" is
 * a question a script has to answer as well as a human, and because burying it
 * among warnings is how it gets ignored (decision 0010).
 */
typedef struct {
	const char   *interface;
	/* The op that was not planned, by name. */
	const char   *op;
	/* What the guard says depends on this interface. */
	const char   *guard;
	/* Why the action existed, so the reader knows what is not happening. */
	ncfg_reason_t reason;
	/* The exact invocation that consents to it. */
	const char   *override_with;
} ncfg_refusal_t;

/*
 * Secret material a plan walks away from and cannot take back.
 *
 * Not a refusal, which is an *action* a guard dropped and can name. Nothing is
 * dropped here: `managed = false` already means netcfgd plans nothing for the
 * device (0035), and the hazard is that absence continuing. Only for
 * credentials that cannot be revoked from this host -- a notice that fires for
 * everything is one people learn to pass over (0042).
 */
typedef struct {
	const char *interface;
	/* What stays behind, and where. */
	const char *credential;
	/* Why it cannot simply be withdrawn later. */
	const char *irrevocable;
	/* The configuration change that removes it instead. */
	const char *remove_with;
	/* The exact invocation that consents to leaving it, for this run. */
	const char *consent_with;
} ncfg_stranded_t;

/* ------------------------------------------------------------------------ *
 * The plan
 * ------------------------------------------------------------------------ */

/* The answer `ncfg_plan_add` gives for an action it did not emit. */
#define NCFG_PLAN_NO_ACTION ((uint32_t)0xffffffffu)

/*
 * An ordered DAG of actions, plus what could not be planned.
 *
 * The action list is already in a valid execution order, so an executor that
 * ignores `depends_on` entirely still behaves correctly. The edges are there
 * so an executor that wants to parallelise, or a reader who wants to know
 * *why* this comes before that, has the information.
 */
typedef struct ncfg_plan ncfg_plan_t;

/* One aggregate the plan releases with its own free. See `ncfg_plan_adopt`. */
typedef struct {
	void *owned;
	void (*release)(void *owned);
} ncfg_plan_adopted_t;

struct ncfg_plan {
	ncfg_action_t   *actions;
	size_t           action_count;
	ncfg_warning_t  *warnings;
	size_t           warning_count;
	ncfg_refusal_t  *refusals;
	size_t           refusal_count;
	ncfg_stranded_t *stranded;
	size_t           stranded_count;

	/*
	 * Everything above points into here.
	 *
	 * One array of allocations rather than a `free` walk per action: an op is
	 * a union of thirty arms and a walk over it would be a third list to keep
	 * in step with the enum and the writer. Interning makes every string in a
	 * plan the plan's, freed in one loop, and makes the ownership rule one
	 * sentence instead of thirty.
	 */
	void   **owned;
	size_t   owned_count;
	size_t   owned_capacity;
	/*
	 * And what does not fit that, because it has a free of its own.
	 *
	 * The arena above is a list of flat blocks and one loop over `free` is the
	 * whole of its argument. An aggregate that owns an arena itself cannot go
	 * in it -- freeing the outer block would strand everything inside -- so it
	 * is adopted with its release instead. See `ncfg_plan_adopt`, which says
	 * why anything needs adopting at all.
	 */
	ncfg_plan_adopted_t *adopted;
	size_t               adopted_count;
	size_t               adopted_capacity;
	/* Set by the first allocation failure and never cleared, so a caller may
	 * build a whole plan and check once -- `ncfg_buf_t`'s discipline. */
	int      failed;
};

/* How to build the plan. */
typedef struct {
	/*
	 * Seconds before an unconfirmed change reverts.
	 *
	 * Absent means the caller did not say and the document's
	 * `globals.confirm_default` answers instead. **Zero is how a caller says
	 * *no* window despite that default, and is the only way to say it**: a
	 * window of no seconds would arm and expire, which is two spellings of
	 * "no" where one of them reverts the change. A document saying
	 * `confirm = 0` means the same thing, which is where the defect was: that
	 * guard covered only the caller's option, so `global { confirm = 0 }`
	 * armed a window of zero seconds (0094).
	 */
	ncfg_optint_t      confirm_window;
	/* Hash of the document to revert to, computed at plan time rather than
	 * after a failure, when the network may already be unreachable. */
	const char        *revert_to;
	/*
	 * Interfaces the operator has explicitly consented to disrupt.
	 *
	 * Named rather than a blanket `--force`, because a blanket override is the
	 * flag people alias and stop reading, and it consents to disrupting the
	 * interfaces they had not thought about as well.
	 */
	const char *const *allow_disruption;
	size_t             allow_disruption_count;
	/*
	 * Interfaces to take down and bring back up, whatever else this plan does.
	 *
	 * **The option half of 0152.** Advancing a modem to its next SIM source
	 * publishes the choice, and a `pre_up` hook is what acts on it -- but
	 * `pre_up` fires at bring-up, and a link whose probe is failing is still
	 * up. So something has to cycle it, and that something is **the planner
	 * rather than the daemon reaching past it**: an action assembled by hand
	 * and handed to an executor would miss the `managed` choke point 0035
	 * exists to be, so an unmanaged device could be cycled by a code path that
	 * never asked.
	 *
	 * Per interface, like `allow_disruption` and for its reason: this takes a
	 * link down, which is a disruption somebody has to have asked for. An
	 * interface that is already down, or that the document disables, is not
	 * cycled -- there is nothing to take down, and the bring-up it would wait
	 * for is not happening.
	 */
	const char *const *cycle;
	size_t             cycle_count;
	/*
	 * Interfaces whose irrevocable credentials the operator consents to
	 * leaving behind.
	 *
	 * Named rather than a blanket switch, for `allow_disruption`'s reason and
	 * a sharper one: what is consented to here cannot be taken back (0042). A
	 * key left loaded on a device netcfgd is walking away from is a key whose
	 * authority is a public key in every peer's configuration, and those
	 * machines may not be yours.
	 */
	const char *const *strand_credentials;
	size_t             strand_credentials_count;
	/*
	 * Backends that are running, will not answer, and may be restarted.
	 *
	 * 0141: a wedged backend fails loudly and is restarted only when asked,
	 * because netcfgd cannot tell a wedged daemon from a slow answer on a
	 * loaded machine and killing a healthy one is the worse failure. Per
	 * interface, like the two lists above, and bounded by the same restart
	 * counter an ordinary start is: consent is not consent to a loop.
	 */
	const char *const *restart_wedged;
	size_t             restart_wedged_count;
	/*
	 * Somebody's session does not keep a link as it is: an ssh session's, or an
	 * operator's of the estate. For a change many hosts make at one instant (0349),
	 * which its asker made knowing that their own way in moves, and which is put back
	 * where they do not find it again. A mounted share still holds its link: nobody
	 * asked what is mounted, and an undo comes too late for it.
	 */
	int                cut_sessions;
} ncfg_plan_options_t;

/* An empty plan, or NULL. */
ncfg_plan_t *ncfg_plan_new(char *err, size_t err_size);

void ncfg_plan_free(ncfg_plan_t *plan);

/*
 * Hand the plan something to release when it is freed.
 *
 * **For what an action borrows and no arena can hold.** Interning covers every
 * string and every flat struct an op names, and the one thing it does not cover
 * is a DNS policy whose server list was merged from an observation: the op
 * borrows the policy, `ncfg_dns_scopes_of` owns it along with the arena its
 * strings came out of, and that arena has a free of its own. Without this the
 * scope list would have to outlive the plan at every call site, which is a rule
 * the type cannot state and every caller would have to remember.
 *
 * Adopting a pointer twice would free it twice, so a caller hands each over
 * once and stops owning it -- including on the failure path: this releases
 * `owned` itself when it has nowhere to record it, so a caller never has to ask
 * which of the two of them is holding it.
 *
 * `release` is called with `owned` exactly once, at `ncfg_plan_free`, in the
 * reverse of the order things were adopted. Answers 0 with the plan's sticky
 * failure set where there was no room.
 */
int ncfg_plan_adopt(ncfg_plan_t *plan, void *owned, void (*release)(void *owned));

/*
 * Append an action, copying everything it names into the plan.
 *
 * `depends_on` is copied with the sentinel removed, so a caller may pass the
 * ids it collected without filtering them. `inverse` may be NULL, which is
 * what "cannot be undone" means -- and which makes this push a warning saying
 * so, exactly as the Rust does.
 *
 * Answers the new action's id, or `NCFG_PLAN_NO_ACTION` if the plan has
 * already failed. **The guards do not live here**: this is the list, and
 * `ncfg_plan_build` is what decides. A caller assembling a plan by hand -- a
 * test, a witness -- gets exactly what it asked for.
 */
uint32_t ncfg_plan_add(ncfg_plan_t *plan, const ncfg_op_t *op, const ncfg_reason_t *reason,
    const uint32_t *depends_on, size_t depends_count, const ncfg_op_t *inverse);

/* Append a warning, copying both strings. `interface` may be NULL. */
void ncfg_plan_warn(ncfg_plan_t *plan, const char *interface, const char *message);

/* The same, building the message with a format. */
void ncfg_plan_warnf(ncfg_plan_t *plan, const char *interface, const char *format, ...);

/* Append a refusal and a stranded credential, copying everything. */
void ncfg_plan_refuse(ncfg_plan_t *plan, const ncfg_refusal_t *refusal);
void ncfg_plan_strand(ncfg_plan_t *plan, const ncfg_stranded_t *stranded);

/*
 * Take a copy of `text` that the plan owns and frees.
 *
 * Public because a caller building an op out of pieces -- a rendered route, a
 * formatted reason -- needs somewhere to put the result that lives exactly as
 * long as the plan does. NULL in is NULL out, which is what an absent optional
 * member means everywhere in this project.
 */
const char *ncfg_plan_intern(ncfg_plan_t *plan, const char *text);

/* The same, with a format. */
const char *ncfg_plan_internf(ncfg_plan_t *plan, const char *format, ...);

/* A copy of `route` that the plan owns, strings and all. */
const ncfg_route_t *ncfg_plan_intern_route(ncfg_plan_t *plan, const ncfg_route_t *route);

/* Whether anything went wrong while the plan was being built. */
int ncfg_plan_failed(const ncfg_plan_t *plan);

/* Whether there is nothing to do. The normal case on a correct system. */
int ncfg_plan_is_empty(const ncfg_plan_t *plan);

/* Whether a guard stopped anything being planned. */
int ncfg_plan_was_refused(const ncfg_plan_t *plan);

/*
 * Whether this plan leaves behind a credential nobody can withdraw.
 *
 * Separate from `ncfg_plan_was_refused` because the remedies differ, and a
 * script that handled one as the other would do the wrong thing: a refusal is
 * re-run with `--allow-disruption`, and this is answered by deciding what
 * should happen to a key.
 */
int ncfg_plan_strands_credentials(const ncfg_plan_t *plan);

/*
 * Write the plan as the control socket sends it.
 *
 * Compact rather than indented, which is the port's convention: the Rust
 * writes `doc/schema/plan.json` with `to_string_pretty` and the two differ by
 * whitespace and by nothing else. `plan_test.c` proves that byte for byte.
 */
int ncfg_plan_write(const ncfg_plan_t *plan, ncfg_buf_t *buf, char *err, size_t err_size);

/*
 * The four members alone, into an object somebody else opened.
 *
 * For the protocol's `plan` response, which carries them flattened into the
 * envelope: `{"response":"plan","actions":[...],...}`. Published for the same
 * reason `ncfg_observed_write_members` is -- the alternative is a second
 * writer for this shape in the daemon, and a plan that gains a member there
 * and not here is a client reading four fields where the file has five.
 *
 * **A plan that failed while it was being built is not refused here**, because
 * this writes into a message somebody has already begun. `ncfg_plan_write` and
 * the response encoder each ask `plan->failed` before they start: half a plan
 * that looks whole is the one that gets applied.
 */
void ncfg_plan_write_members(ncfg_json_writer_t *writer, const ncfg_plan_t *plan);

/*
 * Compute what would have to change for `observed` to satisfy `desired`.
 *
 * `options` may be NULL, which means every default. The plan borrows from both
 * arguments (see the note at the top of this file) and must not outlive them.
 */
ncfg_plan_t *ncfg_plan_build(const ncfg_document_t *desired, const ncfg_observed_t *observed,
    const ncfg_plan_options_t *options, char *err, size_t err_size);

/*
 * How long the confirm window is, if there is one.
 *
 * Public because the daemon has to reach the same answer, and a second copy of
 * this rule is how the two would stop agreeing.
 */
ncfg_optint_t ncfg_plan_confirm_window(const ncfg_document_t *desired,
    const ncfg_plan_options_t *options);

/*
 * Whether a report about this interface is one netcfgd was told to act on.
 *
 * Public for `ncfg_plan_confirm_window`'s reason and a sharper one: `ncfg
 * explain` has to answer the same question, and the Rust makes this `pub`
 * precisely so the explanation and the planner cannot disagree about which
 * reports are believed. An operator asking why a route is there would
 * otherwise get "the configuration does not ask for it" about a route netcfgd
 * installed itself.
 *
 * Two ways in, and they are the same question asked of different documents:
 * the addressing list says `reported`, which is how a modem helper's file is
 * claimed, or netcfgd started the writer itself -- a tunnel or a PPPoE session
 * reports through a script netcfgd generated, and there is nothing left to opt
 * into. What it is *not* is "there is a file": a report for an interface the
 * document says nothing about is an observation with no instruction behind it.
 *
 * Not the gate for a *nameserver*, which is narrower and lives with the DNS
 * rules: having started the writer is enough to install a route down that link
 * and deliberately not enough to change where every query on the machine goes
 * (decision 0049).
 */
int ncfg_plan_takes_reports(const ncfg_document_t *desired, const ncfg_interface_t *interface);

/* Whether netcfgd's own firewall, as this document has it, lets other hosts of
 * the estate reach this one: the port its node is asked on. A host that is
 * talked to while the rule goes is still reached until the kernel forgets the
 * conversation, so this is asked of the document and not of the wire (0343). */
int ncfg_plan_lets_the_estate_in(const ncfg_document_t *desired);

/*
 * The installed firewall put back together as a document's, which is what an
 * nftables op's inverse restores: the rules of a chain sharing a name in a row
 * are one written rule. Public so a test can hold it to the one property that
 * matters -- written back, it is what was read. NULL on out of memory.
 */
ncfg_firewall_t *ncfg_plan_firewall_installed(const ncfg_observed_firewall_t *observed);

#endif /* NCFG_PLAN_H */
