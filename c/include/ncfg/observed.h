/*
 * observed.h -- what the kernel and the backends currently say is true.
 *
 * The other half of the desired/observed pair (`doc/decision/0005`), and the
 * sibling of `document.h`: a document says what the machine should look like,
 * this says what it does. Both live in the model rather than in the observer,
 * because the producer and the planner both depend on it and because this is
 * written to `/run/netcfgd/observed/` where it is as much a documented
 * artifact as the desired-state document is.
 *
 * Everything `document.h` says about representation holds here unchanged and
 * is not repeated: every number is `int64_t` with the Rust's own width checked
 * on the way in, every closed-set field is `int` holding one of the constants
 * beside it, a list is a counted array, and one free takes the tree apart.
 * What follows is only what is different about an observation.
 *
 * ABSENT IS NOT FALSE, AND THIS MODULE IS WHERE THAT RULE LIVES
 *
 *   Nearly every `ncfg_optbool_t` below is an answer netcfgd could not get,
 *   and it is **not** the same as `false`:
 *
 *     * `reachable` absent means no probe is configured or none has finished.
 *       A reader that conflated it with `false` would take the network away
 *       from every interface on a machine that configured no probes at all.
 *     * `answering` absent means the kind has no control socket, or nothing
 *       asked. Reading that as "not answering" would put a warning on every
 *       dhcpcd on every machine.
 *     * `secret_matches`, `key_matches`, `config_matches`, `networks_match`
 *       absent mean netcfgd could not compare. Nothing is restarted on one: a
 *       restart deauthenticates every station, and "I could not check" is not
 *       a reason to.
 *     * `forwarding`, `privacy`, `accept_ra` absent mean the sysctl could not
 *       be read -- a container without `/proc/sys`, an IPv6-disabled kernel.
 *
 *   `ncfg_presence_t` is the same rule given a name of its own rather than an
 *   `ncfg_optbool_t`, and the reason is the rendering: unknown must never be
 *   drawn as absent, because a hidden network shown as "not present" looks
 *   permanently gone and the operator's correct response -- try it -- is the
 *   one thing that display argues against (0245).
 *
 * NOTHING SECRET IS IN HERE, AND THE ANSWERS ARE WHY
 *
 *   This goes over the control socket, into `/run` and out of `ncfg status
 *   --json`, so what travels is never a value that could be compared but the
 *   *answer* to the comparison, computed where both halves were already in
 *   hand. A WireGuard device reports the public key the kernel derived and
 *   never the private one; a peer's preshared key is a boolean, because the
 *   kernel hands one back zeroed; an access point's passphrase is absent and
 *   `secret_matches` stands in its place (decisions 0052, 0053, 0054).
 *
 * WHAT THIS DOES NOT CARRY
 *
 *   `crate::link::inventory` and `crate::linkset::choose` are not here. Their
 *   *results* are -- `ncfg_link_entry_t` and `ncfg_chosen_t` travel in the
 *   observation and are read and written in full -- but working them out needs
 *   a document, the linkset nesting rules and the cycle bound, which is
 *   `linkset.rs`'s module rather than this one. The pure rules that need no
 *   document beyond one lookup are here: `ncfg_link_category_of`,
 *   `ncfg_presence_of_interface`, `ncfg_presence_of_network`.
 */
#ifndef NCFG_OBSERVED_H
#define NCFG_OBSERVED_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/shared_address.h"
#include "ncfg/json_write.h"
#include "ncfg_json.h"
#include "ncfg/value.h"

/* ------------------------------------------------------------------------ *
 * Ownership and origin
 * ------------------------------------------------------------------------ */

/*
 * Whether netcfgd installed an object.
 *
 * **The asymmetry between the variants is deliberate**: under-claiming
 * ownership costs a little convenience, over-claiming it deletes somebody's
 * manual change. `unknown` is the default and is treated as `foreign` by every
 * decision that would remove something -- pre-5.18 kernels have no
 * `IFA_PROTO`, so address ownership falls back to recorded prior state, which
 * cannot tell our address from an identical one added by hand (0002).
 */
typedef enum {
	NCFG_OWNERSHIP_OURS,
	NCFG_OWNERSHIP_FOREIGN,
	NCFG_OWNERSHIP_UNKNOWN
} ncfg_ownership_t;

/*
 * Whether an object may be removed to satisfy the desired state.
 *
 * Only `ours` qualifies, and **this is the single place that decision is
 * made**, so that no planner path can accidentally widen it.
 */
int ncfg_ownership_may_remove(int ownership);

/* NULL outside the set, which is value.h's rule: a plausible word for a value
 * that is not one is worse than no word. */
const char *ncfg_ownership_name(int ownership);

/*
 * Which addressing source produced an object.
 *
 * Decision 0006 rule 7 turns on this: a missing static address is re-added,
 * but a missing DHCP address means the *lease* is gone, so the remedy is to
 * restart the backend rather than to add the address back. Without it the
 * planner would fight the DHCP client for ownership of its own lease.
 */
typedef enum {
	NCFG_ORIGIN_STATIC,
	NCFG_ORIGIN_DHCP4,
	NCFG_ORIGIN_DHCP6,
	NCFG_ORIGIN_SLAAC,
	NCFG_ORIGIN_LINK_LOCAL,
	NCFG_ORIGIN_DELEGATED
} ncfg_origin_t;

const char *ncfg_origin_name(int origin);

/* ------------------------------------------------------------------------ *
 * The link vocabulary: what a row is, and whether it is there
 * ------------------------------------------------------------------------ */

/*
 * What kind of thing a link is, for choosing an icon or filtering a list.
 *
 * **A filter cannot be built from the kernel's `kind`, and that is why this
 * exists.** Measured on the reporting machine: `enp0s31f6`, `wlp0s20f3` and
 * `lo` all report an empty kind, so a wired card, a radio and the loopback
 * land in one bucket and a dropdown offering "ethernet" shows the radio.
 *
 * **Coarser than the kernel's kind, deliberately.** `gre`, `sit`, `ipip` and
 * `vxlan` are one answer and not four: an operator filtering a list is not
 * asking which encapsulation is in use, and the exact kind is in the row
 * beside it.
 */
typedef enum {
	NCFG_LINK_CATEGORY_LOOPBACK,
	NCFG_LINK_CATEGORY_ETHERNET,
	NCFG_LINK_CATEGORY_WIFI,
	/* **The only category that needs the document.** Nothing on the link says
	 * modem: a `device` block's `modem` section is the one place it is marked,
	 * and the link it produces looks ordinary to the kernel. */
	NCFG_LINK_CATEGORY_MODEM,
	NCFG_LINK_CATEGORY_BRIDGE,
	NCFG_LINK_CATEGORY_BOND,
	NCFG_LINK_CATEGORY_VLAN,
	/* Its own category rather than folded into tunnel, because it is the
	 * tunnel people have, and a list that hides it among five encapsulations
	 * nobody configured is a list nobody filters. */
	NCFG_LINK_CATEGORY_WIREGUARD,
	NCFG_LINK_CATEGORY_TUNNEL,
	NCFG_LINK_CATEGORY_VIRTUAL,
	/* Not a kernel kind at all: a set has no index and no link table entry,
	 * and only the document knows it exists. It is a category because it is a
	 * row an operator filters for. */
	NCFG_LINK_CATEGORY_LINKSET,
	/* **Not an error and not empty.** A kernel gains link kinds faster than
	 * this list does, and a row in no category at all vanishes from every
	 * filtered list -- the quiet failure this whole vocabulary avoids. */
	NCFG_LINK_CATEGORY_OTHER
} ncfg_link_category_t;

const char *ncfg_link_category_name(int category);

/*
 * Whether a link is there, with a third answer for when nobody can say.
 *
 * **Not a boolean, and the third value is the point.** A hidden network cannot
 * be found by looking: a hidden access point beacons with an empty name, so
 * its address is observable and the name-to-address mapping is not. The
 * directed probe that would resolve it is forbidden on a `no IR` channel, so
 * the only evidence left is an attempt to associate. 0245.
 */
typedef enum {
	NCFG_PRESENCE_PRESENT,
	/* Looked for, with a method that would have found it, and not there. */
	NCFG_PRESENCE_ABSENT,
	/* No method available that could have found it. */
	NCFG_PRESENCE_UNKNOWN
} ncfg_presence_t;

const char *ncfg_presence_name(int presence);

/*
 * Which of the document's link-shaped things a row is.
 *
 * **A row has to know, because acting on it differs.** Selecting a network and
 * pressing configure opened an *interface* dialog for an interface that does
 * not exist, which is what happens when a list mixes two kinds of thing
 * without saying which is which. 0247.
 */
typedef enum {
	NCFG_SUBJECT_INTERFACE,
	NCFG_SUBJECT_NETWORK,
	NCFG_SUBJECT_LINKSET
} ncfg_subject_t;

const char *ncfg_subject_name(int subject);

/* One row of the link list: what netcfgd knows about one link. */
typedef struct {
	/* An interface's name, or a `network` block's id for a wifi network --
	 * which is the identity a wifi link has, since the operator names every
	 * block and one name can cover a whole set of access points (0245). */
	char  *name;
	int    category; /* ncfg_link_category_t */
	int    presence; /* ncfg_presence_t */
	/* False for a link the machine has and nobody configured -- a container
	 * bridge, a card another manager owns. Those are in the list because
	 * hiding something demonstrably on the machine is worse than showing
	 * something netcfgd does not manage. */
	int    configured;
	int    subject; /* ncfg_subject_t */
	/* The interface carrying this link right now, where that is not itself.
	 * **Only a wifi network has one**: a network is not hardware, it runs on
	 * whichever radio joined it, and which one belongs in the row rather than
	 * being inferred by whoever is reading. NULL for an interface. */
	char  *carrier;
	/* The linksets this link is a member of. A list rather than one, because a
	 * link may legitimately be in two -- the modem that is both the `uplink`'s
	 * last resort and the out-of-band set's only member. */
	char **sets;
	size_t set_count;
	/* The bridge or bond the document makes this link a port of, or NULL.
	 * A port has no `interface` block, so `configured` is false for it --
	 * that flag means "has a block" to the NM shim and the hooks dialog --
	 * and without this a list said "not configured" of ports netcfgd had
	 * just joined and raised (10.943). */
	char  *master;
} ncfg_link_entry_t;

/* ------------------------------------------------------------------------ *
 * What a linkset settled on
 * ------------------------------------------------------------------------ */

/*
 * Why a member of a set cannot be used right now.
 *
 * **Named rather than counted**, because every one of these is a different
 * thing to do about it: a cable to plug in, a network out of range, a set
 * whose own members are all down.
 */
typedef enum {
	/* Nothing on this machine answers to the name. */
	NCFG_INELIGIBLE_ABSENT,
	/* A configured network no radio is associated with. Separate from
	 * `absent` because the network exists and is perfectly fine -- nothing is
	 * on it, which is the ordinary state of every saved network but one. */
	NCFG_INELIGIBLE_UNJOINED,
	/* The cable is not in, or the radio is not associated. **A link that is
	 * down reads as this too**, deliberately: `up` is netcfgd's own setting
	 * and a plan is usually in the middle of applying it, so a set that called
	 * a down link unusable would need two applies to bring a machine up. */
	NCFG_INELIGIBLE_NO_CARRIER,
	/* The probe says it is not reaching anything. Only an explicit refusal. */
	NCFG_INELIGIBLE_PROBE,
	/* A nested set with no usable member of its own. */
	NCFG_INELIGIBLE_EMPTY,
	/* A set that names itself, directly or through a chain. Reported rather
	 * than followed: the compiler refuses such a document, and one that did
	 * not come through the compiler gets this instead of a stack overflow. */
	NCFG_INELIGIBLE_CYCLE
} ncfg_ineligible_t;

/* The word a status line or a column uses: `no carrier` and `probe failed`
 * read as sentences, and are not the JSON spellings. NULL outside the set. */
const char *ncfg_ineligible_name(int reason);

/* Where one member of a set stands. */
typedef struct {
	char         *name;
	/* A member's own name for an interface; the radio for a network; the
	 * nested set's own answer for a set. NULL when nothing carries it, which
	 * is also when it is ineligible. */
	char         *interface;
	/* Lower wins; absent reads as 0, the kernel's own default and the
	 * strongest, exactly as an unnumbered route does. */
	ncfg_optint_t metric;
	ncfg_optint_t ineligible; /* ncfg_ineligible_t where `has` */
} ncfg_standing_t;

/*
 * What a set decided, and what it decided it from.
 *
 * The whole standing rather than the winner alone, because "why am I on the
 * modem" is answered by the members that lost and not by the one that won.
 */
typedef struct {
	char            *name;
	char            *active;
	/* Carried beside `active` rather than looked up again, because for a
	 * network member they are different strings and every caller needs the
	 * second one: the routes, the metric and the probe all live on the
	 * interface. */
	char            *interface;
	ncfg_standing_t *members; /* in the order the document lists them */
	size_t           member_count;
} ncfg_chosen_t;

/* ------------------------------------------------------------------------ *
 * How far this machine got, and through what
 * ------------------------------------------------------------------------ */

/*
 * **One answer, because four clients were each working one out.** The Qt tray
 * computed three rungs from the links, the TDE tray transcribed the same rule
 * into TQt3, the NetworkManager shim answered a coarser pair and the text
 * interface had no notion of it -- so each invented a slightly different
 * verdict from the same raw observation.
 *
 * Ordered, and comparable: each rung implies the ones below it.
 */
typedef enum {
	/* Nothing to work with: no interface that counts holds an address. */
	NCFG_RUNG_OFFLINE,
	/* Addressed, and nothing to route through. **The rung that exists because
	 * it was once reported as connected**: a machine here reaches its own
	 * subnet and fails everything else, which looks like a working
	 * configuration to anybody reading an icon. */
	NCFG_RUNG_LOCAL,
	/* A default route exists. As far as netcfgd can tell without asking -- a
	 * captive portal looks exactly like this. */
	NCFG_RUNG_ROUTED,
	/* A probe has confirmed traffic actually reaches somewhere. */
	NCFG_RUNG_ONLINE
} ncfg_rung_t;

const char *ncfg_rung_name(int rung);

/* What this machine is mainly connected through. */
typedef struct {
	char *interface;
	/* The `network` block's id where the link is a radio associated with one,
	 * which is the name an operator recognises, and the interface's own name
	 * otherwise. Never empty. */
	char *label;
	/* So a client can pick an icon without guessing from the name. */
	int   wireless;
} ncfg_primary_t;

/* Where a captive portal answered, and how to reach its sign-in. */
typedef struct {
	char *interface;
	char *url;
} ncfg_portal_seen_t;

/*
 * Where the way to the internet breaks, walked from the bottom: each step
 * needs the ones before it, so the first broken one is the one to mend.
 */
typedef enum {
	NCFG_STEP_NONE,        /* nothing seen broken from here */
	NCFG_STEP_INTERFACE,   /* the adapter is not there */
	NCFG_STEP_RADIO,       /* the radio is switched off (rfkill) */
	NCFG_STEP_LINK,        /* no cable, or the interface is off */
	NCFG_STEP_ASSOCIATION, /* the radio is on no network */
	NCFG_STEP_ADDRESS,     /* connected, and given no address */
	NCFG_STEP_ROUTE,       /* an address, and no router to send to */
	NCFG_STEP_ROUTER,      /* the router does not answer */
	NCFG_STEP_RESOLVER,    /* no name server, or none that answers */
	NCFG_STEP_PORTAL,      /* the network wants a sign-in */
	NCFG_STEP_PROBE        /* the operator's own check fails */
} ncfg_step_t;

const char *ncfg_step_name(int step);

/*
 * The first broken step and what to do about it.
 *
 * **The sentences travel with the word**, so that the command line, the text
 * interface, the window and a client on another host say one thing. `step` is
 * what a client that has its own words goes by.
 */
typedef struct {
	int   step;      /* ncfg_step_t */
	char *interface; /* the link it is about; NULL where there is none */
	char *what;
	char *advice;
} ncfg_diagnosis_t;

typedef struct {
	int             rung; /* ncfg_rung_t */
	/* NULL at `offline`, and also where the machine is addressed on something
	 * but has no default route to rank -- there is no *main* link when nothing
	 * is carrying anything. */
	ncfg_primary_t *primary;
	/* A captive portal stands between this machine and everything else
	 * (project.md 10.1029): the interface it was found on, and the URL the
	 * operator named to check by, which is also a page that brings up the
	 * portal's sign-in. NULL where none was found, or none is checked for. */
	ncfg_portal_seen_t *portal;
	/* The first thing that keeps this machine from the internet, in words for
	 * somebody who knows no networking (project.md 10.1152). NULL where
	 * nothing has worked it out: an observation from before it existed. */
	ncfg_diagnosis_t *diagnosis;
} ncfg_connectivity_t;

/* Release one and everything in it. NULL is nothing. */
void ncfg_connectivity_verdict_free(ncfg_connectivity_t *verdict);

/*
 * The plain yes or no, for a client that wants one.
 *
 * True from `routed` up. Here rather than left to each caller so that
 * "connected" means one thing across the tray, the shim and the text
 * interface -- which is the whole reason the verdict is in the model.
 */
int ncfg_connectivity_connected(const ncfg_connectivity_t *connectivity);

/* ------------------------------------------------------------------------ *
 * The pieces of a link
 * ------------------------------------------------------------------------ */

/*
 * Whether a radio is switched off, and by which of the two switches.
 *
 * Both are read because the remedy differs and nothing else can tell them
 * apart. netcfgd reads the **phy's own** switch, which is the one the driver
 * obeys; a laptop usually has a second platform switch beside it -- a Dell
 * here reports `dell-wifi` next to `phy0` -- and whether blocking that one
 * propagates to the phy was not measured, because doing so means switching off
 * somebody's real radio. Decision 0062 says what is known and what is not.
 */
typedef struct {
	/* Which switch this was read from, as the kernel names it: `phy0`.
	 * Trailing underscore because `switch` is a keyword; the JSON member is
	 * spelled `switch`, as the Rust spells it. */
	char *switch_;
	/* Blocked in software. `rfkill unblock wifi` clears it. */
	int   soft;
	/* A physical switch, or a firmware one the kernel cannot override.
	 * Nothing in software clears this. */
	int   hard;
} ncfg_observed_rfkill_t;

/* Whether the radio is off, by either switch. */
int ncfg_rfkill_blocked(const ncfg_observed_rfkill_t *rfkill);

/*
 * What is holding it off and what would clear it, in one clause.
 *
 * **The two blocks have different answers and saying the wrong one wastes
 * somebody's evening**: telling a person to run `rfkill unblock wifi` against
 * a slider on the side of the machine is telling them to do something that
 * cannot work. Here rather than at each caller because the sentence is needed
 * in three places and a wording that drifts between them contradicts itself.
 *
 * Writes into `out` and returns it, or returns NULL where it would not fit.
 */
char *ncfg_rfkill_remedy(const ncfg_observed_rfkill_t *rfkill, char *out, size_t out_size);

/*
 * What the kernel will do with a router advertisement on this interface.
 *
 * Two fields because one of them is not enough to act on and the other is not
 * enough to explain. `accept_ra=1` -- the kernel's default -- means "accept
 * unless this interface forwards", so the same value is the working state on a
 * laptop and the broken one on a router, and `ip addr` shows nothing either
 * way. Decision 0073.
 */
typedef struct {
	/* The sysctl itself: 0 never, 1 unless this interface forwards, 2 always.
	 * netcfgd writes only 1 and 2, and reports whatever it finds. */
	int64_t value;
	/* Whether an advertisement would actually be acted on, which is `value`
	 * read against this interface's **IPv6** forwarding sysctl. The v4 one has
	 * nothing to do with it, which is why this deliberately does not use
	 * `ncfg_observed_link_t.forwarding` -- that is set only when both families
	 * forward. */
	int     effective;
} ncfg_observed_accept_ra_t;

/* A bond's own settings, as the kernel reports them. The kernel takes both of
 * these on a bond that already exists -- checked by asking it -- which is what
 * makes correcting them a set rather than the delete and create a VLAN needs
 * (0057). */
typedef struct {
	/* The mode, **as the document spells it**, translated in the observer so
	 * that the planner compares a `balance-rr` against a `balance-rr` rather
	 * than a number against a name. NULL for a mode netcfgd has no word for. */
	char         *mode;
	ncfg_optint_t miimon; /* milliseconds */
	/* The primary member by name. The kernel reports it only while that
	 * member is enslaved, so NULL is also "named, and not in yet". */
	char         *primary;
} ncfg_observed_bond_t;

/*
 * A bridge's own settings, as the kernel reports them.
 *
 * Only the ones netcfgd can set: a bridge has dozens of parameters and
 * carrying all of them would put a page of kernel detail in `/run` to answer a
 * question about six. `stp` and `forward_delay` were applied at creation and
 * never compared again, so editing either did nothing and said nothing (0054's
 * question asked of the kind whose name encodes nothing).
 *
 * In **seconds**, as the document spells them and as every tool does. The
 * kernel counts hundredths, and the conversion lives beside the one that
 * writes them.
 */
typedef struct {
	int           stp;
	ncfg_optint_t forward_delay;
	ncfg_optint_t hello_time;
	ncfg_optint_t max_age;
	ncfg_optint_t ageing_time;
	ncfg_optint_t priority;
	int           vlan_filtering;
} ncfg_observed_bridge_t;

/* A macvlan's own settings. One field, and the kernel has three answers for
 * it: it moves the mode freely among `private`, `vepa` and `bridge`, and
 * refuses either direction between any of those and `passthru` (0058). NULL is
 * a mode netcfgd has no name for, and nothing is corrected on one. */
typedef struct {
	char *mode;
} ncfg_observed_macvlan_t;

/*
 * A VLAN's id and tag protocol.
 *
 * Neither can be corrected in place: `vlan_changelink` accepts a request to
 * change either and ignores it, so an edited id is applied by deleting the
 * interface and making it again. This is what says one has moved -- and a VLAN
 * is usually named for its id, so the operator who gets any use out of it is
 * the one who named it something else. Decision 0059.
 */
typedef struct {
	ncfg_optint_t id;
	/* `dot1q` or `dot1ad`, as the document spells it rather than as an
	 * ethertype, so the planner compares what the config says against a word.
	 * NULL for one netcfgd has no name for, which is not compared: an
	 * interface is not deleted over a value this build cannot describe. */
	char         *protocol;
} ncfg_observed_vlan_t;

/* A tunnel's endpoints. One struct for seven kinds across three attribute
 * families, because what the document says about all of them is one struct
 * too: the reading is per family, the comparison is not. */
typedef struct {
	char         *local;
	char         *remote;
	/* Outer TTL. Zero is the kernel's word for "inherit from the inner
	 * packet". */
	ncfg_optint_t ttl;
	/* The GRE key, or a geneve tunnel's VNI -- one field for both because the
	 * document has one. Absent for the ip tunnels, which have neither. */
	ncfg_optint_t key;
} ncfg_observed_tunnel_t;

/* A VXLAN's own settings. Two of these four cannot be corrected on a device
 * that exists (0058), and they are observed anyway, because a plan that cannot
 * fix something should still say it is wrong. */
typedef struct {
	ncfg_optint_t id;
	char         *local;
	char         *remote;
	ncfg_optint_t port;
} ncfg_observed_vxlan_t;

/* One peer of a WireGuard device, as the kernel reports it. */
typedef struct {
	/* The peer's identity, and the sorting key the kernel and the document
	 * share -- the document sorts by the operator's label, which the kernel
	 * has never heard of. */
	unsigned char  public_key[32];
	/* A boolean because the kernel reports one: `WGPEER_A_PRESHARED_KEY` comes
	 * back zeroed for a peer that has one, which is the kernel refusing to
	 * hand back a secret and not an accident to work around. */
	int            preshared_key;
	/* Whether the preshared key this peer holds is the one the store has now,
	 * by a digest comparison for the reason above. Absent where netcfgd has no
	 * record, where the secret will not resolve, and for every peer that has
	 * no preshared key at all. */
	ncfg_optbool_t preshared_matches;
	char          *endpoint; /* `host:port` */
	char         **allowed_ips;
	size_t         allowed_ip_count;
	ncfg_optint_t  keepalive; /* seconds */
} ncfg_observed_wg_peer_t;

/* The public key the kernel derived, where a private one is loaded. Held as
 * octets and re-rendered for `document.h`'s reason: base64 has more than one
 * spelling of one key, and two spellings must compare equal. */
typedef struct {
	int           has;
	unsigned char bytes[32];
} ncfg_observed_key_t;

/*
 * What a WireGuard device actually holds.
 *
 * The kernel reports all of this for free on the request that answers
 * `private_key_loaded`, and netcfgd threw it away for as long as WireGuard has
 * existed here -- which is why an edited listen port or a **deleted peer**
 * planned nothing at all. Decision 0054.
 *
 * Nothing secret is in it: the device's own public key is the thing a peer is
 * given, a preshared key is a boolean, and the private key has no field here
 * for the same reason it has none in the layer that reads it.
 */
typedef struct {
	/* Present exactly when a private key is loaded, which is what
	 * `private_key_loaded` says in a boolean. It is here as well because it is
	 * the value an operator hands a peer, and `ncfg explain` having to say
	 * "yes, a key" rather than *which* key was a gap somebody filled by hand. */
	ncfg_observed_key_t      public_key;
	/* Absent where the kernel reports none. A document that names no port
	 * leaves the kernel to choose one, so absent here against absent in the
	 * document is agreement rather than a difference -- getting that backwards
	 * would reconfigure the device on every reconcile. */
	ncfg_optint_t            listen_port;
	ncfg_optint_t            fwmark;
	/* Whether the private key the kernel holds is the one the store has now.
	 * A boolean, because the kernel reports nothing that could be compared
	 * against a secret reference: netcfgd compares a digest of what it loaded
	 * against a digest of what the store holds. Absent means it could not
	 * tell, and a tunnel is not torn down over an unanswered question. */
	ncfg_optbool_t           key_matches;
	/* **Sorted by public key.** The kernel's own order is the order it happens
	 * to hold them in, which is not stable and is not the document's either --
	 * sorting by the one field both sides have is what makes the comparison a
	 * comparison rather than a diff of two arbitrary orders. */
	ncfg_observed_wg_peer_t *peers;
	size_t                   peer_count;
} ncfg_observed_wireguard_t;

/* ------------------------------------------------------------------------ *
 * A link
 * ------------------------------------------------------------------------ */

typedef struct {
	char   *name;
	int64_t index; /* the kernel's interface index */
	/* Link kind as the kernel spells it: `veth`, `bridge`, `vlan`, or empty
	 * for a plain device. Written even when empty, because the Rust's field is
	 * a `String` and not an `Option`. */
	char   *kind;
	/* **The kernel's answer, not the document's.** `kind` cannot supply it --
	 * a real wireless device is a plain device and reports an empty kind, the
	 * same as an ethernet port -- and the document cannot either, because a
	 * `device` block's `wifi` section carries things meaningful on anything.
	 * The planner needs the difference to decide whether a supplicant belongs
	 * on an interface, and reading sysfs from the planner would make it
	 * untestable against fixtures whose interfaces do not exist. */
	int     wireless;
	/* A station radio in four-address (WDS) mode, which is what lets it be a
	 * bridge member (10.587 item 4). Asked of nl80211, and only of radios. */
	int     wds;
	/* Whether a station radio saves power (10.1184); absent where its driver does not say. */
	ncfg_optbool_t power_save;
	/* The network a station radio is joined to, as nl80211 says (0348); `has` 0
	 * where it is joined to none, or was not asked. */
	ncfg_ssid_t joined;
	/* The networks a station radio has heard lately, each SSID in lowercase hex;
	 * one that does not say its name is not among them. */
	char  **heard;
	size_t  heard_count;
	/* A mesh point's peers with an established link (`mesh plink ESTAB`),
	 * as MACs in the kernel's spelling (doc/journal.md 10.686). Asked of nl80211,
	 * and only of mesh points; empty elsewhere and where it was not answered. */
	char  **mesh_peers;
	size_t  mesh_peer_count;
	/* Whether the radio can run an access point at all (project.md 10.1163), out
	 * of the modes nl80211 lists for it. Absent where it was not answered. */
	ncfg_optbool_t access_point;
	/* A radio with 802.11n (HT) in some band, which is what decides whether
	 * an access point on it is given `ieee80211n=1` (10.596). Asked of
	 * nl80211, and only of radios. **Absent where it was not answered**, which
	 * is not "no": a read that failed once must not restart an access point to
	 * take its HT away and again to give it back. */
	ncfg_optbool_t high_throughput;
	/* The bands ("2.4", "5") in which it can also do 40 MHz (10.597),
	 * answered with `high_throughput` and empty where that is not. */
	char         **forty_mhz;
	size_t         forty_mhz_count;
	/* 802.11ac on 5 GHz (10.598), and 160 MHz there (10.599), answered with
	 * `high_throughput`. */
	int            very_high_throughput;
	int            hundred_sixty_mhz;
	/* And 160 MHz on 6 GHz, by 802.11ax (10.959). */
	int            hundred_sixty_mhz_6;
	/* The bands in which it has 802.11ax for an access point (10.600),
	 * answered with `high_throughput`. */
	char         **high_efficiency;
	size_t         high_efficiency_count;
	/* **Carried rather than derived, before four clients derive it.** Absent
	 * where nothing has computed it: a bare netlink snapshot. */
	ncfg_optint_t category; /* ncfg_link_category_t where `has` */
	/* The configured network this link is associated to. **The id from the
	 * document, not the SSID**, so the planner can look the network up and
	 * take its metric. NULL for a wired link, for a radio that is not
	 * associated, and for one joined to a network the document does not
	 * describe -- a real state, since an operator may join by hand. */
	char   *network;
	int     up;      /* administrative state */
	/* Distinct from `up`: an interface can be administratively up with the
	 * cable out. */
	int     carrier;
	/* The configured networks the supplicant has stopped trying on this radio
	 * after repeated failures, by their `network` block's id: most often a
	 * wrong passphrase. Omitted when empty. */
	char  **given_up;
	size_t  given_up_count;
	/* Whether this uplink's probe says it carries traffic. Absent is **not**
	 * false: a link nobody asked about must keep its routes. */
	ncfg_optbool_t reachable;
	/* Why the probe last said what it said, in its own words. **A probe that
	 * fails silently is a probe nobody can fix**: the exit status says whether
	 * the link works and nothing about why not, so the program's standard
	 * error is kept. Also carries the reason a probe was set aside, which is
	 * the one case an exit status cannot express. */
	char   *probe_detail;
	int64_t mtu;
	char   *mac;
	/* The card behind it, where there is one (10.1035): who made it and what
	 * it is, as the hardware database names them -- or the bus's numbers,
	 * `pci 15b3:1007`, where nothing does -- and the kernel's driver. NULL on
	 * a virtual link. */
	char   *vendor;
	char   *model;
	char   *driver;
	/* What is using it now (10.1041): one line each -- `nfs server for ADDRESS`,
	 * `nfs mount from ADDRESS` -- on the link carrying the use and the links it
	 * rides on. The planner guards a link with any. Omitted when empty. */
	char  **in_use;
	size_t  in_use_count;
	char   *master; /* bridge or bond this link is enslaved to */
	/* The device this virtual link rides on. A VLAN's and a macvlan's parent,
	 * a tunnel's and a VXLAN's underlay: one field, because the document has
	 * one word for all four. What the kernel does with a *changed* one is two
	 * answers, though -- a VXLAN and a tunnel move, while a VLAN and a macvlan
	 * accept the request and ignore it (0059, 0060). */
	char   *parent;
	/* Which of the offloads netcfgd manages are currently on. Kernel feature
	 * names, and only the ones the model can express -- a device reports
	 * dozens. A name absent here is off or unsupported, which the kernel does
	 * not distinguish either. */
	char  **offloads;
	size_t  offload_count;
	/*
	 * Which of those the device holds **regardless of what it was asked for**,
	 * so a `link.set_offloads` cannot move them.
	 *
	 * `ethtool -k` prints exactly these as `[fixed]`. The test is the kernel's
	 * `ACTIVE` bitset disagreeing with its `WANTED` one: `WANTED` is what a
	 * `set_features` writes and `ACTIVE` is what the device is doing, so a
	 * name in one and not the other is a request that did not take -- and the
	 * planner's question is only whether asking again would help, not why it
	 * would not.
	 *
	 * **Both directions.** A name here may be active and unwanted, which
	 * cannot be turned off, or wanted and inactive, which cannot be turned on.
	 * Without it a document naming a driver-forced feature `off` planned
	 * `link.set_offloads` on every pass for ever, and one naming an
	 * unsupported feature `on` did the same -- measured on this workstation,
	 * where `rx-checksum` is active and unwanted on the loopback, on
	 * `docker0` and on both WireGuard devices (doc/journal.md 10.216, 10.229).
	 *
	 * A subset of `offloads` only for the first direction; the second names
	 * features that are *not* in it. Empty where every request took, which is
	 * every ordinary device, and also where netcfgd could not ask at all --
	 * `offloads` is empty then too, and neither is a statement.
	 */
	char  **offloads_fixed;
	size_t  offloads_fixed_count;
	/*
	 * Autonegotiation, speed and duplex, from ethtool's `LINKMODES_GET`
	 * (project.md 10.877). All three absent where the device would not say,
	 * which is most virtual ones -- a veth answers and a bridge does not --
	 * and that is not a device at 0 Mb/s. `speed` is Mb/s and absent with no
	 * carrier; `duplex` is "full" or "half", absent when unknown.
	 */
	ncfg_optbool_t autoneg;
	ncfg_optint_t  speed;
	char          *duplex;
	/* The one speed the device offers when it negotiates, 0 where it offers
	 * several; absent where it does not list its modes (10.966). */
	ncfg_optint_t  advertised_speed;
	/* It has others, so that one was somebody's choice. */
	int            speed_restricted;
	/* The receive and transmit ring sizes and their maxima, from `RINGS_GET`
	 * (10.881); absent where the device has none to say. */
	ncfg_optint_t  rx_ring;
	ncfg_optint_t  tx_ring;
	ncfg_optint_t  rx_ring_max;
	ncfg_optint_t  tx_ring_max;
	/* Wake-on-LAN from `WOL_GET`, as `WAKE_*` bits: the modes on and the ones
	 * the device supports (10.917); absent where it says none. */
	ncfg_optint_t  wol;
	ncfg_optint_t  wol_supported;
	/* Absent covers both "no token" and "this device cannot have one": a dummy
	 * or any other NOARP device does no neighbour discovery, and the kernel
	 * refuses a token on it. */
	char   *ipv6_token;
	/* The root qdisc the kernel currently runs. Always present in practice --
	 * an interface netcfgd never touched reports whatever
	 * `net.core.default_qdisc` gave it -- so absent means the dump did not
	 * mention it, not that there is none. */
	char   *qdisc;
	/* The shaped rate in **bits** per second, where the qdisc shapes. */
	ncfg_optint_t qdisc_bandwidth_bits;
	/* `cake` finding hosts behind NAT (`TCA_CAKE_NAT`). Absent when false. */
	int           qdisc_nat;
	/* A bridge port kept from the bridge's other isolated ports
	 * (`IFLA_BRPORT_ISOLATED`, 10.912). Absent when false. */
	int           port_isolated;
	/* An XFRM interface's `if_id` (0323), compared because one with another
	 * id sends its traffic to no SA at all. */
	ncfg_optint_t xfrm_if_id;
	/* The table a VRF is (`IFLA_VRF_TABLE`, 10.1154), compared because the
	 * kernel takes no other once it is made. */
	ncfg_optint_t vrf_table;
	int           qdisc_ingress;
	/* netcfgd's htb tree on this link, as `ncfg_qdisc_tree_text` writes it
	 * (10.1008); NULL where the root is no htb of netcfgd's. */
	char         *qdisc_tree;
	char         *ingress_redirect;
	/* True only when both the IPv4 and the IPv6 sysctl are set: half a
	 * forwarding interface routes one family and silently blackholes the
	 * other, and reporting that as "on" would make a plan claim there was
	 * nothing to do. */
	ncfg_optbool_t forwarding;
	/* NULL for anything that is not a radio, and for a radio whose rfkill
	 * switch could not be found. Nothing is planned on a NULL. */
	ncfg_observed_rfkill_t *rfkill;
	/* Whether this interface prefers a temporary address, from `use_tempaddr`.
	 * True for the kernel's `2`, which is the only thing the document can ask
	 * for; false covers both `0` and `1`, since the middle value prefers the
	 * stable address and no config here can request it. */
	ncfg_optbool_t privacy;
	ncfg_observed_accept_ra_t *accept_ra;
	/* Netlink has no protocol field for links, so unlike an address or a route
	 * this cannot be read back from the kernel: it comes from recorded prior
	 * state in `/run` and defaults to `unknown`, which means a link nobody has
	 * a record of is never deleted. */
	int     ownership; /* ncfg_ownership_t */
	/* Read as the *presence of the derived public key*, never by asking for
	 * the private one. False for every link that is not WireGuard, and for a
	 * WireGuard device created and not yet configured. */
	int     private_key_loaded;
	ncfg_observed_bond_t      *bond;
	ncfg_observed_bridge_t    *bridge;
	ncfg_observed_macvlan_t   *macvlan;
	ncfg_observed_vlan_t      *vlan;
	ncfg_observed_tunnel_t    *tunnel;
	ncfg_observed_vxlan_t     *vxlan;
	ncfg_observed_wireguard_t *wireguard;
} ncfg_observed_link_t;

/*
 * One Bluetooth adapter, as the kernel presents it.
 *
 * **Not a link, which is why it is its own list.** `hci0` has no address, no
 * mtu and no place in netlink, so it cannot be a link and the rfkill attached
 * to a link never finds it. A PAN connection through it produces a `bnep0`
 * that *is* a link, and that one goes through the ordinary model with no
 * special case. Read from `/sys/class/bluetooth`, so it needs no D-Bus.
 */
typedef struct {
	char                   *name; /* the kernel's: `hci0` */
	ncfg_observed_rfkill_t *rfkill;
} ncfg_observed_bluetooth_t;

/*
 * One physical port of a network card, as devlink describes it.
 *
 * **Its own list, because a port is not a link.** A VPI card -- the ConnectX
 * family -- runs each port as Ethernet or as InfiniBand, and a port in
 * InfiniBand mode has no Ethernet interface at all: the configuration naming
 * one meets an interface that is not there, and nothing in rtnetlink says why.
 * This is where the observation says it (`devlink.h`, doc/journal.md 10.586).
 *
 * Physical ports only. A CPU port, a switch's internal ones and a virtual
 * function's representor are devlink ports too, and none of them is a socket
 * a cable plugs into.
 */
typedef struct {
	char   *device;    /* `pci/0000:05:00.0` */
	int64_t index;     /* the port's number on that device */
	char   *type;      /* `eth`, `ib`, `auto` or `notset` */
	char   *interface; /* the Ethernet interface it became, if any */
	char   *rdma;      /* the RDMA device it became, where it is InfiniBand */
} ncfg_observed_port_t;

/*
 * A router's switch, where its driver is swconfig's and the document has a
 * `swconfig` block for it (10.1094): not every switch and not every VLAN, as
 * reading all 4096 VLANs a driver reports took 7.9 s on the LinkIt, but the
 * VIDs the document names. `vlans` holds those that carry ports, each as
 * "VID: PORTS" in the document's spelling; `applied` is the table netcfgd last
 * set, from the run directory, which a reboot empties.
 */
typedef struct {
	char   *name;
	int     present;  /* the kernel has a switch by this name */
	int     vlans_on; /* `enable_vlan`, where the driver has one; 1 where it has none */
	char  **vlans;
	size_t  vlan_count;
	char   *applied;  /* NULL where netcfgd has set none since the machine started */
} ncfg_observed_swconfig_t;

/* One port of a managed switch, by its ifName (10.1117). */
typedef struct {
	char   *name;
	char   *alias;
	int64_t enabled; /* ifAdminStatus up 1, down 0; -1 unread */
	int64_t poe;     /* PoE admin enable 1 or 0; -1 where the port has none */
	int64_t pvid;    /* 0 where it has none */
	int64_t link;    /* ifOperStatus up 1, no link 0; -1 unread or unknown */
} ncfg_observed_switch_port_t;

/* What one port of a managed switch hears over LLDP (10.1118, 10.1123): the
 * local port by ifName, the neighbour's IDs as text by their subtype. */
typedef struct {
	char *port;
	char *system_name;
	char *port_id;
	char *port_description;
	char *chassis;
} ncfg_observed_switch_neighbour_t;

/*
 * A managed switch the document names (10.1117), as last read over SNMP.
 * `vlans` is every VLAN the switch holds, "VID: PORTS" with ports by name and
 * `t` after a tagged one; `ports` its bridge ports and any the block names.
 * Unreachable, it is a `note` and nothing else. In the daemon it is what was
 * read up to 30 s ago, as `age` says, since a switch is not read on the loop.
 */
typedef struct {
	char                        *name;
	int                          reachable;
	char                        *note;
	int64_t                      age;            /* seconds since it was read */
	char                        *object_id;
	char                        *system_name;
	char                        *location;
	char                        *contact;
	int                          standard_vlans; /* it answered dot1qVlanStaticTable */
	char                        *save_known;     /* the save its vendor has, or NULL */
	char                       **vlans;
	size_t                       vlan_count;
	char                       **vlan_names;     /* "VID: NAME", named ones */
	size_t                       vlan_name_count;
	ncfg_observed_switch_port_t *ports;
	size_t                       port_count;
	/* What its ports hear over LLDP, read with the rest (10.1123); and why
	 * there is nothing to hear where that is so, as `ncfg switch neighbours`
	 * says it. */
	ncfg_observed_switch_neighbour_t *neighbours;
	size_t                            neighbour_count;
	char                             *neighbours_note;
} ncfg_observed_managed_switch_t;

/*
 * A UniFi controller a `unifi` block names, as its Integration API answered
 * (10.1114). **Nothing secret is held here**: a WiFi network's passphrase is
 * compared with the store's where it is read and only the answer is kept, so
 * this can be printed and written to /run as every observation is.
 */
typedef struct {
	char   *name;       /* the controller's, which is how a block's is found */
	char   *id;
	int64_t vlan_id;
	int     enabled;
	char   *management; /* UNMANAGED, GATEWAY or SWITCH */
} ncfg_observed_unifi_vlan_t;

typedef struct {
	char   *name; /* the SSID */
	char   *id;
	int     enabled;
	int     hidden;
	int     steering;
	int     isolate_stations;
	int     fast_roaming;
	/* The API's word -- OPEN, WPA2_PERSONAL, WPA3_PERSONAL,
	 * WPA2_WPA3_PERSONAL, an ENTERPRISE one -- or OWE for an open network
	 * the controller encrypts. */
	char   *security;
	/* Whether the controller's passphrase is the store's: 1, 0, or -1 where
	 * it was not asked -- an open network, or a store that could not say. */
	int64_t passphrase_matches;
	/* The name of the network it is on, or NULL for the native one. */
	char   *vlan;
	char  **bands; /* "2.4", "5", "6", sorted */
	size_t  band_count;
} ncfg_observed_unifi_access_point_t;

/* One device of a UniFi site, as the devices list gives it (10.1123): what a
 * window shows of a controller's access points and switches. */
typedef struct {
	char *name;
	char *model;
	char *mac_address;
	char *address;  /* its IP address, where it has one */
	char *state;    /* the API's word: ONLINE, OFFLINE, PENDING_ADOPTION, ... */
	char *firmware;
	int   firmware_updatable;
} ncfg_observed_unifi_device_t;

/*
 * What only the controller's private API gives, read and never written
 * (10.1115): each radio's load, each BSSID's network, each switch port as
 * it stands. **Every member is "not given" where the controller did not
 * say it in the shape this reads** -- NULL or -1 -- and never a guess: a
 * field missing or of another type is not given, not zero. `device` is the
 * device's MAC as the controller spells it, `device_name` its name.
 */
typedef struct {
	char   *device;
	char   *device_name;
	char   *radio;       /* the controller's word: ng, na, 6e, ad */
	char   *band;        /* "2.4", "5", "6", "60" from the word, NULL for another */
	int64_t channel;
	int64_t clients;     /* num_sta */
	int64_t utilisation; /* cu_total, per cent of the air busy */
} ncfg_observed_unifi_radio_t;

typedef struct {
	char   *device;
	char   *device_name;
	char   *bssid;
	char   *essid;
	char   *radio;
	char   *band;
	int64_t channel;
	int64_t clients;     /* num_sta */
} ncfg_observed_unifi_bssid_t;

typedef struct {
	char   *device;
	char   *device_name;
	int64_t port;        /* port_idx */
	char   *name;
	int64_t link;        /* up: 1, 0, -1 */
	int64_t speed;       /* Mbit/s */
	int64_t poe_capable; /* port_poe: 1, 0, -1 */
	char   *poe_mode;    /* auto, off, pasv24, passthrough */
	char   *poe_watts;   /* poe_power as the controller wrote it, "2.45" */
	/* From the device's port_overrides where its entry for the port
	 * carries any of them, else from the port profile (rest/portconf) the
	 * port follows, by the controller's network ids read as names: the
	 * native network, the tagging word (auto, block_all, custom) and the
	 * networks named tagged and excluded. `networks_from` says which:
	 * "override", or the profile's name; NULL where neither was read. */
	char   *networks_from;
	char   *native;
	char   *tagging;
	char  **tagged;
	size_t  tagged_count;
	char  **excluded;
	size_t  excluded_count;
} ncfg_observed_unifi_port_t;

typedef struct {
	char                               *name; /* the block's */
	int                                 reached;
	/* Why it was not, a sentence; NULL where it was. */
	char                               *problem;
	char                               *version;
	/* Every network of the site: an access point's `vlan` is found among
	 * them by name, and a VLAN id another network has is said. */
	ncfg_observed_unifi_vlan_t         *vlans;
	size_t                              vlan_count;
	/* The WiFi networks the block names or netcfgd made. */
	ncfg_observed_unifi_access_point_t *access_points;
	size_t                              access_point_count;
	/* What netcfgd made there, from the record it keeps: "vlan NAME" and
	 * "access_point NAME", which only these may be taken away. */
	char                              **owned;
	size_t                              owned_count;
	/* Whether the controller presented the certificate the block pins: 1,
	 * 0, or -1 where no handshake got that far; and what it presented,
	 * "sha256:...", where one did (10.1123). */
	int64_t                             certificate_matches;
	char                               *presented;
	/* The site's devices, and why they are not listed where the list was
	 * refused while the rest answered. */
	ncfg_observed_unifi_device_t       *devices;
	size_t                              device_count;
	char                               *devices_problem;
	/* The private API's rows (10.1115): `private_read` 1 where they were
	 * read, and otherwise `private_note` says why not -- "not read: Network
	 * X is not one this reads", a refusal, an answer of another shape. */
	int                                 private_read;
	char                               *private_note;
	ncfg_observed_unifi_radio_t        *radios;
	size_t                              radio_count;
	ncfg_observed_unifi_bssid_t        *bssids;
	size_t                              bssid_count;
	ncfg_observed_unifi_port_t         *ports;
	size_t                              port_count;
} ncfg_observed_unifi_t;

/* ------------------------------------------------------------------------ *
 * Addresses, routes, rules and bridge VLANs
 * ------------------------------------------------------------------------ */

typedef struct {
	char         *interface;
	char         *address; /* CIDR, as the kernel reports it */
	ncfg_optint_t proto;   /* `IFA_PROTO`, where the kernel supports it */
	int           ownership; /* ncfg_ownership_t */
	ncfg_optint_t origin;    /* ncfg_origin_t where `has` */
	/* The kernel will take it away by itself unless it is renewed, whoever
	 * put it there. Omitted when false. */
	int           leased;
} ncfg_observed_address_t;

/*
 * `RTPROT_DHCP`: the route protocol a DHCP client stamps on what it installs.
 *
 * **The kernel is what normalises the clients.** dhcpcd keeps leases in
 * `/var/lib/dhcpcd`, dhclient in `dhclient.leases`, udhcpc keeps none at all
 * -- but whichever installed the route, the kernel records this on it.
 */
#define NCFG_DHCP_ROUTE_PROTO 16

typedef struct {
	char         *interface;
	char         *destination; /* CIDR, or `default` */
	char         *via;
	ncfg_optint_t metric;
	ncfg_optint_t table;
	char         *src;
	ncfg_optint_t scope; /* ncfg_route_scope_t where `has` */
	ncfg_optint_t proto; /* `rtm_protocol` */
	int           ownership; /* ncfg_ownership_t */
	ncfg_optint_t origin;    /* ncfg_origin_t where `has` */
	/* Where nothing else says it: an IPv6 `default`, which the kernel reports
	 * as it does an IPv4 one. ncfg_rule_family_t where `has`. */
	ncfg_optint_t family;
} ncfg_observed_route_t;

/*
 * A policy routing rule as the kernel reports it.
 *
 * The same fields as the document's rule minus the `id`, which is netcfgd's
 * own handle and has no kernel counterpart, plus the ownership the
 * `FRA_PROTOCOL` tag establishes.
 */
typedef struct {
	/* With the family, this is the kernel's key. */
	int64_t       priority;
	int           family; /* ncfg_rule_family_t, from value.h */
	char         *from;
	char         *to;
	char         *iif;
	char         *oif;
	ncfg_optint_t fwmark;
	ncfg_optint_t fwmask;
	ncfg_optint_t table;
	int           action; /* ncfg_rule_action_t, from value.h */
	ncfg_optint_t suppress_prefixlength;
	int           l3mdev;
	int           invert;
	int           ownership; /* ncfg_ownership_t */
} ncfg_observed_rule_t;

/*
 * One VLAN the kernel holds on one interface.
 *
 * **No ownership field, unlike an address.** There is no protocol tag for a
 * bridge VLAN, and unlike a link there is no useful `/run` record either -- the
 * kernel creates VLAN 1 by itself, so "netcfgd did not add this" does not mean
 * "somebody else did". Authority comes from the document instead.
 */
typedef struct {
	int64_t index; /* which interface carries it */
	int64_t vid;
	int     pvid;     /* untagged ingress joins this VLAN */
	int     untagged; /* egress leaves untagged */
} ncfg_observed_bridge_vlan_t;

/* ------------------------------------------------------------------------ *
 * What netcfgd was told rather than read
 * ------------------------------------------------------------------------ */

/*
 * What a DHCPv6 client obtained by prefix delegation.
 *
 * Not read from the kernel: a delegated prefix is not kernel state at all
 * until something derives an address from it. It comes from the client, which
 * netcfgd does not implement (0004) and therefore has to be told by, through a
 * file the client's hook writes and the observer reads.
 */
typedef struct {
	char  *interface;
	/* In the order the lease listed them. A list rather than one, because a
	 * lease may carry several and a prefix reference's `index` selects between
	 * them. Most connections deliver exactly one. */
	char **prefixes;
	size_t prefix_count;
} ncfg_delegation_t;

/*
 * One route a report names.
 *
 * Both parts stay text, as every other address in a report does: parsing them
 * in the reader would put the refusal where the operator cannot see which line
 * of whose file was wrong.
 */
typedef struct {
	char *destination; /* CIDR, or `default` */
	/* NULL where the report names none: a point-to-point link has no next hop
	 * and a route down one needs none. */
	char *via;
} ncfg_reported_route_t;

/*
 * What something that is not netcfgd reported about one interface.
 *
 * Not kernel state and not netcfgd's own record: the configuration a cellular
 * bearer or a tunnel comes up with is known to whatever negotiated it, and
 * netcfgd is told through a file (`doc/interface-report.md`). Named for what it
 * is rather than for the first thing that wrote one -- a modem helper was, and
 * decision 0047 says why that name had to stop being the contract's.
 *
 * Every field is what the *network* assigned, not what the document asked for.
 * An empty report is a link that is down, which differs from no report at all
 * only in that somebody said so.
 */
typedef struct {
	char  *interface;
	char **addresses; /* CIDR, in the order reported */
	size_t address_count;
	char **gateways;  /* both families on a dual-stack bearer */
	size_t gateway_count;
	char **nameservers;
	size_t nameserver_count;
	/* **Not routing domains, and netcfgd will never make them into any.** A
	 * search suffix says what to append to a bare name; a routing domain says
	 * which resolver answers for a zone, and 0049 refuses one from a report. */
	char **search;
	size_t search_count;
	/* Routes beyond the default one. A cellular bearer usually names none --
	 * it gives a way off the link, not a topology -- but a VPN server
	 * routinely pushes a handful, and those are the routes 0047 says are
	 * netcfgd's to install rather than the daemon's. */
	ncfg_reported_route_t *routes;
	size_t                 route_count;
	/* The far end of a tunnel, which has to be reached OUTSIDE it: where the
	 * report also carries a default route, the tunnel's own packets to its
	 * peer would otherwise route back into it (project.md 10.859), so netcfgd
	 * pins a host route to each by the uplink that reached it before. */
	char **peers;
	size_t peer_count;
	/* **Not addressing, and the only field here that is not.** It exists
	 * because a board that muxes two SIMs cannot be asked which one is
	 * selected: the mux sits outside the module, so the card's own identifier
	 * is the only fact that says which is being read. Nothing plans on it. */
	char *iccid;
	/* Which SIM source the writer had been asked for when it read that card.
	 * **Paired by the writer, because only the writer saw both at once**:
	 * netcfgd publishes the source it wants and the helper reads the card
	 * seconds later, across a modem reset, so netcfgd pairing its own current
	 * selection with whatever ICCID last appeared would file one card under
	 * the other's name. */
	char *sim;
	/* Where the network says its captive portal's API is (RFC 8910, 10.1168), as
	 * the lease gave it. NULL where it announced none, or said it has none. */
	char *portal;
	/* The provider's DS-Lite gateway (RFC 6334), as its DHCPv6 named it: a host,
	 * or NULL (10.1180). A tunnel with `remote_from` this interface goes there. */
	char *aftr;
	/* The rules the provider gives for sharing IPv4 addresses, as odhcp6c writes them
	 * (RFC 7598, 10.1210), or NULL: MAP-E's, and lightweight 4over6's. */
	char *map_e;
	char *lw4o6;
	/* The lease came from a phone sharing its connection, which said so (10.1185). */
	int   metered;
	/* A modem on another operator's network, as its helper says: "yes", in use
	 * there, or "held", kept from it by `roaming = false`. NULL at home (10.1197). */
	char *roaming;
} ncfg_observed_report_t;

/* ------------------------------------------------------------------------ *
 * Backends
 * ------------------------------------------------------------------------ */

/*
 * Which helper a backend entry describes.
 *
 * **`wire_guard` and `open_vpn` are this set's spellings**, for the same
 * reason and from the same `rename_all = "snake_case"` as the document's
 * interface kinds. See `document.h`: that pair is the one this project has
 * already shipped wrong twice, and it is preserved rather than tidied.
 */
typedef enum {
	NCFG_BACKEND_DHCP4,
	NCFG_BACKEND_DHCP6,
	/* A supplicant, for a radio or a wired 802.1X port. */
	NCFG_BACKEND_SUPPLICANT,
	/* An access point this machine runs, rather than joins. */
	NCFG_BACKEND_ACCESS_POINT,
	NCFG_BACKEND_WIREGUARD,
	NCFG_BACKEND_PPPOE,
	NCFG_BACKEND_OPENVPN,
	NCFG_BACKEND_DNS,
	NCFG_BACKEND_ROUTER_ADVERT,
	/*
	 * An IPv4LL client, for `config = "link-local"`. Appended rather than
	 * sorted in, so no existing value is renumbered -- and the tenth is the
	 * C's own: the Rust has no word for it, which `ncfg status` shows on a
	 * machine that configures one and nowhere else. `autoip.h` has the whole
	 * of it, including why the ownership claim here is the weakest of the ten.
	 */
	NCFG_BACKEND_LINK_LOCAL,
	/* A DHCPv4 server, dnsmasq with its DNS side off (decision 0297).
	 * Appended, for the link-local client's reason. */
	NCFG_BACKEND_DHCP_SERVER,
	/* miniupnpd, for UPnP IGD and NAT-PMP (0310), keyed by its uplink.
	 * Appended for the same reason. */
	NCFG_BACKEND_UPNP,
	/* netcfgd's own station holding a network with a passphrase on one radio (10.1091),
	 * a process of its own. Appended for the same reason. */
	NCFG_BACKEND_STATION,
	/* What carries mDNS between networks (10.1176), one per machine, keyed by the first
	 * of them. Appended for the same reason. */
	NCFG_BACKEND_MDNS,
	/* What carries a provider's television to the LANs (10.1178), likewise. */
	NCFG_BACKEND_IPTV,
	/* What shares the uplink's /64 with the LANs (10.1179), likewise. */
	NCFG_BACKEND_IPV6_RELAY,
	NCFG_BACKEND_CLAT,
	/* What holds a workplace's VPN (10.1215), a process of netcfgd's own with openconnect
	 * under it. Appended for the same reason. */
	NCFG_BACKEND_OPENCONNECT
} ncfg_backend_kind_t;

const char *ncfg_backend_kind_name(int kind);

/*
 * Which policy a running access point is enforcing.
 *
 * **Three answers rather than an option, because the two ways of having no
 * policy lead to opposite actions.** `macaddr_acl` is not readable over the
 * control socket -- `GET_CONFIG` reports the SSID, the BSSID and the ciphers
 * and says nothing about it -- so this comes from netcfgd's own record of what
 * it started hostapd with, and the record's *absence* is itself informative.
 */
typedef enum {
	/* Started with no `access_control` block, so `macaddr_acl` was never set.
	 * Both of hostapd's lists exist and neither is consulted for admission the
	 * way a configured one is, which is exactly why anything in them is worth
	 * reporting rather than converging away as though it were inert. */
	NCFG_OBSERVED_POLICY_UNSET,
	/* Started with this policy, and still enforcing it. */
	NCFG_OBSERVED_POLICY_SET,
	/* netcfgd has no record and cannot tell: an access point started by a
	 * netcfgd too old to write one, or a `/run` cleared underneath a running
	 * one. **Nothing may be converged from here**, because emptying a list
	 * without knowing which one hostapd reads either opens a network or closes
	 * it, and there is no way to know which. */
	NCFG_OBSERVED_POLICY_UNKNOWN
} ncfg_observed_policy_kind_t;

typedef struct {
	int kind;   /* ncfg_observed_policy_kind_t */
	int policy; /* ncfg_acl_policy_t, meaningful only for SET */
} ncfg_observed_policy_t;

/*
 * hostapd's in-memory station lists, and the policy it is running under.
 *
 * Both lists, because hostapd holds both regardless of which one `macaddr_acl`
 * selects. The document names only one (0039), so the other has to be observed
 * to notice that it is not empty -- which is the only way to see, from
 * outside, that an operator flipped the policy under a running access point.
 */
typedef struct {
	ncfg_observed_policy_t policy;
	char                 **denied;   /* normalised and sorted */
	size_t                 denied_count;
	char                 **accepted;
	size_t                 accepted_count;
	/*
	 * The stations associated with it now, normalised and sorted (10.591).
	 * What a prefix on a deny list is expanded against: hostapd holds exact
	 * addresses, so `aa:bb:cc:*` means the stations seen with that prefix.
	 * Left out when empty.
	 */
	char                 **associated;
	size_t                 associated_count;
	/*
	 * Of those, each that joined with one of the access point's own keys,
	 * as `ADDRESS KEYID` (10.935): what puts a station in the key's zone.
	 * Sorted; left out when empty.
	 */
	char                 **keyed;
	size_t                 keyed_count;
	/*
	 * hostapd stopped answering partway through the station walk, so the two
	 * lists of stations are short rather than complete: what steering is
	 * planned against, and what a deny list's prefix expands against, may be
	 * missing somebody. Left out when false.
	 */
	int                    associated_unread;
	/*
	 * The neighbour list hostapd holds (`SHOW_NEIGHBOR`, 10.595), its own
	 * entry among them, in hostapd's words: the BSSID, the SSID as hex and
	 * the report element as hex. Omitted when empty, which is every access
	 * point without `neighbour_reports`.
	 */
	struct ncfg_observed_neighbour *neighbours;
	size_t                          neighbour_count;
	/*
	 * The associated stations that take BSS transition requests, with what
	 * steering decides on (10.595 item 2): the signal hostapd hears each at
	 * and how long it has been connected. Omitted when empty.
	 */
	struct ncfg_observed_steerable *steerable;
	size_t                          steerable_count;
	/*
	 * The stations netcfgd has steered off this access point in the last
	 * hour, from the record the executor keeps in `/run` beside hostapd's
	 * socket: how many seconds ago, and whether disassociation was imminent.
	 * What keeps a station that comes back from being moved every round.
	 */
	struct ncfg_observed_steered   *steered;
	size_t                          steered_count;
} ncfg_observed_access_control_t;

typedef struct ncfg_observed_steerable {
	char         *address;
	ncfg_optint_t signal;
	ncfg_optint_t connected;
	/* Milliseconds since hostapd last heard from it. A station that roamed
	 * away stays in hostapd's list until its inactivity timeout, minutes
	 * later, and this is what tells it from one that is there (10.597). */
	ncfg_optint_t inactive;
} ncfg_observed_steerable_t;

typedef struct ncfg_observed_steered {
	char   *station;
	int64_t ago;
	int     imminent;
} ncfg_observed_steered_t;

typedef struct ncfg_observed_neighbour {
	char *bssid;
	char *ssid;
	char *nr;
} ncfg_observed_neighbour_t;

/*
 * Release one, and the access point beside it.
 *
 * 0263's convention, and published for the reason `ncfg_applied_dns_free` is:
 * a pass that *replaces* one of these fields has to release what was there,
 * and the only walk that knows how is the type table in `model/observed.c`.
 * Without these the observer would either leak the prior state's copy or
 * reach into the model's statics. NULL is nothing.
 */
void ncfg_observed_access_control_free(ncfg_observed_access_control_t *access_control);

/* The list one policy reads. Returns NULL and a zero count outside the set. */
char *const *ncfg_observed_access_control_list(const ncfg_observed_access_control_t *control,
    int policy, size_t *count_out);

/*
 * The identity a running access point was started with.
 *
 * In netcfgd's own vocabulary rather than hostapd's: the observer maps
 * `hw_mode` back to the band the document spells, so the planner compares
 * model values against model values and can name the field that differs.
 *
 * **The passphrase is deliberately not here.** A secret does not belong in an
 * observation that goes over the socket and into `/run`, and the planner could
 * not compare one anyway. An edited passphrase is noticed by `secret_matches`
 * instead, which carries the answer and never the value.
 */
typedef struct {
	ncfg_ssid_t   ssid;
	char         *band;
	/* Absent where hostapd was told to choose one. */
	ncfg_optint_t channel;
	/* The `wpa_key_mgmt` it is running, NULL for an open network. **The
	 * generation, which nothing used to notice changing**: hostapd reads its
	 * file once, so an access point started as WPA2 goes on offering WPA2
	 * however the document is edited -- and the passphrase comparison says
	 * nothing about it, because changing the generation changes no secret. */
	char         *key_mgmt;
	int           hidden;
	/* Upper case, which is what the renderer writes -- so a document saying
	 * `se` and a file saying `SE` are the same access point, and comparing
	 * them as written would restart it on every reconcile. */
	char         *regdom;
	/* The 802.11r mobility domain it advertises, NULL where it runs no fast
	 * roaming. A changed domain splits it from the rest of its network, which
	 * nothing else here would notice: the key management stays FT-PSK. */
	char         *mobility_domain;
	/* Whether it takes four-address stations (`wds_sta`). */
	int           wds;
	/* Whether it answers neighbour report requests (`rrm_neighbor_report`,
	 * 10.595). */
	int           neighbour_reports;
	/* Whether its stations are kept apart (`ap_isolate`, 10.648). */
	int           isolate_stations;
	/* Whether a device may join by its button (`wps_state`, 10.1183). */
	int           join_button;
	/* Whether it was given 802.11n (`ieee80211n`, 10.596). */
	int           high_throughput;
	/* And 40 MHz (`ht_capab` naming HT40, 10.597). */
	int           forty_mhz;
	/* And 802.11ac (`ieee80211ac`), and 80 MHz (`vht_oper_chwidth=1`),
	 * 10.598. */
	int           very_high_throughput;
	int           eighty_mhz;
	/* And 160 MHz (`vht_oper_chwidth=2`, 10.599). */
	int           hundred_sixty_mhz;
	/* And 802.11ax (`ieee80211ax`, 10.600). */
	int           high_efficiency;
	/* The RADIUS server it asks (`auth_server_addr` and `_port`, 10.947),
	 * NULL and absent where it asks none. hostapd reads them once, so a
	 * document pointing at another server is a restart, and nothing else
	 * here would notice: the key management and the secret are unchanged. */
	char         *radius_server;
	ncfg_optint_t radius_port;
	/* The VLANs file it was started with, as text (10.949), NULL where it
	 * names none. Read once too, so a VLAN moved to another bridge is a
	 * restart. */
	char         *radius_vlans;
} ncfg_observed_access_point_t;

/* Release one. See `ncfg_observed_access_control_free`. NULL is nothing. */
void ncfg_observed_access_point_free(ncfg_observed_access_point_t *access_point);

/*
 * One lease a DHCP server holds (0303), as dnsmasq's lease file says: the
 * address, the MAC for a DHCPv4 lease (empty for a DHCPv6 one, which dnsmasq
 * keys by an IAID instead), the name the client sent where it is a plain host
 * name -- a client chooses it, so anything else is left out -- and when it
 * expires, 0 for never.
 */
typedef struct {
	char   *address;
	char   *mac;
	char   *hostname;
	int64_t expires;
} ncfg_observed_lease_t;

/*
 * One port a UPnP or NAT-PMP client had miniupnpd map (0310, 10.675), as its
 * lease file says: the protocol (`TCP` or `UDP`), the port opened on the
 * uplink, the LAN host and port it reaches, when it expires (a Unix time, 0
 * for never) and the description the client gave -- a client chooses it, so
 * it is shown and never acted on.
 */
typedef struct {
	char   *protocol;
	int64_t external_port;
	char   *address;
	int64_t internal_port;
	int64_t expires;
	char   *description;
} ncfg_observed_mapping_t;

/* A backend process as netcfgd currently believes it to be. */
typedef struct {
	int   kind; /* ncfg_backend_kind_t */
	char *interface;
	/* A fact about a *process*: something is there under that pid. */
	int   running;
	/* Whether it answered when netcfgd last asked it something -- a different
	 * question from `running`, and 0078 is why they are kept apart: a wedged
	 * hostapd holds its socket, holds its pid, serves nobody, and answered
	 * `running: true` to every question netcfgd had until this field. */
	ncfg_optbool_t answering;
	/* Only ever present for an access point, and only while it is running -- a
	 * list read out of a process that has exited is not an observation of
	 * anything. NULL rather than an empty list, because "netcfgd could not
	 * ask" and "hostapd denies nobody" are different answers and only the
	 * second may be reconciled against. */
	ncfg_observed_access_control_t *access_control;
	/*
	 * The route metric a running DHCP client was started with.
	 *
	 * **The metric is read once, when the client starts**, so a radio that
	 * moves to a network asking for a different one keeps the old metric on
	 * its lease's default route -- and until 0241 the only way netcfgd noticed
	 * was by comparing the installed route, which cannot exist until the
	 * exchange that installs it has finished.
	 *
	 * The Rust reads it out of the client's own `argv`; here it is a record
	 * `ncfg_dhcp_record_metric` writes beside the client and removes with it,
	 * because the client that is given a metric at all is dhcpcd, which
	 * carries no mark of netcfgd's in its process image. `ncfg_observe_backend_
	 * liveness` is what puts it here, and only while the client is up.
	 */
	ncfg_optint_t started_metric;
	ncfg_observed_access_point_t *started_with;
	/* Whether the secret a running daemon holds is still the one the store
	 * has. A boolean rather than a value, and that is the whole design
	 * (0052). */
	ncfg_optbool_t secret_matches;
	/* Whether a running supplicant still holds what the document asks for,
	 * again as the answer rather than the values. Absent has three causes: not
	 * a supplicant, no record of what netcfgd handed over, or a network that
	 * names access points instead of an SSID -- which is resolved from a scan
	 * at the moment it is sent, so what will be sent is not knowable from the
	 * document alone. */
	ncfg_optbool_t networks_match;
	/* Whether a running tunnel's configuration file is still the one it was
	 * started from: netcfgd hashes the `.ovpn` and hashes it again, and never
	 * reads the file for meaning, which is what 0046 protects. */
	ncfg_optbool_t config_matches;
	/* Whether the `.ovpn` the document names could be read at all. `config_
	 * matches` is deliberately absent when it cannot be, so a working tunnel
	 * is never dropped over a question nobody answered -- and that left the
	 * operator with silence: a document pointing at a file that is not there
	 * produced `nothing to do` on every apply, for ever, while the daemon went
	 * on running what it was started with. This carries the half of that
	 * absence which is a fault rather than an unknown. */
	ncfg_optbool_t config_present;
	/* The prefixes a running router advertisement daemon was last given. It
	 * exists because a prefix is the one value in the document that arrives
	 * after the document does: an ISP renumbers, the LAN's address moves, and
	 * a daemon still announcing the old block is telling every host on the
	 * wire to use an address the upstream will not route. */
	char **advertised;
	size_t advertised_count;
	/* What a running DHCP server's file says it serves (0297): the line
	 * `ncfg_dhcp_server_summary` writes, compared against the document's. */
	char  *served;
	/* What netcfgd's own station says it is doing (10.1091): `joining`, `up BSSID`, or `ended
	 * WORD: SENTENCE`, its state file's line; and what holds a workplace's VPN says of it
	 * (openconnect.h). NULL for every other kind. */
	char  *said;
	/* Why a running DHCP server's forwarder was left out (10.827): dnsmasq's
	 * line about port 53, which another server held. NULL where it runs as
	 * the document says. */
	char  *forwarder_off;
	/* Why its DHCPv6 range was left out (10.828): the dnsmasq has none.
	 * NULL where it serves the range. */
	char  *dhcpv6_off;
	/* Where its forwarder's upstream was a link as it started and is not
	 * that link now (10.1092), `PATH -> TARGET`: dnsmasq watches the target,
	 * so it never reads the file in the link's place. NULL where it reads
	 * what is there. */
	char  *upstream_moved;
	/* Who holds which address from a running DHCP server (0303), read from
	 * its lease file: UniFi's client list, and the greppable record 0297
	 * put under /run, read back. Unexpired leases only. */
	ncfg_observed_lease_t *leases;
	size_t                 lease_count;
	/* The ports a running miniupnpd has mapped for clients (10.675), read
	 * from its lease file. What the firewall holds outside the document, so
	 * it is shown, and never planned against. */
	ncfg_observed_mapping_t *mappings;
	size_t                   mapping_count;
} ncfg_observed_backend_t;

/* How many times netcfgd has started one backend without it staying up. Reset
 * the moment the backend is observed running. A daemon that dies as fast as it
 * is started would otherwise be started again on every reconcile for ever --
 * measured at 181 starts in twelve seconds (0079). */
typedef struct {
	int     kind; /* ncfg_backend_kind_t */
	char   *interface;
	int64_t count;
} ncfg_backend_restart_t;

/*
 * A DNS scope netcfgd last delivered, and what it delivered.
 *
 * Written into `owned.json` by the fold, from the scope list the apply was
 * given -- **not** read back from the files under `/run/netcfgd/dns/`, which
 * are 0007's greppable half and carry what a resolver was told rather than the
 * policy behind it. `observed.dns` is filled from that record and from nowhere
 * else, so while nothing wrote it a plan could not tell an already-applied
 * policy from an unapplied one and every run emitted a `dns.apply` -- the
 * plan-idempotence gate failing with the machine already changed. `apply.h`
 * has the argument.
 */
typedef struct {
	char             *scope; /* an interface name, or `globals` */
	int               tunnel; /* `ncfg_dns_scope_t`'s, and its `alone` */
	int               alone;
	ncfg_dns_policy_t policy;
} ncfg_applied_dns_t;

/*
 * The two lists above, read and written on their own.
 *
 * **`owned.json` carries both, and this is where they come from.** The record
 * is what fills `backends` and `dns` in an observation -- nothing else does --
 * so `state.h` needs a reader and a writer for exactly these two element
 * types, and a second copy of either in that module would be a DNS policy
 * codec written twice. The field tables stay private here; what travels is the
 * list walk.
 *
 * The reader hands back a list the caller frees with the matching call, and it
 * does so **even when it fails part way**: a half-read list is still a list,
 * and leaving it unreachable would be the leak a refusal is supposed to avoid.
 * `node` is the array; anything else is refused with a sentence.
 */
int ncfg_observed_backends_read(const ncfg_json_doc_t *doc, uint32_t node,
    ncfg_observed_backend_t **out, size_t *count_out, char *err, size_t err_size);
void ncfg_observed_backends_write(ncfg_json_writer_t *writer,
    const ncfg_observed_backend_t *backends, size_t count);
void ncfg_observed_backends_free(ncfg_observed_backend_t *backends, size_t count);
/* Free what one backend holds, leaving it usable and empty. Here as well as the
 * list's free because a caller taking one entry *out* of a list cannot use the
 * list's -- that one frees the array too. `ncfg_state_report_free` is beside
 * `ncfg_state_reports_free` for the same reason. */
void ncfg_observed_backend_free(ncfg_observed_backend_t *backend);

/*
 * One link, one address and one route as a JSON object, into an object
 * somebody else opened.
 *
 * **Published for the per-link projections and for nothing else.**
 * `state.h` writes `<run>/observed/<name>.json` as `{link, addresses on it,
 * routes on it}`, and the alternative is a second rendering of three of this
 * model's types in a module that owns none of them -- which is how a field
 * added here comes to be missing from a file somebody's script reads, with
 * nothing failing to compile.
 *
 * Each writes the *members*; the caller opens the object, exactly as
 * `ncfg_observed_write_members` does, because the projections nest them under
 * keys of their own.
 */
void ncfg_observed_link_write(ncfg_json_writer_t *writer, const ncfg_observed_link_t *link);
void ncfg_observed_address_write(ncfg_json_writer_t *writer,
    const ncfg_observed_address_t *address);
void ncfg_observed_route_write(ncfg_json_writer_t *writer, const ncfg_observed_route_t *route);

int ncfg_applied_dns_read(const ncfg_json_doc_t *doc, uint32_t node, ncfg_applied_dns_t **out,
    size_t *count_out, char *err, size_t err_size);
void ncfg_applied_dns_write(ncfg_json_writer_t *writer, const ncfg_applied_dns_t *dns,
    size_t count);
void ncfg_applied_dns_free(ncfg_applied_dns_t *dns, size_t count);

/*
 * What one event hook on one interface was last told.
 *
 * netcfgd's own memory rather than kernel state, and named carefully for that
 * reason: this is not what is true now, it is what a hook has already been
 * told about. The comparison between the two is what makes an event hook fire
 * once per event instead of once per reconcile.
 */
typedef struct {
	char *interface;
	/* `lease` and `carrier` are the two phases that have one. */
	int   phase; /* ncfg_hook_phase_t, from value.h */
	/* A lease's address in CIDR notation, a carrier's `up` or `down`. A string
	 * rather than a per-phase type: what netcfgd does with it is compare it to
	 * the next one, and a type per phase would be three types for one
	 * comparison. */
	char *value;
} ncfg_observed_hook_state_t;

/* Why a tunnel with `away_from` is not wanted now (10.1186). */
typedef enum {
	NCFG_HELD_OFF_PLACE,     /* the machine goes out by one of the places named */
	NCFG_HELD_OFF_SIGN_IN,   /* whether this network wants a sign-in is not known, or it does */
	NCFG_HELD_OFF_NO_WAY_OUT /* there is no way out, and it was not up */
} ncfg_held_off_t;

typedef struct {
	char *interface;
	int   why; /* ncfg_held_off_t */
	/* The place, by its name in `away_from`, or the interface waited for. NULL
	 * where there is no way out. */
	char *at;
} ncfg_observed_held_off_t;

/* ------------------------------------------------------------------------ *
 * The observation
 * ------------------------------------------------------------------------ */

/* Everything netcfgd can currently see. */
typedef struct {
	/* NULL where nothing has computed it -- a bare netlink snapshot, or an
	 * observation written by a netcfgd from before this existed. */
	ncfg_connectivity_t *connectivity;
	/* Every link this machine has or has been told about, sorted by name.
	 * **A union, and `links` is only half of it**: this adds the links the
	 * document names and the kernel does not have -- a saved wifi network, an
	 * `interface` whose card is not plugged in. Beside `links` rather than
	 * replacing it, deliberately: the planner iterates `links` as "what the
	 * kernel has", and a synthetic row for something that does not exist would
	 * be read as one that does. */
	ncfg_link_entry_t *inventory;
	size_t             inventory_count;
	/* What each linkset settled on, in document order. Carried here rather
	 * than recomputed by each client: a failover decision two programs work
	 * out separately is one they can disagree about, and the disagreement
	 * looks like a machine that cannot decide which link it is on. */
	ncfg_chosen_t *linksets;
	size_t         linkset_count;
	ncfg_observed_link_t *links; /* sorted by name */
	size_t                link_count;
	/* Separate from `links` because an adapter is not one. Empty on a machine
	 * with no Bluetooth, which is most servers, and left out of the output
	 * entirely rather than shown as an empty list nobody asked about. */
	ncfg_observed_bluetooth_t *bluetooth;
	size_t                     bluetooth_count;
	ncfg_observed_port_t      *ports; /* in the kernel's order */
	size_t                     port_count;
	/*
	 * The wireless regulatory domain the kernel holds every radio to that has
	 * no private one: a country code, or the kernel's `00` for the world
	 * domain. NULL where the machine has no radio, or where nl80211 would not
	 * say -- and left out of the output then, rather than written as a domain
	 * nobody asked about.
	 *
	 * **Why it is observed** is decision 0296: what the domain is gets
	 * reported, because the failure it is about is invisible -- project.md
	 * 10.585 measured a country set by hand stranding a machine in that
	 * country's gaps, and the world domain having no 6 GHz. Here rather than
	 * in a client, because the daemon takes this observation on every tick and
	 * every client is answered from it.
	 */
	char *regdom;
	/*
	 * Whether the hostapd this machine runs was built with 802.11ax (10.600):
	 * `ncfg_hostapd_program_has_he` on the program the roots name. Absent
	 * where none was named or it could not be read, which gives no access
	 * point 802.11ax -- the line would stop a hostapd without it starting.
	 */
	ncfg_optbool_t hostapd_has_he;
	/* And the optional keywords netcfgd writes that it was built without
	 * (`ncfg_hostapd_optional_keys`), answered where `hostapd_has_he` is:
	 * each one a file this hostapd would refuse. */
	char         **hostapd_lacks;
	size_t         hostapd_lacks_count;
	/*
	 * Who set `regdom`: `kernel`, `user`, `driver` or `access_point`
	 * (`ncfg_regdom_setter_name`). NULL where nobody is known to have.
	 *
	 * **Never from the round that fills `regdom`.** `GET_REG` does not carry
	 * the initiator; the `REG_CHANGE` notification does, at the moment of
	 * change, and only a daemon subscribed then heard it. So a CLI observing
	 * on its own never has this, a daemon has it only for a change made while
	 * it ran, and it is stamped on only where the country heard is the
	 * country observed -- a notification missed in between leaves it NULL
	 * rather than naming whoever set the domain before.
	 *
	 * The case it answers is 0296's: a station adopting its access point's
	 * country looks exactly like a country set by hand, until this says which.
	 */
	char *regdom_set_by;
	ncfg_observed_address_t *addresses; /* sorted by interface then address */
	size_t                   address_count;
	ncfg_observed_route_t *routes; /* sorted canonically */
	size_t                 route_count;
	ncfg_observed_backend_t *backends; /* sorted by interface then kind */
	size_t                   backend_count;
	ncfg_applied_dns_t *dns; /* sorted by scope */
	size_t              dns_count;
	ncfg_observed_rule_t *rules; /* sorted by family then priority */
	size_t                rule_count;
	ncfg_observed_bridge_vlan_t *bridge_vlans;
	size_t                       bridge_vlan_count;
	ncfg_delegation_t *delegations;
	size_t             delegation_count;
	ncfg_observed_report_t *reports;
	size_t                  report_count;
	/* Interfaces netcfgd set the root qdisc on. Recorded rather than inferred,
	 * because a qdisc carries no owner and every interface has one whether or
	 * not anybody chose it: an interface already running `cake` when netcfgd
	 * first started is not netcfgd's to reset. */
	char **qdisc_applied;
	size_t qdisc_applied_count;
	char **ingress_applied;
	size_t ingress_applied_count;
	/* The same record, for a sysctl that equally carries no owner: a machine
	 * that had `use_tempaddr` set globally before netcfgd existed is not
	 * netcfgd's to undo. */
	char **privacy_applied;
	size_t privacy_applied_count;
	ncfg_backend_restart_t *backend_restarts;
	size_t                  backend_restart_count;
	/* Without this, putting an interface that stops asking for SLAAC back
	 * would be a one-way door. */
	char **accept_ra_applied;
	size_t accept_ra_applied_count;
	/* An interface that was already forwarding when netcfgd first ran is not
	 * in here and never gets turned off -- somebody else's `sysctl.conf` is
	 * not netcfgd's to undo. One that netcfgd switched on is, which is what
	 * makes deleting `forwarding` from the document mean something. */
	char **forwarding_applied;
	size_t forwarding_applied_count;
	/* Interfaces netcfgd's own nftables table currently masquerades. Empty
	 * where the table does not exist, and also where the kernel has no
	 * `nf_tables` at all -- indistinguishable from here, and the planner
	 * treats them the same because "no NAT is installed" is true in both. */
	char **nat;
	size_t nat_count;
	/* The interfaces netcfgd's `mss` chain has a clamp rule for (0334),
	 * sorted, and how many such rules there are: two per interface where
	 * the chain is as written, so one left on its own is still a difference
	 * the planner sees. */
	char   **clamp;
	size_t   clamp_count;
	int64_t  clamp_rules;
	/* Tables other than netcfgd's that translate source addresses. Decision
	 * 0022 refuses to delete these and reports them instead: a second
	 * source-NAT chain on the same hook translates the same packets twice, and
	 * the table it lives in almost certainly holds filtering netcfgd cannot
	 * evaluate. */
	char **nat_conflicts;
	size_t nat_conflict_count;
	/* One list for every phase rather than one per phase. It was a lease-only
	 * list for two commits, until `carrier` arrived wanting exactly the same
	 * thing with a different value in it (0064, 0068). */
	ncfg_observed_hook_state_t *hook_state;
	size_t                      hook_state_count;
	/* The tunnels that stay down where the machine is (10.1186), worked out by
	 * `ncfg_observe_derive`. Omitted when empty. */
	ncfg_observed_held_off_t   *held_off;
	size_t                      held_off_count;
	/* NULL where it could not be read, which is a container with no
	 * `/proc/sys`. Nothing is planned on a NULL: a hostname netcfgd cannot see
	 * is one it cannot tell whether it has already set. */
	char *hostname;
	/* Whether address ownership came from `IFA_PROTO` or from the weaker
	 * `/run` fallback. Reported, because an operator deciding whether to trust
	 * a drift report needs to know which mechanism produced it (0002). */
	int   address_proto_supported;
	/* The firewall netcfgd's table holds, read back rule by rule (0295 A,
	 * doc/journal.md 10.592). NULL where the table has no filter chain, which
	 * is every machine whose document has no `firewall`. */
	struct ncfg_observed_firewall *firewall;
	/* netcfgd's flowtable, read back (0319): NULL where the table has none,
	 * which is every machine whose document does not ask for flow offload. */
	struct ncfg_observed_offload  *offload;
	/* Filter base chains in other tables at the hooks netcfgd's firewall
	 * uses, as `table/chain (hook)`: docker, libvirt, firewalld. nftables is
	 * additive, so both see a packet and the strictest verdict wins -- which
	 * 0294 says to report before an apply, not to fight. Omitted when empty. */
	char  **filter_neighbours;
	size_t  filter_neighbour_count;
	/* Of those, the forward chains whose policy drops, as `family
	 * table/chain` (10.891): what a bridge's forwarded frames meet once
	 * br_netfilter sends them through the IP hooks. Omitted when empty. */
	char  **forward_droppers;
	size_t  forward_dropper_count;
	/* And the input chains whose policy drops, the same way: what somebody
	 * asking this machine meets (10.966). Omitted when empty. */
	char  **input_droppers;
	size_t  input_dropper_count;
	/* What legacy iptables holds (x_tables, 10.1034), one line of
	 * `iptables-legacy-save` each, counters and dated comments taken out: for
	 * a person to see, since nftables cannot show it, and for `replaces`.
	 * Omitted where the kernel holds no legacy table. */
	char  **iptables_legacy;
	size_t  iptables_legacy_count;
	char  **ip6tables_legacy;
	size_t  ip6tables_legacy_count;
	/* The same of iptables where it keeps its rules in nftables, as
	 * `iptables-nft-save` prints them (10.1057). */
	char  **iptables_nft;
	size_t  iptables_nft_count;
	char  **ip6tables_nft;
	size_t  ip6tables_nft_count;
	/* What `firewall { replaces }` has taken out of force and kept, as its
	 * entries: there to be put back. Omitted when empty. */
	char  **firewall_replaced;
	size_t  firewall_replaced_count;
	/* `/proc/sys/net/bridge/bridge-nf-call-iptables` and `-ip6tables`: on,
	 * a bridge's forwarded IPv4 or IPv6 frames pass every table's forward
	 * chain. Unknown where br_netfilter is not loaded, which is off. */
	ncfg_optbool_t bridge_nf_call_iptables;
	ncfg_optbool_t bridge_nf_call_ip6tables;
	/* The port forwards netcfgd's table holds (0298), read back out of its
	 * `prerouting` chain in the kernel's order; and why each rule there the
	 * decoder could not read was refused -- a hand edit, replaced on the next
	 * apply. Both omitted when empty. */
	struct ncfg_observed_forward *port_forwards;
	size_t                        port_forward_count;
	char                        **port_forwards_unread;
	size_t                        port_forward_unread_count;
	/*
	 * The stations ever recorded as seen, by this host or any whose records
	 * its fuzznet store holds, lowercase with colons and sorted (10.674): what
	 * an allow list's prefix expands against. Not a kernel read: the daemon
	 * reads them back from fuzznet's records (`ncfg_seen_read`) and stamps
	 * them on every observation it takes, so every plan it builds sees the
	 * same set. Omitted when empty, which is every machine with no fuzznetd.
	 */
	char                        **seen_stations;
	size_t                        seen_station_count;
	/*
	 * The name servers this machine asks, as its resolver file lists them, and
	 * whether it lists any: absent where the file was not named or could not
	 * be read, which is not the same as listing none (10.1152).
	 */
	ncfg_optbool_t                has_nameserver;
	char                        **nameservers;
	size_t                        nameserver_count;
	/* Of the default routes' routers and those name servers that are on a
	 * link of this machine's, the ones the kernel asked for and got no answer
	 * from, by address. Read from its neighbour table; nothing is sent to
	 * find out. Omitted when empty. */
	char                        **unanswered;
	size_t                        unanswered_count;
	/* The switches the document names (10.1094). Omitted when empty. */
	ncfg_observed_swconfig_t     *swconfigs;
	size_t                        swconfig_count;
	/* The managed switches the document names (10.1117). Omitted when empty. */
	ncfg_observed_managed_switch_t *managed_switches;
	size_t                          managed_switch_count;
	/* The UniFi controllers the document names (10.1114). Omitted when empty. */
	ncfg_observed_unifi_t        *unifis;
	size_t                        unifi_count;
} ncfg_observed_t;

/* One port forward rule as the decoder read it (0298, 0299). `protocol` is
 * the word, `tcp` or `udp`, as `ncfg status` shows it; `kind` is `forward`,
 * `reflect` or `hairpin`, and only the last two carry `address`, or
 * `network` and `via`. */
typedef struct ncfg_observed_forward {
	char   *kind;
	char   *address;
	char   *network;
	char   *via;
	char   *interface;
	char   *name;
	char   *digest;
	char   *protocol;
	int64_t port;
	/* A range's last port, 0 for one port (10.1006). */
	int64_t port_last;
	char   *to;
	int64_t to_port;
	/* The source a forward or reflection is limited to (0336), or NULL. */
	char   *from;
} ncfg_observed_forward_t;

/*
 * One kernel rule of the installed firewall, as the decoder read it.
 *
 * Single-valued, as a kernel rule is: a written rule with several values is
 * several of these sharing a name. Words rather than enums -- `accept`,
 * `tcp` -- because this is what `ncfg status` shows and what an operator
 * compares against the file they wrote. Addresses as the digest's text has
 * them: the network, `/N` only where it is short.
 */
typedef struct {
	char         *chain;
	char         *name;
	char         *digest;
	char         *action;
	char         *protocol;
	ncfg_optint_t port;
	/* A destination port range, "LOW-HIGH", NULL where none (0331). */
	char         *port_range;
	/* An ICMP or ICMPv6 type, absent where none (0333). */
	ncfg_optint_t icmp_type;
	char         *from;
	char         *to;
	char         *interface;
	char         *out_interface; /* forward chain only, 0302 */
	char        **states;
	size_t        state_count;
	int           translated; /* `ct status dnat`, 0310 */
	int           reset;      /* `reject with tcp reset`, 0332 */
	/* An `over` meter's rate, "COUNT/SECONDSs", NULL where none (10.885). */
	char         *over;
	/* The reserved mark bit (0338): a log's rule setting it past its `over`
	 * meter, or the verdict's rule after it matching it in the meter's
	 * place. Absent when false. */
	int           marked;
	/* What the rule's counter has counted since netcfgd last replaced its
	 * table (10.901); absent where the rule carries no counter. */
	ncfg_optint_t packets;
	ncfg_optint_t bytes;
	char         *mac;
	/* One UTC piece of a schedule, as `schedule.h` writes it -- `"1 28800
	 * 32399"`, day then inclusive seconds, `any` for every day -- NULL for a
	 * rule with none (10.663). */
	char         *time;
	/* What the packet must not be (0345), as the kernel rule tests it: its
	 * family's addresses, ports as "N" or "LOW-HIGH", ICMP types as numbers
	 * and protocols as words, all text. Each omitted when empty. */
	char        **not_from;
	size_t        not_from_count;
	char        **not_to;
	size_t        not_to_count;
	char        **not_ports;
	size_t        not_port_count;
	char        **not_interfaces;
	size_t        not_interface_count;
	char        **not_out_interfaces;
	size_t        not_out_interface_count;
	char        **not_mac;
	size_t        not_mac_count;
	char        **not_icmp_types;
	size_t        not_icmp_type_count;
	char        **not_protocols;
	size_t        not_protocol_count;
	/* The source port, "N" or "LOW-HIGH", NULL where none; and the ones it
	 * must not be, omitted when empty (10.997). */
	char         *source_port;
	char        **not_source_ports;
	size_t        not_source_port_count;
	/* A reject's answer where not the default (10.998), NULL otherwise. */
	char         *reject_with;
	/* TCP flags that must be set and that must be clear, "syn,ack", each
	 * NULL where none (10.999). */
	char         *tcp_flags;
	char         *not_tcp_flags;
	/* A rate for the whole rule, within it or past it, each NULL where none
	 * (10.1000). */
	char         *limit;
	char         *limit_over;
	/* `ct count over N` per source, 0 where none (10.1001). */
	int64_t       connections_over;
	/* Who sent it, as ids in decimal, and the ones it must not be
	 * (10.1002). */
	char         *user;
	char         *group;
	char        **not_users;
	size_t        not_user_count;
	char        **not_groups;
	size_t        not_group_count;
	/* Marks and DSCP matched and set (0346), each absent where none. */
	char         *mark;
	char         *ct_mark;
	ncfg_optint_t dscp;
	char         *set_mark;
	char         *set_ct_mark;
	int           restore_mark;
	int           save_mark;
	ncfg_optint_t set_dscp;
	int           notrack;
	/* The htb class it queues a packet in (10.1008), its handle, 0 for none. */
	int64_t       class_id;
	/* Where a `jump` or `goto` goes (10.1011), NULL for any other verdict. */
	char         *jump;
	/* The reverse-path check (10.1013). */
	int           spoofed;
	char         *to_type; /* 10.1062, NULL for any */
} ncfg_observed_firewall_rule_t;

/*
 * One slot rule of the installed firewall (0340): a slot is two, one per
 * family. Words, as a rule's are. The members are not here: they are written
 * live and are nobody's desired state.
 */
typedef struct {
	char         *chain;
	char         *name;
	char         *action; /* accept, drop or reject */
	char         *match;  /* from or to */
	int64_t       timeout;
	int           ipv6;
	ncfg_optint_t packets;
	ncfg_optint_t bytes;
	/* What the set holds (0340), an address each. Not what is left of each
	 * one's lifetime, which would change the observation every second a
	 * member aged. Never compared with anything: membership is nobody's
	 * desired state. */
	char        **members;
	size_t        member_count;
} ncfg_observed_firewall_slot_t;

typedef struct ncfg_observed_firewall {
	/* `accept` or `drop`, or NULL where the chain is not there. */
	char                          *input;
	char                          *forward;
	char                          *output;
	/* The mangle chains' policies (0346), NULL where the chain is not there. */
	char                          *prerouting;
	char                          *postrouting;
	/* In chain order -- input, forward, output -- and the kernel's within
	 * each, which is the order the rules run in. */
	ncfg_observed_firewall_rule_t *rules;
	size_t                         rule_count;
	/* Why each rule netcfgd could not read was refused: a hand edit inside
	 * its table, reported as such and replaced on the next apply. */
	char                         **unread;
	size_t                         unread_count;
	/* In chain order and the kernel's within each, as the rules are. */
	ncfg_observed_firewall_slot_t *slots;
	size_t                         slot_count;
	/* The firewall's own chains (10.1011), by document name, sorted: their
	 * rules follow the base chains' in `rules`, a chain at a time. */
	char                         **chains;
	size_t                         chain_count;
	/* The host lists' sets (10.1017), as `SET DIGEST`, sorted: the digest
	 * of what each was filled with, from its comment. The members are not
	 * read back -- a list may hold a million. Omitted when empty. */
	char                         **lists;
	size_t                         list_count;
} ncfg_observed_firewall_t;

/* Release one and what it holds, for the pass that replaces it. NULL is
 * nothing. */
void ncfg_observed_firewall_free(ncfg_observed_firewall_t *firewall);

/*
 * The flowtable netcfgd's table holds (0319), as the kernel reports it: the
 * devices sorted, so a comparison is not about order, and how many of the
 * `offload` chain's rules move flows into it -- two where it is whole.
 */
typedef struct ncfg_observed_offload {
	int      hardware; /* `flags offload` */
	char   **devices;
	size_t   device_count;
	int64_t  rules;
} ncfg_observed_offload_t;

void ncfg_observed_offload_free(ncfg_observed_offload_t *offload);
/* Release an observation's port forwards, the list and each one. */
void ncfg_observed_forwards_free(ncfg_observed_forward_t *forwards, size_t count);

/* ------------------------------------------------------------------------ *
 * Which scopes a machine's DNS has, which is a rule and not a loop
 * ------------------------------------------------------------------------ */

/*
 * **In the model because it is a function of a document AND an observation**,
 * which is the whole reason it is a rule rather than a loop -- and why it is
 * here rather than in `dns.h`. The Rust keeps it in `netcfgd_model::dns`, and
 * `netcfgd-plan` depends on `netcfgd-model` and on nothing else; this port had
 * it in the DNS backend, so `src/plan/host_wide.c` included a backend header
 * to reach it and got the renderers and the deliverer with it. That is the
 * arrangement `src/model/device.c` records the cost of, met a second time
 * (doc/journal.md 10.286, 10.287).
 */

/* The scope that is not an interface. `resolvconf` keys on an interface name
 * so it becomes `lo.netcfgd`, and resolved is per-link so it becomes `lo`. */
#define NCFG_DNS_GLOBAL_SCOPE "globals"

/*
 * One scope to deliver: an interface's, a network's, or the host-wide
 * fallback.
 *
 * Borrowed, not owned. A scope is a name and a pointer to a policy the caller
 * already holds, and nothing here outlives the call it was passed to.
 */
typedef struct {
	const char              *name; /* an interface name, or `globals` */
	const ncfg_dns_policy_t *policy;
	/* A VPN's, whose nameservers are asked before any other interface's: they
	 * know the names behind it, and the others say there are none such. By name
	 * alone `eth0` came before `wg0` (project.md 10.974). */
	int                      tunnel;
	/* One that takes all traffic, and whose nameservers are then the only ones:
	 * the others' are beside it, and musl asks every one in the file at once. */
	int                      alone;
} ncfg_dns_scope_t;

/* ------------------------------------------------------------------------ *
 * Which scopes a machine has, which is a rule and not a loop
 * ------------------------------------------------------------------------ */

/*
 * Every scope a document asks for, given what has been observed.
 *
 * **One rule with two callers, and that is the whole reason it is here.** In
 * the Rust this is `netcfgd_model::dns::scopes`, and the comment above it
 * records what happened before it was: the planner learned that a lease
 * contributes nameservers (0006 rule 4) and the executor went on building its
 * list from the document alone, so the plan said `dns.apply` and the delivery
 * wrote a `resolv.conf` with nothing in it. The planner asks this to decide
 * what to plan; the daemon asks it to fill `ncfg_service_t::dns_scopes`, so
 * that one `dns.apply` delivers every scope rather than the one the op names.
 * A third spelling is the defect, not the duplication.
 *
 * The rule, in the order it is applied:
 *
 *   * The host's own `global { dns { } }` is a scope named `globals`, unless
 *     its mode is `none`.
 *   * Each interface of a **managed** device contributes one. An unmanaged
 *     device contributes nothing, and it has to be asked here: `dns.apply` is
 *     host-wide, so it names no interface and the planner's usual choke point
 *     never sees it.
 *   * An interface contributes its lease's nameservers and search suffixes
 *     only where it **asked** for what the network offers -- a `dns { }` block
 *     of its own, or an address from a reported source. The same gate for both
 *     lists: where an operator kept their own resolvers, a lease does not get
 *     to redefine what a bare name means (0049).
 *   * The document's servers come first, so first-occurrence-wins means a
 *     server an operator chose beats one the network handed out.
 *   * A scope that would deliver nothing is left out rather than carried with
 *     mode `none`, because an action that does nothing is one somebody reads
 *     and dismisses on every run.
 *   * A policy that states no mode takes the host's. The mode is not a
 *     per-interface choice -- a host cannot both own `resolv.conf` and hand it
 *     to `resolvconf` -- so `none` on a scope with something to deliver can
 *     only mean "not stated".
 *
 * `observed` may be NULL, which is a machine nothing has looked at yet: the
 * document's own scopes come back and no lease contributes to any of them.
 *
 * **What comes back owns the policies it had to merge and borrows the rest.**
 * A scope whose servers came straight off the document points into the
 * document, exactly as `ncfg_dns_scope_t` says; one that absorbed a lease
 * points into this object's own arena. So the document must outlive this, and
 * this must outlive anything still holding a `ncfg_dns_scope_t` it handed out
 * -- which for a plan is what `ncfg_plan_adopt` exists to arrange.
 *
 * Returns NULL with a sentence in `err` where there was nothing to allocate
 * with. A document with no DNS anywhere is an empty list and not a failure.
 */
typedef struct ncfg_dns_scopes ncfg_dns_scopes_t;

ncfg_dns_scopes_t *ncfg_dns_scopes_of(const ncfg_document_t *desired,
    const ncfg_observed_t *observed, char *err, size_t err_size);

/*
 * What it found, in document order: `globals` first, then the interfaces.
 *
 * The document's interface list is sorted by name, so the result is
 * deterministic rather than dependent on which drop-in was read first. `count`
 * may be NULL. Both answers are valid until the scopes are freed, and an empty
 * list answers a non-NULL pointer with a count of zero rather than NULL --
 * "no scopes" and "could not be asked" are different facts.
 */
const ncfg_dns_scope_t *ncfg_dns_scopes_items(const ncfg_dns_scopes_t *scopes, size_t *count);

/* Release the list and everything it had to merge. NULL is nothing. */
void ncfg_dns_scopes_free(ncfg_dns_scopes_t *scopes);


/*
 * An empty observation.
 *
 * Every default here is C's zero -- unlike a document, whose drift policy and
 * ignore list are not -- so this is a `calloc` with a name. It exists anyway,
 * so that there is one way to free an observation however it was made.
 */
ncfg_observed_t *ncfg_observed_new(char *err, size_t err_size);

/*
 * Parse an observation, **refusing anything this build cannot fully
 * represent**.
 *
 * `document.h`'s argument applies here unchanged and is if anything stronger:
 * an observation is written by one netcfgd and read by a client that may be
 * older, and a client acting on a subset of what it was sent is the failure
 * `deny_unknown_fields` exists to prevent. Every member of every struct here
 * is either known or the observation is refused, with the member named.
 *
 * `text` need not be NUL-terminated. Returns NULL with a sentence in `err`.
 */
ncfg_observed_t *ncfg_observed_read(const char *text, size_t length, char *err,
    size_t err_size);

/*
 * The observation a daemon's `status` answer carries, already parsed.
 *
 * The answer is the observation's members with the envelope's `response`
 * beside them (`ncfg_daemon_status_encode`), so this is `ncfg_observed_read`
 * with that one member set aside and everything else held to the same
 * refusal. A client asking the daemon gets the daemon's observation, which
 * carries what only a running daemon knows -- who set the regulatory domain,
 * the probe verdicts -- and a client observing on its own cannot.
 */
ncfg_observed_t *ncfg_observed_from_status(const ncfg_json_doc_t *doc, uint32_t object,
    char *err, size_t err_size);

/* Free the tree. A NULL observation, and one never filled in, are nothing. */
void ncfg_observed_free(ncfg_observed_t *observed);
/* A UniFi controller's observation (10.1114): its own allocations, leaving
 * it zeroed; and a copy of one into `to`, 0 where memory ran out. */
void ncfg_observed_unifi_release(ncfg_observed_unifi_t *unifi);
int ncfg_observed_unifi_copy(const ncfg_observed_unifi_t *from, ncfg_observed_unifi_t *to);

/*
 * Put every list in a stable order, so two observations of one system compare
 * equal regardless of the order netlink dumped them in.
 *
 * **Exactly the five lists the Rust sorts, and no more.** The rest arrive in
 * an order netcfgd chose rather than one the kernel happened to produce, and
 * sorting them here would be this port deciding something the Rust does not --
 * which the witness would catch and a reader would not.
 */
void ncfg_observed_canonicalize(ncfg_observed_t *observed);

/*
 * Write the observation into `buf`.
 *
 * Member order is declaration order and a member at its default is omitted
 * exactly where the Rust omits it, so an observation read and written back is
 * the one that arrived.
 */
/*
 * The members alone, into an object somebody else opened.
 *
 * For an envelope that carries an observation flattened into it, which is what
 * the protocol's `status` response is: `{"response":"status",<the members>}`.
 * Published rather than copied, because the alternative is a second list of
 * this model's members in the daemon -- and a member added here and forgotten
 * there is a client reading a field the daemon has stopped sending, with
 * nothing failing to compile.
 *
 * Writes nothing where either argument is NULL; the writer carries its own
 * failure and the caller's `ncfg_json_write_done` is where it is noticed.
 */
void ncfg_observed_write_members(ncfg_json_writer_t *writer, const ncfg_observed_t *observed);

int ncfg_observed_write(const ncfg_observed_t *observed, ncfg_buf_t *buf, char *err,
    size_t err_size);

/* Canonicalise and write. **Canonicalises in place**, for `document.h`'s
 * reason: there is no caller who wanted the unsorted order back. */
int ncfg_observed_write_canonical(ncfg_observed_t *observed, ncfg_buf_t *buf, char *err,
    size_t err_size);

/* ------------------------------------------------------------------------ *
 * The questions the planner asks an observation
 * ------------------------------------------------------------------------ */

/*
 * Whether this machine's hostapd was found without `key`, one of
 * `ncfg_hostapd_optional_keys` (10.600). 0 where it has it, and where nobody
 * asked: "not known" is not a reason to withhold what every build but a few
 * carries.
 */
int ncfg_observed_hostapd_lacks(const ncfg_observed_t *observed, const char *key);

/* The link of this name, if the kernel has one. NULL otherwise. */
const ncfg_observed_link_t *ncfg_observed_link(const ncfg_observed_t *observed,
    const char *name);

/*
 * The configured network a link is associated to, or NULL.
 *
 * The link's `network` is the id of the `network` block the radio is on, as
 * the observation read it; this is that block in `desired`. NULL for a link
 * that is not a radio, a radio associated to nothing, and one joined to a
 * network the document does not name. One lookup for the two places a
 * network's hooks are run from -- the planner's and the daemon's -- so the
 * question "which network is this interface on" has one answer.
 */
const ncfg_wifi_network_t *ncfg_observed_joined_network(const ncfg_observed_t *observed,
    const ncfg_document_t *desired, const char *link);

/* The prefixes delegated on an interface. */
const ncfg_delegation_t *ncfg_observed_delegation(const ncfg_observed_t *observed,
    const char *interface);

/*
 * The block a prefix reference resolves to, as a prefix rather than an address
 * in it.
 *
 * `@pd:wan0`, an index and a subnet selector become `2001:db8:1:2::/64` --
 * `ncfg_address_from_delegation`'s arithmetic with `::/64` as the suffix,
 * which is what the LAN's own address used with a host part instead. Answers 1
 * and fills `out` (`NCFG_ADDRESS_MAX`), or 0 where the delegation has not
 * arrived, does not carry that index, or the suffix cannot be carved out of
 * it.
 *
 * **Here rather than in whichever module wanted it first, and that is the same
 * argument `ncfg_dns_scopes_of` is here for.** The planner resolves references
 * to decide what to advertise; the daemon resolves them again to fill
 * `ncfg_service_advertise_t`, because a delegation arrives after the document
 * does and no op can carry the answer. Two spellings of it disagree about what
 * a router announces to every host on the wire, which is not a difference
 * anything downstream could notice.
 *
 * **Zero, not a refusal, for a delegation that has not arrived.** That is the
 * ordinary state of a machine between starting a DHCPv6 client and the lease
 * landing, and a router started with the prefixes that did resolve is the
 * Rust's answer as well. A suffix that cannot be carved out is a configuration
 * fault rather than something to wait for, and it is reported where a plan can
 * put a sentence in front of the operator -- not here.
 */
int ncfg_observed_prefix_of(const ncfg_observed_t *observed, const ncfg_prefix_ref_t *reference,
    char *out, size_t out_size);

/*
 * What a `map-e` or `lw4o6` tunnel comes to on this machine now (10.1210): the address, the
 * ports of it, and both ends. From the tunnel's own `rule`, or else its uplink's lease; for
 * the prefixes delegated on the uplink, and only where none of them is the rule's, for the
 * uplink's own addresses, since a provider may give a home one /64 and no delegation.
 *
 * One function, for the reason the one above is: the planner puts in the addresses and the
 * translation, the executor makes the tunnel, and the two have to say the same. 0 with what
 * is waited for, or wrong, in `err`.
 */
int ncfg_observed_shared_address(const ncfg_observed_t *observed, const ncfg_tunnel_config_t *tunnel,
    ncfg_shared_address_t *out, char *err, size_t err_size);

/*
 * The route metric an interface's routes take, given what it is associated to.
 *
 * `netcfgd_model::wifi::effective_metric`: **the metric of the network this
 * radio is associated to, where that network carries one, and the interface's
 * own `preference` otherwise.** Absent where neither states anything, which is
 * an ordinary document and not a failure.
 *
 * **It falls back rather than replacing**, and that is the whole of the rule
 * that is easy to get wrong: a network with no `metric` of its own leaves the
 * interface's `preference` exactly as it was, so every machine that never
 * needed this is unaffected. Reading it as "the network's if there is a
 * network" drops an operator's number because they also named an SSID.
 *
 * **Here because three callers need one answer.** The planner fills in a
 * route's metric with it; the planner's *teardown* fills in the same value to
 * decide whether a route it is looking at is one of these -- and `address.c`
 * says why that pair must agree, because a metric computed differently on each
 * side makes the comparison never match and the plan loop for ever. The third
 * is the daemon, which starts a DHCP client with `-m` so the lease's own route
 * carries it. The Rust delegates for exactly this reason and records what
 * happened before it did: its executor built the list from `preference` alone,
 * so the metric a network carried never reached the client that installs the
 * route -- measured on a veth with a real server, 1003 on a document whose
 * network said 100.
 *
 * `observed` may be NULL, which is a machine nothing has looked at: nothing is
 * associated, so the answer is the interface's own.
 *
 * **The gating is deliberately not this question.** Carrier and probe decide
 * whether an interface's routes go in at all, and both key on `preference`,
 * because that is a property of the link rather than of the network on it -- a
 * radio whose network names a metric but whose interface names no preference
 * is asking to be ranked, not asking to have its routes withheld when the
 * cable is out.
 */
ncfg_optint_t ncfg_observed_effective_metric(const ncfg_document_t *desired,
    const ncfg_observed_t *observed, const ncfg_interface_t *interface);

/* What was last delivered for a DNS scope. */
const ncfg_dns_policy_t *ncfg_observed_dns_for(const ncfg_observed_t *observed,
    const char *scope);

/*
 * Whether a DHCP client has installed a route on `interface`.
 *
 * **The route and not the address.** `IFA_PROTO` arrived in Linux 5.18 and is
 * absent on plenty of running kernels: measured on the reporting machine, a
 * DHCP address came back with no proto while its route said 16. `RTPROT_DHCP`
 * is old enough to rely on.
 *
 * This is a *lease*, which is a weaker claim than connectivity and is not a
 * substitute for it -- a local DHCP server hands out leases happily on a
 * network whose uplink is dead. What it is good for is the other direction: an
 * interface that asked for DHCP and has no lease has nothing a probe could
 * succeed over (0191).
 */
int ncfg_observed_has_dhcp_lease(const ncfg_observed_t *observed, const char *interface);

/* How many times netcfgd has started this backend without it staying up. */
int64_t ncfg_observed_backend_restarts(const ncfg_observed_t *observed, int kind,
    const char *interface);

/* Whether a backend of this kind is running on an interface. */
int ncfg_observed_backend_running(const ncfg_observed_t *observed, int kind,
    const char *interface);

/*
 * Whether an interface named by the document is there.
 *
 * **Two-valued, unlike a network's, and that asymmetry is the whole rule.**
 * The kernel's link table is complete: netcfgd has seen every interface there
 * is, so one it cannot find is one that does not exist. There is no third
 * answer because there is no question netcfgd was unable to ask.
 */
int ncfg_presence_of_interface(const char *name, const ncfg_observed_t *observed);

/*
 * Whether a configured wifi network is within reach.
 *
 * `associated` is whether some radio is on it now, which settles the question
 * outright. `seen` is what a scan said, and `seen_has` is whether a scan has
 * been read at all.
 *
 * **A hidden network is `unknown` even when a scan has been read**, and that
 * is the case this function exists for: a scan cannot name a hidden access
 * point, so "not in the scan" is not evidence of absence for one. Treating it
 * as evidence would report a network that is right there as gone.
 */
int ncfg_presence_of_network(int hidden, int associated, int seen_has, int seen);

/*
 * Which category a link falls into.
 *
 * `document` supplies the one thing the observation cannot: whether the device
 * behind this link is a modem. NULL where there is no document, which
 * classifies such a link by its kernel kind instead of guessing.
 */
int ncfg_link_category_of(const ncfg_observed_link_t *link, const ncfg_document_t *document);

/* The entry saying why the tunnel `interface` stays down where the machine is, or NULL. */
const ncfg_observed_held_off_t *ncfg_observed_held_off(const ncfg_observed_t *observed,
    const char *interface);

/* That entry in words, to follow the tunnel's name: "stays down while this machine is at
 * Home". "" for NULL. */
void ncfg_held_off_says(const ncfg_observed_held_off_t *held, char *out, size_t out_size);

/* Whether `interface` is to be up now: `enabled`, and not a tunnel held off where the
 * machine is (10.1186). What asks `enabled` alone asks what the file says. */
int ncfg_interface_wanted(const ncfg_observed_t *observed, const ncfg_interface_t *interface);

#endif /* NCFG_OBSERVED_H */
