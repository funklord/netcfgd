/*
 * ncfg_client.h -- talking to netcfgd, below the widgets.
 *
 * WHY THIS EXISTS
 *   gui/project.md sec 3: two frontends are plausible and the expensive parts
 *   are not the drawing. Connection handling, request/response matching,
 *   event subscription and the models are non-visual, so they live here once.
 *   If a function here would need to know what a widget is, it is on the wrong
 *   side of the seam.
 *
 *   And C rather than C++ for the sibling's reason: everything here is
 *   plumbing, a C++ layer would be unusable from anything C, and it would
 *   complicate the Android story. C++ belongs on the Qt side of this seam.
 *
 * WHAT IT SPEAKS
 *   netcfgd's control socket: one JSON object per line, over AF_UNIX. The
 *   vocabulary is pinned by doc/schema/socket.json, which exists so that a
 *   second implementation is legitimate rather than a fork -- this is that
 *   second implementation, and the test beside it parses every line of that
 *   witness rather than a fixture somebody wrote to match.
 *
 *   The daemon reads requests from one connection in a loop, so a client may
 *   hold one open and ask repeatedly. `monitor` turns a connection into a
 *   stream and it never goes back, which is why it takes a connection of its
 *   own.
 *
 * WHAT IT DOES NOT DO YET
 *   The remote transport (gui/project.md sec 6). Every function here is the
 *   local socket, and the seam is shaped so the encrypted datagram transport
 *   arrives as a second implementation of it rather than as a second API.
 */
#ifndef NCFG_CLIENT_H
#define NCFG_CLIENT_H

#include <stddef.h>

#include "ncfg_json.h"
#include "ncfg_radio.h"
#include "ncfg_snapshot.h"

/* Long enough for a diagnostic that names a path, which is the longest thing
 * that goes in one. */
#define NCFG_ERROR_MAX 512

typedef struct ncfg_client ncfg_client_t;

/*
 * Where the daemon's socket is, without the caller having to know.
 *
 * $NCFG_RUN_DIR then the compiled-in default, matching what `ncfg` itself
 * resolves -- a client that disagreed with the CLI about which daemon it was
 * talking to would be a bad hour for somebody.
 */
const char *ncfg_client_default_socket(void);

/*
 * A change to another node is kept only once that node has heard from this one
 * after it (doc/decision/0343), so a request that writes there can take a
 * moment, and most of a minute where the change cut the two apart. `waiting`
 * is called between tries: what a window keeps itself drawn in.
 */
void ncfg_client_set_waiting(ncfg_client_t *client,
    void (*waiting)(void *context, unsigned seconds), void *context);

/*
 * For a client on another node that is used off the thread that keeps this
 * process's record of the estate (10.1110): the socket that reaches the node and
 * whether it is root's, taken on that thread by `ncfg_fuzznet_route_for`, so that
 * a request made here reads nothing another thread writes. Without it each
 * request looks the way up as it goes. Nothing for a client on a socket.
 */
void ncfg_client_set_route(ncfg_client_t *client, const char *socket, int via_root);

/*
 * With `hold` 1, the next status this client reads answers every status-read
 * call after it -- links, inventory, link sets, devices and the rest -- and the
 * next `show` every read of the document, until it is called again; a request that writes (`ncfg_fuzznet_request_writes`)
 * ends the hold's status, and the next read reads again. For a run of reads
 * that make one view: across the estate each status is a call of the host
 * per page. With 0 it holds nothing. Either way what was held is let go, and
 * the count of status reads it answered is returned.
 */
unsigned ncfg_client_hold_status(ncfg_client_t *client, int hold);

/*
 * Open a connection. `socket_path` may be NULL for the default.
 *
 * Returns NULL and fills `err` with a sentence naming what could not be
 * reached. "Connection refused" alone sends the reader looking for a network
 * problem, so the message says which path and that the daemon has to be
 * running.
 */
ncfg_client_t *ncfg_client_open(const char *socket_path, char *err, size_t err_size);
void ncfg_client_close(ncfg_client_t *client);

/* The path this client is connected to, for a UI that has to say which machine
 * it is about to change. */
const char *ncfg_client_socket_path(const ncfg_client_t *client);

/*
 * A client of another node of the estate, `host` its key in hex (10.698):
 * every request asked through this user's host as `rrpc ask at HOST`,
 * answered as that node's socket would answer it, judged by its `remote`
 * block. Nothing is connected until a request, so this fails only on a key
 * that is not one. **Its socket path is ""**, and a caller reopening a
 * broken client must reopen it with this, never with that path, which would
 * name this machine's daemon. `monitor` is a stream and is not carried.
 */
ncfg_client_t *ncfg_client_open_at(const char *host, char *err, size_t err_size);

/* The node a client asks, or NULL for one on a socket. */
const char *ncfg_client_node(const ncfg_client_t *client);

/*
 * Whether the connection is dead, as opposed to the daemon having said no.
 *
 * **A long-running client cannot tell those apart from an error string, and
 * the difference is the whole of whether to reconnect.** netcfgd is restarted
 * by every package upgrade, which closes every socket it had; a tray or a
 * window that keeps asking on the old one gets an error for ever, and reads to
 * its operator as the program having broken. The TDE tray did exactly this --
 * its `is_open()` tested a pointer -- so an upgrade left it stuck reporting no
 * daemon until somebody restarted it by hand.
 *
 * Set only where the *transport* failed: a send that could not be written, a
 * read that failed or returned end of file, or a line so long that the stream
 * can no longer be framed. A refusal from netcfgd, or an answer this cannot
 * parse, leaves the connection usable and this false -- reconnecting on a
 * refusal would mean a new socket every time somebody is told they may not do
 * something.
 *
 * Once true it stays true: the fix is `ncfg_client_close` and a fresh
 * `ncfg_client_open`, not another request.
 */
int ncfg_client_broken(const ncfg_client_t *client);

/*
 * One request, one response.
 *
 * `request` is a complete JSON object without its newline -- `{"request":
 * "status"}`. The reply is a parsed document the caller owns and frees with
 * ncfg_json_free.
 *
 * A response of `{"response":"error",...}` is returned as a document rather
 * than as a failure: it is the daemon answering, which is different from not
 * reaching it, and only the caller knows whether a refusal is fatal. Failure
 * here means the connection or the framing, and nothing else.
 */
ncfg_json_doc_t *ncfg_client_request(ncfg_client_t *client, const char *request,
                     char *err, size_t err_size);

/*
 * The three requests every client makes, spelled out so that no caller writes
 * the JSON by hand. There will be more; these are the ones the first screens
 * need, and each is one line of text so the cost of adding another is nil.
 */
ncfg_json_doc_t *ncfg_client_hello(ncfg_client_t *client, char *err, size_t err_size);
ncfg_json_doc_t *ncfg_client_status(ncfg_client_t *client, char *err, size_t err_size);
ncfg_json_doc_t *ncfg_client_plan(ncfg_client_t *client, char *err, size_t err_size);

/*
 * `{"response":"error","message":"..."}` -> the message, or NULL.
 *
 * Here rather than in each caller because "did the daemon refuse, and what did
 * it say" is asked of every response, and the shape of a refusal is the
 * protocol's business rather than a screen's.
 */
const char *ncfg_client_error_message(const ncfg_json_doc_t *doc, size_t *length_out);

/* ------------------------------------------------------------------ models
 *
 * The shapes a screen draws, in C.
 *
 * gui/project.md sec 3 puts "the models behind interfaces/wifi/plan" below the
 * seam, and the first commit put the link conversion above it by mistake --
 * corrected here rather than left as a precedent, because three more screens
 * would have made it the pattern.
 *
 * Each is a flat array the caller frees with one call. Strings are owned by the
 * result and NUL-terminated: a widget wants a C string, and counted strings
 * were the reader's business rather than a screen's.
 */

/*
 * One route: where to, through what, at what rank.
 *
 * **Two callers and one shape.** An `interface` block's routes are what a form
 * can carry -- anything else a route states is named through `unmodelled`
 * rather than approximated -- and a link's observed routes are what the kernel
 * has. The three fields mean the same thing in both; what differs is where
 * they came from, which is a property of the thing that holds the list rather
 * than of a route.
 */
typedef struct {
	char *destination; /* `default` or a prefix */
	char *via;         /* "" for a route with no gateway */
	/* -1 where none is stated: 0 is a legal metric and the strongest one, so
	 * an absent metric must not arrive as 0. */
	int   metric;
	/* The rest a configured route can say (10.615): a preferred source
	 * address ("" for none), a table (-1 for the main one) and `onlink`. An
	 * observed route leaves them at "", -1 and 0. */
	char     *src;
	long long table;
	int       onlink;
} ncfg_route_t;

/* One interface, as `status` reports it. */
typedef struct {
	char *name;
	char *kind;      /* the kernel's link kind; "" for a real NIC */
	char *mac;
	/* The card behind it (10.1035), NULL on a virtual link or from a daemon
	 * that does not say: who made it, what it is, the kernel's driver. */
	char *vendor;
	char *model;
	char *driver;
	/* What is using it now (10.1041): `nfs server for 10.1.0.5; nfs mount
	 * from 10.1.0.1`, "" for nothing. netcfgd will not disrupt a link in use
	 * unless an apply names it with `--allow-disruption`. */
	char *in_use;
	char *addresses; /* comma-separated, already ordered by the daemon */
	int   mtu;
	int   up;
	int   carrier;   /* up and carrier are separate answers: no cable is not
	          * the same state as not configured */
	/* What the driver negotiated, where it says (project.md 10.922): Mb/s,
	 * 0 where unknown -- no carrier, or a virtual link -- and "full",
	 * "half" or "". */
	int   speed;
	char *duplex;
	/*
	 * Whether a default route leaves through this link, in the main table.
	 *
	 * **Three separate answers, and a screen that conflates them lies.** A
	 * link can be up with no carrier, carry traffic with no address, and hold
	 * an address with nothing to route through -- so "connected" is not any
	 * one of `up`, `carrier` or a non-empty `addresses`. The tray showed a
	 * radio as connected on association alone, which is the earliest of the
	 * four and the least informative: it is true of a machine that never got
	 * a lease.
	 *
	 * Table 254 (`main`) only. A default route in another table belongs to a
	 * policy rule and says nothing about where this machine's ordinary
	 * traffic goes.
	 *
	 * Still not a promise that anything answers -- that needs a packet, and
	 * decision 0061 declined to have netcfgd choose a host to send one to.
	 * It is the last thing observable without asking the network, which
	 * makes it the honest ceiling for an icon.
	 */
	/*
	 * **The routes on this link in the main table**, in the observation's
	 * order, with `metric` -1 where the kernel reports none.
	 *
	 * The observation has carried these all along and this library walked
	 * them only to set the two fields below -- so a client could be told that
	 * a default route exists and nothing about any other route, which is what
	 * `IP4Config.RouteData` had to answer with an empty list. Table 254 only,
	 * for the reason `default_route` gives: a route in another table belongs
	 * to a policy nobody asked this question about.
	 */
	ncfg_route_t *routes;
	size_t        route_count;
	int   default_route;
	/* Whether what is sent over it is likely paid for by the amount, as its lease shows
	 * (10.1185): an Android phone says so, an iPhone is known by its network. */
	int   seems_metered;
	/*
	 * The next hop of that default route, or NULL where there is none.
	 *
	 * **The boolean beside it answers "is this the way out" and this answers
	 * "out through what", which is a question an operator asks of a link
	 * directly.** Today the answer requires joining the per-link view against
	 * the routes table by hand, and the value is already on the wire -- the
	 * observation carries the routes this is read from, and
	 * `link_has_default_route` has been walking them to set the flag since the
	 * flag existed. So this exposes what the client already receives rather
	 * than asking the daemon for anything new: no protocol change, no extra
	 * round trip.
	 *
	 * That is the local justification 0271 asks for before an adapter's want
	 * reaches the core, written down rather than assumed: the `netcfgd-nm`
	 * shim needs it to fill NM's `Gateway`, and it is independently the answer
	 * to "which gateway does this interface use" -- which `ncfg status` makes a
	 * reader cross-reference two sections for. Settled by the copyright holder
	 * 2026-10-19; doc/journal.md 10.491 priced the alternatives.
	 *
	 * NULL and not `0.0.0.0`: a link with no default route has no next hop, and
	 * a zero would be a claim where NULL is the absence of one.
	 */
	char *default_via;
	/*
	 * Whether this link is a radio, so that a client can offer the wireless
	 * screens for it.
	 *
	 * Here rather than in a screen because it is not a visual question, and
	 * because the rule is a *heuristic* that should exist once: the kernel's
	 * link kind is `wlan` where it says anything at all, and otherwise the
	 * name is the only clue. `ncfg tui` asks it the same way, which is one
	 * rule in two languages until the protocol is specified -- the exact drift
	 * decision 0116 names and does not yet fix.
	 *
	 * The name half is a convention rather than a fact, in the same way `eth0`
	 * is, so it is the fallback and never the first test.
	 */
	int   wireless;
	/* The one radio of several that a screen with room for one shows, by `ncfg_radio_main`. */
	int   main_radio;
	/*
	 * What kind of thing this link is, as the daemon decided it: "ethernet",
	 * "wifi", "loopback", "bridge", "bond", "vlan", "wireguard", "tunnel",
	 * "virtual", "modem", or "other". "" from a daemon older than this client.
	 *
	 * **A filter cannot be built from `kind`.** The kernel reports an empty
	 * kind for every real card, so wired, wireless and loopback are one value
	 * there -- and `wireless` above answers only half of it. The rule also
	 * needs the *document*, since nothing on a link says modem. So the daemon
	 * decides and this carries the answer, rather than three front ends each
	 * writing the rule and the wrong one silently dropping rows from a
	 * filtered list.
	 */
	char *category;
	/*
	 * The configured network this radio is associated to, "" where there is
	 * none.
	 *
	 * The document's id rather than the SSID, because that is what names the
	 * network everywhere else a client shows one -- and because resolving an
	 * SSID to a network is netcfgd's job, not a screen's: a network identified
	 * by BSSID rather than by name has no SSID that could answer.
	 *
	 * Empty for a wired link, for a radio that is not associated, and for one
	 * joined to something the document does not describe. The last is a real
	 * state rather than an error, since an operator may associate by hand.
	 *
	 * Worth showing beside a link because it is what decides that link's route
	 * metric: a network's `metric` replaces its interface's `preference` while
	 * that network is the one in use (0153), so "which network" and "how this
	 * link ranks" are the same question.
	 */
	char *network;
	/*
	 * The link this one is enslaved to -- a bridge or a bond -- and the link it
	 * was created on top of. "" where there is none.
	 *
	 * **Two fields and not one, because they are read in opposite
	 * directions.** `master` is what a bridge's port says about its bridge, so
	 * a bridge's list of ports is this field read backwards across every link;
	 * `parent` is what a vlan or a tunnel says about the interface it rides on.
	 * A client that conflated them would list a vlan among its parent's bridge
	 * ports.
	 *
	 * The daemon observes both and has put them on the wire since it sent a
	 * link list at all -- the planner needs `master` to decide an enslavement
	 * (0057) and `parent` to create a vlan (0060). This carries them for the
	 * same reason `category` is carried: so one reader does not have to parse
	 * the daemon's reply a second time to reach a field the first reader
	 * dropped.
	 */
	char *master;
	char *parent;
	/*
	 * A vlan's tag, or 0 for a link that is not one.
	 *
	 * 0 is not a valid vlan id, so it is unambiguous as "none" -- which is the
	 * honest answer for a link the kernel reported without one, and better than
	 * a number somebody guessed.
	 */
	int   vlan_id;
	/*
	 * A wireguard interface's own public key, base64 as the kernel renders it,
	 * and the port it listens on. "" and 0 for every other kind.
	 *
	 * The PUBLIC key, which is published by design: it is what a peer needs and
	 * is derived from the private one. The private key never crosses this
	 * socket -- `private_key_loaded` is the only thing said about it, and it is
	 * a boolean.
	 */
	char *public_key;
	int   listen_port;
	/*
	 * The prefixes an upstream delegated over this link, comma-joined in the
	 * order the lease listed them; "" where none. What a router's operator
	 * asks first -- "which prefix did the ISP give me" -- and the daemon
	 * observed it long before any client read it (doc/journal.md 10.660).
	 */
	char *delegated;
	/* A tunnel turned on that stays down where this machine is (10.1186): "place",
	 * "sign_in" or "no_way_out", and at which network or interface. NULL otherwise. */
	char *held_off;
	char *held_off_at;
	/* A radio that is switched off (0062): `NCFG_RADIO_OFF_SOFT`, as flight mode
	 * does and `ncfg_client_wifi_switch` undoes, `NCFG_RADIO_OFF_HARD`, by a switch
	 * on the machine, both, or 0. */
	int   radio_off;
} ncfg_link_t;

#define NCFG_RADIO_OFF_SOFT 1
#define NCFG_RADIO_OFF_HARD 2

typedef struct {
	ncfg_link_t *items;
	size_t       count;
} ncfg_links_t;

/*
 * One row of the link list: what netcfgd knows about one link.
 *
 * **A union of two sets that do not coincide**, which is why this is not the
 * same list as `ncfg_links_t`. That one is the kernel's table; this adds the
 * links the document names and the kernel does not have -- a saved wifi
 * network, an interface whose card is not plugged in.
 */
typedef struct {
	char *name;     /* an interface's name, or a `network` block's id */
	char *category; /* as ncfg_link_t::category */
	/*
	 * "present", "absent", or "unknown".
	 *
	 * **Three values, and the third is the point.** A hidden network cannot be
	 * found by looking: a hidden access point beacons with an empty name, so a
	 * scan sees its address and not its name, and on a channel where probing
	 * is forbidden nothing can resolve it. The only evidence is an attempt to
	 * associate.
	 *
	 * So "unknown" must never be drawn as absent. A hidden network shown as
	 * not present looks permanently gone, and the operator's correct response
	 * -- try it -- is the one thing that display argues against.
	 */
	char *presence;
	int   configured; /* whether the document names it */
	/*
	 * "interface" or "network": which of the document's two link-shaped
	 * blocks this row is.
	 *
	 * **A caller has to know, because acting on them differs.** Configuring an
	 * interface and configuring a wifi network are different dialogs against
	 * different blocks, and a list that mixed them without saying which sent
	 * one to the other.
	 */
	char *subject;
	/*
	 * The interface carrying this link right now, or "".
	 *
	 * Only a wifi network has one, and it is the radio it is associated with.
	 * A network is not hardware -- it runs on whichever radio joined it -- and
	 * a radio carrying a configured network has no row of its own, because
	 * the network's row is that connection.
	 */
	char *carrier;
	/*
	 * The linksets this link is a member of, joined with ", ", or "".
	 *
	 * **Joined here rather than handed over as a list**, for the reason the
	 * addresses on a link are: a caller that has to assemble it is a caller
	 * that can assemble it differently from the next one. Usually empty and
	 * usually one name; two happens where a link is in the uplink set and in
	 * an out-of-band set as well.
	 *
	 * What it is for is that a member is not an independent link while its set
	 * is choosing: a list of links that does not say which of them something
	 * else is already deciding about invites configuring one of them by hand.
	 */
	char *sets;
	/*
	 * The bridge or bond the document makes this link a port of, or "".
	 *
	 * A port has no `interface` block -- it carries no address -- so
	 * `configured` is false for it, and that flag means "has a block" to the
	 * callers that build on it. Without this a list said "not configured" of
	 * the ports netcfgd had just joined to a bridge and raised (10.943).
	 */
	char *master;
} ncfg_inventory_item_t;

typedef struct {
	ncfg_inventory_item_t *items;
	size_t                 count;
} ncfg_inventory_t;

/*
 * Where one member of a linkset stands.
 *
 * `interface` is what carries it -- itself for an interface, the radio for a
 * wifi network, the inner winner for a nested set -- and is "" when nothing
 * does. `ineligible` is "" for a member that could be used and otherwise the
 * daemon's own word for why it cannot: "no carrier", "unjoined", "probe
 * failed", "absent", "empty", "cycle".
 *
 * **The reasons are the point.** Which member is in use is visible from the
 * routing table; why the other three are not is visible nowhere else, and it
 * is the whole of what somebody asking "why am I on the modem" wants.
 */
typedef struct {
	char *name;
	char *interface;
	char *ineligible;
	/* Lower wins. Negative where the document ranks this member against
	 * nothing -- 0 is a legal metric and the strongest one, so an absent
	 * metric must not arrive as 0. The same spelling `ncfg_saved_network_t`
	 * uses, and for the same reason. */
	int metric;
} ncfg_linkset_member_t;

/*
 * One linkset: a named group of links with one of them in use.
 *
 * `active` is the member carrying traffic and `interface` the link it is
 * running on; both are "" for a set with nothing usable in it. The members are
 * in the order the document lists them, which is their ranking where metrics
 * cannot tell two apart.
 */
typedef struct {
	char                  *name;
	char                  *active;
	char                  *interface;
	ncfg_linkset_member_t *members;
	size_t                 count;
} ncfg_linkset_t;

typedef struct {
	ncfg_linkset_t *items;
	size_t          count;
} ncfg_linksets_t;

/*
 * How far this machine has got towards carrying traffic.
 *
 * **One answer, from the daemon.** Four clients used to work this out for
 * themselves -- this library's two callers, the NetworkManager shim and
 * nothing at all in the text interface -- and no two agreed. 0146 settled what
 * the rungs mean; what it did not settle was where they are computed, so each
 * client transcribed the rule and the transcriptions drifted. 0243 puts it in
 * the daemon and leaves clients to render it.
 *
 * Ordered: each rung implies the ones below it, so `>= ncfg_rung_routed` is the
 * plain yes-or-no and `connected` below is exactly that test, spelled once.
 */
typedef enum {
	ncfg_rung_offline = 0, /* nothing that counts holds an address */
	ncfg_rung_local,       /* addressed, and nothing to route through */
	ncfg_rung_routed,      /* a default route exists */
	ncfg_rung_online,      /* a probe confirmed traffic actually arrives */
} ncfg_rung_t;

/*
 * The whole answer: how far, and through what.
 *
 * `interface` and `label` are "" where the machine got nowhere -- there is no
 * main link when nothing is carrying anything. `label` is the `network`
 * block's id for an associated radio and the interface's own name otherwise,
 * which is the string to put in a tray tooltip.
 */
typedef struct {
	ncfg_rung_t rung;
	int         connected; /* rung >= ncfg_rung_routed */
	char       *interface;
	char       *label;
	int         wireless;
	/* A captive portal is in the way (10.1029): the interface it answered on
	 * and the URL the operator named to check by, which brings up its sign-in.
	 * "" for both where none stands. */
	char       *portal_interface;
	char       *portal_url;
	/* The first thing that keeps the machine from the internet (10.1152): the
	 * step it breaks at ("radio", "router", "portal" and so on, "none" where
	 * nothing is seen broken), and what it is and what to do about it, in the
	 * daemon's own plain words. "" for all three from a daemon that does not
	 * say. */
	char       *step;
	char       *what;
	char       *advice;
} ncfg_connectivity_t;

/*
 * One action in a plan.
 *
 * The reason is the half that matters. netcfgd's whole product claim is that
 * it is not a black box (project.md constraint 7), and an action without its
 * reason is exactly the black box -- so `field`, `desired` and `observed` are
 * carried through to the screen rather than summarised into a verb.
 */
typedef struct {
	long long id;
	char     *op;        /* "addr.add", "link.up", ... */
	char     *interface; /* "" where the op names none */
	char     *field;
	char     *desired;
	char     *observed;
	int       reversible; /* an action with no inverse is one a confirm
	               * window cannot undo, and the plan says so loudly */
} ncfg_action_t;

/*
 * A warning, a refusal or a stranded credential: three lists that all read as
 * "something the operator has to know", differing in how hard they stop the
 * apply.
 *
 * The two remedies are two, and not one, on purpose. `remedy` is the change
 * that makes the situation not arise -- `on_unmanage = "clear"` for a key
 * netcfgd is about to walk away from -- and `consent` is the flag that
 * proceeds anyway. `ncfg` prints them in that order deliberately, so that the
 * flag does not read as the fix, and flattening them into one field loses
 * whichever the client did not pick. The first draft of this struct did, and
 * kept the flag.
 *
 * The reason is here for the same argument that put it on an action: constraint
 * 7 says netcfgd is not a black box, and a refusal that cannot say what the
 * action would have been is the black box in the one place an operator is
 * already being told no. Empty where the note has no reason, which is every
 * warning and every stranded credential.
 */
typedef struct {
	char *message;
	char *interface;
	char *detail;  /* the guard's words or the credential's; empty for a
	        * plain warning */
	char *remedy;  /* the change that makes it not happen; empty where there
	        * is none, which is every refusal */
	char *consent; /* what to pass to proceed anyway; empty where nothing
	        * will */
	char *field;
	char *desired;
	char *observed;
} ncfg_note_t;

typedef struct {
	ncfg_action_t *actions;
	size_t         action_count;
	ncfg_note_t   *warnings;
	size_t         warning_count;
	ncfg_note_t   *refusals;
	size_t         refusal_count;
	ncfg_note_t   *stranded;
	size_t         stranded_count;
} ncfg_plan_t;

/* One line of what an apply did. `outcome` is the daemon's own word -- "done",
 * "failed", "skipped" -- because a client that renamed them would make two
 * vocabularies for one thing. */
typedef struct {
	long long id;
	char     *op;
	char     *interface;
	char     *outcome;
	char     *detail;
} ncfg_record_t;

typedef struct {
	ncfg_record_t *items;
	size_t         count;
} ncfg_journal_t;

/*
 * One event from a monitor stream.
 *
 * `kind` is the daemon's own: observed, reloaded, drift, confirm_armed,
 * confirm_resolved. The witness pins these payloads on their own as well as
 * wrapped in `{"response":"event",...}`, which is how the reader's test found
 * that a stream carries a third kind of line.
 *
 * `summary` is what to put on a line in a pane. `raw` is the whole event as it
 * arrived, for a pane that wants to show everything -- kept because an event
 * netcfgd grows a field for should not become invisible to a client built
 * before it.
 */
typedef struct {
	char *kind;
	char *interface;
	char *summary;
	char *raw;
} ncfg_event_t;

/*
 * What this connection may do, asked once.
 *
 * Three answers, as the daemon gives them. They nest since 0327 -- a daemon
 * reports `view` and `laptop` to whoever holds `root` -- but a client reads
 * each as reported rather than filling in the ones below, so an older daemon
 * that did not nest is read for what it said.
 *
 * Why a screen needs this at all: without it the only way to learn what an
 * operator may do is to try it and read the refusal, so a window offers an
 * apply button and the first thing that happens when it is pressed is a no.
 * gui/project.md sec 4 asks for the opposite.
 */
typedef struct {
	int view;
	int laptop;
	int root;
} ncfg_tiers_t;

/*
 * Ask the daemon what this connection holds.
 *
 * Returns 1 on success. On failure `out` is left with nothing granted, which is
 * the safe direction: a client that could not ask should offer less rather than
 * more.
 */
int ncfg_client_tiers(ncfg_client_t *client, ncfg_tiers_t *out, char *err, size_t err_size);

/*
 * The machine's own commit-confirm window, in seconds, or 0 if it names none.
 *
 * `global { confirm = N }` in the configuration. A client that hardcoded a
 * default would disagree with `ncfg apply` on the same machine about how long
 * an operator has to confirm -- two clients, two answers, one question, which
 * is the shape this project keeps having to undo.
 *
 * Read out of the compiled document, which is the only place it is. That is a
 * large answer for one number and it is asked once, when a dialog opens.
 *
 * Returns 1 on success, including when the machine names none.
 */
int ncfg_client_confirm_default(ncfg_client_t *client, unsigned *out, char *err, size_t err_size);

/*
 * One access point a scan found.
 *
 * THREE NAMES, AND THEY ARE THREE
 *   `ssid` is hex and is the canonical one: an SSID is 32 arbitrary octets
 *   (project.md sec 2.1), so it is the only field always present and the only
 *   one two networks cannot collide in after rendering.
 *
 *   `name` is that SSID as text, and `named` says whether the daemon sent it at
 *   all. The daemon omits it rather than mangling it, "so a client can tell
 *   'not text' from 'empty'" -- and an empty name is a real thing, because that
 *   is what a hidden network broadcasts. Collapsing the two would make a hidden
 *   network and a network named in Shift-JIS the same row.
 *
 *   `configured` is the id of the `network` block describing it, and empty when
 *   the configuration has none. It is what decides whether this entry can be
 *   joined at all: decision 0013 puts joining a *known* network in the `wifi`
 *   tier, and writing config for an unknown one in `root`. The proto's own note
 *   on this field asks the client to show the difference, because the
 *   alternative is the operator discovering it by being refused.
 */
typedef struct {
	char *bssid;
	char *ssid;       /* hex; always present */
	char *name;       /* the SSID as text, "" when it is not text */
	char *configured; /* network id, "" when the configuration has none */
	/*
	 * The three cases resolved into the one string a screen shows:
	 * the text where there is text, `(hidden)` for a name that arrived
	 * empty, and `hex:<ssid>` where none arrived at all.
	 *
	 * Here and not in a widget because it is vocabulary rather than
	 * layout, and every client has to say the same words -- the GUI said
	 * one thing, `ncfg wifi scan` another and the TUI a third until this
	 * moved down. netcfgd-cli's access_point_name() is the same three
	 * cases in Rust, and `make conformance` diffs the two.
	 */
	char *display;
	int   named;      /* whether a text name was sent at all */
	int   frequency;  /* MHz */
	int   signal;     /* dBm, closer to zero is stronger */
	int   secured;    /* joining it needs a credential */
	int   enterprise; /* that credential is 802.1X, not a passphrase */
	int   owe;        /* encrypted with no credential: not the same as open */
} ncfg_access_point_t;

typedef struct {
	char                *interface;
	ncfg_access_point_t *items;
	size_t               count; /* strongest first, as the daemon ordered them */
	/*
	 * Why these results are the previous scan's, or empty when they are fresh.
	 *
	 * **"Nothing is in range" and "netcfgd could not scan" are different
	 * answers**, and a client that shows the second as the first is the
	 * complaint this exists to answer. The daemon attaches to the supplicant's
	 * events before asking for a scan and waits for the completion event; where
	 * that did not arrive -- the radio was busy, the interface went down, the
	 * scan outlasted its patience -- it says so here rather than handing back
	 * last time's list as though it were this time's.
	 *
	 * Empty, never NULL: `member_text` returns an empty string for an absent
	 * member, so a caller tests the first byte rather than the pointer.
	 */
	char                *stale;
} ncfg_scan_t;

/*
 * What a radio is currently doing.
 *
 * `state` is the supplicant's own word -- `COMPLETED`, `SCANNING`, `INACTIVE`
 * -- and is not translated here, for the reason every other daemon word in this
 * header is kept: a client that invented a vocabulary would give an operator two
 * names for one condition, and the supplicant's is the one that matches every
 * other tool on the machine.
 *
 * `network` empty while associated is worth showing rather than hiding. After
 * decision 0015 the supplicant holds no state of its own, so a radio on a
 * network the document did not put there is a discrepancy, not a gap.
 */
typedef struct {
	char *interface;
	char *state;
	char *ssid; /* hex, "" when not associated */
	char *name; /* as text, "" when not associated or not text */
	char *bssid;
	char *network; /* the `network` block it came from */
	/*
	 * "" unless the radio is switched off by rfkill, and then the daemon's
	 * sentence saying where and what clears it. Read because a radio that is
	 * off looks exactly like one in range of nothing, and the key that did it
	 * is one press away on any laptop.
	 */
	char *blocked;
	/*
	 * "" unless netcfgd's own station holds the radio, and then its sentence for
	 * what it is doing -- a passphrase refused, none of its networks heard --
	 * which no state name says.
	 */
	char *own_station;
	/*
	 * The networks the supplicant has and is not trying -- what `state`
	 * cannot say, since an interface with nothing reads `SCANNING` whether it
	 * is looking hopefully or has given up on everything (0192). `flags` is
	 * the supplicant's own: `[TEMP-DISABLED]` is it giving up after repeated
	 * failures, which is wrong credentials or settings rather than distance;
	 * `[DISABLED]` is a network turned off. NULL and 0 when there are none.
	 */
	struct ncfg_not_trying *not_trying;
	size_t                  not_trying_count;
} ncfg_wifi_status_t;

typedef struct ncfg_not_trying {
	char *ssid;  /* hex */
	char *name;  /* as text, "" when not text */
	char *flags; /* e.g. "[TEMP-DISABLED]" */
} ncfg_not_trying_t;

/*
 * The one string a screen shows for an access point's name, as a function.
 *
 * `ncfg_access_point_t` already carries the answer, and this is the same rule
 * reachable without a scan -- which is what lets the conformance dump ask for
 * the two cases the witness does not contain. Returns a string the caller
 * frees, or NULL if it could not be allocated.
 */
char *ncfg_access_point_display(int named, const char *name, const char *ssid);

/*
 * What a tray offers under "connect to": the saved networks a scan heard.
 *
 * **One rule for every tray**, here for the reason the display rule is: the Qt
 * tray and the TDE one both offer this list, and a rule written in each is
 * how this project's clients came to spell one access point three ways.
 *
 * - Only access points a network names. The join is by that id -- it is what
 *   `ncfg_client_wifi_connect` takes and what keeps it in the `laptop` tier --
 *   so an access point with none has nothing to send.
 * - One entry per network, at the strongest signal any of its access points
 *   was heard at: the supplicant picks the BSS, and two identical names offer
 *   a choice with nothing to choose by.
 * - Labelled with the SSID as text, or with the id where the access point sent
 *   no text name; and where two networks share a label, each carries its id
 *   as well -- a passphrase and an enterprise block for one SSID, say.
 * - `current` on the one whose id is `current`, which may be NULL or "".
 * - Strongest first.
 *
 * Returns 1, or 0 with `out` empty if memory ran out. Free with
 * ncfg_join_choices_free().
 */
typedef struct {
	char *network; /* the id ncfg_client_wifi_connect() takes */
	char *label;
	int   signal;  /* dBm */
	int   current;
} ncfg_join_choice_t;

typedef struct {
	ncfg_join_choice_t *items;
	size_t              count;
} ncfg_join_choices_t;

int ncfg_join_choices(const ncfg_access_point_t *points, size_t count, const char *current,
                      ncfg_join_choices_t *out);
void ncfg_join_choices_free(ncfg_join_choices_t *choices);

/*
 * What a tray offers under "connect to" below the saved ones: the networks a
 * scan heard that the configuration does not name yet.
 *
 * Choosing one adds it -- `wifi_add`, the `laptop` tier since 0124, through the
 * add dialog -- and then joins it. Same reason as ncfg_join_choices() for
 * being here rather than in a tray.
 *
 * - Only SSIDs no access point in the scan is configured for. An SSID some
 *   network already names is offered above, by that network's id; offering
 *   it here too would add a second block for one network.
 * - Only an SSID that arrived as text, since an operator cannot recognise a
 *   hidden or non-text one from a menu.
 * - One entry per SSID, at the strongest signal heard, carrying that access
 *   point's `secured`, `enterprise` and `owe`: they decide what the dialog
 *   asks, and an OWE network is not an open one (0227).
 * - Strongest first, ties by name.
 *
 * Returns 1, or 0 with `out` empty if memory ran out. Free with
 * ncfg_new_choices_free().
 */
typedef struct {
	char *ssid;  /* hex, what ncfg_client_wifi_add() takes */
	char *label; /* the SSID as text */
	int   signal;
	int   secured;
	int   enterprise;
	int   owe;
} ncfg_new_choice_t;

typedef struct {
	ncfg_new_choice_t *items;
	size_t             count;
} ncfg_new_choices_t;

int ncfg_new_choices(const ncfg_access_point_t *points, size_t count, ncfg_new_choices_t *out);
void ncfg_new_choices_free(ncfg_new_choices_t *choices);

/*
 * What a tray says, unasked, when connectivity moved from one answer to the
 * next; NULL when nothing worth a notice changed. Here for the reason the two
 * rules above are: both trays say it.
 *
 * - **Reaching a default route**, or moving to another network while there:
 *   "Connected to <label>."
 * - **Losing the route but keeping the network**, the state that looks fine
 *   from every angle but a page that will not load.
 * - **Losing the network**: "Disconnected from <label>.", naming the one
 *   before.
 *
 * Not the climb through `local` on the way up, which every join passes
 * through for the second a lease takes; and not `routed` against `online`,
 * which differ only in whether a probe has looked. Labels may be NULL.
 * Returns a string the caller frees.
 */
char *ncfg_connectivity_notice(ncfg_rung_t before, const char *before_label, ncfg_rung_t after,
                               const char *after_label);

/*
 * A signal in dBm as the 0-100 strength a person reads, on NetworkManager's
 * curve (`nm_wifi_utils_level_to_quality`): -40 dBm or better is 100, -100 or
 * worse is 0, linear between and truncated -- so -53 is 79, the figure a real
 * NM gave for it (doc/journal.md 10.775). That curve rather than the
 * `2 * (dBm + 100)` everybody writes, because every applet's bars are
 * calibrated against NM's numbers and a laptop's owner has met those. Here
 * for the reason the rules above are: both trays show it.
 */
int ncfg_signal_percent(int dbm);

void ncfg_links_free(ncfg_links_t *links);
void ncfg_inventory_free(ncfg_inventory_t *inventory);
void ncfg_linksets_free(ncfg_linksets_t *linksets);
void ncfg_connectivity_free(ncfg_connectivity_t *connectivity);
void ncfg_client_plan_free(ncfg_plan_t *plan);
void ncfg_client_journal_free(ncfg_journal_t *journal);
void ncfg_event_free(ncfg_event_t *event);
void ncfg_scan_free(ncfg_scan_t *scan);
void ncfg_wifi_status_free(ncfg_wifi_status_t *status);

/*
 * The three requests the models above are for.
 *
 * Each returns 1 on success. On a refusal from the daemon they return 0 with
 * `err` holding the daemon's own message -- a refusal names the tier that would
 * have been needed (0013), and replacing it with a message of this library's
 * own would throw away the sentence that says what to do about it.
 */
int ncfg_client_links(ncfg_client_t *client, ncfg_links_t *out, char *err, size_t err_size);
/*
 * Every link this machine has or has been told about.
 *
 * Empty from a daemon older than this client, which a caller renders by
 * falling back to `ncfg_client_links` rather than showing nothing.
 */
/*
 * What each linkset chose, and what it chose it from.
 *
 * Empty where the configuration declares no set, and from a daemon older than
 * this client -- which are the same answer to a caller: there is no group to
 * draw.
 */
int ncfg_client_linksets(ncfg_client_t *client, ncfg_linksets_t *out, char *err,
                         size_t err_size);
int ncfg_client_inventory(ncfg_client_t *client, ncfg_inventory_t *out, char *err,
                          size_t err_size);
/*
 * Ask the daemon how far this machine has got, and through what.
 *
 * Fails with a message when the daemon reports nothing -- which means a netcfgd
 * older than the client asking. Said rather than guessed: a client that
 * silently fell back to working it out itself would be the four divergent
 * copies 0243 removed, with one of them hidden.
 */
int ncfg_client_connectivity(ncfg_client_t *client, ncfg_connectivity_t *out, char *err,
                             size_t err_size);
int ncfg_client_plan_of(ncfg_client_t *client, ncfg_plan_t *out, char *err, size_t err_size);

/*
 * The 802.1X half of a network, for an enterprise one.
 *
 * WHY THE CERTIFICATES ARE NAMES
 *   Each of these is the **name of a secret the daemon already holds** and
 *   never a path. A path is an instruction to open a file as root, so
 *   configuration containing one is privileged and a client that is not root
 *   cannot send it. A name refers to content somebody already gave the daemon,
 *   so it grants nothing new.
 *
 *   Putting it there is ncfg_client_secret_put(), or `ncfg secret set NAME <
 *   file` at a terminal. Note the tier: storing a secret is `root` and adding
 *   a network is `laptop`, so a client may well be able to do the second and not
 *   the first. Ask ncfg_client_tiers() before offering it.
 *
 *   There is no field here a path could be written in. That is the difference
 *   between a rule and a property: nothing has to remember to check.
 *
 *   This is why the header used to say there was no enterprise arm at all --
 *   "because those carry certificate paths". They no longer do.
 *
 * WHY THERE IS NO private_key
 *   It is the field a reader looks for first. For `tls` the private key *is*
 *   the credential: it travels in ncfg_network_t's `passphrase`, is stored
 *   under the network's own id, and the config file gets
 *   `private_key = "@secret:<id>"` from that. A second field naming a
 *   different stored secret would be a second answer to one question.
 */
typedef struct {
	const char *method;   /* "peap", "ttls", "tls" or "pwd"; required */
	const char *identity; /* who you are to the authentication server */
	const char *anonymous_identity; /* who you are outside the tunnel; NULL to omit */
	const char *phase2;             /* the inner method, such as "mschapv2" */
	const char *ca_cert;            /* name of a stored certificate; NULL to omit */
	const char *client_cert;        /* name of a stored certificate; NULL to omit */
	const char *domain_suffix_match; /* the server's names, `;` between them; NULL to omit */
	const char *ca_certificate;      /* the CA itself as PEM, in place of `ca_cert`; or NULL */
} ncfg_eap_t;

/*
 * A network to add to the configuration.
 *
 * Typed fields and nothing else, which is decision 0117's whole point: a
 * config file may name a hook, and a hook runs as root, so a request able to
 * carry config *text* would be remote code execution. There is no field here
 * that could name a hook or a path.
 *
 * `ssid` is lowercase hex and required -- an SSID is 0..32 arbitrary octets, so
 * hex is the only form that always works. Everything else may be NULL or
 * negative to leave it out, and the daemon applies netcfgd's own defaults
 * rather than this library inventing them.
 */
typedef struct {
	const char *ssid;       /* lowercase hex; required */
	const char *id;         /* NULL derives one from the ssid, where it is text */
	const char *passphrase; /* NULL for an open network */
	const char *proto;      /* NULL, "wpa2" or "wpa3" */
	int         hidden;
	/*
	 * How much this network is preferred: lower wins, negative to leave it
	 * out.
	 *
	 * One number for both senses of the word. It is a route metric, directly
	 * comparable with an interface's `preference`, and netcfgd derives the
	 * backend's own join order from it -- so a client asks for this and never
	 * for a `priority` running the other way (0154).
	 */
	int         metric;
	/*
	 * NULL for an ordinary network. With one, `proto` must be NULL: it pins
	 * the generation protecting a passphrase, and an enterprise network
	 * negotiates its own. The daemon refuses the pair rather than picking.
	 */
	const ncfg_eap_t *eap;
	/*
	 * Opportunistic wireless encryption: encrypted, with no credential. With
	 * it, `passphrase`, `proto` and `eap` are all NULL; the daemon refuses
	 * any of them beside it. Not the same as an open network, whose block
	 * would not associate with one (0227).
	 */
	int               owe;
} ncfg_network_t;

/*
 * Add a wireless network, and store its credential through the daemon.
 *
 * The **only** call in this library that carries a secret, and it carries it
 * one way: the daemon writes it through the secret provider and the config
 * file keeps an `@secret:` reference, so nothing reads one back out (0029,
 * 0031). Needs the `laptop` tier: 0124 moved it there, because a request
 * carrying an SSID and a credential is not the thing `root` exists to
 * bound -- that is a request carrying config *text*. A refusal names the
 * tier that would have been needed.
 *
 * The request buffer is wiped before returning. That is not a guarantee about
 * the caller's own copy of the passphrase, which this cannot reach.
 */
int ncfg_client_wifi_add(ncfg_client_t *client, const ncfg_network_t *network, char *err,
             size_t err_size);

/*
 * Store a credential the configuration refers to, under a name.
 *
 * The general form of what ncfg_client_wifi_add() does for one network: a
 * client cannot write `/etc/netcfgd/secrets`, so a value it holds -- a
 * certificate, a VPN password, an 802.1X password -- comes here and netcfgd
 * writes it at 0600.
 *
 * WHICH TIER, AND WHY IT IS NOT THE WIFI ONE
 *   `root`, while ncfg_client_wifi_add() is `laptop`, and the difference is the
 *   blast radius of the **name**. An add writes a secret it also names, for a
 *   network it is creating, and refuses outright if either the network file or
 *   the secret already exists -- so it cannot touch anything that was already
 *   there. This writes any name the configuration might refer to, including
 *   one a `wireguard` block reads, which 0042 calls the one thing on a machine
 *   nobody can get back.
 *
 *   So a client may hold `laptop` and not `root`, and offering this without
 *   asking ncfg_client_tiers() first produces a refusal after the operator has
 *   already done the work of choosing a file.
 *
 * `name` is a name and never a path, checked by the same rule a network id is.
 * `replace` opens the overwrite that the paragraph above is about: without it
 * an existing secret is refused rather than replaced.
 *
 * Inbound, except to `root`: ncfg_client_secret_get() reads one back for that
 * tier on the daemon's own machine and nobody else (0328).
 *
 * The request buffer is wiped before returning, which is not a guarantee about
 * the caller's own copy of the value.
 */
/*
 * Write a configuration drop-in, by name, through the daemon.
 *
 * `name` is the file's stem under `conf.d`; `text` is the block it contains.
 * `replace` allows overwriting one that is already there, so that a client
 * cannot clobber a file by forgetting it existed.
 *
 * **This is `root`, and the tier is not the whole guard.** It writes
 * configuration, so the daemon runs `check_content` over the text afterwards
 * and refuses anything granting more than configuring a network -- a hook, a
 * path -- from anybody but uid 0. That closes the direct route to
 * running a program as root; it does not make the tier less than root, which
 * is why it is called that (0327).
 *
 * The daemon re-reads its configuration on success, so a caller does not
 * follow this with a reload.
 */
int ncfg_client_config_put(ncfg_client_t *client, const char *name, const char *text, int replace,
    char *err, size_t err_size);

/*
 * One link-detection script, as netcfgd sees it.
 *
 * `editable` is whether netcfgd would overwrite this file. A shipped example
 * is not edited in place: an edit becomes a copy in /etc with the same name,
 * which then shadows it -- so a client can offer the right verb rather than
 * promising something the next upgrade undoes.
 */
typedef struct {
	char *name;
	char *directory;
	char *text;
	int   editable;
} ncfg_probe_t;

typedef struct {
	ncfg_probe_t *items;
	size_t        count;
} ncfg_probes_t;

void ncfg_client_probes_free(ncfg_probes_t *probes);

/*
 * One profile the machine could be switched to.
 *
 * `shipped` says the profile came from the factory directory rather than from
 * /etc, so a client can say whose it is. An operator's copy of a shipped
 * profile reads as theirs, because theirs is what layers on top.
 */
typedef struct {
	char *name;
	int   shipped;
	/* What choosing it does, in a sentence, or NULL (10.1040). */
	char *about;
} ncfg_profile_t;

typedef struct {
	ncfg_profile_t *items;
	size_t          count;
	/* The profile in effect, or NULL. NULL is the default and is not a
	 * profile called "none": it means the machine runs its own
	 * configuration. */
	char           *chosen;
} ncfg_profiles_t;

void ncfg_profiles_free(ncfg_profiles_t *profiles);

/*
 * One modem device: what the document asks for, and what is in force.
 *
 * `sim` and `selected` are separate on purpose. The first is the operator's
 * ordered preference and never moves on its own; the second is where netcfgd
 * has got to, which changes when a probe says a source does not work. A view
 * showing only the second cannot say what was asked for, and one showing only
 * the first describes a machine that is not the machine.
 */
/* A SIM source and the card a helper read while the module was on it.
 *
 * The ICCID is the number printed on the card and returned by `AT+CCID`. It is
 * the only reliable way to tell which source a muxed board is reading: the mux
 * sits outside the module, so the module cannot be asked. */
typedef struct {
	char *source;
	char *iccid;
} ncfg_sim_card_t;

typedef struct {
	char  *device;
	char **sim;
	size_t sim_count;
	/* The source in use. Empty where the device lists none: `member_text`
	 * returns an empty string rather than NULL for an absent member, so a
	 * caller tests the first byte rather than the pointer. */
	char  *selected;
	/* The APN the document asks for, empty where it names none. */
	char  *apn;
	/* Non-zero when netcfgd has moved the selection and the link has not
	 * been cycled yet -- the difference between "netcfgd wants the other
	 * SIM" and "the machine is on the other SIM". */
	int    cycle_pending;
	/* "yes" in use on another operator's network, "held" kept from it there by
	 * `roaming = false`, "" at home (10.1197). */
	char  *roaming;
	/* The card seen in each source a helper has reported one for.
	 *
	 * Not one per entry in `sim`: a source netcfgd has never been on has no
	 * card here, because the mux shows the module one SIM at a time and the
	 * only way to learn what is in the other socket is to switch to it. So
	 * `card_count` is between zero and `sim_count`, and an absent source is
	 * the honest answer rather than a gap to fill in. */
	ncfg_sim_card_t *cards;
	size_t           card_count;
} ncfg_modem_t;

typedef struct {
	ncfg_modem_t *items;
	size_t        count;
} ncfg_modems_t;

void ncfg_modems_free(ncfg_modems_t *modems);

/*
 * One station associated with an access point netcfgd runs.
 *
 * `hostname` and `ipv4` are the lease netcfgd's own DHCP server gave it, and
 * empty where it gave none (doc/journal.md 10.602). Every number is optional, as
 * hostapd omits its statistics where the driver cannot read them: a station
 * with none is still a station, and `has_*` says which were said.
 */
typedef struct {
	char     *address;
	char     *hostname;
	char     *ipv4;
	/* Who it logged in as, on an access point asking a RADIUS server
	 * (10.948): the name the server accepted, or what the station said
	 * where the server named nobody. Empty elsewhere. */
	char     *user;
	int       authorized;
	int       listed;
	int       has_signal;
	int       signal;
	int       has_connected;
	long long connected_seconds;
	int       has_inactive;
	long long inactive_msec;
	int       has_rx;
	long long rx_bytes;
	int       has_tx;
	long long tx_bytes;
} ncfg_station_t;

typedef struct {
	char           *interface;
	char           *access_point;
	/* "allow", "deny", or empty with no list; `listed` reads under it. */
	char           *access_control;
	ncfg_station_t *items;
	size_t          count;
} ncfg_stations_t;

void ncfg_stations_free(ncfg_stations_t *stations);

/*
 * One routing rule: which packets consult which table, and when.
 *
 * The priority is the identity as far as the kernel is concerned -- it decides
 * when the rule is consulted -- so it is shown rather than being an index the
 * view invents. `selector` is the matching half rendered as one string,
 * because a rule with six of the eight possible selectors set is unreadable as
 * six columns, most of them empty on every other row.
 */
typedef struct {
	char *id;
	int   priority;
	char *family;
	/* `from 10/8 to 192.0.2/24 iif eth0`, or empty for a rule that matches
	 * everything -- which is a real rule and not a broken one. */
	char *selector;
	char *action;
	/* The table consulted, or empty where the action does not consult one. */
	char *table;
	/*
	 * The selectors as themselves, for an editor rather than a list.
	 *
	 * `selector` above is these joined for a column; a form has to set them
	 * one at a time, and a caller that parsed the phrase back apart would be
	 * inventing a second reader of the same fact.
	 *
	 * Empty strings for the four that are addresses and names. The three
	 * numbers are -1 where the document states none, because 0 is a legal
	 * firewall mark and a legal prefix length -- `suppress_prefixlength = 0`
	 * is the rule that drops a table's default route, which is the commonest
	 * use of it.
	 */
	char *from;
	char *to;
	char *iif;
	char *oif;
	int   fwmark;
	int   fwmask;
	int   suppress_prefixlength;
	int   l3mdev;
	/* `invert = true`: the rule matches what its selectors do not. Read so a
	 * Save keeps it -- dropped, a rule that kept traffic out of a table would
	 * send exactly that traffic there. */
	int   invert;
} ncfg_rule_t;

typedef struct {
	ncfg_rule_t *items;
	size_t       count;
} ncfg_rules_t;

void ncfg_rules_free(ncfg_rules_t *rules);

/*
 * The routing rules the configuration declares. Needs `view`.
 *
 * From the document rather than from the kernel, deliberately: this is what
 * netcfgd was asked for. What the kernel currently has is a different question
 * and belongs to drift.
 */
int ncfg_client_rules(ncfg_client_t *client, ncfg_rules_t *out, char *err, size_t err_size);

/*
 * One firewall rule (0294), as an editor carries it.
 *
 * Every list is its members joined with ", ", empty where the rule matches on
 * none. `protocol` is `any` where the rule names none, which is the
 * document's own word. `stations` is the `mac` key as written: each host list
 * as `@host_list:NAME`, then the addresses beside them -- not the addresses a
 * list resolved to, which would pin the rule to today's list on the next save.
 */
typedef struct {
	char *name;
	char *action;
	char *protocol;
	char *ports;
	char *from;
	char *to;
	char *interface;
	char *out_interface;
	char *states;
	char *stations;
	/* The schedule as written (10.663): `hours` as "HH:MM-HH:MM" and `days`
	 * as `mon` to `sun` joined, both empty where the rule has none. */
	char *hours;
	char *days;
	/* `ports` above holds ranges too, "1000-2000", after the single ports
	 * (0331). */
	/* `translated = true` (10.670): the rule matches a connection whose
	 * destination NAT rewrote. Read so a Save keeps it. */
	int   translated;
	/* `over` (10.885): a drop's per-source rate as the document keeps it,
	 * "8/900s", empty where the rule has none. Read so a Save keeps it. */
	char *over;
	/* `log = true` (0330): matches go to the kernel log as well. Read so a
	 * Save keeps it. */
	int   log;
	/* `reset = true` (0332): a tcp reject answers with a reset. */
	int   reset;
	/* ICMP types (0333) as numbers, ", "-joined, empty where none. */
	char *icmp_types;
	/* What the packet must not be (0345), each ", "-joined as the document
	 * keeps it, empty where none: addresses, ports and ranges as text,
	 * interfaces and patterns, stations, ICMP types as numbers, protocols as
	 * words. Read so a Save keeps them. */
	char *not_from;
	char *not_to;
	char *not_ports;
	char *not_interfaces;
	char *not_out_interfaces;
	char *not_mac;
	char *not_icmp_types;
	char *not_protocols;
	/* Source ports and the ones excluded (10.997), as `ports`. */
	char *source_ports;
	char *not_source_ports;
	/* What a reject answers with where not the default (10.998), or "". */
	char *reject_with;
	/* What kind of address it is for (10.1062), "" for any. */
	char *to_type;
	/* TCP flags set and clear (10.999), ", "-joined words. */
	char *tcp_flags;
	char *not_tcp_flags;
	/* A rate for the whole rule, within it or past it, "COUNT/SECONDSs", ""
	 * where none (10.1000). */
	char *limit;
	char *limit_over;
	/* `ct count over N` per source, 0 for none (10.1001). */
	long  connections_over;
	/* Who sent it (10.1002): a user and a group as written, "" where none,
	 * and the ones excluded, ", "-joined. */
	char *user;
	char *group;
	char *not_users;
	char *not_groups;
	/* Marks and DSCP matched and set (0346): marks as the document keeps
	 * them, "" where none; DSCPs as numbers, -1 where none. */
	char *mark;
	char *ct_mark;
	long  dscp;
	char *set_mark;
	char *set_ct_mark;
	/* The htb class it queues in, `DEVICE:CLASS`, "" where none (10.1008). */
	char *set_class;
	/* Where a `jump` or `goto` goes (10.1011), "" for any other action. */
	char *jump;
	int   restore_mark;
	int   save_mark;
	long  set_dscp;
	int   notrack;
	/* The reverse-path check (10.1013). */
	int   spoofed;
} ncfg_firewall_entry_t;

/* One slot (0340): a set the chain opens for live updates. `timeout` is
 * seconds, 0 for none. Read so a Save keeps it. */
typedef struct {
	char *name;
	char *action;
	char *match;
	long  timeout;
} ncfg_firewall_slot_entry_t;

/* One base chain: its policy and its rules, in the document's order -- which
 * is the order nftables evaluates them in -- and its slots, which come first. */
typedef struct {
	char                       *policy;
	ncfg_firewall_entry_t      *rules;
	size_t                      rule_count;
	/* Not `slots`, which Qt defines as a macro in every file the GUI
	 * includes this from. */
	ncfg_firewall_slot_entry_t *slot_list;
	size_t                      slot_count;
} ncfg_firewall_chain_entry_t;

/* A chain of the firewall's own (10.1011): its name and its rules; its
 * `policy` is "", since it has none. */
typedef struct {
	char                       *name;
	ncfg_firewall_chain_entry_t chain;
} ncfg_firewall_own_chain_t;

/* `present` 0 where the document has no `firewall` block, which is not three
 * chains accepting everything: netcfgd then writes no filter chains at all. */
typedef struct {
	int                         present;
	ncfg_firewall_chain_entry_t input;
	ncfg_firewall_chain_entry_t forward;
	ncfg_firewall_chain_entry_t output;
	/* The mangle chains (0346), each with `present` saying whether the
	 * document has it. */
	int                         has_prerouting;
	ncfg_firewall_chain_entry_t prerouting;
	int                         has_postrouting;
	ncfg_firewall_chain_entry_t postrouting;
	/* The presets the firewall uses (0341), ", "-joined, empty for none.
	 * Their rules are in the chains, named `PRESET/RULE`, and belong to the
	 * preset rather than to the block a Save writes. */
	char                       *presets;
	/* What it took the place of (10.1057), ", "-joined. A Save that left it
	 * out would bring the old firewall back beside this one. */
	char                       *replaces;
	/* The firewall's own chains (10.1011), by name: rules and no policy. */
	ncfg_firewall_own_chain_t  *chains;
	size_t                      chain_count;
} ncfg_firewall_config_t;

void ncfg_firewall_config_free(ncfg_firewall_config_t *firewall);

/*
 * The firewall the configuration declares. Needs `view`.
 *
 * From the document, for the editor that saves the block whole: a key this
 * reader did not take is one Save would delete, so `tool/form_coverage_gate.py`
 * holds it to every member the model declares.
 */
int ncfg_client_firewall(ncfg_client_t *client, ncfg_firewall_config_t *out, char *err,
                         size_t err_size);

/* One host list (10.591): a named set of stations other blocks refer to as
 * `@host_list:NAME`. `mac` is its members joined with ", ", as written. */
typedef struct {
	char *name;
	char *mac;
	/* Its addresses and networks (10.1005), ", "-joined, "" where none. */
	char *addresses;
	/* The files more are read from and their pins (10.1017), the same way.
	 * A window shows and keeps them: naming a file is root's (privilege.c). */
	char *file;
	char *sha256;
} ncfg_host_list_entry_t;

typedef struct {
	ncfg_host_list_entry_t *items;
	size_t                  count;
} ncfg_host_lists_t;

void ncfg_host_lists_free(ncfg_host_lists_t *lists);

/* One local DNS record (0303), as an editor carries it: lists space-joined,
 * text "" and numbers -1 where unset. */
typedef struct {
	char *name;
	char *address;
	char *cname;
	char *mx;
	int   preference;
	char *txt;
	char *srv;
	int   port;
	int   priority;
	int   weight;
	char *forward;
} ncfg_dns_record_entry_t;

typedef struct {
	ncfg_dns_record_entry_t *items;
	size_t                   count;
} ncfg_dns_records_t;

void ncfg_dns_records_free(ncfg_dns_records_t *records);

/* One lease a netcfgd DHCP server holds (0303): `mac` empty for a DHCPv6
 * lease, `hostname` empty where the client sent none worth keeping,
 * `expires` a Unix time, 0 for never. */
typedef struct {
	char     *interface;
	char     *address;
	char     *mac;
	char     *hostname;
	long long expires;
} ncfg_lease_entry_t;

typedef struct {
	ncfg_lease_entry_t *items;
	size_t              count;
} ncfg_leases_t;

void ncfg_leases_free(ncfg_leases_t *leases);

/* The leases netcfgd's DHCP servers hold, from the observation. Needs
 * `view`. */
int ncfg_client_leases(ncfg_client_t *client, ncfg_leases_t *out, char *err, size_t err_size);

/* A DHCP server's reservation (0303), and the interface that serves it. */
typedef struct {
	char *interface;
	char *name;
	char *mac;
	char *address;
} ncfg_reserved_t;

typedef struct {
	ncfg_reserved_t *items;
	size_t           count;
} ncfg_reservations_t;

void ncfg_reservations_free(ncfg_reservations_t *reservations);

/* Every DHCP server's reservations, from the document, in one request: what the
 * leases are shown beside, as a reserved device may hold none. Needs `view`. */
int ncfg_client_reservations(ncfg_client_t *client, ncfg_reservations_t *out, char *err,
    size_t err_size);

/*
 * What each firewall rule has matched (10.901), from the observation: one
 * entry per written rule, its kernel rules' counters summed, since netcfgd
 * last replaced its table. A rule that carries no counter -- a log's rule, or
 * one an older netcfgd wrote -- adds nothing, and a rule with none at all is
 * not listed. Needs `view`.
 */
typedef struct {
	char              *chain;
	char              *name;
	unsigned long long packets;
	unsigned long long bytes;
	/* A slot's entry (0340) rather than a rule's: `name` is the slot's,
	 * both families' counts summed, and `members` its addresses, ", "-joined
	 * and empty for none. NULL `members` on a rule's entry. */
	int                slot;
	char              *members;
} ncfg_firewall_count_t;

typedef struct {
	ncfg_firewall_count_t *items;
	size_t                 count;
} ncfg_firewall_counts_t;

void ncfg_firewall_counts_free(ncfg_firewall_counts_t *counts);
int ncfg_client_firewall_counts(ncfg_client_t *client, ncfg_firewall_counts_t *out, char *err,
    size_t err_size);

/*
 * What filters this machine besides netcfgd (10.1034), out of the observation:
 * other programs' nftables chains at the hooks netcfgd's firewall uses, which
 * of their input and forward chains drop by default, and legacy iptables'
 * lines, IPv4 and IPv6. netcfgd leaves all of it as it is; it is for a person
 * to see what a packet meets.
 */
typedef struct {
	char  **neighbours;
	size_t  neighbour_count;
	char  **input_droppers;
	size_t  input_dropper_count;
	char  **forward_droppers;
	size_t  forward_dropper_count;
	char  **legacy4;
	size_t  legacy4_count;
	char  **legacy6;
	size_t  legacy6_count;
} ncfg_firewall_elsewhere_t;

void ncfg_firewall_elsewhere_free(ncfg_firewall_elsewhere_t *found);
int  ncfg_client_firewall_elsewhere(ncfg_client_t *client, ncfg_firewall_elsewhere_t *out,
    char *err, size_t err_size);

/* One port a UPnP or NAT-PMP client had mapped (0310, 10.675): `protocol`
 * TCP or UDP, the port on the uplink, the LAN host and port it reaches,
 * `expires` a Unix time (0 for never), and the client's own description. */
typedef struct {
	char     *protocol;
	long long external_port;
	char     *address;
	long long internal_port;
	long long expires;
	char     *description;
} ncfg_mapping_entry_t;

typedef struct {
	ncfg_mapping_entry_t *items;
	size_t                count;
} ncfg_mappings_t;

void ncfg_mappings_free(ncfg_mappings_t *mappings);

/* The ports UPnP has mapped, from the observation. Needs `view`. */
int ncfg_client_upnp_mappings(ncfg_client_t *client, ncfg_mappings_t *out, char *err,
    size_t err_size);

/* The DNS records the configuration declares. Needs `view`. */
int ncfg_client_dns_records(ncfg_client_t *client, ncfg_dns_records_t *out, char *err,
                            size_t err_size);

/* One block list (0305), as an editor carries it: lists space-joined. */
typedef struct {
	char *name;
	char *domain;
	char *file;
	char *url;
	char *allow;
} ncfg_block_list_entry_t;

typedef struct {
	ncfg_block_list_entry_t *items;
	size_t                   count;
} ncfg_block_lists_t;

void ncfg_block_lists_free(ncfg_block_lists_t *lists);

/* The block lists the configuration declares. Needs `view`. */
int ncfg_client_block_lists(ncfg_client_t *client, ncfg_block_lists_t *out, char *err,
                            size_t err_size);

/* One 802.11s mesh (10.588), as an editor carries it. `channel` -1 where
 * unset; `security` is `psk` (SAE) or `open`; `credential` the reference as
 * written, provider and all; `unmodelled` names what the editor cannot carry
 * and so must not save over, empty where it carries everything. */
typedef struct {
	char *id;
	char *device;
	int   channel;
	char *band;
	char *security;
	char *credential;
	char *unmodelled;
} ncfg_mesh_entry_t;

typedef struct {
	ncfg_mesh_entry_t *items;
	size_t             count;
} ncfg_meshes_t;

void ncfg_meshes_free(ncfg_meshes_t *meshes);

/* The meshes the configuration declares. Needs `view`. */
int ncfg_client_meshes(ncfg_client_t *client, ncfg_meshes_t *out, char *err, size_t err_size);

/*
 * The host lists the configuration declares. Needs `view`. From the
 * document, for the editor that saves each list whole.
 */
int ncfg_client_host_lists(ncfg_client_t *client, ncfg_host_lists_t *out, char *err,
                           size_t err_size);

/* One zone (10.927): a purpose of the estate's, the zones it reaches joined
 * with ", ", and each client's cap as written, "" where none (10.928). */
typedef struct {
	char *name;
	char *reach;
	char *client_limit;
	/* Hosts by address, joined with ", " (10.930); "" where none. */
	char *hosts;
	/* Clients by MAC, joined with ", " (10.934); "" where none. */
	char *clients;
} ncfg_zone_entry_t;

typedef struct {
	ncfg_zone_entry_t *items;
	size_t             count;
} ncfg_zones_t;

void ncfg_zones_free(ncfg_zones_t *zones);

/* The zones the configuration declares, for the editor that saves each one
 * whole (10.929). */
int ncfg_client_zones(ncfg_client_t *client, ncfg_zones_t *out, char *err, size_t err_size);

/*
 * THE SWITCHES AND CONTROLLERS THIS HOST SETS (project.md 10.1123)
 *
 * Each `managed_switch` and `unifi` block, as the document says it and as the
 * daemon last observed what it names -- one call each, a `show` and a
 * `status`, matched by the block's name. The window edits the block and
 * shows the observation beside it, and has no secret store to read the
 * switch or the controller with itself: what it sees is what the daemon saw.
 *
 * Text is "" where absent, but for what the block leaves out on purpose,
 * which is NULL: a port's alias written "" clears it, and left out keeps the
 * switch's. A choice the block may leave to the device is -1, else 0 or 1.
 */
typedef struct {
	char *name;
	char *alias;   /* NULL: the block leaves it */
	int   enabled; /* -1 leaves it */
	int   poe;     /* -1 leaves it */
} ncfg_switch_port_block_t;

typedef struct {
	char *name;
	char *alias;
	int   enabled; /* ifAdminStatus: 1, 0, -1 unread */
	int   link;    /* ifOperStatus: 1, 0, -1 unread or unknown */
	int   poe;     /* 1, 0, -1 where the port has no PoE */
	int   pvid;    /* 0 where it has none */
} ncfg_switch_port_seen_t;

typedef struct {
	char *port;
	char *system_name;
	char *port_id;
	char *port_description;
	char *chassis;
} ncfg_switch_neighbour_t;

typedef struct {
	/* The block. Secrets are references, "@secret:NAME", never values. */
	char                     *name;
	char                     *address;
	int                       port;            /* 0: 161 */
	char                     *snmp_version;    /* "", "3" or "2c" */
	char                     *snmp_user;
	char                     *snmp_auth;       /* "": sha256 */
	char                     *snmp_privacy;    /* "": aes128 */
	char                     *auth_secret;
	char                     *privacy_secret;
	char                     *community_secret;
	char                     *system_name;     /* NULL: left */
	char                     *location;        /* NULL: left */
	char                     *contact;         /* NULL: left */
	char                    **vlans;           /* "VID: PORTS", `t` after a tagged one */
	size_t                    vlan_count;
	char                    **vlan_names;      /* "VID: NAME" */
	size_t                    vlan_name_count;
	int                       management_vlan; /* 0: 1 */
	char                    **uplinks;
	size_t                    uplink_count;
	ncfg_switch_port_block_t *ports;
	size_t                    port_count;
	int                       save;
	/* The observation; `observed` 0 where the daemon has none of it. */
	int                       observed;
	int                       reachable;
	char                     *note;
	int                       age;             /* seconds since it was read */
	char                     *object_id;
	char                     *seen_system_name;
	char                     *seen_location;
	char                     *seen_contact;
	int                       standard_vlans;
	char                     *save_known;
	char                    **seen_vlans;
	size_t                    seen_vlan_count;
	char                    **seen_vlan_names;
	size_t                    seen_vlan_name_count;
	ncfg_switch_port_seen_t  *seen_ports;
	size_t                    seen_port_count;
	ncfg_switch_neighbour_t  *neighbours;
	size_t                    neighbour_count;
	char                     *neighbours_note;
} ncfg_managed_switch_entry_t;

typedef struct {
	ncfg_managed_switch_entry_t *items;
	size_t                       count;
} ncfg_managed_switches_t;

void ncfg_managed_switches_free(ncfg_managed_switches_t *switches);
/* Every `managed_switch` block, with what was observed of it. Needs `view`. */
int ncfg_client_managed_switches(ncfg_client_t *client, ncfg_managed_switches_t *out, char *err,
                                 size_t err_size);

typedef struct {
	char *name;
	int   id;
	int   enabled; /* -1 leaves it */
} ncfg_unifi_vlan_block_t;

typedef struct {
	char  *name;          /* the SSID */
	char  *vlan;          /* "": the native network */
	char **bands;         /* "2.4", "5", "6"; none: the controller's */
	size_t band_count;
	int    enabled;       /* each -1 where the block leaves it */
	int    hidden;
	int    fast_roaming;
	int    steering;
	int    isolate_stations;
	char  *security;      /* "open", "owe" or "psk" */
	char  *passphrase;    /* a psk's, "@secret:NAME" */
	char  *proto;         /* a psk's: "wpa2", "wpa3" or "wpa2+wpa3", the default */
} ncfg_unifi_access_point_block_t;

typedef struct {
	char *name;
	char *management;     /* UNMANAGED, GATEWAY or SWITCH */
	int   vlan_id;
	int   enabled;
} ncfg_unifi_network_seen_t;

typedef struct {
	char  *name;
	char  *security;      /* the API's word, or OWE */
	char  *vlan;          /* "" for the native network */
	char  *bands;         /* joined with ", " */
	int    enabled;
	int    hidden;
	int    steering;
	int    isolate_stations;
	int    fast_roaming;
	int    passphrase_matches; /* 1, 0, -1 not asked */
} ncfg_unifi_broadcast_seen_t;

typedef struct {
	char *name;
	char *model;
	char *mac_address;
	char *address;
	char *state;
	char *firmware;
	int   firmware_updatable;
} ncfg_unifi_device_seen_t;

/* What the controller's private API said, read only (10.1115). Each string
 * NULL and each number -1 where the controller did not give it. */
typedef struct {
	char *device;        /* its MAC */
	char *device_name;
	char *radio;         /* ng, na, 6e, ad */
	char *band;          /* "2.4", "5", "6", "60" */
	int   channel;
	int   clients;
	int   utilisation;   /* per cent of the air busy */
} ncfg_unifi_radio_seen_t;

typedef struct {
	char *device;
	char *device_name;
	char *bssid;
	char *essid;
	char *radio;
	char *band;
	int   channel;
	int   clients;
} ncfg_unifi_bssid_seen_t;

typedef struct {
	char  *device;
	char  *device_name;
	int    port;
	char  *name;
	int    link;         /* 1 up, 0 down */
	int    speed;        /* Mbit/s */
	int    poe_capable;  /* 1, 0 */
	char  *poe_mode;     /* auto, off, pasv24, passthrough */
	char  *poe_watts;    /* "2.45" */
	char  *networks_from; /* "override", or the port profile's name */
	char  *native;       /* the native network's name */
	char  *tagging;      /* auto, block_all, custom */
	char **tagged;
	size_t tagged_count;
	char **excluded;
	size_t excluded_count;
} ncfg_unifi_port_seen_t;

typedef struct {
	/* The block. */
	char                            *name;
	char                            *url;
	char                            *api_key;      /* "@secret:NAME" */
	char                            *certificate;  /* "sha256:..." */
	char                            *site;
	ncfg_unifi_vlan_block_t         *vlans;
	size_t                           vlan_count;
	ncfg_unifi_access_point_block_t *access_points;
	size_t                           access_point_count;
	/* The observation; `observed` 0 where the daemon has none of it. */
	int                              observed;
	int                              reached;
	char                            *problem;
	char                            *version;
	int                              certificate_matches; /* 1, 0, -1 cannot say */
	char                            *presented;    /* "" where nothing was */
	ncfg_unifi_network_seen_t       *networks;
	size_t                           network_count;
	ncfg_unifi_broadcast_seen_t     *broadcasts;
	size_t                           broadcast_count;
	ncfg_unifi_device_seen_t        *devices;
	size_t                           device_count;
	char                            *devices_problem;
	char                           **owned;        /* "vlan NAME", "access_point NAME" */
	size_t                           owned_count;
	/* The private API's rows; `private_note` says why not where
	 * `private_read` is 0 ("not read: Network X is not one this reads"). */
	int                              private_read;
	char                            *private_note;
	ncfg_unifi_radio_seen_t         *radios;
	size_t                           radio_count;
	ncfg_unifi_bssid_seen_t         *bssids;
	size_t                           bssid_count;
	ncfg_unifi_port_seen_t          *ports;
	size_t                           port_count;
} ncfg_unifi_entry_t;

typedef struct {
	ncfg_unifi_entry_t *items;
	size_t              count;
} ncfg_unifis_t;

void ncfg_unifis_free(ncfg_unifis_t *unifis);
/* Every `unifi` block, with what was observed of its controller. Needs `view`. */
int ncfg_client_unifis(ncfg_client_t *client, ncfg_unifis_t *out, char *err, size_t err_size);

/*
 * The certificate the controller at URL presents to the daemon's host,
 * "sha256:..." into *CERTIFICATE (freed by the caller): `ncfg unifi
 * fingerprint` asked of the daemon. Needs `admin`, and waits up to the
 * daemon's 3 s for the handshake. To be compared with the controller's own
 * pages before a block pins it: a machine in between would show its own.
 */
int ncfg_client_unifi_fingerprint(ncfg_client_t *client, const char *url, char **certificate,
                                  char *err, size_t err_size);

/* What one device moved over the internet (project.md 10.1177). No address is the machine
 * asked. */
typedef struct {
	char   *address;
	char   *mac;
	char   *name;
	int64_t down;
	int64_t up;
	int64_t connections;
} ncfg_traffic_device_t;

typedef struct {
	int64_t                over_ms; /* 0: ask again, there was nothing to compare with */
	int64_t                uncounted;
	ncfg_traffic_device_t *items;
	size_t                 count;
} ncfg_traffic_devices_t;

void ncfg_traffic_devices_free(ncfg_traffic_devices_t *devices);
/* Since the last time anybody asked, the most first. Needs `view`. */
int ncfg_client_traffic(ncfg_client_t *client, ncfg_traffic_devices_t *out, char *err, size_t err_size);

/* One line of the daemon's log (project.md 10.1167). */
typedef struct {
	int64_t at_ms; /* the daemon's clock, milliseconds since 1970 */
	char   *level; /* "critical", "error", "warning", "note", "info" ... */
	char   *subsystem;
	char   *text;
} ncfg_log_entry_t;

typedef struct {
	ncfg_log_entry_t *items;
	size_t            count;
} ncfg_log_entries_t;

void ncfg_log_entries_free(ncfg_log_entries_t *entries);
/* The latest lines the daemon keeps in memory, oldest first. Needs `admin`. */
int ncfg_client_log(ncfg_client_t *client, ncfg_log_entries_t *out, char *err, size_t err_size);

/* One bluetooth device the configuration declares. */
typedef struct {
	char *id;
	char *address;
	char *profile;
	int   autoconnect;
} ncfg_bluetooth_t;

typedef struct {
	ncfg_bluetooth_t *items;
	size_t            count;
} ncfg_bluetooths_t;

void ncfg_bluetooths_free(ncfg_bluetooths_t *devices);

/*
 * The bluetooth devices the configuration declares. Needs `view`.
 */
int ncfg_client_bluetooth(ncfg_client_t *client, ncfg_bluetooths_t *out, char *err,
                          size_t err_size);

/*
 * One hook: a program netcfgd runs at a named moment in an interface's life.
 *
 * Flattened across interfaces on purpose. A hook belongs to an interface, but
 * the question an operator has is "what runs on this machine, and when", and
 * that is a list rather than something to go looking for one interface at a
 * time.
 */
typedef struct {
	char *interface;
	char *phase;
	char *path;
	/* Every hook runs as root and is stopped at the daemon's default
	 * timeout; the model has no field for either (0339). */
} ncfg_hook_t;

typedef struct {
	ncfg_hook_t *items;
	size_t       count;
} ncfg_hooks_t;

void ncfg_client_hooks_free(ncfg_hooks_t *hooks);

/*
 * One hook script: the program itself, rather than the reference to it.
 *
 * `ncfg_hook_t` above is what the document says -- a phase, a path and a
 * privilege -- and that is all a *list* needs. This is what the file holds,
 * which is what an editor needs and what no document carries: a desired-state
 * document that could hold shell would be remote code execution with extra
 * steps, so the compiler materialises a body into a file and the document
 * keeps the path.
 *
 * `readable` false means netcfgd could not open the file the document names.
 * The text is then empty, **which is not a hook with nothing in it** -- a
 * caller that writes the interface back out must refuse rather than write an
 * empty body over somebody's script.
 */
typedef struct {
	/* "" for a network's hook, which `network` then names. */
	char *interface;
	/* "" for an interface's hook. A network's hooks are listed since
	 * project.md 10.34 made them run; an editor matching rows to its
	 * interface by name never takes one for its own. */
	char *network;
	char *phase;
	char *path;
	char *text;
	int   readable;
} ncfg_hook_script_t;

typedef struct {
	ncfg_hook_script_t *items;
	size_t              count;
} ncfg_hook_scripts_t;

void ncfg_client_hook_scripts_free(ncfg_hook_scripts_t *scripts);

/*
 * The host-wide policy: the `global` block, minus the dns half the dns view
 * already owns.
 *
 * Every field is rendered rather than typed, because this is a view onto
 * settings that have little in common beyond living in one block -- a policy
 * name, a hostname source, a number of seconds, three principals. Typing each
 * one would put a parser here for values only a table draws.
 *
 * `networking` is the exception and is a real control: it is the host-wide off
 * switch, and it is the only thing here a client can set today.
 */
typedef struct {
	/* "on" or "off". */
	char *networking;
	/* The profile in force, or empty for none chosen -- which is the default
	 * and is not a profile called "none". */
	char *profile;
	/* "none", "from_dhcp", or the static name asked for. */
	char *hostname;
	/* "report", "reconcile" or "ignore". */
	char *on_drift;
	/* Seconds, or 0 where the machine names no window. */
	int   confirm;
	/* Who may do what, as the configuration spells it: "root", "any",
	 * "user:name" or "group:name". */
	char *control_view;
	char *control_laptop;
	char *control_root;
	/* Each user's grant (0347), "NAME TIER" or "NAME TIER estate", joined
	 * with ", "; empty where none is written. TIER is none, view, laptop or
	 * admin. */
	char *control_users;
	/* Whether each tier is reachable from off this machine. */
	int   remote_view;
	int   remote_laptop;
	int   remote_root;
	/* How far a visitor from outside the estate goes (10.1047): none, view,
	 * laptop or admin; empty where unwritten, which is none. */
	char *remote_visitors;
	/* The country the machine is pinned to (0296), or empty where it
	 * follows what its radios hear. */
	char *regdom;
	/* UPnP and NAT-PMP (0310): the uplink mappings are made on, empty where
	 * it is off, and the LAN interfaces it listens on, comma-separated. */
	char *upnp_uplink;
	char *upnp_lan;
	/* A provider's television (10.1178): where it comes from, empty for off, and the
	 * networks it is carried to, ", "-joined. */
	char *iptv_uplink;
	char *iptv_lan;
	/* The uplink whose /64 is shared (10.1179), and with which networks, likewise. */
	char *ipv6_relay_uplink;
	char *ipv6_relay_lan;
	/* The networks mDNS is carried between (10.1176), ", "-joined; empty for off. */
	char *mdns_between;
	/* Flow offload (0319): "software", "hardware", or empty where it is off. */
	char *flow_offload;
	/* What may not change (10.550), ", "-joined, empty for nothing. */
	char *locked;
	/* What counts as connected (0243): the requirement's word, and the
	 * interfaces not counted, ", "-joined -- the built-in list where none
	 * was written. */
	char *connectivity_requires;
	char *connectivity_ignore;
	/* What keeps a link from being cut (10.1042), each -1 where the document
	 * makes no choice and the default stands, else 0 or 1. */
	int   in_use_nfs;
	int   in_use_ssh;
	int   in_use_estate;
} ncfg_globals_t;

void ncfg_globals_free(ncfg_globals_t *globals);

/*
 * One interface's configuration, as far as a form can show it.
 *
 * **`unmodelled` is the field that matters.** An `interface` block can carry
 * `advertise`, `dns`, `dot1x`, `guard`, `hooks`, `ipv6_token`, `on_drift` and
 * routes beyond a default gateway, and a dialog built from the fields below
 * cannot express any of them. A client that composed a whole block from those
 * fields and wrote it back would delete whatever it could not show -- which is
 * exactly what the interface dialog did, measured: a static address, a default
 * route, a preference, forwarding, NAT and a link probe all gone after opening
 * the dialog and pressing Save.
 *
 * So the keys this struct cannot represent are named rather than dropped, and
 * a client that finds any is expected to refuse to overwrite rather than to
 * guess. Empty means the block is wholly representable.
 */
/*
 * One way an interface gets an address.
 *
 * **A list, not a shape.** This used to be one word collapsing the whole
 * `addressing` list -- `dhcp`, `dhcp+slaac`, `static` -- which meant every
 * composition the model allows and the collapse did not name was reported as
 * something a form could not carry, and the editor refused to save the
 * interface at all. The model's own word for it is a list, so this is one.
 *
 * `address` is the CIDR for a `static` source, the `@pd:` reference as the
 * language spells it for a `delegated` one (`@pd:wan0/1=::1/64`), and "" for
 * every other kind.
 *
 * `options` is the rest of the entry as the language writes it after the
 * head -- `peer 10.0.0.2 preferred_lft 600`, `pd pd_length 56`, `privacy
 * prefer_temporary` -- and "" for an entry with none. **It used to be
 * absent**, and a form that wrote the head back alone dropped a static
 * address's lifetimes, a `dhcp6` prefix delegation request and SLAAC's
 * privacy on Save (10.615).
 */
typedef struct {
	char *source; /* dhcp4, dhcp6, slaac, static, delegated, reported, link_local */
	char *address;
	char *options;
} ncfg_address_source_t;


/*
 * An interface's own name resolution.
 *
 * Its own scope rather than an overlay on the global one (0007), so `mode`
 * empty means the interface states none and the host-wide policy answers.
 * Servers and searches are space-joined, the way a form takes them.
 */
typedef struct {
	char *mode;
	char *servers;       /* the addresses alone */
	char *server_text;   /* as the language writes them, `address:port#name` */
	char *search;
	char *domains;
	char *transport;     /* "plain" or "tls"; "" where unstated */
	char *dnssec;        /* "no", "allow" or "yes"; "" where unstated */
	/* The global `dns` block's mode, which delivers a scope that has none. */
	char *host_mode;
} ncfg_dns_scope_t;

/* One DHCP reservation, as an editor carries it (10.612). */
typedef struct {
	char *name;
	char *mac;
	char *address;
} ncfg_reservation_t;

/* One custom DHCP option (0303), as an editor carries it: `kind` the type's
 * word, `value` as the language writes it -- addresses space-joined, a
 * number in decimal, a bool "true" or "false". */
typedef struct {
	char *name;
	int   code;
	char *kind;
	char *value;
} ncfg_dhcp_option_entry_t;

/* One neighbour an access point lists (10.612): `channel` -1 where unset. */
typedef struct {
	char *bssid;
	int   channel;
} ncfg_neighbour_entry_t;

/* One of an access point's own passwords (10.935): its name, its passphrase's
 * reference as the language writes it, and its zone, "" for none. */
typedef struct {
	char *name;
	char *passphrase;
	char *zone;
} ncfg_ap_key_entry_t;

/* One port forward, as an editor carries it (10.612): `to_port` -1 where it
 * is the same port, `hairpin` -1 where unset (on) or the 0 or 1 written,
 * `from` empty where anyone may use it (0336). */
typedef struct {
	char *name;
	char *protocol;
	int   port;
	/* A range's last port, 0 for one port (10.1006). `to` is "@self" for a
	 * forward to this host. */
	int   port_last;
	char *to;
	int   to_port;
	int   hairpin;
	char *from;
} ncfg_forward_entry_t;

typedef struct {
	/* Whether the document configures this interface at all. */
	int   present;
	/* How it gets addresses, in the document's order. Empty for an interface
	 * the document gives none, which is `config = "null"`. */
	ncfg_address_source_t *sources;
	size_t                 source_count;
	/* The routes it installs, in the document's order. */
	ncfg_route_t *routes;
	size_t        route_count;
	/* This interface's name resolution. */
	ncfg_dns_scope_t dns;
	/* What netcfgd does when the machine stops matching: "", `reconcile`,
	 * `report` or `ignore`. Empty means the interface states none and the
	 * host-wide default applies. */
	char *on_drift;
	/* -1 when the document states none, since 0 is a legal preference. */
	int   preference;
	int   enabled;
	int   forwarding;
	int   nat;
	/* `clamp_mss = true` (0334). */
	int   clamp_mss;
	char *probe_command;
	char *probe_args;
	/* Every probe value is -1 where the document states none, which is "follow
	 * the default" and not the default's value (10.767): a value somebody wrote
	 * is kept apart from one they did not, so a Save writes the first whatever
	 * it equals and never pins the second. `require_lease` is -1, 0 or 1. The
	 * counts and whether a lease is needed first are 10.617's: a Save used to
	 * drop all four. */
	int   probe_interval;
	int   probe_timeout;
	int   probe_down_after;
	int   probe_up_after;
	int   probe_hold_down;
	int   probe_require_lease;
	/* A DHCP server on it (0297, doc/journal.md 10.608): `dhcp_range` as the
	 * language writes it, "A-B", or "" for the default; `dhcp_lease` -1 for
	 * the default; `dhcp_dns` space-joined. Reservations are not carried and
	 * are named in `unmodelled`. */
	int   dhcp_server;
	char *dhcp_range;
	int   dhcp_lease;
	char *dhcp_dns;
	/* Whether the server also answers DNS, forwarding it (0301). */
	int   dhcp_dns_forward;
	/* The network's DNS answered here wherever it is sent (0305). */
	int   dhcp_dns_intercept;
	/* The standard options (0303), each "" where unset; `dhcp_ntp`
	 * space-joined. */
	char *dhcp_gateway;
	char *dhcp_domain;
	char *dhcp_ntp;
	char *dhcp_boot_file;
	char *dhcp_boot_server;
	char *dhcp_tftp_server;
	char *dhcp_wpad;
	/* DHCPv6 as "::A-::B", "" for none (0303). */
	char *dhcp_range6;
	/* The servers a relay passes requests to, space-joined, "" for a server
	 * that answers itself (0303). */
	char *dhcp_relay;
	/* The block lists the server applies, space-joined, "" for none (0305). */
	char *dhcp_block;
	/* The server's reservations (10.605), carried since 10.612. */
	ncfg_reservation_t *reservations;
	size_t              reservation_count;
	/* Its custom options (0303). */
	ncfg_dhcp_option_entry_t *dhcp_options;
	size_t                    dhcp_option_count;
	/* The ports forwarded to hosts behind it (0298, 0299). */
	ncfg_forward_entry_t *port_forwards;
	size_t                port_forward_count;
	/* `ipv6_token` and a guard's reason, each "" where unset (10.612). */
	/* The places a tunnel is not wanted at (10.1186), a line for each; "" for none. */
	char *away_from;
	/* What a data plan lets it carry a month (10.1190), as the language writes it, "50GB", or "";
	 * and the day it starts over, 0 where the block names none. */
	char  data_limit[32];
	int   data_limit_day;
	char *ipv6_token;
	char *guard;
	/* The estate's zone the interface is in, "" where none (10.927). */
	char *zone;
	/* The address NAT translates to, "" for a masquerade (10.1007). */
	char *nat_address;
	/* "ipv4" where IPv6 is left untranslated (10.1071), or NULL. */
	char *nat_family;
	/* Router advertisements (0009): `advertise` set where the block is
	 * there; `advertise_prefixes` space-joined as the language writes them,
	 * `@pd:wan0/1`; the backend `auto`, `radvd`, `uradvd` or `odhcpd`; the lifetime
	 * -1 for the default. An `exec` backend, or a prefix naming which of
	 * several delegations it is, has no field and stays unmodelled. */
	/* Wired 802.1X (0008), carried since 10.612 as a network's is: `dot1x`
	 * set where the block is there, the rest "" where unset, certificates
	 * and the password's reference as the language writes them. */
	int   dot1x;
	char *dot1x_method;
	char *dot1x_identity;
	char *dot1x_anonymous_identity;
	char *dot1x_phase2;
	char *dot1x_domain_suffix_match;
	char *dot1x_ca_cert;
	char *dot1x_client_cert;
	char *dot1x_private_key;
	char *dot1x_password;
	int   advertise;
	char *advertise_backend;
	char *advertise_prefixes;
	int   advertise_managed;
	int   advertise_other;
	int   advertise_dns;
	int   advertise_lifetime;
	/*
	 * What the fields above cannot express, joined for a message.
	 *
	 * **Only what a save would actually delete.** This used to name any key
	 * that was *present*, so an interface carrying `hooks: []` and a default
	 * `dns` scope -- which is what netcfgd's own `ncfg wifi activate` writes
	 * -- could not be edited at all: the editor refused to save over two keys
	 * that held nothing. An empty list and a default scope are not content.
	 */
	char *unmodelled;
} ncfg_interface_config_t;

void ncfg_interface_config_free(ncfg_interface_config_t *config);

/*
 * One device: the hardware, and netcfgd's policy about it.
 *
 * **A device is not a link.** A link is where the networking is configured --
 * addresses, routes, which uplink wins. A device is the thing that has to
 * exist before a link can: the adapter, its MTU and MAC, what drives a radio,
 * whether netcfgd touches it at all. The two were one list wearing the other
 * noun until this existed, and the half that had no screen was this one.
 *
 * `present` is the kernel's answer and `configured` the document's; a row can
 * be either, and both are worth showing -- an adapter nobody has configured is
 * the commonest thing on a fresh machine, and a `device` block whose card is
 * out is what an operator is looking for when they ask why nothing came up.
 */
typedef struct {
	char *name;
	int   present;
	int   configured;
	/* From the document: `physical`, `bridge`, `bond`, `vlan`, `veth`,
	 * `wireguard`, and the rest. "" where the document has no block, because
	 * the kernel's own kind is on the link and not here. */
	char *kind;
	/* Whether netcfgd configures it. True where the document says nothing:
	 * managing is the default and saying so is the exception. */
	int   managed;
	/* The kernel's, not the document's: what the adapter is actually using. */
	char *mac;
	int   mtu;
	/* `wifi`, `modem` or "": which extra policy block this device carries. A
	 * word rather than two flags, because a device has at most one of them and
	 * a list shows the word. */
	char *policy;
	/* A workplace's VPN (10.1215): what its holder says of it, `joining`, `up`, `waiting:
	 * SENTENCE` or `ended refused: SENTENCE`. "" for any other device, and for one off. */
	char *said;
	/* And whether a person signs in to it each time (10.1217), having written no login. */
	int   by_person;
} ncfg_device_t;

typedef struct {
	ncfg_device_t *items;
	size_t         count;
} ncfg_devices_t;

void ncfg_devices_free(ncfg_devices_t *devices);

/*
 * Every device: the union of what the kernel has and what the document
 * describes, for the same reason the link inventory is a union (0246).
 */
int ncfg_client_devices(ncfg_client_t *client, ncfg_devices_t *out, char *err, size_t err_size);

/*
 * One `WireGuard` peer, as a form carries it.
 *
 * The public key is not a secret -- it is a peer's identity and goes in the
 * file as itself. The preshared key is, so it is a `@secret:` reference like
 * the private key; `allowed_ips` is space-joined the way the form takes it.
 */
typedef struct {
	char *name;
	char *public_key;
	char *endpoint;
	char *allowed_ips;
	char *preshared_key;
	int   keepalive; /* 0 where the document states none */
} ncfg_wg_peer_t;

/* An ethtool-style tunable, as three states rather than two. */
typedef enum {
	ncfg_toggle_unmanaged = 0, /* netcfgd does not touch it */
	ncfg_toggle_on,
	ncfg_toggle_off,
} ncfg_toggle_t;

/* One VLAN on a bridge port (`vlans`), as the document holds it: one entry per
 * id, a range in the configuration being several. */
typedef struct {
	int vid;
	int pvid;
	int untagged;
} ncfg_bridge_vlan_entry_t;

/*
 * One device's configuration, as far as a form can show it.
 *
 * The `unmodelled` rule is the interface editor's: only what a save would
 * actually delete is named, so a block carrying nothing a field cannot hold is
 * editable.
 */
/* One class of an htb tree, as an editor carries it (10.1008): rates in
 * bits, `ceil_bits` 0 and `priority` -1 where unwritten, `parent` and `queue`
 * "" where unwritten. */
typedef struct {
	char     *name;
	char     *parent;
	long long rate_bits;
	long long ceil_bits;
	int       priority;
	char     *queue;
} ncfg_qdisc_class_entry_t;

typedef struct {
	int   present;
	int   managed;
	char *on_unmanage; /* "leave" or "down" */
	/*
	 * What kind of link this device is, and the fields that kind needs.
	 *
	 * **A virtual link is made here or it is made by hand.** A bridge, a bond,
	 * a VLAN, a veth pair, a macvlan, a VRF, a VXLAN or a tunnel is a device
	 * netcfgd creates rather than finds, and until this carried the fields
	 * there was no way to ask for one except by writing the block.
	 *
	 * Which fields mean anything depends on `kind`, and the ones that do not
	 * are empty or zero: a bridge has `members`, a VLAN has `parent` and
	 * `vlan_id`, a veth has `peer`. A kind this list does not name -- a
	 * `WireGuard` tunnel, a PPPoE session, an `OpenVPN` link -- is reported
	 * through `unmodelled`, because each carries something a form of these
	 * fields would delete.
	 */
	char *kind;
	/* bridge and bond: the links that join it, space-joined. */
	char *members;
	/* bridge. */
	int   stp;
	int   vlan_filtering;
	/* bridge, seconds except `priority`; -1 where the document states none.
	 * Read so a Save keeps them: until 2026-11-21 none was, and a bridge
	 * saved in the window lost its spanning-tree timing. */
	int   forward_delay;
	int   hello_time;
	int   max_age;
	int   ageing_time;
	int   bridge_priority;
	/* bond. */
	char *bond_mode;
	int   miimon; /* 0 where the document states none */
	char *bond_primary; /* "" where the document states none */
	/* vlan and macvlan and vxlan and tunnel: what it sits on. */
	char *parent;
	/* vlan. */
	int   vlan_id; /* -1 where there is none; 0 is a legal id */
	char *vlan_protocol;
	/* veth. */
	char *peer;
	/* macvlan. */
	char *macvlan_mode;
	/* vrf. */
	int   vrf_table;
	/* tunnel. */
	char *tunnel_mode; /* the language's word, "ds-lite", "map-e" and "464xlat" among them */
	char *tunnel_rule; /* a provider's for "map-e" and "lw4o6", where one was written */
	/* tunnel and vxlan. */
	char *local;
	char *remote; /* a tunnel's may be a host name */
	/* vxlan. */
	int   vxlan_id; /* -1 where there is none */
	int   port;
	/* tunnel, again: the two a `gre` or `sit` link may pin. */
	int   ttl;         /* 0 where the document states none */
	int   tunnel_key;  /* -1 where there is none; 0 is a legal key */
	/*
	 * wireguard.
	 *
	 * `private_key` is a reference and never the material: `@secret:wg0` as
	 * the config language spells it, so a caller shows it and writes it back
	 * without ever holding a key. Peers are their own list because each is a
	 * public key, an endpoint and a set of allowed prefixes -- and a device
	 * with one peer is as ordinary as one with six.
	 */
	char *private_key;
	int   listen_port; /* 0 where the document states none */
	int   fwmark;      /* 0 where the document states none */
	ncfg_wg_peer_t *peers;
	size_t          peer_count;
	/*
	 * pppoe and openvpn, which share a login.
	 *
	 * `password` is a reference like every other credential -- `@secret:isp`
	 * -- and `config` is the path to the `.ovpn` file `OpenVPN` already
	 * understands. netcfgd never reads that file: it is the operator's, and
	 * expressing its 253 options would be a second `OpenVPN` configuration
	 * language permanently behind the first (0046).
	 */
	char *username;
	char *password;
	char *service; /* pppoe: the provider's service name, where it needs one */
	char *ac;      /* pppoe: the access concentrator, likewise */
	char *config;  /* openvpn: the path to the operator's own file */
	/* tun and tap: who may attach to the device. Empty for one only root can
	 * attach to, which is the kernel's default. */
	char *owner;
	char *group;
	/* "tun" or "tap" -- which of the two the block asked for. The kernel
	 * reports both as `tun`, so this comes from the document and not from the
	 * link. */
	char *tun_mode;
	/* xfrm, an IPsec tunnel's device (0323): the id its SAs carry, the
	 * account the IKE daemon's updown runs as, and strongSwan's connection
	 * and child for `ncfg tunnel up` and `down` (10.864). `xfrm_if_id` is 0
	 * and the three are "" where the document states none. */
	long long xfrm_if_id;
	char     *report_writer;
	char     *xfrm_connection;
	char     *xfrm_child;
	/* openconnect, a workplace's VPN (10.1215), beside `username`, `password` and
	 * `group`: "" where the document states none, and the last three are paths. */
	char     *server;
	char     *vpn_protocol;
	char     *server_pin;
	char     *ca_cert;
	char     *client_cert;
	char     *key_file;
	/* A radio's phy (`radio { phy = ... }`), "" for any other kind. */
	char     *phy;
	/*
	 * Queueing, which is where bufferbloat is fixed.
	 *
	 * `qdisc_kind` is "" for a device the document gives no scheduler. The two
	 * rates are in bits/s, as the document holds them, 0 where none is
	 * stated. They were kbit, with a rate finer than that refused as
	 * unmodelled; carried exactly instead (10.613), so a form shows kbit and
	 * writes back the exact rate it was given when it is not changed.
	 *
	 * **The ingress rate is not on this device in the document.** Asking for
	 * one makes netcfgd build an `ifb`, redirect everything arriving here onto
	 * it and shape it there, where it has become egress -- so the number lives
	 * on the `ifb-<name>` device netcfgd synthesised. Joined back here, because
	 * the operator wrote one block and should see one block.
	 */
	char     *qdisc_kind;
	long long bandwidth_bits;
	long long ingress_bandwidth_bits;
	/* An htb tree's classes and default (10.1008), none and "" otherwise. */
	ncfg_qdisc_class_entry_t *qdisc_classes;
	size_t                    qdisc_class_count;
	char                     *qdisc_default;
	/*
	 * The bridge or bond this device is a port of, "" for none, and the VLANs
	 * it carries as a bridge port.
	 *
	 * **Membership is written from either end** -- `master` here, or the
	 * master's own `members` -- and the document holds only this end, so a
	 * port its bridge lists carries a `master` nobody wrote in its block.
	 * `master_by_members` says so: a form shows it and does not write it back,
	 * since the bridge's block is where it lives.
	 */
	char *master;
	int   master_by_members;
	/* A bridge port kept from the bridge's other isolated ports (10.912). */
	int   isolated;
	ncfg_bridge_vlan_entry_t *bridge_vlans;
	size_t                    bridge_vlan_count;
	int   mtu;         /* 0 where the document states none */
	char *mac;         /* "" where the document states none */
	/* ethtool. `speed` 0 and `duplex`/`wol` "" mean the document states none. */
	ncfg_toggle_t autoneg;
	int           speed;
	char         *duplex;
	char         *wol;
	int           rx_ring;
	int           tx_ring;
	ncfg_toggle_t gro;
	ncfg_toggle_t gso;
	ncfg_toggle_t tso;
	ncfg_toggle_t rx_checksum;
	ncfg_toggle_t tx_checksum;
	/* wifi policy, where the device has one. */
	int   has_wifi;
	char *wifi_backend;
	int   wifi_autoconnect;
	char *powersave;
	char *mac_policy;
	int   scan_randomization;
	int   wds; /* four-address mode, for a radio that is a bridge port */
	char *regdom;
	char *portal_check;
	/* modem policy, where the device has one. */
	int   has_modem;
	char *sim; /* the sources in order, space-joined */
	char *apn;
	/* The SIM PIN's secret, by name (`@secret:NAME`), "" for none (10.1045). */
	char *sim_pin;
	/* Whose nameservers the interface takes (10.1103): "lease", "context",
	 * or "" where the document does not say, which is the lease's. "" is
	 * kept apart from "lease" so a form can follow the default rather than
	 * pin it. */
	char *resolvers;
	/* Mobile data on another operator's network (10.1197): "yes", "no", or ""
	 * where the document does not say, which allows it. */
	char *roaming;
	char *unmodelled;
} ncfg_device_config_t;

void ncfg_device_config_free(ncfg_device_config_t *config);

/*
 * Read one device's configuration out of the document.
 *
 * Returns 1 on success, including for a device the document does not describe
 * -- `present` says which.
 */
int ncfg_client_device_config(ncfg_client_t *client, const char *device,
                              ncfg_device_config_t *out, char *err, size_t err_size);

/*
 * Read one interface's configuration out of the document.
 *
 * Returns 1 on success, including for an interface the document does not
 * configure -- `present` says which. Returns 0 and fills `err` when the daemon
 * cannot be asked.
 */
int ncfg_client_interface_config(ncfg_client_t *client, const char *interface,
    ncfg_interface_config_t *out, char *err, size_t err_size);

/*
 * One credential, by name. There is no field here that could carry a value,
 * which is a stronger guarantee than a rule saying not to fill one in.
 */
typedef struct {
	char *name;
	/* Whether the store actually holds it. */
	int   stored;
	/* The blocks that refer to it, joined for display: `network Cafe`. Empty
	 * for a stored secret nothing uses, which is a credential still on the
	 * machine after whatever wanted it was deleted. */
	char *used_by;
} ncfg_secret_t;

typedef struct {
	ncfg_secret_t *items;
	size_t         count;
} ncfg_secrets_t;

void ncfg_secrets_free(ncfg_secrets_t *secrets);

/*
 * The credentials this machine holds, by name and never by value. Needs
 * `view`.
 *
 * The union of what the store holds and what the configuration refers to,
 * because the two interesting faults are opposite ways round: a referenced
 * name with no file is a network that will never join -- and it fails at
 * association time with an error about the radio rather than about the missing
 * passphrase -- while a stored name nothing refers to is a credential left
 * behind.
 */
int ncfg_client_secrets(ncfg_client_t *client, ncfg_secrets_t *out, char *err, size_t err_size);

/* One statement in an explanation. */
typedef struct {
	/* What this fact is about: `desired`, `observed`, `ownership`, `guard`. */
	char *topic;
	/* The statement itself. */
	char *detail;
	/* Where it came from, where that is a place -- a config file and line, a
	 * kernel attribute, a file under /run. Empty where the fact has no place:
	 * "the kernel says so" is a source with nothing to open. */
	char *source;
} ncfg_fact_t;

typedef struct {
	/* What was asked about, as the daemon rendered it back. Not the string
	 * that was sent: the daemon normalises, and a view that echoed its own
	 * argument would be captioning the answer with the question. */
	char        *subject;
	ncfg_fact_t *items;
	size_t       count;
} ncfg_explanation_t;

void ncfg_client_explanation_free(ncfg_explanation_t *explanation);

/*
 * Why is this interface the way it is. Needs `view`.
 *
 * **netcfgd's own question, and the one thing no other client of this daemon
 * can answer.** `status` says what is; this says which line of which file
 * asked for it, what the kernel reports, who owns it and what a guard
 * refused. A window that could show the first and not the second would be a
 * prettier `ip addr`.
 *
 * Interfaces only, of the three subjects the protocol has. An address and a
 * route are reachable by the same request and are not offered here yet: what
 * a view has to hand is the row an operator selected, and every list in the
 * gui is a list of interfaces. Adding the other two is a signature change
 * when something has a route to select.
 */
int ncfg_client_explain(ncfg_client_t *client, const char *interface, ncfg_explanation_t *out,
            char *err, size_t err_size);

/*
 * Why is the internet slow (project.md 10.1195)? Needs `view`.
 *
 * Facts of any topic are what slows it, the surest first, with what to do; those of topic
 * `measured` are the numbers. The first call begins two seconds' look and sets LOOKING:
 * the caller asks again two seconds later for the answer. A daemon from before this
 * refuses it as a request it cannot read.
 */
int ncfg_client_explain_slow(ncfg_client_t *client, ncfg_explanation_t *out, int *looking, char *err,
    size_t err_size);

/*
 * Take a configuration drop-in away, by the name it was stored under. Needs
 * `root`.
 *
 * The mirror of ncfg_client_config_put(), and a name rather than a path for
 * the same reason: netcfgd chose where it went (0127), and a client that knew
 * the path would be a client keeping one.
 *
 * **An absent name is success**, as it is for the daemon: the state asked for
 * is the state that resulted. A caller that wants to know whether anything
 * was there asks before, and nothing here does.
 */
int ncfg_client_config_delete(ncfg_client_t *client, const char *name, char *err,
                  size_t err_size);

/* One configuration file, as netcfgd reads it. */
typedef struct {
	/* What config_put and config_delete call it -- the drop-in's stem, with
	 * no directory and no `.conf`. Empty for `netcfgd.conf`, which is not a
	 * drop-in and which no request can write or remove. */
	char *name;
	/* The file as a person refers to it: `netcfgd.conf` or
	 * `conf.d/thing.conf`, relative to the configuration directory. Never an
	 * absolute path, because that is a thing a client keeps and then writes
	 * to (0127). */
	char *file;
	/* The contents. */
	char *text;
	/* Whether config_delete would take it away. */
	int   removable;
} ncfg_config_file_t;

typedef struct {
	ncfg_config_file_t *items;
	size_t              count;
} ncfg_configs_t;

void ncfg_configs_free(ncfg_configs_t *configs);

/* The same, put back by itself -- the machine and the file -- unless
 * ncfg_client_confirm() follows within `seconds`. Refused, and nothing written,
 * where netcfgd has nothing to go back to (10.1057). */
int ncfg_client_config_put_confirmed(ncfg_client_t *client, const char *name, const char *text,
    int replace, unsigned seconds, char *err, size_t err_size);

/* The firewall this machine runs in iptables, as a `firewall` block. */
typedef struct {
	/* What to store, or NULL where there is nothing to
	 * take over. */
	char  *text;
	/* The drop-in to store it as. */
	char  *name;
	/* The rules with no equal, each with why, which a switch would lose. */
	char **left;
	char **left_why;
	size_t left_count;
	/* What whoever decides should know: what stays another program's, what
	 * becomes of IPv6. */
	char **notes;
	size_t note_count;
} ncfg_import_t;

void ncfg_import_free(ncfg_import_t *import);
/* Ask for it. Needs `root`; nothing is changed. */
int ncfg_client_firewall_import(ncfg_client_t *client, ncfg_import_t *out, char *err,
                                size_t err_size);

/*
 * Call a sleeping device to switch itself on (10.1189): DEVICE is its hardware address, or a name
 * or address a DHCP server there knows it by, INTERFACE where it is or NULL. The `laptop` tier.
 * 1 where it was called, which is all anybody can say.
 */
int ncfg_client_wake(ncfg_client_t *client, const char *device, const char *interface, char *err,
    size_t err_size);

/* A wireless network another program saved on this machine (10.1187). */
typedef struct {
	char *name;     /* what it is or would be called here */
	char *from;     /* the program */
	char *security; /* open, owe, psk or eap */
	char *state;    /* new, here, left, taken or refused */
	char *why;      /* of one left or refused; "" for the rest */
} ncfg_saved_elsewhere_t;

typedef struct {
	ncfg_saved_elsewhere_t *items;
	size_t                  count;
} ncfg_saved_elsewhere_list_t;

void ncfg_saved_elsewhere_free(ncfg_saved_elsewhere_list_t *list);
/*
 * Those there are; with TAKE those the COUNT of `names` lists, or all where it is 0, are
 * made netcfgd's first, and `state` says what came of each. The `laptop` tier, as
 * `wifi_add`. No passphrase is in the answer.
 */
int ncfg_client_wifi_import(ncfg_client_t *client, int take, const char *const *names, size_t count,
    ncfg_saved_elsewhere_list_t *out, char *err, size_t err_size);

/*
 * Somebody from outside let in to this machine, to view and no more (10.1077). With
 * NAME it begins; without, what came of it, which is said once. The daemon may start
 * over in between to open its port, so an ask that fails is asked again for a while.
 */
typedef struct {
	int   done;     /* let in or refused; not yet, where 0 */
	char *name;
	char *password; /* "" where they had a login already */
	char *code;
	char *note;     /* what is still to be done, "" for nothing */
	char *why;      /* refused, or "" */
} ncfg_visitor_answer_t;

void ncfg_visitor_answer_free(ncfg_visitor_answer_t *answer);
/* Needs `root`, from this machine. */
int ncfg_client_visitor_let(ncfg_client_t *client, const char *name, ncfg_visitor_answer_t *out,
    char *err, size_t err_size);

/*
 * Every configuration file netcfgd reads, in the order it reads them. Needs
 * `view`.
 *
 * **The listing netcfgd had for everything but its own configuration.** A
 * client could write a drop-in and remove one and never find out what was
 * there, which left the removal reachable only by somebody who already knew
 * the name.
 *
 * The order is the loader's, which is what makes it worth showing: a later
 * file overrides an earlier one, so the sequence is the answer to "which of
 * these two won".
 */
int ncfg_client_configs(ncfg_client_t *client, ncfg_configs_t *out, char *err, size_t err_size);

/* One configuration that stood, kept whole (10.1164). */
typedef struct {
	int64_t number;
	int64_t time;   /* seconds since the epoch */
	char   *who;    /* "" where the files were edited rather than a change asked for */
	char   *files;  /* what differed from the one before, a line each */
} ncfg_past_config_t;

typedef struct {
	ncfg_past_config_t *items;  /* the newest first */
	size_t              count;
	int                 undo;   /* whether a restore now could be given a window */
} ncfg_past_configs_t;

void ncfg_past_configs_free(ncfg_past_configs_t *past);
/* Needs `view`. */
int ncfg_client_config_history(ncfg_client_t *client, ncfg_past_configs_t *out, char *err,
    size_t err_size);

/* The one kept as NUMBER, or for 0 the configuration there is now. LEFT_OUT, which may be
 * NULL, is what it names and has not, a line each, the caller's to free. Needs `view`, and
 * uid 0 there where one of its files is closed to others. */
int ncfg_client_config_snapshot(ncfg_client_t *client, int64_t number, ncfg_snapshot_t *out,
    char **left_out, char *err, size_t err_size);

/* The one kept as NUMBER put back, or, with NUMBER 0, the whole of SET; undone unless
 * ncfg_client_confirm() follows within SECONDS, for which 0 is no window. Needs `root`. */
int ncfg_client_config_restore(ncfg_client_t *client, int64_t number, const ncfg_snapshot_t *set,
    unsigned seconds, char *err, size_t err_size);

/*
 * Write what this machine is running into a profile, and select it. Needs
 * `root`.
 *
 * A verb rather than a write of a rendered file, and not only because netcfgd
 * owns where a profile lives: the caller does not have the text. What gets
 * written is the effective document rendered back out, which only the machine
 * holding it can produce.
 *
 * `replace` overwrites a profile that exists. Without it that is refused,
 * because an existing profile is somebody's work.
 *
 * The network is not reconfigured by this -- the running configuration is what
 * was just saved -- but the selection moves, so the machine is on the new
 * profile afterwards.
 */
int ncfg_client_profile_save(ncfg_client_t *client, const char *name, int replace, char *err,
                             size_t err_size);

/*
 * The host-wide policy the configuration declares. Needs `view`.
 */
int ncfg_client_globals(ncfg_client_t *client, ncfg_globals_t *out, char *err, size_t err_size);

/*
 * Every hook on every interface, in interface order. Needs `view`.
 */
int ncfg_client_hooks(ncfg_client_t *client, ncfg_hooks_t *out, char *err, size_t err_size);

/*
 * The same hooks with their scripts. Needs `root`.
 *
 * A heavier tier than the listing above, and deliberately: what this returns
 * is a program netcfgd runs as root, out of a file the materialiser keeps at
 * 0700 because nobody else needs to read it. A client that only wants to show
 * what runs and when asks `ncfg_client_hooks`; this is for one that offers to
 * change it, which is `root` to save in any case.
 */
int ncfg_client_hook_scripts(ncfg_client_t *client, ncfg_hook_scripts_t *out, char *err,
                             size_t err_size);

/*
 * The modem devices, their SIM order, and which source is in use. Needs
 * `view`.
 *
 * Asked of the daemon rather than assembled here, for the reason
 * `ncfg_client_probes` gives and one more: the order comes from the document
 * and the choice is runtime state under /run, and a client joining those two
 * would be a second copy of a rule that belongs to the daemon.
 *
 * There is deliberately no call to *choose* a source. Which one is in use is
 * netcfgd's answer to a failing probe, and letting a client pin it is a design
 * question about what happens to the fallback afterwards.
 */
int ncfg_client_modems(ncfg_client_t *client, ncfg_modems_t *out, char *err,
                       size_t err_size);

/*
 * The stations associated with the access point on `interface`, sorted by
 * address, as `ncfg wifi clients` shows them. Needs `view` -- which is
 * other people's hardware addresses, signal strengths and, with a DHCP
 * server, their devices' names: the socket protocol's own warning applies.
 */
/* The join button of the access point on `interface` (10.1183): pressed where `press`, and
 * into `state` what came of it -- "waiting", "joined", "expired", "overlap", "failed" or
 * "idle" -- with who joined in `station`, or "". 0 where the daemon refuses, and why. */
int ncfg_client_wifi_button(ncfg_client_t *client, const char *interface, int press, char *state,
    size_t state_size, char *station, size_t station_size, char *err, size_t err_size);

int ncfg_client_ap_stations(ncfg_client_t *client, const char *interface, ncfg_stations_t *out,
                            char *err, size_t err_size);

/*
 * The profiles netcfgd can see, and which one is chosen. Needs `view`.
 *
 * Asked of the daemon rather than read off the disk, for the reason
 * `ncfg_client_probes` gives: a client listing its own /etc/netcfgd/profile
 * would be showing the machine it runs on while configuring a different one,
 * and would then offer to switch that machine to a profile it does not have.
 *
 * Choosing one is not a verb of its own -- it is `ncfg_client_config_put` of a
 * drop-in named "90-profile", which is an ordinary configuration write and
 * needs `root` like any other.
 */
int ncfg_client_profiles(ncfg_client_t *client, ncfg_profiles_t *out, char *err,
                         size_t err_size);

/*
 * Choose a profile, or stop using one. `name` NULL means stop. Needs `root`.
 *
 * **A verb rather than a write of a known filename.** netcfgd owns the drop-in
 * the selection lives in; a client that spelled that name would be a second
 * copy of it, going stale the day the name changes in a client nobody
 * rebuilt. A name with no profile directory is refused by the daemon, which is
 * the machine that would have to read it.
 *
 * The network is reconfigured as soon as this returns: netcfgd reconciles a
 * changed configuration on its own. There is no later step at which somebody
 * gets to look, so ask before calling it.
 */
int ncfg_client_profile_set(ncfg_client_t *client, const char *name, char *err,
                            size_t err_size);

/*
 * Delete a profile `ncfg_client_profile_save` made (10.801). Needs `root`.
 * The daemon refuses the one in use, a shipped one and one written by hand;
 * one already gone is success, as for config_delete.
 */
int ncfg_client_profile_delete(ncfg_client_t *client, const char *name, char *err,
                   size_t err_size);

/*
 * The link-detection scripts netcfgd can see. Needs `view`.
 *
 * **Asked of the daemon rather than read off the disk, and that is the whole
 * point.** A client only ever talks to netcfgd; these files belong to the
 * machine netcfgd runs on. A client that listed its own /etc/netcfgd/probe
 * would be showing the machine it is running on while configuring a different
 * one -- and would then save an edit of one machine's script onto another.
 *
 * The text comes with the listing: they are a few hundred bytes each, and a
 * second round trip per script would buy nothing and would mean a list and a
 * body that could disagree.
 */
int ncfg_client_probes(ncfg_client_t *client, ncfg_probes_t *out, char *err, size_t err_size);

/*
 * Write a link-detection script, through the daemon.
 *
 * `name` is a plain filename; netcfgd chooses the directory
 * (`/etc/netcfgd/probe`) and a name carrying a separator is refused, because
 * otherwise the caller would be choosing where an executable lands.
 *
 * **Needs root on this machine, not merely the `root` tier.** A probe is a
 * program netcfgd runs as root on an interval, which is the most dangerous
 * payload this socket carries -- more than the privileged *productions*
 * `config_put` is checked for, since those name a program and this one is the
 * program. A site that opened `root` to a group has not thereby granted this.
 *
 * It exists rather than letting a client write the file because that is 0127:
 * a client cannot write system files, and system configuration cannot live
 * under a user.
 */
int ncfg_client_probe_put(ncfg_client_t *client, const char *name, const char *text, int replace,
    char *err, size_t err_size);

int ncfg_client_secret_put(ncfg_client_t *client, const char *name, const char *value,
               int replace, char *err, size_t err_size);

/*
 * The wireless half, on one named interface.
 *
 * `interface` is quoted rather than interpolated on the way out, for the reason
 * ncfg_client_quote() exists: a name is not guaranteed to be a bare word.
 *
 * A scan takes as long as a scan takes -- seconds, on a real radio, because the
 * card has to visit the channels. That is the caller's problem to present and
 * not this layer's to hide behind a cache: a stale list of access points is a
 * list of places that may no longer be there.
 *
 * ncfg_client_wifi_connect() names the network by its **id in the document**,
 * never by SSID and never with a credential. That is decision 0013's boundary
 * expressed as a signature: this call cannot be used to join something the
 * configuration does not already describe, so it stays inside the `laptop` tier,
 * and no passphrase ever crosses this interface in either direction (0029,
 * 0031). Joining something new is writing a config file (0069) and is not a
 * socket operation at all.
 */
/*
 * One radio, and whether netcfgd has been given it.
 *
 * `activated` is a `device` block with a `wifi` section and no
 * `managed = false`: netcfgd's own record of being asked to manage the radio.
 * `supplicant` is whether a supplicant answers on it.
 *
 * THE THIRD STATE IS THE ONE THAT MATTERS
 *   Not activated with a supplicant answering means **another manager holds
 *   this radio** -- NetworkManager, most often. netcfgd declines those rather
 *   than taking them, so offering an "activate" that cannot work would waste
 *   somebody's afternoon. A client showing these should say who to stop.
 *
 * `supplicant` is netcfgd's answer rather than the machine's: the probe is a
 * connect to a socket wpa_supplicant gives to one group, so a daemon running
 * as an ordinary user reports 0 for one that is plainly there. That is the
 * right answer to "can netcfgd reach it", which is what a client needs.
 */
typedef struct {
	char *interface;
	int   activated;
	int   supplicant;
} ncfg_radio_t;

typedef struct {
	ncfg_radio_t *items;
	size_t        count;
} ncfg_radios_t;

void ncfg_radios_free(ncfg_radios_t *radios);

/*
 * The radios this machine has, whether or not netcfgd manages them.
 *
 * Every wireless interface the kernel reports, because the list exists so that
 * somebody can turn one on: a list of only the ones already on could not offer
 * that. Needs `view`.
 */
int ncfg_client_radios(ncfg_client_t *client, ncfg_radios_t *out, char *err, size_t err_size);

/*
 * A wireless network the configuration describes, in range or not.
 *
 * **Distinct from a scan, and that is the whole point.** `ncfg_client_wifi_scan`
 * answers "what is around me", and every screen built on it can only show a
 * configured network while it happens to be broadcasting. An operator asking
 * "which networks do I have saved" is asking about the document, and before
 * this there was nowhere to read that: no client call, no `ncfg` subcommand
 * and no pane. The answer came from the compiled document, which is the only
 * place it is -- the same route `ncfg_client_confirm_default` takes.
 *
 * `ssid` is lowercase hex for the reason it is everywhere else here: an SSID
 * is 0..32 arbitrary octets and need not be text. Pass it through
 * ncfg_access_point_display() with `named` set from whether `name` is
 * non-empty, so that one rule spells these for every screen.
 *
 * `metric` is the document's, and lower wins. There is deliberately no second
 * ranking beside it: a network used to carry a higher-wins `priority` as well,
 * and a screen showing both had to explain each in terms of the other (0154).
 */
typedef struct {
	char *id;          /* the network's id in the document; how to name it */
	char *name;        /* the SSID as text, "" when it is not text */
	char *ssid;        /* lowercase hex; always present */
	char *security;
	/* The PSK generation this network pins -- "wpa2", "wpa3" -- or NULL for
	 * one that accepts both, and for every kind that is not a PSK. */
	char *proto;    /* "psk", "eap", "open", "owe", or "" if unstated */
	/*
	 * The secret this network refers to, or "" where it needs none.
	 *
	 * **A reference, not a presence.** The document says the network wants
	 * `@secret:<name>`; whether that file exists is an observed fact and this
	 * comes from the compiled document. So a client may say a credential is
	 * *configured* and must not say it is *stored* -- the two differ exactly
	 * when a network was written and its passphrase never was, which is the
	 * case decision 0031 answers by asking an agent.
	 *
	 * Which key it came from depends on the security: `psk` for a passphrase,
	 * `password` for the inner one of an enterprise network, `private_key` for
	 * a certificate. A client showing dots does not need to care; one naming
	 * the reference does.
	 */
	char *credential;
	/*
	 * How this network ranks against every other link, or negative where the
	 * document names none.
	 *
	 * **Lower wins**, and it is a route metric on the same scale as an
	 * interface's `preference`: while the radio is on this network, its
	 * interface's routes take this number instead of the interface's own
	 * (0153). It also decides which network to join, a job a separate
	 * higher-wins `priority` used to do until 0154 collapsed the two.
	 *
	 * Negative rather than 0 for absent, because 0 is a legal metric and the
	 * best one -- a client that conflated them would show every unranked
	 * network as beating every cable.
	 */
	int   metric;
	int   autoconnect; /* whether it may be joined without being asked */
	int   hidden;      /* whether the document says it does not broadcast */
	/*
	 * Whether the document says this network's data costs money.
	 *
	 * A boolean here and a tri-state in NetworkManager, which is the
	 * difference worth knowing at the boundary rather than at the screen: an
	 * operator who wrote `metered = false` said something, and a reader that
	 * reported it as unknown would have a desktop guess at it instead.
	 */
	int   metered;
	/*
	 * **A network's own addressing, routes and resolution**, in the document's
	 * order and in the same shapes `ncfg_interface_config_t` carries them --
	 * the same three readers fill both, because they are the same keys of the
	 * same document.
	 *
	 * They were absent until 2026-10-20, and the `show` response had carried
	 * them all along: an editor could read a network's name, its security and
	 * its ranking and nothing about what it configures, so a client that
	 * composed a block from what it could see wrote one with the addressing
	 * deleted. That is the fault `unmodelled` exists to prevent on an
	 * interface, reached on a network by a shorter road -- the field was not
	 * missing from the form, the form could not ask for it.
	 *
	 * `sources` is empty for a network that states no addressing, which is the
	 * common case: a network usually leaves it to the interface it joins on.
	 */
	ncfg_address_source_t *sources;
	size_t                 source_count;
	ncfg_route_t          *routes;
	size_t                 route_count;
	ncfg_dns_scope_t       dns;
	/*
	 * The credential's reference **as the language writes it** --
	 * `@secret:home`, `@secret:keyring:eduroam` -- for a PSK's passphrase or
	 * an EAP network's password, "" where there is none (doc/journal.md 10.611).
	 * `credential` above is the bare name, which loses the provider and so
	 * cannot be written back: an editor that rebuilt the reference from the
	 * network's id repointed every network whose secret had another name.
	 */
	char                  *credential_reference;
	/*
	 * An enterprise network's 802.1X configuration, each "" where unset:
	 * `eap_method` is `peap`, `ttls`, `tls` or `pwd`; the three certificate
	 * sources are as the language writes them, a path or an `@secret:`
	 * reference (10.611).
	 */
	/* The access points it is pinned to, space-joined, "" for any; and
	 * roaming, where `roam` is set, with its threshold and intervals
	 * (10.612). */
	char                  *bssid;
	int                    roam;
	int                    roam_signal;
	int                    roam_interval;
	int                    roam_slow_interval;
	char                  *eap_method;
	char                  *identity;
	char                  *anonymous_identity;
	char                  *phase2;
	char                  *domain_suffix_match;
	char                  *ca_cert;
	char                  *client_cert;
	char                  *private_key;
	/*
	 * What the network dialog has no field for, comma-joined, by the
	 * interface editor's rule: only what a save would delete. Empty for a
	 * network that dialog can write back whole. It named a pinned `bssid`,
	 * `roam`, routes, DNS, addressing beyond one DHCP source and `hooks`
	 * (10.606); each is a field now (10.612, 10.615, 10.616), and what is
	 * left is what the language cannot write.
	 */
	char                  *unmodelled;
	/* How many hooks the network declares. The bodies are `root` and come
	 * from `ncfg_client_hook_scripts`, which names the network; this is the
	 * count a dialog checks them against (10.616). */
	size_t                 hook_count;
} ncfg_saved_network_t;

/*
 * One access point this machine offers, and whether it is on the air.
 *
 * **The other half of wifi, and the one no client could see.** A `network`
 * block is somewhere this machine joins; an `access_point` block is a network
 * it *runs* -- netcfgd generates hostapd's configuration and starts it. The
 * document has carried the block since M4 and no window could show one.
 *
 * Configuration and observation, joined: `running` and `answering` come from
 * the backend, and `on_band` and `on_channel` are what hostapd was actually
 * started with -- which is not always what the document asks for, because a
 * channel can be refused or a band unsupported and hostapd chooses.
 */
typedef struct {
	char *id;
	char *name; /* the SSID as text, "" when it is not text */
	char *ssid; /* lowercase hex; always present */
	char *device;
	char *security;   /* "psk", "eap", "open", "owe" */
	char *credential; /* the `@secret:` reference, or "" where it needs none */
	/* A passphrase's generation, "wpa2", "wpa3" or "wpa2_wpa3"; "" where
	 * there is no passphrase. Read since 10.631: without it a save turned a
	 * WPA3-only access point into one that takes WPA2 again. */
	char *proto;
	char *band;       /* "2.4", "5", "6", or "" where the document says nothing */
	char *regdom;
	/* -1 where the document names none: 0 is not a channel, but a client that
	 * showed one would be inventing a choice netcfgd leaves to hostapd. */
	int   channel;
	int   hidden;
	/* "allow", "deny" or "" for an access point that talks to everyone. */
	char *acl_policy;
	/* What the block's list says, space-joined: its addresses, and any
	 * `@host_list:NAME` it names (10.591) -- the form an editor writes back,
	 * not the resolved set hostapd holds. */
	char *stations;
	/* The running half. `started_band` and `started_channel` are what hostapd
	 * took, which is the answer to "why is it not on channel 36". */
	int   running;
	int   answering;
	char *started_band;
	int   started_channel;
	/* The radio's shape and what it tells stations (10.607): `width` in MHz,
	 * -1 where the document leaves it to the channel; `steering` set where
	 * the block has one, with `steering_signal` 0 for no signal threshold. */
	int   width;
	int   neighbour_reports;
	int   wds;
	/* Whether its stations are kept from one another (10.648). */
	int   isolate_stations;
	/* Whether a device may join by its button (10.1183). */
	int   join_button;
	int   steering;
	int   steering_signal;
	int   steering_band;
	/* Fast roaming (802.11r) with its domain and the key's reference as the
	 * language writes it, and the neighbours an operator listed (10.612). */
	int   fast_roaming;
	char *mobility_domain;
	char *roaming_key;
	ncfg_neighbour_entry_t *neighbours;
	size_t                  neighbour_count;
	ncfg_ap_key_entry_t    *keys;
	size_t                  key_count;
	/* A RADIUS access point's server, its port (-1 for the default) and its
	 * VLANs as `ID=BRIDGE` words, space-joined (10.947, 10.950); the secret's
	 * reference is `credential`. Empty, -1 and empty for any other. */
	char *radius_server;
	int   radius_port;
	char *radius_vlans;
	char *client_ca; /* a `login`'s: who signs the devices' certificates (10.956) */
	/* What the access point dialog has no field for, comma-joined, as on a
	 * saved network: fast roaming with its domain and key, and `neighbour`
	 * blocks (doc/journal.md 10.606). Empty for one the dialog can write back
	 * whole. */
	char *unmodelled;
} ncfg_access_point_config_t;

typedef struct {
	ncfg_access_point_config_t *items;
	size_t                      count;
} ncfg_access_points_t;

void ncfg_access_points_free(ncfg_access_points_t *points);

/*
 * Every access point the configuration describes, with what is running joined
 * on. Empty for a machine that offers none, which is most of them.
 */
int ncfg_client_access_points(ncfg_client_t *client, ncfg_access_points_t *out, char *err,
                              size_t err_size);

typedef struct {
	ncfg_saved_network_t *items;
	size_t                count;
} ncfg_saved_networks_t;

void ncfg_saved_networks_free(ncfg_saved_networks_t *networks);

/*
 * Every wireless network the configuration describes. Needs `view`.
 */
int ncfg_client_saved_networks(ncfg_client_t *client, ncfg_saved_networks_t *out, char *err,
    size_t err_size);

/*
 * What the configuration says about name resolution, and whether it is on.
 *
 * **`mode` is `none` unless a document says otherwise, and `none` means
 * netcfgd does not touch resolution at all.** That default is right -- it is
 * the correct answer on a machine where something else owns
 * /etc/resolv.conf -- and it is invisible: a machine whose resolv.conf was
 * written by a NetworkManager that has since been stopped keeps working off a
 * stale file, and nothing anywhere says netcfgd is deliberately not managing
 * it. That was a real report, from an operator whose DHCP was fine and whose
 * DNS never updated, and the fault was that no screen could show this field.
 *
 * `managing` is the observed half rather than the configured one: whether
 * netcfgd currently holds any resolver state. A `mode` that is not `none`
 * with `managing` zero is a configuration that has not taken effect yet.
 */
typedef struct {
	char  *mode;         /* "none", "write_resolv_conf", "resolved", ... */
	/* The configured servers as the language writes them, `address:port#name`. */
	char **servers;
	size_t server_count;
	char **search;
	size_t search_count;
	/* The routing domains, space-joined as the language writes them, `~`
	 * before an exclusive one; "" for none. */
	char  *domains;
	char  *transport;    /* "plain" or "tls"; "" where unstated */
	char  *dnssec;       /* "no", "allow" or "yes"; "" where unstated */
	int    managing;     /* netcfgd holds resolver state right now */
	/*
	 * What the global `dns` block holds that the tab cannot write back --
	 * resolv.conf's `options` -- comma-joined, empty where
	 * there is none. A tab that saved the block without them would delete
	 * them, so it refuses instead.
	 */
	char  *unmodelled;
	/*
	 * **What resolution is using now**, from the observation rather than the
	 * document -- the same split `managing` is about, carried through to the
	 * values. A screen that shows the configured list shows what was asked
	 * for, and 0007's whole point is that a machine's scopes can resolve to
	 * something else: the globals policy here is what `resolv.conf` says.
	 *
	 * Empty where netcfgd holds no resolver state, which is what `managing`
	 * being 0 means. The two are read from one answer.
	 */
	char **applied_servers;
	size_t applied_server_count;
	char **applied_search;
	size_t applied_search_count;
} ncfg_dns_t;

void ncfg_dns_free(ncfg_dns_t *dns);

/*
 * How name resolution is configured, and whether netcfgd is doing it.
 * Needs `view`.
 */
int ncfg_client_dns(ncfg_client_t *client, ncfg_dns_t *out, char *err, size_t err_size);

/*
 * Take a radio on, or hand it back.
 *
 * Needs the `laptop` tier rather than `root`, and the reason is the shape of
 * this call. What activation writes is a `device` block, and a client that
 * sent one as *text* would be sending configuration -- which is remote code
 * execution and is `root`. An interface name and a flag can name no hook, no
 * path, so the message bounds what it can ask for.
 */
int ncfg_client_radio_set(ncfg_client_t *client, const char *interface, int activate, char *err,
              size_t err_size);

/*
 * Write the `uplink` group a laptop wants: the cable while one is in, the
 * wifi when not (10.1038). The daemon composes it from its own document, and
 * refuses a machine that routes for others -- so, like radio_set, the request
 * carries nothing and sits at the `laptop` tier.
 */
int ncfg_client_uplink_make(ncfg_client_t *client, char *err, size_t err_size);

/*
 * Share this machine's internet over a wifi it runs (10.1163): a network NAME, by
 * PASSPHRASE, on INTERFACE or, that NULL, the radio the daemon finds free, whose
 * stations are GUESTS -- the internet and nothing else -- or of the household.
 * The daemon composes and writes all of it or none, and takes it back in SECONDS
 * unless confirmed; 0 is no such window. `admin`, for it writes the firewall.
 */
int ncfg_client_wifi_share(ncfg_client_t *client, const char *name, const char *passphrase,
    int guests, const char *interface, unsigned seconds, char *err, size_t err_size);

/*
 * Bring an IPsec tunnel up, or take it down: `ncfg tunnel up|down` (10.864).
 *
 * The daemon asks strongSwan for the `connection` and `child` the tunnel's
 * `xfrm` block names, and answers once it has asked -- not once the tunnel is
 * up, which strongSwan reports through the tunnel's addressing. `laptop` tier,
 * for radio_set's reason: an interface name and a flag, and nothing else. A
 * device that is not a tunnel is refused, by name.
 */
int ncfg_client_tunnel_set(ncfg_client_t *client, const char *interface, int activate, char *err,
               size_t err_size);

/*
 * A firewall slot's member written live (0340): `address` added to (`add` 1)
 * or removed from `slot`, at once and without an apply. `lifetime` is "30m"
 * and the like, or NULL for the slot's own. `root` tier: who is let through
 * or kept out is the firewall. A name the configuration does not open as a
 * slot is refused by the daemon, by name.
 */
int ncfg_client_slot_set(ncfg_client_t *client, const char *slot, const char *address, int add,
    const char *lifetime, char *err, size_t err_size);

int ncfg_client_wifi_scan(ncfg_client_t *client, const char *interface, ncfg_scan_t *out,
              char *err, size_t err_size);
int ncfg_client_wifi_status(ncfg_client_t *client, const char *interface,
                ncfg_wifi_status_t *out, char *err, size_t err_size);
int ncfg_client_wifi_connect(ncfg_client_t *client, const char *interface, const char *network,
                 char *err, size_t err_size);
/* Every Wi-Fi radio of that machine on, or off as flight mode has it (10.1196). `laptop`. Off
 * is refused over the network where Wi-Fi is the machine's way to it. */
int ncfg_client_wifi_switch(ncfg_client_t *client, int on, char *err, size_t err_size);

int ncfg_client_wifi_disconnect(ncfg_client_t *client, const char *interface, char *err,
                size_t err_size);

/*
 * Forget a configured network: its block, and its credential with it.
 *
 * The mirror of ncfg_client_wifi_add(), and it was missing -- so a gui could
 * offer "add" and had nothing to offer for "forget". What existed was
 * config_delete naming `wifi-<id>`, which is netcfgd's own file layout, and a
 * client that spells that is a client keeping a path (0127).
 *
 * `id` is the network's id in the document, the same one wifi_connect() takes
 * -- never an SSID, and never a path. The daemon removes the credential when
 * nothing else refers to it and keeps it when something does; neither is
 * reported here, because what a client shows for it is the secrets list,
 * where a credential left behind is already named as the fault it is.
 *
 * `laptop` tier, for 0124's reason: the message carries an id and nothing else,
 * so its shape is what bounds it.
 */
int ncfg_client_wifi_forget(ncfg_client_t *client, const char *id, char *err, size_t err_size);

/* Whether `why`, from a join that failed, says that the password was wrong, so that
 * somebody can be asked for it again (10.1201). */
int ncfg_client_wifi_password_refused(const char *why);

/* Another password for a network that is here, a passphrase or an enterprise one's (10.1191). The
 * `laptop` tier, as adding it was. */
int ncfg_client_wifi_password(ncfg_client_t *client, const char *id, const char *password, char *err,
    size_t err_size);

/*
 * Remove a stored credential, by name.
 *
 * **`root`, and that is the whole of what guards it.** The protocol says so
 * where the request is defined: unlike a store, this refuses nothing and asks
 * nothing twice, because replacing is recoverable by whoever knows the value
 * and removing is not (0042). A caller offering a button for it owns the
 * confirmation.
 *
 * An absent name is success, as it is for the daemon: the state asked for is
 * the state that resulted.
 */
int ncfg_client_secret_delete(ncfg_client_t *client, const char *name, char *err,
                  size_t err_size);

/*
 * One stored credential's value, for the `root` tier on the daemon's own
 * machine (0328, amending 0075).
 *
 * On success `*value` is a NUL-terminated copy the caller hands to
 * ncfg_client_secret_value_free(), which wipes it; on failure it is NULL and
 * `err` holds the daemon's sentence -- which, for a caller below `root` or one
 * arriving from off the machine, is the refusal. A value holding a NUL byte is
 * refused here rather than handed back short.
 *
 * **Ask ncfg_client_tiers() first** and offer the control only to `root`:
 * the daemon refuses everybody else, and a button that always fails is worse
 * than none. What the parsed answer leaves in this library's own buffers is
 * not wiped; the caller's copy is.
 */
int ncfg_client_secret_get(ncfg_client_t *client, const char *name, char **value, char *err,
               size_t err_size);
void ncfg_client_secret_value_free(char *value);

/*
 * What an operator has agreed to, beyond the plan itself.
 *
 * Two lists and never a flag, which is netcfgd's own shape: `ncfg` spells these
 * `--allow-disruption IFACE` and `--strand-credentials DEV`, both repeatable and
 * "deliberately not a blanket --force". They consent to different things and a
 * client that ran them together would be offering one decision where the daemon
 * asks two -- an operator who accepted a brief outage on one interface has not
 * agreed to leave a private key on another.
 *
 * Empty is the ordinary case: a plan with no refusals needs neither.
 */
typedef struct {
	const char *const *disrupt; /* interfaces a guard is refusing */
	size_t             disrupt_count;
	const char *const *strand; /* devices whose credential would be left behind */
	size_t             strand_count;
} ncfg_consent_t;

/*
 * Apply, with a confirm window in seconds or 0 for none.
 *
 * The window is a parameter and not a default because it is a decision: a
 * change that cuts off the person making it is what commit-confirm exists for,
 * and a client that always armed one would make an operator confirm every
 * trivial apply -- while one that never did would let a bad change lock
 * somebody out of their own router. The screen asks.
 *
 * `consent` may be NULL, which means none was given and is what a plan with no
 * refusals passes. It is a separate argument rather than a field on the plan
 * because it is the operator's answer and not the daemon's question: the plan
 * says what is refused, and this says which of those the person at the screen
 * has agreed to. Sending back a mutated plan would blur which of the two said
 * what.
 */
int ncfg_client_apply(ncfg_client_t *client, unsigned confirm_seconds,
              const ncfg_consent_t *consent, ncfg_journal_t *out, char *err,
              size_t err_size);
int ncfg_client_confirm(ncfg_client_t *client, char *err, size_t err_size);
int ncfg_client_revert(ncfg_client_t *client, char *err, size_t err_size);

/* ----------------------------------------------------------------- monitor
 *
 * A stream, on a connection of its own.
 *
 * `monitor` turns a connection into a stream and it never goes back, so it
 * cannot share the one requests use -- the daemon reads requests from a
 * connection in a loop until this arrives, and after it the connection only
 * carries events.
 *
 * The file descriptor is exposed because a UI has an event loop already and
 * this library must not own one: Qt watches the descriptor and calls
 * ncfg_monitor_next when it is readable, and an ncurses client would put it in
 * its own poll set. A library that ran its own thread here would be a library
 * that decides how the program is structured.
 */
typedef struct ncfg_monitor ncfg_monitor_t;

ncfg_monitor_t *ncfg_monitor_open(const char *socket_path, char *err, size_t err_size);
void ncfg_monitor_close(ncfg_monitor_t *monitor);

/* Watchable, and never written to by the caller. */
int ncfg_monitor_fd(const ncfg_monitor_t *monitor);

/*
 * The next event, if a whole one has arrived.
 *
 * Returns 1 and fills `out` for an event, 0 when the descriptor has no
 * complete line waiting (which is the ordinary answer and not an error), and
 * -1 with `err` when the stream is gone -- which a UI shows rather than
 * hides, since a monitor that silently stopped would leave a pane looking
 * merely quiet.
 *
 * Never blocks. The descriptor is non-blocking and a partial line is kept for
 * the next call.
 */
int ncfg_monitor_next(ncfg_monitor_t *monitor, ncfg_event_t *out, char *err, size_t err_size);

/*
 * Escape a string into a JSON string literal, quotes included.
 *
 * Needed the moment a request carries an interface name, and an interface name
 * is not a safe thing to interpolate: netcfgd's own model says an SSID is
 * arbitrary octets (project.md sec 2.1), and a name with a quote in it would
 * otherwise produce a request that means something else. Returns the number of
 * bytes written, or 0 if it would not fit.
 */
size_t ncfg_client_quote(const char *text, char *out, size_t out_size);

#endif /* NCFG_CLIENT_H */
