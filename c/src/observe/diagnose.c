/*
 * diagnose.c -- "why is there no internet?", answered for somebody who knows
 * no networking (project.md 10.1152).
 *
 * WHAT IT DOES
 *   Walks from the bottom -- the adapter, its radio, its cable, the network it
 *   joined, its address, its router, the name server, a sign-in page, the
 *   operator's own check -- and names the first step that is broken and what
 *   to do about it. Each step needs the ones before it, so the first is the
 *   one to mend and the rest is noise until it is.
 *
 * WHICH LINK IT WALKS
 *   The one carrying the traffic, where there is one. Where there is none, the
 *   one that got furthest of those meant to: a laptop whose cable is out and
 *   whose radio is on no network is told of the radio, and a router whose WAN
 *   cable is out is told of the WAN, not of the LAN that has an address and is
 *   meant to have no way out.
 *
 * WHAT IT WILL NOT SAY
 *   That the internet works. netcfgd asks no address the operator did not name
 *   (0061, 0095), so past the router it knows only what a `portal_check` or a
 *   `probe` found, and where neither is there it says what was not checked.
 */
#include "ncfg/observe.h"

#include "ncfg/portal.h"

#include "observe_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A sentence of it: names and one address in a line or two of words. */
#define SENTENCE_MAX 640

/* A link's name in a sentence. */
#define NAME_MAX_TEXT 160

typedef struct {
	int  step;
	char interface[64];
	char what[SENTENCE_MAX];
	char advice[SENTENCE_MAX];
} finding_t;

/* Everything the walk reads, so that no helper takes four arguments. */
typedef struct {
	const ncfg_observed_t     *observed;
	const ncfg_connectivity_t *verdict;
	const ncfg_document_t     *document;
} seen_t;

static int same(const char *one, const char *other)
{
	return one && other && strcmp(one, other) == 0;
}

static void say(char *out, const char *format, ...) __attribute__((format(printf, 2, 3)));

/* A sentence cut where it is too long, and on one line: a probe's own words
 * are a program's output, and a control character in one is not for a
 * terminal. */
static void say(char *out, const char *format, ...)
{
	va_list args;
	size_t  at;

	va_start(args, format);
	(void)vsnprintf(out, SENTENCE_MAX, format, args);
	va_end(args);
	for (at = 0; out[at]; at++) {
		if ((unsigned char)out[at] < 0x20u || out[at] == 0x7f) {
			out[at] = ' ';
		}
	}
}

/* ------------------------------------------------------------------------ *
 * What a link has, and is for
 * ------------------------------------------------------------------------ */

static const ncfg_interface_t *asked_of(const seen_t *seen, const char *name)
{
	size_t at;

	for (at = 0; seen->document && at < seen->document->interface_count; at++) {
		if (same(seen->document->interfaces[at].name, name)) {
			return &seen->document->interfaces[at];
		}
	}
	return NULL;
}

static int asks_for_a_lease(const ncfg_interface_t *interface)
{
	size_t at;

	for (at = 0; interface && at < interface->addressing_count; at++) {
		int kind = interface->addressing[at].kind;

		if (kind == NCFG_ADDRESS_SOURCE_DHCP4 || kind == NCFG_ADDRESS_SOURCE_DHCP6) {
			return 1;
		}
	}
	return 0;
}

/* Whether the document gives this interface a way out: an address somebody
 * else hands it, or a default route of its own. */
static int is_to_lead_out(const ncfg_interface_t *interface)
{
	size_t at;

	for (at = 0; at < interface->addressing_count; at++) {
		int kind = interface->addressing[at].kind;

		if (kind == NCFG_ADDRESS_SOURCE_DHCP4 || kind == NCFG_ADDRESS_SOURCE_DHCP6 ||
		    kind == NCFG_ADDRESS_SOURCE_SLAAC || kind == NCFG_ADDRESS_SOURCE_REPORTED) {
			return 1;
		}
	}
	for (at = 0; at < interface->route_count; at++) {
		if (same(interface->routes[at].destination, "default")) {
			return 1;
		}
	}
	return 0;
}

static int runs(const seen_t *seen, const char *name, int kind)
{
	size_t at;

	for (at = 0; at < seen->observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &seen->observed->backends[at];

		if (backend->kind == kind && backend->running && same(backend->interface, name)) {
			return 1;
		}
	}
	return 0;
}

/* Whether a link is where others get their way out from this machine: an
 * access point, or a network it hands addresses to. */
static int serves(const seen_t *seen, const char *name)
{
	const ncfg_interface_t *asked = asked_of(seen, name);
	size_t                  at;

	if (asked && (asked->dhcp_server || asked->advertise)) {
		return 1;
	}
	for (at = 0; seen->document && at < seen->document->access_point_count; at++) {
		if (same(seen->document->access_points[at].device, name)) {
			return 1;
		}
	}
	return runs(seen, name, NCFG_BACKEND_ACCESS_POINT) ||
	    runs(seen, name, NCFG_BACKEND_DHCP_SERVER) ||
	    runs(seen, name, NCFG_BACKEND_ROUTER_ADVERT);
}

/* An address that leaves its own wire: not the one a machine gives itself
 * where nobody answered. */
static int has_address(const seen_t *seen, const char *name)
{
	size_t at;

	for (at = 0; at < seen->observed->address_count; at++) {
		if (same(seen->observed->addresses[at].interface, name) &&
		    ncfg_portal_is_routable(seen->observed->addresses[at].address)) {
			return 1;
		}
	}
	return 0;
}

static int is_way_out(const ncfg_observed_route_t *route, const char *name)
{
	return same(route->destination, "default") && same(route->interface, name);
}

static int has_way_out(const seen_t *seen, const char *name)
{
	size_t at;

	for (at = 0; at < seen->observed->route_count; at++) {
		if (is_way_out(&seen->observed->routes[at], name)) {
			return 1;
		}
	}
	return 0;
}

static int address_is_enough(const seen_t *seen)
{
	return seen->document &&
	    seen->document->globals.connectivity.requires_ == NCFG_REQUIRES_ADDRESS;
}

/* ------------------------------------------------------------------------ *
 * The steps a link of its own can break at
 * ------------------------------------------------------------------------ */

static int broken_at(const seen_t *seen, const char *name)
{
	const ncfg_observed_link_t *link = ncfg_observed_link(seen->observed, name);

	if (!link) {
		return NCFG_STEP_INTERFACE;
	}
	if (link->rfkill && ncfg_rfkill_blocked(link->rfkill)) {
		return NCFG_STEP_RADIO;
	}
	if (!link->up) {
		return NCFG_STEP_LINK;
	}
	if (!link->carrier) {
		return link->wireless ? NCFG_STEP_ASSOCIATION : NCFG_STEP_LINK;
	}
	if (!has_address(seen, name)) {
		return NCFG_STEP_ADDRESS;
	}
	if (!has_way_out(seen, name) && !address_is_enough(seen)) {
		/* A probe that fails can take the link's route away
		 * (`plan/address.c`), so a missing one is then its doing and not
		 * the network's. */
		return link->reachable.has && !link->reachable.value ? NCFG_STEP_PROBE
		                                                     : NCFG_STEP_ROUTE;
	}
	return NCFG_STEP_NONE;
}

/* How far a link that stops at `step` got. The words' own order but for the
 * radio, which is ahead of a cable that is out: a machine with both is a
 * laptop, and nobody carries the cable. */
static int how_far(int step)
{
	switch (step) {
	case NCFG_STEP_INTERFACE:
		return 0;
	case NCFG_STEP_LINK:
		return 1;
	case NCFG_STEP_RADIO:
		return 2;
	case NCFG_STEP_ASSOCIATION:
		return 3;
	case NCFG_STEP_ADDRESS:
		return 4;
	case NCFG_STEP_ROUTE:
		return 5;
	case NCFG_STEP_PROBE:
		return 6;
	default:
		return 7;
	}
}

/* ------------------------------------------------------------------------ *
 * Which link to walk
 * ------------------------------------------------------------------------ */

static void consider(const seen_t *seen, const char *name, const char **best)
{
	if (name && (!*best || how_far(broken_at(seen, name)) > how_far(broken_at(seen, *best)))) {
		*best = name;
	}
}

static int is_ignored(const seen_t *seen, const char *name)
{
	const char *const *ignore = ncfg_connectivity_default_ignore;
	size_t             count = ncfg_connectivity_default_ignore_count;
	size_t             at;

	if (seen->document) {
		ignore = (const char *const *)seen->document->globals.connectivity.ignore;
		count = seen->document->globals.connectivity.ignore_count;
	}
	for (at = 0; at < count; at++) {
		if (observe_pattern_matches(ignore[at], name)) {
			return 1;
		}
	}
	return 0;
}

/* A card or a radio that could be somebody's way out, for a machine whose
 * document does not say which one is. */
static int could_lead_out(const seen_t *seen, const ncfg_observed_link_t *link)
{
	if (!link->name || strcmp(link->name, "lo") == 0 || link->master ||
	    is_ignored(seen, link->name) || serves(seen, link->name)) {
		return 0;
	}
	return link->wireless || !link->kind || !link->kind[0];
}

static const char *link_to_walk(const seen_t *seen)
{
	const ncfg_observed_t *observed = seen->observed;
	const char            *best = NULL;
	size_t                 at;
	size_t                 member;

	if (seen->verdict && seen->verdict->primary) {
		return seen->verdict->primary->interface;
	}
	/* The set that says which links carry the traffic, where there is one: a
	 * network nobody has joined names no link yet, and is a radio's. */
	for (at = 0; at < observed->linkset_count; at++) {
		if (!same(observed->linksets[at].name, NCFG_LINKSET_UPLINK)) {
			continue;
		}
		for (member = 0; member < observed->linksets[at].member_count; member++) {
			consider(seen, observed->linksets[at].members[member].interface, &best);
		}
		for (member = 0; !best && member < observed->link_count; member++) {
			if (observed->links[member].wireless &&
			    !serves(seen, observed->links[member].name)) {
				consider(seen, observed->links[member].name, &best);
			}
		}
		if (best) {
			return best;
		}
	}
	for (at = 0; seen->document && at < seen->document->interface_count; at++) {
		const ncfg_interface_t *asked = &seen->document->interfaces[at];

		if (ncfg_interface_wanted(observed, asked) && is_to_lead_out(asked) && !serves(seen, asked->name)) {
			consider(seen, asked->name, &best);
		}
	}
	for (at = 0; !best && at < observed->link_count; at++) {
		if (could_lead_out(seen, &observed->links[at])) {
			/* The first, and then the rest against it. */
			for (member = at; member < observed->link_count; member++) {
				if (could_lead_out(seen, &observed->links[member])) {
					consider(seen, observed->links[member].name, &best);
				}
			}
		}
	}
	return best;
}

/* ------------------------------------------------------------------------ *
 * The words
 * ------------------------------------------------------------------------ */

/* What a person calls it, to start a sentence with. */
static const char *called(const seen_t *seen, const char *name, char out[NAME_MAX_TEXT])
{
	const ncfg_observed_link_t *link = ncfg_observed_link(seen->observed, name);

	if (link && link->wireless && link->network) {
		(void)snprintf(out, NAME_MAX_TEXT, "The Wi-Fi network %s", link->network);
	} else if (link && link->wireless) {
		(void)snprintf(out, NAME_MAX_TEXT, "Wi-Fi (%s)", name);
	} else if (link && (!link->kind || !link->kind[0])) {
		(void)snprintf(out, NAME_MAX_TEXT, "The wired connection (%s)", name);
	} else {
		(void)snprintf(out, NAME_MAX_TEXT, "The connection %s", name);
	}
	return out;
}

static void say_radio(const ncfg_observed_link_t *link, const char *who, finding_t *out)
{
	say(out->what, "%s is switched off.", who);
	if (link->rfkill->hard) {
		say(out->advice, "Turn Wi-Fi on with the switch or key on the machine itself: no "
		    "program can turn on what that has turned off.");
	} else {
		say(out->advice, "Turn Wi-Fi on, or flight mode off: in netcfgd's tray menu or its window's "
		    "wifi tab, with the key on the keyboard, or by `ncfg wifi on`.");
	}
}

static void say_link(const ncfg_observed_link_t *link, const char *who, finding_t *out)
{
	if (!link->up) {
		say(out->what, "%s is turned off.", who);
		say(out->advice, "`ncfg plan` shows whether netcfgd is to turn it on, and why not if it "
		    "is not; `ncfg apply` does what the plan says.");
	} else if (!link->kind || !link->kind[0]) {
		say(out->what, "%s has no signal from the other end: the cable is out, or what it goes "
		    "to is off.", who);
		say(out->advice, "Push the cable in at both ends until it clicks, and see that the "
		    "router or switch it goes to is on. If it still says this, try another cable.");
	} else {
		say(out->what, "%s is up, and nothing it runs over is connected.", who);
		say(out->advice, "See to the cable or the network under it first.");
	}
}

static void say_association(const seen_t *seen, const ncfg_observed_link_t *link,
    const char *who, finding_t *out)
{
	size_t at;

	for (at = 0; at < seen->observed->backend_count; at++) {
		const ncfg_observed_backend_t *station = &seen->observed->backends[at];

		/* netcfgd's own station says a key that was not agreed in its state
		 * line (10.1091), as the supplicant does by giving up. */
		if (station->kind == NCFG_BACKEND_STATION && same(station->interface, link->name) &&
		    station->said && strncmp(station->said, "ended no-keys: ", 15) == 0) {
			say(out->what, "%s was turned away by the network, most often for a wrong "
			    "password.", who);
			say(out->advice, "Enter the network's password again, exactly as it is written.");
			return;
		}
	}
	if (link->given_up_count > 0) {
		say(out->what, "Joining the Wi-Fi network %s failed again and again, most often for a "
		    "wrong password.", link->given_up[0]);
		say(out->advice, "Enter the network's password again, exactly as it is written.");
		return;
	}
	if (seen->document && seen->document->network_count == 0u) {
		say(out->what, "%s is on, and no network has been chosen for it.", who);
		say(out->advice, "Choose a network and enter its password: the wifi tab of the window, "
		    "or `ncfg wifi add NAME`.");
		return;
	}
	say(out->what, "%s is on, and has joined none of the networks it knows.", who);
	say(out->advice, "Move closer to the access point and see that it is on, or choose another "
	    "network: `ncfg wifi scan` lists those in range.");
}

static void say_address(const seen_t *seen, const char *name, const char *who, finding_t *out)
{
	const ncfg_interface_t *asked = asked_of(seen, name);
	int                     asking = runs(seen, name, NCFG_BACKEND_DHCP4) ||
	    runs(seen, name, NCFG_BACKEND_DHCP6);

	if (asked && asks_for_a_lease(asked) && !asking) {
		say(out->what, "%s is connected and has no address, and nothing is asking for one now.",
		    who);
		say(out->advice, "`ncfg plan` shows what is left to do, and `ncfg apply` does it.");
	} else if (asking || !seen->document || (asked && is_to_lead_out(asked))) {
		say(out->what, "%s is connected, and the network has given it no address: nothing has "
		    "answered its request for one (DHCP).", who);
		say(out->advice, "Wait half a minute, then turn the router off and on again. If other "
		    "machines work there, disconnect this one and connect it again.");
	} else {
		say(out->what, "%s is connected, and the configuration gives it no address.", who);
		say(out->advice, "Most networks hand addresses out: `config = \"dhcp\"` in its "
		    "`interface` block asks for one.");
	}
}

static void say_route(const seen_t *seen, const char *name, const char *who, finding_t *out)
{
	const ncfg_interface_t *asked = asked_of(seen, name);

	say(out->what, "%s has an address, and knows no router to send anything through.", who);
	if (asked && !asks_for_a_lease(asked)) {
		say(out->advice, "Its address was written by hand, and the router's has to be too: "
		    "`routes = \"default via ADDRESS\"` in its `interface` block.");
	} else {
		say(out->advice, "The network gave it an address and named no router. Turn the router "
		    "off and on again, or ask whoever runs the network.");
	}
}

static void say_probe(const ncfg_observed_link_t *link, const char *who, finding_t *out)
{
	const char *detail = link->probe_detail && link->probe_detail[0] ? link->probe_detail
	                                                                 : "it did not say why";

	say(out->what, "%s is set up, and the check its configuration names does not get through: "
	    "%.300s", who, detail);
	say(out->advice, "The trouble is past this machine: the router's own connection, the "
	    "provider, or the place the check asks. Turn the router off and on again, and if that "
	    "does not help ask the provider.");
}

/* ------------------------------------------------------------------------ *
 * The steps past the link
 * ------------------------------------------------------------------------ */

/*
 * The router of `name` that does not answer, or NULL.
 *
 * **IPv4's where it has one**, because most of the internet is reached over it
 * and an IPv6 router that answers says nothing of that; and only where every
 * one of that family is silent, since one that answers carries the traffic.
 */
static const char *silent_router(const seen_t *seen, const char *name)
{
	const ncfg_observed_t *observed = seen->observed;
	const char            *silent = NULL;
	int                    ipv4 = 0;
	size_t                 at;

	for (at = 0; at < observed->route_count; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];

		ipv4 = ipv4 || (is_way_out(route, name) && route->via && !strchr(route->via, ':'));
	}
	for (at = 0; at < observed->route_count; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];

		if (!is_way_out(route, name) || !route->via ||
		    (ipv4 && strchr(route->via, ':'))) {
			continue;
		}
		if (!observe_list_has(observed->unanswered, observed->unanswered_count, route->via)) {
			return NULL;
		}
		silent = route->via;
	}
	return silent;
}

static const char *router_of(const seen_t *seen, const char *name)
{
	size_t at;

	for (at = 0; at < seen->observed->route_count; at++) {
		if (is_way_out(&seen->observed->routes[at], name) && seen->observed->routes[at].via) {
			return seen->observed->routes[at].via;
		}
	}
	return NULL;
}

/* The name servers, where every one of them is known not to answer. */
static const char *silent_server(const ncfg_observed_t *observed)
{
	size_t at;

	for (at = 0; at < observed->nameserver_count; at++) {
		if (!observe_list_has(observed->unanswered, observed->unanswered_count,
		        observed->nameservers[at])) {
			return NULL;
		}
	}
	return observed->nameserver_count ? observed->nameservers[0] : NULL;
}

/* Nothing broken that can be seen from here, and what was not looked at. */
static void say_nothing(const seen_t *seen, const char *name, const char *who, finding_t *out)
{
	const ncfg_observed_link_t *link = ncfg_observed_link(seen->observed, name);
	const char                 *router = router_of(seen, name);
	char                        routed[96];
	int                         servers = seen->observed->has_nameserver.has &&
	    seen->observed->has_nameserver.value;

	/* "an address, a router (192.0.2.1) and a name server", or less of it. */
	routed[0] = '\0';
	if (router) {
		(void)snprintf(routed, sizeof(routed), "%s a router (%s)", servers ? "," : " and",
		    router);
	}
	if (link && link->reachable.has && link->reachable.value) {
		say(out->what, "Nothing is wrong that can be seen from here. %s has an address%s%s, and "
		    "the check its configuration names gets through.", who, routed,
		    servers ? " and a name server" : "");
		say(out->advice, "If one page or program still does not work, the trouble is that "
		    "page's or program's.");
		return;
	}
	say(out->what, "Nothing is wrong that can be seen from here. %s has an address%s%s.", who,
	    routed, servers ? " and a name server" : "");
	say(out->advice, "Not checked: whether anything past the router answers%s, since netcfgd "
	    "asks no address that its configuration does not name. If pages do not load, turn the "
	    "router off and on again, then ask the provider. A `probe` in the `interface %s` block "
	    "has netcfgd check an address you choose.",
	    servers ? ", the name server among it" : "", name);
}

static void past_the_link(const seen_t *seen, const char *name, const char *who, finding_t *out)
{
	const ncfg_observed_t      *observed = seen->observed;
	const ncfg_observed_link_t *link = ncfg_observed_link(observed, name);
	const char                 *silent = silent_router(seen, name);

	if (silent) {
		out->step = NCFG_STEP_ROUTER;
		say(out->what, "The router at %s does not answer.", silent);
		say(out->advice, "See that it is on, and turn it off and on again. %s leads to it: if "
		    "that is not the network you meant, choose another.", who);
		return;
	}
	if (observed->has_nameserver.has && !observed->has_nameserver.value) {
		out->step = NCFG_STEP_RESOLVER;
		say(out->what, "This machine has no name server, so it cannot find any place by its "
		    "name.");
		say(out->advice, "The network should name one: disconnect and connect again. Or set one "
		    "in the configuration's `dns` block.");
		return;
	}
	silent = silent_server(observed);
	if (silent) {
		out->step = NCFG_STEP_RESOLVER;
		say(out->what, "The name server at %s does not answer, so no place can be found by its "
		    "name.", silent);
		say(out->advice, "See that the machine at that address is on, or set another name server "
		    "in the configuration's `dns` block.");
		return;
	}
	if (seen->verdict && seen->verdict->portal &&
	    same(seen->verdict->portal->interface, name)) {
		const ncfg_primary_t *primary = seen->verdict->primary;

		out->step = NCFG_STEP_PORTAL;
		say(out->what, "%s wants you to sign in before anything gets through.",
		    primary && primary->label ? primary->label : name);
		say(out->advice, "Open %s in a browser and sign in there.", seen->verdict->portal->url);
		return;
	}
	if (link && link->reachable.has && !link->reachable.value) {
		out->step = NCFG_STEP_PROBE;
		say_probe(link, who, out);
		return;
	}
	out->step = NCFG_STEP_NONE;
	say_nothing(seen, name, who, out);
}

/* ------------------------------------------------------------------------ *
 * The walk
 * ------------------------------------------------------------------------ */

/* Whether the modem behind NAME is kept from another operator's network by its
 * own configuration, as its helper reports (10.1197). */
static int held_from_roaming(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; at < observed->report_count; at++) {
		if (same(observed->reports[at].interface, name)) {
			return same(observed->reports[at].roaming, "held");
		}
	}
	return 0;
}

static void walk(const seen_t *seen, finding_t *out)
{
	const char                 *name = link_to_walk(seen);
	const ncfg_observed_link_t *link;
	char                        who[NAME_MAX_TEXT];

	if (!name) {
		out->step = NCFG_STEP_INTERFACE;
		say(out->what, "This machine has no network adapter that could lead to the internet.");
		say(out->advice, "Plug one in, or see that it is on in the machine's setup. One that is "
		    "in and not listed by `ncfg status` lacks its driver.");
		return;
	}
	(void)snprintf(out->interface, sizeof(out->interface), "%s", name);
	(void)called(seen, name, who);
	link = ncfg_observed_link(seen->observed, name);
	out->step = broken_at(seen, name);
	if ((out->step == NCFG_STEP_LINK || out->step == NCFG_STEP_ADDRESS ||
	        out->step == NCFG_STEP_ROUTE) && held_from_roaming(seen->observed, name)) {
		say(out->what, "%s is on another operator's network, and is set not to use data there.",
		    who);
		say(out->advice, "Use Wi-Fi or a cable, or allow it, which may cost a lot: `roaming = "
		    "true` in the `modem` block of `device %s`.", name);
		return;
	}
	switch (out->step) {
	case NCFG_STEP_INTERFACE:
		say(out->what, "%s is not there.", who);
		say(out->advice, "If it is an adapter that plugs in, plug it in. If it is made by a "
		    "modem or a VPN, that has not started: netcfgd's log says why.");
		return;
	case NCFG_STEP_RADIO:
		say_radio(link, who, out);
		return;
	case NCFG_STEP_LINK:
		say_link(link, who, out);
		return;
	case NCFG_STEP_ASSOCIATION:
		say_association(seen, link, who, out);
		return;
	case NCFG_STEP_ADDRESS:
		say_address(seen, name, who, out);
		return;
	case NCFG_STEP_ROUTE:
		say_route(seen, name, who, out);
		return;
	case NCFG_STEP_PROBE:
		say_probe(link, who, out);
		return;
	default:
		past_the_link(seen, name, who, out);
		return;
	}
}

int ncfg_diagnose(const ncfg_observed_t *observed, const ncfg_connectivity_t *verdict,
    const ncfg_document_t *document, ncfg_diagnosis_t **out, char *err, size_t err_size)
{
	seen_t            seen;
	finding_t         found;
	ncfg_diagnosis_t *made;

	if (!observed || !out) {
		ncfg_error_set(err, err_size, "there is no observation to diagnose");
		return 0;
	}
	*out = NULL;
	seen.observed = observed;
	seen.verdict = verdict;
	seen.document = document;
	memset(&found, 0, sizeof(found));
	walk(&seen, &found);
	made = calloc(1, sizeof(*made));
	if (made) {
		made->step = found.step;
		made->interface = found.interface[0] ? strdup(found.interface) : NULL;
		made->what = strdup(found.what);
		made->advice = strdup(found.advice);
	}
	if (!made || !made->what || !made->advice || (found.interface[0] && !made->interface)) {
		if (made) {
			free(made->interface);
			free(made->what);
			free(made->advice);
			free(made);
		}
		ncfg_error_set(err, err_size, "out of memory saying what keeps this machine offline");
		return 0;
	}
	*out = made;
	return 1;
}
