/*
 * slow.c -- the judging half of slow.h: what is slowing this machine's internet, the
 * surest first, and what to do about each.
 *
 * WHAT IT SAYS AND WHAT IT LEAVES
 *   A cause is said where a number here is bad by itself: a cable at a tenth of its rate,
 *   a signal that carries little, a router that loses what it is sent. A number that is
 *   only a number is said as one, after the causes, for whoever knows what it ought to
 *   be. Where nothing is bad it says so and what was not looked at: everything past the
 *   router, which is the provider's.
 */
#include "ncfg/slow.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Below this a radio falls back to its slowest, surest ways of sending. */
#define WEAK_DBM (-70)
#define VERY_WEAK_DBM (-80)
/* What goes to a router one cable away takes well under a millisecond; over the air, where
 * a radio that saves power sleeps between beacons, up to two of those, 205 ms. */
#define WIRED_SLOW_US 20000
#define AIR_SLOW_US 250000
#define NAMES_SLOW_US 500000
/* A link this full has no room for one more. */
#define FULL_PERCENT 85

static int same(const char *one, const char *other)
{
	return one && other && strcmp(one, other) == 0;
}

int ncfg_slow_of(const ncfg_observed_t *observed, ncfg_slow_look_t *out)
{
	const ncfg_primary_t *primary = observed && observed->connectivity
	                                    ? observed->connectivity->primary
	                                    : NULL;
	size_t                at;

	memset(out, 0, sizeof(*out));
	if (!primary || !primary->interface || strlen(primary->interface) >= sizeof(out->interface)) {
		return 0;
	}
	(void)snprintf(out->interface, sizeof(out->interface), "%s", primary->interface);
	out->wireless = primary->wireless;
	/* IPv4's router where there is one, as `ncfg_diagnose` has it and for its reason. */
	for (at = 0; at < observed->route_count; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];

		if (!same(route->destination, "default") || !same(route->interface, out->interface) ||
		    !route->via || strlen(route->via) >= sizeof(out->router.address) ||
		    (out->router.address[0] && strchr(route->via, ':'))) {
			continue;
		}
		if (!out->router.address[0] || strchr(out->router.address, ':')) {
			(void)snprintf(out->router.address, sizeof(out->router.address), "%s", route->via);
		}
	}
	for (at = 0; at < observed->nameserver_count && out->server_count < NCFG_SLOW_SERVERS; at++) {
		if (observed->nameservers[at] &&
		    strlen(observed->nameservers[at]) < sizeof(out->servers[0].address)) {
			(void)snprintf(out->servers[out->server_count].address, sizeof(out->servers[0].address),
			    "%s", observed->nameservers[at]);
			out->server_count++;
		}
	}
	return 1;
}

/* "94.3", of a rate in bits a second. */
static const char *mbit(uint64_t bits, char out[32])
{
	(void)snprintf(out, 32, "%llu.%llu", (unsigned long long)(bits / 1000000u),
	    (unsigned long long)(bits % 1000000u / 100000u));
	return out;
}

/* "0.4 ms" */
static const char *ms(int64_t us, char out[32])
{
	(void)snprintf(out, 32, "%lld.%lld ms", (long long)(us / 1000), (long long)(us % 1000 / 100));
	return out;
}

static uint64_t rate(uint64_t before, uint64_t after, uint64_t over_ms)
{
	/* A counter that went back is of a link made anew. */
	return after > before && over_ms ? (after - before) * 8000u / over_ms : 0u;
}

/* The load, and the causes it gives. 1 where it gave one. */
static int say_load(ncfg_explanation_t *to, const ncfg_observed_link_t *link,
    const ncfg_slow_look_t *look, char now[256])
{
	const uint64_t down = rate(look->before.rx_bytes, look->after.rx_bytes, look->over_ms);
	const uint64_t up = rate(look->before.tx_bytes, look->after.tx_bytes, look->over_ms);
	const uint64_t held = link && link->qdisc_bandwidth_bits.has && link->qdisc_bandwidth_bits.value > 0
	                          ? (uint64_t)link->qdisc_bandwidth_bits.value
	                          : 0u;
	const uint64_t cable = !look->wireless && link && link->speed.has && link->speed.value > 0 &&
	        link->speed.value < 10000000
	    ? (uint64_t)link->speed.value * 1000000u
	    : 0u;
	char one[32];
	char two[32];

	now[0] = '\0';
	if (!look->has_before || !look->has_after) {
		return 0;
	}
	(void)snprintf(now, 256, "%s is carrying %s Mbit/s down and %s up at this moment, everybody's "
	    "behind this machine included; `ncfg traffic` says whose", look->interface, mbit(down, one),
	    mbit(up, two));
	if (held && up * 100u >= held * FULL_PERCENT) {
		ncfg_explanation_add(to, "full", NULL, "What goes out is held to %s Mbit/s by this machine's own "
		    "`qdisc` setting, and %s are going out now. See who is sending with `ncfg traffic`, or "
		    "raise the limit if the line carries more.", mbit(held, one), mbit(up, two));
		return 1;
	}
	if (cable && (down * 100u >= cable * FULL_PERCENT || up * 100u >= cable * FULL_PERCENT)) {
		ncfg_explanation_add(to, "full", NULL, "The cable is full: it carries %s Mbit/s, and %s are going "
		    "through it now. See whose it is with `ncfg traffic`, and wait for that or stop it.",
		    mbit(cable, one), mbit(down > up ? down : up, two));
		return 1;
	}
	return 0;
}

static int say_cable(ncfg_explanation_t *to, const ncfg_observed_link_t *link,
    const ncfg_slow_look_t *look)
{
	const uint64_t packets = look->after.rx_packets;
	const uint64_t errors = look->after.rx_errors;
	int            said = 0;

	if (!link || look->wireless || (link->kind && link->kind[0])) {
		return 0;
	}
	if (same(link->duplex, "half")) {
		ncfg_explanation_add(to, "cable", "kernel", "The cable (%s) can only send or receive at a time, "
		    "not both (half duplex), which is slow and loses data under load. One end has most "
		    "often been set by hand and the other not: let both choose by themselves, or try "
		    "another cable.", look->interface);
		said = 1;
	}
	if (link->speed.has && link->speed.value > 0 && link->speed.value <= 100) {
		if (link->speed_restricted) {
			ncfg_explanation_add(to, "cable", "kernel", "The cable (%s) runs at %lld Mbit/s because this "
			    "machine is set to offer no more. Take the speed out of its `ethtool` settings and "
			    "it runs at the most both ends can.", look->interface, (long long)link->speed.value);
		} else {
			ncfg_explanation_add(to, "cable", "kernel", "The cable (%s) runs at %lld Mbit/s, where most "
			    "machines and routers can 1000. Push it in at both ends and try another cable: one "
			    "broken wire in it does this. If it stays, the socket at one end can no more.",
			    look->interface, (long long)link->speed.value);
		}
		said = 1;
	}
	/* One in two hundred since the link was made, of enough to say so. */
	if (look->has_after && packets >= 10000u && errors * 200u >= packets) {
		ncfg_explanation_add(to, "cable", "kernel", "The cable (%s) brings damaged data: %llu of %llu "
		    "packets since it was last connected, each to be sent again. Try another cable, and "
		    "another socket on the router.", look->interface, (unsigned long long)errors,
		    (unsigned long long)packets);
		said = 1;
	}
	return said;
}

static int say_radio(ncfg_explanation_t *to, const ncfg_slow_look_t *look)
{
	const ncfg_slow_radio_t *radio = &look->radio;
	const uint32_t           sent = radio->sent - look->radio_before.sent;
	const uint32_t           again = radio->again - look->radio_before.again;

	if (!look->wireless) {
		return 0;
	}
	if (radio->has_signal && radio->signal <= WEAK_DBM) {
		ncfg_explanation_add(to, "wifi", "kernel", "The Wi-Fi signal is %s here (%d dBm), and the weaker "
		    "it is the slower everything goes. Move closer to the access point, or move it: away "
		    "from metal, out of a cupboard, higher up. Where neither will do, a second access point "
		    "or a cable does.", radio->signal <= VERY_WEAK_DBM ? "very weak" : "weak", radio->signal);
		return 1;
	}
	/* The same link still, and enough of it to judge by. */
	if (radio->has_sent && look->radio_before.has_sent && radio->sent >= look->radio_before.sent &&
	    radio->again >= look->radio_before.again && sent >= 50u && again > sent) {
		ncfg_explanation_add(to, "wifi", "kernel", "The air is crowded: this machine had to send %u "
		    "packets %u times more before the access point heard them. Another channel on the access "
		    "point helps, and the 5 GHz band more.", (unsigned)sent, (unsigned)again);
		return 1;
	}
	if (radio->mhz && radio->mhz < 3000u) {
		ncfg_explanation_add(to, "wifi", "kernel", "This is the 2.4 GHz band, which reaches far, is slow, "
		    "and is shared with the neighbours' networks, Bluetooth and microwave ovens. If the "
		    "access point has a 5 GHz network too, join that one.");
		return 1;
	}
	return 0;
}

static int say_router(ncfg_explanation_t *to, const ncfg_slow_look_t *look)
{
	const ncfg_slow_asked_t *router = &look->router;
	const unsigned           lost = router->asked - router->answered;
	char                     took[32];

	/* One that answers no ping at all has been told not to, most often. */
	if (router->answered == 0u || router->answered > router->asked) {
		return 0;
	}
	if (lost >= 2u) {
		ncfg_explanation_add(to, "router", NULL, "The router (%s) answered %u of %u questions: what is "
		    "lost between here and there is sent again, and waited for. %s", router->address,
		    router->answered, router->asked, look->wireless
		        ? "Move closer to the access point; if the signal is good, turn the router off and on."
		        : "Try another cable, then turn the router off and on.");
		return 1;
	}
	if (router->best_us > (look->wireless ? AIR_SLOW_US : WIRED_SLOW_US)) {
		ncfg_explanation_add(to, "router", NULL, "The router (%s) takes %s to answer, where one this near "
		    "takes a few. Either it has more to do than it can, or the way to it is full: see who uses "
		    "it, then turn it off and on.", router->address, ms(router->best_us, took));
		return 1;
	}
	return 0;
}

static int say_names(ncfg_explanation_t *to, const ncfg_slow_look_t *look)
{
	const ncfg_slow_asked_t *first = &look->servers[0];
	const ncfg_slow_asked_t *other = NULL;
	char                     took[32];
	size_t                   at;

	if (look->server_count == 0u || first->asked == 0u) {
		return 0;
	}
	for (at = 1; at < look->server_count && !other; at++) {
		other = look->servers[at].answered ? &look->servers[at] : NULL;
	}
	if (first->answered == 0u && other) {
		ncfg_explanation_add(to, "names", NULL, "The first name server, %s, does not answer, and %s does: "
		    "each new page waits some seconds for the first before it asks the other. Take the first "
		    "out where it is set, the router's settings or the `dns` block here.", first->address,
		    other->address);
		return 1;
	}
	if (first->answered == 0u) {
		ncfg_explanation_add(to, "names", NULL, "The name server, %s, did not answer within two seconds, so "
		    "every page waits before it begins. Turn the router off and on; if it stays, set another "
		    "name server in the `dns` block.", first->address);
		return 1;
	}
	if (first->best_us > NAMES_SLOW_US) {
		ncfg_explanation_add(to, "names", NULL, "The name server, %s, took %s to answer, and each new page "
		    "asks it several things. Another one may be nearer: set it in the `dns` block.",
		    first->address, ms(first->best_us, took));
		return 1;
	}
	return 0;
}

static int is_tunnel(const ncfg_observed_link_t *link)
{
	return link && (same(link->kind, "wireguard") || same(link->kind, "tun") || same(link->kind, "xfrm"));
}

/* The numbers that were good, or are nobody's to judge here. */
static void say_measured(ncfg_explanation_t *to, const ncfg_observed_link_t *link,
    const ncfg_slow_look_t *look, const char *now)
{
	char   one[32];
	char   two[32];
	size_t at;

	if (now[0]) {
		ncfg_explanation_add(to, "measured", "kernel", "%s", now);
	}
	if (!look->wireless && link && link->speed.has && link->speed.value > 0) {
		ncfg_explanation_add(to, "measured", "kernel", "the cable runs at %lld Mbit/s%s%s%s",
		    (long long)link->speed.value, link->duplex ? ", " : "", link->duplex ? link->duplex : "",
		    link->duplex ? " duplex" : "");
	}
	if (look->radio.has_signal) {
		ncfg_explanation_add(to, "measured", "kernel", "the Wi-Fi signal is %d dBm%s%s%s", look->radio.signal,
		    look->radio.tx_kbit ? ", last sent at " : "",
		    look->radio.tx_kbit ? mbit((uint64_t)look->radio.tx_kbit * 1000u, one) : "",
		    look->radio.tx_kbit ? " Mbit/s over the air" : "");
	}
	if (look->router.answered) {
		ncfg_explanation_add(to, "measured", NULL, "the router (%s) answered %u of %u pings, the fastest in %s",
		    look->router.address, look->router.answered, look->router.asked,
		    ms(look->router.best_us, two));
	} else if (look->router.asked) {
		ncfg_explanation_add(to, "measured", NULL, "the router (%s) answers no pings, as many are set not to",
		    look->router.address);
	}
	for (at = 0; at < look->server_count; at++) {
		if (look->servers[at].answered) {
			ncfg_explanation_add(to, "measured", NULL, "the name server %s answered in %s",
			    look->servers[at].address, ms(look->servers[at].best_us, one));
		} else if (look->servers[at].asked) {
			ncfg_explanation_add(to, "measured", NULL, "the name server %s did not answer",
			    look->servers[at].address);
		}
	}
}

ncfg_explanation_t *ncfg_slow_explain(const ncfg_observed_t *observed, const ncfg_document_t *desired,
    const ncfg_slow_look_t *look, const char *used, char *err, size_t err_size)
{
	const ncfg_connectivity_t  *verdict = observed ? observed->connectivity : NULL;
	const ncfg_observed_link_t *link;
	ncfg_explanation_t         *to = calloc(1u, sizeof(*to));
	char                        now[256];
	int                         causes = 0;

	(void)desired;
	if (!to || !(to->subject = strdup("why the internet is slow"))) {
		ncfg_explanation_free(to);
		ncfg_error_set(err, err_size, "out of memory explaining");
		return NULL;
	}
	if (!look || !look->interface[0]) {
		/* Nothing leads out, so it is not slow: it is not there. */
		if (verdict && verdict->diagnosis) {
			ncfg_explanation_add(to, "internet", NULL, "%s %s", verdict->diagnosis->what,
			    verdict->diagnosis->advice);
		} else {
			ncfg_explanation_add(to, "internet", NULL, "This machine has no way to the internet now: "
			    "`ncfg explain internet` says why.");
		}
	} else if (!look->over_ms) {
		ncfg_explanation_add(to, NCFG_SLOW_LOOKING, NULL, "Looking at %s for two seconds: ask again then.",
		    look->interface);
	} else {
		link = ncfg_observed_link(observed, look->interface);
		if (verdict && verdict->diagnosis && verdict->diagnosis->step != NCFG_STEP_NONE) {
			ncfg_explanation_add(to, "internet", NULL, "%s %s", verdict->diagnosis->what,
			    verdict->diagnosis->advice);
			causes++;
		}
		causes += say_load(to, link, look, now);
		causes += say_cable(to, link, look);
		causes += say_radio(to, look);
		causes += say_router(to, look);
		causes += say_names(to, look);
		if (is_tunnel(link)) {
			ncfg_explanation_add(to, "vpn", NULL, "Everything goes through the VPN %s, and is no faster than "
			    "its server and the way there and back. Turn it off for a minute and compare: `ncfg "
			    "tunnel down %s`, and `up` again.", look->interface, look->interface);
			causes++;
		}
		if (used && used[0]) {
			ncfg_explanation_add(to, "data", "netcfgd", "Of the data plan, %s. Many providers slow the "
			    "line down once a plan is used up.", used);
		}
		if (!causes) {
			ncfg_explanation_add(to, "nothing", NULL, "Nothing seen here slows it: this machine, its way to "
			    "the router and the name server are in order. Past the router nothing was measured. Try "
			    "the provider's own speed test on a machine with a cable to the router: where that is "
			    "slow too, it is the provider's to mend. Where one page alone is slow, it is that page.");
		}
		say_measured(to, link, look, now);
	}
	if (!to->count || to->total != to->count) {
		ncfg_explanation_free(to);
		ncfg_error_set(err, err_size, "out of memory explaining");
		return NULL;
	}
	return to;
}
