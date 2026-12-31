/*
 * carrier.c -- what is carried between this router's networks, planned (project.md
 * 10.1176, 10.1178, 10.1179, 10.1181, `ncfg/carrier.h`).
 *
 * One process of a kind per machine, and a backend op names an interface, so it names the
 * line's first. Nothing is waited for: it finds a link that comes later by itself. Running
 * and not wanted, or running between others than are wanted, it is stopped.
 */
#include "plan_internal.h"

#include "ncfg/carrier.h"

#include <string.h>

#define MDNS_PORT 5353

/* The rules an input chain that drops needs before any mDNS is heard. */
static void warn_mdns(ncfg_builder_t *builder)
{
	const ncfg_globals_t *globals = &builder->desired->globals;
	size_t                at;

	for (at = 0; at < globals->mdns_between_count; at++) {
		const char *name = globals->mdns_between[at];

		if (!ncfg_plan_input_accepts(builder->desired, name, NCFG_FIREWALL_PROTO_UDP, MDNS_PORT)) {
			ncfg_plan_warnf(builder->plan, name, "the firewall's input chain drops by default with no rule "
			    "accepting mDNS on %s, so nothing asked there is carried to the other networks. Add `accept "
			    "\"mdns-%s\" { protocol = \"udp\"; port = 5353; interface = \"%s\" }` to `input`",
			    name, name, name);
		}
	}
}

/* A question who listens, on each LAN, and the stream itself, from the uplink on. */
static void warn_iptv(ncfg_builder_t *builder)
{
	const ncfg_upnp_t *iptv = builder->desired->globals.iptv;
	size_t             at;

	for (at = 0; at <= iptv->lan_count; at++) {
		const char *name = at < iptv->lan_count ? iptv->lan[at] : iptv->uplink;

		if (!ncfg_plan_input_accepts(builder->desired, name, NCFG_FIREWALL_PROTO_IGMP, -1)) {
			ncfg_plan_warnf(builder->plan, name, "the firewall's input chain drops by default with no rule "
			    "accepting IGMP on %s, so %s. Add `accept \"igmp-%s\" { protocol = \"igmp\"; interface = "
			    "\"%s\" }` to `input`", name, at < iptv->lan_count
			        ? "nobody there who asks for a television channel is heard"
			        : "the provider's asking who still watches is not answered, and a channel stops after "
			          "some minutes", name, name);
		}
	}
	if (!ncfg_plan_forward_accepts(builder->desired, iptv->uplink, NCFG_FIREWALL_PROTO_UDP, -1,
	        "232.0.0.1")) {
		ncfg_plan_warnf(builder->plan, iptv->uplink, "the firewall's forward chain drops by default with no "
		    "rule accepting television from %s, so no channel gets through. Add `accept \"iptv\" { protocol = "
		    "\"udp\"; interface = \"%s\"; to = [\"224.0.0.0/4\"] }` to `forward`", iptv->uplink, iptv->uplink);
	}
}

/* What keeps the hosts from the internet although they have addresses; the relay itself
 * hears and speaks below the firewall. */
static void warn_ipv6_relay(ncfg_builder_t *builder)
{
	const ncfg_upnp_t      *relay = builder->desired->globals.ipv6_relay;
	const ncfg_interface_t *uplink = ncfg_plan_interface(builder->desired, relay->uplink);
	size_t                  at;

	for (at = 0; at <= relay->lan_count; at++) {
		const char             *name = at < relay->lan_count ? relay->lan[at] : relay->uplink;
		const ncfg_interface_t *interface = ncfg_plan_interface(builder->desired, name);

		if (interface && !(interface->forwarding.has && interface->forwarding.value)) {
			ncfg_plan_warnf(builder->plan, name, "`ipv6_relay` gives the hosts of the LAN addresses, and %s "
			    "passes no packet of theirs on. Add `forwarding = true` to its `interface` block", name);
		}
	}
	if (uplink && uplink->nat.has && uplink->nat.value && !uplink->nat_family && !uplink->nat_address) {
		ncfg_plan_warnf(builder->plan, relay->uplink, "`nat` on %s hides the addresses `ipv6_relay` gives the "
		    "hosts of the LAN behind this router's own. Write `nat = \"ipv4\"` to leave them theirs",
		    relay->uplink);
	}
	for (at = 0; uplink && at < uplink->addressing_count &&
	     uplink->addressing[at].kind != NCFG_ADDRESS_SOURCE_SLAAC &&
	     uplink->addressing[at].kind != NCFG_ADDRESS_SOURCE_REPORTED; at++) {
	}
	if (uplink && at == uplink->addressing_count) {
		ncfg_plan_warnf(builder->plan, relay->uplink, "`ipv6_relay` passes on what the router on %s says, and "
		    "this machine itself is not told to listen to it, so it has no IPv6 way out to send the hosts' "
		    "packets by. Add \"slaac\" to %s's `config`", relay->uplink, relay->uplink);
	}
}

/* What it makes of IPv4 is the uplink's to pass on, and the uplink's is its. */
static void warn_clat(ncfg_builder_t *builder, const char *line, const char *of)
{
	const char             *name = ncfg_plan_intern(builder->plan, line);
	const char             *device = ncfg_plan_intern(builder->plan, of);
	const ncfg_interface_t *uplink = ncfg_plan_interface(builder->desired, name);
	size_t                  at;

	if (!ncfg_plan_forward_accepts(builder->desired, device, NCFG_FIREWALL_PROTO_TCP, -1, NULL)) {
		ncfg_plan_warnf(builder->plan, device, "the firewall's forward chain drops by default with no rule "
		    "accepting what comes out of %s, so IPv4 gets no further than that. Add `accept \"%s\" { interface "
		    "= \"%s\" }` to `forward`: nothing comes out of it but this machine's own IPv4, translated, and its "
		    "answers", device, device, device);
	}
	if (!uplink || !(uplink->forwarding.has && uplink->forwarding.value)) {
		ncfg_plan_warnf(builder->plan, name, "IPv4 translated by `464xlat` leaves as packets %s passes on, and "
		    "%s passes none on. Add `forwarding = true` to its `interface` block", name, name);
	}
	for (at = 0; uplink && at < uplink->addressing_count &&
	     uplink->addressing[at].kind == NCFG_ADDRESS_SOURCE_DHCP4; at++) {
	}
	if (!uplink || at == uplink->addressing_count) {
		ncfg_plan_warnf(builder->plan, name, "%s has no IPv6 address, and `464xlat` needs the network's to take "
		    "one of its own beside it. Add \"slaac\" to its `config`", name);
	}
}

static void plan_one(ncfg_builder_t *builder, const ncfg_carrier_t *carrier)
{
	const ncfg_observed_backend_t *running = NULL;
	char                           wanted[NCFG_CARRIER_LINE_MAX];
	char                           first[NCFG_CARRIER_LINE_MAX];
	uint32_t                       stopped = NCFG_PLAN_NO_ACTION;
	uint32_t                       made = NCFG_PLAN_NO_ACTION;
	ncfg_op_t                      stop;
	ncfg_op_t                      start;
	ncfg_reason_t                  reason;
	size_t                         at;

	for (at = 0; builder->observed && at < builder->observed->backend_count; at++) {
		if ((int)builder->observed->backends[at].kind == carrier->backend &&
		    builder->observed->backends[at].running && builder->observed->backends[at].interface) {
			running = &builder->observed->backends[at];
		}
	}
	if (!builder->desired ||
	    !ncfg_carrier_wanted(carrier, builder->desired, wanted, sizeof(wanted))) {
		wanted[0] = '\0';
	} else if (carrier->backend == NCFG_BACKEND_MDNS) {
		warn_mdns(builder);
	} else if (carrier->backend == NCFG_BACKEND_IPTV) {
		warn_iptv(builder);
	} else if (carrier->backend == NCFG_BACKEND_IPV6_RELAY) {
		warn_ipv6_relay(builder);
	}
	memcpy(first, wanted, sizeof(first));
	first[strcspn(first, " ")] = '\0';
	if (wanted[0] && carrier->backend == NCFG_BACKEND_CLAT) {
		warn_clat(builder, first, wanted + strlen(first) + 1u);
		/* The one that needs its device made, and does not wait for it. */
		made = ncfg_builder_link_up(builder, wanted + strlen(first) + 1u);
	}
	memset(&stop, 0, sizeof(stop));
	stop.kind = NCFG_OP_BACKEND_STOP;
	stop.u.backend.kind = carrier->backend;
	start = stop;
	start.kind = NCFG_OP_BACKEND_START;
	start.u.backend.iface = wanted[0] ? ncfg_plan_intern(builder->plan, first) : NULL;
	if (running) {
		const char *served = ncfg_plan_intern(builder->plan, running->served ? running->served : "");

		if (wanted[0] && strcmp(served, wanted) == 0) {
			return;
		}
		stop.u.backend.iface = running->interface;
		reason = ncfg_plan_reason_differs(running->interface, carrier->key,
		    wanted[0] ? ncfg_plan_intern(builder->plan, wanted) : "<absent>", served);
		stopped = ncfg_builder_push(builder, &stop, &reason, NULL, 0, NULL);
		if (wanted[0] && stopped != NCFG_PLAN_NO_ACTION) {
			const uint32_t after[2] = { stopped, made };

			(void)ncfg_builder_push(builder, &start, &reason, after, made == NCFG_PLAN_NO_ACTION ? 1u : 2u, NULL);
		}
		return;
	}
	if (wanted[0]) {
		stop.u.backend.iface = start.u.backend.iface;
		reason = ncfg_plan_reason_differs(start.u.backend.iface, carrier->key,
		    ncfg_plan_intern(builder->plan, wanted), "<absent>");
		(void)ncfg_builder_push(builder, &start, &reason, &made, made == NCFG_PLAN_NO_ACTION ? 0u : 1u, &stop);
	}
}

void ncfg_plan_carriers(ncfg_builder_t *builder)
{
	const ncfg_carrier_t *carrier;
	size_t                at;

	for (at = 0; (carrier = ncfg_carrier_at(at)) != NULL; at++) {
		plan_one(builder, carrier);
	}
}
