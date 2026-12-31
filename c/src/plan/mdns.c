/*
 * mdns.c -- mDNS carried between this router's networks, planned (project.md 10.1176).
 *
 * One process per machine, and a backend op names an interface, so it names the first.
 * Nothing is waited for: it finds a link that comes later by itself. Running and not
 * wanted, or running between others than are wanted, it is stopped.
 */
#include "plan_internal.h"

#include "ncfg/mdns.h"

#include <string.h>

#define MDNS_PORT 5353

void ncfg_plan_mdns(ncfg_builder_t *builder)
{
	const ncfg_globals_t          *globals = builder->desired ? &builder->desired->globals : NULL;
	const size_t                   count = globals ? globals->mdns_between_count : 0u;
	const ncfg_observed_backend_t *running = NULL;
	char                           wanted[NCFG_MDNS_SUMMARY_MAX];
	uint32_t                       stopped = NCFG_PLAN_NO_ACTION;
	ncfg_op_t                      stop;
	ncfg_op_t                      start;
	ncfg_reason_t                  reason;
	size_t                         at;

	for (at = 0; builder->observed && at < builder->observed->backend_count; at++) {
		if (builder->observed->backends[at].kind == NCFG_BACKEND_MDNS &&
		    builder->observed->backends[at].running && builder->observed->backends[at].interface) {
			running = &builder->observed->backends[at];
		}
	}
	if (count == 0u || !ncfg_mdns_summary(globals->mdns_between, count, wanted, sizeof(wanted))) {
		wanted[0] = '\0';
	}
	for (at = 0; wanted[0] && at < count; at++) {
		const char *name = globals->mdns_between[at];

		if (!ncfg_plan_input_accepts(builder->desired, name, NCFG_FIREWALL_PROTO_UDP, MDNS_PORT)) {
			ncfg_plan_warnf(builder->plan, name, "the firewall's input chain drops by default with no rule "
			    "accepting mDNS on %s, so nothing asked there is carried to the other networks. Add `accept "
			    "\"mdns-%s\" { protocol = \"udp\"; port = 5353; interface = \"%s\" }` to `input`",
			    name, name, name);
		}
	}
	memset(&stop, 0, sizeof(stop));
	stop.kind = NCFG_OP_BACKEND_STOP;
	stop.u.backend.kind = NCFG_BACKEND_MDNS;
	start = stop;
	start.kind = NCFG_OP_BACKEND_START;
	start.u.backend.iface = wanted[0] ? globals->mdns_between[0] : NULL;
	if (running) {
		const char *served = ncfg_plan_intern(builder->plan, running->served ? running->served : "");

		if (wanted[0] && strcmp(served, wanted) == 0) {
			return;
		}
		stop.u.backend.iface = running->interface;
		reason = ncfg_plan_reason_differs(running->interface, "mdns_between",
		    wanted[0] ? ncfg_plan_intern(builder->plan, wanted) : "<absent>", served);
		stopped = ncfg_builder_push(builder, &stop, &reason, NULL, 0, NULL);
		if (wanted[0] && stopped != NCFG_PLAN_NO_ACTION) {
			(void)ncfg_builder_push(builder, &start, &reason, &stopped, 1u, NULL);
		}
		return;
	}
	if (wanted[0]) {
		stop.u.backend.iface = start.u.backend.iface;
		reason = ncfg_plan_reason_differs(start.u.backend.iface, "mdns_between",
		    ncfg_plan_intern(builder->plan, wanted), "<absent>");
		(void)ncfg_builder_push(builder, &start, &reason, NULL, 0, &stop);
	}
}
