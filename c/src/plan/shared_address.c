/*
 * shared_address.c -- the addresses of a tunnel to a provider that shares an IPv4
 * address by its ports (10.1210).
 *
 * Neither is in the document: both come of the provider's rule and the prefix it
 * delegated, as an address from a delegated prefix does, and renumbering falls out of the
 * diff the same way. They belong to no `config` line, because nobody who writes the tunnel
 * could say them: the IPv4 one goes on the tunnel, where without it a packet for it
 * would be sent back to the provider until its hops ran out, and the IPv6 one on the
 * uplink, whose neighbours ask for it there.
 *
 * A tunnel nothing is known of yet is said so by the pass that would make it.
 */
#include "plan_internal.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <string.h>

static int shares(const ncfg_device_t *device)
{
	return device->managed && device->kind.kind == (int)NCFG_KIND_TUNNEL && device->kind.tunnel.shared;
}

static void want(ncfg_builder_t *builder, const char *interface, const char *tunnel, const char *text)
{
	const char      *address;
	ncfg_plan_ids_t  gate = { NULL, 0, 0 };
	ncfg_op_t        op;
	ncfg_op_t        inverse;
	ncfg_reason_t    reason;
	uint32_t         id;
	size_t           at;

	for (at = 0; at < builder->observed->address_count; at++) {
		const ncfg_observed_address_t *seen = &builder->observed->addresses[at];

		if (seen->interface && strcmp(seen->interface, interface) == 0 &&
		    ncfg_plan_address_equal(seen->address, text)) {
			return;
		}
	}
	address = ncfg_plan_intern(builder->plan, text);
	if (!address) {
		return;
	}
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_ADDR_ADD;
	op.u.addr_add.iface = interface;
	op.u.addr_add.addr = address;
	memset(&inverse, 0, sizeof(inverse));
	inverse.kind = NCFG_OP_ADDR_DEL;
	inverse.u.addr_del.iface = interface;
	inverse.u.addr_del.addr = address;
	reason = ncfg_plan_reason_absent(interface,
	    ncfg_plan_internf(builder->plan, "tunnel %s", tunnel), address);
	ncfg_builder_gate(builder, interface, &gate);
	id = ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count, &inverse);
	ncfg_plan_ids_free(&gate);
	if (id != NCFG_PLAN_NO_ACTION) {
		ncfg_plan_note_added(builder, interface, address, id);
	}
}

void ncfg_plan_shared_addresses(ncfg_builder_t *builder, const ncfg_device_t *device)
{
	ncfg_shared_address_t shared;
	const char           *uplink = device->kind.tunnel.remote_from;

	if (!shares(device) || !uplink ||
	    !ncfg_observed_shared_address(builder->observed, &device->kind.tunnel, &shared, NULL, 0)) {
		return;
	}
	if (ncfg_plan_link_is_plannable(builder, uplink)) {
		want(builder, uplink, device->name, ncfg_plan_internf(builder->plan, "%s/128", shared.local));
	}
	if (ncfg_plan_link_is_plannable(builder, device->name)) {
		want(builder, device->name, device->name,
		    ncfg_plan_internf(builder->plan, "%s/32", shared.address));
	}
}

int ncfg_plan_shared_holds(const ncfg_builder_t *builder, const char *interface, const char *address)
{
	size_t at;

	for (at = 0; interface && address && at < builder->desired->device_count; at++) {
		const ncfg_device_t  *device = &builder->desired->devices[at];
		ncfg_shared_address_t shared;
		char                  text[NCFG_ADDRESS_MAX];
		int                   inside;

		if (!shares(device)) {
			continue;
		}
		inside = strcmp(interface, device->name) == 0;
		if ((!inside && (!device->kind.tunnel.remote_from ||
		        strcmp(interface, device->kind.tunnel.remote_from) != 0)) ||
		    !ncfg_observed_shared_address(builder->observed, &device->kind.tunnel, &shared, NULL, 0)) {
			continue;
		}
		(void)snprintf(text, sizeof(text), inside ? "%s/32" : "%s/128",
		    inside ? shared.address : shared.local);
		if (ncfg_plan_address_equal(text, address)) {
			return 1;
		}
	}
	return 0;
}
