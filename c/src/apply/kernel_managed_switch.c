/*
 * kernel_managed_switch.c -- `managed_switch.set` carried out (project.md
 * 10.1117): the switch reached as the op says, read, and moved to what the
 * op carries in the order ncfg/managed_switch.h gives.
 *
 * The op carries the switch's address, SNMP words and secret references
 * itself rather than naming a block, so that the inverse a confirm window
 * runs reaches a switch whose block the new document no longer has. Its
 * secrets are resolved here, through the executor's resolver, and never
 * leave this call.
 */
#include "kernel_internal.h"

#include "ncfg/log.h"
#include "ncfg/managed_switch.h"

#include <stdlib.h>
#include <string.h>

/* "provider:name" back into a reference, borrowing NAME from the text. */
static int reference_of(const char *text, ncfg_secret_ref_t *out, char *name, size_t name_size)
{
	const char *colon;
	int         provider;

	if (!text) {
		return 0;
	}
	colon = strchr(text, ':');
	provider = colon ? ncfg_secret_provider_from_word(text, (size_t)(colon - text)) : -1;
	if (provider < 0 || strlen(colon + 1) + 1u > name_size) {
		return 0;
	}
	memcpy(name, colon + 1, strlen(colon + 1) + 1u);
	out->provider = provider;
	out->name = name;
	return 1;
}

int ncfg_kernel_managed_switch_op(const ncfg_kernel_world_t *world, const ncfg_op_t *op, char *err,
    size_t err_size)
{
	ncfg_managed_switch_t sw;
	ncfg_secret_ref_t     refs[3];
	char                  names[3][256];
	ncfg_msw_want_t       want;
	ncfg_msw_state_t      state;
	ncfg_snmp_session_t  *session;
	int                   ok;

	memset(&sw, 0, sizeof(sw));
	memset(refs, 0, sizeof(refs));
	sw.name = (char *)(uintptr_t)op->u.managed_switch.name;
	sw.address = (char *)(uintptr_t)op->u.managed_switch.address;
	if (!sw.name || !sw.address) {
		ncfg_error_set(err, err_size, "managed_switch.set names no switch or no address");
		return 0;
	}
	sw.port.has = op->u.managed_switch.port != 0;
	sw.port.value = op->u.managed_switch.port;
	sw.snmp_version = (char *)(uintptr_t)op->u.managed_switch.version;
	sw.snmp_user = (char *)(uintptr_t)op->u.managed_switch.user;
	sw.snmp_auth = (char *)(uintptr_t)op->u.managed_switch.auth;
	sw.snmp_privacy = (char *)(uintptr_t)op->u.managed_switch.privacy;
	if (reference_of(op->u.managed_switch.auth_secret, &refs[0], names[0], sizeof(names[0]))) {
		sw.auth_secret = &refs[0];
	}
	if (reference_of(op->u.managed_switch.privacy_secret, &refs[1], names[1], sizeof(names[1]))) {
		sw.privacy_secret = &refs[1];
	}
	if (reference_of(op->u.managed_switch.community_secret, &refs[2], names[2], sizeof(names[2]))) {
		sw.community_secret = &refs[2];
	}
	session = ncfg_msw_connect(&sw, world->secrets, err, err_size);
	if (!session) {
		return 0;
	}
	if (!ncfg_msw_read(session, sw.name, &state, err, err_size)) {
		ncfg_snmp_close(session);
		return 0;
	}
	memset(&want, 0, sizeof(want));
	want.vlans = op->u.managed_switch.vlans;
	want.vlan_count = op->u.managed_switch.vlan_count;
	want.vlan_names = op->u.managed_switch.vlan_names;
	want.vlan_name_count = op->u.managed_switch.vlan_name_count;
	want.ports = op->u.managed_switch.ports;
	want.port_count = op->u.managed_switch.port_count;
	want.system_name = op->u.managed_switch.system_name;
	want.location = op->u.managed_switch.location;
	want.contact = op->u.managed_switch.contact;
	want.save = op->u.managed_switch.save;
	ok = ncfg_msw_converge(session, sw.name, &state, &want, err, err_size);
	if (ok) {
		ncfg_log_emitf("switch", NCFG_LOG_NOTE, "switch `%s` at %s set: %zu VLAN%s, %zu port%s",
		    sw.name, sw.address, want.vlan_count, want.vlan_count == 1u ? "" : "s", want.port_count,
		    want.port_count == 1u ? "" : "s");
	}
	/* What it holds now, set or half set, for the plan after this one. */
	ncfg_observe_managed_switch_remember(&sw, &state);
	ncfg_msw_state_free(&state);
	ncfg_snmp_close(session);
	return ok;
}
