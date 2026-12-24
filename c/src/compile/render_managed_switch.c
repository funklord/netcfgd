/*
 * render_managed_switch.c -- a `managed_switch` block written back (project.md
 * 10.1117), as lower_managed_switch.c reads it: what the compiler would refuse
 * is refused here, so that what is written compiles again.
 */
#include "render_private.h"

#include <stdio.h>
#include <string.h>

/* What lower_managed_switch.c takes as a switch's name. */
static int name_writable(const char *name)
{
	size_t length = name ? strlen(name) : 0u;
	size_t at;

	if (length == 0u || length > 64u || strchr(name, '/') || strchr(name, ' ')) {
		return 0;
	}
	for (at = 0; at < length; at++) {
		if ((unsigned char)name[at] < 0x20u || (unsigned char)name[at] > 0x7eu) {
			return 0;
		}
	}
	return 1;
}

static void text_line(ncfg_buf_t *body, const char *indent, const char *key, const char *value)
{
	if (!value) {
		return;
	}
	ncfg_buf_addf(body, "%s%s = ", indent, key);
	ncfg_render_quote(body, value);
	ncfg_buf_add_text(body, "\n");
}

static void secret_line(ncfg_buf_t *body, const char *key, const ncfg_secret_ref_t *reference)
{
	if (!reference) {
		return;
	}
	ncfg_buf_addf(body, "\t\t%s = ", key);
	ncfg_render_quote_secret(body, reference);
	ncfg_buf_add_text(body, "\n");
}

static void list_line(ncfg_buf_t *body, const char *key, char *const *items, size_t count)
{
	size_t at;

	if (count == 0u) {
		return;
	}
	ncfg_buf_addf(body, "\t%s = [", key);
	for (at = 0; at < count; at++) {
		if (at) {
			ncfg_buf_add_text(body, ", ");
		}
		ncfg_render_quote(body, items[at]);
	}
	ncfg_buf_add_text(body, "]\n");
}

void ncfg_render_managed_switch(const ncfg_managed_switch_t *sw, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	size_t at;

	if (!name_writable(sw->name)) {
		ncfg_render_refuse(missing, "managed_switch", sw->name, "a name a switch cannot have here: a "
		    "word, as \"core\"");
		return;
	}
	if (!sw->address) {
		ncfg_render_refuse(missing, "managed_switch", sw->name, "a switch with no address");
		return;
	}
	ncfg_render_opening(text, "managed_switch", sw->name, overrides);
	ncfg_render_quote(text, sw->name);
	ncfg_buf_add_text(text, " {\n");
	text_line(text, "\t", "address", sw->address);
	ncfg_buf_add_text(text, "\tsnmp {\n");
	text_line(text, "\t\t", "version", sw->snmp_version);
	if (sw->port.has) {
		ncfg_buf_addf(text, "\t\tport = %lld\n", (long long)sw->port.value);
	}
	text_line(text, "\t\t", "user", sw->snmp_user);
	text_line(text, "\t\t", "auth", sw->snmp_auth);
	text_line(text, "\t\t", "privacy", sw->snmp_privacy);
	secret_line(text, "auth_secret", sw->auth_secret);
	secret_line(text, "privacy_secret", sw->privacy_secret);
	secret_line(text, "community_secret", sw->community_secret);
	ncfg_buf_add_text(text, "\t}\n");
	text_line(text, "\t", "system_name", sw->system_name);
	text_line(text, "\t", "location", sw->location);
	text_line(text, "\t", "contact", sw->contact);
	list_line(text, "vlans", sw->vlans, sw->vlan_count);
	list_line(text, "vlan_names", sw->vlan_names, sw->vlan_name_count);
	if (sw->management_vlan.has) {
		ncfg_buf_addf(text, "\tmanagement_vlan = %lld\n", (long long)sw->management_vlan.value);
	}
	list_line(text, "uplinks", sw->uplinks, sw->uplink_count);
	for (at = 0; at < sw->port_count; at++) {
		const ncfg_managed_switch_port_t *port = &sw->ports[at];

		ncfg_buf_add_text(text, "\tport ");
		ncfg_render_quote(text, port->name);
		ncfg_buf_add_text(text, " {\n");
		text_line(text, "\t\t", "alias", port->alias);
		if (port->enabled.has) {
			ncfg_buf_addf(text, "\t\tenabled = %s\n", port->enabled.value ? "true" : "false");
		}
		if (port->poe.has) {
			ncfg_buf_addf(text, "\t\tpoe = %s\n", port->poe.value ? "true" : "false");
		}
		ncfg_buf_add_text(text, "\t}\n");
	}
	if (sw->save) {
		ncfg_buf_add_text(text, "\tsave = true\n");
	}
	ncfg_buf_add_text(text, "}\n");
}
