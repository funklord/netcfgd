/*
 * managed_switch.c -- each `managed_switch` block's switch, planned (project.md
 * 10.1117).
 *
 * ONE OP A SWITCH
 *   `managed_switch.set` carries the switch's whole wanted state -- the VLANs
 *   the block names, their names, its ports' settings, its system strings --
 *   as `swconfig.set` carries a router's table (10.1094), and the executor
 *   moves the switch there in the order switches accept. Planned where any of
 *   it differs from what was read; its inverse is what was read, for the
 *   same VLANs, names, ports and strings, so a confirm window's revert puts
 *   back what was there. A VLAN this apply creates is, in the inverse, one
 *   that must not exist.
 *
 * NEVER LOCKED OUT
 *   There is no confirm window on the switch's side: a change that cuts this
 *   host off from the switch cannot be reverted, because the revert needs the
 *   switch to answer. So a change that takes the management VLAN off an
 *   uplink, moves an uplink's PVID or disables an uplink is refused, by name,
 *   and nothing is planned for that switch.
 */
#include "plan_internal.h"

#include "ncfg/managed_switch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const ncfg_observed_managed_switch_t *seen_of(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; observed && at < observed->managed_switch_count; at++) {
		if (observed->managed_switches[at].name && strcmp(observed->managed_switches[at].name, name) == 0) {
			return &observed->managed_switches[at];
		}
	}
	return NULL;
}

static unsigned long vid_of(const char *line)
{
	return line ? strtoul(line, NULL, 10) : 0u;
}

/* The line for VID among LINES, or NULL. */
static const char *line_for(char *const *lines, size_t count, unsigned long vid)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (vid_of(lines[at]) == vid) {
			return lines[at];
		}
	}
	return NULL;
}

/* The text after "VID:", trimmed. */
static const char *after_colon(const char *line)
{
	const char *colon = line ? strchr(line, ':') : NULL;

	if (!colon) {
		return "";
	}
	colon++;
	while (*colon == ' ') {
		colon++;
	}
	return colon;
}

/* Whether port TOKEN (with its `t`) is among LINE's. */
static int line_has(const char *line, const char *token)
{
	const char *at = after_colon(line);
	size_t      length = strlen(token);

	while (*at) {
		size_t word = strcspn(at, " ");

		if (word == length && strncmp(at, token, length) == 0) {
			return 1;
		}
		at += word;
		while (*at == ' ') {
			at++;
		}
	}
	return 0;
}

static size_t token_count(const char *line)
{
	const char *at = after_colon(line);
	size_t      count = 0;

	while (*at) {
		count++;
		at += strcspn(at, " ");
		while (*at == ' ') {
			at++;
		}
	}
	return count;
}

/* The same ports, tagged alike, in any order; NULL is no VLAN at all. */
static int same_line(const char *a, const char *b)
{
	const char *at;

	if (!a || !b) {
		return a == b;
	}
	if (token_count(a) != token_count(b)) {
		return 0;
	}
	at = after_colon(a);
	while (*at) {
		char   token[NCFG_MSW_NAME_MAX + 2u];
		size_t word = strcspn(at, " ");

		if (word >= sizeof(token)) {
			return 0;
		}
		memcpy(token, at, word);
		token[word] = '\0';
		if (!line_has(b, token)) {
			return 0;
		}
		at += word;
		while (*at == ' ') {
			at++;
		}
	}
	return 1;
}

static const ncfg_observed_switch_port_t *port_seen(const ncfg_observed_managed_switch_t *seen,
    const char *name)
{
	size_t at;

	for (at = 0; at < seen->port_count; at++) {
		if (strcmp(seen->ports[at].name, name) == 0) {
			return &seen->ports[at];
		}
	}
	return NULL;
}

/* A port's untagged VLAN in the wanted VLANs, or 0. */
static unsigned long untagged_in(char *const *lines, size_t count, const char *port)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (line_has(lines[at], port)) {
			return vid_of(lines[at]);
		}
	}
	return 0;
}

static int tagged_or_untagged(const char *line, const char *port)
{
	char tagged[NCFG_MSW_NAME_MAX + 2u];

	snprintf(tagged, sizeof(tagged), "%st", port);
	return line_has(line, port) || line_has(line, tagged);
}

/* The lockout rules; 0 with the refusal said. */
static int reachable_after(ncfg_builder_t *builder, const ncfg_managed_switch_t *sw,
    const ncfg_observed_managed_switch_t *seen, int vlans)
{
	const unsigned long management = sw->management_vlan.has ? (unsigned long)sw->management_vlan.value : 1u;
	const char         *managed = line_for(sw->vlans, sw->vlan_count, management);
	size_t              at;

	for (at = 0; at < sw->uplink_count; at++) {
		const char                        *uplink = sw->uplinks[at];
		const ncfg_observed_switch_port_t *port = port_seen(seen, uplink);
		unsigned long                      wanted;
		size_t                             one;

		if (!port) {
			ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: its uplink `%s` is no port the "
			    "switch has, so nothing is set on it", sw->name, uplink);
			return 0;
		}
		if (vlans && managed && !tagged_or_untagged(managed, uplink)) {
			ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: refused, as it would take the "
			    "management VLAN %lu off uplink `%s`, and this host would not reach the switch to "
			    "put it back", sw->name, management, uplink);
			return 0;
		}
		wanted = vlans ? untagged_in(sw->vlans, sw->vlan_count, uplink) : 0u;
		if (wanted && port->pvid && (int64_t)wanted != port->pvid) {
			ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: refused, as it would move "
			    "uplink `%s`'s PVID from %lld to %lu, and this host would not reach the switch to put "
			    "it back", sw->name, uplink, (long long)port->pvid, wanted);
			return 0;
		}
		for (one = 0; one < sw->port_count; one++) {
			if (strcmp(sw->ports[one].name, uplink) == 0 && sw->ports[one].enabled.has &&
			    !sw->ports[one].enabled.value) {
				ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: refused, as it would "
				    "disable uplink `%s`", sw->name, uplink);
				return 0;
			}
		}
	}
	return 1;
}

/* Every port a VLAN line names is one the switch has. */
static int ports_exist(ncfg_builder_t *builder, const ncfg_managed_switch_t *sw,
    const ncfg_observed_managed_switch_t *seen)
{
	size_t at;

	for (at = 0; at < sw->vlan_count; at++) {
		const char *cursor = after_colon(sw->vlans[at]);

		while (*cursor) {
			char   name[NCFG_MSW_NAME_MAX + 2u];
			size_t word = strcspn(cursor, " ");

			if (word < sizeof(name)) {
				memcpy(name, cursor, word);
				name[word] = '\0';
				if (word > 1u && name[word - 1u] == 't' && !port_seen(seen, name)) {
					name[word - 1u] = '\0';
				}
				if (!port_seen(seen, name)) {
					ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: VLAN %lu names port "
					    "`%s`, which the switch has no bridge port of, so nothing is set on it",
					    sw->name, vid_of(sw->vlans[at]), name);
					return 0;
				}
			}
			cursor += word;
			while (*cursor == ' ') {
				cursor++;
			}
		}
	}
	for (at = 0; at < sw->port_count; at++) {
		if (!port_seen(seen, sw->ports[at].name)) {
			ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: it has no port `%s`, so nothing "
			    "is set on it", sw->name, sw->ports[at].name);
			return 0;
		}
	}
	return 1;
}

static char *port_line(const char *name, int enabled, int poe, const char *alias)
{
	ncfg_buf_t line;
	char      *copy;

	ncfg_buf_init(&line, 0);
	ncfg_buf_addf(&line, "%s\t%s\t%s\t%s%s", name, enabled < 0 ? "-" : enabled ? "1" : "0",
	    poe < 0 ? "-" : poe ? "1" : "0", alias ? "=" : "-", alias ? alias : "");
	copy = strdup(ncfg_buf_text(&line));
	ncfg_buf_free(&line);
	return copy;
}

static char *reference_text(const ncfg_secret_ref_t *reference)
{
	const char *provider = reference ? ncfg_secret_provider_word(reference->provider) : NULL;
	ncfg_buf_t  text;
	char       *copy;

	if (!reference || !provider || !reference->name) {
		return NULL;
	}
	ncfg_buf_init(&text, 0);
	ncfg_buf_addf(&text, "%s:%s", provider, reference->name);
	copy = strdup(ncfg_buf_text(&text));
	ncfg_buf_free(&text);
	return copy;
}

typedef struct {
	char  **lines;
	size_t  count;
} lines_t;

static void lines_push(lines_t *lines, char *line)
{
	char **grown;

	if (!line) {
		return;
	}
	grown = realloc(lines->lines, (lines->count + 1u) * sizeof(*grown));
	if (!grown) {
		free(line);
		return;
	}
	lines->lines = grown;
	lines->lines[lines->count++] = line;
}

static void lines_free(lines_t *lines)
{
	size_t at;

	for (at = 0; at < lines->count; at++) {
		free(lines->lines[at]);
	}
	free(lines->lines);
	memset(lines, 0, sizeof(*lines));
}

/* What an op names of the switch: its address, words and references. */
static void reach_of(const ncfg_managed_switch_t *sw, ncfg_op_t *op, char *const *refs)
{
	op->kind = NCFG_OP_MANAGED_SWITCH_SET;
	op->u.managed_switch.name = sw->name;
	op->u.managed_switch.address = sw->address;
	op->u.managed_switch.port = sw->port.has ? sw->port.value : 0;
	op->u.managed_switch.version = sw->snmp_version;
	op->u.managed_switch.user = sw->snmp_user;
	op->u.managed_switch.auth = sw->snmp_auth;
	op->u.managed_switch.privacy = sw->snmp_privacy;
	op->u.managed_switch.auth_secret = refs[0];
	op->u.managed_switch.privacy_secret = refs[1];
	op->u.managed_switch.community_secret = refs[2];
	op->u.managed_switch.save = sw->save;
}

static void plan_one(ncfg_builder_t *builder, const ncfg_managed_switch_t *sw,
    const ncfg_observed_managed_switch_t *seen)
{
	lines_t       want_vlans = { 0 }, have_vlans = { 0 };
	lines_t       want_names = { 0 }, have_names = { 0 };
	lines_t       want_ports = { 0 }, have_ports = { 0 };
	ncfg_buf_t    unmanaged;
	ncfg_buf_t    differs;
	ncfg_op_t     op;
	ncfg_op_t     inverse;
	ncfg_reason_t reason;
	char         *refs[3];
	int           vlans = sw->vlan_count > 0u;
	size_t        at;

	if (vlans && !seen->standard_vlans) {
		ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: this switch does not take VLAN "
		    "configuration over SNMP's standard MIB (sysObjectID %s), so its `vlans` are not set; its "
		    "ports and strings are", sw->name, seen->object_id ? seen->object_id : "unknown");
		vlans = 0;
	}
	if (!ports_exist(builder, sw, seen) || !reachable_after(builder, sw, seen, vlans)) {
		return;
	}
	if (sw->save && !seen->save_known) {
		ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: `save` asks for the configuration "
		    "saved, and no save is known for sysObjectID %s; what is set may not outlive the switch's "
		    "next restart", sw->name, seen->object_id ? seen->object_id : "unknown");
	}
	ncfg_buf_init(&unmanaged, 0);
	ncfg_buf_init(&differs, 0);
	/* The VLANs it holds that the block does not name, said and left. */
	for (at = 0; at < seen->vlan_count; at++) {
		if (!line_for(sw->vlans, sw->vlan_count, vid_of(seen->vlans[at]))) {
			ncfg_buf_addf(&unmanaged, "%s%lu", unmanaged.length ? ", " : "", vid_of(seen->vlans[at]));
		}
	}
	if (unmanaged.length && vlans) {
		ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s` also holds VLAN%s %s, which its block "
		    "does not name; they are left as they are", sw->name, strchr(ncfg_buf_text(&unmanaged), ',') ?
		    "s" : "", ncfg_buf_text(&unmanaged));
	}
	for (at = 0; vlans && at < sw->vlan_count; at++) {
		const unsigned long vid = vid_of(sw->vlans[at]);
		const char         *have = line_for(seen->vlans, seen->vlan_count, vid);
		const int           absent = token_count(sw->vlans[at]) == 0u;
		const char         *name = line_for(sw->vlan_names, sw->vlan_name_count, vid);
		const char         *had_name = line_for(seen->vlan_names, seen->vlan_name_count, vid);
		char                gone[16];

		snprintf(gone, sizeof(gone), "%lu:", vid);
		if ((absent && have) || (!absent && !same_line(sw->vlans[at], have))) {
			ncfg_buf_addf(&differs, "%sVLAN %lu", differs.length ? ", " : "", vid);
		}
		if (!absent && name && (!had_name || strcmp(after_colon(name), after_colon(had_name)) != 0)) {
			ncfg_buf_addf(&differs, "%sVLAN %lu's name", differs.length ? ", " : "", vid);
		}
		lines_push(&want_vlans, strdup(sw->vlans[at]));
		lines_push(&have_vlans, strdup(have ? have : gone));
		if (name && !absent) {
			lines_push(&want_names, strdup(name));
			if (had_name) {
				lines_push(&have_names, strdup(had_name));
			}
		}
	}
	for (at = 0; at < sw->port_count; at++) {
		const ncfg_managed_switch_port_t  *port = &sw->ports[at];
		const ncfg_observed_switch_port_t *had = port_seen(seen, port->name);
		const int                          enabled = port->enabled.has ? port->enabled.value : -1;
		const int                          poe = port->poe.has ? port->poe.value : -1;

		if ((enabled >= 0 && had->enabled != enabled) || (poe >= 0 && had->poe != poe) ||
		    (port->alias && strcmp(port->alias, had->alias ? had->alias : "") != 0)) {
			ncfg_buf_addf(&differs, "%sport %s", differs.length ? ", " : "", port->name);
		}
		if (poe >= 0 && had->poe < 0) {
			ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s`: port `%s` has no PoE the switch "
			    "reports, so its `poe` cannot be set", sw->name, port->name);
			lines_free(&want_vlans);
			lines_free(&have_vlans);
			lines_free(&want_names);
			lines_free(&have_names);
			lines_free(&want_ports);
			lines_free(&have_ports);
			ncfg_buf_free(&unmanaged);
			ncfg_buf_free(&differs);
			return;
		}
		lines_push(&want_ports, port_line(port->name, enabled, poe, port->alias));
		lines_push(&have_ports, port_line(port->name, enabled >= 0 ? (int)had->enabled : -1,
		    poe >= 0 ? (int)had->poe : -1, port->alias ? (had->alias ? had->alias : "") : NULL));
	}
	if ((sw->system_name && strcmp(sw->system_name, seen->system_name ? seen->system_name : "") != 0) ||
	    (sw->location && strcmp(sw->location, seen->location ? seen->location : "") != 0) ||
	    (sw->contact && strcmp(sw->contact, seen->contact ? seen->contact : "") != 0)) {
		ncfg_buf_addf(&differs, "%sits system strings", differs.length ? ", " : "");
	}
	if (differs.length) {
		refs[0] = reference_text(sw->auth_secret);
		refs[1] = reference_text(sw->privacy_secret);
		refs[2] = reference_text(sw->community_secret);
		memset(&op, 0, sizeof(op));
		reach_of(sw, &op, refs);
		op.u.managed_switch.vlans = (const char *const *)want_vlans.lines;
		op.u.managed_switch.vlan_count = want_vlans.count;
		op.u.managed_switch.vlan_names = (const char *const *)want_names.lines;
		op.u.managed_switch.vlan_name_count = want_names.count;
		op.u.managed_switch.ports = (const char *const *)want_ports.lines;
		op.u.managed_switch.port_count = want_ports.count;
		op.u.managed_switch.system_name = sw->system_name;
		op.u.managed_switch.location = sw->location;
		op.u.managed_switch.contact = sw->contact;
		memset(&inverse, 0, sizeof(inverse));
		reach_of(sw, &inverse, refs);
		inverse.u.managed_switch.vlans = (const char *const *)have_vlans.lines;
		inverse.u.managed_switch.vlan_count = have_vlans.count;
		inverse.u.managed_switch.vlan_names = (const char *const *)have_names.lines;
		inverse.u.managed_switch.vlan_name_count = have_names.count;
		inverse.u.managed_switch.ports = (const char *const *)have_ports.lines;
		inverse.u.managed_switch.port_count = have_ports.count;
		inverse.u.managed_switch.system_name = sw->system_name ? seen->system_name : NULL;
		inverse.u.managed_switch.location = sw->location ? seen->location : NULL;
		inverse.u.managed_switch.contact = sw->contact ? seen->contact : NULL;
		reason = ncfg_plan_reason_differs(NULL, "managed_switch", ncfg_buf_text(&differs),
		    "otherwise");
		(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
		for (at = 0; at < 3u; at++) {
			free(refs[at]);
		}
	}
	lines_free(&want_vlans);
	lines_free(&have_vlans);
	lines_free(&want_names);
	lines_free(&have_names);
	lines_free(&want_ports);
	lines_free(&have_ports);
	ncfg_buf_free(&unmanaged);
	ncfg_buf_free(&differs);
}

void ncfg_plan_managed_switch(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	size_t                 at;

	for (at = 0; at < desired->managed_switch_count; at++) {
		const ncfg_managed_switch_t          *sw = &desired->managed_switches[at];
		const ncfg_observed_managed_switch_t *seen = seen_of(builder->observed, sw->name);

		if (!seen || !seen->reachable) {
			ncfg_plan_warnf(builder->plan, NULL, "managed_switch `%s` at %s could not be read: %s; "
			    "nothing is set on it", sw->name, sw->address ? sw->address : "",
			    seen && seen->note ? seen->note : "it was not observed");
			continue;
		}
		plan_one(builder, sw, seen);
	}
}
