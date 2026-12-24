/*
 * render_managed_switch.c -- a `managed_switch` block written back (project.md
 * 10.1117), as lower_managed_switch.c reads it: what the compiler would refuse
 * is refused here, so that what is written compiles again.
 */
#include "render_private.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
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

/* Printable ASCII of at most CAP octets, as lower_managed_switch.c takes. */
static int text_writable(const char *text, size_t cap)
{
	size_t length = text ? strlen(text) : 0u;
	size_t at;

	if (length > cap) {
		return 0;
	}
	for (at = 0; at < length; at++) {
		if ((unsigned char)text[at] < 0x20u || (unsigned char)text[at] > 0x7eu) {
			return 0;
		}
	}
	return 1;
}

static int port_writable(const char *name)
{
	size_t length = name ? strlen(name) : 0u;
	size_t at;

	if (length == 0u || length > 64u) {
		return 0;
	}
	for (at = 0; at < length; at++) {
		const unsigned char c = (unsigned char)name[at];

		if (c <= 0x20u || c >= 0x7fu || c == '"' || c == '\\') {
			return 0;
		}
	}
	return 1;
}

/* A reference `@secret:` reads back as itself: a name, and for the file
 * provider no colon, which would be read as a provider's word. */
static int secret_writable(const ncfg_secret_ref_t *reference)
{
	if (!reference) {
		return 1;
	}
	if (!reference->name || !reference->name[0]) {
		return 0;
	}
	if (reference->provider == NCFG_SECRET_PROVIDER_FILE && strchr(reference->name, ':')) {
		return 0;
	}
	if (reference->provider == NCFG_SECRET_PROVIDER_ESTATE &&
	    (strlen(reference->name) > 64u ||
	     strspn(reference->name, "abcdefghijklmnopqrstuvwxyz0123456789._/-") != strlen(reference->name))) {
		return 0;
	}
	return 1;
}

static int word_in(const char *word, const char *const *words, size_t count)
{
	size_t at;

	for (at = 0; word && at < count; at++) {
		if (strcmp(word, words[at]) == 0) {
			return 1;
		}
	}
	return !word;
}

/* One "VID: PORTS" line as the compiler takes it; its VID, and its ports
 * and how many ports it names. */
static int vlan_writable(const char *line, unsigned long *vid, size_t *ports)
{
	const char *at = line;
	char       *end = NULL;

	*ports = 0;
	if (!line || !isdigit((unsigned char)*line)) {
		return 0;
	}
	*vid = strtoul(at, &end, 10);
	if (!end || *end != ':' || *vid < 1u || *vid > 4094u) {
		return 0;
	}
	at = end + 1;
	while (*at) {
		char   name[80];
		size_t length;

		if (*at != ' ') {
			return 0;
		}
		at++;
		length = strcspn(at, " ");
		if (length == 0u || length >= sizeof(name)) {
			return 0;
		}
		memcpy(name, at, length);
		name[length] = '\0';
		if (length > 1u && name[length - 1u] == 't') {
			name[length - 1u] = '\0';
		}
		if (!port_writable(name)) {
			return 0;
		}
		(*ports)++;
		at += length;
	}
	return 1;
}

/* Whether port NAME, untagged (no `t`), is in LINE. */
static int untagged_in_line(const char *line, const char *name)
{
	const char *at = strchr(line, ':');
	size_t      length = strlen(name);

	while (at && *at) {
		size_t word;

		at++;
		word = strcspn(at, " ");
		if (word == length && strncmp(at, name, length) == 0) {
			return 1;
		}
		at += word;
	}
	return 0;
}

/* What the compiler would refuse of SW, as a sentence; NULL where nothing. */
static const char *refusal(const ncfg_managed_switch_t *sw)
{
	static const char *const versions[] = { "3", "2c" };
	static const char *const auths[] = { "sha", "sha224", "sha256", "sha384", "sha512" };
	static const char *const privacies[] = { "aes128", "none" };
	const int                two = sw->snmp_version && strcmp(sw->snmp_version, "2c") == 0;
	size_t                   at;
	size_t                   other;

	if (!sw->address || !text_writable(sw->address, 253u)) {
		return "an address the language does not take";
	}
	if (!word_in(sw->snmp_version, versions, 2u) || !word_in(sw->snmp_auth, auths, 5u) ||
	    !word_in(sw->snmp_privacy, privacies, 2u)) {
		return "an SNMP version, auth or privacy the language does not take";
	}
	if ((sw->snmp_user && !text_writable(sw->snmp_user, 32u)) || !secret_writable(sw->auth_secret) ||
	    !secret_writable(sw->privacy_secret) || !secret_writable(sw->community_secret)) {
		return "an SNMP user or secret reference the language does not take";
	}
	if (two ? !sw->community_secret :
	          (!sw->snmp_user || !sw->auth_secret ||
	           ((!sw->snmp_privacy || strcmp(sw->snmp_privacy, "none") != 0) && !sw->privacy_secret))) {
		return "SNMP credentials the language would refuse as missing";
	}
	if (!text_writable(sw->system_name, 255u) || !text_writable(sw->location, 255u) ||
	    !text_writable(sw->contact, 255u)) {
		return "a system string the language does not take";
	}
	if (sw->vlan_count && sw->uplink_count == 0u) {
		return "VLANs with no uplinks";
	}
	for (at = 0; at < sw->uplink_count; at++) {
		if (!port_writable(sw->uplinks[at])) {
			return "an uplink that is no port's name";
		}
	}
	for (at = 0; at < sw->vlan_count; at++) {
		unsigned long vid = 0;
		size_t        ports = 0;

		if (!vlan_writable(sw->vlans[at], &vid, &ports) || (vid == 1u && ports == 0u)) {
			return "a VLAN the language does not take";
		}
		for (other = 0; other < at; other++) {
			if (strtoul(sw->vlans[other], NULL, 10) == vid) {
				return "a VLAN given twice";
			}
		}
	}
	/* A port untagged in two VLANs, or twice in one. */
	for (at = 0; at < sw->vlan_count; at++) {
		const char *cursor = strchr(sw->vlans[at], ':');

		while (cursor && *cursor) {
			char   name[80];
			size_t word;

			cursor++;
			word = strcspn(cursor, " ");
			if (word == 0u || word >= sizeof(name)) {
				break;
			}
			memcpy(name, cursor, word);
			name[word] = '\0';
			cursor += word;
			{
				const char *rest = cursor;
				char        bare[80];

				snprintf(bare, sizeof(bare), "%s", name);
				if (word > 1u && bare[word - 1u] == 't') {
					bare[word - 1u] = '\0';
				}
				while (rest && *rest) {
					size_t next;

					rest++;
					next = strcspn(rest, " ");
					if ((next == strlen(bare) && strncmp(rest, bare, next) == 0) ||
					    (next == strlen(bare) + 1u && strncmp(rest, bare, next - 1u) == 0 &&
					     rest[next - 1u] == 't')) {
						return "a VLAN naming a port twice";
					}
					rest += next;
				}
			}
			if (word > 1u && name[word - 1u] == 't') {
				continue;
			}
			for (other = at + 1u; other < sw->vlan_count; other++) {
				if (untagged_in_line(sw->vlans[other], name)) {
					return "a port untagged in two VLANs";
				}
			}
		}
	}
	for (at = 0; at < sw->vlan_name_count; at++) {
		const char   *line = sw->vlan_names[at];
		char         *end = NULL;
		unsigned long vid = isdigit((unsigned char)line[0]) ? strtoul(line, &end, 10) : 0u;
		int           held = 0;

		if (!end || end[0] != ':' || end[1] != ' ' || !end[2] || !text_writable(end + 2, 32u) ||
		    end[2] == ' ' || end[strlen(end) - 1u] == ' ') {
			return "a VLAN name the language does not take";
		}
		for (other = 0; other < sw->vlan_count; other++) {
			unsigned long its = 0;
			size_t        ports = 0;

			held = held || (vlan_writable(sw->vlans[other], &its, &ports) && its == vid && ports > 0u);
		}
		for (other = 0; other < at; other++) {
			if (strtoul(sw->vlan_names[other], NULL, 10) == vid) {
				return "a VLAN named twice";
			}
		}
		if (!held) {
			return "a name for a VLAN the block does not hold with ports";
		}
	}
	for (at = 0; at < sw->port_count; at++) {
		if (!port_writable(sw->ports[at].name) || !text_writable(sw->ports[at].alias, 64u)) {
			return "a port the language does not take";
		}
		for (other = 0; other < at; other++) {
			if (strcmp(sw->ports[other].name, sw->ports[at].name) == 0) {
				return "a port given twice";
			}
		}
	}
	return NULL;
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
	if (refusal(sw)) {
		ncfg_render_refuse(missing, "managed_switch", sw->name, "%s", refusal(sw));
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
