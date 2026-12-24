/*
 * lower_managed_switch.c -- a `managed_switch` block: a switch this host sets
 * over SNMP (project.md 10.1117).
 *
 *     managed_switch "core" {
 *         address = "10.0.0.2"
 *         snmp {
 *             user        = "netcfgd"
 *             auth_secret    = "@secret:core-auth"
 *             privacy_secret = "@secret:core-privacy"
 *         }
 *         uplinks    = ["24"]
 *         vlans      = ["1: 1 2 3 24", "10: 4 5 24t"]
 *         vlan_names = ["10: staff"]
 *         port "4" { alias = "printer"; poe = false }
 *     }
 *
 * Not `switch`, which holds a link down (0329); not `swconfig`, which is a
 * router's own chip (10.1094) -- though its VLANs are written the same way,
 * being the same concept, with ports by the switch's own ifName. A VLAN
 * written "VID:" with no port is one that must not exist.
 */
#include "lower_internal.h"

#include "ncfg/buf.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PORT_NAME_MAX  64u
#define VLAN_NAME_MAX  32u
#define TEXT_MAX       255u

static const char *const help_vlan = "its VID, a colon, then its ports by the switch's names, "
                                     "`t` after a tagged one, as \"10: 4 5 24t\"";

/* A name the switch's ifName could be, and a VLAN's list can hold. */
static int port_name_valid(const char *name)
{
	size_t length = strlen(name);
	size_t at;

	if (length == 0u || length > PORT_NAME_MAX) {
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

/* Printable ASCII of at most CAP octets: what a switch's string holds. */
static int text_valid(const char *text, size_t cap)
{
	size_t length = strlen(text);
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

typedef struct {
	unsigned long vid;
	char        **ports;   /* names, without `t` */
	int          *tagged;
	size_t        count;
} parsed_vlan_t;

/* "VID: PORTS" into its canonical text -- single spaces, ports as written --
 * and its parts. 0 with a diagnostic. */
static int vlan_line(ncfg_lower_ctx_t *ctx, const ncfg_word_t *entry, char **text, parsed_vlan_t *out)
{
	const char *at = entry->text;
	char       *end = NULL;
	ncfg_buf_t  canonical;

	memset(out, 0, sizeof(*out));
	while (*at == ' ' || *at == '\t') {
		at++;
	}
	out->vid = isdigit((unsigned char)*at) ? strtoul(at, &end, 10) : 0u;
	while (end && (*end == ' ' || *end == '\t')) {
		end++;
	}
	if (!end || *end != ':') {
		ncfg_diag(ctx, entry->span, "`%s` is not a switch VLAN: %s", entry->text, help_vlan);
		return 0;
	}
	if (out->vid < 1u || out->vid > 4094u) {
		ncfg_diag(ctx, entry->span, "VLAN %lu in `%s` is outside 1 to 4094", out->vid, entry->text);
		return 0;
	}
	ncfg_buf_init(&canonical, 0);
	ncfg_buf_addf(&canonical, "%lu:", out->vid);
	at = end + 1;
	for (;;) {
		size_t length;
		char   name[PORT_NAME_MAX + 2u];
		char **grown;
		int   *flags;
		size_t other;

		while (*at == ' ' || *at == '\t') {
			at++;
		}
		if (!*at) {
			break;
		}
		length = strcspn(at, " \t");
		if (length > PORT_NAME_MAX + 1u) {
			ncfg_diag(ctx, entry->span, "VLAN %lu: a port name longer than %u", out->vid, PORT_NAME_MAX);
			goto failed;
		}
		memcpy(name, at, length);
		name[length] = '\0';
		ncfg_buf_addf(&canonical, " %s", name);
		at += length;
		grown = realloc(out->ports, (out->count + 1u) * sizeof(*grown));
		flags = grown ? realloc(out->tagged, (out->count + 1u) * sizeof(*flags)) : NULL;
		if (grown) {
			out->ports = grown;
		}
		if (!grown || !flags) {
			goto failed;
		}
		out->tagged = flags;
		/* `t` after a tagged port, as swconfig writes it: always, so the
		 * meaning is the text's and not the switch's. */
		out->tagged[out->count] = length > 1u && name[length - 1u] == 't';
		if (out->tagged[out->count]) {
			name[length - 1u] = '\0';
		}
		if (!port_name_valid(name)) {
			ncfg_diag(ctx, entry->span, "VLAN %lu: `%s` is not a port's name: what the switch's "
			    "ifName says, with no space or quote", out->vid, name);
			goto failed;
		}
		for (other = 0; other < out->count; other++) {
			if (strcmp(out->ports[other], name) == 0) {
				ncfg_diag(ctx, entry->span, "VLAN %lu names port `%s` twice", out->vid, name);
				goto failed;
			}
		}
		out->ports[out->count] = ncfg_dup(ctx, name);
		if (!out->ports[out->count]) {
			goto failed;
		}
		out->count++;
	}
	*text = ncfg_dup(ctx, ncfg_buf_text(&canonical));
	ncfg_buf_free(&canonical);
	return *text != NULL;
failed:
	ncfg_buf_free(&canonical);
	ncfg_strings_free(out->ports, out->count);
	free(out->tagged);
	memset(out, 0, sizeof(*out));
	return 0;
}

static int compare_vid(const void *left, const void *right)
{
	unsigned long a = strtoul(*(char *const *)left, NULL, 10);
	unsigned long b = strtoul(*(char *const *)right, NULL, 10);

	return a < b ? -1 : a > b ? 1 : 0;
}

static int compare_port(const void *left, const void *right)
{
	return strcmp(((const ncfg_managed_switch_port_t *)left)->name,
	    ((const ncfg_managed_switch_port_t *)right)->name);
}

/* A string key that has to be printable text of at most CAP octets. */
static char *text_value(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment, size_t cap)
{
	char *text = ncfg_as_string(ctx, assignment->value);

	if (text && !text_valid(text, cap)) {
		ncfg_diag(ctx, assignment->span, "`%s` is printable text of at most %zu characters",
		    assignment->key, cap);
		free(text);
		return NULL;
	}
	return text;
}

static void secret_value(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_secret_ref_t **slot)
{
	ncfg_secret_ref_t reference;

	memset(&reference, 0, sizeof(reference));
	if (!ncfg_as_secret(ctx, assignment->value, &reference)) {
		return;
	}
	if (*slot) {
		free((*slot)->name);
		free(*slot);
	}
	*slot = malloc(sizeof(**slot));
	if (!*slot) {
		free(reference.name);
		return;
	}
	**slot = reference;
}

static void replace_text(char **slot, char *text)
{
	if (text) {
		free(*slot);
		*slot = text;
	}
}

static void lower_snmp(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block, ncfg_managed_switch_t *sw)
{
	size_t i;

	for (i = 0; i < block->items.count; i++) {
		const ncfg_ast_item_t       *item = block->items.at[i];
		const ncfg_ast_assignment_t *assignment;
		const char                  *key;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "unknown block `%s` in snmp: it holds version, port, "
			    "user, auth, privacy, auth_secret, privacy_secret and community_secret", item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		key = assignment->key;
		if (strcmp(key, "version") == 0) {
			char *version = ncfg_as_string(ctx, assignment->value);

			if (version && strcmp(version, "3") != 0 && strcmp(version, "2c") != 0) {
				ncfg_diag(ctx, assignment->span, "snmp version `%s`: \"3\", or \"2c\" for a switch "
				    "that has no v3", version);
				free(version);
				version = NULL;
			}
			replace_text(&sw->snmp_version, version);
		} else if (strcmp(key, "port") == 0) {
			int64_t number = 0;

			if (ncfg_as_u32(ctx, assignment->value, &number)) {
				if (number < 1 || number > 65535) {
					ncfg_diag(ctx, assignment->span, "snmp port %lld is not a UDP port",
					    (long long)number);
				} else {
					sw->port.has = 1;
					sw->port.value = number;
				}
			}
		} else if (strcmp(key, "user") == 0) {
			replace_text(&sw->snmp_user, text_value(ctx, assignment, 32u));
		} else if (strcmp(key, "auth") == 0) {
			char *auth = ncfg_as_string(ctx, assignment->value);

			if (auth && strcmp(auth, "sha") != 0 && strcmp(auth, "sha224") != 0 &&
			    strcmp(auth, "sha256") != 0 && strcmp(auth, "sha384") != 0 &&
			    strcmp(auth, "sha512") != 0) {
				ncfg_diag(ctx, assignment->span, "snmp auth `%s`: sha256, sha, sha224, sha384 or "
				    "sha512 (MD5 is refused: RFC 3414's MD5 is broken)", auth);
				free(auth);
				auth = NULL;
			}
			replace_text(&sw->snmp_auth, auth);
		} else if (strcmp(key, "privacy") == 0) {
			char *privacy = ncfg_as_string(ctx, assignment->value);

			if (privacy && strcmp(privacy, "aes128") != 0 && strcmp(privacy, "none") != 0) {
				ncfg_diag(ctx, assignment->span, "snmp privacy `%s`: aes128, or none (DES is "
				    "refused)", privacy);
				free(privacy);
				privacy = NULL;
			}
			replace_text(&sw->snmp_privacy, privacy);
		} else if (strcmp(key, "auth_secret") == 0) {
			secret_value(ctx, assignment, &sw->auth_secret);
		} else if (strcmp(key, "privacy_secret") == 0) {
			secret_value(ctx, assignment, &sw->privacy_secret);
		} else if (strcmp(key, "community_secret") == 0) {
			secret_value(ctx, assignment, &sw->community_secret);
		} else {
			ncfg_diag(ctx, assignment->span, "unknown snmp key `%s`: it holds version, user, auth, "
			    "privacy, auth_secret, privacy_secret and community_secret", key);
		}
	}
}

static void lower_port(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block, ncfg_managed_switch_t *sw)
{
	ncfg_managed_switch_port_t  port;
	ncfg_managed_switch_port_t *slot;
	size_t                      i;

	memset(&port, 0, sizeof(port));
	port.name = ncfg_require_label(ctx, block);
	if (!port.name) {
		return;
	}
	if (!port_name_valid(port.name)) {
		ncfg_diag(ctx, block->span, "`%s` is not a port's name: what the switch's ifName says",
		    port.name);
		free(port.name);
		return;
	}
	for (i = 0; i < sw->port_count; i++) {
		if (strcmp(sw->ports[i].name, port.name) == 0) {
			ncfg_diag(ctx, block->span, "port `%s` is given twice on switch `%s`", port.name, sw->name);
			free(port.name);
			return;
		}
	}
	for (i = 0; i < block->items.count; i++) {
		const ncfg_ast_item_t       *item = block->items.at[i];
		const ncfg_ast_assignment_t *assignment;
		int                          flag = 0;

		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			if (item->kind == NCFG_AST_ITEM_BLOCK) {
				ncfg_diag(ctx, item->as.block.span, "a switch port holds alias, enabled and poe");
			}
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "alias") == 0) {
			replace_text(&port.alias, text_value(ctx, assignment, 64u));
		} else if (strcmp(assignment->key, "enabled") == 0) {
			if (ncfg_as_bool(ctx, assignment->value, &flag)) {
				port.enabled.has = 1;
				port.enabled.value = flag;
			}
		} else if (strcmp(assignment->key, "poe") == 0) {
			if (ncfg_as_bool(ctx, assignment->value, &flag)) {
				port.poe.has = 1;
				port.poe.value = flag;
			}
		} else {
			ncfg_diag(ctx, assignment->span, "unknown switch port key `%s`: a port holds alias, "
			    "enabled and poe", assignment->key);
		}
	}
	slot = ncfg_push(ctx, &sw->ports, &sw->port_count, sizeof(*slot));
	if (slot) {
		*slot = port;
	} else {
		free(port.name);
		free(port.alias);
	}
}

/* The checks across keys, once the block is read. */
static void check_switch(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block, ncfg_managed_switch_t *sw,
    parsed_vlan_t *parsed, size_t parsed_count)
{
	const int version_two = sw->snmp_version && strcmp(sw->snmp_version, "2c") == 0;
	size_t    at;
	size_t    one;
	size_t    other;

	if (!sw->address) {
		ncfg_diag(ctx, block->span, "switch `%s` has no `address`: where its SNMP agent answers",
		    sw->name);
	}
	if (version_two && !sw->community_secret) {
		ncfg_diag(ctx, block->span, "switch `%s` asks for SNMP v2c and names no `community_secret` "
		    "in its snmp block", sw->name);
	}
	if (!version_two) {
		if (!sw->snmp_user || !sw->auth_secret) {
			ncfg_diag(ctx, block->span, "switch `%s` needs, for SNMP v3, a `user` and an "
			    "`auth_secret` in its snmp block", sw->name);
		}
		if ((!sw->snmp_privacy || strcmp(sw->snmp_privacy, "none") != 0) && !sw->privacy_secret) {
			ncfg_diag(ctx, block->span, "switch `%s` needs a `privacy_secret` in its snmp block, or "
			    "`privacy = \"none\"`", sw->name);
		}
	}
	if (sw->vlan_count && sw->uplink_count == 0u) {
		ncfg_diag(ctx, block->span, "switch `%s` manages VLANs and names no `uplinks`: the ports this "
		    "host reaches it through, which no change may cut off", sw->name);
	}
	/* A port untagged in two VLANs has no one PVID. */
	for (at = 0; at < parsed_count; at++) {
		for (one = 0; one < parsed[at].count; one++) {
			if (parsed[at].tagged[one]) {
				continue;
			}
			for (other = at + 1u; other < parsed_count; other++) {
				for (size_t two = 0; two < parsed[other].count; two++) {
					if (!parsed[other].tagged[two] &&
					    strcmp(parsed[at].ports[one], parsed[other].ports[two]) == 0) {
						ncfg_diag(ctx, block->span, "switch `%s`: port `%s` is untagged in VLAN %lu "
						    "and VLAN %lu; a port's untagged VLAN is its PVID, and it has one",
						    sw->name, parsed[at].ports[one], parsed[at].vid, parsed[other].vid);
					}
				}
			}
		}
		if (parsed[at].count == 0u && parsed[at].vid == 1u) {
			ncfg_diag(ctx, block->span, "switch `%s`: VLAN 1 cannot be one that must not exist",
			    sw->name);
		}
	}
	/* A name is for a VLAN the block manages and that exists. */
	for (at = 0; at < sw->vlan_name_count; at++) {
		unsigned long vid = strtoul(sw->vlan_names[at], NULL, 10);
		int           found = 0;

		for (one = 0; one < parsed_count; one++) {
			found = found || (parsed[one].vid == vid && parsed[one].count > 0u);
		}
		if (!found) {
			ncfg_diag(ctx, block->span, "switch `%s` names VLAN %lu, which its `vlans` does not hold "
			    "with ports", sw->name, vid);
		}
	}
}

int ncfg_lower_managed_switch(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_managed_switch_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	ncfg_managed_switch_t   sw;
	parsed_vlan_t          *parsed = NULL;
	size_t                  parsed_count = 0;
	size_t                  i;

	memset(&sw, 0, sizeof(sw));
	sw.name = ncfg_require_label(ctx, block);
	if (!sw.name) {
		return 0;
	}
	if (!text_valid(sw.name, 64u) || !sw.name[0] || strchr(sw.name, '/') || strchr(sw.name, ' ')) {
		ncfg_diag(ctx, block->span, "`%s` is not a switch's name here: a word, as \"core\"", sw.name);
		free(sw.name);
		return 0;
	}
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t       *item = merged->items[i].item;
		const ncfg_ast_assignment_t *assignment;
		const char                  *key;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			if (strcmp(item->as.block.head, "snmp") == 0) {
				lower_snmp(ctx, &item->as.block, &sw);
			} else if (strcmp(item->as.block.head, "port") == 0) {
				lower_port(ctx, &item->as.block, &sw);
			} else {
				ncfg_diag(ctx, item->as.block.span, "unknown managed_switch block `%s`: a switch "
				    "holds `snmp` and `port` blocks", item->as.block.head);
			}
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		key = assignment->key;
		if (strcmp(key, "address") == 0) {
			replace_text(&sw.address, text_value(ctx, assignment, 253u));
		} else if (strcmp(key, "system_name") == 0) {
			replace_text(&sw.system_name, text_value(ctx, assignment, TEXT_MAX));
		} else if (strcmp(key, "location") == 0) {
			replace_text(&sw.location, text_value(ctx, assignment, TEXT_MAX));
		} else if (strcmp(key, "contact") == 0) {
			replace_text(&sw.contact, text_value(ctx, assignment, TEXT_MAX));
		} else if (strcmp(key, "management_vlan") == 0) {
			int64_t number = 0;

			if (ncfg_as_u32(ctx, assignment->value, &number)) {
				if (number < 1 || number > 4094) {
					ncfg_diag(ctx, assignment->span, "management_vlan %lld is outside 1 to 4094",
					    (long long)number);
				} else {
					sw.management_vlan.has = 1;
					sw.management_vlan.value = number;
				}
			}
		} else if (strcmp(key, "save") == 0) {
			(void)ncfg_as_bool(ctx, assignment->value, &sw.save);
		} else if (strcmp(key, "uplinks") == 0) {
			ncfg_words_t words;
			size_t       at;

			memset(&words, 0, sizeof(words));
			if (!ncfg_as_words(ctx, assignment->value, &words)) {
				continue;
			}
			ncfg_strings_free(sw.uplinks, sw.uplink_count);
			sw.uplinks = NULL;
			sw.uplink_count = 0;
			for (at = 0; at < words.count; at++) {
				if (!port_name_valid(words.at[at].text)) {
					ncfg_diag(ctx, words.at[at].span, "`%s` is not a port's name", words.at[at].text);
					continue;
				}
				(void)ncfg_push_string_owned(ctx, &sw.uplinks, &sw.uplink_count,
				    ncfg_dup(ctx, words.at[at].text));
			}
			ncfg_words_free(&words);
		} else if (strcmp(key, "vlans") == 0) {
			ncfg_words_t entries;
			size_t       at;

			memset(&entries, 0, sizeof(entries));
			if (!ncfg_as_lines(ctx, assignment->value, &entries)) {
				continue;
			}
			ncfg_strings_free(sw.vlans, sw.vlan_count);
			sw.vlans = NULL;
			sw.vlan_count = 0;
			for (at = 0; at < parsed_count; at++) {
				ncfg_strings_free(parsed[at].ports, parsed[at].count);
				free(parsed[at].tagged);
			}
			free(parsed);
			parsed = calloc(entries.count ? entries.count : 1u, sizeof(*parsed));
			parsed_count = 0;
			for (at = 0; parsed && at < entries.count; at++) {
				char  *text = NULL;
				int    again = 0;
				size_t other;

				if (!vlan_line(ctx, &entries.at[at], &text, &parsed[parsed_count])) {
					continue;
				}
				for (other = 0; other < parsed_count; other++) {
					again = again || parsed[other].vid == parsed[parsed_count].vid;
				}
				if (again) {
					ncfg_diag(ctx, entries.at[at].span, "VLAN %lu is given twice on switch `%s`",
					    parsed[parsed_count].vid, sw.name);
					free(text);
					ncfg_strings_free(parsed[parsed_count].ports, parsed[parsed_count].count);
					free(parsed[parsed_count].tagged);
					continue;
				}
				parsed_count++;
				(void)ncfg_push_string_owned(ctx, &sw.vlans, &sw.vlan_count, text);
			}
			ncfg_words_free(&entries);
		} else if (strcmp(key, "vlan_names") == 0) {
			ncfg_words_t entries;
			size_t       at;

			memset(&entries, 0, sizeof(entries));
			if (!ncfg_as_lines(ctx, assignment->value, &entries)) {
				continue;
			}
			ncfg_strings_free(sw.vlan_names, sw.vlan_name_count);
			sw.vlan_names = NULL;
			sw.vlan_name_count = 0;
			for (at = 0; at < entries.count; at++) {
				const char   *text = entries.at[at].text;
				char         *end = NULL;
				unsigned long vid = strtoul(text, &end, 10);
				char          canonical[64];
				size_t        other;
				int           again = 0;

				while (end && (*end == ' ' || *end == '\t')) {
					end++;
				}
				if (!end || end == text || *end != ':' || vid < 1u || vid > 4094u) {
					ncfg_diag(ctx, entries.at[at].span, "`%s` is not a VLAN's name: its VID, a colon, "
					    "the name, as \"10: staff\"", text);
					continue;
				}
				end++;
				while (*end == ' ' || *end == '\t') {
					end++;
				}
				if (!*end || !text_valid(end, VLAN_NAME_MAX)) {
					ncfg_diag(ctx, entries.at[at].span, "VLAN %lu's name is printable text of 1 to %u "
					    "characters", vid, VLAN_NAME_MAX);
					continue;
				}
				for (other = 0; other < sw.vlan_name_count; other++) {
					again = again || strtoul(sw.vlan_names[other], NULL, 10) == vid;
				}
				if (again) {
					ncfg_diag(ctx, entries.at[at].span, "VLAN %lu is named twice", vid);
					continue;
				}
				snprintf(canonical, sizeof(canonical), "%lu: %s", vid, end);
				(void)ncfg_push_string_owned(ctx, &sw.vlan_names, &sw.vlan_name_count,
				    ncfg_dup(ctx, canonical));
			}
			ncfg_words_free(&entries);
		} else {
			ncfg_diag(ctx, assignment->span, "unknown managed_switch key `%s`: a switch holds address, "
			    "snmp, system_name, location, contact, vlans, vlan_names, management_vlan, "
			    "uplinks, port and save", key);
		}
	}
	check_switch(ctx, block, &sw, parsed, parsed_count);
	for (i = 0; i < parsed_count; i++) {
		ncfg_strings_free(parsed[i].ports, parsed[i].count);
		free(parsed[i].tagged);
	}
	free(parsed);
	if (sw.vlan_count > 1u) {
		qsort(sw.vlans, sw.vlan_count, sizeof(*sw.vlans), compare_vid);
	}
	if (sw.vlan_name_count > 1u) {
		qsort(sw.vlan_names, sw.vlan_name_count, sizeof(*sw.vlan_names), compare_vid);
	}
	if (sw.port_count > 1u) {
		qsort(sw.ports, sw.port_count, sizeof(*sw.ports), compare_port);
	}
	*out = sw;
	return 1;
}
