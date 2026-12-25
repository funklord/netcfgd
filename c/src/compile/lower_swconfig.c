/*
 * lower_swconfig.c -- a `swconfig` block: a router's switch and its VLANs
 * (project.md 10.1094).
 *
 *     swconfig "switch0" {
 *         vlans = ["1: 0 2 3 4 6t", "2: 1 6t"]
 *     }
 *
 * The label is the switch's name, as the kernel and OpenWrt's own file give
 * it. Each entry of `vlans` is a VID and the ports that carry it, as OpenWrt
 * writes a `switch_vlan`'s: numbers, `t` after a tagged one. A list of
 * strings rather than a block for each VLAN, because a number is no label in
 * this language, and the text of a list of ports is already a word OpenWrt's
 * users know. `swconfig` and not `switch`, which holds a link down (0329),
 * and after the program OpenWrt's users know the switch by. Kept in the document as its canonical text -- "1: 0 2 3 4 6t",
 * sorted by VID -- so that two spellings of one table are one document.
 */
#include "lower_internal.h"

#include "ncfg/base.h"
#include "ncfg/swconfig_ports.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The VIDs a VLAN may have: 0 is untagged and 4095 reserved by 802.1Q. */
#define VID_LOW  1ul
#define VID_HIGH 4094ul

/* A name the kernel would give a switch: what an interface name may be. */
static int switch_name_valid(const char *name)
{
	size_t length = strlen(name);
	size_t i;

	if (length == 0u || length >= NCFG_SWCONFIG_NAME_MAX) {
		return 0;
	}
	for (i = 0; i < length; i++) {
		const unsigned char c = (unsigned char)name[i];

		if (!isalnum(c) && c != '-' && c != '_' && c != '.') {
			return 0;
		}
	}
	return 1;
}

/* One entry, "VID: PORTS", into its canonical text and its VID; 0 with a
 * diagnostic at the entry. */
static int vlan_entry(ncfg_lower_ctx_t *ctx, const ncfg_word_t *entry, char **text,
    unsigned long *vid)
{
	ncfg_swconfig_ports_t ports;
	const char           *colon = strchr(entry->text, ':');
	const char           *at = entry->text;
	char                  canonical[192];
	char                  list[160];
	char                  why[NCFG_ERROR_MAX];
	char                 *end = NULL;

	while (*at == ' ' || *at == '\t') {
		at++;
	}
	*vid = isdigit((unsigned char)*at) ? strtoul(at, &end, 10) : 0u;
	while (end && (*end == ' ' || *end == '\t')) {
		end++;
	}
	if (!colon || !end || end != colon) {
		ncfg_diag(ctx, entry->span, "`%s` is not a switch VLAN: its VID, a colon, then its "
		    "ports, as \"1: 0 2 3 4 6t\"", entry->text);
		return 0;
	}
	if (*vid < VID_LOW || *vid > VID_HIGH) {
		ncfg_diag(ctx, entry->span, "VLAN %lu in `%s` is outside 1 to 4094", *vid, entry->text);
		return 0;
	}
	if (!ncfg_swconfig_ports_parse(colon + 1, &ports, why, sizeof(why))) {
		ncfg_diag(ctx, entry->span, "%s", why);
		return 0;
	}
	if (ports.count == 0u) {
		ncfg_diag(ctx, entry->span, "VLAN %lu names no port; leave it out instead", *vid);
		return 0;
	}
	ncfg_swconfig_ports_format(&ports, list, sizeof(list));
	snprintf(canonical, sizeof(canonical), "%lu: %s", *vid, list);
	*text = ncfg_dup(ctx, canonical);
	return *text != NULL;
}

static int compare_vid(const void *left, const void *right)
{
	unsigned long a = strtoul(*(char *const *)left, NULL, 10);
	unsigned long b = strtoul(*(char *const *)right, NULL, 10);

	return a < b ? -1 : a > b ? 1 : 0;
}

int ncfg_lower_swconfig(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_swconfig_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	ncfg_swconfig_t         sw;
	int                     vlans_seen = 0;
	size_t                  i;

	memset(&sw, 0, sizeof(sw));
	sw.name = ncfg_require_label(ctx, block);
	if (!sw.name) {
		return 0;
	}
	if (!switch_name_valid(sw.name)) {
		ncfg_diag(ctx, block->span, "`%s` is not a switch's name: what `swconfig list` or "
		    "/etc/config/network names it, as \"switch0\"", sw.name);
		free(sw.name);
		return 0;
	}
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t       *item = merged->items[i].item;
		const ncfg_ast_assignment_t *assignment;
		ncfg_words_t                 entries;
		size_t                       at;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "unknown swconfig block `%s`: a "
			    "swconfig switch holds `vlans`, as vlans = [\"1: 0 2 3 4 6t\", \"2: 1 6t\"]",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "vlans") != 0) {
			ncfg_diag(ctx, assignment->span, "unknown swconfig key `%s`: a swconfig "
			    "switch holds `vlans`", assignment->key);
			continue;
		}
		vlans_seen = 1;
		memset(&entries, 0, sizeof(entries));
		if (!ncfg_as_lines(ctx, assignment->value, &entries)) {
			continue;
		}
		ncfg_strings_free(sw.vlans, sw.vlan_count);
		sw.vlans = NULL;
		sw.vlan_count = 0;
		for (at = 0; at < entries.count; at++) {
			unsigned long vid = 0;
			char         *text = NULL;
			size_t        other;
			int           again = 0;

			if (!vlan_entry(ctx, &entries.at[at], &text, &vid)) {
				continue;
			}
			for (other = 0; other < sw.vlan_count; other++) {
				again = again || strtoul(sw.vlans[other], NULL, 10) == vid;
			}
			if (again) {
				ncfg_diag(ctx, entries.at[at].span, "VLAN %lu is given twice on switch `%s`",
				    vid, sw.name);
				free(text);
				continue;
			}
			(void)ncfg_push_string_owned(ctx, &sw.vlans, &sw.vlan_count, text);
		}
		ncfg_words_free(&entries);
	}
	if (!vlans_seen) {
		ncfg_diag(ctx, block->span, "switch `%s` names no VLAN: it holds `vlans`, as vlans = "
		    "[\"1: 0 2 3 4 6t\", \"2: 1 6t\"]", sw.name);
	}
	if (sw.vlan_count > 1u) {
		qsort(sw.vlans, sw.vlan_count, sizeof(*sw.vlans), compare_vid);
	}
	*out = sw;
	return 1;
}
