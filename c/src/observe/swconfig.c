/*
 * swconfig.c -- the switches a document's `swconfig` blocks name, as swconfig
 * says they stand (project.md 10.1094).
 *
 * WHAT IS READ, AND WHAT IS NOT
 *   Each named switch: whether the kernel has it, `enable_vlan`, and the ports
 *   of each VID the document names -- not every VLAN, as reading all 4096 the
 *   LinkIt's driver reports took 7.9 s, at every reconcile. With the table
 *   netcfgd last set, from the run directory, that is enough to see a
 *   difference: a VLAN neither names is cleared by the next set, which resets
 *   the switch first. A VID the driver has no slot for answers EINVAL, which is
 *   "no ports", not a failure.
 *
 * A KERNEL THAT WILL NOT SAY IS NOT A FAILURE
 *   No `switch` family, a refused request, a reply that will not read: the
 *   switch is recorded as absent or as what could be read, a note says why,
 *   and the rest of the observation stands -- ports.c's bargain.
 */
#include "ncfg/observe.h"

#include "observe_internal.h"

#include "ncfg/genl.h"
#include "ncfg/log.h"
#include "ncfg/swconfig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void clear(ncfg_observed_t *observed)
{
	size_t at;

	for (at = 0; at < observed->swconfig_count; at++) {
		ncfg_observed_swconfig_t *sw = &observed->swconfigs[at];
		size_t                    vlan;

		free(sw->name);
		for (vlan = 0; vlan < sw->vlan_count; vlan++) {
			free(sw->vlans[vlan]);
		}
		free(sw->vlans);
		free(sw->applied);
	}
	free(observed->swconfigs);
	observed->swconfigs = NULL;
	observed->swconfig_count = 0;
}

/* The table last set, one line a VLAN, joined by newlines; NULL where none. */
static char *applied(const char *run_dir, const char *name)
{
	char   path[1024];
	char   line[256];
	char  *text = NULL;
	size_t used = 0;
	FILE  *in;

	if (!ncfg_swconfig_applied_path(run_dir, name, path, sizeof(path))) {
		return NULL;
	}
	in = fopen(path, "r");
	if (!in) {
		return NULL;
	}
	while (fgets(line, sizeof(line), in)) {
		size_t length = strcspn(line, "\n");
		char  *grown = realloc(text, used + length + 2u);

		if (!grown) {
			break;
		}
		text = grown;
		if (used) {
			text[used++] = '\n';
		}
		memcpy(text + used, line, length);
		used += length;
		text[used] = '\0';
	}
	fclose(in);
	return text ? text : observe_dup("");
}

/* One switch's number by its name; 0 with a sentence where it is not there. */
static int find(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    const char *name, uint32_t *id, char *why, size_t why_size)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	size_t               at;
	int                  found = 0;

	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!ncfg_swconfig_switches_request(&message, family, 0, why, why_size) ||
	    !observe_genl_ask(genl, &message, &reply, why, why_size)) {
		ncfg_buf_free(&message);
		return 0;
	}
	ncfg_buf_free(&message);
	for (at = 0; at < reply.count && !found; at++) {
		ncfg_swconfig_switch_t sw;
		char                   unread[NCFG_ERROR_MAX];

		if (ncfg_swconfig_switch_parse(reply.items[at].bytes, reply.items[at].length, &sw, unread,
		        sizeof(unread)) && strcmp(sw.device, name) == 0) {
			*id = sw.id;
			found = 1;
		}
	}
	ncfg_netlink_reply_free(&reply);
	if (!found) {
		snprintf(why, why_size, "the kernel has no switch named %s", name);
	}
	return found;
}

/* `enable_vlan`'s number, found by name; 0 where the driver has none. */
static int enable_vlan_id(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    uint32_t id, uint32_t *attr_id)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	char                 why[NCFG_ERROR_MAX];
	size_t               at;
	int                  found = 0;

	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!ncfg_swconfig_list_request(&message, family, 0, id, NCFG_SWCONFIG_CMD_LIST_GLOBAL, why,
	        sizeof(why)) || !observe_genl_ask(genl, &message, &reply, why, sizeof(why))) {
		ncfg_buf_free(&message);
		return 0;
	}
	ncfg_buf_free(&message);
	for (at = 0; at < reply.count && !found; at++) {
		ncfg_swconfig_attr_t attr;

		if (ncfg_swconfig_attr_parse(reply.items[at].bytes, reply.items[at].length, &attr, why,
		        sizeof(why)) && strcmp(attr.name, "enable_vlan") == 0 &&
		    attr.type == NCFG_SWCONFIG_TYPE_INT) {
			*attr_id = attr.id;
			found = 1;
		}
	}
	ncfg_netlink_reply_free(&reply);
	return found;
}

/* One attribute's value: 1 read, 0 refused (a VID with no slot), -1 unreadable. */
static int get(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family, uint32_t id,
    int command, uint32_t vlan, uint32_t attr_id, uint32_t *integer, ncfg_swconfig_ports_t *ports,
    char *why, size_t why_size)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	int                  is_ports = 0;
	int                  ok;

	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!ncfg_swconfig_get_request(&message, family, 0, id, command, vlan, attr_id, why,
	        why_size)) {
		ncfg_buf_free(&message);
		return -1;
	}
	ok = observe_genl_ask(genl, &message, &reply, why, why_size);
	ncfg_buf_free(&message);
	if (!ok) {
		ncfg_netlink_reply_free(&reply);
		return 0;
	}
	ok = reply.count > 0u && ncfg_swconfig_value_parse(reply.items[0].bytes, reply.items[0].length,
	    integer, ports, &is_ports, why, why_size);
	ncfg_netlink_reply_free(&reply);
	return ok ? 1 : -1;
}

static int observe_one(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    const ncfg_swconfig_t *declared, const char *run_dir, ncfg_observed_swconfig_t *out)
{
	char     why[NCFG_ERROR_MAX];
	uint32_t id = 0;
	uint32_t attr_id = 0;
	uint32_t on = 0;
	size_t   at;

	out->name = observe_dup(declared->name);
	out->applied = applied(run_dir, declared->name);
	if (!out->name) {
		return 0;
	}
	if (!family) {
		return 1;
	}
	why[0] = '\0';
	if (!find(genl, family, declared->name, &id, why, sizeof(why))) {
		ncfg_log_emitf("observe", NCFG_LOG_NOTE, "switch %s could not be read: %s",
		    declared->name, why[0] ? why : "no sentence was given");
		return 1;
	}
	out->present = 1;
	/* A driver with no `enable_vlan` has its VLANs on always. */
	out->vlans_on = 1;
	if (enable_vlan_id(genl, family, id, &attr_id) &&
	    get(genl, family, id, NCFG_SWCONFIG_CMD_GET_GLOBAL, 0, attr_id, &on, &(ncfg_swconfig_ports_t){ 0 },
	        why, sizeof(why)) == 1) {
		out->vlans_on = on != 0u;
	}
	for (at = 0; at < declared->vlan_count; at++) {
		const unsigned long   vid = strtoul(declared->vlans[at], NULL, 10);
		ncfg_swconfig_ports_t ports;
		uint32_t              integer = 0;
		char                  list[160];
		char                  text[192];
		int                   read;

		read = get(genl, family, id, NCFG_SWCONFIG_CMD_GET_VLAN, (uint32_t)vid,
		    NCFG_SWCONFIG_VLAN_PORTS, &integer, &ports, why, sizeof(why));
		if (read < 0) {
			ncfg_log_emitf("observe", NCFG_LOG_NOTE, "switch %s's VLAN %lu could not be read: %s",
			    declared->name, vid, why);
			continue;
		}
		if (read == 0 || ports.count == 0u) {
			continue;
		}
		ncfg_swconfig_ports_format(&ports, list, sizeof(list));
		snprintf(text, sizeof(text), "%lu: %s", vid, list);
		if (!observe_list_add(&out->vlans, &out->vlan_count, text)) {
			return 0;
		}
	}
	return 1;
}

int ncfg_observe_swconfig_from(const ncfg_observe_kernel_t *genl, ncfg_observed_t *observed,
    const ncfg_document_t *desired, const char *run_dir, char *err, size_t err_size)
{
	ncfg_genl_family_t family;
	char               why[NCFG_ERROR_MAX];
	int                resolved = 0;
	size_t             at;

	if (!observed) {
		ncfg_error_set(err, err_size, "there is no observation to read the switches into");
		return 0;
	}
	clear(observed);
	if (!desired || desired->swconfig_count == 0u) {
		return 1;
	}
	observed->swconfigs = calloc(desired->swconfig_count, sizeof(*observed->swconfigs));
	if (!observed->swconfigs) {
		ncfg_error_set(err, err_size, "out of memory recording the switches");
		return 0;
	}
	observed->swconfig_count = desired->swconfig_count;
	memset(&family, 0, sizeof(family));
	why[0] = '\0';
	if (genl && genl->exchange) {
		resolved = observe_genl_family(genl, NCFG_SWCONFIG_FAMILY, &family, why, sizeof(why));
		if (!resolved) {
			ncfg_log_emitf("observe", NCFG_LOG_NOTE, "swconfig could not be resolved (%s), so "
			    "no switch the document names is read", why[0] ? why : "no sentence was given");
		}
	}
	for (at = 0; at < desired->swconfig_count; at++) {
		if (!observe_one(genl, resolved ? &family : NULL, &desired->swconfigs[at], run_dir,
		        &observed->swconfigs[at])) {
			ncfg_genl_family_free(&family);
			clear(observed);
			ncfg_error_set(err, err_size, "out of memory recording the switches");
			return 0;
		}
	}
	ncfg_genl_family_free(&family);
	return 1;
}
