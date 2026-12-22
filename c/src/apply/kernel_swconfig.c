/*
 * kernel_swconfig.c -- `swconfig.set`: a router's switch given its whole VLAN
 * table (project.md 10.1094).
 *
 * WHAT IS SENT, IN ORDER
 *   `reset`, so that the table is the whole table, as OpenWrt's own `swconfig
 *   load` does; `enable_vlan`, where the driver has one; each VLAN's ports;
 *   then `apply`, which is when the switch's registers change. One socket and
 *   one family lookup for the op, for kernel_genl.c's reason, and each request
 *   acknowledged before the next.
 *
 * WHAT IS WRITTEN
 *   The table, to RUN_DIR/swconfig/NAME, where the observation reads what
 *   netcfgd last set. Not written where the world has no run directory, and a
 *   record that cannot be written is a note: the switch changed either way,
 *   and the next round sets it again, which is the safe direction.
 */
#include "kernel_internal.h"

#include "ncfg/genl.h"
#include "ncfg/genl_socket.h"
#include "ncfg/log.h"
#include "ncfg/netlink.h"
#include "ncfg/swconfig.h"
#include "ncfg/wire.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Send a request this module built and collect its replies. */
static int ask(ncfg_netlink_t *socket, const ncfg_buf_t *message, ncfg_netlink_reply_t *reply,
    char *err, size_t err_size)
{
	ncfg_buf_t body;
	uint16_t   kind = 0;
	uint16_t   flags = 0;
	int        ok;

	ncfg_buf_init(&body, 0);
	ok = ncfg_wire_request_parts(message, "swconfig", &kind, &flags, &body, err, err_size) &&
	    ncfg_netlink_request(socket, kind, flags, &body, NULL, reply, err, err_size);
	ncfg_buf_free(&body);
	return ok;
}

/* Switch NAME's number, and `enable_vlan`'s where the driver has one. */
static int find(ncfg_netlink_t *socket, const ncfg_genl_family_t *family, const char *name,
    uint32_t *id, uint32_t *enable_id, int *has_enable, char *err, size_t err_size)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	size_t               at;
	int                  found = 0;

	*has_enable = 0;
	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!ncfg_swconfig_switches_request(&message, family, ncfg_netlink_take_seq(socket), err,
	        err_size) || !ask(socket, &message, &reply, err, err_size)) {
		ncfg_buf_free(&message);
		ncfg_netlink_reply_free(&reply);
		return 0;
	}
	ncfg_buf_free(&message);
	for (at = 0; at < reply.count && !found; at++) {
		ncfg_swconfig_switch_t sw;
		char                   why[NCFG_ERROR_MAX];

		if (ncfg_swconfig_switch_parse(reply.items[at].bytes, reply.items[at].length, &sw, why,
		        sizeof(why)) && strcmp(sw.device, name) == 0) {
			*id = sw.id;
			found = 1;
		}
	}
	ncfg_netlink_reply_free(&reply);
	if (!found) {
		ncfg_error_set(err, err_size, "the kernel has no switch named %s", name);
		return 0;
	}
	ncfg_buf_init(&message, 0);
	if (ncfg_swconfig_list_request(&message, family, ncfg_netlink_take_seq(socket), *id,
	        NCFG_SWCONFIG_CMD_LIST_GLOBAL, err, err_size) &&
	    ask(socket, &message, &reply, err, err_size)) {
		for (at = 0; at < reply.count && !*has_enable; at++) {
			ncfg_swconfig_attr_t attr;
			char                 why[NCFG_ERROR_MAX];

			if (ncfg_swconfig_attr_parse(reply.items[at].bytes, reply.items[at].length, &attr,
			        why, sizeof(why)) && strcmp(attr.name, "enable_vlan") == 0 &&
			    attr.type == NCFG_SWCONFIG_TYPE_INT) {
				*enable_id = attr.id;
				*has_enable = 1;
			}
		}
	}
	ncfg_buf_free(&message);
	ncfg_netlink_reply_free(&reply);
	return 1;
}

/* One change, acknowledged. */
static int set(ncfg_netlink_t *socket, const ncfg_genl_family_t *family, uint32_t id, int command,
    uint32_t vlan, uint32_t attr_id, const uint32_t *integer, const ncfg_swconfig_ports_t *ports,
    int op_kind, const char *doing, char *err, size_t err_size)
{
	ncfg_buf_t message;
	uint32_t   seq = ncfg_netlink_take_seq(socket);
	int        ok;

	ncfg_buf_init(&message, 0);
	ok = ncfg_swconfig_set_request(&message, family, seq, id, command, vlan, attr_id, integer,
	    ports, err, err_size) &&
	    ncfg_kernel_send(socket, &message, seq, op_kind, doing, err, err_size);
	ncfg_buf_free(&message);
	return ok;
}

/* The table, one line a VLAN, for the observation's next round. */
static void record(const char *run_dir, const ncfg_op_t *op)
{
	char   path[1024];
	char   directory[1024];
	char   staged[1100];
	FILE  *out;
	size_t at;

	if (!run_dir || !ncfg_swconfig_applied_path(run_dir, op->u.swconfig.name, path, sizeof(path))) {
		return;
	}
	snprintf(directory, sizeof(directory), "%s/swconfig", run_dir);
	if (mkdir(directory, 0755) != 0 && errno != EEXIST) {
		ncfg_log_emitf("apply", NCFG_LOG_NOTE, "switch %s: %s could not be made (%s), so the "
		    "table set is not recorded and the next round sets it again", op->u.swconfig.name,
		    directory, strerror(errno));
		return;
	}
	snprintf(staged, sizeof(staged), "%s.new", path);
	out = fopen(staged, "w");
	if (!out) {
		ncfg_log_emitf("apply", NCFG_LOG_NOTE, "switch %s: %s could not be written (%s)",
		    op->u.swconfig.name, staged, strerror(errno));
		return;
	}
	for (at = 0; at < op->u.swconfig.count; at++) {
		fprintf(out, "%s\n", op->u.swconfig.vlans[at]);
	}
	if (fclose(out) != 0 || rename(staged, path) != 0) {
		ncfg_log_emitf("apply", NCFG_LOG_NOTE, "switch %s: %s could not be put in place (%s)",
		    op->u.swconfig.name, path, strerror(errno));
		(void)remove(staged);
	}
}

int ncfg_kernel_swconfig_op(const ncfg_kernel_world_t *world, const ncfg_op_t *op, char *err,
    size_t err_size)
{
	ncfg_netlink_t     socket;
	ncfg_genl_family_t family;
	char               doing[NCFG_ERROR_MAX];
	const char        *name = op->u.swconfig.name;
	uint32_t           id = 0;
	uint32_t           enable_id = 0;
	uint32_t           on = op->u.swconfig.vlans_on ? 1u : 0u;
	int                has_enable = 0;
	int                ok;
	size_t             at;

	if (!name) {
		ncfg_error_set(err, err_size, "a swconfig.set names no switch");
		return 0;
	}
	if (!ncfg_genl_family_open(NCFG_SWCONFIG_FAMILY, &socket, &family, err, err_size)) {
		return 0;
	}
	ok = find(&socket, &family, name, &id, &enable_id, &has_enable, err, err_size);
	snprintf(doing, sizeof(doing), "reset switch %s", name);
	ok = ok && set(&socket, &family, id, NCFG_SWCONFIG_CMD_SET_GLOBAL, 0, NCFG_SWCONFIG_GLOBAL_RESET,
	    NULL, NULL, op->kind, doing, err, err_size);
	if (ok && has_enable) {
		snprintf(doing, sizeof(doing), "turn switch %s's VLANs %s", name, on ? "on" : "off");
		ok = set(&socket, &family, id, NCFG_SWCONFIG_CMD_SET_GLOBAL, 0, enable_id, &on, NULL,
		    op->kind, doing, err, err_size);
	}
	for (at = 0; ok && at < op->u.swconfig.count; at++) {
		const char           *entry = op->u.swconfig.vlans[at];
		const char           *colon = entry ? strchr(entry, ':') : NULL;
		ncfg_swconfig_ports_t ports;
		unsigned long         vid;

		if (!colon) {
			ncfg_error_set(err, err_size, "switch %s: `%s` is not a VLAN of the document's",
			    name, entry ? entry : "");
			ok = 0;
			break;
		}
		vid = strtoul(entry, NULL, 10);
		ok = ncfg_swconfig_ports_parse(colon + 1, &ports, err, err_size);
		snprintf(doing, sizeof(doing), "give switch %s's VLAN %lu its ports", name, vid);
		ok = ok && set(&socket, &family, id, NCFG_SWCONFIG_CMD_SET_VLAN, (uint32_t)vid,
		    NCFG_SWCONFIG_VLAN_PORTS, NULL, &ports, op->kind, doing, err, err_size);
	}
	snprintf(doing, sizeof(doing), "apply switch %s's table", name);
	ok = ok && set(&socket, &family, id, NCFG_SWCONFIG_CMD_SET_GLOBAL, 0, NCFG_SWCONFIG_GLOBAL_APPLY,
	    NULL, NULL, op->kind, doing, err, err_size);
	ncfg_genl_family_free(&family);
	ncfg_netlink_close(&socket);
	if (ok) {
		ncfg_log_emitf("apply", NCFG_LOG_INFO, "switch %s: VLANs %s, %zu VLAN(s) set", name,
		    on ? "on" : "off", op->u.swconfig.count);
		record(world ? world->run_dir : NULL, op);
	}
	return ok;
}
