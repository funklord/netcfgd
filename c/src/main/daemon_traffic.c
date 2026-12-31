/*
 * daemon_traffic.c -- the `traffic` request: which device uses the internet now
 * (project.md 10.1177).
 *
 * traffic.h looks at the kernel's connections. This says which networks are ours, from
 * what the machine has: those of every link that is not a way out, where a way out is a
 * link netcfgd translates on or a default route leaves by. And it names the devices by
 * their leases.
 */
#include "loop_internal.h"

#include "ncfg/daemon.h"
#include "ncfg/log.h"
#include "ncfg/traffic.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* One daemon, whose requests are answered one at a time. */
static ncfg_traffic_t kept;

static int is_way_out(const ncfg_daemon_state_t *state, const char *link)
{
	size_t at;

	for (at = 0; state->desired && at < state->desired->interface_count; at++) {
		const ncfg_interface_t *interface = &state->desired->interfaces[at];

		if (interface->name && strcmp(interface->name, link) == 0 && interface->nat.has &&
		    interface->nat.value) {
			return 1;
		}
	}
	for (at = 0; at < state->observed->route_count; at++) {
		const ncfg_observed_route_t *route = &state->observed->routes[at];

		if (route->interface && strcmp(route->interface, link) == 0 && route->destination &&
		    strcmp(route->destination, "default") == 0) {
			return 1;
		}
	}
	return 0;
}

static void name_rows(const ncfg_observed_t *observed)
{
	size_t row;
	size_t at;
	size_t one;

	for (row = 0; row < kept.row_count; row++) {
		ncfg_traffic_row_t *of = &kept.rows[row];

		for (at = 0; !of->own && at < observed->backend_count; at++) {
			for (one = 0; one < observed->backends[at].lease_count; one++) {
				const ncfg_observed_lease_t *lease = &observed->backends[at].leases[one];

				if (lease->hostname && lease->hostname[0] &&
				    ((lease->mac && lease->mac[0] && strcasecmp(lease->mac, of->mac) == 0) ||
				        (lease->address && strcmp(lease->address, of->address) == 0))) {
					(void)snprintf(of->name, sizeof(of->name), "%s", lease->hostname);
				}
			}
		}
	}
}

void ncfg_main_traffic_let_go(uint64_t now_ms)
{
	if (kept.seen && now_ms - kept.at_ms > NCFG_TRAFFIC_KEPT_MS) {
		ncfg_traffic_free(&kept);
	}
}

int ncfg_main_answer_traffic(const ncfg_daemon_state_t *state, uint64_t now_ms, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	ncfg_traffic_net_t *nets;
	size_t              count = 0;
	size_t              at;
	char                why[NCFG_ERROR_MAX] = "";
	int                 begun = 0;
	int                 ok;

	if (kept.seen && now_ms - kept.at_ms < NCFG_TRAFFIC_LEAST_MS && kept.over_ms) {
		return ncfg_daemon_traffic_encode(&kept, out, err, err_size);
	}
	if (!state->observed) {
		ncfg_error_set(err, err_size, "netcfgd has not looked at this machine yet");
		return 0;
	}
	if (!ncfg_traffic_count(NULL, &begun, err, err_size)) {
		return 0;
	}
	nets = calloc(2u * state->observed->address_count + 1u, sizeof(*nets));
	if (!nets) {
		ncfg_error_set(err, err_size, "out of memory looking at the connections");
		return 0;
	}
	for (at = 0; at < state->observed->address_count; at++) {
		const ncfg_observed_address_t *address = &state->observed->addresses[at];

		count += (size_t)ncfg_traffic_net(address->address, 1, &nets[count]);
		if (address->interface && !is_way_out(state, address->interface)) {
			count += (size_t)ncfg_traffic_net(address->address, 0, &nets[count]);
		}
	}
	ncfg_traffic_begin(&kept, now_ms);
	ok = ncfg_traffic_read(&kept, nets, count, err, err_size);
	free(nets);
	if (!ok) {
		ncfg_traffic_free(&kept);
		return 0;
	}
	if (!ncfg_traffic_end(&kept, now_ms)) {
		ncfg_traffic_free(&kept);
		ncfg_error_set(err, err_size, "out of memory looking at the connections");
		return 0;
	}
	/* Without them a device with two addresses is two rows, which is still an answer. */
	if (!ncfg_traffic_neighbours(&kept, why, sizeof(why))) {
		ncfg_log_emitf("traffic", NCFG_LOG_NOTE, "devices are not told by their hardware address: %s",
		    why);
	}
	ncfg_traffic_join(&kept);
	name_rows(state->observed);
	return ncfg_daemon_traffic_encode(&kept, out, err, err_size);
}
