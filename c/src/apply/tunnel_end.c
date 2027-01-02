/*
 * tunnel_end.c -- where a tunnel's far end is, when the document does not hold
 * an address (10.1180).
 *
 * TWO WAYS TO SAY IT
 *   `remote_name`, a host: a site on an address its provider moves, or a
 *   provider's gateway written by name. And `remote_from`, an uplink whose DHCPv6
 *   lease names the provider's DS-Lite gateway (RFC 6334), which a client's hook
 *   reports as `aftr=` (doc/interface-report.md).
 *
 * LIKE A WIREGUARD PEER'S ENDPOINT
 *   The address is not desired state: it is looked up when the tunnel is made,
 *   and the planner does not compare it. The lookups are wg_endpoint.c's, so the
 *   daemon's loop waits for none of them. A tunnel cannot say that its far end
 *   went quiet, so the name is asked about again every five minutes, and a
 *   provider that names another gateway is followed at the next tick.
 *
 * AND BOTH, FOR AN ADDRESS SHARED BY PORTS
 *   `map-e` and `lw4o6` (10.1210) have the far one in the provider's rule and work out
 *   this one from it and the prefix the provider delegated, so the lease is where both are.
 *
 * AND THIS END, FOR A TUNNEL OVER IPV6
 *   The kernel makes an `ip6tnl` or `ip6gre` with no address of its own and then
 *   sends nothing from it, counting each packet as a carrier error; over IPv4 it
 *   chooses one per packet. So where the document names no `local`, it is the
 *   address this machine reaches the far end from, a lasting one before a
 *   privacy one, and it is kept while the machine has it: a gateway knows its
 *   customer by it. At boot there is none before the lease and a second's
 *   duplicate detection, so the tunnel is made without and given it here.
 */
#include "kernel_internal.h"

#include "ncfg/apply.h"
#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/own_address.h"
#include "ncfg/state.h"
#include "ncfg/wire.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

/* The gateway the uplink's lease named, or 0 with why there is none. */
static int gateway_named(const char *run_dir, const char *uplink, char *out, size_t out_size,
    char *err, size_t err_size)
{
	ncfg_observed_report_t *reports = NULL;
	size_t                  count = 0;
	size_t                  at;
	int                     found = 0;

	if (!run_dir || !ncfg_state_read_reports(run_dir, &reports, &count, err, err_size)) {
		if (!run_dir) {
			ncfg_error_set(err, err_size, "there is no run directory to read %s's lease in", uplink);
		}
		return 0;
	}
	for (at = 0; at < count && !found; at++) {
		found = strcmp(reports[at].interface, uplink) == 0 && reports[at].aftr &&
		    (size_t)snprintf(out, out_size, "%s", reports[at].aftr) < out_size;
	}
	ncfg_state_reports_free(reports, count);
	if (!found) {
		ncfg_error_set(err, err_size, "the provider on %s has named no DS-Lite gateway", uplink);
	}
	return found;
}

/*
 * Both ends of a tunnel with an address shared by ports (10.1210). The planner says them
 * from its observation and this from the files and the kernel, by the same function.
 */
static int shared_ends(const ncfg_tunnel_config_t *tunnel, const char *run_dir, ncfg_shared_address_t *out,
    char *err, size_t err_size)
{
	ncfg_observed_address_t own[32];
	char                    text[32][NCFG_ADDRESS_MAX];
	ncfg_observed_t         seen;
	struct ifaddrs         *all = NULL;
	struct ifaddrs         *at;
	int                     ok;

	memset(&seen, 0, sizeof(seen));
	memset(own, 0, sizeof(own));
	if (!run_dir) {
		ncfg_error_set(err, err_size, "there is no run directory to read %s's lease in",
		    tunnel->remote_from);
		return 0;
	}
	if (!ncfg_state_read_reports(run_dir, &seen.reports, &seen.report_count, err, err_size)) {
		return 0;
	}
	if (!ncfg_state_read_delegations(run_dir, &seen.delegations, &seen.delegation_count, err, err_size)) {
		ncfg_state_reports_free(seen.reports, seen.report_count);
		return 0;
	}
	(void)getifaddrs(&all);
	for (at = all; at && seen.address_count < sizeof(own) / sizeof(own[0]); at = at->ifa_next) {
		const struct sockaddr_in6 *address = (const struct sockaddr_in6 *)(const void *)at->ifa_addr;
		const struct sockaddr_in6 *mask = (const struct sockaddr_in6 *)(const void *)at->ifa_netmask;
		char                       one[INET6_ADDRSTRLEN];
		unsigned                   length = 0;

		if (!address || !mask || address->sin6_family != AF_INET6 || !tunnel->remote_from ||
		    strcmp(at->ifa_name, tunnel->remote_from) != 0 ||
		    !inet_ntop(AF_INET6, &address->sin6_addr, one, sizeof(one))) {
			continue;
		}
		while (length < 128u &&
		    (mask->sin6_addr.s6_addr[length / 8u] & (0x80u >> (length % 8u))) != 0u) {
			length++;
		}
		(void)snprintf(text[seen.address_count], sizeof(text[0]), "%s/%u", one, length);
		own[seen.address_count].interface = tunnel->remote_from;
		own[seen.address_count].address = text[seen.address_count];
		seen.address_count++;
	}
	seen.addresses = own;
	ok = ncfg_observed_shared_address(&seen, tunnel, out, err, err_size);
	if (all) {
		freeifaddrs(all);
	}
	ncfg_state_delegations_free(seen.delegations, seen.delegation_count);
	ncfg_state_reports_free(seen.reports, seen.report_count);
	return ok;
}

/* The family of the outer header, and so of the far end. */
static int carried_by(int mode)
{
	return mode == NCFG_TUNNEL_KIND_IP6TNL || mode == NCFG_TUNNEL_KIND_IP6GRE ? AF_INET6 : AF_INET;
}

/* Whether this end is netcfgd's to find: the kernel does it over IPv4. */
static int needs_own_end(const ncfg_tunnel_config_t *tunnel)
{
	return !tunnel->local && !tunnel->shared && carried_by(tunnel->mode) == AF_INET6;
}

/* Whether the end the kernel has for a tunnel is still this machine's. */
static int is_ours(const char *text)
{
	ncfg_wire_ip_t address;

	return text && ncfg_wire_ip_parse(text, &address, NULL, 0) && ncfg_own_address_held(&address);
}

static int own_end(const char *far, const char *parent, int wait, char *out, char *err,
    size_t err_size)
{
	ncfg_wire_ip_t there;
	ncfg_wire_ip_t here;

	return ncfg_wire_ip_parse(far, &there, err, err_size) &&
	    ncfg_own_address_towards(&there, parent, wait, &here, err, err_size) &&
	    ncfg_wire_ip_text(&here, out, NCFG_ADDRESS_MAX, err, err_size);
}

int ncfg_kernel_tunnel_end(const ncfg_interface_kind_t *kind, const char *run_dir,
    struct ncfg_wg_endpoints *endpoints, int wait, ncfg_interface_kind_t *out,
    ncfg_kernel_ends_t *ends, char *err, size_t err_size)
{
	const ncfg_tunnel_config_t *tunnel = &kind->tunnel;
	ncfg_wire_ip_t              address;
	char                        named[256];
	const char                 *name = tunnel->remote_name;

	*out = *kind;
	ends->why[0] = '\0';
	if (kind->kind != (int)NCFG_KIND_TUNNEL) {
		return 1;
	}
	if (tunnel->shared) {
		ncfg_shared_address_t shared;

		if (!shared_ends(tunnel, run_dir, &shared, err, err_size)) {
			return 0;
		}
		(void)snprintf(ends->local, sizeof(ends->local), "%s", shared.local);
		(void)snprintf(ends->remote, sizeof(ends->remote), "%s", shared.relay);
		out->tunnel.local = ends->local;
		out->tunnel.remote = ends->remote;
		return 1;
	}
	if (tunnel->remote || (!tunnel->remote_name && !tunnel->remote_from)) {
		if (needs_own_end(tunnel) && tunnel->remote &&
		    own_end(tunnel->remote, tunnel->parent, wait, ends->local, ends->why, sizeof(ends->why))) {
			out->tunnel.local = ends->local;
		}
		return 1;
	}
	if (!name) {
		if (!gateway_named(run_dir, tunnel->remote_from, named, sizeof(named), err, err_size)) {
			return 0;
		}
		name = named;
	}
	if (!ncfg_wg_endpoints_host(endpoints, name, carried_by(tunnel->mode),
	    wait, &address, err, err_size) ||
	    !ncfg_wire_ip_text(&address, ends->remote, NCFG_ADDRESS_MAX, err, err_size)) {
		return 0;
	}
	out->tunnel.remote = ends->remote;
	if (needs_own_end(tunnel) &&
	    own_end(ends->remote, tunnel->parent, wait, ends->local, ends->why, sizeof(ends->why))) {
		out->tunnel.local = ends->local;
	}
	return 1;
}

static uint32_t index_of(void *context, const char *name, char *err, size_t err_size)
{
	const unsigned int index = if_nametoindex(name);

	(void)context;
	if (index == 0) {
		ncfg_error_set(err, err_size, "there is no interface %s", name);
	}
	return (uint32_t)index;
}

static int move_end(const char *name, const ncfg_interface_kind_t *kind, char *err, size_t err_size)
{
	ncfg_netlink_t       socket;
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	uint32_t             index = index_of(NULL, name, err, err_size);
	uint32_t             seq;
	int                  ok;

	if (index == 0 || !ncfg_netlink_open(&socket, err, err_size)) {
		return 0;
	}
	memset(&reply, 0, sizeof(reply));
	seq = ncfg_netlink_take_seq(&socket);
	ncfg_buf_init(&message, 0);
	ok = ncfg_kernel_build_kind(&message, seq, index, name, kind, index_of, NULL, err, err_size) &&
	    ncfg_netlink_send_batch(&socket, message.data, message.length, seq, &reply, err, err_size);
	ncfg_netlink_reply_free(&reply);
	ncfg_buf_free(&message);
	ncfg_netlink_close(&socket);
	return ok;
}

static int same_end(const char *wanted, const char *running)
{
	return !wanted || (running && strcmp(wanted, running) == 0);
}

size_t ncfg_tunnel_ends_refresh(ncfg_wg_endpoints_t *endpoints, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, const char *run_dir)
{
	size_t moved = 0;
	size_t at;

	for (at = 0; endpoints && desired && observed && at < desired->device_count; at++) {
		const ncfg_device_t        *device = &desired->devices[at];
		const ncfg_tunnel_config_t *tunnel = &device->kind.tunnel;
		const ncfg_observed_link_t *link;
		const char                 *local;
		const char                 *remote;
		ncfg_interface_kind_t       kind;
		ncfg_kernel_ends_t          ends;
		char                        why[NCFG_ERROR_MAX];

		if (!device->managed || device->kind.kind != (int)NCFG_KIND_TUNNEL ||
		    (!tunnel->remote_name && !tunnel->remote_from && !needs_own_end(tunnel)) ||
		    ncfg_kernel_held_down(desired, device->name)) {
			continue;
		}
		link = ncfg_observed_link(observed, device->name);
		if (!link || !link->tunnel) {
			continue; /* Not made yet: making it finds both ends. */
		}
		local = link->tunnel->local;
		remote = link->tunnel->remote;
		if (!ncfg_kernel_tunnel_end(&device->kind, run_dir, endpoints, 0, &kind, &ends, why,
		    sizeof(why))) {
			/* The tunnel stays where it is: a name that stops answering, or a
			 * lease being renewed, says nothing about where the far end went. */
			ncfg_log_emitf("tunnel", NCFG_LOG_VERBOSE,
			    "%s: its far end is left at %s, since it could not be looked up again: %s",
			    device->name, remote ? remote : "nowhere", why);
			continue;
		}
		if (needs_own_end(tunnel) && is_ours(local)) {
			kind.tunnel.local = link->tunnel->local;
		} else if (needs_own_end(tunnel) && !kind.tunnel.local) {
			ncfg_log_emitf("tunnel", NCFG_LOG_VERBOSE, "%s: it cannot send yet: %s", device->name,
			    ends.why[0] ? ends.why : "it has no far end");
		}
		if (same_end(kind.tunnel.remote, remote) && same_end(kind.tunnel.local, local)) {
			continue;
		}
		if (!move_end(device->name, &kind, why, sizeof(why))) {
			ncfg_log_emitf("tunnel", NCFG_LOG_WARNING,
			    "%s: it goes from %s to %s now, and the tunnel could not be moved there: %s",
			    device->name, kind.tunnel.local ? kind.tunnel.local : "any address",
			    kind.tunnel.remote ? kind.tunnel.remote : "any", why);
			continue;
		}
		if (!same_end(kind.tunnel.remote, remote)) {
			ncfg_log_emitf("tunnel", NCFG_LOG_NOTE,
			    "%s: its far end moved from %s to %s, and the tunnel with it", device->name,
			    remote ? remote : "nowhere", kind.tunnel.remote);
		}
		if (!same_end(kind.tunnel.local, local)) {
			ncfg_log_emitf("tunnel", NCFG_LOG_NOTE, "%s: it sends from %s now, before from %s",
			    device->name, kind.tunnel.local, local ? local : "no address, and so nothing");
		}
		moved++;
	}
	return moved;
}
