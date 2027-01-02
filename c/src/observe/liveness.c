/*
 * liveness.c -- whether the daemons netcfgd started are still there.
 *
 * WHAT THIS CLOSES
 *   `ncfg_observed_backend_t::running` says of itself that it is *a fact about
 *   a process: something is there under that pid*. Until this pass it was not:
 *   the backend list is filled from the prior state and from nowhere else, so
 *   `running: true` was netcfgd's memory of having started something. A daemon
 *   that crashed an hour ago stayed `running` for ever, and 0079's restart
 *   could not fire for it -- the cap counts starts of something the record
 *   already says is up, so "never started again" became "started for ever" the
 *   moment anyone tried to clear it on `running` instead (doc/journal.md 10.214).
 *
 * WHY IT ONLY EVER CLEARS
 *   The record is netcfgd's account of what *it* started. A process netcfgd did
 *   not start is not netcfgd's, whatever its command line looks like, and
 *   `process.h` spends its header on that rule. So this asks "is what I
 *   recorded still there", and the only answer it writes is *no*. Inventing a
 *   backend from a matching process would make the observation a scan of the
 *   machine rather than a reconciliation of netcfgd's own state, and the
 *   planner would then stop a daemon it never started.
 *
 * WHY EVERY ANSWER IS SOMEBODY ELSE'S FUNCTION
 *   Six modules already answer "is mine running on this interface", each with
 *   the marker it chose -- a pid file `-P` names, a generated configuration, a
 *   management socket. The Rust has `backend_pid_file`, seven kinds in one
 *   function, which is a seventh spelling of six rules. This calls the six.
 *   The one thing written here is the *mapping*, and it is a switch with no
 *   `default:` so that `-Wswitch` names a kind added to the taxonomy rather
 *   than it falling quietly into "cannot answer". A warning and not a build
 *   failure -- `apply.c` carries why.
 *
 * WHAT ELSE A DHCP CLIENT IS ASKED WHILE IT IS UP
 *   `started_metric`: the route metric the running client was started with, and
 *   the reason it is read *here* is the reason the Rust reads it here too -- a
 *   record read for a process that has exited is not an observation of
 *   anything. It is the input to `ncfg_plan_metric_restart`'s first half, which
 *   answers before any route exists; the installed route answers the second
 *   half and cannot, because a client that has not finished its first exchange
 *   has installed nothing. Until this pass wrote it the field had no producer
 *   at all, so that first half never fired on any machine (doc/journal.md 10.237).
 *
 *   **Read for a client this pass could not ask about, as well as one it
 *   found.** That is not sloppiness and it is where this differs from the
 *   Rust's, which reads it only behind a pid: the record is written for dhcpcd
 *   alone -- `dhcp.h` says busybox udhcpc has no `-m` to be given -- and
 *   dhcpcd is precisely the client this pass cannot ask about. Reading it only
 *   where a pid was found would fill the field exactly for the clients that
 *   never have a metric, which is a producer that cannot produce. What it is
 *   never read for is a backend this pass has just declared dead.
 *
 * THE TWO CLIENTS A DHCP KIND COULD BE
 *   `ncfg_dhcp_running_pid` takes the program, because the pid file lives in a
 *   directory named after the client. The record does not carry which one was
 *   started, so both netcfgd can start are tried -- and either answering is
 *   enough. **dhcpcd is neither**: it has no pid file of netcfgd's, and
 *   `ncfg_dhcpcd_gone` looks for it in the process table.
 *
 *   What separates the two is **whether the file is there**, not whether it
 *   answered. No file for either program is dhcpcd, or a client from before
 *   this build, and neither may be buried on that alone. A file netcfgd wrote that
 *   names nothing is netcfgd's own record of a client that has gone, and is
 *   the one case here that may clear.
 */
#include "ncfg/observe.h"

#include "ncfg/autoip.h"
#include "ncfg/base.h"
#include "ncfg/dhcp.h"
#include "ncfg/hostapd.h"
#include "ncfg/station.h"
#include "ncfg/openconnect.h"
#include "ncfg/openvpn.h"
#include "ncfg/process.h"
#include "ncfg/service.h"
#include "ncfg/dhcp_server.h"
#include "ncfg/pppoe.h"
#include "ncfg/carrier.h"
#include "ncfg/upnp.h"
#include "ncfg/ra.h"
#include "ncfg/supplicant.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Whether netcfgd's own pid file for this client is there at all.
 *
 * Separate from reading it, because the two answer different questions: the
 * pid says whether the client is alive, and the file says whether netcfgd is
 * in a position to ask. `ncfg_dhcp_pid_path` composes it rather than this
 * file, so a directory layout change cannot make the check and the read
 * disagree -- which would be invisible, every client reading "cannot tell".
 */
static int dhcp_pid_file(const char *run_dir, const char *program, const char *iface)
{
	char path[512];

	if (!ncfg_dhcp_pid_path(run_dir, program, iface, path, sizeof(path), NULL, 0)) {
		return 0;
	}
	return access(path, F_OK) == 0;
}

/*
 * Whether netcfgd has a pid file for this backend at all.
 *
 * **The rule the whole pass turns on, and it was applied to one kind out of
 * five.** A pid file netcfgd's own directory does not have is "cannot tell":
 * a daemon started before this build existed, one whose file was cleaned
 * away, or one an operator started themselves. Only a file that *is* there
 * and names something which is not this daemon says it has gone.
 *
 * The DHCP arm has said so since 10.237 and the other four did not, so a
 * record naming a running supplicant with no pid file beside it was read as
 * "not running" -- which took `answering` off the supplicant round entirely,
 * because that pass only asks about backends the record still calls up. A
 * wedged supplicant went unreported, and so did a working one.
 *
 * Each path is composed by the module that writes it rather than here, so a
 * directory layout change cannot make the check and the read disagree.
 */
static int backend_pid_file(const ncfg_observed_backend_t *backend, const char *run_dir)
{
	char path[512];
	int  named = 0;

	switch ((ncfg_backend_kind_t)backend->kind) {
	case NCFG_BACKEND_SUPPLICANT:
		named = ncfg_supplicant_pid_path(run_dir, backend->interface, path, sizeof(path),
		    NULL, 0);
		break;
	case NCFG_BACKEND_ACCESS_POINT:
		named = ncfg_hostapd_pid_path(run_dir, backend->interface, path, sizeof(path),
		    NULL, 0);
		break;
	case NCFG_BACKEND_ROUTER_ADVERT:
		named = ncfg_ra_pid_path(run_dir, backend->interface, path, sizeof(path), NULL, 0);
		break;
	case NCFG_BACKEND_DHCP_SERVER:
		named = ncfg_dhcp_server_pid_path(run_dir, backend->interface, path, sizeof(path),
		    NULL, 0);
		break;
	case NCFG_BACKEND_UPNP:
		named = ncfg_upnp_pid_path(run_dir, path, sizeof(path), NULL, 0);
		break;
	case NCFG_BACKEND_MDNS:
	case NCFG_BACKEND_IPTV:
	case NCFG_BACKEND_IPV6_RELAY:
	case NCFG_BACKEND_CLAT:
		named = ncfg_carrier_pid_path(ncfg_carrier_of((int)backend->kind), run_dir, path, sizeof(path), NULL, 0);
		break;
	case NCFG_BACKEND_STATION:
		named = ncfg_station_path(run_dir, backend->interface, ".pid", path, sizeof(path), NULL, 0);
		break;
	case NCFG_BACKEND_OPENCONNECT:
		named = ncfg_openconnect_path(run_dir, backend->interface, ".pid", path, sizeof(path), NULL, 0);
		break;
	case NCFG_BACKEND_OPENVPN:
		named = ncfg_openvpn_pid_path(run_dir, backend->interface, path, sizeof(path),
		    NULL, 0);
		break;
	default:
		return 0;
	}
	return named && access(path, F_OK) == 0;
}

/*
 * Whether this kind can be asked at all, and the answer if it can.
 *
 * `*answerable` separates "netcfgd asked and it is gone" from "netcfgd has no
 * way to ask", which are the two things a single pid of 0 would run together.
 * Only the first may clear `running`.
 */
static pid_t pid_of_backend(const ncfg_observed_backend_t *backend, const char *run_dir,
    int *answerable)
{
	pid_t pid;

	*answerable = 1;
	switch ((ncfg_backend_kind_t)backend->kind) {
	case NCFG_BACKEND_STATION:
		/* Its own pid file, and by its configuration in its argv where that went with
		 * the run directory: answerable either way, as link-local's. */
		return ncfg_station_running_pid(run_dir, backend->interface);
	case NCFG_BACKEND_OPENCONNECT:
		return ncfg_openconnect_running_pid(run_dir, backend->interface); /* the same */
	case NCFG_BACKEND_MDNS:
	case NCFG_BACKEND_IPTV:
	case NCFG_BACKEND_IPV6_RELAY:
	case NCFG_BACKEND_CLAT:
		return ncfg_carrier_running_pid(ncfg_carrier_of((int)backend->kind), run_dir); /* the same */
	case NCFG_BACKEND_LINK_LOCAL:
		/*
		 * **Always answerable, unlike the four below**, and for the opposite
		 * reason to the DHCP arm's. Those cannot answer when the pid file is
		 * missing, because the file is the daemon's and its absence says
		 * netcfgd was never told. This file is netcfgd's own, and when it is
		 * gone -- which `KillMode=process` makes ordinary -- the client is
		 * still findable by the arguments netcfgd passed. So the answer here
		 * is `yes` or `no` and never `cannot tell`.
		 */
		return ncfg_autoip_running_pid(run_dir, backend->interface);
	case NCFG_BACKEND_SUPPLICANT:
		/*
		 * **Its mark, then its control socket** (10.719). wpa_supplicant
		 * takes its pid file with it as the five below do, so no file and no
		 * mark can be one that left. But this answer also decides whether the
		 * control socket is asked at all, and a supplicant carrying no mark
		 * with a socket on disk is the wedged one `wedged.sh` holds that round
		 * for. So a socket keeps it at "cannot tell": only none of the three
		 * says it has gone, and one killed outright leaves its pid file.
		 */
		if (!backend_pid_file(backend, run_dir)) {
			char pid_path[512];
			char marker[512];
			char directory[512];
			char control[1024];

			if (!ncfg_service_backend_handle(run_dir, backend->kind, backend->interface,
			        pid_path, sizeof(pid_path), marker, sizeof(marker)) ||
			    !ncfg_supplicant_ctrl_dir(directory, sizeof(directory), NULL, 0)) {
				*answerable = 0;
				return 0;
			}
			pid = ncfg_process_pid_by_marker(marker);
			if (pid > 0) {
				return pid;
			}
			(void)snprintf(control, sizeof(control), "%s/%s", directory, backend->interface);
			if (access(control, F_OK) == 0) {
				*answerable = 0;
			}
			return 0;
		}
		return ncfg_supplicant_running_pid(run_dir, backend->interface);
	case NCFG_BACKEND_ACCESS_POINT:
	case NCFG_BACKEND_ROUTER_ADVERT:
	case NCFG_BACKEND_DHCP_SERVER:
	case NCFG_BACKEND_UPNP:
	case NCFG_BACKEND_OPENVPN:
		/*
		 * **Always answerable, for link-local's reason** (10.716). These daemons
		 * remove their pid file on the way out, so "no file" is what one that
		 * left by itself looks like, and answering "cannot tell" kept it
		 * `running` for ever: `ncfg apply` said `nothing to do` over a tunnel
		 * that was gone. Only netcfgd starts them and each carries its mark in
		 * its `argv`, so with no file the process is still findable, and
		 * finding none says it has gone.
		 */
		if (!backend_pid_file(backend, run_dir)) {
			char pid_path[512];
			char marker[512];

			if (!ncfg_service_backend_handle(run_dir, backend->kind, backend->interface,
			        pid_path, sizeof(pid_path), marker, sizeof(marker))) {
				*answerable = 0;
				return 0;
			}
			return ncfg_process_pid_by_marker(marker);
		}
		if (backend->kind == (int)NCFG_BACKEND_ACCESS_POINT) {
			return ncfg_hostapd_running_pid(run_dir, backend->interface);
		}
		if (backend->kind == (int)NCFG_BACKEND_ROUTER_ADVERT) {
			return ncfg_ra_running_pid(run_dir, backend->interface);
		}
		if (backend->kind == (int)NCFG_BACKEND_DHCP_SERVER) {
			return ncfg_dhcp_server_running_pid(run_dir, backend->interface);
		}
		if (backend->kind == (int)NCFG_BACKEND_UPNP) {
			return ncfg_upnp_running_pid(run_dir);
		}
		return ncfg_openvpn_running_pid(run_dir, backend->interface);
	case NCFG_BACKEND_DHCP4:
	case NCFG_BACKEND_DHCP6:
		/*
		 * Either of the two netcfgd can start answering is enough. A machine
		 * running dhcpcd has neither file, which is why this is not allowed to
		 * clear on its own: see below.
		 */
		pid = ncfg_dhcp_running_pid(run_dir, "udhcpc", backend->interface);
		if (pid <= 0) {
			pid = ncfg_dhcp_running_pid(run_dir, "busybox", backend->interface);
		}
		if (pid <= 0 && !dhcp_pid_file(run_dir, "udhcpc", backend->interface) &&
		    !dhcp_pid_file(run_dir, "busybox", backend->interface)) {
			/*
			 * dhcpcd, then, the default client on a Debian machine, which
			 * netcfgd gives no pid file at all. **A missing file is no
			 * answer**: clearing on it would report every dhcpcd client on the
			 * machine as dead, and the planner would restart one that is
			 * running, taking the lease down to do it. `ncfg_dhcpcd_gone`
			 * looks for the client itself. Until it did this arm never
			 * answered, so a dhcpcd that died stayed `running` for ever and the
			 * machine went off the network when its lease ran out, with a plan
			 * of nothing to do (project.md 10.971).
			 *
			 * **The file's absence is the test, not the pid's.** A pid file
			 * that is there and names nothing is netcfgd's own record of a
			 * client that has gone, and while this arm answered "cannot tell"
			 * to both, a udhcpc client that died stayed `running` for ever --
			 * so the planner never restarted it and the interface kept no
			 * lease at all (doc/journal.md 10.237). The Rust asks `path.exists()`
			 * first for the same reason.
			 */
			*answerable = ncfg_dhcpcd_gone(run_dir, backend->interface,
			    backend->kind == (int)NCFG_BACKEND_DHCP4 ? NCFG_DHCP_FAMILY_V4
			                                             : NCFG_DHCP_FAMILY_V6);
		}
		return pid;
	case NCFG_BACKEND_PPPOE: {
		/*
		 * pppd, found as a stop finds it, and while it dials -- before there
		 * is an interface to name a pid file after -- by the options file in
		 * its arguments. That file is there from before it starts until it is
		 * stopped, so with it and no pppd, the session's has gone. This said
		 * that netcfgd starts no pppd, long after it did, and a line whose
		 * pppd died stayed down (project.md 10.971).
		 */
		char options[512];

		pid = ncfg_pppoe_running_pid(run_dir, backend->interface, NULL);
		if (pid > 0) {
			return pid;
		}
		if (!ncfg_pppoe_options_path(run_dir, backend->interface, options, sizeof(options), NULL,
		        0) || access(options, F_OK) != 0) {
			*answerable = 0;
			return 0;
		}
		return ncfg_process_pid_by_marker(options);
	}
	case NCFG_BACKEND_WIREGUARD:
	case NCFG_BACKEND_DNS:
		/* Neither is a process netcfgd starts: WireGuard is a kernel device
		 * and DNS is a file delivered to somebody else's daemon. A record
		 * carrying one is not describing something with a pid. */
		*answerable = 0;
		return 0;
	}
	*answerable = 0;
	return 0;
}

/*
 * What a running DHCPv4 client was started with, where netcfgd wrote it down.
 *
 * Absent where it cannot tell -- no record, an unreadable one, or a client
 * started before the record existed -- which `dhcp.h` keeps distinct from a
 * metric of zero, that being a legitimate and the strongest value. Only a
 * DHCPv4 client: `-m` is never given to anything else, and a record beside
 * another kind would be a number nobody wrote.
 */
static void note_started_metric(ncfg_observed_backend_t *backend, const char *run_dir)
{
	if (backend->kind != (int)NCFG_BACKEND_DHCP4) {
		return;
	}
	backend->started_metric = ncfg_dhcp_started_metric(run_dir, backend->interface);
}

int ncfg_observe_backend_liveness(ncfg_observed_t *observed, const char *run_dir, char *err,
    size_t err_size)
{
	size_t i;

	if (!observed || !run_dir || !run_dir[0]) {
		ncfg_error_set(err, err_size,
		    "a liveness round needs an observation and the run directory the daemons "
		    "were started under");
		return 0;
	}
	for (i = 0; i < observed->backend_count; i++) {
		ncfg_observed_backend_t *backend = &observed->backends[i];
		int                      answerable = 0;

		/*
		 * Only what the record says is up. Asking about the rest would cost a
		 * `/proc` read per backend to learn something the record already
		 * says, and -- because this never sets `running` -- could not change
		 * the answer if it did.
		 */
		if (!backend->running || !backend->interface) {
			continue;
		}
		if (pid_of_backend(backend, run_dir, &answerable) > 0 || !answerable) {
			/* Still up as far as this pass can tell, which is the condition
			 * the metric record is an observation under. */
			note_started_metric(backend, run_dir);
			if (backend->kind == (int)NCFG_BACKEND_STATION) {
				char said[256];

				free(backend->said);
				backend->said = ncfg_station_state(run_dir, backend->interface, said, sizeof(said))
				                    ? strdup(said) : NULL;
			}
			if (backend->kind == (int)NCFG_BACKEND_OPENCONNECT) {
				char said[NCFG_OPENCONNECT_SAID_MAX + 32];

				free(backend->said);
				backend->said = ncfg_openconnect_state(run_dir, backend->interface, said, sizeof(said))
				                    ? strdup(said) : NULL;
			}
			continue;
		}
		backend->running = 0;
		/*
		 * `answering` goes with it, and that is not tidying. 0078 keeps the
		 * two apart because a wedged daemon holds its pid and serves nobody --
		 * but the converse is not a question anyone can ask: a process that is
		 * gone is not answering, and leaving a stale `true` there would let a
		 * pass conclude that a dead hostapd is serving its LAN.
		 */
		backend->answering.has = 1;
		backend->answering.value = 0;
	}
	return 1;
}
