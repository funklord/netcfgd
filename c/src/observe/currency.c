/*
 * currency.c -- whether a running daemon still holds what the document asks
 * for.
 *
 * TWO PASSES, ONE SHAPE
 *   An access point's passphrase and a tunnel's `.ovpn` are both things netcfgd
 *   hands a daemon **once, when it starts it**. The daemon reads them and never
 *   looks again, so editing the document or the secret store changes nothing
 *   until something restarts the process -- and nothing can decide to restart
 *   it without knowing that what it is holding has gone stale. These are the
 *   two answers that make that decidable, and both are read out of files
 *   netcfgd itself wrote.
 *
 * WHY EACH IS A BOOLEAN AND NOT A VALUE
 *   0052, and `observed.h` says it at the field: an observation that carried
 *   the passphrase would put it in `/run/netcfgd/observed.json`, in
 *   `ncfg status --json`, and in front of anyone who can read either. What a
 *   planner needs is whether it changed, so that is the whole of what is
 *   stored.
 *
 * WHY ABSENT IS AN ANSWER
 *   Three of the ways these can come back absent are ordinary and one is a
 *   fault, and none of them is "it differs":
 *
 *     * There is no document, so there is nothing to be current *with*.
 *     * The generated file is gone -- a `/run` cleared under a running daemon,
 *       or one started by a build too old to write the record.
 *     * The secret store cannot answer, which `secrets.h` reports without
 *       disclosing anything.
 *
 *   Each leaves the field absent, and `apply.h`'s rule is that a planner does
 *   nothing about a question nobody answered. Answering "differs" from any of
 *   them would restart a working daemon on a guess; answering "matches" would
 *   let a rotated credential sit unused for ever.
 *
 * WHAT IS COMPARED, AND WHERE THE SECRET GOES
 *   The passphrase comparison reads the value out of the generated
 *   `hostapd.conf` and the value out of the store, and compares them. Both are
 *   in this process' memory for the length of that comparison and are wiped
 *   before it returns -- which is `secrets.h`'s discipline, and the reason the
 *   line is read into a buffer this file owns rather than left in a string the
 *   caller could keep.
 *
 *   The tunnel comparison never reads the `.ovpn` for meaning: it digests the
 *   file and compares that against the digest netcfgd recorded when it started
 *   the tunnel, which is what 0046 protects.
 */
#include "ncfg/observe.h"

#include "../../../client/ncfg_ovpn.h"
#include "observe_internal.h"

#include "ncfg/base.h"
#include "ncfg/hooks.h"
#include "ncfg/hostapd.h"
#include "ncfg/log.h"
#include "ncfg/login.h"
#include "ncfg/openconnect.h"
#include "ncfg/openvpn.h"
#include "ncfg/secrets.h"
#include "ncfg/sha256.h"
#include "ncfg/station.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The access point block for this device, or NULL. */
static const ncfg_access_point_t *point_on(const ncfg_document_t *desired, const char *device)
{
	size_t at;

	for (at = 0; desired && device && at < desired->access_point_count; at++) {
		if (desired->access_points[at].device &&
		    strcmp(desired->access_points[at].device, device) == 0) {
			return &desired->access_points[at];
		}
	}
	return NULL;
}

/* The openvpn configuration path this device names, or NULL. */
static const char *tunnel_config_on(const ncfg_document_t *desired, const char *name)
{
	size_t at;

	for (at = 0; desired && name && at < desired->device_count; at++) {
		const ncfg_device_t *device = &desired->devices[at];

		if (device->kind.kind == NCFG_KIND_OPENVPN && device->name &&
		    strcmp(device->name, name) == 0) {
			return device->kind.openvpn.config;
		}
	}
	return NULL;
}

/*
 * Whether the `roaming_key` hostapd was started with is the one the store
 * holds, from the key in its `r1kh` line: 1, 0, or -1 where nothing may be
 * concluded. Compared as the digest the file carries, so the secret itself is
 * hashed here and wiped, as the passphrase is.
 */
static int roaming_key_current(const char *text, const ncfg_access_point_t *point,
    const ncfg_secret_resolver_t *secrets)
{
	/* Two addresses, two spaces and the digest: wider than a passphrase,
	 * which a first draft sized it as -- the line did not fit, nothing was
	 * compared, and a rotated key read as current. */
	char           line[128];
	char           digest[NCFG_SHA256_HEX_SIZE];
	char           why[NCFG_ERROR_MAX];
	const char    *started;
	ncfg_secret_t *wanted;
	int            same;

	if (!point->roaming_key || !point->fast_roaming) {
		return 1;
	}
	/* No line: started before the key was added, which the key management
	 * arm restarts for first; not a fact about the key. */
	if (!observe_config_value(text, "r1kh", line, sizeof(line))) {
		return -1;
	}
	started = strrchr(line, ' ');
	why[0] = '\0';
	wanted = ncfg_secret_resolve(secrets, point->roaming_key, NULL, why, sizeof(why));
	if (!started || !wanted) {
		ncfg_secret_free(wanted);
		explicit_bzero(line, sizeof(line));
		return -1;
	}
	ncfg_sha256_hex(ncfg_secret_expose(wanted), strlen(ncfg_secret_expose(wanted)), digest);
	same = strcmp(started + 1, digest) == 0;
	ncfg_secret_free(wanted);
	explicit_bzero(digest, sizeof(digest));
	explicit_bzero(line, sizeof(line));
	return same;
}

/*
 * Whether the keys' file hostapd was started with (10.935) is what the store
 * says now: 1, 0, or -1 where nothing may be concluded. hostapd reads the
 * file once, at its start, so a key changed in the store, added or taken out
 * is a restart, as a changed passphrase is. Compared whole, and both sides
 * wiped.
 */
static int keys_current(const char *run_dir, const ncfg_access_point_t *point,
    const ncfg_secret_resolver_t *secrets)
{
	char       dir[NCFG_HOSTAPD_PATH_MAX];
	char       path[NCFG_HOSTAPD_PATH_MAX];
	char       why[NCFG_ERROR_MAX];
	ncfg_buf_t wanted;
	char      *started;
	int        same;

	if (!point->key_count) {
		return 1;
	}
	if (!ncfg_hostapd_ctrl_dir(run_dir, dir, sizeof(dir), NULL, 0) ||
	    !ncfg_hostapd_keys_path(dir, point->device, path, sizeof(path))) {
		return -1;
	}
	started = observe_read_generated(path);
	if (!started) {
		return 0; /* keys wanted and no file: started before they were added */
	}
	ncfg_buf_init(&wanted, 0);
	if (!ncfg_hostapd_keys_text(point, secrets, &wanted, why, sizeof(why))) {
		if (wanted.data) {
			explicit_bzero(wanted.data, wanted.length);
		}
		ncfg_buf_free(&wanted);
		explicit_bzero(started, strlen(started));
		free(started);
		return -1;
	}
	same = wanted.length == strlen(started) &&
	    memcmp(wanted.data, started, wanted.length) == 0;
	explicit_bzero(wanted.data, wanted.length);
	ncfg_buf_free(&wanted);
	explicit_bzero(started, strlen(started));
	free(started);
	return same;
}

/*
 * Whether `leaf` beside a `login` access point's hostapd still holds what the
 * store does under `wanted`, or is not there where the document names none:
 * 1, 0, or -1 for a store that cannot say.
 */
static int login_file_is(const char *run_dir, const ncfg_access_point_t *point, const char *leaf,
    const ncfg_secret_ref_t *wanted, const ncfg_secret_resolver_t *secrets)
{
	char           path[NCFG_HOSTAPD_PATH_MAX];
	char          *kept;
	ncfg_secret_t *stored = NULL;
	int            same;

	if ((size_t)snprintf(path, sizeof(path), "%s/hostapd/%s.login/%s", run_dir, point->device,
	        leaf) >= sizeof(path)) {
		return -1;
	}
	if (wanted) {
		stored = ncfg_secret_resolve(secrets, wanted, NULL, NULL, 0);
		if (!stored) {
			return -1;
		}
	}
	kept = observe_read_generated(path);
	same = !kept ? !wanted : stored && strlen(kept) == ncfg_secret_length(stored) &&
	    memcmp(kept, ncfg_secret_expose(stored), ncfg_secret_length(stored)) == 0;
	if (kept) {
		explicit_bzero(kept, strlen(kept));
		free(kept);
	}
	ncfg_secret_free(stored);
	return same;
}

/*
 * A `login` access point's (10.954): hostapd's shared secret is still the one
 * its FreeRADIUS was given, and the certificate that FreeRADIUS read at start
 * is still the store's -- rotated in the store, it is a restart. Read, never
 * made: an observation writes nothing.
 */
static int login_current(const char *run_dir, const ncfg_access_point_t *point,
    const char *started, const ncfg_secret_resolver_t *secrets)
{
	char  path[NCFG_HOSTAPD_PATH_MAX];
	char *kept;
	int   same;

	if ((size_t)snprintf(path, sizeof(path), "%s/hostapd/%s.login-secret", run_dir,
	        point->device) >= sizeof(path)) {
		return -1;
	}
	kept = observe_read_generated(path);
	if (!kept) {
		return 0;
	}
	same = strcmp(kept, started) == 0;
	explicit_bzero(kept, strlen(kept));
	free(kept);
	if (!same) {
		return 0;
	}
	same = login_file_is(run_dir, point, "server.pem", &point->security.radius.certificate, secrets);
	/* And who signs the devices' certificates (10.956), none being one. */
	return same != 1 ? same : login_file_is(run_dir, point, "devices.pem",
	    point->security.radius.client_ca, secrets);
}

/*
 * Whether the passphrase hostapd was started with is the one the store holds,
 * and its `roaming_key` with it: both are secrets it read once.
 *
 * Left absent for an open network and for one this build does not render:
 * there is nothing to compare rather than something that differs.
 */
static void access_point_currency(ncfg_observed_backend_t *backend, const char *run_dir,
    const ncfg_document_t *desired, const ncfg_secret_resolver_t *secrets)
{
	const ncfg_access_point_t *point = point_on(desired, backend->interface);
	char                       path[NCFG_HOSTAPD_PATH_MAX];
	/* Wider than `wpa_passphrase`'s 63: an `sae_password` and a RADIUS
	 * secret have no such limit, and one that would not fit is never
	 * compared. */
	char                       started[256];
	char                       why[NCFG_ERROR_MAX];
	ncfg_secret_t             *wanted;
	char                      *text;
	int                        key;

	if (!point || (point->security.kind != NCFG_SECURITY_PSK &&
	    !ncfg_security_is_enterprise(&point->security))) {
		return;
	}
	if (!ncfg_hostapd_config_path(run_dir, backend->interface, path, sizeof(path), NULL, 0)) {
		return;
	}
	text = observe_read_generated(path);
	if (!text) {
		return;
	}
	/* `sae_password` where there is no `wpa_passphrase`: a WPA3-only access
	 * point writes only that, and reading the one key alone left its
	 * passphrase never compared -- an edit to it was never a restart. */
	/* And a RADIUS network's shared secret (10.947), which it also read
	 * once: a secret rotated on the server and in the store is a restart. */
	if (ncfg_security_is_enterprise(&point->security) ?
	    !observe_config_value(text, "auth_server_shared_secret", started, sizeof(started)) :
	    (!observe_config_value(text, "wpa_passphrase", started, sizeof(started)) &&
	    !observe_config_value(text, "sae_password", started, sizeof(started)))) {
		/* A file netcfgd wrote for a PSK network always has one, so this is a
		 * file somebody else wrote or one from a build that rendered
		 * differently. Nothing may be concluded from it. */
		free(text);
		return;
	}
	key = roaming_key_current(text, point, secrets);
	free(text);
	if (point->security.kind == NCFG_SECURITY_LOGIN) {
		const int current = login_current(run_dir, point, started, secrets);

		explicit_bzero(started, sizeof(started));
		if (current < 0) {
			return;
		}
		backend->secret_matches.has = 1;
		backend->secret_matches.value = current;
		return;
	}
	why[0] = '\0';
	wanted = ncfg_secret_resolve(secrets, point->security.kind == NCFG_SECURITY_RADIUS ?
	    &point->security.radius.secret : &point->security.psk.passphrase, NULL, why,
	    sizeof(why));
	if (!wanted) {
		/*
		 * The store could not answer -- `secrets.h` guarantees the sentence
		 * discloses nothing, and this pass does not repeat it: a note per
		 * observation about a credential is a log line that says a secret
		 * exists, once every five seconds.
		 */
		explicit_bzero(started, sizeof(started));
		return;
	}
	backend->secret_matches.has = 1;
	backend->secret_matches.value = strcmp(started, ncfg_secret_expose(wanted)) == 0 && key != 0 &&
	    keys_current(run_dir, point, secrets) != 0;
	/* Both sides wiped before returning, which is `secrets.h`'s discipline: the
	 * buffer is netcfgd's until the last instant, and clearing it shortens the
	 * window in which a core dump or a later allocation carries a passphrase. */
	ncfg_secret_free(wanted);
	explicit_bzero(started, sizeof(started));
}

/*
 * Whether the `.ovpn` a tunnel was started from is still the file the document
 * names.
 *
 * **`config_present` is asked before the record and separately**, because it is
 * a fact about the document rather than about netcfgd's bookkeeping: a `.ovpn`
 * that cannot be read is a fault whether or not there is a hash to compare it
 * to, and `observed.h` says that absence left the operator with silence -- a
 * document pointing at a file that is not there produced `nothing to do` on
 * every apply, for ever, while the daemon went on running what it started with.
 */
static void tunnel_currency(ncfg_observed_backend_t *backend, const char *run_dir,
    const ncfg_document_t *desired, const ncfg_secret_resolver_t *secrets)
{
	const char *config = tunnel_config_on(desired, backend->interface);
	char        path[NCFG_OPENVPN_PATH_MAX];
	char        current[NCFG_SHA256_HEX_SIZE];
	char        why[NCFG_ERROR_MAX] = "";
	char       *recorded;
	int         have;

	if (!config) {
		return;
	}
	/* An observer given no store has not looked, so it says nothing of a
	 * stored one: "cannot be read" would be about itself. */
	if (ncfg_openvpn_stored(config) && !secrets) {
		return;
	}
	if (ncfg_openvpn_stored(config)) {
		/* One a start would refuse counts as one that cannot be read: the
		 * tunnel that is up runs what was allowed, and stopping it to be
		 * refused a new one would only take it down (10.1157). */
		ncfg_secret_t *file = ncfg_secret_openvpn_file(secrets, config, why, sizeof(why));

		have = file && ncfg_ovpn_allowed(ncfg_secret_expose(file), ncfg_secret_length(file), why,
		    sizeof(why));
		if (have) {
			ncfg_sha256_hex(ncfg_secret_expose(file), ncfg_secret_length(file), current);
		} else {
			ncfg_log_emitf("observe", NCFG_LOG_VERBOSE, "the OpenVPN file kept for %s could not be "
			    "started from now, so its tunnel is left with the one it has: %s",
			    backend->interface, why);
		}
		ncfg_secret_free(file);
	} else {
		have = ncfg_openvpn_hash_of(config, current, sizeof(current));
	}
	backend->config_present.has = 1;
	backend->config_present.value = have;
	if (!ncfg_openvpn_config_hash_path(run_dir, backend->interface, path, sizeof(path), NULL,
	    0)) {
		return;
	}
	recorded = observe_read_generated(path);
	if (!recorded) {
		/* Started by a build too old to write the record, or a `/run` cleared
		 * underneath a running tunnel. Nothing may be concluded. */
		return;
	}
	if (have) {
		size_t length = strlen(recorded);

		while (length > 0u && (unsigned char)recorded[length - 1u] <= ' ') {
			recorded[--length] = '\0';
		}
		backend->config_matches.has = 1;
		backend->config_matches.value = strcmp(current, recorded) == 0;
	}
	/*
	 * A file that cannot be read leaves `config_matches` absent rather than
	 * false. `config_present` above already says the file is the fault, and
	 * saying "differs" as well would have the planner restart a tunnel to fix
	 * something a restart cannot fix.
	 */
	free(recorded);
}

/*
 * netcfgd's own station (10.1091): whether it holds the network the document names, and
 * with the passphrase the store has now, by the digest its configuration carries. Both as
 * answers and never as values; a configuration that cannot be read says nothing.
 */
/* Whether a workplace's VPN runs on the settings and the password the document has now. */
static void openconnect_currency(ncfg_observed_backend_t *backend, const char *run_dir,
    const ncfg_document_t *desired, const ncfg_secret_resolver_t *secrets)
{
	const ncfg_device_t *device = ncfg_document_device(desired, backend->interface);
	ncfg_secret_t       *password;
	int                  same;

	if (!device || device->kind.kind != NCFG_KIND_OPENCONNECT) {
		return;
	}
	same = ncfg_openconnect_config_current(run_dir, backend->interface, &device->kind.openconnect);
	if (same >= 0) {
		backend->config_matches.has = 1;
		backend->config_matches.value = same;
	}
	if (!secrets || !device->kind.openconnect.password) {
		return;
	}
	password = ncfg_secret_resolve(secrets, device->kind.openconnect.password, NULL, NULL, 0);
	same = password ? ncfg_openconnect_password_current(run_dir, backend->interface,
	    ncfg_secret_expose(password)) : -1;
	if (same >= 0) {
		backend->secret_matches.has = 1;
		backend->secret_matches.value = same;
	}
	ncfg_secret_free(password);
}

static void station_currency(ncfg_observed_backend_t *backend, const char *run_dir,
    const ncfg_document_t *desired, const ncfg_secret_resolver_t *secrets)
{
	const ncfg_wifi_network_t *held[NCFG_STATION_NETWORKS_MAX];
	const size_t               count = ncfg_station_networks(desired, held, NCFG_STATION_NETWORKS_MAX);
	ncfg_station_set_t         set;
	char                       path[NCFG_STATION_PATH_MAX];
	size_t                     at;
	size_t                     given = 0;
	int                        same = 1;
	int                        fresh = 1;
	int                        known = 1;

	if (count == 0u || !ncfg_station_path(run_dir, backend->interface, ".conf", path, sizeof(path), NULL, 0) ||
	    !ncfg_station_read_config(path, &set, NULL, 0)) {
		return;
	}
	/* The same networks in the same order, those whose passphrase could not be read
	 * having been left out at the start, and each passphrase the one it was given. */
	for (at = 0; at < count; at++) {
		char now[NCFG_STATION_DIGEST_HEX];

		/* The digest as the start made it: the passphrase's, OWE's of nothing -- which
		 * until 10.1105 was asked for a passphrase it has not, so that its station was
		 * never the one the document named -- and 802.1X's of its settings and password. */
		if (!ncfg_station_digest(held[at], secrets, now, NULL, 0)) {
			known = 0;
			continue;
		}
		if (given >= set.count || set.networks[given].ssid_length != held[at]->ssid.length ||
		    memcmp(set.networks[given].ssid, held[at]->ssid.bytes, held[at]->ssid.length) != 0) {
			same = 0;
			break;
		}
		fresh = fresh && strcmp(now, set.digests[given]) == 0;
		given++;
	}
	if (given != set.count) {
		same = 0;
	}
	explicit_bzero(&set, sizeof(set));
	backend->networks_match.has = 1;
	backend->networks_match.value = same;
	if (same && known) {
		backend->secret_matches.has = 1;
		backend->secret_matches.value = fresh;
	}
}

int ncfg_observe_currency(ncfg_observed_t *observed, const char *run_dir,
    const ncfg_secret_resolver_t *secrets, const ncfg_document_t *desired, char *err,
    size_t err_size)
{
	size_t at;

	if (!observed || !run_dir || !run_dir[0]) {
		ncfg_error_set(err, err_size,
		    "a currency round needs an observation and the run directory the daemons "
		    "were started under");
		return 0;
	}
	if (!desired) {
		/* No document, so nothing to be current with. Every field stays as it
		 * was, which is absent. */
		return 1;
	}
	for (at = 0; at < observed->backend_count; at++) {
		ncfg_observed_backend_t *backend = &observed->backends[at];

		if (!backend->running || !backend->interface) {
			continue;
		}
		if (backend->kind == NCFG_BACKEND_ACCESS_POINT) {
			const ncfg_access_point_t *point = point_on(desired, backend->interface);

			/*
			 * A `login`'s is two processes (10.954), and hostapd answering
			 * with its FreeRADIUS gone refuses every station: it is down.
			 * Here rather than in the liveness round because only the
			 * document says a FreeRADIUS belongs to it. A file beside
			 * hostapd's said so first, and `systemctl stop` takes that away
			 * with the rest of `/run/netcfgd` (10.955).
			 */
			if (point && point->security.kind == NCFG_SECURITY_LOGIN &&
			    ncfg_login_running_pid(run_dir, backend->interface) <= 0) {
				backend->running = 0;
				backend->answering.has = 1;
				backend->answering.value = 0;
				continue;
			}
			access_point_currency(backend, run_dir, desired, secrets);
		} else if (backend->kind == NCFG_BACKEND_OPENVPN) {
			tunnel_currency(backend, run_dir, desired, secrets);
		} else if (backend->kind == NCFG_BACKEND_OPENCONNECT) {
			openconnect_currency(backend, run_dir, desired, secrets);
		} else if (backend->kind == NCFG_BACKEND_STATION) {
			station_currency(backend, run_dir, desired, secrets);
		}
	}
	return 1;
}
