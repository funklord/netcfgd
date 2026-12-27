/*
 * process.c -- netcfgd's own station as a backend: its files, its start and stop, and
 * the program that holds the network (10.1091, `station.h`).
 *
 * WHY A PROCESS
 *   A network with a passphrase is held, not joined: its access point changes the group
 *   key and puts out whoever does not answer. A process per radio does that, as
 *   wpa_supplicant does, and the daemon's loop is left alone. The association belongs
 *   to its socket, so however the process ends the radio is in no network.
 *
 * WHAT IT IS GIVEN
 *   The key, PBKDF2 of the passphrase, which the daemon makes; never the passphrase.
 *   Beside it the passphrase's SHA-256, by which the observation tells that the
 *   passphrase was changed and the station has to start over with another key.
 */
#include "../backend_internal.h"
#include "station_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/pmksa.h"
#include "ncfg/process.h"
#include "ncfg/station.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* How long a start waits for the pid file, and a stop for the process to go. */
#define STATION_PATIENCE_MS 3000
#define STATION_STEP_MS 25
/* A config is an interface and a line a network, an SAE one at most about 600 bytes, and
 * an 802.1X one's `eap` lines (10.1105) after it, at most about 6 KiB with every path long. */
#define STATION_CONFIG_MAX 65536u

static void nap(int milliseconds)
{
	struct timespec step = { 0, (long)milliseconds * 1000000L };

	(void)nanosleep(&step, NULL);
}

int ncfg_station_path(const char *run, const char *iface, const char *suffix, char *out, size_t out_size,
    char *err, size_t err_size)
{
	return ncfg_backend_path(out, out_size, run, "station", iface, suffix, err, err_size);
}

static void hex_of(const uint8_t *bytes, size_t length, char *out)
{
	static const char digits[] = "0123456789abcdef";
	size_t            at;

	for (at = 0; at < length; at++) {
		out[2u * at] = digits[bytes[at] >> 4];
		out[2u * at + 1u] = digits[bytes[at] & 15u];
	}
	out[2u * length] = '\0';
}

static int nibble(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* LENGTH bytes of hex, exactly; 0 for anything else. */
static int bytes_of(const char *hex, size_t hex_length, uint8_t *out, size_t length)
{
	size_t at;

	if (hex_length != 2u * length) {
		return 0;
	}
	for (at = 0; at < length; at++) {
		const int high = nibble(hex[2u * at]);
		const int low = nibble(hex[2u * at + 1u]);

		if (high < 0 || low < 0) {
			return 0;
		}
		out[at] = (uint8_t)(high * 16 + low);
	}
	return 1;
}

int ncfg_station_write_config(const char *run, const ncfg_station_set_t *set, char *err, size_t err_size)
{
	char   dir[NCFG_STATION_PATH_MAX];
	char   path[NCFG_STATION_PATH_MAX];
	char   ssid[2u * 32u + 1u];
	char   pmk[2u * NCFG_WPA_PMK_LEN + 1u];
	char   pt[1u + 2u * NCFG_SAE_ELEMENT_LEN + 1u];
	char   reference[16u + 2u * NCFG_STATION_SECRET_NAME_MAX + 1u];
	char   dir_hex[2u * NCFG_STATION_PATH_MAX + 1u];
	char   text[STATION_CONFIG_MAX];
	size_t used;
	size_t at;
	int    length;
	int    ok;

	if (!set || !set->interface[0] || set->count == 0u || set->count > NCFG_STATION_NETWORKS_MAX) {
		ncfg_error_set(err, err_size, "a station's configuration was written without a network");
		return 0;
	}
	if (!ncfg_backend_join(dir, sizeof(dir), run, "station", err, err_size) ||
	    !ncfg_backend_make_dir(dir, 0700, err, err_size) ||
	    !ncfg_station_path(run, set->interface, ".conf", path, sizeof(path), err, err_size)) {
		return 0;
	}
	length = snprintf(text, sizeof(text), "interface %s\n", set->interface);
	used = length > 0 ? (size_t)length : sizeof(text);
	/* Where the passphrases are kept, for SAE by hunting and pecking (10.1099). */
	if (set->secrets_dir[0] && strlen(set->secrets_dir) < NCFG_STATION_PATH_MAX && used < sizeof(text)) {
		hex_of((const uint8_t *)set->secrets_dir, strlen(set->secrets_dir), dir_hex);
		length = snprintf(text + used, sizeof(text) - used, "secrets %s\n", dir_hex);
		used = length > 0 && (size_t)length < sizeof(text) - used ? used + (size_t)length : sizeof(text);
	}
	for (at = 0; at < set->count && used < sizeof(text); at++) {
		const ncfg_station_t *one = &set->networks[at];

		if (one->ssid_length == 0u || one->ssid_length > 32u ||
		    strlen(set->digests[at]) != NCFG_STATION_DIGEST_HEX - 1u) {
			ncfg_error_set(err, err_size, "a station's network %zu has no name or no digest", at);
			explicit_bzero(text, sizeof(text));
			return 0;
		}
		hex_of(one->ssid, one->ssid_length, ssid);
		/* `network SSID PMK DIGEST [PT]`: the PMK `-` where the network is SAE's
		 * alone, and SAE's PT after the digest where it is joined by SAE (10.1099). */
		if (one->ways == NCFG_STATION_WAY_SAE || one->ways == NCFG_STATION_WAY_OWE ||
		    one->ways == NCFG_STATION_WAY_EAP) {
			(void)snprintf(pmk, sizeof(pmk), "-");
		} else {
			hex_of(one->pmk, NCFG_WPA_PMK_LEN, pmk);
		}
		pt[0] = '\0';
		reference[0] = '\0';
		if (one->ways == NCFG_STATION_WAY_OWE) {
			(void)snprintf(pt, sizeof(pt), " owe"); /* OWE's network: no key at all (10.1102) */
		} else if (one->ways == NCFG_STATION_WAY_EAP) {
			(void)snprintf(pt, sizeof(pt), " eap"); /* 802.1X's: its `eap` lines follow (10.1105) */
		} else if (one->ways & NCFG_STATION_WAY_SAE) {
			pt[0] = ' ';
			hex_of(one->pt, NCFG_SAE_ELEMENT_LEN, pt + 1);
			/* And after it the passphrase's reference, provider and name -- never
			 * the passphrase -- for hunting and pecking (10.1099's 3b). */
			if (one->secret_name[0] && strlen(one->secret_name) < NCFG_STATION_SECRET_NAME_MAX) {
				const int wrote = snprintf(reference, 16u, " %d ", one->secret_provider);

				hex_of((const uint8_t *)one->secret_name, strlen(one->secret_name),
				    reference + (wrote > 0 ? (size_t)wrote : 0u));
			}
		}
		length = snprintf(text + used, sizeof(text) - used, "network %s %s %s%s%s\n", ssid, pmk,
		    set->digests[at], pt, reference);
		used = length > 0 && (size_t)length < sizeof(text) - used ? used + (size_t)length : sizeof(text);
		/* An 802.1X network's settings, each on an `eap` line of its own after it: where
		 * every secret is kept, never what (10.1105). */
		if (one->ways == NCFG_STATION_WAY_EAP && used < sizeof(text)) {
			const size_t lines = ncfg_station_eap_lines(&one->eap, text + used, sizeof(text) - used);

			used = lines ? used + lines : sizeof(text);
		}
	}
	if (used >= sizeof(text)) {
		ncfg_error_set(err, err_size, "a station's configuration does not fit");
	}
	ok = used < sizeof(text) && ncfg_backend_write_file(path, text, used, 0600, err, err_size);
	explicit_bzero(text, sizeof(text));
	explicit_bzero(pmk, sizeof(pmk));
	explicit_bzero(pt, sizeof(pt));
	return ok;
}

int ncfg_station_read_config(const char *path, ncfg_station_set_t *set, char *err, size_t err_size)
{
	size_t length = 0;
	char  *text = ncfg_backend_read_file(path, &length, STATION_CONFIG_MAX);
	char  *line;
	char  *rest = NULL;
	int    named = 0;
	int    whole = 1;
	int    eap_open = 0; /* the last network's an 802.1X one, whose `eap` lines may follow */

	if (!text) {
		ncfg_error_set(err, err_size, "cannot read %s: %s", path, strerror(errno));
		return 0;
	}
	memset(set, 0, sizeof(*set));
	for (line = strtok_r(text, "\n", &rest); line; line = strtok_r(NULL, "\n", &rest)) {
		char *ssid = strchr(line, ' ');
		char *pmk;
		char *digest;

		if (!ssid) {
			continue;
		}
		*ssid++ = '\0';
		if (strcmp(line, "secrets") == 0) {
			const size_t hex = strlen(ssid);

			if (hex == 0u || hex % 2u != 0u || hex / 2u >= sizeof(set->secrets_dir) ||
			    !bytes_of(ssid, hex, (uint8_t *)set->secrets_dir, hex / 2u)) {
				whole = 0;
				continue;
			}
			set->secrets_dir[hex / 2u] = '\0';
			continue;
		}
		if (strcmp(line, "eap") == 0) {
			if (!eap_open || !ncfg_station_eap_line(&set->networks[set->count - 1u].eap, ssid)) {
				whole = 0;
			}
			continue;
		}
		if (strcmp(line, "interface") == 0) {
			named = strlen(ssid) > 0u && strlen(ssid) < sizeof(set->interface) && strlen(ssid) < IFNAMSIZ;
			if (named) {
				memcpy(set->interface, ssid, strlen(ssid) + 1u);
			}
			continue;
		}
		if (strcmp(line, "network") != 0) {
			continue;
		}
		if (eap_open && !ncfg_station_eap_complete(&set->networks[set->count - 1u].eap)) {
			whole = 0;
		}
		eap_open = 0;
		pmk = strchr(ssid, ' ');
		digest = pmk ? strchr(pmk + 1, ' ') : NULL;
		if (!digest || set->count == NCFG_STATION_NETWORKS_MAX) {
			whole = 0;
			continue;
		}
		*pmk++ = '\0';
		*digest++ = '\0';
		{
			ncfg_station_t *one = &set->networks[set->count];
			const size_t    ssid_hex = strlen(ssid);
			char           *pt = strchr(digest, ' ');
			const int       sae_only = strcmp(pmk, "-") == 0;
			int             by_eap;
			char           *provider = NULL;
			char           *name = NULL;

			if (pt) {
				*pt++ = '\0';
				provider = strchr(pt, ' ');
			}
			if (provider) {
				*provider++ = '\0';
				name = strchr(provider, ' ');
				if (name) {
					*name++ = '\0';
				}
			}
			memset(one, 0, sizeof(*one));
			by_eap = pt && strcmp(pt, "eap") == 0;
			/* `-` for the PMK of a network of SAE's alone, then SAE's PT. */
			if (ssid_hex == 0u || ssid_hex > 64u || ssid_hex % 2u != 0u ||
			    !bytes_of(ssid, ssid_hex, one->ssid, ssid_hex / 2u) ||
			    (!sae_only && !bytes_of(pmk, strlen(pmk), one->pmk, NCFG_WPA_PMK_LEN)) ||
			    (sae_only && !pt) ||
			    (pt && strcmp(pt, "owe") != 0 && !by_eap &&
			        !bytes_of(pt, strlen(pt), one->pt, NCFG_SAE_ELEMENT_LEN)) ||
			    (by_eap && (!sae_only || provider)) || strlen(digest) != NCFG_STATION_DIGEST_HEX - 1u) {
				explicit_bzero(one, sizeof(*one));
				whole = 0;
				continue;
			}
			one->ways = pt && strcmp(pt, "owe") == 0 ? NCFG_STATION_WAY_OWE
			          : by_eap                       ? NCFG_STATION_WAY_EAP
			                                         : (sae_only ? 0u : NCFG_STATION_WAY_PSK) | (pt ? NCFG_STATION_WAY_SAE : 0u);
			if (provider && (!name || strlen(name) == 0u || strlen(name) % 2u != 0u ||
			                    strlen(name) / 2u >= sizeof(one->secret_name) ||
			                    !bytes_of(name, strlen(name), (uint8_t *)one->secret_name, strlen(name) / 2u) ||
			                    strspn(provider, "0123456789") != strlen(provider) || !provider[0])) {
				explicit_bzero(one, sizeof(*one));
				whole = 0;
				continue;
			}
			if (provider) {
				one->secret_provider = atoi(provider);
				one->secret_name[strlen(name) / 2u] = '\0';
			}
			one->ssid_length = ssid_hex / 2u;
			memcpy(set->digests[set->count], digest, NCFG_STATION_DIGEST_HEX);
			set->count++;
			eap_open = by_eap;
		}
	}
	if (eap_open && !ncfg_station_eap_complete(&set->networks[set->count - 1u].eap)) {
		whole = 0;
	}
	explicit_bzero(text, length);
	free(text);
	if (!named || set->count == 0u || !whole) {
		explicit_bzero(set, sizeof(*set));
		ncfg_error_set(err, err_size, "%s is no station's configuration", path);
		return 0;
	}
	return 1;
}

size_t ncfg_station_networks(const ncfg_document_t *desired, const ncfg_wifi_network_t **out, size_t max)
{
	size_t count = 0;
	size_t at;

	for (at = 0; desired && at < desired->network_count && count < max; at++) {
		const ncfg_wifi_network_t *network = &desired->networks[at];
		size_t                     place;

		/* A passphrase's network, WPA2, WPA3 (SAE, 10.1099) or either; an open one
		 * encrypted by OWE (10.1102), which needs none; or an 802.1X one the station can
		 * hold (10.1105). */
		if (!network->ssid.has || !network->autoconnect ||
		    (network->security.kind != NCFG_SECURITY_OWE &&
		        !(network->security.kind == NCFG_SECURITY_EAP &&
		            ncfg_station_eap_fits(&network->security.eap, NULL, 0)) &&
		        (network->security.kind != NCFG_SECURITY_PSK || !network->security.psk.passphrase.name))) {
			continue;
		}
		/* In by metric: a metric before none, and ties and those with none as written. */
		for (place = count; place > 0u; place--) {
			const ncfg_wifi_network_t *before = out[place - 1u];

			if (!network->metric.has || (before->metric.has && before->metric.value <= network->metric.value)) {
				break;
			}
			out[place] = before;
		}
		out[place] = network;
		count++;
	}
	return count;
}

const ncfg_wifi_network_t *ncfg_station_network(const ncfg_document_t *desired)
{
	const ncfg_wifi_network_t *first[1];

	return ncfg_station_networks(desired, first, 1u) ? first[0] : NULL;
}

pid_t ncfg_station_running_pid(const char *run, const char *iface)
{
	char config[NCFG_STATION_PATH_MAX];
	char pid_file[NCFG_STATION_PATH_MAX];

	/* The configuration is the marker: a path netcfgd chose, in the station's argv. */
	if (!ncfg_station_path(run, iface, ".conf", config, sizeof(config), NULL, 0) ||
	    !ncfg_station_path(run, iface, ".pid", pid_file, sizeof(pid_file), NULL, 0)) {
		return 0;
	}
	return ncfg_process_pid_of(pid_file, config);
}

int ncfg_station_start(const char *run, const char *iface, const char *program, char *err,
    size_t err_size)
{
	char        config[NCFG_STATION_PATH_MAX];
	char        pid[NCFG_STATION_PATH_MAX];
	char        state[NCFG_STATION_PATH_MAX];
	char        log[NCFG_STATION_PATH_MAX];
	const char *argv[5];
	int         exited_ok = 0;
	int         status = 0;
	int         waited;

	if (!ncfg_station_path(run, iface, ".conf", config, sizeof(config), err, err_size) ||
	    !ncfg_station_path(run, iface, ".pid", pid, sizeof(pid), err, err_size) ||
	    !ncfg_station_path(run, iface, ".state", state, sizeof(state), err, err_size) ||
	    !ncfg_station_path(run, iface, ".log", log, sizeof(log), err, err_size)) {
		return 0;
	}
	if (ncfg_station_running_pid(run, iface) > 0) {
		return 1;
	}
	(void)unlink(pid);
	argv[0] = NCFG_STATION_PROGRAM_NAME;
	argv[1] = config;
	argv[2] = pid;
	argv[3] = state;
	argv[4] = NULL;
	if (!ncfg_backend_run(program ? program : "/proc/self/exe", argv, log, &exited_ok, &status, err,
	        err_size)) {
		return 0;
	}
	if (!exited_ok) {
		ncfg_error_set(err, err_size, "netcfgd's station would not start on %s (it ended %d); what it "
		    "said is in %s", iface, status, log);
		return 0;
	}
	for (waited = 0; waited < STATION_PATIENCE_MS; waited += STATION_STEP_MS) {
		if (ncfg_station_running_pid(run, iface) > 0) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "netcfgd's station started on %s", iface);
			return 1;
		}
		nap(STATION_STEP_MS);
	}
	ncfg_error_set(err, err_size, "netcfgd's station on %s wrote no pid file within %d ms; what it "
	    "said is in %s", iface, STATION_PATIENCE_MS, log);
	return 0;
}

int ncfg_station_stop(const char *run, const char *iface, char *err, size_t err_size)
{
	char  config[NCFG_STATION_PATH_MAX];
	char  pid_file[NCFG_STATION_PATH_MAX];
	pid_t pid = ncfg_station_running_pid(run, iface);
	int   waited;

	if (pid <= 0) {
		return 1;
	}
	if (!ncfg_station_path(run, iface, ".conf", config, sizeof(config), err, err_size) ||
	    !ncfg_process_terminate(pid, err, err_size)) {
		return 0;
	}
	for (waited = 0; ncfg_process_still(pid, config); waited += STATION_STEP_MS) {
		if (waited >= STATION_PATIENCE_MS) {
			ncfg_error_set(err, err_size, "netcfgd's station on %s is still running %d ms after "
			    "SIGTERM; its pid file is left, so a start after this sees it", iface, STATION_PATIENCE_MS);
			return 0;
		}
		nap(STATION_STEP_MS);
	}
	if (ncfg_station_path(run, iface, ".pid", pid_file, sizeof(pid_file), NULL, 0)) {
		(void)unlink(pid_file);
	}
	ncfg_log_emitf("station", NCFG_LOG_INFO, "netcfgd's station on %s stopped", iface);
	return 1;
}

int ncfg_station_state(const char *run, const char *iface, char *out, size_t out_size)
{
	char   path[NCFG_STATION_PATH_MAX];
	size_t length = 0;
	char  *text;

	if (!out || out_size == 0u || !ncfg_station_path(run, iface, ".state", path, sizeof(path), NULL, 0) ||
	    !(text = ncfg_backend_read_file(path, &length, 512u))) {
		return 0;
	}
	text[strcspn(text, "\n")] = '\0';
	(void)snprintf(out, out_size, "%s", text);
	free(text);
	return out[0] != '\0';
}

/* Where it is up: `up BSSID SSIDHEX`, the line the program writes when it holds a network. */
int ncfg_station_said_up(const char *said, char *bssid, size_t bssid_size, ncfg_ssid_t *ssid)
{
	const char *hex;
	size_t      length = 0;

	if (!said || !bssid || bssid_size < 18u || !ssid || strncmp(said, "up ", 3) != 0 || strlen(said) < 20u ||
	    said[20] != ' ') {
		return 0;
	}
	memcpy(bssid, said + 3, 17u);
	bssid[17] = '\0';
	memset(ssid, 0, sizeof(*ssid));
	for (hex = said + 21; hex[0] && hex[1] && length < sizeof(ssid->bytes); hex += 2) {
		unsigned value;

		if (sscanf(hex, "%2x", &value) != 1) {
			return 0;
		}
		ssid->bytes[length++] = (unsigned char)value;
	}
	if (hex[0] || length == 0) {
		return 0;
	}
	ssid->length = length;
	ssid->has = 1;
	return 1;
}

const char *ncfg_station_words(const char *said, char *out, size_t out_size)
{
	if (strncmp(said, "up ", 3) == 0) {
		const char *hex = strchr(said + 3, ' ');
		char        name[33] = "";
		size_t      at = 0;

		/* The network's name where it is text, as it is almost always. */
		while (hex && hex[1 + 2u * at] && hex[2 + 2u * at] && at < 32u) {
			unsigned value = 0;

			if (sscanf(hex + 1 + 2u * at, "%2x", &value) != 1 || value < 0x20u || value > 0x7eu) {
				name[0] = '\0';
				break;
			}
			name[at++] = (char)value;
			name[at] = '\0';
		}
		(void)snprintf(out, out_size, "joined%s%s%s, by the access point %.17s", name[0] ? " `" : "", name,
		    name[0] ? "`" : "", said + 3);
	} else if (strcmp(said, "joining") == 0) {
		(void)snprintf(out, out_size, "looking and joining");
	} else if (strncmp(said, "ended no-keys: 802.1X", 21) == 0) {
		(void)snprintf(out, out_size, "802.1X did not let it in: %s", said + 15);
	} else if (strncmp(said, "ended no-keys: ", 15) == 0) {
		(void)snprintf(out, out_size, "the keys were not agreed, most often another passphrase: %s", said + 15);
	} else if (strncmp(said, "ended ", 6) == 0) {
		(void)snprintf(out, out_size, "not joined: %s", said + 6);
	} else {
		(void)snprintf(out, out_size, "%s", said);
	}
	return out;
}

/* ---- the program ---------------------------------------------------------- */

static int stop_pipe[2] = { -1, -1 };
static const char *state_file;

static void asked_to_stop(int signal_number)
{
	(void)signal_number;
	(void)!write(stop_pipe[1], "x", 1);
}

/* What it is doing, for the daemon to read: one line, replaced whole. */
static void say_state(const char *line)
{
	char   part[NCFG_STATION_PATH_MAX + 8u];
	int    fd;
	size_t length = strlen(line);

	if (snprintf(part, sizeof(part), "%s.part", state_file) >= (int)sizeof(part)) {
		return;
	}
	fd = open(part, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0) {
		return;
	}
	if (write(fd, line, length) == (ssize_t)length && write(fd, "\n", 1) == 1) {
		(void)close(fd);
		(void)rename(part, state_file);
		return;
	}
	(void)close(fd);
	(void)unlink(part);
}

/* What the up callback is told of: the network being held, and when it came up. */
typedef struct {
	const ncfg_station_t *network;
	time_t                since;
} holding_now_t;

static void up(void *context, const uint8_t bssid[6])
{
	holding_now_t *now = context;
	char           line[64 + 2u * 32u];
	char           ssid[2u * 32u + 1u];

	now->since = time(NULL);
	hex_of(now->network->ssid, now->network->ssid_length, ssid);
	(void)snprintf(line, sizeof(line), "up %02x:%02x:%02x:%02x:%02x:%02x %s", bssid[0], bssid[1], bssid[2],
	    bssid[3], bssid[4], bssid[5], ssid);
	say_state(line);
	ncfg_log_emitf("station", NCFG_LOG_NOTE, "joined %.*s, by the access point %.17s",
	    (int)now->network->ssid_length, (const char *)now->network->ssid, line + 3);
}

/* Waits SECONDS, or until it is asked to stop: 1 where it was asked. */
static int wait_or_stop(int seconds)
{
	struct pollfd one = { stop_pipe[0], POLLIN, 0 };

	return poll(&one, 1, seconds * 1000) > 0;
}

/*
 * The networks in turn, the first that joins held: one not heard, or heard and not
 * joined, is passed for the next at once, and only once none of them is held, or one was
 * held and ended, is there a wait.
 *
 * **One that was heard and not joined is not watched for while a later one is held**,
 * for the rest of the round: watched for, it would be left for every two minutes, to fail
 * again. It is tried again at the next round, after the one held is lost.
 */
static int hold_until_stopped(const ncfg_station_set_t *set)
{
	static const char *const words[] = { "stopped", "not-heard", "unfit", "turned-away", "no-keys", "lost",
		"broken", "better" };
	int                      pause = 2;
	/* A look ended a moment ago, which the next join reads at once (10.1134): the hold
	 * before left for a better one it heard. A first join, and one after a loss, waits
	 * for a look of its own to end. */
	int                      looked = 0;

	for (;;) {
		char               err[NCFG_ERROR_MAX] = "";
		char               first_err[NCFG_ERROR_MAX] = "";
		char               line[NCFG_ERROR_MAX + 32u];
		ncfg_station_t     before[NCFG_STATION_NETWORKS_MAX];
		size_t             before_count = 0;
		holding_now_t      now = { NULL, 0 };
		ncfg_station_end_t end = NCFG_STATION_NOT_HEARD;
		ncfg_station_end_t first_end = NCFG_STATION_NOT_HEARD;
		size_t             at;
		int                wait;

		say_state("joining");
		for (at = 0; at < set->count; at++) {
			now.network = &set->networks[at];
			err[0] = '\0';
			/* After the first of the list, the look made for the one before it is as good. */
			end = ncfg_station_hold_watching(now.network, before, before_count, looked || at > 0u,
			    ncfg_wpa_crypto(), stop_pipe[0], up, &now, err, sizeof(err));
			looked = 0;
			if (end == NCFG_STATION_NOT_HEARD) {
				before[before_count++] = set->networks[at];
				continue;
			}
			if (end != NCFG_STATION_UNFIT && end != NCFG_STATION_TURNED_AWAY && end != NCFG_STATION_NO_KEYS) {
				break;
			}
			ncfg_log_emitf("station", NCFG_LOG_WARNING, "%.*s heard and not joined: %s%s",
			    (int)now.network->ssid_length, (const char *)now.network->ssid, err,
			    at + 1u < set->count ? "; trying the next" : "");
			if (first_end == NCFG_STATION_NOT_HEARD) {
				first_end = end;
				(void)snprintf(first_err, sizeof(first_err), "%s", err);
			}
		}
		explicit_bzero(before, sizeof(before));
		if (end == NCFG_STATION_STOPPED) {
			return 0;
		}
		if (end == NCFG_STATION_BETTER) {
			/* Not a failure, and no wait: the list again from its first, by what the look that
			 * found the better one heard. */
			ncfg_log_emitf("station", NCFG_LOG_NOTE, "leaving %.*s: %s", (int)now.network->ssid_length,
			    (const char *)now.network->ssid, err);
			pause = 2;
			looked = 1;
			continue;
		}
		/* None held: what one heard said is the more use, a passphrase refused first. */
		if (at == set->count && first_end != NCFG_STATION_NOT_HEARD) {
			end = first_end;
			(void)snprintf(err, sizeof(err), "%s", first_err);
		} else if (end == NCFG_STATION_NOT_HEARD && set->count > 1u) {
			(void)snprintf(err, sizeof(err), "none of its %zu networks is heard", set->count);
		}
		(void)snprintf(line, sizeof(line), "ended %s: %s", words[end], err);
		say_state(line);
		/* **A network that was up a while is tried again at once; one that keeps failing
		 * is tried less often**, up to half a minute, and refused keys later: another
		 * passphrase does not become right by asking again. */
		if (now.since && time(NULL) - now.since > 60) {
			pause = 2;
		}
		wait = end == NCFG_STATION_NO_KEYS ? 30 : end == NCFG_STATION_UNFIT ? 60 : pause;
		ncfg_log_emitf("station", end == NCFG_STATION_LOST || end == NCFG_STATION_NOT_HEARD ? NCFG_LOG_NOTE
		                                                                                     : NCFG_LOG_WARNING,
		    "%s; trying again in %d s", line + 6, wait);
		if (wait_or_stop(wait)) {
			return 0;
		}
		pause = pause * 2 > 30 ? 30 : pause * 2;
	}
}

int ncfg_station_main(int argc, char **argv)
{
	static ncfg_secret_resolver_t resolver;
	ncfg_station_set_t set;
	size_t           at;
	char             err[NCFG_ERROR_MAX] = "";
	char             line[32];
	struct sigaction stops;
	pid_t            child;
	int              fd;
	int              length;
	int              waited;

	if (argc != 4) {
		(void)fprintf(stderr, NCFG_STATION_PROGRAM_NAME ": CONFIG PID STATE, as netcfgd starts it\n");
		return 2;
	}
	ncfg_log_accept_from_env();
	if (!ncfg_station_read_config(argv[1], &set, err, sizeof(err))) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "not started: %s", err);
		return 1;
	}
	/* Where the passphrases are, for hunting and pecking (10.1099): the same resolver
	 * the daemon reads them with, its directory as the daemon has it. */
	resolver.secrets_dir = set.secrets_dir[0] ? set.secrets_dir : NULL;
	resolver.materialise_dir = NULL;
	for (at = 0; at < set.count; at++) {
		set.networks[at].interface = set.interface;
		set.networks[at].secrets = &resolver;
	}
	state_file = argv[3];
	/* Detached, as every backend the daemon starts: the parent waits for nothing more. */
	child = fork();
	if (child < 0) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "not started: fork: %s", strerror(errno));
		return 1;
	}
	if (child > 0) {
		for (waited = 0; waited < STATION_PATIENCE_MS; waited += STATION_STEP_MS) {
			if (access(argv[2], F_OK) == 0) {
				return 0;
			}
			if (waitpid(child, NULL, WNOHANG) == child) {
				return 1;
			}
			nap(STATION_STEP_MS);
		}
		return 1;
	}
	(void)setsid();
	if (pipe(stop_pipe) != 0) {
		_exit(1);
	}
	memset(&stops, 0, sizeof(stops));
	stops.sa_handler = asked_to_stop;
	(void)sigaction(SIGTERM, &stops, NULL);
	(void)sigaction(SIGINT, &stops, NULL);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	length = snprintf(line, sizeof(line), "%ld\n", (long)getpid());
	fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0 || length <= 0 || write(fd, line, (size_t)length) != length) {
		ncfg_log_emitf("station", NCFG_LOG_ERROR, "not started: cannot write %s", argv[2]);
		_exit(1);
	}
	(void)close(fd);
	ncfg_log_emitf("station", NCFG_LOG_INFO, "holding the first heard of %zu network(s), %.*s first, on %s",
	    set.count, (int)set.networks[0].ssid_length, (const char *)set.networks[0].ssid, set.interface);
	/* **The PMKSA cache is on** (10.1139); a rig's control turns it off from the daemon's
	 * environment, which the station inherits. */
	if (getenv("NCFG_STATION_PMKSA") && strcmp(getenv("NCFG_STATION_PMKSA"), "off") == 0) {
		ncfg_pmksa_station_switch(0);
		ncfg_log_emitf("station", NCFG_LOG_NOTE, "the PMKSA cache is off, as NCFG_STATION_PMKSA=off says: every "
		    "join by SAE or 802.1X is one in full");
	}
	(void)hold_until_stopped(&set);
	explicit_bzero(&set, sizeof(set));
	/* The PMKs cached for the access points joined (10.1139) go with the process. */
	ncfg_pmksa_clear(ncfg_pmksa_station());
	say_state("stopped");
	(void)unlink(argv[2]);
	ncfg_log_emitf("station", NCFG_LOG_INFO, "stopped on %s, as asked", argv[1]);
	_exit(0);
}
