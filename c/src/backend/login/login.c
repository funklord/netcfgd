/*
 * The FreeRADIUS beside a `login` access point (10.954); `ncfg/login.h` says
 * what it is for. Its configuration is the one `tests/hull/login` measured,
 * with that rig's paths made netcfgd's.
 */
#include "ncfg/login.h"

#include "../backend_internal.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/process.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#define LOGIN_PATH_MAX 512u
/* How long FreeRADIUS is given to go once told, as hostapd is. */
#define LOGIN_STOP_PATIENCE_MS 3000
#define LOGIN_STOP_STEP_MS 25

int ncfg_login_dir(const char *run, const char *device, char *out, size_t out_size)
{
	return ncfg_backend_path(out, out_size, run, "hostapd", device, ".login", NULL, 0);
}

int ncfg_login_admitted_path(const char *dir, const char *station, char *out, size_t out_size)
{
	char   address[13];
	size_t kept = 0;

	/* Its digits alone: the station chose no byte of a path. */
	for (; *station; station++) {
		if (isxdigit((unsigned char)*station)) {
			if (kept + 1u >= sizeof(address)) {
				return 0;
			}
			address[kept++] = (char)tolower((unsigned char)*station);
		}
	}
	address[kept] = '\0';
	return kept == 12u && (size_t)snprintf(out, out_size, "%s/handshake/admitted-%s", dir,
	    address) < out_size;
}

static int secret_path(const char *run, const char *device, char *out, size_t out_size)
{
	return ncfg_backend_path(out, out_size, run, "hostapd", device, ".login-secret", NULL, 0);
}

static int is_hex_secret(const char *text, size_t length)
{
	size_t at;

	if (length != NCFG_LOGIN_SECRET_SIZE - 1u) {
		return 0;
	}
	for (at = 0; at < length; at++) {
		if (!((text[at] >= '0' && text[at] <= '9') || (text[at] >= 'a' && text[at] <= 'f'))) {
			return 0;
		}
	}
	return 1;
}

int ncfg_login_secret(const char *run, const char *device, char out[NCFG_LOGIN_SECRET_SIZE],
    char *err, size_t err_size)
{
	static const char hex[] = "0123456789abcdef";
	char              path[LOGIN_PATH_MAX];
	char              dir[LOGIN_PATH_MAX];
	unsigned char     bytes[32];
	char             *kept;
	size_t            length = 0;
	size_t            at;
	int               ok;

	out[0] = '\0';
	if (!secret_path(run, device, path, sizeof(path)) ||
	    (size_t)snprintf(dir, sizeof(dir), "%s/hostapd", run) >= sizeof(dir)) {
		ncfg_error_set(err, err_size, "the login secret's path for %s is too long", device);
		return 0;
	}
	kept = ncfg_backend_read_file(path, &length, 256u);
	if (kept) {
		ok = is_hex_secret(kept, length);
		if (ok) {
			memcpy(out, kept, length + 1u);
		}
		explicit_bzero(kept, length);
		free(kept);
		if (ok) {
			return 1;
		}
		/* Not netcfgd's shape: made again, which restarts nothing that is
		 * not already being started. */
	}
	if (getrandom(bytes, sizeof(bytes), 0) != (ssize_t)sizeof(bytes)) {
		ncfg_error_set(err, err_size, "no randomness for %s's login secret: %s", device,
		    strerror(errno));
		return 0;
	}
	for (at = 0; at < sizeof(bytes); at++) {
		out[2u * at] = hex[bytes[at] >> 4];
		out[2u * at + 1u] = hex[bytes[at] & 15u];
	}
	out[2u * sizeof(bytes)] = '\0';
	explicit_bzero(bytes, sizeof(bytes));
	if (!ncfg_backend_make_dir(dir, 0755, err, err_size) ||
	    !ncfg_backend_write_file(path, out, strlen(out), 0600, err, err_size)) {
		explicit_bzero(out, NCFG_LOGIN_SECRET_SIZE);
		return 0;
	}
	return 1;
}

/* A path FreeRADIUS's configuration quotes and `exec` splits on spaces:
 * neither may be in it. */
static int plain_path(const char *path)
{
	return path && *path == '/' && !strpbrk(path, " \t\n\"'\\$`{}#");
}

/* What FreeRADIUS grows by for each login under way, measured in a vm: 340 kB,
 * most of it the TLS it holds ready. */
#define LOGIN_SESSION_BYTES (384u * 1024u)
#define LOGIN_SESSIONS_LEAST 64u
#define LOGIN_SESSIONS_MOST 1024u

unsigned ncfg_login_sessions(unsigned long long memory)
{
	const unsigned long long fit = memory / 16u / LOGIN_SESSION_BYTES;

	return fit < LOGIN_SESSIONS_LEAST ? LOGIN_SESSIONS_LEAST
	    : fit > LOGIN_SESSIONS_MOST ? LOGIN_SESSIONS_MOST : (unsigned)fit;
}

static unsigned long long host_memory(void)
{
	const long pages = sysconf(_SC_PHYS_PAGES);
	const long size = sysconf(_SC_PAGESIZE);

	return pages > 0 && size > 0 ? (unsigned long long)pages * (unsigned long long)size : 0u;
}

char *ncfg_login_config_text(const ncfg_access_point_t *point, const char *run,
    const char *dir, const char *secret, const char *client, unsigned sessions, char *err,
    size_t err_size)
{
	ncfg_buf_t text;
	ncfg_buf_t by_certificate;
	ncfg_buf_t certified;
	int        failed;

	if (!point || !point->device || !secret || !is_hex_secret(secret, strlen(secret))) {
		ncfg_error_set(err, err_size, "a login access point needs a radio and a secret");
		return NULL;
	}
	if (!plain_path(run) || !plain_path(dir) || !plain_path(client)) {
		ncfg_error_set(err, err_size,
		    "FreeRADIUS's configuration cannot name `%s`: a path with a space, a quote or "
		    "a `$` in it would be split or expanded",
		    !plain_path(run) ? run : !plain_path(dir) ? dir : client);
		return NULL;
	}
	ncfg_buf_init(&by_certificate, 8u * 1024u);
	ncfg_buf_init(&certified, 8u * 1024u);
	/* A device's own certificate, where the document names who signs them
	 * (10.956). A TLS setup apart from TTLS's, which asks a station for none.
	 * FreeRADIUS checks the signature and the dates; `verify` then asks
	 * whose it is, in the handshake, and `certified` says the answer at its
	 * end -- `c/src/cli/login.c` has why there are two. */
	if (point->security.radius.client_ca) {
		ncfg_buf_addf(&by_certificate,
		    "\t\ttls-config tls-devices {\n"
		    "\t\t\tprivate_key_file = %s/server.pem\n"
		    "\t\t\tcertificate_file = %s/server.pem\n"
		    "\t\t\tca_file = %s/devices.pem\n"
		    "\t\t\tauto_chain = no\n"
		    "\t\t\tcipher_list = \"DEFAULT\"\n"
		    "\t\t\tverify {\n"
		    "\t\t\t\ttmpdir = %s/handshake\n"
		    "\t\t\t\tclient = \"/usr/bin/env NCFG_RUN_DIR=%s %s login radius certificate "
		    "%%{TLS-Client-Cert-Filename}\"\n"
		    "\t\t\t}\n"
		    "\t\t}\n"
		    "\t\ttls {\n"
		    "\t\t\ttls = tls-devices\n"
		    "\t\t\tvirtual_server = \"certified\"\n"
		    "\t\t}\n",
		    dir, dir, dir, dir, run, client);
		ncfg_buf_addf(&certified,
		    "\texec ncfg_certified {\n"
		    "\t\twait = yes\n"
		    "\t\tprogram = \"/usr/bin/env NCFG_RUN_DIR=%s %s login radius certified "
		    "%s %%{Calling-Station-Id}\"\n"
		    "\t\tinput_pairs = request\n"
		    "\t\toutput_pairs = reply\n"
		    "\t\tshell_escape = yes\n"
		    "\t}\n",
		    run, client, dir);
	}
	ncfg_buf_init(&text, 64u * 1024u);
	ncfg_buf_addf(&text,
	    "# Written by netcfgd for access point `%s` on %s (project.md 10.954).\n"
	    "# Rewritten at every start; an edit here is lost.\n"
	    "prefix = /usr\n"
	    "exec_prefix = /usr\n"
	    "sysconfdir = /etc\n"
	    "localstatedir = /var\n"
	    "sbindir = /usr/sbin\n"
	    "raddbdir = %s\n"
	    "confdir = %s\n"
	    "logdir = %s\n"
	    "run_dir = %s\n"
	    "db_dir = %s\n"
	    "libdir = /usr/lib/freeradius\n"
	    /* Beside hostapd's rather than inside: `leftovers.c` reads the pid
	     * files one directory down, and would report this one's process as a
	     * stray at every restart of the service. */
	    "pidfile = %s.pid\n"
	    "name = freeradius\n"
	    "max_request_time = 30\n"
	    "cleanup_delay = 5\n"
	    "max_requests = %u\n"
	    "hostname_lookups = no\n"
	    "log {\n\tdestination = files\n\tfile = %s/radius.log\n\tauth = yes\n}\n"
	    "security {\n\tallow_core_dumps = no\n\tmax_attributes = 200\n"
	    "\treject_delay = 0\n\tstatus_server = no\n}\n"
	    "thread pool {\n\tstart_servers = 2\n\tmax_servers = 32\n\tmin_spare_servers = 1\n"
	    "\tmax_spare_servers = 3\n\tmax_requests_per_server = 0\n}\n"
	    "client hostapd {\n\tipaddr = 127.0.0.1\n\tsecret = %s\n}\n",
	    point->id ? point->id : "", point->device, dir, dir, dir, dir, dir, dir,
	    /* A login is some ten requests, each kept for `cleanup_delay`. */
	    4u * sessions, dir, secret);
	ncfg_buf_addf(&text,
	    "modules {\n"
	    "\teap {\n"
	    "\t\tdefault_eap_type = peap\n"
	    /* Since the station's last answer, not since it began: a login left
	     * there holds its place no longer than this. */
	    "\t\ttimer_expire = 15\n"
	    "\t\tignore_unknown_eap_types = no\n"
	    "\t\tmax_sessions = %u\n"
	    "\t\ttls-config tls-common {\n"
	    "\t\t\tprivate_key_file = %s/server.pem\n"
	    "\t\t\tcertificate_file = %s/server.pem\n"
	    "\t\t\tcipher_list = \"DEFAULT\"\n"
	    "\t\t}\n"
	    /* The EAP inside, where there is one: md5 unless said, which fuzznet
	     * has no answer for. */
	    "\t\tttls {\n"
	    "\t\t\ttls = tls-common\n"
	    "\t\t\tdefault_eap_type = mschapv2\n"
	    "\t\t\tvirtual_server = \"inner-tunnel\"\n"
	    "\t\t}\n"
	    "\t\tpeap {\n"
	    "\t\t\ttls = tls-common\n"
	    "\t\t\tdefault_eap_type = mschapv2\n"
	    "\t\t\tvirtual_server = \"inner-tunnel\"\n"
	    "\t\t}\n"
	    "%s"
	    "\t}\n"
	    /* Inside the tunnel, and only what belongs there: not the outer one's
	     * types, or a station could open a tunnel in a tunnel. */
	    "\teap inner-eap {\n"
	    "\t\tdefault_eap_type = mschapv2\n"
	    "\t\ttimer_expire = 15\n"
	    "\t\tmax_sessions = %u\n"
	    "\t\tmschapv2 {\n"
	    "\t\t}\n"
	    "\t}\n"
	    /* MSCHAPv2's answer is checked by fuzznet, which alone has what it
	     * takes; this is told 16 bytes to prove it by (10.962). */
	    "\tmschap {\n"
	    "\t\twith_ntdomain_hack = yes\n"
	    "\t\tntlm_auth = \"/usr/bin/env NCFG_RUN_DIR=%s %s login radius challenge %s "
	    "%%{outer.request:Calling-Station-Id} user=%%{%%{mschap:User-Name}:-%%{User-Name}} "
	    "%%{%%{mschap:Challenge}:-00} %%{%%{mschap:NT-Response}:-00}\"\n"
	    "\t}\n"
	    "\texec ncfg_challenged {\n"
	    "\t\twait = yes\n"
	    "\t\tprogram = \"/usr/bin/env NCFG_RUN_DIR=%s %s login radius challenged %s "
	    "%%{outer.request:Calling-Station-Id}\"\n"
	    "\t\tinput_pairs = request\n"
	    "\t\toutput_pairs = reply\n"
	    "\t\tshell_escape = yes\n"
	    "\t}\n"
	    /* The inner name and password, in the environment of a program with
	     * no shell between: `shell_escape` quotes them, and `ncfg login
	     * radius` takes the quotes off. */
	    "\texec ncfg_login {\n"
	    "\t\twait = yes\n"
	    "\t\tprogram = \"/usr/bin/env NCFG_RUN_DIR=%s %s login radius password %s "
	    "%%{outer.request:Calling-Station-Id}\"\n"
	    "\t\tinput_pairs = request\n"
	    "\t\toutput_pairs = reply\n"
	    "\t\tshell_escape = yes\n"
	    "\t}\n"
	    "%s"
	    "}\n",
	    sessions, dir, dir, by_certificate.data ? by_certificate.data : "",
	    sessions, run, client, dir, run, client, dir, run, client, dir,
	    certified.data ? certified.data : "");
	/* Listening on loopback alone: RADIUS's MD5 never leaves this host. The
	 * inner name goes back out as the User-Name hostapd reports per station
	 * (10.948), and the VLAN with it (10.950). */
	ncfg_buf_addf(&text,
	    "server default {\n"
	    "\tlisten {\n\t\ttype = auth\n\t\tipaddr = 127.0.0.1\n\t\tport = %u\n\t}\n"
	    "\tauthorize {\n\t\teap {\n\t\t\tok = return\n\t\t}\n\t}\n"
	    "\tauthenticate {\n\t\teap\n\t}\n"
	    "\tpost-auth {\n"
	    "\t\tupdate reply {\n"
	    "\t\t\t&User-Name := &session-state:User-Name\n"
	    "\t\t\t&Tunnel-Type += &session-state:Tunnel-Type[*]\n"
	    "\t\t\t&Tunnel-Medium-Type += &session-state:Tunnel-Medium-Type[*]\n"
	    "\t\t\t&Tunnel-Private-Group-Id += &session-state:Tunnel-Private-Group-Id[*]\n"
	    "\t\t}\n"
	    "\t}\n"
	    "}\n"
	    /* A password as it is, or proved: by MSCHAPv2 in an EAP of its own,
	     * as PEAP has it, or bare, as TTLS may. */
	    "server inner-tunnel {\n"
	    "\tauthorize {\n"
	    "\t\tif (&EAP-Message) {\n"
	    "\t\t\tinner-eap {\n\t\t\t\tok = return\n\t\t\t}\n"
	    "\t\t}\n"
	    "\t\telsif (&MS-CHAP-Challenge) {\n"
	    "\t\t\tmschap\n"
	    "\t\t}\n"
	    "\t\telse {\n"
	    "\t\t\tncfg_login\n"
	    "\t\t\tif (ok || updated) {\n"
	    "\t\t\t\tupdate control {\n\t\t\t\t\t&Auth-Type := Accept\n\t\t\t\t}\n"
	    "\t\t\t}\n"
	    "\t\t}\n"
	    "\t}\n"
	    "\tauthenticate {\n"
	    "\t\tAuth-Type MS-CHAP {\n\t\t\tmschap\n\t\t}\n"
	    "\t\tinner-eap\n"
	    "\t}\n"
	    "\tpost-auth {\n"
	    "\t\tif (&control:Auth-Type != Accept) {\n"
	    "\t\t\tncfg_challenged\n"
	    "\t\t}\n"
	    "\t\telse {\n"
	    "\t\t\tupdate reply {\n\t\t\t\t&User-Name := &request:User-Name\n\t\t\t}\n"
	    "\t\t}\n"
	    "\t\tupdate outer.session-state {\n"
	    "\t\t\t&User-Name := &reply:User-Name\n"
	    "\t\t\t&Tunnel-Type += &reply:Tunnel-Type[*]\n"
	    "\t\t\t&Tunnel-Medium-Type += &reply:Tunnel-Medium-Type[*]\n"
	    "\t\t\t&Tunnel-Private-Group-Id += &reply:Tunnel-Private-Group-Id[*]\n"
	    "\t\t}\n"
	    "\t}\n"
	    "}\n",
	    ncfg_login_port(point->device));
	if (point->security.radius.client_ca) {
		ncfg_buf_add_text(&text,
		    "server certified {\n"
		    "\tauthorize {\n"
		    "\t\tncfg_certified\n"
		    "\t\tif (ok || updated) {\n"
		    "\t\t\tupdate control {\n\t\t\t\t&Auth-Type := Accept\n\t\t\t}\n"
		    "\t\t}\n"
		    "\t}\n"
		    "\tauthenticate {\n\t}\n"
		    "\tpost-auth {\n"
		    "\t\tupdate outer.session-state {\n"
		    "\t\t\t&User-Name := &reply:User-Name\n"
		    "\t\t\t&Tunnel-Type += &reply:Tunnel-Type[*]\n"
		    "\t\t\t&Tunnel-Medium-Type += &reply:Tunnel-Medium-Type[*]\n"
		    "\t\t\t&Tunnel-Private-Group-Id += &reply:Tunnel-Private-Group-Id[*]\n"
		    "\t\t}\n"
		    "\t}\n"
		    "}\n");
	}
	failed = ncfg_buf_failed(&text) || ncfg_buf_failed(&by_certificate) ||
	    ncfg_buf_failed(&certified);
	ncfg_buf_free(&by_certificate);
	ncfg_buf_free(&certified);
	if (failed) {
		ncfg_buf_free(&text);
		ncfg_error_set(err, err_size, "out of memory writing FreeRADIUS's configuration");
		return NULL;
	}
	return ncfg_buf_take(&text, NULL);
}

pid_t ncfg_login_running_pid(const char *run, const char *device)
{
	char dir[LOGIN_PATH_MAX];
	char pid_file[LOGIN_PATH_MAX];
	pid_t pid;

	if (!ncfg_login_dir(run, device, dir, sizeof(dir)) ||
	    !ncfg_backend_path(pid_file, sizeof(pid_file), run, "hostapd", device, ".login.pid",
	        NULL, 0)) {
		return 0;
	}
	/* The directory is in its command line (`-d`), and names the radio. */
	pid = ncfg_process_pid_of(pid_file, dir);
	if (pid > 0) {
		return pid;
	}
	/* And by that alone where the pid file is gone, which `systemctl stop`
	 * does to it while leaving FreeRADIUS up: one nobody could find would
	 * hold its port against the next (10.955). A container's is in `/proc`
	 * too, and is not ours. */
	pid = ncfg_process_pid_by_marker(dir);
	return pid > 0 && ncfg_process_shares_network_namespace(pid) ? pid : 0;
}

int ncfg_login_restartable(const char *run, const char *device)
{
	char   path[LOGIN_PATH_MAX];
	char  *kept;
	size_t length = 0;
	int    whole;

	if (!secret_path(run, device, path, sizeof(path))) {
		return 0;
	}
	kept = ncfg_backend_read_file(path, &length, 256u);
	whole = kept && is_hex_secret(kept, length);
	if (kept) {
		explicit_bzero(kept, length);
		free(kept);
	}
	return whole;
}

int ncfg_login_stop(const char *run, const char *device, char *err, size_t err_size)
{
	char  dir[LOGIN_PATH_MAX];
	pid_t pid = ncfg_login_running_pid(run, device);
	int   waited = 0;

	if (pid <= 0) {
		return 1;
	}
	if (!ncfg_login_dir(run, device, dir, sizeof(dir))) {
		return 1;
	}
	(void)kill(pid, SIGTERM);
	while (ncfg_process_still(pid, dir)) {
		struct timespec step;

		if (waited >= LOGIN_STOP_PATIENCE_MS) {
			(void)kill(pid, SIGKILL);
			step.tv_sec = 0;
			step.tv_nsec = 100L * 1000000L;
			(void)nanosleep(&step, NULL);
			if (ncfg_process_still(pid, dir)) {
				ncfg_error_set(err, err_size,
				    "FreeRADIUS for %s (pid %d) is still running after TERM and KILL",
				    device, (int)pid);
				return 0;
			}
			break;
		}
		step.tv_sec = 0;
		step.tv_nsec = (long)LOGIN_STOP_STEP_MS * 1000000L;
		(void)nanosleep(&step, NULL);
		waited += LOGIN_STOP_STEP_MS;
	}
	return 1;
}

/* The `ncfg` beside this program, which the multicall binary is when named
 * so; else whichever the PATH finds. */
static char *client_program(void)
{
	char   self[PATH_MAX];
	char   beside[PATH_MAX + 8];
	ssize_t length = readlink("/proc/self/exe", self, sizeof(self) - 1u);
	char  *slash;

	if (length > 0) {
		self[length] = '\0';
		slash = strrchr(self, '/');
		if (slash) {
			*slash = '\0';
			(void)snprintf(beside, sizeof(beside), "%s/ncfg", self);
			if (access(beside, X_OK) == 0) {
				return strdup(beside);
			}
		}
	}
	return ncfg_backend_find_program("ncfg");
}

static const char *const LOGIN_MARKERS[] = { "error", "failed", "unable", "invalid" };

int ncfg_login_start(const char *run, const ncfg_access_point_t *point,
    const ncfg_secret_resolver_t *resolver, const char *program, const char *client, char *err,
    size_t err_size)
{
	char           dir[LOGIN_PATH_MAX];
	char           path[LOGIN_PATH_MAX];
	char           log[LOGIN_PATH_MAX];
	char           secret[NCFG_LOGIN_SECRET_SIZE];
	char           said[NCFG_ERROR_MAX];
	char          *found_program = NULL;
	char          *found_client = NULL;
	char          *text;
	ncfg_secret_t *certificate;
	const char    *argv[5];
	int            exited_ok = 0;
	int            status = 0;
	int            ok;

	if (!point || !point->device || point->security.kind != NCFG_SECURITY_LOGIN) {
		ncfg_error_set(err, err_size, "FreeRADIUS was started for no login access point");
		return 0;
	}
	if (!ncfg_login_dir(run, point->device, dir, sizeof(dir)) ||
	    !ncfg_backend_join(log, sizeof(log), dir, "start.log", err, err_size)) {
		ncfg_error_set(err, err_size, "FreeRADIUS's directory for %s is too long",
		    point->device);
		return 0;
	}
	if (!program) {
		found_program = ncfg_backend_find_program("freeradius");
		if (!found_program) {
			found_program = ncfg_backend_find_program("radiusd");
		}
		if (!found_program) {
			ncfg_error_set(err, err_size,
			    "no FreeRADIUS found for %s; an access point taking logins needs the "
			    "freeradius package, which ends each station's TLS (project.md 10.954)",
			    point->device);
			return 0;
		}
		program = found_program;
	}
	if (!client) {
		found_client = client_program();
		if (!found_client) {
			free(found_program);
			ncfg_error_set(err, err_size, "no `ncfg` found for FreeRADIUS to ask");
			return 0;
		}
		client = found_client;
	}
	said[0] = '\0';
	certificate = ncfg_secret_resolve(resolver, &point->security.radius.certificate, NULL, said,
	    sizeof(said));
	if (!certificate) {
		free(found_program);
		free(found_client);
		ncfg_error_set(err, err_size, "`%s`: %s", point->id ? point->id : "", said);
		return 0;
	}
	ok = ncfg_login_stop(run, point->device, err, err_size) &&
	    ncfg_login_secret(run, point->device, secret, err, err_size) &&
	    ncfg_backend_make_dir(dir, 0700, err, err_size) &&
	    ncfg_backend_join(path, sizeof(path), dir, "server.pem", err, err_size) &&
	    ncfg_backend_write_file(path, ncfg_secret_expose(certificate),
	        ncfg_secret_length(certificate), 0600, err, err_size);
	/* Where a verdict waits for the end of its login. */
	ok = ok && ncfg_backend_join(path, sizeof(path), dir, "handshake", err, err_size) &&
	    ncfg_backend_make_dir(path, 0700, err, err_size);
	ncfg_secret_free(certificate);
	/* None named is none kept: the file is what says which it was. */
	if (ok && !point->security.radius.client_ca &&
	    ncfg_backend_join(path, sizeof(path), dir, "devices.pem", NULL, 0)) {
		(void)unlink(path);
	}
	if (ok && point->security.radius.client_ca) {
		said[0] = '\0';
		certificate = ncfg_secret_resolve(resolver, point->security.radius.client_ca, NULL, said,
		    sizeof(said));
		if (!certificate) {
			ok = 0;
			ncfg_error_set(err, err_size, "`%s`: %s", point->id ? point->id : "", said);
		} else {
			ok = ncfg_backend_join(path, sizeof(path), dir, "devices.pem", err, err_size) &&
			    ncfg_backend_write_file(path, ncfg_secret_expose(certificate),
			        ncfg_secret_length(certificate), 0600, err, err_size);
			ncfg_secret_free(certificate);
		}
	}
	text = ok ? ncfg_login_config_text(point, run, dir, secret, client,
	    ncfg_login_sessions(host_memory()), err, err_size) : NULL;
	explicit_bzero(secret, sizeof(secret));
	free(found_client);
	ok = text && ncfg_backend_join(path, sizeof(path), dir, "radiusd.conf", err, err_size) &&
	    ncfg_backend_write_file(path, text, strlen(text), 0600, err, err_size);
	if (text) {
		explicit_bzero(text, strlen(text));
		free(text);
	}
	if (!ok) {
		free(found_program);
		return 0;
	}
	/* FreeRADIUS forks once it has read everything and bound its port, and
	 * the parent exits with whether that worked: a bad certificate or a
	 * port taken is an exit status here, not a silent child. */
	argv[0] = program;
	argv[1] = "-d";
	argv[2] = dir;
	argv[3] = NULL;
	ok = ncfg_backend_run(program, argv, log, &exited_ok, &status, err, err_size);
	free(found_program);
	if (!ok) {
		return 0;
	}
	if (!exited_ok) {
		if (ncfg_backend_complaints(log, LOGIN_MARKERS,
		        sizeof(LOGIN_MARKERS) / sizeof(LOGIN_MARKERS[0]), NULL, 0, 2u, said,
		        sizeof(said))) {
			ncfg_error_set(err, err_size, "FreeRADIUS would not start for %s: %s. Its "
			    "output is in %s", point->device, said, log);
		} else {
			ncfg_error_set(err, err_size, "FreeRADIUS would not start for %s: it exited "
			    "with status %d. Its output is in %s", point->device, status, log);
		}
		return 0;
	}
	return 1;
}
