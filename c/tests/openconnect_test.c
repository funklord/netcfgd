/*
 * openconnect_test.c -- a workplace's VPN as a backend (10.1215): what openconnect is
 * started from, what its script reports, how each ending is read, and the process that
 * holds it, against an openconnect of this test's own.
 *
 * WHAT IT CANNOT SHOW
 *   That the real openconnect reads that file, or says those sentences: the sentences below
 *   were taken from 9.12 against an ocserv, and `tests/live/openconnect.sh` runs the two.
 *
 * HOW IT STOPS: every wait is a count of 20 ms looks, and the holder is stopped at the end
 * of each case; the stand-in sleeps for a minute at most and goes with its holder.
 */
#include "ncfg/base.h"
#include "ncfg/openconnect.h"
#include "testdir.h"

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-76s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static char text[16384];

static const char *reading(const char *path)
{
	FILE  *in = fopen(path, "r");
	size_t got = in ? fread(text, 1, sizeof(text) - 1u, in) : 0u;

	if (in) {
		(void)fclose(in);
	}
	text[got] = '\0';
	return text;
}

static void writing(const char *path, const char *what, mode_t mode)
{
	FILE *out = fopen(path, "w");

	if (out) {
		(void)fputs(what, out);
		(void)fclose(out);
		(void)chmod(path, mode);
	}
}

/* ---- what it is started from ---------------------------------------------- */

static void the_configuration(const char *run)
{
	ncfg_secret_ref_t         reference = { 0, NULL };
	ncfg_openconnect_config_t vpn;
	char                      err[NCFG_ERROR_MAX] = "";
	char                     *made;
	char                      wanted[1024];

	memset(&vpn, 0, sizeof(vpn));
	vpn.server = (char[]){ "vpn.example.com/staff" };
	vpn.protocol = (char[]){ "gp" };
	vpn.username = (char[]){ "alice" };
	vpn.password = &reference;
	vpn.group = (char[]){ "All Staff" };
	made = ncfg_openconnect_config_text(run, "vpn0", &vpn, err, sizeof(err));
	(void)snprintf(wanted, sizeof(wanted), "non-inter\npasswd-on-stdin\nprotocol=gp\ninterface=vpn0\n"
	    "script=%s/openconnect/vpn0.report\nuser=alice\nauthgroup=All Staff\nserver=vpn.example.com/staff\n", run);
	check(made && strchr(made, '\n') && strcmp(strchr(made, '\n') + 1, wanted) == 0,
	    "openconnect is started from the block, and nothing that is not in it");
	free(made);

	vpn.group = (char[]){ "staff\nscript=/tmp/x" };
	check(!ncfg_openconnect_config_text(run, "vpn0", &vpn, err, sizeof(err)) && strstr(err, "control character"),
	    "a line break in a value is refused, since it would be an option of its own");
	vpn.group = NULL;
	vpn.server = (char[]){ "vpn.example.com\nscript=/tmp/x" };
	check(!ncfg_openconnect_config_text(run, "vpn0", &vpn, err, sizeof(err)), "  in the server's name too");
}

/* ---- a person's sign-in --------------------------------------------------------- */

static void a_session(const char *run)
{
	static const struct {
		const char *server;
		const char *given;
		int         taken;
	} servers[] = {
		{ "vpn.example.com", "https://vpn.example.com:443/", 1 },
		{ "https://vpn.example.com/staff", "https://VPN.example.com/", 1 },
		{ "vpn.example.com", "https://vpn-eu1.example.com/", 1 },
		{ "192.0.2.1:4443", "https://192.0.2.1:4443/", 1 },
		{ "vpn.example.com", "https://vpn.example.org/", 0 },
		{ "example.com", "https://other.com/", 0 },
		{ "acme.co.uk", "https://other.co.uk/", 0 },
		{ "vpn.acme.co.uk", "https://vpn2.acme.co.uk/", 1 },
		{ "vpn.co.se", "https://vpn2.co.se/", 0 },
		{ "vpn.kth.se", "https://vpn2.kth.se/", 1 },
		{ "vpn.example.com", "https://vpn.example.com@192.0.2.9/", 0 },
		{ "vpn.example.com", "https://vpn.example.com.evil.net/", 0 },
		{ "10.1.2.3", "https://11.1.2.3/", 0 },
		{ "vpn.example.com", "http://vpn.example.com/", 0 },
	};
	ncfg_openconnect_config_t vpn;
	char                      err[NCFG_ERROR_MAX] = "";
	char                      path[600];
	char                     *made;
	struct stat               about;
	size_t                    at;
	size_t                    wrong = 0;

	memset(&vpn, 0, sizeof(vpn));
	for (at = 0; at < sizeof(servers) / sizeof(servers[0]); at++) {
		vpn.server = (char *)(uintptr_t)servers[at].server;
		if (ncfg_openconnect_session_put(run, "vpn0", &vpn, servers[at].given, "webvpn=1", err,
		        sizeof(err)) != servers[at].taken) {
			printf("       %s for %s: %s\n", servers[at].given, servers[at].server, err);
			wrong++;
		}
	}
	check(wrong == 0, "a sign-in is taken for the VPN's own server or one beside it, and no other");
	vpn.server = (char[]){ "vpn.example.com" };
	check(!ncfg_openconnect_session_put(run, "vpn0", &vpn, "https://vpn.example.com/", "a\nb", err, sizeof(err)),
	    "  and no cookie of two lines");
	made = ncfg_openconnect_config_text(run, "vpn0", &vpn, err, sizeof(err));
	(void)snprintf(path, sizeof(path), "%s/openconnect/vpn0.session", run);
	check(made && strstr(made, "\ncookie-on-stdin\n") && strstr(made, "server=https://vpn2.kth.se/\n") &&
	        !strstr(made, "webvpn"), "openconnect goes on from it, at the server it was given at");
	check(stat(path, &about) == 0 && (about.st_mode & 0777) == 0600, "  its cookie in a file for root alone");
	free(made);
	check(ncfg_openconnect_stop(run, "vpn0", NULL, err, sizeof(err)) && access(path, F_OK) != 0,
	    "  and gone when the VPN is turned off");
}

/* ---- how an ending is read -------------------------------------------------- */

static void the_endings(void)
{
	static const struct {
		const char *log;
		int         was_up;
		int         again;
		const char *says;
		const char *what;
	} endings[] = {
		{ "POST https://192.0.2.1/\nPlease enter your password.\nLogin failed.\nUser input required in "
		  "non-interactive mode\nFailed to complete authentication\n", 0, 0, "Login failed.",
		    "a password turned down is not offered again" },
		{ "Please enter your OTP password.\nPassword:\nUser input required in non-interactive mode\n"
		  "Failed to complete authentication\n", 0, 0, "one-time code",
		    "nor is one where the server asks for more" },
		{ "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Cookie is not acceptable\nCreating SSL "
		  "connection failed\nCookie was rejected by server; exiting.\n", 0, 0, "the sign-in is over",
		    "nor is a person's sign-in that is over" },
		{ "POST https://192.0.2.1:4443/\nFailed to connect to 192.0.2.1:4443: Network is unreachable\n"
		  "Failed to connect to host 192.0.2.1\nFailed to open HTTPS connection to 192.0.2.1\n"
		  "Failed to complete authentication\n", 0, 1, "could not be reached",
		    "a server that could not be reached is tried again" },
		{ "getaddrinfo failed for host 'vpn.example.com': Temporary failure in name resolution\n"
		  "Failed to open HTTPS connection to vpn.example.com\nFailed to complete authentication\n", 0, 1,
		    "could not be reached", "  and one whose name had no answer" },
		{ "Server certificate verify failed: signer not found\n\nCertificate from VPN server \"192.0.2.1\" "
		  "failed verification.\nReason: signer not found\nTo trust this server in future, perhaps add this "
		  "to your command line:\n    --servercert pin-sha256:hGuV=\nSSL connection failure: Error in the "
		  "certificate verification.\n", 0, 1, "`server_pin` is pin-sha256:hGuV=",
		    "a certificate not trusted got no password: again, and how to trust it" },
		{ "Got CONNECT response: HTTP/1.1 200 CONNECTED\nReconnect failed\n", 1, 1, "connection was lost",
		    "a VPN that was up is signed in to again" },
		{ "Login failed.\n", 1, 1, "connection was lost", "  whatever else was said in it" },
		{ "Something nobody has read before\n", 0, 0, "without saying why",
		    "what is not recognised waits for somebody" },
		{ "Login failed.\x1b[2J \xff\n", 0, 0, "Login failed.?[2J ?", "a server's words are made plain text" },
		{ "", 0, 0, "without saying why", "  and so does silence" }
	};
	size_t at;

	for (at = 0; at < sizeof(endings) / sizeof(endings[0]); at++) {
		char said[NCFG_OPENCONNECT_SAID_MAX] = "";
		int  again = ncfg_openconnect_ending(endings[at].log, endings[at].was_up, said, sizeof(said));

		if (!check(again == endings[at].again && strstr(said, endings[at].says), endings[at].what)) {
			printf("       again %d, said: %s\n", again, said);
		}
	}
}

/* ---- the script --------------------------------------------------------------- */

static void the_script(const char *dir)
{
	char  report[512];
	char  state[512];
	char  path[512];
	char  command[4096];
	char *made;

	(void)snprintf(report, sizeof(report), "%s/reported/vpn0", dir);
	(void)snprintf(state, sizeof(state), "%s/state", dir);
	(void)snprintf(path, sizeof(path), "%s/script", dir);
	made = ncfg_openconnect_report_script("ncfg-none0", report, state, NULL, 0);
	writing(path, made ? made : "", 0755);
	free(made);

	(void)snprintf(command, sizeof(command),
	    "reason=connect INTERNAL_IP4_ADDRESS=10.55.0.50 INTERNAL_IP4_DNS='10.55.0.1 10.55.0.2' "
	    "INTERNAL_IP6_ADDRESS=fd55::1 INTERNAL_IP6_NETMASK=fd55::1/128 VPNGATEWAY=192.0.2.1 "
	    "CISCO_DEF_DOMAIN=corp.example,lab.example CISCO_SPLIT_INC=2 CISCO_SPLIT_INC_0_ADDR=10.99.0.0 "
	    "CISCO_SPLIT_INC_0_MASKLEN=16 CISCO_SPLIT_INC_1_ADDR=172.16.0.0 CISCO_SPLIT_INC_1_MASKLEN=12 "
	    "CISCO_IPV6_SPLIT_INC=1 CISCO_IPV6_SPLIT_INC_0_ADDR=fd99:: CISCO_IPV6_SPLIT_INC_0_MASKLEN=48 %s", path);
	check(system(command) == 0 && strcmp(reading(state), "up\n") == 0, "the script says the VPN is up");
	if (!check(strcmp(reading(report), "# ncfg-none0, written by netcfgd from openconnect\n"
	        "address=10.55.0.50/32\naddress=fd55::1/128\npeer=192.0.2.1\nroute=10.99.0.0/16\n"
	        "route=172.16.0.0/12\nroute=fd99::/48\ndns=10.55.0.1\nroute=10.55.0.1/32\ndns=10.55.0.2\n"
	        "route=10.55.0.2/32\nsearch=corp.example\nsearch=lab.example\n") == 0,
	        "  and reports the networks the server names, and its name servers by it")) {
		printf("%s", text);
	}
	(void)snprintf(command, sizeof(command), "reason=reconnect INTERNAL_IP4_ADDRESS=10.55.0.50 "
	    "INTERNAL_IP6_ADDRESS=fd55::1 VPNGATEWAY=192.0.2.1 INTERNAL_IP4_DNS=10.55.0.1 %s", path);
	if (!check(system(command) == 0 && strcmp(reading(report),
	        "# ncfg-none0, written by netcfgd from openconnect\naddress=10.55.0.50/32\naddress=fd55::1/128\n"
	        "peer=192.0.2.1\nroute=default\nroute=::/1\nroute=8000::/1\ndns=10.55.0.1\n") == 0,
	        "a server that names none takes everything")) {
		printf("%s", text);
	}
	/* A server's value is a value: a command in it stays text. */
	(void)snprintf(command, sizeof(command), "reason=connect INTERNAL_IP4_ADDRESS='$(touch %s/ran)' "
	    "CISCO_SPLIT_INC='1;touch %s/ran' CISCO_DEF_DOMAIN='`touch %s/ran` *' %s", dir, dir, dir, path);
	check(system(command) == 0, "a server that answers with commands");
	(void)snprintf(command, sizeof(command), "%s/ran", dir);
	check(access(command, F_OK) != 0, "  has none of them run");
	(void)snprintf(command, sizeof(command), "reason=attempt-reconnect %s", path);
	check(system(command) == 0 && reading(report)[0] != '\0', "trying to reconnect changes nothing");
	(void)snprintf(command, sizeof(command), "reason=disconnect %s", path);
	check(system(command) == 0 && reading(report)[0] == '\0', "leaving empties the report");
}

/* ---- the holder ------------------------------------------------------------------ */

/* Whether IFACE's state begins with WORD, within about five seconds. */
static int says(const char *run, const char *word)
{
	struct timespec step = { 0, 20000000L };
	char            said[NCFG_OPENCONNECT_SAID_MAX + 64];
	int             looks;

	for (looks = 0; looks < 250; looks++) {
		if (ncfg_openconnect_state(run, "vpn0", said, sizeof(said)) && strncmp(said, word, strlen(word)) == 0) {
			return 1;
		}
		(void)nanosleep(&step, NULL);
	}
	printf("       it says: %s\n", ncfg_openconnect_state(run, "vpn0", said, sizeof(said)) ? said : "nothing");
	return 0;
}

static size_t lines_of(const char *path)
{
	const char *walk = reading(path);
	size_t      count = 0;

	for (; *walk; walk++) {
		count += *walk == '\n';
	}
	return count;
}

static void the_holder(const char *dir)
{
	ncfg_secret_ref_t         reference = { 0, NULL };
	ncfg_openconnect_config_t vpn;
	char                      run[300];
	char                      program[400];
	char                      fake[1200];
	char                      report[400];
	char                      tries[400];
	char                      path[500];
	char                      self[600];
	char                      err[NCFG_ERROR_MAX] = "";
	struct timespec           moment = { 1, 0 };
	struct stat               about;
	pid_t                     pid;

	(void)snprintf(run, sizeof(run), "%s/run", dir);
	(void)snprintf(program, sizeof(program), "%s/openconnect", dir);
	(void)snprintf(report, sizeof(report), "%s/run/reported/vpn0", dir);
	(void)snprintf(tries, sizeof(tries), "%s/tries", dir);
	if (!realpath("netcfgd", self)) {
		check(0, "./netcfgd is there to start (run from c/)");
		return;
	}
	/* Reads the password, says what it was given, and is up where it is the right one. */
	(void)snprintf(fake, sizeof(fake), "#!/bin/sh\nread -r word\necho \"$* $word\" >> %s\n"
	    "[ \"$word\" = right ] || { echo 'Login failed.'; exit 1; }\n"
	    "export INTERNAL_IP4_ADDRESS=10.55.0.50\nscript=$(sed -n 's/^script=//p' \"${1#--config=}\")\n"
	    "trap 'reason=disconnect \"$script\"; exit 0' TERM\nreason=connect \"$script\"\n"
	    "sleep 60 & wait\n", tries);
	writing(program, fake, 0755);
	memset(&vpn, 0, sizeof(vpn));
	vpn.server = (char[]){ "vpn.example.com" };
	vpn.username = (char[]){ "alice" };
	vpn.password = &reference;

	check(!ncfg_openconnect_start(run, "vpn0", &vpn, "two\nlines", report, self, program, err, sizeof(err)),
	    "a password of two lines is refused");
	check(!ncfg_openconnect_start(run, "vpn0", &vpn, NULL, report, self, program, err, sizeof(err)),
	    "and so is a login whose password could not be had");

	if (!check(ncfg_openconnect_start(run, "vpn0", &vpn, "mistyped7", report, self, program, err, sizeof(err)),
	        "the holder starts")) {
		printf("       %s\n", err);
		return;
	}
	check(says(run, "ended refused: "), "a login turned down is said");
	(void)nanosleep(&moment, NULL);
	check(lines_of(tries) == 1u, "  and offered once");
	check(strstr(reading(tries), "mistyped7") && !strstr(text, "mistyped7 mistyped7") &&
	        strstr(text, "--config=") == text && strchr(text, ' ') && strcmp(strchr(text, ' '), " mistyped7\n") == 0,
	    "  the password by the pipe and not among its arguments");
	(void)snprintf(path, sizeof(path), "%s/openconnect/vpn0.auth", run);
	check(stat(path, &about) == 0 && (about.st_mode & 0777) == 0600, "  and in a file for root alone");
	check(ncfg_openconnect_running_pid(run, "vpn0") > 0, "  the holder waiting, so nothing starts it again");
	check(ncfg_openconnect_config_current(run, "vpn0", &vpn) == 1 &&
	        ncfg_openconnect_password_current(run, "vpn0", "mistyped7") == 1 &&
	        ncfg_openconnect_password_current(run, "vpn0", "right") == 0, "a new password is seen to be new");
	vpn.group = (char[]){ "staff" };
	check(ncfg_openconnect_config_current(run, "vpn0", &vpn) == 0, "and so is a new setting");
	check(ncfg_openconnect_stop(run, "vpn0", report, err, sizeof(err)) &&
	        ncfg_openconnect_running_pid(run, "vpn0") <= 0 && access(path, F_OK) != 0,
	    "stopped, it is gone and the password with it");

	/* A person's: nothing is tried before somebody has signed in, and then by the cookie. */
	(void)unlink(tries);
	vpn.username = NULL;
	vpn.password = NULL;
	check(ncfg_openconnect_start(run, "vpn0", &vpn, NULL, report, self, program, err, sizeof(err)) &&
	        says(run, "ended sign-in: nobody has signed in yet") && access(tries, F_OK) != 0,
	    "one that a person signs in to waits, and openconnect is not run");
	check(ncfg_openconnect_stop(run, "vpn0", report, err, sizeof(err)) &&
	        ncfg_openconnect_session_put(run, "vpn0", &vpn, "https://vpn.example.com/", "right", err, sizeof(err)) &&
	        ncfg_openconnect_start(run, "vpn0", &vpn, NULL, report, self, program, err, sizeof(err)) &&
	        says(run, "up"), "once somebody has, it is up by the cookie");
	check(ncfg_openconnect_config_current(run, "vpn0", &vpn) == 1, "  and is what the configuration asks for");
	check(ncfg_openconnect_stop(run, "vpn0", report, err, sizeof(err)), "  and is stopped as any other");
	vpn.username = (char[]){ "alice" };
	vpn.password = &reference;

	check(ncfg_openconnect_start(run, "vpn0", &vpn, "right", report, self, program, err, sizeof(err)) &&
	        says(run, "up"), "the right password is up");
	check(strstr(reading(report), "address=10.55.0.50/32") != NULL, "  with its report");
	pid = ncfg_openconnect_running_pid(run, "vpn0");
	check(ncfg_openconnect_start(run, "vpn0", &vpn, "right", report, self, program, err, sizeof(err)) &&
	        ncfg_openconnect_running_pid(run, "vpn0") == pid, "a second start is the first one");
	check(ncfg_openconnect_stop(run, "vpn0", report, err, sizeof(err)) && access(report, F_OK) != 0,
	    "and stopped, its report is gone");
	check(ncfg_openconnect_stop(run, "vpn0", report, err, sizeof(err)), "stopping what is stopped is no error");
}

int main(void)
{
	const char *dir = testdir_make("openconnect");
	char        run[300];

	(void)snprintf(run, sizeof(run), "%s/run", dir);
	the_configuration(run);
	testdir_mkdirp(run);
	a_session(run);
	the_endings();
	the_script(dir);
	the_holder(dir);
	testdir_remove(dir);
	printf("openconnect_test: %s\n", failures ? "FAILED" : "passed");
	return failures != 0;
}
