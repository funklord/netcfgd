/*
 * dhcp_server_test.c -- what dnsmasq is given for a DHCP server (decision
 * 0297), against text rather than against a network.
 *
 * WHAT IS CHECKED
 *   That the file serves the interface's network and nothing else: DHCP only
 *   (`port=0`), bound to its interface, authoritative, the range the model
 *   works out, the lease, and a DNS server only where one is named -- since
 *   measured, dnsmasq offers none otherwise. And that the summary the file
 *   carries is the one the planner computes, read back the same.
 */
#include "ncfg/dhcp_server.h"

#include "ncfg/base.h"
#include "testdir.h"

#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static int has_line(const char *text, const char *line)
{
	size_t      length = strlen(line);
	const char *at = text;

	while ((at = strstr(at, line)) != NULL) {
		if ((at == text || at[-1] == '\n') && (at[length] == '\n' || at[length] == '\0')) {
			return 1;
		}
		at += length;
	}
	return 0;
}

/*
 * A stand-in for a dnsmasq on its way out: the generated configuration in its
 * command line, which is what `ncfg_dhcp_server_running_pid` owns it by, its
 * pid where dnsmasq writes its own, and `on_term` as what it does on SIGTERM.
 */
static pid_t a_server_leaving(const char *run, const char *iface, const char *on_term)
{
	char  config[512];
	char  pid_file[512];
	char  ready[560];
	char  script[768];
	char  text[32];
	pid_t pid;
	int   tries;

	if (!ncfg_dhcp_server_config_path(run, iface, config, sizeof(config), NULL, 0) ||
	    !ncfg_dhcp_server_pid_path(run, iface, pid_file, sizeof(pid_file), NULL, 0)) {
		return -1;
	}
	(void)snprintf(ready, sizeof(ready), "%s.trapped", pid_file);
	(void)unlink(ready);
	/* The file says the trap is set, which `exec` does not: a TERM between the two
	 * ends the stand-in, and a stop then truthfully reports success. */
	(void)snprintf(script, sizeof(script),
	    "trap '%s' TERM; : > '%s'; while :; do sleep 0.05; done", on_term, ready);
	pid = fork();
	if (pid < 0) {
		return -1;
	}
	if (pid == 0) {
		(void)execl("/bin/sh", "sh", "-c", script, "dnsmasq", "-C", config, (char *)NULL);
		_exit(127);
	}
	(void)snprintf(text, sizeof(text), "%ld\n", (long)pid);
	(void)testdir_write(pid_file, text, strlen(text));
	/* Until it has exec'd it carries this test's command line and owns
	 * nothing; at most two seconds. */
	for (tries = 0; tries < 400 &&
	    (ncfg_dhcp_server_running_pid(run, iface) != pid || !testdir_exists(ready)); tries++) {
		struct timespec pause = { 0, 5000000L };

		(void)nanosleep(&pause, NULL);
	}
	(void)unlink(ready);
	return pid;
}

/*
 * The stop waits for dnsmasq to go -- radvd's wait, written with it -- and had
 * no test: 10.650 found the supplicant's stop missing it, and its own test
 * granted the process a grace period that hid the gap. So this asks the
 * process itself the moment the stop returns, not `running_pid`, which reads
 * the pid file the stop removes.
 */
static void a_stop_waits_for_dnsmasq_to_go(const char *run)
{
	char  message[NCFG_ERROR_MAX];
	char  pid_file[512];
	pid_t leaving;
	int   status = 0;

	(void)ncfg_dhcp_server_pid_path(run, "lan0", pid_file, sizeof(pid_file), NULL, 0);
	leaving = a_server_leaving(run, "lan0", "sleep 0.4; exit 0");
	check(leaving > 0 && ncfg_dhcp_server_running_pid(run, "lan0") == leaving,
	    "control: a dnsmasq taking its time to exit is recognised as netcfgd's");
	message[0] = '\0';
	check(ncfg_dhcp_server_stop(run, "lan0", message, sizeof(message)),
	    "it is stopped");
	check(leaving > 0 && waitpid(leaving, &status, WNOHANG) == leaving,
	    "  and the stop returns only once it has gone, so a start cannot meet it");
	if (leaving > 0) {
		(void)kill(leaving, SIGKILL);
		(void)waitpid(leaving, &status, 0);
	}

	leaving = a_server_leaving(run, "lan0", "");
	message[0] = '\0';
	check(!ncfg_dhcp_server_stop(run, "lan0", message, sizeof(message)) &&
	    strstr(message, "still running") != NULL,
	    "one that will not go is a failure that says so");
	check(testdir_exists(pid_file), "  and keeps its pid file, so a start that follows sees it");
	if (leaving > 0) {
		(void)kill(leaving, SIGKILL);
		(void)waitpid(leaving, &status, 0);
	}
	(void)unlink(pid_file);
}

/*
 * **DHCP without the forwarder** (10.827). A stand-in dnsmasq that, given
 * `port=53`, says what the real one said beside OpenWrt's stock dnsmasq and
 * fails; given `port=0` it succeeds. The start has to come back serving, the
 * file has to carry DHCP alone and why, and the summary has to be the
 * document's, so the plan does not restart it on every pass.
 */
static void port_53_taken_serves_dhcp_alone(const char *run, ncfg_interface_t *lan)
{
	static const char script[] =
	    "#!/bin/sh\n"
	    "if grep -qx 'port=53' \"$2\"; then\n"
	    "\techo 'dnsmasq: failed to create listening socket for 192.168.1.1: Address in use' >&2\n"
	    "\texit 2\n"
	    "fi\n"
	    "exit 0\n";
	char   program[512];
	char   config[NCFG_DHCP_SERVER_PATH_MAX];
	char   why[256];
	char   summary[NCFG_DHCP_SERVER_SUMMARY_MAX];
	char   recorded[NCFG_DHCP_SERVER_SUMMARY_MAX];
	char   message[NCFG_ERROR_MAX];
	char  *text;
	size_t dns_count;
	int    started;

	(void)snprintf(program, sizeof(program), "%s/fake-dnsmasq", run);
	(void)testdir_write(program, script, strlen(script));
	(void)chmod(program, 0755);
	dns_count = lan->dhcp_server->dns_count;
	lan->dhcp_server->dns_count = 0;
	lan->dhcp_server->dns_forward = 1;
	message[0] = '\0';
	started = ncfg_dhcp_server_start(run, NULL, lan, program, message, sizeof(message));
	check(started, "a forwarder that cannot have port 53 still serves DHCP");
	if (!started) {
		printf("  said: %s\n", message);
	}
	(void)ncfg_dhcp_server_config_path(run, lan->name, config, sizeof(config), NULL, 0);
	text = testdir_read(config, NULL);
	check(text && has_line(text, "port=0") && !has_line(text, "port=53") &&
	        has_line(text, "dhcp-option=6,192.168.1.1"),
	    "  without the forwarder, offering its own address to whoever holds 53");
	free(text);
	check(ncfg_dhcp_server_forwarder_off(run, lan->name, why, sizeof(why)) &&
	        strstr(why, "Address in use") != NULL,
	    "  and its file says why, for the plan to read back");
	check(ncfg_dhcp_server_summary(NULL, lan, summary, sizeof(summary)) &&
	        ncfg_dhcp_server_recorded(run, lan->name, recorded, sizeof(recorded)) &&
	        strcmp(summary, recorded) == 0,
	    "  under the document's summary, so no pass restarts it to try again");

	lan->dhcp_server->dns_forward = 0;
	message[0] = '\0';
	check(ncfg_dhcp_server_start(run, NULL, lan, program, message, sizeof(message)) &&
	        !ncfg_dhcp_server_forwarder_off(run, lan->name, why, sizeof(why)),
	    "control: a server with no forwarder starts, and carries no such line");
	lan->dhcp_server->dns_count = dns_count;
	(void)unlink(program);
}

/*
 * **A forwarder's upstream that was a link as it started** (10.1092). dnsmasq
 * follows /etc/resolv.conf to its target and watches only that, so a file
 * netcfgd's `write_resolv_conf` puts in the link's place is never read. The
 * start records the link where there is one; the observation reads it back
 * and says when the link is no longer that one.
 */
static void an_upstream_link_replaced_is_seen(const char *run, ncfg_interface_t *lan)
{
	static const char script[] = "#!/bin/sh\nexit 0\n";
	char   program[512];
	char   config[NCFG_DHCP_SERVER_PATH_MAX];
	char   path[NCFG_DHCP_SERVER_PATH_MAX];
	char   target[NCFG_DHCP_SERVER_PATH_MAX];
	char   now[NCFG_DHCP_SERVER_PATH_MAX];
	char   line[3u * NCFG_DHCP_SERVER_PATH_MAX];
	char   moved[2u * NCFG_DHCP_SERVER_PATH_MAX];
	char   message[NCFG_ERROR_MAX];
	char  *text;
	char  *with;
	size_t dns_count = lan->dhcp_server->dns_count;
	ssize_t length;

	(void)snprintf(program, sizeof(program), "%s/fake-dnsmasq", run);
	(void)testdir_write(program, script, strlen(script));
	(void)chmod(program, 0755);
	lan->dhcp_server->dns_count = 0;
	lan->dhcp_server->dns_forward = 1;
	message[0] = '\0';
	check(ncfg_dhcp_server_start(run, NULL, lan, program, message, sizeof(message)),
	    "a forwarding server starts");
	(void)ncfg_dhcp_server_config_path(run, lan->name, config, sizeof(config), NULL, 0);
	text = testdir_read(config, NULL);
	/* This machine's own, whichever it is: a link here is recorded, a file
	 * is not. */
	length = readlink(NCFG_DHCP_SERVER_UPSTREAM, now, sizeof(now) - 1u);
	if (length > 0) {
		now[length] = '\0';
		(void)snprintf(line, sizeof(line), "# upstream through a link: %s -> %s",
		    NCFG_DHCP_SERVER_UPSTREAM, now);
		check(text && has_line(text, line), "  and records the link its upstream is");
	} else {
		check(text && !strstr(text, "# upstream through a link"),
		    "  and records no link, its upstream being none");
	}
	free(text);

	/* Then a link of the test's own, recorded as a start over it would. */
	(void)snprintf(path, sizeof(path), "%s/resolv.conf", run);
	(void)snprintf(target, sizeof(target), "%s/resolv.target", run);
	(void)unlink(path);
	(void)testdir_write(target, "nameserver 127.0.0.1\n", 21u);
	check(symlink(target, path) == 0, "control: a link stands in for /etc/resolv.conf");
	text = testdir_read(config, NULL);
	/* In place of this machine's line, which the start writes last. */
	if (text && strstr(text, "# upstream through a link: ")) {
		*strstr(text, "# upstream through a link: ") = '\0';
	}
	(void)snprintf(line, sizeof(line), "# upstream through a link: %s -> %s\n", path, target);
	with = text ? malloc(strlen(text) + strlen(line) + 1u) : NULL;
	if (with) {
		(void)snprintf(with, strlen(text) + strlen(line) + 1u, "%s%s", text, line);
		(void)testdir_write(config, with, strlen(with));
	}
	free(with);
	free(text);
	check(!ncfg_dhcp_server_upstream_moved(run, lan->name, moved, sizeof(moved)),
	    "  the same link still there is not moved");
	(void)unlink(path);
	(void)testdir_write(path, "nameserver 198.51.100.1\n", 24u);
	check(ncfg_dhcp_server_upstream_moved(run, lan->name, moved, sizeof(moved)) &&
	        strstr(moved, target) != NULL,
	    "  and a file in the link's place is, naming the target the server watches");
	(void)unlink(path);
	check(symlink(run, path) == 0 &&
	        ncfg_dhcp_server_upstream_moved(run, lan->name, moved, sizeof(moved)),
	    "  as is a link to somewhere else");

	lan->dhcp_server->dns_forward = 0;
	message[0] = '\0';
	check(ncfg_dhcp_server_start(run, NULL, lan, program, message, sizeof(message)) &&
	        !ncfg_dhcp_server_upstream_moved(run, lan->name, moved, sizeof(moved)),
	    "control: a server that does not forward records no upstream");
	lan->dhcp_server->dns_count = dns_count;
	(void)unlink(path);
	(void)unlink(target);
	(void)unlink(program);
}

/*
 * **DHCPv4 where the dnsmasq has no DHCPv6** (10.828). OpenWrt's stock build
 * says `no-DHCPv6` in its `--version` and refuses a DHCPv6 range by refusing
 * its whole file, "bad dhcp-range"; the stand-in does both. The start has to
 * come back serving DHCPv4 alone, saying why.
 */
static void no_dhcpv6_serves_dhcpv4_alone(const char *run, ncfg_interface_t *lan)
{
	static const char script[] =
	    "#!/bin/sh\n"
	    "if [ \"$1\" = --version ]; then\n"
	    "\techo 'Dnsmasq version 2.91'\n"
	    "\techo 'Compile time options: IPv6 GNU-getopt no-DBus no-DHCPv6 no-Lua TFTP'\n"
	    "\texit 0\n"
	    "fi\n"
	    "if grep -q 'constructor:' \"$2\"; then\n"
	    "\techo 'dnsmasq: bad dhcp-range at line 9 of '\"$2\" >&2\n"
	    "\texit 1\n"
	    "fi\n"
	    "exit 0\n";
	char   program[512];
	char   config[NCFG_DHCP_SERVER_PATH_MAX];
	char   why[256];
	char   message[NCFG_ERROR_MAX];
	char                         start6[] = "::100";
	char                         end6[] = "::1ff";
	char                         v6[] = "fd00::1/64";
	ncfg_address_source_t        sources[2];
	ncfg_address_source_t       *kept = lan->addressing;
	size_t                       kept_count = lan->addressing_count;
	char                        *text;
	int                          started;

	(void)snprintf(program, sizeof(program), "%s/fake-dnsmasq", run);
	(void)testdir_write(program, script, strlen(script));
	(void)chmod(program, 0755);
	sources[0] = kept[0];
	memset(&sources[1], 0, sizeof(sources[1]));
	sources[1].kind = NCFG_ADDRESS_SOURCE_STATIC;
	sources[1].static_address.address = v6;
	lan->addressing = sources;
	lan->addressing_count = 2u;
	lan->dhcp_server->range6_start = start6;
	lan->dhcp_server->range6_end = end6;
	message[0] = '\0';
	started = ncfg_dhcp_server_start(run, NULL, lan, program, message, sizeof(message));
	check(started, "a dnsmasq with no DHCPv6 still serves DHCPv4 when given a range6");
	if (!started) {
		printf("  said: %s\n", message);
	}
	(void)ncfg_dhcp_server_config_path(run, lan->name, config, sizeof(config), NULL, 0);
	text = testdir_read(config, NULL);
	check(text && !strstr(text, "constructor:") && strstr(text, "dhcp-range=set:br0,192.168.1."),
	    "  its DHCPv4 range alone");
	free(text);
	check(ncfg_dhcp_server_dhcpv6_off(run, lan->name, why, sizeof(why)) &&
	        strstr(why, "without DHCPv6") != NULL,
	    "  and its file says why, for the plan to read back");
	lan->dhcp_server->range6_start = NULL;
	lan->dhcp_server->range6_end = NULL;
	message[0] = '\0';
	check(ncfg_dhcp_server_start(run, NULL, lan, program, message, sizeof(message)) &&
	        !ncfg_dhcp_server_dhcpv6_off(run, lan->name, why, sizeof(why)),
	    "control: a server with no range6 carries no such line");
	lan->addressing = kept;
	lan->addressing_count = kept_count;
	(void)unlink(program);
}

int main(void)
{
	const char             *run = testdir_make("dhcp_server");
	char                    address[] = "192.168.1.1/24";
	char                    name[] = "br0";
	char                    dns0[] = "192.168.1.1";
	char                    dns1[] = "9.9.9.9";
	char                   *dns[] = { dns0, dns1 };
	ncfg_address_source_t   source;
	ncfg_dhcp_server_t      server;
	ncfg_interface_t        lan;
	char                    summary[NCFG_DHCP_SERVER_SUMMARY_MAX];
	char                    recorded[NCFG_DHCP_SERVER_SUMMARY_MAX];
	char                    path[NCFG_DHCP_SERVER_PATH_MAX];
	char                    message[NCFG_ERROR_MAX];
	char                   *text;

	memset(&source, 0, sizeof(source));
	source.kind = NCFG_ADDRESS_SOURCE_STATIC;
	source.static_address.address = address;
	memset(&server, 0, sizeof(server));
	memset(&lan, 0, sizeof(lan));
	lan.name = name;
	lan.addressing = &source;
	lan.addressing_count = 1u;
	lan.dhcp_server = &server;

	text = ncfg_dhcp_server_render(NULL, &lan, "/run/netcfgd/dhcp-server/br0.leases", NULL,
	    message, sizeof(message));
	check(text && has_line(text, "port=0") && has_line(text, "interface=br0") &&
	    has_line(text, "bind-interfaces") && has_line(text, "dhcp-authoritative"),
	    "a DHCP server is dnsmasq with its DNS side off, bound to its interface");
	check(text && has_line(text, "user=nobody"),
	    "  running as the user its owner check accepts, said rather than defaulted");
	check(text && has_line(text, "dhcp-range=set:br0,192.168.1.100,192.168.1.249,43200") &&
	    has_line(text, "dhcp-leasefile=/run/netcfgd/dhcp-server/br0.leases"),
	    "  serving the default range for twelve hours, its leases under the run directory");
	check(text && !strstr(text, "dhcp-option=6"),
	    "  and offering no DNS server where none is named");
	free(text);

	/* **The forwarder** (0301): DNS on this interface alone, measured against
	 * 2.91 -- `interface=` also binds loopback, and `except-interface=lo` is
	 * what keeps it off a resolver already there. No `dhcp-option=6`, so the
	 * router is offered; and the summary changes, so turning it on restarts. */
	server.dns_forward = 1;
	text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
	check(text && has_line(text, "port=53") && !has_line(text, "port=0") &&
	        has_line(text, "except-interface=lo") && has_line(text, "interface=br0") &&
	        has_line(text, "domain-needed") && has_line(text, "bogus-priv") &&
	        !strstr(text, "dhcp-option=6"),
	    "a forwarding server answers DNS on its interface alone, offering itself");
	check(ncfg_dhcp_server_summary(NULL, &lan, summary, sizeof(summary)) &&
	        strcmp(summary, "192.168.1.100-192.168.1.249, 43200 s, dns this router, "
	                        "forwarding dns") == 0,
	    "  and says so in its summary, so turning it on is a restart");
	free(text);
	server.dns_forward = 0;

	server.dns = dns;
	server.dns_count = 2u;
	server.lease.has = 1;
	server.lease.value = 3600;
	text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
	check(text && has_line(text, "dhcp-option=6,192.168.1.1,9.9.9.9") &&
	    has_line(text, "dhcp-range=set:br0,192.168.1.100,192.168.1.249,3600"),
	    "the DNS servers named are offered, in order, and the lease is the one stated");
	check(ncfg_dhcp_server_summary(NULL, &lan, summary, sizeof(summary)) &&
	    strcmp(summary, "192.168.1.100-192.168.1.249, 3600 s, dns 192.168.1.1 9.9.9.9") == 0,
	    "the summary says what is served, in words a plan can show");
	check(text && strstr(text, "# serves: 192.168.1.100-192.168.1.249, 3600 s, dns ") != NULL,
	    "  and the file carries it");
	if (text && ncfg_dhcp_server_config_path(run, "br0", path, sizeof(path), NULL, 0)) {
		char directory[NCFG_DHCP_SERVER_PATH_MAX];

		(void)snprintf(directory, sizeof(directory), "%s/dhcp-server", run);
		testdir_mkdirp(directory);
		check(testdir_write(path, text, strlen(text)) &&
		    ncfg_dhcp_server_recorded(run, "br0", recorded, sizeof(recorded)) &&
		    strcmp(recorded, summary) == 0,
		    "  read back from it as the planner computes it");
	}
	free(text);

	/* Reservations (10.605): one dhcp-host line each, and the summary gains
	 * a count and a digest -- so a changed address is a changed summary. */
	{
		char             host_name[] = "printer";
		char             host_mac[] = "AA:BB:CC:DD:EE:01";
		char             host_address[] = "192.168.1.10";
		char             moved[] = "192.168.1.11";
		ncfg_dhcp_host_t host = { host_name, host_mac, host_address };
		char             before[NCFG_DHCP_SERVER_SUMMARY_MAX];

		server.hosts = &host;
		server.host_count = 1u;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(text && has_line(text, "dhcp-host=AA:BB:CC:DD:EE:01,192.168.1.10,printer"),
		    "a reservation is a dhcp-host line: the MAC, its address and its name");
		free(text);
		check(ncfg_dhcp_server_summary(NULL, &lan, before, sizeof(before)) &&
		    strncmp(before, summary, strlen(summary)) == 0 && strstr(before, ", 1 host "),
		    "  the summary keeps what it said and counts the reservation");
		host.address = moved;
		check(ncfg_dhcp_server_summary(NULL, &lan, recorded, sizeof(recorded)) &&
		    strcmp(recorded, before) != 0,
		    "  and a reservation moved to another address is a different summary");
		host.address = dns0;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "the interface's own"),
		    "  one given the router's own address renders nothing, and says why");
		free(text);
		server.hosts = NULL;
		server.host_count = 0u;
	}

	/* The standard options (0303): one line each, the domain kept local to a
	 * forwarder, and any of them changing the summary -- since dnsmasq reads
	 * its options only on a restart. */
	{
		char gateway[] = "192.168.1.254";
		char domain[] = "home.lan";
		char ntp0[] = "192.168.1.1";
		char ntp1[] = "192.168.1.2";
		char *ntp[] = { ntp0, ntp1 };
		char boot_file[] = "pxelinux.0";
		char boot_server[] = "192.168.1.5";
		char tftp[] = "tftp.home.lan";
		char wpad[] = "http://wpad.home.lan/wpad.dat";
		char outside[] = "10.0.0.1";
		char comma[] = "a,b";
		char before[NCFG_DHCP_SERVER_SUMMARY_MAX];

		check(ncfg_dhcp_server_summary(NULL, &lan, before, sizeof(before)) &&
		    !strstr(before, "options"),
		    "a server offering no options says nothing of them in its summary");
		server.gateway = gateway;
		server.domain = domain;
		server.ntp = ntp;
		server.ntp_count = 2u;
		server.boot_file = boot_file;
		server.boot_server = boot_server;
		server.tftp_server = tftp;
		server.wpad = wpad;
		server.dns_forward = 1;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(text && has_line(text, "dhcp-option=3,192.168.1.254") &&
		        has_line(text, "domain=home.lan") && has_line(text, "local=/home.lan/") &&
		        has_line(text, "dhcp-option=42,192.168.1.1,192.168.1.2") &&
		        has_line(text, "dhcp-boot=pxelinux.0,,192.168.1.5") &&
		        has_line(text, "dhcp-option=66,\"tftp.home.lan\"") &&
		        has_line(text, "dhcp-option=252,\"http://wpad.home.lan/wpad.dat\""),
		    "the standard options are a line each, the domain answered here alone");
		free(text);
		check(ncfg_dhcp_server_summary(NULL, &lan, recorded, sizeof(recorded)) &&
		        strstr(recorded, ", options ") != NULL,
		    "  and the summary carries their digest");
		strcpy(before, recorded);
		server.ntp_count = 1u;
		check(ncfg_dhcp_server_summary(NULL, &lan, recorded, sizeof(recorded)) &&
		        strcmp(recorded, before) != 0,
		    "  so dropping an NTP server is a different summary, and a restart");
		server.ntp_count = 2u;
		server.boot_server = NULL;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(text && has_line(text, "dhcp-boot=pxelinux.0"),
		    "a boot file with no server is the file alone");
		free(text);
		server.gateway = outside;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "gateway"),
		    "a gateway off the network renders nothing, and says why");
		free(text);
		server.gateway = gateway;
		server.boot_file = comma;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "boot_file"),
		    "  and so does a boot file that would end dnsmasq's field");
		free(text);
		server.boot_file = NULL;
		server.boot_server = boot_server;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "boot_server"),
		    "  and a boot server with no file to fetch from it");
		free(text);
		memset(&server.gateway, 0,
		    sizeof(server) - offsetof(ncfg_dhcp_server_t, gateway));
		server.dns_forward = 0;
	}

	/* Custom options (0303), encoded by type: a bare decimal is sent in the
	 * fewest bytes, so only u8 and bool are decimal. */
	{
		char                ip0[] = "192.168.1.9";
		char               *ips[] = { ip0 };
		char                motd[] = "hello";
		char                raw[] = "01:a2";
		char                one[] = "ff";
		char                n_voip[] = "voip", n_motd[] = "motd", n_mtu[] = "mtu",
		                    n_big[] = "big", n_flag[] = "flag", n_raw[] = "raw",
		                    n_one[] = "one";
		ncfg_dhcp_option_t  options[7];
		char                before[NCFG_DHCP_SERVER_SUMMARY_MAX];

		memset(options, 0, sizeof(options));
		options[0] = (ncfg_dhcp_option_t){ n_voip, 150, NCFG_DHCP_OPTION_IP, ips, 1u, NULL,
			{ 0, 0 } };
		options[1] = (ncfg_dhcp_option_t){ n_motd, 224, NCFG_DHCP_OPTION_TEXT, NULL, 0u, motd,
			{ 0, 0 } };
		options[2] = (ncfg_dhcp_option_t){ n_mtu, 225, NCFG_DHCP_OPTION_U16, NULL, 0u, NULL,
			{ 1, 5 } };
		options[3] = (ncfg_dhcp_option_t){ n_big, 226, NCFG_DHCP_OPTION_U32, NULL, 0u, NULL,
			{ 1, 70000 } };
		options[4] = (ncfg_dhcp_option_t){ n_flag, 227, NCFG_DHCP_OPTION_BOOL, NULL, 0u, NULL,
			{ 1, 1 } };
		options[5] = (ncfg_dhcp_option_t){ n_raw, 228, NCFG_DHCP_OPTION_HEX, NULL, 0u, raw,
			{ 0, 0 } };
		options[6] = (ncfg_dhcp_option_t){ n_one, 229, NCFG_DHCP_OPTION_HEX, NULL, 0u, one,
			{ 0, 0 } };
		check(ncfg_dhcp_server_summary(NULL, &lan, before, sizeof(before)), "a summary to compare");
		server.options = options;
		server.option_count = 7u;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(text && has_line(text, "dhcp-option=150,192.168.1.9") &&
		        has_line(text, "dhcp-option=224,\"hello\"") &&
		        has_line(text, "dhcp-option=225,00:05") &&
		        has_line(text, "dhcp-option=226,00:01:11:70") &&
		        has_line(text, "dhcp-option=227,1") && has_line(text, "dhcp-option=228,01:a2") &&
		        has_line(text, "dhcp-option=229,255"),
		    "custom options are encoded at their type's width, never left to a guess");
		free(text);
		check(ncfg_dhcp_server_summary(NULL, &lan, recorded, sizeof(recorded)) &&
		        strcmp(recorded, before) != 0,
		    "  and change the summary, so adding one restarts the server");
		options[2].number.value = 70000;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "does not fit its type"),
		    "a u16 too large renders nothing, and says why");
		free(text);
		options[2].number.value = 5;
		options[2].code = 6;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "`code`"),
		    "  and so does a code a key already sets, so it has one spelling");
		free(text);
		options[2].code = 224;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "share a name or a code"),
		    "  and two options of one code");
		free(text);
		server.options = NULL;
		server.option_count = 0u;
	}

	/* DNS records (0303): served by a forwarding server, one line per kind,
	 * and in the summary so a changed record restarts it. */
	{
		char              nas[] = "nas.home.lan", files[] = "files.home.lan",
		                  home[] = "home.lan", sip[] = "_sip._udp.home.lan",
		                  corp[] = "corp.example";
		char              v4[] = "192.168.1.10", v6[] = "fd00::10", up[] = "10.0.0.53";
		char             *addresses[] = { v4, v6 };
		char             *upstream[] = { up };
		char              mail[] = "mail.home.lan", spf[] = "v=spf1 -all", pbx[] = "pbx.home.lan";
		ncfg_dns_record_t records[5];
		ncfg_document_t   document;
		char              before[NCFG_DHCP_SERVER_SUMMARY_MAX];

		memset(records, 0, sizeof(records));
		memset(&document, 0, sizeof(document));
		records[0].name = nas;
		records[0].address = addresses;
		records[0].address_count = 2u;
		records[1].name = files;
		records[1].cname = nas;
		records[2].name = home;
		records[2].mx = mail;
		records[2].preference = (ncfg_optint_t){ 1, 5 };
		records[2].txt = spf;
		records[3].name = sip;
		records[3].srv = pbx;
		records[3].port = (ncfg_optint_t){ 1, 5060 };
		records[3].priority = (ncfg_optint_t){ 1, 1 };
		records[4].name = corp;
		records[4].forward = upstream;
		records[4].forward_count = 1u;
		document.dns_records = records;
		document.dns_record_count = 5u;

		text = ncfg_dhcp_server_render(&document, &lan, "/x.leases", NULL, message,
		    sizeof(message));
		check(text && !strstr(text, "host-record=") && !strstr(text, "server=/"),
		    "a server that does not forward DNS answers no records");
		free(text);
		check(ncfg_dhcp_server_summary(&document, &lan, before, sizeof(before)) &&
		    !strstr(before, "record"), "  and its summary does not count them");
		server.dns_forward = 1;
		text = ncfg_dhcp_server_render(&document, &lan, "/x.leases", NULL, message,
		    sizeof(message));
		check(text && has_line(text, "host-record=nas.home.lan,192.168.1.10,fd00::10") &&
		        has_line(text, "cname=files.home.lan,nas.home.lan") &&
		        has_line(text, "mx-host=home.lan,mail.home.lan,5") &&
		        has_line(text, "txt-record=home.lan,\"v=spf1 -all\"") &&
		        has_line(text, "srv-host=_sip._udp.home.lan,pbx.home.lan,5060,1,0") &&
		        has_line(text, "server=/corp.example/10.0.0.53"),
		    "a forwarding server answers every record, a line per kind");
		free(text);
		check(ncfg_dhcp_server_summary(&document, &lan, before, sizeof(before)) &&
		    strstr(before, ", 5 records "), "  and counts them in its summary");
		records[0].address_count = 1u;
		check(ncfg_dhcp_server_summary(&document, &lan, recorded, sizeof(recorded)) &&
		    strcmp(recorded, before) != 0,
		    "  so a record that loses an address is a restart");
		server.dns_forward = 0;
	}

	/* DHCPv6 (0303): suffixes put in the interface's own prefix by dnsmasq,
	 * refused on an interface that holds none, and in the summary. */
	{
		char                  start6[] = "::100", end6[] = "::1ff", v6[] = "fd00::1/64";
		ncfg_address_source_t sources[2];

		server.range6_start = start6;
		server.range6_end = end6;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "has none"),
		    "a DHCPv6 range on an interface with no IPv6 prefix renders nothing");
		free(text);
		sources[0] = source;
		memset(&sources[1], 0, sizeof(sources[1]));
		sources[1].kind = NCFG_ADDRESS_SOURCE_STATIC;
		sources[1].static_address.address = v6;
		lan.addressing = sources;
		lan.addressing_count = 2u;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(text && has_line(text, "dhcp-range=::100,::1ff,constructor:br0,64,3600"),
		    "  and on one with a prefix, the suffixes are put in it by dnsmasq");
		free(text);
		check(ncfg_dhcp_server_summary(NULL, &lan, recorded, sizeof(recorded)) &&
		        strstr(recorded, ", dhcpv6 ::100-::1ff"),
		    "  and the summary says so, so turning it on is a restart");
		server.range6_start = NULL;
		server.range6_end = NULL;
		lan.addressing = &source;
		lan.addressing_count = 1u;
	}

	/* Relay (0303): requests passed on from this interface's own address, and
	 * nothing leased here -- so no range, and anything a server offers is
	 * refused beside it. */
	{
		char  upstream[] = "10.9.0.2";
		char  ours[] = "192.168.1.1";
		char *relays[] = { upstream };
		const ncfg_dhcp_server_t serving = server;

		/* A relay carries nothing a server offers, so what the cases above
		 * left set is put aside and restored after. */
		server.lease.has = 0;
		server.dns_count = 0u;
		server.relay = relays;
		server.relay_count = 1u;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(text && has_line(text, "dhcp-relay=192.168.1.1,10.9.0.2") &&
		        has_line(text, "interface=br0") && !strstr(text, "dhcp-range") &&
		        !strstr(text, "dhcp-leasefile"),
		    "a relay passes requests on from the interface's address and leases nothing");
		free(text);
		check(ncfg_dhcp_server_summary(NULL, &lan, recorded, sizeof(recorded)) &&
		        strcmp(recorded, "relay to 10.9.0.2") == 0,
		    "  and its summary is where it relays to");
		server.lease.has = 1;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "hands out nothing"),
		    "  a lease beside a relay is refused, since leasing is the other server's");
		free(text);
		server.lease.has = 0;
		relays[0] = ours;
		text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
		check(!text && strstr(message, "other than the interface's own"),
		    "  and so is a relay to the interface itself");
		free(text);
		server = serving;
	}

	source.static_address.address = NULL;
	text = ncfg_dhcp_server_render(NULL, &lan, "/x.leases", NULL, message, sizeof(message));
	check(!text && strstr(message, "cannot serve DHCP"),
	    "an interface with no address to serve from renders nothing, and says why");
	free(text);

	/* The leases, read back for a station list (10.602). */
	{
		char directory[NCFG_DHCP_SERVER_PATH_MAX];
		char file[NCFG_DHCP_SERVER_PATH_MAX + 32];
		char host[NCFG_DHCP_SERVER_HOSTNAME_MAX];
		char leased[NCFG_ADDRESS_MAX];
		static const char lan_leases[] =
		    "2000 aa:bb:cc:00:00:01 192.168.1.101 phone *\n"
		    "1000 aa:bb:cc:00:00:02 192.168.1.102 gone *\n"
		    "0 aa:bb:cc:00:00:03 192.168.1.103 * *\n"
		    "2000 aa:bb:cc:00:00:04 192.168.1.104 "
		    "a-name-that-is-far-too-long-to-be-a-host-name-and-is-left-out-of-it-x *\n";
		static const char guest[] = "0 AA:BB:CC:00:00:05 10.0.0.105 tv *\n";

		(void)snprintf(directory, sizeof(directory), "%s/dhcp-server", run);
		testdir_mkdirp(directory);
		(void)snprintf(file, sizeof(file), "%s/lan0.leases", directory);
		(void)testdir_write(file, lan_leases, sizeof(lan_leases) - 1u);
		(void)snprintf(file, sizeof(file), "%s/guest0.leases", directory);
		(void)testdir_write(file, guest, sizeof(guest) - 1u);
		check(ncfg_dhcp_server_lease_of(run, "aa:bb:cc:00:00:01", 1500, host, sizeof(host),
		    leased, sizeof(leased)) && strcmp(host, "phone") == 0 &&
		    strcmp(leased, "192.168.1.101") == 0,
		    "a station's name and address come from the lease netcfgd's server gave it");
		check(!ncfg_dhcp_server_lease_of(run, "aa:bb:cc:00:00:02", 1500, host, sizeof(host),
		    leased, sizeof(leased)) && !host[0] && !leased[0],
		    "  and a lease that has expired is none");
		check(ncfg_dhcp_server_lease_of(run, "aa:bb:cc:00:00:03", 99999, host, sizeof(host),
		    leased, sizeof(leased)) && !host[0] && strcmp(leased, "192.168.1.103") == 0,
		    "  one that never expires holds, a client that sent no name has none");
		check(ncfg_dhcp_server_lease_of(run, "aa:bb:cc:00:00:04", 1500, host, sizeof(host),
		    leased, sizeof(leased)) && !host[0] && leased[0],
		    "  and a name too long to be a host name is left out, the address kept");
		check(ncfg_dhcp_server_lease_of(run, "aa:bb:cc:00:00:05", 1500, host, sizeof(host),
		    leased, sizeof(leased)) && strcmp(host, "tv") == 0,
		    "  from whichever interface's server leased it, the address in either case");
		check(!ncfg_dhcp_server_lease_of(run, "aa:bb:cc:00:00:09", 1500, host, sizeof(host),
		    leased, sizeof(leased)),
		    "  and a station no server leased to has nothing");
	}

	/* Every lease at once (0303), for `ncfg status` and the GUI: v4 keyed
	 * by MAC, v6 by IAID with no MAC, the server's `duid` line skipped, an
	 * expired lease left out, and a hostile name dropped with its lease kept. */
	{
		static const char lease_text[] =
		    "2000 aa:bb:cc:00:00:01 192.168.1.101 phone 01:aa:bb:cc:00:00:01\n"
		    "1000 aa:bb:cc:00:00:02 192.168.1.102 gone *\n"
		    "0 AA:BB:CC:00:00:03 192.168.1.103 * *\n"
		    "2000 aa:bb:cc:00:00:04 192.168.1.104 bad;name *\n"
		    "duid 00:01:00:01:2c:5b:3f:aa:aa:bb:cc:dd:ee:ff\n"
		    "2000 12345 fd00:7::188 laptop 00:01:00:01\n"
		    "garbage\n"
		    "2000 aa:bb:cc:00:00:05 not-an-address x *\n";
		ncfg_observed_lease_t *leases = NULL;
		size_t                 count = 0;

		check(ncfg_dhcp_server_leases_in_text(lease_text, 1500, &leases, &count) && count == 4u,
		    "every unexpired lease is read, and nothing that is not one");
		if (count == 4u) {
			check(strcmp(leases[0].address, "192.168.1.101") == 0 &&
			        strcmp(leases[0].mac, "AA:BB:CC:00:00:01") == 0 &&
			        strcmp(leases[0].hostname, "phone") == 0 && leases[0].expires == 2000,
			    "  a v4 lease: its address, its MAC as the document writes one, its name");
			check(strcmp(leases[1].address, "192.168.1.103") == 0 && leases[1].expires == 0 &&
			        !leases[1].hostname[0],
			    "  one that never expires, with no name");
			check(strcmp(leases[2].address, "192.168.1.104") == 0 && !leases[2].hostname[0],
			    "  a name that is not a host name is left out, the lease kept");
			check(strcmp(leases[3].address, "fd00:7::188") == 0 && !leases[3].mac[0] &&
			        strcmp(leases[3].hostname, "laptop") == 0,
			    "  and a v6 lease, which has no MAC, the duid line skipped");
		}
		/* 10.934: a zone's clients, lowercase as the document keeps them,
		 * matched against the leases' uppercase; one not leasing adds
		 * nothing, nor does a lease with no MAC. */
		{
			char  *clients[3] = { (char *)"aa:bb:cc:00:00:03", (char *)"aa:bb:cc:00:00:01",
				(char *)"aa:bb:cc:00:00:99" };
			char **held = NULL;
			size_t held_count = 0;
			size_t at;

			check(ncfg_dhcp_server_clients_held(leases, count, clients, 3u, &held,
			          &held_count) && held_count == 2u &&
			        strcmp(held[0], "192.168.1.101") == 0 &&
			        strcmp(held[1], "192.168.1.103") == 0,
			    "a zone's clients are the addresses their MACs lease, without case");
			for (at = 0; at < held_count; at++) {
				free(held[at]);
			}
			free(held);
		}
		ncfg_dhcp_server_leases_free(leases, count);
	}

	/* Block lists (0305): every published format reduced to one name, and
	 * nothing a list's author writes reaching dnsmasq as more than a name. */
	{
		static const struct {
			const char *line;
			const char *name; /* NULL for none */
		} lines[] = {
			{ "0.0.0.0 ads.example", "ads.example" },
			{ "127.0.0.1\tTracker.Example  # comment", "tracker.example" },
			{ ":: v6.ads.example", "v6.ads.example" },
			{ "ad_server.example", "ad_server.example" },
			{ "||adblock.example^", "adblock.example" },
			{ "address=/dnsmasq.example/", "dnsmasq.example" },
			{ "local=/local.example/", "local.example" },
			{ "server=/server.example/#", "server.example" },
			{ "  bare.example\r", "bare.example" },
			{ "# a comment", NULL },
			{ "! adblock comment", NULL },
			{ "", NULL },
			{ "0.0.0.0 localhost", NULL },
			{ "127.0.0.1 localhost.localdomain", NULL },
			{ "10.0.0.1 real.example", NULL },
			{ "||ads.example^$third-party", NULL },
			{ "dhcp-script=/tmp/x", NULL },
			{ "conf-file=/etc/shadow", NULL },
			{ "address=/evil.example/1.2.3.4", "evil.example" },
			{ "bad/name.example", NULL },
			{ "com", NULL },
		};
		char   found[256];
		size_t at;
		int    all = 1;

		for (at = 0; at < sizeof(lines) / sizeof(lines[0]); at++) {
			int got = ncfg_block_list_name_of_line(lines[at].line, strlen(lines[at].line), found,
			    sizeof(found));

			if (got != (lines[at].name != NULL) || (got && strcmp(found, lines[at].name) != 0)) {
				printf("    line \"%s\" read as %s\n", lines[at].line, got ? found : "none");
				all = 0;
			}
		}
		check(all, "a list line in any published format is one lowercase name, or none");
	}
	{
		char              ads[] = "ads", doubleclick[] = "doubleclick.net";
		char              okay[] = "ok.doubleclick.net", file[512], bad_file[] = "relative.txt";
		char             *domains[] = { doubleclick };
		char             *allows[] = { okay };
		char             *files[] = { file };
		char             *names[] = { ads };
		char              block_path[512];
		char              before[NCFG_DHCP_SERVER_SUMMARY_MAX];
		char              after[NCFG_DHCP_SERVER_SUMMARY_MAX];
		ncfg_block_list_t list;
		ncfg_document_t   document;
		const char       *why = NULL;
		static const char contents[] = "# StevenBlack-style\n"
		                               "0.0.0.0 tracker.example\n"
		                               "0.0.0.0 doubleclick.net\n"
		                               "0.0.0.0 ok.doubleclick.net\n"
		                               "dhcp-script=/tmp/owned\n"
		                               "||adblock.example^\n";

		/* The case above took the interface's address away. */
		source.static_address.address = address;
		(void)testdir_in(run, "ads.txt", file, sizeof(file));
		(void)testdir_in(run, "br0.block", block_path, sizeof(block_path));
		memset(&list, 0, sizeof(list));
		memset(&document, 0, sizeof(document));
		list.name = ads;
		list.domain = domains;
		list.domain_count = 1u;
		list.allow = allows;
		list.allow_count = 1u;
		list.file = files;
		list.file_count = 1u;
		document.block_lists = &list;
		document.block_list_count = 1u;
		check(ncfg_block_list_check(&list, &why), "a block list of names, a file and an allow");
		list.file[0] = bad_file;
		check(!ncfg_block_list_check(&list, &why) && why && strstr(why, "absolute"),
		    "  a file is an absolute path");
		list.file[0] = file;

		server.block = names;
		server.block_count = 1u;
		check(!ncfg_dhcp_server_range(&lan, NULL, NULL, NULL, &why) && why &&
		        strstr(why, "dns_forward"),
		    "a server that does not forward DNS cannot block: the hosts ask elsewhere");
		server.dns_forward = 1;
		check(ncfg_dhcp_server_summary(&document, &lan, before, sizeof(before)) &&
		        strstr(before, ", blocking 1 list "),
		    "  a forwarding one can, and its summary says so");
		check(!ncfg_block_list_file_usable(file), "  a list not fetched yet is not usable");
		check(testdir_write(file, contents, sizeof(contents) - 1u) &&
		        ncfg_block_list_file_usable(file),
		    "  and is once it is there");
		check(ncfg_dhcp_server_summary(&document, &lan, after, sizeof(after)) &&
		        strcmp(before, after) != 0,
		    "  so its arrival is a changed summary, and a restart");
		check(ncfg_dhcp_server_summary(&document, &lan, before, sizeof(before)) &&
		        strcmp(before, after) == 0,
		    "  and the same file read again is not");
		check(ncfg_dhcp_server_block_write(&document, &server, block_path, message,
		          sizeof(message)),
		    "the names it blocks are written");
		text = testdir_read(block_path, NULL);
		check(text && has_line(text, "address=/tracker.example/") &&
		        has_line(text, "address=/doubleclick.net/") &&
		        has_line(text, "address=/adblock.example/"),
		    "  every name from the file and the configuration, as NXDOMAIN for it and below");
		check(text && has_line(text, "address=/use-application-dns.net/"),
		    "  with Firefox's switch, so it does not ask past the router");
		check(text && !strstr(text, "address=/ok.doubleclick.net/") &&
		        has_line(text, "server=/ok.doubleclick.net/#"),
		    "  an allowed name taken out, and sent back upstream under its blocked parent");
		check(text && !strstr(text, "dhcp-script") && !strstr(text, "owned"),
		    "  and nothing from the file that is not a name");
		check(text && strstr(text, "address=/doubleclick.net/") ==
		                 strstr(text, "address=/doubleclick.net/\naddress=/tracker.example/") &&
		        has_line(text, "# 4 names blocked"),
		    "  each name once, sorted, the configuration's and the file's together");
		free(text);
		text = ncfg_dhcp_server_render(&document, &lan, "/x.leases", block_path, message,
		    sizeof(message));
		check(text && strstr(text, "conf-file=") && strstr(text, "br0.block"),
		    "  and the server's configuration reads them");
		free(text);
		server.block = NULL;
		server.block_count = 0;
		server.dns_forward = 0;
	}

	a_stop_waits_for_dnsmasq_to_go(run);
	port_53_taken_serves_dhcp_alone(run, &lan);
	no_dhcpv6_serves_dhcpv4_alone(run, &lan);
	an_upstream_link_replaced_is_seen(run, &lan);

	testdir_remove(run);
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("dhcp_server_test: all checks passed\n");
	return 0;
}
