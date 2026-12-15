/*
 * holds_test.c -- an NFS share in use holds its server up (project.md
 * 10.1041), against a fuzznet that answers from a table and records what it
 * was asked.
 */
#include "../src/main/main_internal.h"

#include "ncfg/observed.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

#define NAS_KEY "0101010101010101010101010101010101010101010101010101010101010101"
#define BACKUP_KEY "0303030303030303030303030303030303030303030303030303030303030303"

/* What the fake fuzznet was asked, line by line. */
static char asked[64][200];
static size_t asked_count;
static int    refuse_holds;

static size_t fake(const char *line, char *said, size_t cap)
{
	const char *answer = "ok";

	if (asked_count < sizeof(asked) / sizeof(asked[0])) {
		(void)snprintf(asked[asked_count++], sizeof(asked[0]), "%s", line);
	}
	if (strncmp(line, "list sibling", 12) == 0) {
		answer = "ok 2 0 " BACKUP_KEY ",10.0.0.15:48090,paired,3,dl180g6-03 " NAS_KEY
		         ",10.0.0.11:48090,paired,2,dl180g6-01\n";
	} else if (strcmp(line, "get setting host=" NAS_KEY " netcfgd/addresses") == 0) {
		answer = "ok host 10.0.0.11%2010.1.0.1\n";
	} else if (strcmp(line, "get setting host=" BACKUP_KEY " netcfgd/addresses") == 0) {
		answer = "ok host 10.0.0.15%2010.1.0.3\n";
	} else if (strncmp(line, "get setting", 11) == 0) {
		answer = "ok absent\n";
	} else if (refuse_holds && strstr(line, " hostup ")) {
		answer = "denied hostup is the node's own user's\n";
	}
	return (size_t)snprintf(said, cap, "%s", answer);
}

static int was_asked(const char *line)
{
	size_t at;

	for (at = 0; at < asked_count; at++) {
		if (strcmp(asked[at], line) == 0) {
			return 1;
		}
	}
	return 0;
}

static size_t asked_like(const char *start)
{
	size_t at;
	size_t n = 0;

	for (at = 0; at < asked_count; at++) {
		n += strncmp(asked[at], start, strlen(start)) == 0;
	}
	return n;
}

static ncfg_observed_t *machine(const char *in_use, const char *more_addresses)
{
	char             text[4096];
	char             message[256] = "";
	ncfg_observed_t *observed;

	(void)snprintf(text, sizeof(text),
	    "{\"links\":[{\"name\":\"br-storage\",\"index\":6,\"mtu\":9000,\"up\":true,"
	    "\"carrier\":true,\"ownership\":\"unknown\"%s},"
	    "{\"name\":\"docker0\",\"index\":7,\"mtu\":1500,\"up\":false,\"carrier\":false,"
	    "\"ownership\":\"unknown\"}],"
	    "\"addresses\":[{\"interface\":\"lo\",\"address\":\"127.0.0.1/8\",\"ownership\":\"ours\"},"
	    "{\"interface\":\"br-storage\",\"address\":\"10.1.0.5/24\",\"ownership\":\"ours\"},"
	    "{\"interface\":\"br-storage\",\"address\":\"fe80::1/64\",\"ownership\":\"ours\"},"
	    "{\"interface\":\"docker0\",\"address\":\"172.17.0.1/16\",\"ownership\":\"foreign\"}%s]}",
	    in_use, more_addresses);
	observed = ncfg_observed_read(text, strlen(text), message, sizeof(message));
	if (!observed) {
		printf("  fixture observation did not read: %s\n", message);
	}
	return observed;
}

static void a_client_holds_its_server_while_mounted(void)
{
	ncfg_main_holds_t holds;
	ncfg_observed_t  *mounted = machine(",\"in_use\":[\"nfs mount from 10.1.0.1\"]", "");
	ncfg_observed_t  *gone = machine("", "");

	memset(&holds, 0, sizeof(holds));
	asked_count = 0;
	ncfg_main_holds_look(&holds, mounted, 1000u, fake);
	check(was_asked("set setting host netcfgd/addresses 10.1.0.5"),
	    "this machine's addresses are published; loopback, link-local and a down link's left out");
	check(was_asked("add hostup " NAS_KEY " netcfgd_nfs 900"),
	    "the server is found by its published address and held");
	check(asked_like("add hostup self") == 0u, "a client does not hold itself");

	asked_count = 0;
	ncfg_main_holds_look(&holds, mounted, 1030u, fake);
	check(asked_count == 0u, "nothing is asked again within the minute");

	asked_count = 0;
	ncfg_main_holds_look(&holds, mounted, 1100u, fake);
	check(asked_count == 0u, "nor the hold written again before it is due");

	asked_count = 0;
	ncfg_main_holds_look(&holds, mounted, 1300u, fake);
	check(was_asked("add hostup " NAS_KEY " netcfgd_nfs 900") && asked_like("list sibling") == 0u,
	    "it is renewed after five minutes, the server's key remembered");

	asked_count = 0;
	ncfg_main_holds_look(&holds, gone, 1400u, fake);
	check(was_asked("remove hostup " NAS_KEY " netcfgd_nfs") && holds.held_count == 0u,
	    "unmounted, the server is let go at once");
	ncfg_observed_free(mounted);
	ncfg_observed_free(gone);
}

static void a_server_holds_itself_while_a_client_is_connected(void)
{
	ncfg_main_holds_t holds;
	ncfg_observed_t  *served = machine(",\"in_use\":[\"nfs server for 10.1.0.5\","
	                                   "\"nfs server for 10.1.0.3\"]", "");
	ncfg_observed_t  *idle = machine("", "");

	memset(&holds, 0, sizeof(holds));
	asked_count = 0;
	ncfg_main_holds_look(&holds, served, 1000u, fake);
	check(was_asked("add hostup self netcfgd_nfs-server 900") && holds.serving,
	    "a server with clients holds itself");
	check(holds.served_clients == 2u, "counting each client once");
	{
		/* One client on a bridge and on its port is one client. */
		static const char bridged[] =
		    "{\"links\":[{\"name\":\"br-storage\",\"index\":6,\"mtu\":9000,\"up\":true,"
		    "\"carrier\":true,\"ownership\":\"unknown\",\"in_use\":[\"nfs server for 10.1.0.5\"]},"
		    "{\"name\":\"eth2\",\"index\":3,\"mtu\":9000,\"up\":true,\"carrier\":true,"
		    "\"ownership\":\"unknown\",\"master\":\"br-storage\","
		    "\"in_use\":[\"nfs server for 10.1.0.5\"]}],\"addresses\":[]}";
		char              message[256] = "";
		ncfg_observed_t  *one = ncfg_observed_read(bridged, strlen(bridged), message,
		     sizeof(message));
		ncfg_main_holds_t again;

		memset(&again, 0, sizeof(again));
		ncfg_main_holds_look(&again, one, 1000u, fake);
		check(one && again.served_clients == 1u, "and one client on a bridge and its port once");
		ncfg_observed_free(one);
	}
	asked_count = 0;
	ncfg_main_holds_look(&holds, idle, 1100u, fake);
	check(was_asked("remove hostup self netcfgd_nfs-server") && !holds.serving,
	    "and lets go when the last one is gone");
	asked_count = 0;
	ncfg_main_holds_look(&holds, idle, 1200u, fake);
	check(asked_count == 0u, "after which an idle machine asks nothing");
	ncfg_observed_free(served);
	ncfg_observed_free(idle);
}

static void a_server_outside_the_estate_is_not_held(void)
{
	ncfg_main_holds_t holds;
	ncfg_observed_t  *mounted = machine(",\"in_use\":[\"nfs mount from 192.0.2.7\"]", "");

	memset(&holds, 0, sizeof(holds));
	asked_count = 0;
	ncfg_main_holds_look(&holds, mounted, 1000u, fake);
	check(asked_like("add hostup") == 0u && holds.held_count == 0u,
	    "a server no host publishes is not held");
	asked_count = 0;
	ncfg_main_holds_look(&holds, mounted, 1100u, fake);
	check(asked_like("list sibling") == 0u, "and is not looked for again for a while");
	ncfg_observed_free(mounted);
}

static void a_refused_hold_is_tried_again(void)
{
	ncfg_main_holds_t holds;
	ncfg_observed_t  *mounted = machine(",\"in_use\":[\"nfs mount from 10.1.0.1\"]", "");

	memset(&holds, 0, sizeof(holds));
	refuse_holds = 1;
	ncfg_main_holds_look(&holds, mounted, 1000u, fake);
	check(holds.held_count == 0u, "a hold fuzznet refused is not recorded as held");
	refuse_holds = 0;
	asked_count = 0;
	ncfg_main_holds_look(&holds, mounted, 1060u, fake);
	check(was_asked("add hostup " NAS_KEY " netcfgd_nfs 900") && holds.held_count == 1u,
	    "and is asked for again at the next look");
	ncfg_observed_free(mounted);
}

static void the_addresses_are_published_when_they_change(void)
{
	ncfg_main_holds_t holds;
	ncfg_observed_t  *one = machine("", "");
	ncfg_observed_t  *two = machine("", ",{\"interface\":\"br-storage\",\"address\":"
	                                    "\"fd00::5/64\",\"ownership\":\"ours\"}");

	memset(&holds, 0, sizeof(holds));
	asked_count = 0;
	ncfg_main_holds_look(&holds, one, 1000u, fake);
	asked_count = 0;
	ncfg_main_holds_look(&holds, one, 1100u, fake);
	check(asked_like("set setting") == 0u, "unchanged addresses are not written again");
	ncfg_main_holds_look(&holds, two, 1200u, fake);
	check(was_asked("set setting host netcfgd/addresses 10.1.0.5 fd00::5"),
	    "a new one is, whole");
	ncfg_observed_free(one);
	ncfg_observed_free(two);
}

int main(void)
{
	a_client_holds_its_server_while_mounted();
	a_server_holds_itself_while_a_client_is_connected();
	a_server_outside_the_estate_is_not_held();
	a_refused_hold_is_tried_again();
	the_addresses_are_published_when_they_change();
	printf("holds_test: %d of %d checks failed\n", failures, checks);
	return failures ? 1 : 0;
}
