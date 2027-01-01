/*
 * holds_test.c -- an NFS share in use holds its server up (project.md
 * 10.1041), against a fuzznet that answers from a table and records what it
 * was asked.
 */
#include "../src/main/main_internal.h"

#include "ncfg/document.h"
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
#define SELF_KEY "0505050505050505050505050505050505050505050505050505050505050505"

/* What the fake fuzznet was asked, line by line. */
static char asked[64][200];
static size_t asked_count;
static int    refuse_holds;
static int    node_silent; /* the node answers nothing, as while it reads its store */

/* This host's own settings, as the fake keeps them: `host/name` and
 * `netcfgd/name`, "" for absent. */
static char host_name[64];
static char netcfgd_name[64];
/* `list sibling`'s rows where a test gives its own, NULL for the two below. */
static const char *siblings;

static size_t own_setting(const char *line, char *said, size_t cap)
{
	char *field = NULL;

	if (strncmp(line, "get setting host host/name", 26) == 0) {
		field = host_name;
	} else if (strncmp(line, "get setting host netcfgd/name", 29) == 0) {
		field = netcfgd_name;
	} else if (strncmp(line, "set setting host host/name ", 27) == 0) {
		(void)snprintf(host_name, sizeof(host_name), "%s", line + 27);
		return (size_t)snprintf(said, cap, "ok\n");
	} else if (strncmp(line, "set setting host netcfgd/name ", 30) == 0) {
		(void)snprintf(netcfgd_name, sizeof(netcfgd_name), "%s", line + 30);
		return (size_t)snprintf(said, cap, "ok\n");
	} else {
		return 0;
	}
	return field[0] ? (size_t)snprintf(said, cap, "ok host %s\n", field)
	                : (size_t)snprintf(said, cap, "ok absent\n");
}

static size_t fake(const char *line, char *said, size_t cap)
{
	const char *answer = "ok";
	size_t      own;

	if (asked_count < sizeof(asked) / sizeof(asked[0])) {
		(void)snprintf(asked[asked_count++], sizeof(asked[0]), "%s", line);
	}
	if (node_silent) {
		said[0] = '\0';
		return 0;
	}
	if ((own = own_setting(line, said, cap)) != 0) {
		return own;
	}
	if (strcmp(line, "get identity") == 0) {
		return (size_t)snprintf(said, cap, "ok " SELF_KEY " " NAS_KEY "\n");
	}
	if (strncmp(line, "list sibling", 12) == 0) {
		answer = siblings ? siblings
		                  : "ok 2 0 " BACKUP_KEY ",10.0.0.15:48090,paired,3,dl180g6-03 " NAS_KEY
		                    ",10.0.0.11:48090,paired,2,dl180g6-01\n";
	} else if (strcmp(line, "get setting host=" NAS_KEY " netcfgd/addresses") == 0) {
		answer = "ok host 10.0.0.11%2010.1.0.1\n";
	} else if (strcmp(line, "get setting host=" NAS_KEY " host/name") == 0) {
		answer = "ok host dl180g6-01\n";
	} else if (strcmp(line, "get setting host=" BACKUP_KEY " host/name") == 0) {
		answer = "ok host a%20name,with%20commas\n";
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
	ncfg_main_holds_look(&holds, NULL, mounted, 1000u, fake);
	check(was_asked("set setting host netcfgd/addresses 10.1.0.5"),
	    "this machine's addresses are published; loopback, link-local and a down link's left out");
	check(was_asked("add hostup " NAS_KEY " netcfgd_nfs 900"),
	    "the server is found by its published address and held");
	check(asked_like("add hostup self") == 0u, "a client does not hold itself");

	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, mounted, 1030u, fake);
	check(asked_count == 0u, "nothing is asked again within the minute");

	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, mounted, 1100u, fake);
	check(asked_count == 0u, "nor the hold written again before it is due");

	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, mounted, 1300u, fake);
	check(was_asked("add hostup " NAS_KEY " netcfgd_nfs 900") && asked_like("list sibling") == 0u,
	    "it is renewed after five minutes, the server's key remembered");

	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, gone, 1400u, fake);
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
	ncfg_main_holds_look(&holds, NULL, served, 1000u, fake);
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
		ncfg_main_holds_look(&again, NULL, one, 1000u, fake);
		check(one && again.served_clients == 1u, "and one client on a bridge and its port once");
		ncfg_observed_free(one);
	}
	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, idle, 1100u, fake);
	check(was_asked("remove hostup self netcfgd_nfs-server") && !holds.serving,
	    "and lets go when the last one is gone");
	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, idle, 1200u, fake);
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
	ncfg_main_holds_look(&holds, NULL, mounted, 1000u, fake);
	check(asked_like("add hostup") == 0u && holds.held_count == 0u,
	    "a server no host publishes is not held");
	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, mounted, 1100u, fake);
	check(asked_like("list sibling") == 0u, "and is not looked for again for a while");
	ncfg_observed_free(mounted);
}

static void a_refused_hold_is_tried_again(void)
{
	ncfg_main_holds_t holds;
	ncfg_observed_t  *mounted = machine(",\"in_use\":[\"nfs mount from 10.1.0.1\"]", "");

	memset(&holds, 0, sizeof(holds));
	refuse_holds = 1;
	ncfg_main_holds_look(&holds, NULL, mounted, 1000u, fake);
	check(holds.held_count == 0u, "a hold fuzznet refused is not recorded as held");
	refuse_holds = 0;
	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, mounted, 1060u, fake);
	check(was_asked("add hostup " NAS_KEY " netcfgd_nfs 900") && holds.held_count == 1u,
	    "and is asked for again at the next look");
	ncfg_observed_free(mounted);
}

/* A node that does not answer has not said that the server is no machine of the estate. */
static void a_silent_node_lets_go_of_nothing(void)
{
	ncfg_main_holds_t holds;
	ncfg_observed_t  *mounted = machine(",\"in_use\":[\"nfs mount from 10.1.0.1\"]", "");

	memset(&holds, 0, sizeof(holds));
	node_silent = 1;
	ncfg_main_holds_look(&holds, NULL, mounted, 1000u, fake);
	node_silent = 0;
	check(holds.held_count == 0u && holds.known_count == 0u,
	    "what a silent node did not say is not kept as known");
	ncfg_main_holds_look(&holds, NULL, mounted, 1060u, fake);
	check(holds.held_count == 1u, "and the server is held at the next look, not in ten minutes");
	/* Past the time what is known is asked again. */
	node_silent = 1;
	ncfg_main_holds_look(&holds, NULL, mounted, 1800u, fake);
	node_silent = 0;
	check(holds.held_count == 1u, "a mounted share's server is still held where the node went silent");
	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, mounted, 1860u, fake);
	check(was_asked("add hostup " NAS_KEY " netcfgd_nfs 900") && asked_like("remove hostup") == 0u,
	    "and renewed when it answers again, never let go");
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
	ncfg_main_holds_look(&holds, NULL, one, 1000u, fake);
	asked_count = 0;
	ncfg_main_holds_look(&holds, NULL, one, 1100u, fake);
	check(asked_like("set setting") == 0u, "unchanged addresses are not written again");
	ncfg_main_holds_look(&holds, NULL, two, 1200u, fake);
	check(was_asked("set setting host netcfgd/addresses 10.1.0.5 fd00::5"),
	    "a new one is, whole");
	ncfg_observed_free(one);
	ncfg_observed_free(two);
}

static ncfg_observed_t *named(const char *hostname)
{
	char             text[512];
	char             message[256] = "";
	ncfg_observed_t *observed;

	(void)snprintf(text, sizeof(text), "{\"hostname\":\"%s\",\"links\":[],\"addresses\":[]}",
	    hostname);
	observed = ncfg_observed_read(text, strlen(text), message, sizeof(message));
	if (!observed) {
		printf("  fixture observation did not read: %s\n", message);
	}
	return observed;
}

/* 10.1042: `in_use { nfs = false }` holds nothing up, and lets go of what it
 * held. */
static void nfs_not_counted_holds_nothing(void)
{
	static const char text[] =
	    "{\"schema_version\":{\"major\":1,\"minor\":1},\"generated_by\":\"holds_test\","
	    "\"globals\":{\"in_use\":{\"nfs\":false}},\"devices\":[],\"interfaces\":[],"
	    "\"networks\":[]}";
	char              message[256] = "";
	ncfg_document_t  *off = ncfg_document_read(text, strlen(text), message, sizeof(message));
	ncfg_observed_t  *mounted = machine(",\"in_use\":[\"nfs mount from 10.1.0.1\"]", "");
	ncfg_main_holds_t holds;

	memset(&holds, 0, sizeof(holds));
	ncfg_main_holds_look(&holds, NULL, mounted, 1000u, fake);
	check(holds.held_count == 1u, "with nfs counted, a mount holds its server");
	asked_count = 0;
	ncfg_main_holds_look(&holds, off, mounted, 1100u, fake);
	check(off && holds.held_count == 0u && was_asked("remove hostup " NAS_KEY " netcfgd_nfs") &&
	        asked_like("add hostup") == 0u,
	    "  and with it not counted, the hold is let go and none is written");
	ncfg_document_free(off);
	ncfg_observed_free(mounted);
}

/* 10.1042: the estate's operators who changed this machine lately, where the
 * estate reaches each, for the observation. */
static void an_operator_is_said_where_the_estate_reaches_them(void)
{
	ncfg_main_ask_t ask;
	char            text[512];
	size_t          at;

	memset(&ask, 0, sizeof(ask));
	for (at = 0; at < 32u; at++) {
		ask.operators[0].key[at] = 0x03;
	}
	ask.operators[0].at = 1000u;
	ask.operator_count = 1u;
	check(ncfg_main_operators_text(&ask, 1100u, text, sizeof(text), fake) &&
	        strcmp(text, "10.0.0.15:48090 dl180g6-03\n") == 0,
	    "an operator who changed this machine is said by where the estate reaches them");
	check(ncfg_main_operators_text(&ask, 1700u, text, sizeof(text), fake) && text[0] == '\0',
	    "  and ten minutes after their last change, not at all");

	/* 10.1138: a name past ASCII, escaped as fuzznet's list writes it, is said as
	 * the name; one with an override in it, which would read as another's, is
	 * the key's start. */
	for (at = 0; at < 32u; at++) {
		ask.operators[1].key[at] = 0x01;
	}
	ask.operators[1].at = 1000u;
	ask.operator_count = 2u;
	siblings = "ok 2 0 " BACKUP_KEY ",10.0.0.15:48090,paired,3,%c3%85sas%20telefon%20\xf0\x9f\x93\xb1 "
	    NAS_KEY ",10.0.0.11:48090,paired,2,%e2%80%aemallory\n";
	check(ncfg_main_operators_text(&ask, 1100u, text, sizeof(text), fake) &&
	        strcmp(text, "10.0.0.15:48090 \xc3\x85sas telefon \xf0\x9f\x93\xb1\n"
	                     "10.0.0.11:48090 0101010101010101\n") == 0,
	    "  a name past ASCII is said as it is, and one that hides is the key's start");
	siblings = NULL;
}

static void the_host_is_named_where_nobody_named_it(void)
{
	ncfg_main_name_t name;
	ncfg_observed_t *nas = named("dl180g6-01.example");
	ncfg_observed_t *renamed = named("nas");

	memset(&name, 0, sizeof(name));
	host_name[0] = netcfgd_name[0] = '\0';
	ncfg_main_name_look(&name, nas, 1000u, fake);
	check(strcmp(host_name, "dl180g6-01") == 0 && strcmp(netcfgd_name, "dl180g6-01") == 0,
	    "an unnamed host is named its hostname, the domain left off");
	asked_count = 0;
	ncfg_main_name_look(&name, nas, 1100u, fake);
	check(asked_count == 0u, "and once named, nothing is asked again");

	memset(&name, 0, sizeof(name));
	ncfg_main_name_look(&name, renamed, 2000u, fake);
	check(strcmp(host_name, "nas") == 0, "a name netcfgd wrote follows the hostname");

	memset(&name, 0, sizeof(name));
	(void)snprintf(host_name, sizeof(host_name), "my%%20NAS");
	ncfg_main_name_look(&name, nas, 3000u, fake);
	check(strcmp(host_name, "my%20NAS") == 0 && strcmp(netcfgd_name, "nas") == 0,
	    "a name somebody else set is left as it is");

	/* 10.1138: one past ASCII as well, which is what fuzznet now carries. */
	memset(&name, 0, sizeof(name));
	(void)snprintf(host_name, sizeof(host_name), "%%c3%%85sas%%20telefon");
	ncfg_main_name_look(&name, nas, 4000u, fake);
	check(strcmp(host_name, "%c3%85sas%20telefon") == 0 && strcmp(netcfgd_name, "nas") == 0,
	    "  and so is one past ASCII");
	ncfg_observed_free(nas);

	/* A hostname fuzznet would refuse as a name is not offered to it, and one
	 * it takes is written escaped. */
	nas = named("a-hostname-of-more-than-thirty-two-bytes");
	memset(&name, 0, sizeof(name));
	host_name[0] = netcfgd_name[0] = '\0';
	asked_count = 0;
	ncfg_main_name_look(&name, nas, 5000u, fake);
	check(host_name[0] == '\0' && asked_like("set setting") == 0u,
	    "a hostname past 32 bytes is not written as the host's name");
	ncfg_observed_free(nas);
	nas = named("files%office");
	memset(&name, 0, sizeof(name));
	ncfg_main_name_look(&name, nas, 6000u, fake);
	check(strcmp(host_name, "files%25office") == 0 && strcmp(netcfgd_name, "files%25office") == 0,
	    "and one with a `%` in it is written escaped");
	ncfg_observed_free(nas);
	ncfg_observed_free(renamed);
	host_name[0] = netcfgd_name[0] = '\0';
}

int main(void)
{
	a_client_holds_its_server_while_mounted();
	a_server_holds_itself_while_a_client_is_connected();
	a_server_outside_the_estate_is_not_held();
	a_refused_hold_is_tried_again();
	a_silent_node_lets_go_of_nothing();
	the_addresses_are_published_when_they_change();
	the_host_is_named_where_nobody_named_it();
	nfs_not_counted_holds_nothing();
	an_operator_is_said_where_the_estate_reaches_them();
	printf("holds_test: %d of %d checks failed\n", failures, checks);
	return failures ? 1 : 0;
}
