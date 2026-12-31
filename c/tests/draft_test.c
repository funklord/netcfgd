/*
 * draft_test.c -- `ncfg draft`: the configuration of a machine that runs, from
 * its observation (project.md 10.966).
 *
 * The first case is ml350g6-01 on the day it was asked: a lease on eth0, a
 * spanning-tree bridge with a chosen address over two 56 Gb/s ports, Docker's
 * bridge, and ConnMan's own nameserver in resolv.conf. Every draft here is
 * compiled.
 */
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/config.h"
#include "ncfg/draft.h"
#include "ncfg/hooks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

#define LINK(name, rest) \
	"{\"name\":\"" name "\",\"index\":7,\"up\":true,\"carrier\":true,\"mtu\":1500" rest "}"
#define ADDRESS(name, cidr, rest) \
	"{\"interface\":\"" name "\",\"address\":\"" cidr "\",\"ownership\":\"foreign\"" rest "}"
#define ROUTE(name, to, via, rest) \
	"{\"interface\":\"" name "\",\"destination\":\"" to "\",\"via\":\"" via \
	"\",\"ownership\":\"foreign\"" rest "}"

static char *draft(const char *json, const ncfg_draft_facts_t *facts, ncfg_draft_t *said)
{
	char             err[NCFG_ERROR_MAX] = "";
	ncfg_observed_t *observed = ncfg_observed_read(json, strlen(json), err, sizeof(err));
	ncfg_buf_t       text;
	char            *out = NULL;

	if (!observed) {
		printf("the fixture does not read: %s\n", err);
		failures++;
		return NULL;
	}
	ncfg_buf_init(&text, 0);
	if (ncfg_draft_make(observed, facts, said, err, sizeof(err))) {
		ncfg_draft_print(said, &text);
		out = ncfg_buf_take(&text, NULL);
	}
	ncfg_buf_free(&text);
	ncfg_observed_free(observed);
	return out;
}

static ncfg_document_t *compiled(const char *text)
{
	char                  err[NCFG_ERROR_MAX] = "";
	char                  name[] = "draft";
	char                 *copy = strdup(text);
	ncfg_config_file_t    file;
	ncfg_config_sources_t sources = { .at = &file, .count = 1u, .capacity = 1u };
	ncfg_document_t      *document;

	file.name = name;
	file.text = copy;
	file.length = strlen(text);
	document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, err, sizeof(err));
	if (!document) {
		printf("%s\n---\n%s\n", text, err);
	}
	free(copy);
	return document;
}

static int has(const char *text, const char *what)
{
	return text && strstr(text, what) != NULL;
}

static const char ml350[] =
    "{\"links\":["
    LINK("lo", "") ","
    LINK("eth0", ",\"mac\":\"1c:c1:de:f0:5e:4a\",\"wol\":32,\"wol_supported\":63") ","
    LINK("eth1", ",\"mac\":\"1c:c1:de:f0:5e:4b\"") ","
    "{\"name\":\"eth2\",\"index\":4,\"up\":true,\"carrier\":false,\"mtu\":9000,"
    "\"mac\":\"50:6b:4b:4f:6a:d1\",\"master\":\"br-storage\",\"autoneg\":true,"
    "\"advertised_speed\":56000,\"speed_restricted\":true},"
    "{\"name\":\"eth3\",\"index\":5,\"up\":true,\"carrier\":true,\"mtu\":9000,"
    "\"mac\":\"50:6b:4b:4f:6a:d2\",\"master\":\"br-storage\",\"autoneg\":true,"
    "\"advertised_speed\":56000,\"speed_restricted\":true},"
    LINK("docker0", ",\"kind\":\"bridge\"") ","
    LINK("bond0", ",\"kind\":\"bond\",\"bond\":{\"mode\":\"balance-rr\"}") ","
    LINK("br-0123456789ab", ",\"kind\":\"bridge\"") ","
    "{\"name\":\"br-storage\",\"index\":9,\"kind\":\"bridge\",\"up\":true,\"carrier\":true,"
    "\"mtu\":9000,\"mac\":\"50:6b:4b:4f:6a:d2\",\"bridge\":{\"stp\":true,\"forward_delay\":4,"
    "\"hello_time\":2,\"max_age\":6,\"ageing_time\":300,\"priority\":32768,"
    "\"vlan_filtering\":false}}"
    "],\"addresses\":["
    ADDRESS("lo", "127.0.0.1/8", "") ","
    ADDRESS("eth0", "10.0.0.3/16", ",\"leased\":true") ","
    ADDRESS("eth0", "fe80::1/64", "") ","
    ADDRESS("docker0", "172.17.0.1/16", "") ","
    ADDRESS("br-storage", "10.1.0.5/24", "")
    "],\"routes\":["
    ROUTE("eth0", "default", "10.0.0.1", ",\"proto\":3")
    "]}";

/* Kept: one file a link, under the names the window writes them by, compiled
 * from the directory as the daemon will; and never over a configuration. */
static void test_stored(const ncfg_draft_t *said)
{
	static const char *const names[] = { "50-dns", "device-br-storage", "interface-br-storage",
		"device-eth0", "interface-eth0", "device-eth2", "device-eth3" };
	char                  dir[] = "/tmp/netcfgd-c-draft-XXXXXX";
	char                  path[200];
	char                  err[NCFG_ERROR_MAX] = "";
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document = NULL;
	size_t                at, found = 0;

	if (!mkdtemp(dir)) {
		check(0, "a scratch directory");
		return;
	}
	check(ncfg_draft_store(said, dir, err, sizeof(err)), "it is kept in an empty directory");
	for (at = 0; at < sizeof(names) / sizeof(names[0]); at++) {
		(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", dir, names[at]);
		found += access(path, R_OK) == 0;
	}
	check(found == sizeof(names) / sizeof(names[0]) && found == said->file_count,
	    "  one file a block, named as the window names it");
	if (ncfg_config_load(dir, &sources, err, sizeof(err))) {
		document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, err,
		    sizeof(err));
	}
	check(document && document->interface_count == 2u, "  and the daemon compiles the directory");
	if (!document) {
		printf("  %s\n", err);
	}
	ncfg_document_free(document);
	ncfg_config_sources_free(&sources);
	check(!ncfg_draft_store(said, dir, err, sizeof(err)) && strstr(err, "first"),
	    "  and a second is refused, there being a configuration now");
	for (at = 0; at < sizeof(names) / sizeof(names[0]); at++) {
		(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", dir, names[at]);
		(void)unlink(path);
	}
	(void)snprintf(path, sizeof(path), "%s/netcfgd.conf", dir);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/conf.d", dir);
	(void)rmdir(path);
	check(rmdir(dir) == 0, "  and nothing else was left in it");
}

static void test_ml350(void)
{
	ncfg_draft_facts_t facts;
	ncfg_draft_t       said;
	ncfg_document_t   *document;
	char              *text;

	memset(&facts, 0, sizeof(facts));
	facts.connman = 1;
	facts.server_count = 2;
	(void)snprintf(facts.servers[0], sizeof(facts.servers[0]), "::1");
	(void)snprintf(facts.servers[1], sizeof(facts.servers[1]), "127.0.0.1");
	text = draft(ml350, &facts, &said);
	check(text && said.addressed == 2u && said.uplink_missing[0] == '\0',
	    "ml350: two interfaces are written, and the way out is one of them");
	check(has(text, "interface eth0 {\n\tconfig = \"dhcp\"\n\tdns { }"),
	    "its lease is a lease, and brings the nameservers");
	check(has(text, "mode = \"write_resolv_conf\""),
	    "ConnMan's nameserver goes with ConnMan, so netcfgd writes the file");
	check(has(text, "\tmac = \"50:6b:4b:4f:6a:d2\"\n\tbridge {\n"
	    "\t\tmembers = [\"eth2\", \"eth3\"]\n\t\tstp = true\n\t\tforward_delay = 4\n"
	    "\t\tmax_age = 6\n\t}"),
	    "the bridge keeps its chosen address and what differs from a bridge's own");
	check(has(text, "device eth2 {\n\tmtu = 9000\n") && has(text, "\t\tspeed = 56000\n"),
	    "its ports keep their frame size and the speed they were told");
	check(has(text, "# docker0: Docker's") && has(text, "# br-0123456789ab: Docker's") &&
	    !has(text, "interface docker0"), "Docker's bridges are named and left to it");
	check(has(text, "# bond0: no address and nothing in it") && !has(text, "device bond0"),
	    "the bond the kernel makes by itself is not written down");
	check(has(text, "# eth1: no address"), "a port with nothing on it is named");
	check(has(text, "device eth0 {\n\t# It wakes by these, and its estate may wake it so.\n"
	    "\tethtool {\n\t\twol = \"g\"\n\t}\n}"),
	    "Wake-on-LAN that is on is written down, so the estate may wake the machine");
	check(!has(text, "device eth1 {"), "  and a port with it off gets no block for it");
	document = text ? compiled(text) : NULL;
	check(document != NULL, "and it compiles");
	ncfg_document_free(document);
	free(text);
	test_stored(&said);
	ncfg_draft_free(&said);
}

static void test_static(void)
{
	ncfg_draft_facts_t facts;
	ncfg_draft_t       said;
	ncfg_document_t   *document;
	char              *text;

	memset(&facts, 0, sizeof(facts));
	facts.server_count = 1;
	(void)snprintf(facts.servers[0], sizeof(facts.servers[0]), "192.0.2.53");
	(void)snprintf(facts.search, sizeof(facts.search), "example.com \"x lab.example.com");
	text = draft("{\"links\":[" LINK("bond0", ",\"kind\":\"bond\",\"bond\":{\"mode\":\"802.3ad\","
	    "\"miimon\":100}") "," LINK("eth0", ",\"master\":\"bond0\"") ","
	    LINK("eth1", ",\"master\":\"bond0\"") "," LINK("lan.10", ",\"kind\":\"vlan\","
	    "\"parent\":\"bond0\",\"vlan\":{\"id\":10}") "],\"addresses\":["
	    ADDRESS("bond0", "192.0.2.10/24", "") "," ADDRESS("bond0", "2001:db8::10/64", "") ","
	    ADDRESS("lan.10", "198.51.100.1/24", "") "],\"routes\":["
	    ROUTE("bond0", "default", "192.0.2.1", ",\"proto\":3") ","
	    ROUTE("bond0", "203.0.113.0/24", "192.0.2.2", ",\"proto\":4,\"metric\":50") ","
	    ROUTE("bond0", "192.0.2.0/24", "192.0.2.10", ",\"proto\":2") "]}", &facts, &said);
	check(has(text, "\tconfig = [\n\t\t\"192.0.2.10/24\",\n\t\t\"2001:db8::10/64\",\n\t]"),
	    "fixed addresses of both families are a list");
	check(has(text, "\t\t\"default via 192.0.2.1\",\n\t\t\"203.0.113.0/24 via 192.0.2.2 metric 50\"")
	    && !has(text, "192.0.2.0/24 via"), "their routes are written, and the kernel's own not");
	check(has(text, "members = [\"eth0\", \"eth1\"]\n\t\tmode = \"802.3ad\"\n\t\tmiimon = 100") &&
	    has(text, "parent = \"bond0\"\n\t\tid = 10"), "a bond and a VLAN over it");
	check(has(text, "servers = [\"192.0.2.53\"]\n\t\tsearch = [\"example.com\", \"lab.example.com\"]"),
	    "with no lease the nameserver is written down, and a word that is no name is not");
	document = text ? compiled(text) : NULL;
	check(document != NULL, "and it compiles");
	ncfg_document_free(document);
	free(text);
	ncfg_draft_free(&said);
}

static void test_not_written(void)
{
	/* This machine's own cards are not the laptop's. */
	const int apart = setenv("NCFG_SYS_CLASS_NET", "/nonexistent", 1);

	ncfg_draft_facts_t facts;
	ncfg_draft_t       said;
	ncfg_document_t   *document;
	char              *text;

	check(apart == 0, "looked at apart from this machine");
	memset(&facts, 0, sizeof(facts));
	text = draft("{\"links\":[" LINK("wlan0", ",\"wireless\":true") "," LINK("eth0", "") ","
	    LINK("wg0", ",\"kind\":\"wireguard\"") "],\"addresses\":["
	    ADDRESS("wlan0", "192.0.2.7/24", ",\"leased\":true") ","
	    ADDRESS("wg0", "10.9.0.2/32", "") "],\"routes\":["
	    ROUTE("wlan0", "default", "192.0.2.1", "") "]}", &facts, &said);
	check(text && strcmp(said.uplink_missing, "wlan0") == 0 && said.addressed == 0u,
	    "a laptop on wifi: the way out is a network only its owner can write");
	check(said.uplink_is_radio && has(text, "mode = \"write_resolv_conf\"") && !has(text, "servers = "),
	    "  its nameservers are each network's, so the ones it has now are not written");
	check(has(text, "interface eth0 {\n\tconfig = \"dhcp\"\n\tdns { }") &&
	    has(text, "preference = 100"), "  and a cable put in later takes a lease, and the lead");
	check(has(text, "ncfg wifi add") && has(text, "# wg0: a WireGuard tunnel"),
	    "and what is missing is said, with how to write it");
	document = text ? compiled(text) : NULL;
	check(document != NULL, "and what is left compiles");
	ncfg_document_free(document);
	free(text);
	ncfg_draft_free(&said);
}

static void test_v6(void)
{
	ncfg_draft_facts_t facts;
	ncfg_draft_t       said;
	char              *text;

	memset(&facts, 0, sizeof(facts));
	facts.server_count = 1;
	(void)snprintf(facts.servers[0], sizeof(facts.servers[0]), "127.0.0.1");
	facts.dhcp_on_count = 1;
	(void)snprintf(facts.dhcp_on[0], sizeof(facts.dhcp_on[0]), "eth0");
	text = draft("{\"links\":[" LINK("eth0", "") "],\"addresses\":["
	    ADDRESS("eth0", "192.0.2.7/24", "") ","
	    ADDRESS("eth0", "2001:db8::7/128", ",\"leased\":true") ","
	    ADDRESS("eth0", "2001:db8::abcd/64", ",\"leased\":true,\"proto\":2") "]}", &facts, &said);
	check(has(text, "config = [\n\t\t\"dhcp\",\n\t\t\"slaac\",\n\t\t\"dhcp6\",\n\t]"),
	    "a client that marks nothing, a prefix a router advertised and a DHCPv6 address");
	check(has(text, "a resolver of its own (127.0.0.1)") && !has(text, "dns {"),
	    "a resolver on this machine that is not ConnMan's is left its file");
	free(text);
	ncfg_draft_free(&said);
}

int main(void)
{
	test_ml350();
	test_static();
	test_not_written();
	test_v6();
	printf("%s\n", failures ? "draft_test: FAILED" : "draft_test: all passed");
	return failures ? 1 : 0;
}
