/*
 * diagnose_test.c -- "why is there no internet?", one case for each step it
 * can break at (project.md 10.1152).
 *
 * Every case is an observation as the daemon writes it and a document as a
 * person does, put through `ncfg_observe_derive`, so that what is tested is
 * the answer a client is sent. Each asserts the step, the interface and a
 * piece of the words, since the words are what the reader gets.
 */
#include "ncfg/base.h"
#include "ncfg/document.h"
#include "ncfg/lower.h"
#include "ncfg/netlink.h"
#include "ncfg/observe.h"
#include "ncfg/observed.h"
#include "ncfg/parse.h"

#include "testdir.h"

#include <arpa/inet.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
static int failures;

static int check(int condition, const char *what)
{
	checks++;
	printf("%-76s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static ncfg_document_t *document_of(const char *text)
{
	ncfg_ast_file_t *file = NULL;
	ncfg_source_t    source;
	ncfg_document_t *document = NULL;
	char             message[NCFG_ERROR_MAX];

	if (!text) {
		return NULL;
	}
	message[0] = '\0';
	if (ncfg_parse(text, strlen(text), &file, NULL, message, sizeof(message))) {
		source.name = "netcfgd.conf";
		source.file = file;
		document = ncfg_compile(&source, 1u, ncfg_hook_sink_unwritten(), NULL, message,
		    sizeof(message));
		ncfg_ast_file_free(file);
	}
	if (!document) {
		printf("  the document did not compile: %s\n", message);
		failures++;
	}
	return document;
}

/* One case: what the machine has, as members of an observation's object, and
 * what the answer has to be. INTERFACE NULL is an answer about none. */
static void answers(const char *what, const char *config, const char *body, int step,
    const char *interface, const char *words, const char *advice)
{
	char                    message[NCFG_ERROR_MAX];
	ncfg_document_t        *document = document_of(config);
	ncfg_observed_t        *observed;
	const ncfg_diagnosis_t *found = NULL;
	char                   *text = malloc(strlen(body) + 3u);

	if (!text) {
		exit(1);
	}
	(void)sprintf(text, "{%s}", body);
	message[0] = '\0';
	observed = ncfg_observed_read(text, strlen(text), message, sizeof(message));
	free(text);
	if (observed && ncfg_observe_derive(observed, document, message, sizeof(message)) &&
	    observed->connectivity) {
		found = observed->connectivity->diagnosis;
	}
	if (!check(found && found->step == step &&
	        (interface ? found->interface && strcmp(found->interface, interface) == 0
	                   : !found->interface) &&
	        strstr(found->what, words) && strstr(found->advice, advice), what)) {
		printf("    %s\n    %s on %s: %s\n    %s\n", message,
		    found ? ncfg_step_name(found->step) : "no answer",
		    found && found->interface ? found->interface : "none", found ? found->what : "",
		    found ? found->advice : "");
	}
	ncfg_observed_free(observed);
	ncfg_document_free(document);
}

/* A link, with what is in REST between its name and its end. */
#define LINK(name, index, up, carrier, rest) \
	"{\"name\":\"" name "\",\"index\":" #index ",\"kind\":\"\",\"mtu\":1500,\"up\":" #up \
	",\"carrier\":" #carrier ",\"ownership\":\"unknown\"" rest "}"
#define WIRELESS ",\"wireless\":true"
#define ON(interface, address) \
	"{\"interface\":\"" interface "\",\"address\":\"" address "\",\"ownership\":\"ours\"}"
#define VIA(interface, router) \
	"{\"interface\":\"" interface "\",\"destination\":\"default\",\"via\":\"" router \
	"\",\"ownership\":\"ours\"}"
#define RUNS(kind, interface) \
	"{\"kind\":\"" kind "\",\"interface\":\"" interface "\",\"running\":true}"

#define WIRED "interface eth0 {\n\tconfig = \"dhcp\"\n}\n"
#define LAPTOP WIRED "interface wlan0 {\n\tconfig = \"dhcp\"\n}\n" \
	"network home {\n\twifi { open = true }\n}\n"

/* A machine that has everything a client can see: the rest take one away. */
#define WORKING_LINK "\"links\":[" LINK("eth0", 2, true, true, "") "]"
#define WORKING_ADDRESS ",\"addresses\":[" ON("eth0", "192.168.1.10/24") "]"
#define WORKING_ROUTE ",\"routes\":[" VIA("eth0", "192.168.1.1") "]"
#define WORKING_SERVER ",\"has_nameserver\":true,\"nameservers\":[\"192.168.1.1\"]"
#define WORKING WORKING_LINK WORKING_ADDRESS WORKING_ROUTE WORKING_SERVER

static void the_link_itself(void)
{
	answers("a machine with no adapter at all", NULL, "\"links\":[]", NCFG_STEP_INTERFACE, NULL,
	    "no network adapter", "Plug one in");
	answers("an adapter the configuration names and the machine has not", WIRED,
	    "\"links\":[]", NCFG_STEP_INTERFACE, "eth0", "is not there", "plug it in");
	answers("a cable that is out", WIRED,
	    "\"links\":[" LINK("eth0", 2, true, false, "") "]", NCFG_STEP_LINK, "eth0",
	    "the cable is out", "Push the cable in");
	answers("a cable that is out, its address and route left standing", WIRED,
	    "\"links\":[" LINK("eth0", 2, true, false, "") "]" WORKING_ADDRESS WORKING_ROUTE,
	    NCFG_STEP_LINK, "eth0", "the cable is out", "Push the cable in");
	answers("an interface that is off", WIRED,
	    "\"links\":[" LINK("eth0", 2, false, false, "") "]", NCFG_STEP_LINK, "eth0",
	    "is turned off", "ncfg plan");
	answers("a radio switched off by a key", LAPTOP, "\"links\":["
	    LINK("eth0", 2, true, false, "") ","
	    LINK("wlan0", 3, false, false, WIRELESS
	        ",\"rfkill\":{\"switch\":\"rfkill0\",\"soft\":true,\"hard\":false}") "]",
	    NCFG_STEP_RADIO, "wlan0", "is switched off", "flight mode");
	answers("a radio switched off by the machine's own switch", LAPTOP, "\"links\":["
	    LINK("wlan0", 3, false, false, WIRELESS
	        ",\"rfkill\":{\"switch\":\"rfkill0\",\"soft\":false,\"hard\":true}") "]",
	    NCFG_STEP_RADIO, "wlan0", "is switched off", "on the machine itself");
}

static void the_wireless_network(void)
{
	answers("a radio in range of nothing it knows, beside a cable that is out", LAPTOP,
	    "\"links\":[" LINK("eth0", 2, true, false, "") ","
	    LINK("wlan0", 3, true, false, WIRELESS) "]", NCFG_STEP_ASSOCIATION, "wlan0",
	    "joined none of the networks it knows", "Move closer");
	answers("a wrong password, which the supplicant gave up on", LAPTOP,
	    "\"links\":[" LINK("wlan0", 3, true, false, WIRELESS ",\"given_up\":[\"home\"]") "]",
	    NCFG_STEP_ASSOCIATION, "wlan0", "home failed again and again, most often for a wrong "
	    "password", "Enter the network's password again");
	answers("a wrong password, on netcfgd's own station", LAPTOP,
	    "\"links\":[" LINK("wlan0", 3, true, false, WIRELESS) "],\"backends\":[{\"kind\":"
	    "\"station\",\"interface\":\"wlan0\",\"running\":true,\"said\":"
	    "\"ended no-keys: no answer to message 2\"}]",
	    NCFG_STEP_ASSOCIATION, "wlan0", "wrong password", "Enter the network's password again");
	answers("a radio with no network chosen", "interface wlan0 {\n\tconfig = \"dhcp\"\n}\n",
	    "\"links\":[" LINK("wlan0", 3, true, false, WIRELESS) "]", NCFG_STEP_ASSOCIATION,
	    "wlan0", "no network has been chosen", "Choose a network");
}

static void the_address_and_the_route(void)
{
	answers("a DHCP request nobody answers", WIRED, WORKING_LINK
	    ",\"addresses\":[" ON("eth0", "fe80::1/64") "," ON("eth0", "169.254.7.7/16") "]"
	    ",\"backends\":[" RUNS("dhcp4", "eth0") "]", NCFG_STEP_ADDRESS, "eth0",
	    "has given it no address", "turn the router off and on");
	answers("a lease wanted and nobody asking for one", WIRED, WORKING_LINK,
	    NCFG_STEP_ADDRESS, "eth0", "nothing is asking for one", "ncfg apply");
	answers("a link the configuration gives no address", "interface eth0 {\n}\n", WORKING_LINK,
	    NCFG_STEP_ADDRESS, "eth0", "the configuration gives it no address", "config = \"dhcp\"");
	/* A modem's own configuration keeps it offline (10.1197), which is neither
	 * the cable's fault nor the network's. */
	answers("a modem kept from another operator's network",
	    "device wwan0 {\n\tmodem {\n\t\troaming = false\n\t}\n}\n"
	    "interface wwan0 {\n\tconfig = \"dhcp\"\n}\n",
	    "\"links\":[" LINK("wwan0", 2, true, false, "") "]"
	    ",\"reports\":[{\"interface\":\"wwan0\",\"addresses\":[],\"gateways\":[],"
	    "\"nameservers\":[],\"roaming\":\"held\"}]", NCFG_STEP_LINK, "wwan0",
	    "another operator's network", "roaming = true");
	answers("a lease that names no router", WIRED, WORKING_LINK WORKING_ADDRESS,
	    NCFG_STEP_ROUTE, "eth0", "knows no router", "named no router");
	answers("an address written by hand without a router",
	    "interface eth0 {\n\tconfig = \"192.168.1.10/24\"\n}\n", WORKING_LINK WORKING_ADDRESS,
	    NCFG_STEP_ROUTE, "eth0", "knows no router", "default via");
	answers("a machine whose job is its own network is not told it lacks a router",
	    "global {\n\tconnectivity {\n\t\trequires = \"address\"\n\t}\n}\n" WIRED,
	    WORKING_LINK WORKING_ADDRESS WORKING_SERVER, NCFG_STEP_NONE, "eth0",
	    "Nothing is wrong that can be seen", "Not checked");
	/* The LAN has an address and no way out, as it should: got furthest, and
	 * not what keeps a router offline. */
	answers("a router whose uplink's cable is out is told of the uplink",
	    WIRED "interface lan0 {\n\tconfig = \"10.0.0.1/24\"\n}\n",
	    "\"links\":[" LINK("eth0", 2, true, false, "") "," LINK("lan0", 3, true, true, "") "]"
	    ",\"addresses\":[" ON("lan0", "10.0.0.1/24") "]", NCFG_STEP_LINK, "eth0",
	    "the cable is out", "Push the cable in");
	answers("and so is one nobody has configured, by what serves on the LAN", NULL,
	    "\"links\":[" LINK("eth0", 2, true, false, "") "," LINK("lan0", 3, true, true, "") "]"
	    ",\"addresses\":[" ON("lan0", "10.0.0.1/24") "],\"backends\":["
	    RUNS("dhcp_server", "lan0") "]", NCFG_STEP_LINK, "eth0", "the cable is out",
	    "Push the cable in");
}

static void past_the_link(void)
{
	answers("a router that does not answer", WIRED, WORKING ",\"unanswered\":[\"192.168.1.1\"]",
	    NCFG_STEP_ROUTER, "eth0", "The router at 192.168.1.1 does not answer",
	    "turn it off and on");
	answers("an IPv6 router's silence is not the IPv4 one's", WIRED, WORKING_LINK
	    WORKING_ADDRESS WORKING_SERVER ",\"routes\":[" VIA("eth0", "192.168.1.1") ","
	    VIA("eth0", "fe80::9") "],\"unanswered\":[\"fe80::9\"]", NCFG_STEP_NONE, "eth0",
	    "Nothing is wrong that can be seen", "Not checked");
	answers("no name server", WIRED, WORKING_LINK WORKING_ADDRESS WORKING_ROUTE
	    ",\"has_nameserver\":false", NCFG_STEP_RESOLVER, "eth0", "has no name server",
	    "disconnect and connect again");
	answers("a name server that does not answer", WIRED, WORKING_LINK WORKING_ADDRESS
	    WORKING_ROUTE ",\"has_nameserver\":true,\"nameservers\":[\"192.168.1.53\"]"
	    ",\"unanswered\":[\"192.168.1.53\"]", NCFG_STEP_RESOLVER, "eth0",
	    "The name server at 192.168.1.53 does not answer", "set another name server");
	answers("one of two name servers silent is not none", WIRED, WORKING_LINK WORKING_ADDRESS
	    WORKING_ROUTE ",\"has_nameserver\":true,\"nameservers\":[\"192.168.1.53\",\"9.9.9.9\"]"
	    ",\"unanswered\":[\"192.168.1.53\"]", NCFG_STEP_NONE, "eth0",
	    "Nothing is wrong that can be seen", "Not checked");
	answers("a sign-in page in the way", "device wlan0 {\n\twifi {\n\t\tportal_check = "
	    "\"http://example.com/generate_204\"\n\t}\n}\n" LAPTOP,
	    "\"links\":[" LINK("wlan0", 3, true, true, WIRELESS ",\"network\":\"home\"") "]"
	    ",\"addresses\":[" ON("wlan0", "10.0.0.5/24") "],\"routes\":[" VIA("wlan0", "10.0.0.1")
	    "],\"hook_state\":[{\"interface\":\"wlan0\",\"phase\":\"portal\",\"value\":\"portal\"}]",
	    NCFG_STEP_PORTAL, "wlan0", "home wants you to sign in before anything gets through",
	    "Open http://example.com/generate_204");
	answers("the operator's own check failing, in its own words on one line", WIRED,
	    "\"links\":[" LINK("eth0", 2, true, true, ",\"reachable\":false,\"probe_detail\":"
	    "\"no reply\\nfrom 192.0.2.1\"") "]" WORKING_ADDRESS WORKING_ROUTE WORKING_SERVER,
	    NCFG_STEP_PROBE, "eth0", "no reply from 192.0.2.1", "ask the provider");
	answers("and so where the failing check took the route away", WIRED,
	    "\"links\":[" LINK("eth0", 2, true, true, ",\"reachable\":false") "]" WORKING_ADDRESS,
	    NCFG_STEP_PROBE, "eth0", "it did not say why", "ask the provider");
	answers("the lowest broken step is named, and not the ones it breaks", WIRED,
	    "\"links\":[" LINK("eth0", 2, true, true, ",\"reachable\":false") "]" WORKING_ADDRESS
	    WORKING_ROUTE ",\"has_nameserver\":false,\"unanswered\":[\"192.168.1.1\"]",
	    NCFG_STEP_ROUTER, "eth0", "does not answer", "turn it off and on");
}

static void nothing_seen_broken(void)
{
	/* 0061 and 0095: no address is asked that nobody named, so what was not
	 * looked at is said rather than "the internet works". */
	answers("nothing broken says what was not checked", WIRED, WORKING, NCFG_STEP_NONE, "eth0",
	    "has an address, a router (192.168.1.1) and a name server",
	    "Not checked: whether anything past the router answers");
	answers("and says less where the operator's own check gets through", WIRED,
	    "\"links\":[" LINK("eth0", 2, true, true, ",\"reachable\":true") "]" WORKING_ADDRESS
	    WORKING_ROUTE WORKING_SERVER, NCFG_STEP_NONE, "eth0", "the check its configuration "
	    "names gets through", "one page or program");
}

/* A neighbour message with STATE and, where CACHE is given, its times. */
static size_t neighbour(unsigned char *out, uint16_t state, const struct nda_cacheinfo *cache)
{
	struct ndmsg  head;
	struct rtattr attribute;
	size_t        length = NLMSG_ALIGN(sizeof(head));

	memset(&head, 0, sizeof(head));
	head.ndm_family = AF_INET;
	head.ndm_state = state;
	memcpy(out, &head, sizeof(head));
	if (cache) {
		attribute.rta_type = NDA_CACHEINFO;
		attribute.rta_len = (unsigned short)RTA_LENGTH(sizeof(*cache));
		memcpy(out + length, &attribute, sizeof(attribute));
		memcpy(out + length + RTA_LENGTH(0), cache, sizeof(*cache));
		length += RTA_LENGTH(sizeof(*cache));
	}
	return length;
}

static void what_the_neighbour_table_says(void)
{
	unsigned char        bytes[128];
	struct nda_cacheinfo cache;

	memset(&cache, 0, sizeof(cache));
	check(ncfg_dump_neighbour_silent(bytes, neighbour(bytes, NUD_FAILED, NULL)),
	    "a neighbour the kernel gave up on is silent");
	check(!ncfg_dump_neighbour_silent(bytes, neighbour(bytes, NUD_REACHABLE, NULL)) &&
	        !ncfg_dump_neighbour_silent(bytes, neighbour(bytes, NUD_STALE, NULL)),
	    "  one that answered, or did a while ago, is not");
	/* As the kernel makes a new one: confirmed 60 s before it was made. */
	cache.ndm_confirmed = 6000;
	check(!ncfg_dump_neighbour_silent(bytes, neighbour(bytes, NUD_INCOMPLETE, &cache)),
	    "  nor one first asked for this moment");
	cache.ndm_confirmed = 6100;
	cache.ndm_updated = 100;
	check(ncfg_dump_neighbour_silent(bytes, neighbour(bytes, NUD_INCOMPLETE, &cache)),
	    "  one asked for a second ago is, since a link answers in milliseconds");
	cache.ndm_confirmed = 6400;
	cache.ndm_updated = 0;
	check(ncfg_dump_neighbour_silent(bytes, neighbour(bytes, NUD_INCOMPLETE, &cache)),
	    "  and so is one asked for again after it was given up on");
	check(!ncfg_dump_neighbour_silent(bytes, 4u) && !ncfg_dump_neighbour_silent(NULL, 0u),
	    "  and a message too short to be one says nothing");
}

/* The resolver file, by what the observation holds after it. */
static void what_the_resolver_file_says(const char *base)
{
	ncfg_observed_t *observed;
	char             path[600];
	char             message[NCFG_ERROR_MAX];
	FILE            *file;

	(void)snprintf(path, sizeof(path), "%s/resolv.conf", base);
	observed = ncfg_observed_new(NULL, 0);
	check(observed && ncfg_observe_way_out_from(NULL, "", observed, message, sizeof(message)) &&
	        !observed->has_nameserver.has, "no resolver file named says nothing of servers");
	check(observed && ncfg_observe_way_out_from(NULL, path, observed, message,
	        sizeof(message)) && observed->has_nameserver.has && !observed->has_nameserver.value,
	    "one that is not there is a machine with none");
	ncfg_observed_free(observed);
	file = fopen(path, "w");
	if (!file) {
		check(0, "a resolver file to read");
		return;
	}
	(void)fputs("# nameserver 192.0.2.9\nsearch example.org\nnameserver \x1b[31mred\n"
	    "nameserver 192.0.2.1\n nameserver fe80::1%wlan0\nnameserver 192.0.2.2\n"
	    "nameserver 192.0.2.3\n", file);
	(void)fclose(file);
	observed = ncfg_observed_new(NULL, 0);
	check(observed && ncfg_observe_way_out_from(NULL, path, observed, message,
	        sizeof(message)) && observed->has_nameserver.has && observed->has_nameserver.value &&
	        observed->nameserver_count == 3u &&
	        strcmp(observed->nameservers[0], "192.0.2.1") == 0 &&
	        strcmp(observed->nameservers[1], "fe80::1") == 0 &&
	        strcmp(observed->nameservers[2], "192.0.2.2") == 0,
	    "the first three addresses are its servers, and what is no address is not one");
	ncfg_observed_free(observed);
	(void)remove(path);
}

int main(void)
{
	const char *base = testdir_make("diagnose");

	the_link_itself();
	the_wireless_network();
	the_address_and_the_route();
	past_the_link();
	nothing_seen_broken();
	what_the_neighbour_table_says();
	what_the_resolver_file_says(base);
	testdir_remove(base);
	printf("diagnose_test: %d check(s), %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
