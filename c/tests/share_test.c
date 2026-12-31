/*
 * share_test.c -- the internet shared over wifi: what is written, what it does
 * once compiled, and where it is refused (10.1163).
 *
 * The composer is asked with a compiled document and an observation, as the
 * daemon asks it. What it composes is then installed and compiled, because the
 * claim is not the text: it is that the document it makes has the access point,
 * the network, the translation and the rules, with what was there before.
 */
#include "ncfg/config.h"
#include "ncfg/daemon.h"
#include "ncfg/hooks.h"
#include "ncfg/linkset.h"
#include "ncfg/observed.h"

#include "testdir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%s %s\n", condition ? "ok  " : "FAIL", what);
	if (!condition) {
		failures++;
	}
}

static char config_dir[320];
static char factory_dir[320];
static char run_dir[320];

/* A link; MORE is members a radio has, `"access_point":true,` say. */
#define LINK(name, index, wireless, more) \
	"{\"name\":\"" name "\",\"index\":" #index ",\"kind\":\"\",\"wireless\":" wireless "," more \
	"\"up\":true,\"carrier\":true,\"mtu\":1500,\"offloads\":[],\"ownership\":\"unknown\"," \
	"\"private_key_loaded\":false}"
#define ROUTE(interface, destination, metric) \
	"{\"interface\":\"" interface "\",\"destination\":\"" destination "\",\"via\":\"192.168.1.1\"," \
	"\"metric\":" #metric ",\"ownership\":\"unknown\"}"
#define CAN    "\"access_point\":true,"
#define CANNOT "\"access_point\":false,"
#define CABLE  LINK("eth0", 1, "false", "")

/* A laptop on its cable, its radio joined too and ranking after it. */
#define LAPTOP "{\"links\":[" CABLE "," LINK("wlan0", 2, "true", CAN) "]," \
	"\"addresses\":[{\"interface\":\"eth0\",\"address\":\"192.168.60.7/22\"," \
	"\"ownership\":\"unknown\"}]," \
	"\"routes\":[" ROUTE("eth0", "default", 100) "," ROUTE("wlan0", "default", 3000) "," \
	ROUTE("eth0", "192.168.64.0/24", 0) "]}"
#define ON_WIFI "{\"links\":[" LINK("wlan0", 2, "true", CAN) "],\"routes\":[" \
	ROUTE("wlan0", "default", 3000) "]}"
#define NO_ACCESS_POINT "{\"links\":[" CABLE "," LINK("wlan0", 2, "true", CANNOT) "],\"routes\":[" \
	ROUTE("eth0", "default", 100) "]}"
#define SECOND_CAN "{\"links\":[" CABLE "," LINK("wlan0", 2, "true", CANNOT) "," \
	LINK("wlan1", 3, "true", CAN) "],\"routes\":[" ROUTE("eth0", "default", 100) "]}"
#define NO_WAY_OUT "{\"links\":[" CABLE "," LINK("wlan0", 2, "true", CAN) "]}"

static void path_of(const char *leaf, char *out, size_t out_size)
{
	(void)snprintf(out, out_size, "%s/conf.d/%s.conf", config_dir, leaf);
}

static void write_file(const char *leaf, const char *text)
{
	char  path[448];
	FILE *file;

	path_of(leaf, path, sizeof(path));
	file = fopen(path, "we");
	if (file) {
		(void)fputs(text, file);
		(void)fclose(file);
	}
}

static int holds(const char *leaf, const char *wanted)
{
	static char text[16384];
	char        path[448];
	size_t      got = 0;
	FILE       *file;

	path_of(leaf, path, sizeof(path));
	file = fopen(path, "re");
	if (file) {
		got = fread(text, 1, sizeof(text) - 1u, file);
		(void)fclose(file);
	}
	text[got] = '\0';
	return file != NULL && strstr(text, wanted) != NULL;
}

static int is_there(const char *leaf)
{
	return holds(leaf, "");
}

static void start_again(void)
{
	static const char *const leaves[] = { "interface-eth0", "interface-wlan0", "radio-wlan0",
		"linkset-uplink", "zone-guest", "zone-internet", "firewall", "access-point-Our-guests",
		"interface-wlan1", "by-hand" };
	size_t at;

	for (at = 0; at < sizeof(leaves) / sizeof(leaves[0]); at++) {
		char path[448];

		path_of(leaves[at], path, sizeof(path));
		(void)remove(path);
	}
	write_file("interface-eth0", "# The cable.\ninterface eth0 {\n\tconfig = \"dhcp\" # as given\n"
	    "\tpreference = 100\n}\n");
}

static ncfg_document_t *compiled(void)
{
	ncfg_config_sources_t sources = { NULL, 0, 0 };
	ncfg_document_t      *document = NULL;
	char                  err[NCFG_ERROR_MAX];

	if (ncfg_config_load_with_profile(factory_dir, config_dir, &sources, err, sizeof(err))) {
		document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, err,
		    sizeof(err));
	}
	if (!document) {
		printf("     does not compile: %s\n", err);
	}
	ncfg_config_sources_free(&sources);
	return document;
}

static int compose(const char *links, int guests, const char *radio, ncfg_share_t *out, char *err,
    size_t err_size)
{
	const ncfg_share_ask_t ask = { "Our guests", "correct horse", guests, radio };
	ncfg_document_t       *document = compiled();
	ncfg_observed_t       *observed = ncfg_observed_read(links, strlen(links), err, err_size);
	int                    ok;

	if (!observed) {
		printf("     the observation does not read: %s\n", err);
	}
	ok = document && observed &&
	    ncfg_share_compose(config_dir, document, observed, &ask, out, err, err_size);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return ok;
}

/* Composed and installed file by file, each compiled, as the daemon does. */
static ncfg_document_t *shared(const char *links, int guests, char *err, size_t err_size)
{
	ncfg_share_t share;
	size_t       at;
	int          ok = compose(links, guests, NULL, &share, err, err_size);

	for (at = 0; ok && at < share.count; at++) {
		ok = share.changes[at].text
		    ? ncfg_config_install_drop_in(config_dir, factory_dir, share.changes[at].name,
		          share.changes[at].text, 1, NULL, NULL, err, err_size)
		    : ncfg_config_remove_drop_in(config_dir, factory_dir, share.changes[at].name, NULL,
		          NULL, err, err_size);
	}
	if (!ok) {
		printf("     not shared: %s\n", err);
	}
	ncfg_share_free(&share);
	return ok ? compiled() : NULL;
}

static int refused(const char *links, int guests, const char *radio, const char *wanted)
{
	ncfg_share_t share;
	char         err[NCFG_ERROR_MAX] = "";
	const int    ok = compose(links, guests, radio, &share, err, sizeof(err));

	ncfg_share_free(&share);
	if (ok || !strstr(err, wanted)) {
		printf("     %s: %s\n", ok ? "composed" : "refused", err);
	}
	return !ok && strstr(err, wanted) != NULL;
}

static const ncfg_interface_t *interface_named(const ncfg_document_t *document, const char *name)
{
	size_t at;

	for (at = 0; at < document->interface_count; at++) {
		if (strcmp(document->interfaces[at].name, name) == 0) {
			return &document->interfaces[at];
		}
	}
	return NULL;
}

/* The place of a rule in a chain, or -1. */
static int place(const ncfg_firewall_chain_t *chain, const char *name)
{
	size_t at;

	for (at = 0; at < chain->rule_count; at++) {
		if (strcmp(chain->rules[at].name, name) == 0) {
			return (int)at;
		}
	}
	return -1;
}

static void a_laptop_on_its_cable(void)
{
	const ncfg_interface_t *radio, *cable;
	ncfg_document_t        *document;
	char                    err[NCFG_ERROR_MAX] = "";
	const char             *members[] = { "eth0", "wlan0" };
	ncfg_buf_t              text;

	printf("\n-- a laptop on its cable, the wifi its spare\n");
	start_again();
	ncfg_buf_init(&text, 0);
	(void)ncfg_wifi_radio_blocks("wlan0", &text, err, sizeof(err));
	write_file("radio-wlan0", ncfg_buf_text(&text));
	ncfg_buf_free(&text);
	ncfg_buf_init(&text, 0);
	ncfg_uplink_block(members, 2u, &text);
	write_file("linkset-uplink", ncfg_buf_text(&text));
	ncfg_buf_free(&text);

	document = shared(LAPTOP, 0, err, sizeof(err));
	check(document != NULL, "shares over the radio it does not need, file by file");
	if (!document) {
		return;
	}
	radio = interface_named(document, "wlan0");
	cable = interface_named(document, "eth0");
	check(radio && radio->addressing_count == 1u &&
	        radio->addressing[0].kind == NCFG_ADDRESS_SOURCE_STATIC &&
	        strcmp(radio->addressing[0].static_address.address, "192.168.65.1/24") == 0,
	    "  the first network clear of the cable's own and of what is routed over it");
	check(radio && radio->dhcp_server && radio->dhcp_server->dns_forward &&
	        radio->forwarding.has && radio->forwarding.value,
	    "  which is served addresses and names, and forwards");
	check(cable && cable->forwarding.value && cable->nat.value && cable->nat_family &&
	        strcmp(cable->nat_family, "ipv4") == 0 && cable->preference.value == 100,
	    "  the cable forwards and translates, and keeps its preference");
	check(holds("interface-eth0", "# The cable.\ninterface eth0 {\n\tforwarding = true\n") &&
	        holds("interface-eth0", "\tconfig = \"dhcp\" # as given\n"),
	    "  its file otherwise as it was, comments and all");
	check(document->access_point_count == 1u && !document->access_points[0].isolate_stations &&
	        document->access_points[0].ssid.length == strlen("Our guests") &&
	        memcmp(document->access_points[0].ssid.bytes, "Our guests", strlen("Our guests")) == 0,
	    "  the access point has the name that was typed");
	check(!is_there("radio-wlan0") && !is_there("linkset-uplink") &&
	        !ncfg_linkset_find(document, NCFG_LINKSET_UPLINK),
	    "  the radio is no client any more, nor a way out");
	check(!document->firewall && document->zone_count == 0u, "  and no firewall comes with it");
	check(holds("access-point-Our-guests", "@secret:ap-Our-guests") &&
	        !holds("access-point-Our-guests", "correct horse"),
	    "  the password is named and not written");
	ncfg_document_free(document);
	check(refused(LAPTOP, 0, NULL, "\"Our-guests\" already"), "a second ask finds it and says so");
}

static void guests(void)
{
	const ncfg_interface_t *radio, *cable;
	ncfg_document_t        *document;
	char                    err[NCFG_ERROR_MAX] = "";
	int                     lan;

	printf("\n-- guests, on a machine with no firewall\n");
	start_again();
	document = shared(LAPTOP, 1, err, sizeof(err));
	check(document && document->firewall, "guests come with a firewall");
	if (!document || !document->firewall) {
		return;
	}
	radio = interface_named(document, "wlan0");
	cable = interface_named(document, "eth0");
	check(document->access_points[0].isolate_stations && radio->zone && cable->zone &&
	        strcmp(radio->zone, "guest") == 0 && strcmp(cable->zone, "internet") == 0,
	    "  kept from one another, in the zone `guest`, the cable in `internet`");
	lan = place(&document->firewall->forward, "Our-guests-private");
	check(lan == 0 && place(&document->firewall->forward, "Our-guests-elsewhere") == 1 &&
	        place(&document->firewall->forward, "Our-guests-toward") == 2 &&
	        place(&document->firewall->forward, "guest>internet:wlan0>eth0") > 2,
	    "  private addresses, other links and what begins toward them dropped first");
	check(lan == 0 && document->firewall->forward.rules[0].action == NCFG_FIREWALL_DROP &&
	        document->firewall->forward.rules[1].action == NCFG_FIREWALL_DROP &&
	        document->firewall->forward.rules[2].action == NCFG_FIREWALL_DROP,
	    "  each of the three a drop");
	check(document->firewall->forward.policy == NCFG_FIREWALL_ACCEPT &&
	        document->firewall->input.policy == NCFG_FIREWALL_ACCEPT,
	    "  and everything else as it was without a firewall");
	check(place(&document->firewall->input, "Our-guests-asks") == 0 &&
	        place(&document->firewall->input, "Our-guests-no-more") == 2,
	    "  of this machine they get DHCP and DNS alone");
	ncfg_document_free(document);

	printf("\n-- guests, beside a firewall\n");
	start_again();
	write_file("firewall", "firewall {\n\tinput { policy = \"drop\" }\n\tforward {\n"
	    "\t\t# Mine.\n\t\tpolicy = \"drop\"\n\t\taccept \"mine\" { interface = \"wlan0\" }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n");
	document = shared(LAPTOP, 1, err, sizeof(err));
	check(document && document->firewall &&
	        place(&document->firewall->forward, "Our-guests-private") == 0 &&
	        place(&document->firewall->forward, "mine") == 3 && holds("firewall", "\t\t# Mine.\n") &&
	        document->firewall->input.policy == NCFG_FIREWALL_DROP,
	    "the rules go before what is there, and the rest is kept");
	ncfg_document_free(document);

	start_again();
	write_file("firewall", "firewall {\n\tinput { policy = \"drop\" }\n\tforward { policy = \"drop\" }\n"
	    "\toutput { policy = \"accept\" }\n}\n");
	document = shared(LAPTOP, 0, err, sizeof(err));
	check(document && document->firewall &&
	        place(&document->firewall->forward, "Our-guests-out-eth0") == 0 &&
	        place(&document->firewall->input, "Our-guests-asks") == 0 && document->zone_count == 0u,
	    "and without guests, a firewall that drops is told to let the wifi through");
	ncfg_document_free(document);

	start_again();
	write_file("zone-guest", "zone \"guest\" { }\n");
	check(refused(LAPTOP, 1, NULL, "does not reach"), "a `guest` zone that leads nowhere is refused");
}

static void refusals(void)
{
	ncfg_share_t share;
	char         err[NCFG_ERROR_MAX];

	printf("\n-- where it is refused, and why\n");
	start_again();
	check(refused(NO_ACCESS_POINT, 0, NULL, "cannot run one"), "a radio that runs no access point");
	check(refused(ON_WIFI, 0, NULL, "itself reaches the internet"),
	    "the only radio, which is the way to the internet");
	check(refused(NO_WAY_OUT, 0, NULL, "no way to the internet"), "nothing to share");
	check(refused(LAPTOP, 0, "eth0", "not a radio"), "a cable named as the radio");
	check(compose(SECOND_CAN, 0, NULL, &share, err, sizeof(err)) &&
	        strcmp(share.interface, "wlan1") == 0,
	    "a second radio that can is taken where the first cannot");
	ncfg_share_free(&share);

	write_file("interface-wlan0", "interface wlan0 { config = \"192.168.9.1/24\" }\n");
	check(refused(LAPTOP, 0, NULL, "somebody wrote or changed"),
	    "a radio with an interface block somebody wrote");
	start_again();
	write_file("interface-eth0", "interface eth0 { config = \"dhcp\"; nat = false }\n");
	check(refused(LAPTOP, 0, NULL, "`nat = false`"), "a way out told not to translate");
	start_again();
	{
		char path[448];

		path_of("interface-eth0", path, sizeof(path));
		(void)remove(path);
	}
	write_file("by-hand", "interface eth0 { config = \"dhcp\" }\n");
	check(refused(LAPTOP, 0, NULL, "written by hand") &&
	        refused(LAPTOP, 0, NULL, "forwarding = true; nat = \"ipv4\""),
	    "a way out written by hand, naming the lines to add");
	start_again();
	write_file("by-hand", "firewall { input { policy = \"accept\" }; forward { policy = \"accept\" }; "
	    "output { policy = \"accept\" } }\n");
	check(refused(LAPTOP, 1, NULL, "firewall is written by hand"), "guests beside a firewall by hand");
	start_again();
	{
		const ncfg_share_ask_t shorter = { "x", "short", 0, NULL };
		ncfg_document_t       *document = compiled();
		ncfg_observed_t       *observed = ncfg_observed_read(LAPTOP, strlen(LAPTOP), err, sizeof(err));

		check(!ncfg_share_compose(config_dir, document, observed, &shorter, &share, err, sizeof(err)) &&
		        strstr(err, "8 to 63") != NULL && strstr(err, "short") == NULL,
		    "a password too short, without repeating it");
		ncfg_observed_free(observed);
		ncfg_document_free(document);
	}
}

/* All of it or none: the password is written last, so where the store cannot be
 * written every file before it was. */
static void all_or_none(void)
{
	const ncfg_share_ask_t ask = { "Our guests", "correct horse", 1, NULL };
	ncfg_daemon_state_t    state;
	char                   err[NCFG_ERROR_MAX] = "";
	char                   store[448];
	FILE                  *file;

	printf("\n-- the daemon writes all of it or none\n");
	start_again();
	(void)snprintf(store, sizeof(store), "%s/secrets", config_dir);
	file = fopen(store, "we");
	if (file) {
		(void)fclose(file);
	}
	if (!ncfg_daemon_state_init(&state, factory_dir, config_dir, run_dir, err, sizeof(err))) {
		check(0, "the daemon state is set up");
		return;
	}
	ncfg_observed_free(state.observed);
	state.observed = ncfg_observed_read(LAPTOP, strlen(LAPTOP), err, sizeof(err));
	if (!state.desired) {
		state.desired = compiled();
	}
	check(!ncfg_share_make(&state, &ask, err, sizeof(err)) && strstr(err, "secrets") != NULL,
	    "a secret that cannot be stored fails it");
	check(!is_there("access-point-Our-guests") && !is_there("firewall") && !is_there("zone-guest") &&
	        !is_there("interface-wlan0") && !holds("interface-eth0", "forwarding") &&
	        holds("interface-eth0", "# The cable."),
	    "  and every file is as it was");
	(void)remove(store);
	check(ncfg_share_make(&state, &ask, err, sizeof(err)) && is_there("access-point-Our-guests") &&
	        holds("interface-eth0", "forwarding = true"),
	    "  and with a store that can be written it is all there");
	ncfg_daemon_state_free(&state);
}

int main(void)
{
	char path[448];

	(void)testdir_make("share");
	(void)snprintf(config_dir, sizeof(config_dir), "%s/etc", testdir_path);
	(void)snprintf(factory_dir, sizeof(factory_dir), "%s/factory", testdir_path);
	(void)snprintf(run_dir, sizeof(run_dir), "%s/run", testdir_path);
	(void)mkdir(run_dir, 0700);
	(void)mkdir(config_dir, 0700);
	(void)mkdir(factory_dir, 0700);
	(void)snprintf(path, sizeof(path), "%s/conf.d", config_dir);
	(void)mkdir(path, 0700);

	a_laptop_on_its_cable();
	guests();
	refusals();
	all_or_none();

	printf("\n%s: %d failure%s\n", failures ? "FAILED" : "passed", failures,
	    failures == 1 ? "" : "s");
	return failures ? 1 : 0;
}
