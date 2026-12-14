/*
 * uplink_test.c -- the `uplink` set a laptop is given, and the machines that
 * are given none (10.1038).
 *
 * The composer is asked with a compiled document and an observation, as the
 * daemon asks it; what it writes is then compiled back and handed to
 * `ncfg_linkset_choose`, because the claim worth testing is not the text but
 * that the cable wins while it has carrier and the wifi wins when it has not.
 * A test of the text alone passed with a radio that ranked first.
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

#define LAPTOP_CABLE \
	"interface eth0 {\n\tconfig = \"dhcp\"\n\tpreference = 100\n}\n"

/* A link, as the observation reader takes one. */
#define LINK(name, index, kind, wireless, carrier) \
	"{\"name\":\"" name "\",\"index\":" #index ",\"kind\":\"" kind "\",\"wireless\":" \
	wireless ",\"up\":true,\"carrier\":" carrier ",\"mtu\":1500,\"offloads\":[]," \
	"\"ownership\":\"unknown\",\"private_key_loaded\":false}"

#define BOTH_UP "{\"links\":[" LINK("eth0", 1, "", "false", "true") "," \
	LINK("wlan0", 2, "", "true", "true") "]}"
#define CABLE_OUT "{\"links\":[" LINK("eth0", 1, "", "false", "false") "," \
	LINK("wlan0", 2, "", "true", "true") "]}"
#define WITH_BRIDGE "{\"links\":[" LINK("eth0", 1, "", "false", "true") "," \
	LINK("wlan0", 2, "", "true", "true") "," LINK("br0", 3, "bridge", "false", "true") "]}"
#define ROUTER "{\"links\":[" LINK("eth0", 1, "", "false", "true") "," \
	LINK("eth1", 3, "", "false", "true") "," LINK("wlan0", 2, "", "true", "true") "]}"

static void write_file(const char *leaf, const char *text)
{
	char  path[448];
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, leaf);
	file = fopen(path, "we");
	if (file) {
		(void)fputs(text, file);
		(void)fclose(file);
	}
}

static void remove_file(const char *leaf)
{
	char path[448];

	(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, leaf);
	(void)remove(path);
}

static char *read_file(const char *leaf)
{
	char  path[448];
	char *text = calloc(1, 8192);
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, leaf);
	file = fopen(path, "re");
	if (file && text) {
		(void)fread(text, 1, 8191, file);
	}
	if (file) {
		(void)fclose(file);
	}
	return text;
}

/* The configuration directory as the daemon would compile it. */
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

static ncfg_observed_t *observation(const char *text)
{
	char err[NCFG_ERROR_MAX];

	return ncfg_observed_read(text, strlen(text), err, sizeof(err));
}

/* The radio file an activation up to 0.85 wrote. */
static void older_radio(void)
{
	ncfg_buf_t was;
	char       err[NCFG_ERROR_MAX];

	ncfg_buf_init(&was, 0);
	(void)ncfg_wifi_radio_blocks_before_preference("wlan0", &was, err, sizeof(err));
	write_file("radio-wlan0", ncfg_buf_text(&was));
	ncfg_buf_free(&was);
}

/* Compose against the directory as it stands; 1 where it composed. */
static int compose(const char *links, ncfg_uplink_t *out, char *err, size_t err_size)
{
	ncfg_document_t *document = compiled();
	ncfg_observed_t *observed = observation(links);
	int              ok;

	ok = document && observed &&
	    ncfg_uplink_compose(config_dir, document, observed, out, err, err_size);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return ok;
}

/* Which member the written set uses, given these links. */
static void using(const char *links, char *out, size_t out_size)
{
	ncfg_document_t *document = compiled();
	ncfg_observed_t *observed = observation(links);
	ncfg_chosen_t   *chosen = NULL;
	char             err[NCFG_ERROR_MAX];

	out[0] = '\0';
	if (document && observed &&
	    ncfg_linkset_choose(document, observed, NCFG_LINKSET_UPLINK, &chosen, err,
	        sizeof(err)) && chosen && chosen->active) {
		(void)snprintf(out, out_size, "%s", chosen->active);
	}
	ncfg_chosen_free(chosen);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
}

static void a_laptop_gets_the_cable_then_the_wifi(void)
{
	ncfg_uplink_t uplink;
	char          err[NCFG_ERROR_MAX];
	char          active[64];
	char         *radio;
	int           denied = 0;

	printf("\n-- a laptop: the cable, then the wifi, by carrier\n");
	write_file("interface-eth0", LAPTOP_CABLE);
	older_radio();
	check(compose(BOTH_UP, &uplink, err, sizeof(err)), "a laptop's set composes");
	check(uplink.block && strstr(uplink.block, "members = [\"eth0\", \"wlan0\"]") != NULL,
	    "  the cable first, then the radio");
	check(uplink.block && strstr(uplink.block, "probe") == NULL,
	    "  and no probe: nothing guesses whether a cable works");
	check(uplink.refresh_count == 1u && strcmp(uplink.refresh[0], "wlan0") == 0,
	    "  the radio's file is an older activation's, so it is rewritten");
	check(ncfg_uplink_write(config_dir, factory_dir, &uplink, &denied, err, sizeof(err)),
	    "  and both are written");
	ncfg_uplink_free(&uplink);
	radio = read_file("radio-wlan0");
	check(radio && strstr(radio, "preference = 3000") != NULL,
	    "  the radio now ranks after the cable");
	free(radio);

	using(BOTH_UP, active, sizeof(active));
	check(strcmp(active, "eth0") == 0, "with both links up, the set uses the cable");
	using(CABLE_OUT, active, sizeof(active));
	check(strcmp(active, "wlan0") == 0, "with the cable out, it uses the wifi");

	check(!compose(BOTH_UP, &uplink, err, sizeof(err)) &&
	    strstr(err, "already has an `uplink` group") != NULL,
	    "a second ask finds the set and says so");
	remove_file(NCFG_UPLINK_DROP_IN);
}

static void an_edited_radio_is_not_touched(void)
{
	ncfg_uplink_t uplink;
	char          err[NCFG_ERROR_MAX];

	printf("\n-- a radio file somebody edited\n");
	write_file("radio-wlan0", "device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n"
	    "interface wlan0 {\n\tconfig = \"dhcp\"\n}\n");
	check(!compose(BOTH_UP, &uplink, err, sizeof(err)) &&
	    strstr(err, "Add `preference = 3000` to `interface wlan0`") != NULL,
	    "is refused, with the line to add, rather than rewritten");

	write_file("radio-wlan0", "device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n"
	    "interface wlan0 {\n\tconfig = \"dhcp\"\n\tpreference = 50\n}\n");
	check(!compose(BOTH_UP, &uplink, err, sizeof(err)) &&
	    strstr(err, "would rank above the cable") != NULL,
	    "a radio preferred to the cable on purpose is refused too");

	write_file("radio-wlan0", "device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n"
	    "interface wlan0 {\n\tconfig = \"dhcp\"\n\tpreference = 700\n}\n");
	check(compose(BOTH_UP, &uplink, err, sizeof(err)) && uplink.refresh_count == 0u,
	    "one that already ranks after the cable is taken as it is");
	ncfg_uplink_free(&uplink);
}

static void a_machine_that_routes_gets_none(void)
{
	ncfg_uplink_t uplink;
	char          err[NCFG_ERROR_MAX];

	printf("\n-- a machine that routes for others gets no set\n");
	older_radio();
	write_file("interface-eth1", "interface eth1 {\n\tconfig = \"192.168.7.1/24\"\n"
	    "\tforwarding = true\n}\n");
	check(!compose(ROUTER, &uplink, err, sizeof(err)) &&
	    strstr(err, "routes for others") != NULL && strstr(err, "eth1 forwards") != NULL,
	    "a LAN port that forwards: refused, naming it");
	write_file("interface-eth1", "interface eth1 {\n\tconfig = \"192.168.7.1/24\"\n"
	    "\tdhcp_server { }\n}\n");
	check(!compose(ROUTER, &uplink, err, sizeof(err)) && strstr(err, "serves DHCP") != NULL,
	    "a LAN port that serves DHCP: refused");
	remove_file("interface-eth1");
	write_file("interface-eth0", "interface eth0 {\n\tconfig = \"dhcp\"\n\tpreference = 100\n"
	    "\tnat = true\n}\n");
	check(!compose(BOTH_UP, &uplink, err, sizeof(err)) && strstr(err, "nat") != NULL,
	    "a WAN that translates: refused, since NAT would not follow the set");
	write_file("interface-eth0", LAPTOP_CABLE);
	check(!compose(WITH_BRIDGE, &uplink, err, sizeof(err)) &&
	    strstr(err, "br0 is a bridge") != NULL, "a machine with a bridge: refused");
}

static void a_static_cable_is_not_a_member(void)
{
	ncfg_uplink_t uplink;
	char          err[NCFG_ERROR_MAX];

	printf("\n-- what is not a member\n");
	write_file("interface-eth0", "interface eth0 {\n\tconfig = \"192.168.7.5/24\"\n}\n");
	check(!compose(BOTH_UP, &uplink, err, sizeof(err)) && strstr(err, "no cable") != NULL,
	    "a cable with a static address is the shape of a LAN port, and is left out");
	remove_file("interface-eth0");
	remove_file("radio-wlan0");
	check(!compose(BOTH_UP, &uplink, err, sizeof(err)) && strstr(err, "neither") != NULL,
	    "nothing written: nothing to group");
}

static int applied;

static int count_apply(void *context, const char *interface, char *err, size_t err_size)
{
	(void)context;
	(void)interface;
	(void)err;
	(void)err_size;
	applied++;
	return 1;
}

static void taking_a_radio_on_writes_the_set(void)
{
	ncfg_daemon_state_t state;
	ncfg_observed_t    *observed = observation(BOTH_UP);
	ncfg_buf_t          out;
	char                err[NCFG_ERROR_MAX];
	char                active[64];

	printf("\n-- taking the radio on completes the set, by default\n");
	write_file("interface-eth0", LAPTOP_CABLE);
	if (!ncfg_daemon_state_init(&state, factory_dir, config_dir, run_dir, err, sizeof(err))) {
		check(0, "the daemon state is set up");
		ncfg_observed_free(observed);
		return;
	}
	state.observed = observed;
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_set_radio(&state, "wlan0", 1, count_apply, NULL, &out, err, sizeof(err)),
	    "the radio is taken on");
	check(state.desired && ncfg_linkset_find(state.desired, NCFG_LINKSET_UPLINK) != NULL,
	    "  and the daemon holds an `uplink` set it did not have");
	using(BOTH_UP, active, sizeof(active));
	check(strcmp(active, "eth0") == 0, "  which uses the cable while it is in");
	ncfg_buf_free(&out);
	state.observed = NULL;
	ncfg_daemon_state_free(&state);
	ncfg_observed_free(observed);
	remove_file(NCFG_UPLINK_DROP_IN);
	remove_file("radio-wlan0");
	remove_file("interface-eth0");
}

int main(void)
{
	char path[448];

	(void)testdir_make("uplink");
	(void)snprintf(config_dir, sizeof(config_dir), "%s/etc", testdir_path);
	(void)snprintf(factory_dir, sizeof(factory_dir), "%s/factory", testdir_path);
	(void)snprintf(run_dir, sizeof(run_dir), "%s/run", testdir_path);
	(void)mkdir(config_dir, 0700);
	(void)mkdir(factory_dir, 0700);
	(void)mkdir(run_dir, 0700);
	(void)snprintf(path, sizeof(path), "%s/conf.d", config_dir);
	(void)mkdir(path, 0700);

	a_laptop_gets_the_cable_then_the_wifi();
	an_edited_radio_is_not_touched();
	a_machine_that_routes_gets_none();
	a_static_cable_is_not_a_member();
	taking_a_radio_on_writes_the_set();

	printf("\n%s: %d failure%s\n", failures ? "FAILED" : "passed", failures,
	    failures == 1 ? "" : "s");
	return failures ? 1 : 0;
}
