/*
 * slow_test.c -- why the internet is slow: what is judged of a look, and what the looking
 * reads off the wire (slow.h, project.md 10.1195).
 */
#include "ncfg/slow.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/wire.h"

#include <linux/nl80211.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	if (!condition) {
		failures++;
		printf("FAILED: %s\n", what);
	}
}

/* A machine on a cable of 1000, whose router and name servers answer at once. */
static ncfg_observed_link_t links[1];
static ncfg_observed_t      observed;
static ncfg_connectivity_t  verdict;
static ncfg_primary_t       primary;
static ncfg_slow_look_t     look;

static void all_is_well(int wireless)
{
	memset(&observed, 0, sizeof(observed));
	memset(&verdict, 0, sizeof(verdict));
	memset(links, 0, sizeof(links));
	memset(&look, 0, sizeof(look));
	primary.interface = (char *)"up0";
	primary.wireless = wireless;
	verdict.primary = &primary;
	links[0].name = (char *)"up0";
	links[0].wireless = wireless;
	if (!wireless) {
		links[0].speed.has = 1;
		links[0].speed.value = 1000;
		links[0].duplex = (char *)"full";
	}
	observed.links = links;
	observed.link_count = 1;
	observed.connectivity = &verdict;
	(void)snprintf(look.interface, sizeof(look.interface), "up0");
	look.wireless = wireless;
	look.begun_ms = 1000u;
	look.over_ms = 2000u;
	look.has_before = look.has_after = 1;
	look.after.rx_packets = 1000000u;
	(void)snprintf(look.router.address, sizeof(look.router.address), "192.0.2.1");
	look.router.asked = look.router.answered = 5u;
	look.router.best_us = 400;
	(void)snprintf(look.servers[0].address, sizeof(look.servers[0].address), "192.0.2.53");
	(void)snprintf(look.servers[1].address, sizeof(look.servers[1].address), "198.51.100.53");
	look.servers[0].asked = look.servers[0].answered = 1u;
	look.servers[1].asked = look.servers[1].answered = 1u;
	look.servers[0].best_us = look.servers[1].best_us = 12000;
	look.server_count = 2u;
	if (wireless) {
		look.radio.has_signal = 1;
		look.radio.signal = -50;
		look.radio.mhz = 5180u;
		look.radio.tx_kbit = 866700u;
	}
}

/* Whether the first fact is of TOPIC and says WORDS; "" for any words. */
static int first_is(const char *topic, const char *words, const char *used)
{
	char                err[NCFG_ERROR_MAX] = "";
	ncfg_explanation_t *said = ncfg_slow_explain(&observed, NULL, &look, used, err, sizeof(err));
	int                 is = said && said->count > 0u && strcmp(said->facts[0].topic, topic) == 0 &&
	    strstr(said->facts[0].detail, words) != NULL;

	if (!is) {
		printf("  it said %s: %s\n", said && said->count ? said->facts[0].topic : "nothing at all",
		    said && said->count ? said->facts[0].detail : err);
	}
	ncfg_explanation_free(said);
	return is;
}

static int says(const char *topic, const char *words, const char *used)
{
	char                err[NCFG_ERROR_MAX] = "";
	ncfg_explanation_t *said = ncfg_slow_explain(&observed, NULL, &look, used, err, sizeof(err));
	size_t              at;
	int                 found = 0;

	for (at = 0; said && at < said->count; at++) {
		found |= strcmp(said->facts[at].topic, topic) == 0 && strstr(said->facts[at].detail, words) != NULL;
	}
	ncfg_explanation_free(said);
	return found;
}

static void a_cable_is_judged(void)
{
	all_is_well(0);
	check(first_is("nothing", "Past the router nothing was measured", NULL),
	    "a machine in order is told so, and what was not looked at");
	check(says("measured", "1000 Mbit/s, full duplex", NULL) &&
	        says("measured", "answered 5 of 5 pings, the fastest in 0.4 ms", NULL) &&
	        says("measured", "192.0.2.53 answered in 12.0 ms", NULL), "  with the numbers after it");
	links[0].speed.value = 100;
	check(first_is("cable", "runs at 100 Mbit/s, where most", NULL), "a cable at a tenth of its rate is said");
	links[0].speed_restricted = 1;
	check(first_is("cable", "`ethtool` settings", NULL), "  and whose doing it is, where it is ours");
	all_is_well(0);
	links[0].duplex = (char *)"half";
	check(first_is("cable", "half duplex", NULL), "a half duplex cable is said");
	all_is_well(0);
	look.after.rx_errors = 5000u;
	check(first_is("cable", "5000 of 1000000", NULL), "damaged data is said, with how much");
	look.after.rx_errors = 4999u;
	check(first_is("nothing", "", NULL), "  and a little of it is not");
	all_is_well(0);
	links[0].kind = (char *)"veth";
	links[0].speed.value = 10;
	check(first_is("nothing", "", NULL), "a link that is no cable is not judged as one");
}

static void a_full_link_is_said(void)
{
	all_is_well(0);
	look.before.rx_bytes = 500u;
	look.after.rx_bytes = 500u + 2u * 1000000000u / 8u * 9u / 10u; /* 900 Mbit/s over two seconds */
	check(first_is("full", "carries 1000.0 Mbit/s, and 900.0", NULL), "a full cable is said, with what fills it");
	look.after.rx_bytes = 500u + 2u * 1000000000u / 8u / 2u;
	check(first_is("nothing", "", NULL) && says("measured", "500.0 Mbit/s down", NULL),
	    "  and half of one is a number");
	look.after.rx_bytes = 100u;
	check(says("measured", "carrying 0.0 Mbit/s down", NULL), "a counter that went back is no load");
	all_is_well(0);
	links[0].qdisc_bandwidth_bits.has = 1;
	links[0].qdisc_bandwidth_bits.value = 20000000;
	look.after.tx_bytes = 2u * 19000000u / 8u;
	check(first_is("full", "held to 20.0 Mbit/s", NULL), "our own limit, reached, is said");
}

static void a_radio_is_judged(void)
{
	all_is_well(1);
	check(first_is("nothing", "", NULL) && says("measured", "-50 dBm, last sent at 866.7 Mbit/s", NULL),
	    "a good signal at 5 GHz is in order");
	look.radio.signal = -70;
	check(first_is("wifi", "weak here (-70 dBm)", NULL), "a weak one is said");
	look.radio.signal = -83;
	check(first_is("wifi", "very weak", NULL), "  and a very weak one");
	all_is_well(1);
	look.radio.mhz = 2437u;
	check(first_is("wifi", "2.4 GHz", NULL), "the slow band is said");
	all_is_well(1);
	look.radio_before.has_sent = look.radio.has_sent = 1;
	look.radio_before.sent = 1000u;
	look.radio.sent = 1100u;
	look.radio.again = 150u;
	check(first_is("wifi", "send 100 packets 150 times more", NULL), "a crowded air is said");
	look.radio.again = 90u;
	check(first_is("nothing", "", NULL), "  and the sending again that is usual is not");
	look.radio.sent = 20u; /* joined anew meanwhile */
	check(first_is("nothing", "", NULL), "  nor what two joinings' counts make");
}

static void the_way_is_judged(void)
{
	all_is_well(0);
	look.router.answered = 3u;
	check(first_is("router", "answered 3 of 5", NULL), "a router that loses questions is said");
	look.router.answered = 4u;
	check(first_is("nothing", "", NULL), "  and one lost is not");
	look.router.answered = 0u;
	check(first_is("nothing", "", NULL) && says("measured", "answers no pings", NULL),
	    "one that answers none is set not to, and accused of nothing");
	all_is_well(0);
	look.router.best_us = 30000;
	check(first_is("router", "takes 30.0 ms", NULL), "a slow one on a cable is said");
	all_is_well(1);
	look.router.best_us = 205000;
	check(first_is("nothing", "", NULL), "  and a radio that sleeps between beacons is allowed them");
	all_is_well(0);
	look.servers[0].answered = 0u;
	check(first_is("names", "The first name server, 192.0.2.53, does not answer, and 198.51.100.53 does", NULL),
	    "a dead first name server is said: every page waits for it");
	look.servers[1].answered = 0u;
	check(first_is("names", "did not answer within two seconds", NULL), "  and none at all");
	all_is_well(0);
	look.servers[0].best_us = 800000;
	check(first_is("names", "took 800.0 ms", NULL), "a slow one is said");
	all_is_well(0);
	links[0].kind = (char *)"wireguard";
	links[0].speed.has = 0;
	check(first_is("vpn", "`ncfg tunnel down up0`", NULL), "a VPN that carries everything is said");
	all_is_well(0);
	check(says("data", "Of the data plan, 50 GB of it.", "50 GB of it"), "a data plan is told of");
}

static void nothing_to_look_at_is_said(void)
{
	ncfg_diagnosis_t diagnosis;

	all_is_well(0);
	look.over_ms = 0;
	check(first_is(NCFG_SLOW_LOOKING, "up0", NULL), "a look begun says to ask again");
	memset(&look, 0, sizeof(look));
	check(first_is("internet", "`ncfg explain internet`", NULL), "no way out is not slow, it is not there");
	all_is_well(0);
	memset(&diagnosis, 0, sizeof(diagnosis));
	diagnosis.step = NCFG_STEP_RESOLVER;
	diagnosis.what = (char *)"It is broken.";
	diagnosis.advice = (char *)"Mend it.";
	verdict.diagnosis = &diagnosis;
	check(first_is("internet", "It is broken. Mend it.", NULL), "what is broken comes before what is slow");
}

static void what_to_look_at(void)
{
	static ncfg_observed_route_t routes[3];
	char                        *servers[4] = { (char *)"192.0.2.53", (char *)"2001:db8::53",
		(char *)"198.51.100.53", (char *)"203.0.113.53" };
	ncfg_slow_look_t             of;

	all_is_well(0);
	memset(routes, 0, sizeof(routes));
	routes[0].destination = routes[1].destination = routes[2].destination = (char *)"default";
	routes[0].interface = (char *)"other0";
	routes[0].via = (char *)"203.0.113.1";
	routes[1].interface = routes[2].interface = (char *)"up0";
	routes[1].via = (char *)"fe80::1";
	routes[2].via = (char *)"192.0.2.1";
	observed.routes = routes;
	observed.route_count = 3;
	observed.nameservers = servers;
	observed.nameserver_count = 4;
	check(ncfg_slow_of(&observed, &of) && strcmp(of.interface, "up0") == 0 &&
	        strcmp(of.router.address, "192.0.2.1") == 0 && of.server_count == NCFG_SLOW_SERVERS,
	    "the way out's own router is asked, IPv4's first, and three name servers at most");
	observed.route_count = 2;
	check(ncfg_slow_of(&observed, &of) && strcmp(of.router.address, "fe80::1") == 0, "  IPv6's alone too");
	verdict.primary = NULL;
	check(!ncfg_slow_of(&observed, &of) && !of.interface[0], "and nothing where nothing leads out");
}

static void answers_are_told_from_others(void)
{
	uint8_t  ping[36] = { 0x45 };
	uint8_t  name[12] = { 0x12, 0x34, 0x81, 0x80 };
	uint8_t  six[8] = { 129, 0, 0, 0, 0x12, 0x34, 0, 2 };
	uint16_t sequence = 9;
	size_t   length;
	int      short_ones = 0;

	ping[24] = 0x12; /* at 20, an echo reply of id 0x1234, the third */
	ping[25] = 0x34;
	ping[27] = 2;
	check(ncfg_slow_is_ping(ping, sizeof(ping), 0, 0x1234, &sequence) && sequence == 2, "a ping's answer is known");
	check(!ncfg_slow_is_ping(ping, sizeof(ping), 0, 0x1235, &sequence), "  and another program's is not ours");
	ping[20] = 8;
	check(!ncfg_slow_is_ping(ping, sizeof(ping), 0, 0x1234, &sequence), "  nor a question");
	ping[20] = 0;
	for (length = 0; length < 28u; length++) {
		short_ones += ncfg_slow_is_ping(ping, length, 0, 0x1234, &sequence);
	}
	ping[0] = 0x41; /* a header of 4 bytes */
	short_ones += ncfg_slow_is_ping(ping, sizeof(ping), 0, 0x1234, &sequence);
	ping[0] = 0x4f; /* and one longer than the packet */
	short_ones += ncfg_slow_is_ping(ping, sizeof(ping), 0, 0x1234, &sequence);
	check(short_ones == 0, "  nor one cut short, or whose header lies about its length");
	check(ncfg_slow_is_ping(six, sizeof(six), 1, 0x1234, &sequence) &&
	        !ncfg_slow_is_ping(six, 7u, 1, 0x1234, &sequence), "  IPv6's has no header before it");
	check(ncfg_slow_is_answer(name, sizeof(name), 0x1234) && !ncfg_slow_is_answer(name, 11u, 0x1234) &&
	        !ncfg_slow_is_answer(name, sizeof(name), 0x1235), "a name server's answer is known");
	name[2] = 1;
	check(!ncfg_slow_is_answer(name, sizeof(name), 0x1234), "  and a question is none");
}

/* An access point's entry as nl80211 sends it, cut short at every length. */
static void a_radios_entry_is_read(void)
{
	ncfg_buf_t        rate;
	ncfg_buf_t        info;
	ncfg_buf_t        whole;
	ncfg_slow_radio_t radio;
	char              err[NCFG_ERROR_MAX];
	const uint8_t     header[4] = { NL80211_CMD_NEW_STATION, 1, 0, 0 };
	size_t            length;

	ncfg_buf_init(&rate, 0);
	ncfg_buf_init(&info, 0);
	ncfg_buf_init(&whole, 0);
	ncfg_wire_attr_put_u32(&rate, NL80211_RATE_INFO_BITRATE32, 8667u);
	ncfg_wire_attr_put_u8(&info, NL80211_STA_INFO_SIGNAL, (uint8_t)(int8_t)-61);
	ncfg_wire_attr_put_u32(&info, NL80211_STA_INFO_TX_PACKETS, 700u);
	ncfg_wire_attr_put_u32(&info, NL80211_STA_INFO_TX_RETRIES, 70u);
	ncfg_wire_attr_put(&info, NL80211_STA_INFO_TX_BITRATE, ncfg_buf_text(&rate), rate.length);
	ncfg_buf_add(&whole, (const char *)header, sizeof(header));
	ncfg_wire_attr_put(&whole, NL80211_ATTR_STA_INFO, ncfg_buf_text(&info), info.length);
	check(ncfg_slow_radio_parse(ncfg_buf_text(&whole), whole.length, &radio, err, sizeof(err)) &&
	        radio.has_signal && radio.signal == -61 && radio.tx_kbit == 866700u && radio.rx_kbit == 0u &&
	        radio.has_sent && radio.sent == 700u && radio.again == 70u,
	    "a radio's signal, rate and sending again are read");
	for (length = 0; length < whole.length; length++) {
		uint8_t *cut = malloc(length ? length : 1u); /* so that a sanitizer sees a step past it */

		if (cut) {
			memcpy(cut, ncfg_buf_text(&whole), length);
			(void)ncfg_slow_radio_parse(cut, length, &radio, err, sizeof(err));
			free(cut);
		}
	}
	ncfg_buf_free(&rate);
	ncfg_buf_free(&info);
	ncfg_buf_free(&whole);
}

int main(void)
{
	a_cable_is_judged();
	a_full_link_is_said();
	a_radio_is_judged();
	the_way_is_judged();
	nothing_to_look_at_is_said();
	what_to_look_at();
	answers_are_told_from_others();
	a_radios_entry_is_read();
	printf("slow_test: %d of %d checks failed\n", failures, checks);
	return failures ? 1 : 0;
}
