/*
 * link_counters_test.c -- what a link has carried, out of the kernel's bytes
 * and into an explanation (`src/sys/link_counters.c`, project.md 10.1155).
 *
 * WHAT IS CHECKED
 *   That the request names one link and is no dump; that each counter comes
 *   from its own place, what a card had no room for counted as dropped; that
 *   an answer without counters, or with too few, is refused and not read as
 *   nothing carried; that a longer one, a newer kernel's, is read; that the
 *   loopback of this machine answers and a link that is not there does not;
 *   and that an interface's explanation gets a fact for each way, an
 *   address's none. `tests/live/counters.sh` has a known transfer.
 */
#include "ncfg/link_counters.h"

#include "ncfg/base.h"
#include "ncfg/explain.h"
#include "ncfg/netlink.h"
#include "ncfg/observed.h"
#include "ncfg/wire.h"

#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* A link's answer with `length` bytes of `bytes` as its counters. */
static int parsed(const void *bytes, size_t length, ncfg_link_counters_t *out)
{
	ncfg_wire_ifinfo_t info;
	ncfg_buf_t         payload;
	char               why[NCFG_ERROR_MAX] = "";
	int                ok;

	memset(&info, 0, sizeof(info));
	info.index = 7;
	ncfg_buf_init(&payload, 0);
	ncfg_wire_ifinfo_encode(&info, &payload);
	ncfg_wire_attr_put_str(&payload, IFLA_IFNAME, "eth0");
	if (bytes) {
		ncfg_wire_attr_put(&payload, IFLA_STATS64, bytes, length);
	}
	ok = ncfg_link_counters_parse(payload.data, payload.length, out, why, sizeof(why));
	if (!ok) {
		check(why[0] != '\0', "  and the refusal says why");
	}
	ncfg_buf_free(&payload);
	return ok;
}

static void the_request_names_one_link(void)
{
	ncfg_wire_ifinfo_t info;
	ncfg_wire_attrs_t  area;
	ncfg_wire_attr_t   attr;
	ncfg_buf_t         body;
	ncfg_buf_t         attrs;
	char               why[NCFG_ERROR_MAX];

	ncfg_buf_init(&body, 0);
	ncfg_buf_init(&attrs, 0);
	ncfg_link_counters_request(&body, &attrs, "eth0");
	check(ncfg_wire_ifinfo_decode(body.data, body.length, &info, why, sizeof(why)) &&
	        info.index == 0, "the request leaves the index to the name");
	ncfg_wire_attrs_start(&area, attrs.data, attrs.length);
	check(ncfg_wire_attrs_find(&area, IFLA_IFNAME, &attr, why, sizeof(why)) == NCFG_WIRE_OK &&
	        attr.length == 5u && memcmp(attr.value, "eth0", 5u) == 0, "and names the link");
	ncfg_buf_free(&body);
	ncfg_buf_free(&attrs);
}

static void each_counter_is_its_own(void)
{
	struct {
		struct rtnl_link_stats64 known;
		uint64_t                 newer[4];
	} stats;
	ncfg_link_counters_t counters;

	memset(&stats, 0xff, sizeof(stats));
	stats.known.rx_packets = 1;
	stats.known.tx_packets = 2;
	stats.known.rx_bytes = 5000000000u;
	stats.known.tx_bytes = 4;
	stats.known.rx_errors = 5;
	stats.known.tx_errors = 6;
	stats.known.rx_dropped = 7;
	stats.known.tx_dropped = 8;
	stats.known.rx_missed_errors = 100;
	check(parsed(&stats, sizeof(stats), &counters), "a newer kernel's longer counters are read");
	check(counters.rx_packets == 1 && counters.tx_packets == 2 &&
	        counters.rx_bytes == 5000000000u && counters.tx_bytes == 4 &&
	        counters.rx_errors == 5 && counters.tx_errors == 6 && counters.tx_dropped == 8,
	    "each from its own place, past 32 bits too");
	check(counters.rx_dropped == 107, "and what the card had no room for is dropped");
	check(parsed(&stats, 64, &counters) && counters.rx_dropped == 7,
	    "the eight alone are enough");
	check(!parsed(&stats, 63, &counters), "one byte fewer is refused");
	check(!parsed(NULL, 0, &counters), "a link with no counters is not one that carried nothing");
	check(!ncfg_link_counters_parse("abc", 3, &counters, NULL, 0), "nor are three bytes a link");
}

static void the_kernel_is_asked(void)
{
	ncfg_link_counters_t counters;
	char                 why[NCFG_ERROR_MAX] = "";

	check(ncfg_link_counters_read("lo", &counters, why, sizeof(why)), "the loopback answers");
	check(!ncfg_link_counters_read("no-such-link", &counters, why, sizeof(why)) && why[0],
	    "a link that is not there does not");
	check(!ncfg_link_counters_read("a-name-longer-than-any-link", &counters, why, sizeof(why)),
	    "nor a name no link can have");
}

static size_t traffic_in(const ncfg_explanation_t *explanation, const char *text)
{
	size_t found = 0;
	size_t at;

	for (at = 0; at < explanation->count; at++) {
		if (strcmp(explanation->facts[at].topic, "traffic") == 0 &&
		    strstr(explanation->facts[at].detail, text)) {
			found++;
		}
	}
	return found;
}

static void an_explanation_says_both_ways(void)
{
	static const char      observation[] = "{\"links\":[]}";
	ncfg_link_counters_t   counters = { 1042, 3, 1, 2, 98, 4, 5, 6 };
	ncfg_proto_subject_t   subject;
	ncfg_explanation_t    *explanation;
	ncfg_observed_t       *observed;
	ncfg_interface_t       interface;
	ncfg_document_t        document;
	char                   why[NCFG_ERROR_MAX];

	observed = ncfg_observed_read(observation, strlen(observation), why, sizeof(why));
	memset(&subject, 0, sizeof(subject));
	subject.kind = NCFG_PROTO_SUBJECT_INTERFACE;
	subject.name = ncfg_proto_str("lo");
	explanation = observed ? ncfg_explain(&subject, NULL, observed, NULL, why, sizeof(why)) : NULL;
	check(explanation != NULL, "an interface is explained");
	if (explanation) {
		check(traffic_in(explanation, "") == 0, "from the observation alone, without counters");
		ncfg_explain_counters(explanation, &counters);
		check(traffic_in(explanation,
		          "received 1042 bytes in 3 packets, 1 errors, 2 dropped") == 1 &&
		        traffic_in(explanation, "sent 98 bytes in 4 packets, 5 errors, 6 dropped") == 1,
		    "and with them there is a fact for each way");
		ncfg_explain_traffic(explanation, &subject, NULL, NULL);
		check(traffic_in(explanation, "") == 4, "which the kernel is asked for");
		subject.kind = NCFG_PROTO_SUBJECT_ADDRESS;
		ncfg_explain_traffic(explanation, &subject, NULL, NULL);
		subject.kind = NCFG_PROTO_SUBJECT_INTERFACE;
		subject.name = ncfg_proto_str("no-such-link");
		ncfg_explain_traffic(explanation, &subject, NULL, NULL);
		check(traffic_in(explanation, "") == 4, "an address has none, nor a link not there");
		/* A data plan (10.1190), of which this run directory's daemon has counted nothing. */
		memset(&interface, 0, sizeof(interface));
		memset(&document, 0, sizeof(document));
		interface.name = (char *)(uintptr_t)"lo";
		interface.data_limit.has = 1;
		interface.data_limit.value = 50000000000;
		document.interfaces = &interface;
		document.interface_count = 1u;
		subject.name = ncfg_proto_str("lo");
		ncfg_explain_traffic(explanation, &subject, &document, "/nonexistent");
		check(explanation->count >= 3u &&
		    strcmp(explanation->facts[explanation->count - 3u].topic, "data") == 0 &&
		    strstr(explanation->facts[explanation->count - 3u].detail, "may carry 50 GB a month") != NULL,
		    "what it may carry a month is said before what it has");
	}
	ncfg_explanation_free(explanation);
	ncfg_observed_free(observed);
}

int main(void)
{
	the_request_names_one_link();
	each_counter_is_its_own();
	the_kernel_is_asked();
	an_explanation_says_both_ways();
	if (failures) {
		printf("link_counters_test: %d failed\n", failures);
		return 1;
	}
	printf("link_counters_test: all checks passed\n");
	return 0;
}
