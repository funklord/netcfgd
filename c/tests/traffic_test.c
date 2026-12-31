/*
 * traffic_test.c -- two looks at the kernel's connections, told apart by device
 * (project.md 10.1177). The kernel's own are tests/live/traffic.sh's.
 */
#include "ncfg/traffic.h"

#include "ncfg/buf.h"
#include "ncfg/wire.h"

#include <arpa/inet.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static ncfg_traffic_net_t nets[4];

static void add(ncfg_traffic_t *traffic, uint32_t id, const char *from, const char *to, uint64_t sent,
    uint64_t answered)
{
	ncfg_traffic_flow_t flow;

	memset(&flow, 0, sizeof(flow));
	flow.id = id;
	flow.family = strchr(from, ':') ? AF_INET6 : AF_INET;
	flow.counted = 1;
	flow.sent = sent;
	flow.answered = answered;
	(void)inet_pton(flow.family, from, flow.from);
	(void)inet_pton(flow.family, to, flow.to);
	ncfg_traffic_add(traffic, nets, 4, &flow);
}

static int row_is(const ncfg_traffic_t *traffic, size_t at, const char *address, uint64_t down, uint64_t up)
{
	return at < traffic->row_count && strcmp(traffic->rows[at].address, address) == 0 &&
	    traffic->rows[at].down == down && traffic->rows[at].up == up;
}

static void two_looks(void)
{
	ncfg_traffic_t traffic;

	memset(&traffic, 0, sizeof(traffic));
	ncfg_traffic_begin(&traffic, 5000);
	add(&traffic, 9, "192.168.1.20", "203.0.113.5", 1000, 50000);
	add(&traffic, 2, "192.168.1.21", "203.0.113.5", 10, 10);
	check(ncfg_traffic_end(&traffic, 5000) && traffic.over_ms == 0 && traffic.row_count == 2 &&
	        row_is(&traffic, 0, "192.168.1.20", 0, 0),
	    "a first look has nothing to compare with, and shows who is there");
	ncfg_traffic_begin(&traffic, 7000);
	add(&traffic, 2, "192.168.1.21", "203.0.113.5", 10, 10);
	add(&traffic, 9, "192.168.1.20", "203.0.113.5", 1500, 90000);
	add(&traffic, 4, "192.168.1.20", "203.0.113.6", 7, 70);
	add(&traffic, 5, "203.0.113.9", "192.168.1.21", 100, 9000);
	add(&traffic, 6, "192.168.1.20", "192.168.1.21", 1u << 30, 0);
	add(&traffic, 7, "192.168.1.20", "224.0.0.251", 1u << 30, 0);
	add(&traffic, 8, "192.168.1.1", "192.168.1.20", 1u << 30, 0);
	add(&traffic, 11, "198.51.100.2", "203.0.113.7", 3, 4);
	add(&traffic, 12, "203.0.113.7", "203.0.113.8", 1u << 30, 0);
	check(ncfg_traffic_end(&traffic, 7000) && traffic.over_ms == 2000, "a second is of the time between");
	ncfg_traffic_join(&traffic);
	check(row_is(&traffic, 0, "192.168.1.20", 40070, 507),
	    "  a device's is what its connections grew by, and all of a new one");
	check(row_is(&traffic, 1, "192.168.1.21", 100, 9000), "  what is fetched of a device is its sending");
	check(row_is(&traffic, 2, "", 4, 3) && traffic.rows[2].own, "  and this machine's own is a row");
	check(traffic.row_count == 3, "  what stays at home, goes to a group or passes through is nobody's");

	ncfg_traffic_begin(&traffic, 9000);
	add(&traffic, 9, "192.168.1.20", "203.0.113.5", 40, 60);
	check(ncfg_traffic_end(&traffic, 9000) && row_is(&traffic, 0, "192.168.1.20", 60, 40),
	    "a number given to another connection counts that one whole");
	ncfg_traffic_begin(&traffic, 9000 + NCFG_TRAFFIC_KEPT_MS + 1);
	add(&traffic, 9, "192.168.1.20", "203.0.113.5", 50, 70);
	check(ncfg_traffic_end(&traffic, 9000 + NCFG_TRAFFIC_KEPT_MS + 1) && traffic.over_ms == 0,
	    "and a look too long ago is not compared with");
	ncfg_traffic_free(&traffic);
}

static void one_device_two_addresses(void)
{
	ncfg_traffic_t traffic;

	memset(&traffic, 0, sizeof(traffic));
	ncfg_traffic_begin(&traffic, 1);
	(void)ncfg_traffic_end(&traffic, 1);
	ncfg_traffic_begin(&traffic, 2001);
	add(&traffic, 1, "fd00::20", "2001:db8::1", 5, 6);
	add(&traffic, 2, "192.168.1.20", "203.0.113.5", 10, 20);
	(void)ncfg_traffic_end(&traffic, 2001);
	ncfg_traffic_held_by(&traffic, "fd00::20", "02:00:00:00:00:20");
	ncfg_traffic_held_by(&traffic, "192.168.1.20", "02:00:00:00:00:20");
	ncfg_traffic_join(&traffic);
	check(traffic.row_count == 1 && row_is(&traffic, 0, "192.168.1.20", 26, 15) &&
	        traffic.rows[0].connections == 2,
	    "the IPv4 and IPv6 of one hardware address are one device, by its IPv4 one");
	ncfg_traffic_free(&traffic);
}

static void put_tuple(ncfg_buf_t *attrs, uint16_t kind, const char *from)
{
	ncfg_buf_t tuple;
	ncfg_buf_t ip;
	uint8_t    address[4];

	(void)inet_pton(AF_INET, from, address);
	ncfg_buf_init(&ip, 0);
	ncfg_buf_init(&tuple, 0);
	ncfg_wire_attr_put(&ip, CTA_IP_V4_SRC, address, sizeof(address));
	ncfg_wire_attr_put_nested(&tuple, CTA_TUPLE_IP, &ip);
	ncfg_wire_attr_put_nested(attrs, kind, &tuple);
	ncfg_buf_free(&ip);
	ncfg_buf_free(&tuple);
}

static void put_counters(ncfg_buf_t *attrs, uint16_t kind, uint8_t thousands)
{
	const uint8_t bytes[8] = { 0, 0, 0, 0, 0, 0, thousands, 1 };
	ncfg_buf_t    counters;

	ncfg_buf_init(&counters, 0);
	ncfg_wire_attr_put(&counters, CTA_COUNTERS_BYTES, bytes, sizeof(bytes));
	ncfg_wire_attr_put_nested(attrs, kind, &counters);
	ncfg_buf_free(&counters);
}

static void a_message(void)
{
	const uint8_t       id[4] = { 1, 2, 3, 4 };
	struct nfgenmsg     head = { AF_INET, 0, 0 };
	ncfg_traffic_flow_t flow;
	ncfg_buf_t          message;
	size_t              cut;
	int                 read = 1;

	ncfg_buf_init(&message, 0);
	ncfg_buf_add(&message, &head, sizeof(head));
	put_tuple(&message, CTA_TUPLE_ORIG, "192.168.1.20");
	put_tuple(&message, CTA_TUPLE_REPLY, "203.0.113.5");
	ncfg_wire_attr_put(&message, CTA_ID, id, sizeof(id));
	check(ncfg_traffic_parse(message.data, message.length, &flow) && !flow.counted && flow.from[3] == 20 &&
	        flow.to[3] == 5,
	    "a connection from before counting began is read, and is not counted");
	put_counters(&message, CTA_COUNTERS_ORIG, 1);
	put_counters(&message, CTA_COUNTERS_REPLY, 2);
	check(ncfg_traffic_parse(message.data, message.length, &flow) && flow.counted && flow.sent == 257 &&
	        flow.answered == 513,
	    "and one since then has its bytes each way");
	for (cut = 0; cut < message.length; cut++) {
		read &= ncfg_traffic_parse(message.data, cut, &flow) == 0 || !flow.counted;
	}
	check(read, "one cut short anywhere is not taken for whole");
	ncfg_buf_free(&message);
}

int main(void)
{
	(void)ncfg_traffic_net("192.168.1.1/24", 0, &nets[0]);
	(void)ncfg_traffic_net("192.168.1.1/24", 1, &nets[1]);
	(void)ncfg_traffic_net("198.51.100.2/24", 1, &nets[2]);
	(void)ncfg_traffic_net("fd00::1/64", 0, &nets[3]);
	check(!ncfg_traffic_net("192.168.1.1", 0, &(ncfg_traffic_net_t){ 0 }) &&
	        !ncfg_traffic_net("192.168.1.1/33", 0, &(ncfg_traffic_net_t){ 0 }) &&
	        !ncfg_traffic_net("wan0/24", 0, &(ncfg_traffic_net_t){ 0 }),
	    "an address with no prefix, too long a one, or none at all is no network");
	two_looks();
	one_device_two_addresses();
	a_message();
	printf("%d failed\n", failures);
	return failures != 0;
}
