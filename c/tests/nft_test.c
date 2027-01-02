/*
 * nft_test.c -- nftables, against bytes rather than against a ruleset.
 *
 * WHY THIS EXISTS
 *   Nothing below opens a socket, and that matters more here than anywhere
 *   else in the port: the machine this is developed on has a real nftables
 *   ruleset with real firewalling in it, and a test that sent what it built
 *   would be a test that could delete somebody's firewall to prove it does not
 *   delete somebody's firewall.
 *
 *   Every assertion about a built transaction is made by **walking the bytes
 *   back with the wire layer**. A hand-written blob would be a second encoder
 *   with no tests of its own, and the first time the two disagreed it is the
 *   test that would be believed.
 *
 * WHAT IS ACTUALLY AT STAKE
 *   Decision 0022 gives this module exactly one table and no more, because the
 *   alternative is a daemon that can break every container host on the machine
 *   -- Docker, podman and libvirt all insert rules into their own tables as
 *   containers come and go. So the centre of this file is not the round trip.
 *   It is the pair of checks that the only names written are netcfgd's own, and
 *   that a message naming anything else is refused -- and the *count* of names
 *   inspected is asserted with them, because a check that walked nothing would
 *   report success exactly as loudly as one that walked six.
 */
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/nft.h"
#include "ncfg/observe.h"
#include "ncfg/observed.h"
#include "ncfg/plan.h"
#include "ncfg/schedule.h"
#include "ncfg/sha256.h"
#include "ncfg/wire.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter_ipv4.h>
#include <linux/rtnetlink.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* See wire_test.c: a truncation tested as a prefix of a longer buffer is not
 * tested at all, because the overread stays inside the same allocation. */
static uint8_t *exact_copy(const void *bytes, size_t length)
{
	uint8_t *copy;

	if (!bytes || length == 0) {
		return NULL;
	}
	copy = malloc(length);
	if (!copy) {
		return NULL;
	}
	memcpy(copy, bytes, length);
	return copy;
}

/* nftables integers are big-endian, which is the opposite of every other
 * integer in this port. A test that wrote them natively would agree with a
 * broken encoder, so this is deliberately not `ncfg_wire_attr_put_u32`. */
static void put_be32(ncfg_buf_t *out, uint16_t kind, uint32_t value)
{
	uint32_t wire = htonl(value);

	ncfg_wire_attr_put(out, kind, &wire, sizeof(wire));
}

static void put_nfgenmsg(ncfg_buf_t *out, uint8_t family, uint16_t res_id)
{
	uint16_t wire = htons(res_id);

	ncfg_buf_add(out, &family, sizeof(family));
	ncfg_buf_add_char(out, 0);
	ncfg_buf_add(out, &wire, sizeof(wire));
}

/* A dump payload: an `nfgenmsg` and its attributes, with no netlink header,
 * which is what the socket layer hands a reader. */
static void nft_payload(ncfg_buf_t *out, uint8_t family, const ncfg_buf_t *attrs)
{
	put_nfgenmsg(out, family, 0);
	if (attrs && attrs->length) {
		ncfg_buf_add(out, attrs->data, attrs->length);
	}
}

/* A whole message, for the cases that have to be fed to the audit. */
static void nft_message(ncfg_buf_t *out, uint16_t type, uint8_t family, uint16_t res_id,
    const ncfg_buf_t *attrs)
{
	ncfg_buf_t body;

	ncfg_buf_init(&body, 0);
	put_nfgenmsg(&body, family, res_id);
	(void)ncfg_wire_build_request(out, type, NLM_F_REQUEST, 1, &body, attrs, NULL, 0);
	ncfg_buf_free(&body);
}

static uint16_t nft_type(uint16_t kind)
{
	return (uint16_t)(((unsigned)NFNL_SUBSYS_NFTABLES << 8) | (unsigned)kind);
}

static int find(const ncfg_wire_attrs_t *area, uint16_t kind, ncfg_wire_attr_t *out)
{
	return ncfg_wire_attrs_find(area, kind, out, NULL, 0) == NCFG_WIRE_OK;
}

static void nested(const ncfg_wire_attr_t *attr, ncfg_wire_attrs_t *out)
{
	ncfg_wire_attrs_start(out, attr->value, attr->length);
}

/* The shape of a masquerade rule, so that each way of getting one wrong can be
 * built by changing one field of a rule that is otherwise right. */
typedef struct {
	const char *table;
	const char *chain;
	uint8_t     family;
	uint32_t    meta_key;
	uint32_t    dreg;
	uint32_t    sreg;
	uint32_t    op;
	const char *name;
	int         with_masq;
} rule_shape_t;

static rule_shape_t good_rule(void)
{
	rule_shape_t shape;

	shape.table = NCFG_NFT_TABLE;
	shape.chain = NCFG_NFT_CHAIN;
	shape.family = NFPROTO_INET;
	shape.meta_key = NFT_META_OIFNAME;
	shape.dreg = NFT_REG_1;
	shape.sreg = NFT_REG_1;
	shape.op = NFT_CMP_EQ;
	shape.name = "wan0";
	shape.with_masq = 1;
	return shape;
}

static void put_expression(ncfg_buf_t *list, const char *name, const ncfg_buf_t *data)
{
	ncfg_buf_t expression;

	ncfg_buf_init(&expression, 0);
	ncfg_wire_attr_put_str(&expression, NFTA_EXPR_NAME, name);
	ncfg_wire_attr_put_nested(&expression, NFTA_EXPR_DATA, data);
	ncfg_wire_attr_put_nested(list, NFTA_LIST_ELEM, &expression);
	ncfg_buf_free(&expression);
}

static void rule_payload(ncfg_buf_t *out, const rule_shape_t *shape)
{
	ncfg_buf_t attrs;
	ncfg_buf_t expressions;
	ncfg_buf_t meta;
	ncfg_buf_t cmp;
	ncfg_buf_t value;
	ncfg_buf_t empty;

	ncfg_buf_init(&meta, 0);
	put_be32(&meta, NFTA_META_KEY, shape->meta_key);
	put_be32(&meta, NFTA_META_DREG, shape->dreg);

	ncfg_buf_init(&value, 0);
	ncfg_wire_attr_put(&value, NFTA_DATA_VALUE, shape->name, strlen(shape->name) + 1u);

	ncfg_buf_init(&cmp, 0);
	put_be32(&cmp, NFTA_CMP_SREG, shape->sreg);
	put_be32(&cmp, NFTA_CMP_OP, shape->op);
	ncfg_wire_attr_put_nested(&cmp, NFTA_CMP_DATA, &value);

	ncfg_buf_init(&empty, 0);
	ncfg_buf_init(&expressions, 0);
	put_expression(&expressions, "meta", &meta);
	put_expression(&expressions, "cmp", &cmp);
	if (shape->with_masq) {
		put_expression(&expressions, "masq", &empty);
	}

	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_str(&attrs, NFTA_RULE_TABLE, shape->table);
	ncfg_wire_attr_put_str(&attrs, NFTA_RULE_CHAIN, shape->chain);
	ncfg_wire_attr_put_nested(&attrs, NFTA_RULE_EXPRESSIONS, &expressions);
	nft_payload(out, shape->family, &attrs);

	ncfg_buf_free(&attrs);
	ncfg_buf_free(&expressions);
	ncfg_buf_free(&empty);
	ncfg_buf_free(&cmp);
	ncfg_buf_free(&value);
	ncfg_buf_free(&meta);
}

/*
 * Every table and chain name a transaction writes, counted into three buckets.
 *
 * The count is the point. `ncfg_nft_writes_only_our_table` answering yes over a
 * buffer it found nothing in is the shape of a gate that passes because its
 * input was empty, so the test asserts how many names were actually read as
 * well as what they were.
 */
static void count_names(const ncfg_buf_t *transaction, int *ours_table, int *ours_chain,
    int *foreign)
{
	/*
	 * Three numbers, and they are every name-valued attribute across the four
	 * message types this module writes. It is three rather than five because
	 * **nftables numbers its attributes per message type**:
	 * `NFTA_TABLE_NAME`, `NFTA_CHAIN_TABLE` and `NFTA_RULE_TABLE` are all 1,
	 * and searching for each of them separately would count the same name
	 * three times.
	 */
	static const uint16_t kinds[] = { NFTA_TABLE_NAME, NFTA_RULE_CHAIN, NFTA_CHAIN_NAME };
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t message;

	*ours_table = 0;
	*ours_chain = 0;
	*foreign = 0;
	ncfg_wire_messages_start(&walk, transaction->data, transaction->length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_wire_attrs_t area;
		size_t at;

		if ((message.header.kind >> 8) != NFNL_SUBSYS_NFTABLES) {
			continue;
		}
		if (!ncfg_wire_message_attrs(&message, NCFG_NFT_NFGENMSG_LEN, &area, NULL, 0)) {
			continue;
		}
		for (at = 0; at < sizeof(kinds) / sizeof(kinds[0]); at++) {
			ncfg_wire_attr_t attr;
			char name[NCFG_NFT_NAME_MAX];

			if (!find(&area, kinds[at], &attr) ||
			    !ncfg_wire_attr_string(&attr, name, sizeof(name), NULL, 0)) {
				continue;
			}
			if (strcmp(name, NCFG_NFT_TABLE) == 0) {
				(*ours_table)++;
			} else if (strcmp(name, NCFG_NFT_CHAIN) == 0) {
				(*ours_chain)++;
			} else {
				(*foreign)++;
			}
		}
	}
}

/* The nth message of a buffer. */
static int message_at(const ncfg_buf_t *buf, size_t want, ncfg_wire_message_t *out)
{
	ncfg_wire_messages_t walk;
	size_t at = 0;

	ncfg_wire_messages_start(&walk, buf->data, buf->length);
	while (ncfg_wire_messages_next(&walk, out, NULL, 0) == NCFG_WIRE_OK) {
		if (at == want) {
			return 1;
		}
		at++;
	}
	return 0;
}

static size_t message_count(const ncfg_buf_t *buf)
{
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t message;
	size_t seen = 0;

	ncfg_wire_messages_start(&walk, buf->data, buf->length);
	while (seen < 1000u && ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		seen++;
	}
	return seen;
}

/*
 * A written rule becomes one kernel rule per combination of its values
 * (10.592 slice 2b), and the bound on that is a refusal with its reason
 * rather than a transaction of thousands of rules.
 */
static void a_rule_is_bounded_in_what_it_becomes(void)
{
	static char          stations[257][18];
	char                *macs[257];
	ncfg_firewall_t      firewall;
	ncfg_firewall_rule_t rule;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	char                 err[NCFG_ERROR_MAX];
	size_t               at;
	int                  ok;

	for (at = 0; at < 257u; at++) {
		(void)snprintf(stations[at], sizeof(stations[at]), "02:00:00:00:%02x:%02x",
		    (unsigned)(at >> 8), (unsigned)(at & 0xffu));
		macs[at] = stations[at];
	}
	memset(&firewall, 0, sizeof(firewall));
	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"many";
	rule.action = NCFG_FIREWALL_DROP;
	rule.protocol = NCFG_FIREWALL_PROTO_ANY;
	rule.mac = macs;
	rule.mac_count = 257u;
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;

	ncfg_buf_init(&out, 0);
	ok = ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err));
	check(!ok && strstr(err, "257 kernel rules") != NULL && out.length == 0u,
	    "a rule that would become 257 kernel rules is refused, saying so, and nothing built");
	ncfg_buf_free(&out);

	rule.mac_count = 256u;
	ncfg_buf_init(&out, 0);
	ok = ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err));
	check(ok && out.length > 0u, "and one that becomes 256 is built");
	ncfg_buf_free(&out);
}

/*
 * The decoder reads back what the writer wrote (0295 A, 10.592 slice 2c),
 * without a kernel: a rule message in a transaction is laid out as a rule in a
 * dump reply is. `tests/live/firewall.sh` does the same against the kernel's
 * own form; this keeps the pair honest in `make check`, which runs no kernel.
 */
static void what_is_written_is_read_back(void)
{
	static char         *from[] = { (char *)"192.168.7.9/16" };
	static char         *mac[] = { (char *)"de:ad:be:*" };
	static char         *states[] = { (char *)"related", (char *)"established" };
	static int64_t       port[] = { 22 };
	ncfg_firewall_rule_t rules[2];
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	int                  read = 0;
	int                  right = 0;

	memset(rules, 0, sizeof(rules));
	rules[0].name = (char *)"ssh";
	rules[0].action = NCFG_FIREWALL_ACCEPT;
	rules[0].protocol = NCFG_FIREWALL_PROTO_TCP;
	rules[0].ports = port;
	rules[0].port_count = 1u;
	rules[0].from = from;
	rules[0].from_count = 1u;
	rules[0].states = states;
	rules[0].state_count = 2u;
	rules[1].name = (char *)"vendor";
	rules[1].action = NCFG_FIREWALL_REJECT;
	rules[1].protocol = NCFG_FIREWALL_PROTO_ANY;
	rules[1].interface = (char *)"eth0";
	rules[1].mac = mac;
	rules[1].mac_count = 1u;
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.rules = rules;
	firewall.input.rule_count = 2u;

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a transaction carrying two rules is built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		read++;
		if (!ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			continue;
		}
		if (strcmp(one.name, "ssh") == 0 && one.action == NCFG_FIREWALL_ACCEPT &&
		    one.protocol == NCFG_FIREWALL_PROTO_TCP && one.has_port && one.port == 22u &&
		    strcmp(one.from, "192.168.0.0/16") == 0 && one.states == 6u) {
			right++;
		}
		if (strcmp(one.name, "vendor") == 0 && one.action == NCFG_FIREWALL_REJECT &&
		    strcmp(one.interface, "eth0") == 0 && strcmp(one.mac, "de:ad:be:*") == 0) {
			right++;
		}
	}
	check(read == 2 && right == 2,
	    "each rule reads back as written, the address normalised to its network");
	ncfg_buf_free(&out);
}

/*
 * `translated = true` is `ct status dnat` (0310): written as the status
 * register masked with IPS_DST_NAT, read back as the same flag, and part of
 * the digest -- so a rule that gains or loses it is one the kernel holds
 * differently, and an apply is planned rather than "nothing to do".
 */
static void a_translated_rule_is_written_read_and_digested(void)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_buf_t           with;
	ncfg_buf_t           without;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	int                  read_translated = -1;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"mapped";
	rule.action = NCFG_FIREWALL_ACCEPT;
	rule.protocol = NCFG_FIREWALL_PROTO_ANY;
	rule.interface = (char *)"wan0";
	rule.translated = 1;
	memset(&firewall, 0, sizeof(firewall));
	firewall.forward.policy = NCFG_FIREWALL_POLICY_DROP;
	firewall.forward.rules = &rule;
	firewall.forward.rule_count = 1u;

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a forward chain accepting translated connections is built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err)) && strcmp(one.name, "mapped") == 0) {
			read_translated = one.translated;
		}
	}
	check(read_translated == 1, "  and reads back as translated, which the decoder refused before");
	ncfg_buf_free(&out);

	ncfg_buf_init(&with, 0);
	ncfg_buf_init(&without, 0);
	(void)ncfg_nft_firewall_rule_text("forward", &rule, &with);
	rule.translated = 0;
	(void)ncfg_nft_firewall_rule_text("forward", &rule, &without);
	check(with.length != without.length || memcmp(with.data, without.data, with.length) != 0,
	    "  the translation is part of what a rule's digest is taken over");
	check(!strstr(without.data ? without.data : "", "translated"),
	    "  and a rule without it digests as every rule before 0310 did");
	ncfg_buf_free(&with);
	ncfg_buf_free(&without);
}

/*
 * `over` (10.885): a meter per family -- a set keyed on the source address,
 * in netcfgd's table and passing its audit -- and a rule per family updating
 * it with a limit, each read back as the rate the document keeps. An address
 * that names a family makes it one of each.
 */
/* Whether RULE in this chain has its connections kept off the fast path (10.1172),
 * counted in the rules the observer reads back; -1 where it does not build. */
static int kept_off_the_fast_path(const ncfg_firewall_rule_t *rule, int prerouting, int input)
{
	static const char *const devices[2] = { "lan0", "wan0" };
	const ncfg_nft_offload_t offload = { 0, devices, 2u };
	ncfg_firewall_rule_t     one = *rule;
	ncfg_firewall_chain_t    before;
	ncfg_firewall_t          firewall;
	ncfg_buf_t               out;
	ncfg_nft_batch_t         batch;
	ncfg_wire_messages_t     walk;
	ncfg_wire_message_t      message;
	char                     err[NCFG_ERROR_MAX];
	int                      kept = 0;

	memset(&firewall, 0, sizeof(firewall));
	memset(&before, 0, sizeof(before));
	if (prerouting) {
		before.rules = &one;
		before.rule_count = 1u;
		firewall.prerouting = &before;
	} else {
		(input ? &firewall.input : &firewall.forward)->rules = &one;
		(input ? &firewall.input : &firewall.forward)->rule_count = 1u;
	}
	ncfg_buf_init(&out, 0);
	if (!ncfg_nft_build_replace_all(&out, 1u, 0, NULL, 0, &firewall, NULL, 0, &offload, NULL, 0,
	        &batch, err, sizeof(err))) {
		fprintf(stderr, "    %s\n", err);
		ncfg_buf_free(&out);
		return -1;
	}
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t read_back;

		if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE &&
		    ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &read_back, err,
		        sizeof(err)) &&
		    memmem(message.payload, message.payload_length, NCFG_NFT_SET_FLOW_SLOW,
		        strlen(NCFG_NFT_SET_FLOW_SLOW))) {
			kept = 1;
		}
	}
	ncfg_buf_free(&out);
	return kept;
}

static void a_rule_asked_of_each_packet_keeps_its_connections(void)
{
	char                *fresh[1] = { (char *)"new" };
	ncfg_firewall_rule_t plain;
	ncfg_firewall_rule_t rule;

	memset(&plain, 0, sizeof(plain));
	plain.name = (char *)"one";
	plain.action = NCFG_FIREWALL_DROP;
	check(kept_off_the_fast_path(&plain, 0, 0) == 0, "a rule that says no is asked once");
	rule = plain;
	rule.over = (char *)"8/900s";
	check(kept_off_the_fast_path(&rule, 0, 0) == 1, "one with a rate is asked of every packet");
	check(kept_off_the_fast_path(&rule, 0, 1) == 0,
	    "  but not of what this host takes in, which nothing offloads");
	rule.states = fresh;
	rule.state_count = 1u;
	check(kept_off_the_fast_path(&rule, 0, 0) == 0, "  nor where it is for new connections");
	rule = plain;
	rule.hours = (char *)"21:00-07:00";
	check(kept_off_the_fast_path(&rule, 0, 0) == 1, "one that goes by the clock is");
	rule = plain;
	rule.action = NCFG_FIREWALL_NONE;
	rule.set_mark = (char *)"0x7";
	check(kept_off_the_fast_path(&rule, 0, 0) == 1, "a mark set on what goes on is");
	check(kept_off_the_fast_path(&rule, 1, 0) == 0, "  but not one set for the route");
}

static void an_over_rule_is_a_meter_per_family(void)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_buf_t           text;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	int64_t              port = 22;
	char                *states[1] = { (char *)"new" };
	char                *from[1] = { (char *)"192.0.2.0/24" };
	char                 err[NCFG_ERROR_MAX];
	int                  sets = 0, rules = 0, read_back = 0;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"ssh-guard";
	rule.action = NCFG_FIREWALL_DROP;
	rule.protocol = NCFG_FIREWALL_PROTO_TCP;
	rule.ports = &port;
	rule.port_count = 1u;
	rule.states = states;
	rule.state_count = 1u;
	rule.over = (char *)"8/900s";
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "an input chain with a per-source guard is built");
	check(ncfg_nft_writes_only_our_table(out.data, out.length, err, sizeof(err)),
	    "  and its meters pass the audit of what netcfgd may write");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) == NFT_MSG_NEWSET) {
			sets++;
		}
		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		rules++;
		if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err)) && strcmp(one.over, "8/900s") == 0) {
			read_back++;
		}
	}
	check(sets == 2 && rules == 2, "  a meter and a rule for IPv4, and the same for IPv6");
	check(read_back == 2, "  each rule read back with the rate the document keeps");
	ncfg_buf_free(&out);
	/* Whatever unit it is written in (10.898): a window a minute divides, one
	 * only its own seconds do, and the hour's 8 in 15 minutes above. */
	{
		static const char *const windows[] = { "5/60s", "3/13s", "1/1s", "100/86400s" };
		size_t                   w;
		int                      same = 0;

		for (w = 0; w < sizeof(windows) / sizeof(windows[0]); w++) {
			rule.over = (char *)windows[w];
			ncfg_buf_init(&out, 0);
			if (ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err,
			        sizeof(err))) {
				ncfg_wire_messages_start(&walk, out.data, out.length);
				while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
					ncfg_nft_kernel_rule_t one;

					if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE &&
					    ncfg_nft_firewall_rule_read(message.payload, message.payload_length,
					        &one, err, sizeof(err)) && strcmp(one.over, windows[w]) == 0) {
						same++;
						break;
					}
				}
			}
			ncfg_buf_free(&out);
		}
		check(same == 4, "  and a rate in any window reads back as the document keeps it");
	}
	/* A zone's cap (10.928): bytes a second, keyed on the source or, with
	 * `@dst`, the destination -- each read back exactly, or the planner would
	 * see a hand edit on every pass. */
	{
		static const char *const caps[] = { "B625000/1s", "B625000/1s@dst", "B1000/1s" };
		size_t                   w;
		int                      same = 0;

		for (w = 0; w < sizeof(caps) / sizeof(caps[0]); w++) {
			rule.over = (char *)caps[w];
			ncfg_buf_init(&out, 0);
			if (ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err,
			        sizeof(err))) {
				ncfg_wire_messages_start(&walk, out.data, out.length);
				while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
					ncfg_nft_kernel_rule_t one;

					if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE &&
					    ncfg_nft_firewall_rule_read(message.payload, message.payload_length,
					        &one, err, sizeof(err)) && strcmp(one.over, caps[w]) == 0) {
						same++;
						break;
					}
				}
			}
			ncfg_buf_free(&out);
		}
		check(same == 3, "  and a cap in bytes, either way, reads back as compiled");
		rule.over = (char *)"8/900s";
	}

	rule.from = from;
	rule.from_count = 1u;
	sets = rules = read_back = 0;
	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a guard on an IPv4 source is built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		sets += (message.header.kind & 0xffu) == NFT_MSG_NEWSET;
		rules += (message.header.kind & 0xffu) == NFT_MSG_NEWRULE;
	}
	check(sets == 1 && rules == 1, "  as one meter and one rule: its address chose the family");
	ncfg_buf_free(&out);

	ncfg_buf_init(&text, 0);
	(void)ncfg_nft_firewall_rule_text("input", &rule, &text);
	check(strstr(text.data ? text.data : "", "over 8/900s\n") != NULL,
	    "  and the rate is part of what the rule's digest is taken over");
	ncfg_buf_free(&text);
}

/*
 * An icmp guard counts in IPv4's meter alone and an icmpv6 one in IPv6's
 * (10.905): the other family's rule matches no packet, and nft prints it as a
 * ruleset it cannot load back. One whose addresses are all the other
 * family's is refused, naming the protocol.
 */
static void an_icmp_guard_counts_in_its_own_family(void)
{
	static const int     protocols[2] = { NCFG_FIREWALL_PROTO_ICMP, NCFG_FIREWALL_PROTO_ICMPV6 };
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	char                *v6[1] = { (char *)"2001:db8::/32" };
	size_t               p;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"ping-flood";
	rule.action = NCFG_FIREWALL_DROP;
	rule.over = (char *)"20/60s";
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;
	for (p = 0; p < 2u; p++) {
		int sets = 0, rules = 0, metered = 0;

		rule.protocol = protocols[p];
		ncfg_buf_init(&out, 0);
		check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err,
		          sizeof(err)),
		    p ? "an icmpv6 guard is built" : "an icmp guard is built");
		ncfg_wire_messages_start(&walk, out.data, out.length);
		while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
			sets += (message.header.kind & 0xffu) == NFT_MSG_NEWSET;
			if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE) {
				ncfg_nft_kernel_rule_t one;

				rules++;
				if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one,
				        err, sizeof(err))) {
					metered = one.over[0] != '\0';
				}
			}
		}
		check(sets == 1 && rules == 1 && metered,
		    "  one meter and one rule, in its protocol's family only");
		ncfg_buf_free(&out);
	}
	rule.protocol = NCFG_FIREWALL_PROTO_ICMP;
	rule.from = v6;
	rule.from_count = 1u;
	ncfg_buf_init(&out, 0);
	check(!ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)) &&
	        strstr(err, "icmp from addresses of the other family") != NULL,
	    "an icmp guard on IPv6 sources only is refused, naming why");
	ncfg_buf_free(&out);
}

/*
 * `log = true` (0330): each combination is two kernel rules, the log's first
 * -- the matches, a rated `log`, no verdict -- then the verdict's, both under
 * the rule's name and digest. Read back, the first is a log row and the
 * second the drop; the log word is part of the digest.
 */
static void a_logged_rule_is_a_log_then_its_verdict(void)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_buf_t           text;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	int64_t              ports[2] = { 23, 2323 };
	char                 err[NCFG_ERROR_MAX];
	char                 order[16] = "";
	char                 digests[2][NCFG_NFT_DIGEST_HEX + 1u];
	int                  rules = 0, unread = 0;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"telnet";
	rule.action = NCFG_FIREWALL_DROP;
	rule.protocol = NCFG_FIREWALL_PROTO_TCP;
	rule.ports = ports;
	rule.port_count = 2u;
	rule.log = 1;
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;
	memset(digests, 0, sizeof(digests));

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a logged rule is built");
	check(ncfg_nft_writes_only_our_table(out.data, out.length, err, sizeof(err)),
	    "  and passes the audit of what netcfgd may write");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		if (!ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			unread++;
			continue;
		}
		if (rules < 4 && strlen(order) + 2u < sizeof(order)) {
			strcat(order, one.log ? "L" : "V");
		}
		if (rules < 2) {
			(void)snprintf(digests[rules], sizeof(digests[rules]), "%s", one.digest);
		}
		rules++;
	}
	check(unread == 0, "  every kernel rule reads back");
	check(rules == 4 && strcmp(order, "LVLV") == 0,
	    "  as the log's rule then the verdict's, for each port");
	check(strcmp(digests[0], digests[1]) == 0 && digests[0][0],
	    "  both under the written rule's one digest");
	ncfg_buf_free(&out);

	ncfg_buf_init(&text, 0);
	(void)ncfg_nft_firewall_rule_text("input", &rule, &text);
	check(strstr(text.data ? text.data : "", "log\n") != NULL,
	    "  and logging is part of what the digest is taken over");
	ncfg_buf_free(&text);
}

/*
 * A counter ahead of every verdict (10.901): a verdict's rule carries one and
 * reads its count back, a log's rule carries none, and an installed rule with
 * no counter -- one an older netcfgd wrote -- is not the rule this build
 * writes, so the first plan after an upgrade replaces it.
 */
static void a_verdict_rule_counts_and_a_log_rule_does_not(void)
{
	ncfg_firewall_rule_t          rule;
	ncfg_firewall_t               firewall;
	ncfg_buf_t                    out;
	ncfg_nft_batch_t              batch;
	ncfg_wire_messages_t          walk;
	ncfg_wire_message_t           message;
	ncfg_observed_firewall_rule_t seen;
	ncfg_nft_kernel_rule_t        verdict;
	char                          err[NCFG_ERROR_MAX];
	int                           counted_verdicts = 0, counted_logs = 0, verdicts = 0;
	int                           planted = 0;
	const struct nlattr           bytes_header = { 12, NFTA_COUNTER_BYTES };
	const struct nlattr           packets_header = { 12, NFTA_COUNTER_PACKETS };

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"ssh";
	rule.action = NCFG_FIREWALL_DROP;
	rule.protocol = NCFG_FIREWALL_PROTO_TCP;
	rule.ports = (int64_t[]){ 22 };
	rule.port_count = 1u;
	rule.log = 1;
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;
	memset(&verdict, 0, sizeof(verdict));

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a logged rule with its counter is built");
	check(ncfg_nft_writes_only_our_table(out.data, out.length, err, sizeof(err)),
	    "  and passes the audit of what netcfgd may write");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;
		uint8_t               *bytes = (uint8_t *)message.payload;
		size_t                 at;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE ||
		    !ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			continue;
		}
		if (one.log) {
			counted_logs += one.counted;
			continue;
		}
		verdicts++;
		counted_verdicts += one.counted && one.packets == 0u && one.bytes == 0u;
		/* What the kernel would hand back after 42 packets: the packets
		 * member -- a 12-byte attribute of NFTA_COUNTER_PACKETS after one of
		 * NFTA_COUNTER_BYTES, each header two native u16s, as this machine
		 * holds them -- and its big-endian eight bytes, set. The headers
		 * were written out as a little-endian machine's, and on MIPS
		 * nothing matched (2026-12-22). */
		for (at = 0; !planted && at + 12u <= message.payload_length; at++) {
			if (at >= 12u && memcmp(&bytes[at], &packets_header, 4u) == 0 &&
			    memcmp(&bytes[at - 12u], &bytes_header, 4u) == 0) {
				bytes[at + 11u] = 42u;
				planted = 1;
			}
		}
		if (planted) {
			(void)ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &verdict,
			    err, sizeof(err));
		}
	}
	check(verdicts == 1 && counted_verdicts == 1,
	    "  the verdict's rule carries a counter, read back at zero");
	check(counted_logs == 0, "  the log's rule carries none");
	check(planted && verdict.counted && verdict.packets == 42u,
	    "  and a count the kernel kept reads back as the count");
	ncfg_buf_free(&out);

	memset(&seen, 0, sizeof(seen));
	seen.chain = verdict.chain;
	seen.name = verdict.name;
	seen.digest = verdict.digest;
	seen.action = (char *)"drop";
	seen.protocol = (char *)"tcp";
	seen.port.has = 1;
	seen.port.value = 22;
	seen.packets.has = 1;
	seen.packets.value = 42;
	seen.bytes.has = 1;
	check(ncfg_nft_kernel_rule_matches(&verdict, &seen),
	    "  an installed rule matches whatever it has counted");
	seen.packets.has = 0;
	seen.bytes.has = 0;
	check(!ncfg_nft_kernel_rule_matches(&verdict, &seen),
	    "  and one with no counter, as an older netcfgd wrote it, does not");
}

/*
 * `log` beside `over` (0338): the log's rule clears the reserved mark bit,
 * counts the meter, sets the bit and logs; the verdict's rule matches the bit
 * in the meter's place and clears it. So the meter is counted once a packet,
 * each row reads back marked, and a bit other than netcfgd's is refused.
 */
static void a_logged_guard_counts_its_meter_once(void)
{
	ncfg_firewall_rule_t          rule;
	ncfg_firewall_t               firewall;
	ncfg_buf_t                    out;
	ncfg_nft_batch_t              batch;
	ncfg_wire_messages_t          walk;
	ncfg_wire_message_t           message;
	ncfg_nft_kernel_rule_t        verdict;
	ncfg_observed_firewall_rule_t seen;
	char                          err[NCFG_ERROR_MAX];
	char                          order[16] = "";
	int                           sets = 0, metered_logs = 0, marked = 0, unread = 0;
	int                           tampered = 0, refused = 0;
	const uint32_t                high_bit = 0x80000000u, next_bit = 0x40000000u;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"ssh";
	rule.action = NCFG_FIREWALL_DROP;
	rule.protocol = NCFG_FIREWALL_PROTO_TCP;
	rule.ports = (int64_t[]){ 22 };
	rule.port_count = 1u;
	rule.over = (char *)"8/900s";
	rule.log = 1;
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;
	memset(&verdict, 0, sizeof(verdict));

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a logged guard is built");
	check(ncfg_nft_writes_only_our_table(out.data, out.length, err, sizeof(err)),
	    "  and passes the audit of what netcfgd may write");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;
		uint8_t               *bytes = (uint8_t *)message.payload;
		size_t                 at;

		sets += (message.header.kind & 0xffu) == NFT_MSG_NEWSET;
		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		if (!ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			unread++;
			continue;
		}
		if (strlen(order) + 2u < sizeof(order)) {
			strcat(order, one.log ? "L" : "V");
		}
		marked += one.marked;
		if (one.log) {
			metered_logs += strcmp(one.over, "8/900s") == 0 && !one.counted;
		} else if (!verdict.name[0]) {
			verdict = one;
			check(!one.over[0] && one.counted, "  the verdict's rule has no meter of its own, "
			    "and counts");
		}
		/* The log's XOR of the bit, 0x80000000 in this machine's order,
		 * turned into the bit below it: a mark netcfgd does not set. Its
		 * attribute's type is the native u16 before it. */
		for (at = 0; one.log && !tampered && at + 4u <= message.payload_length; at++) {
			uint16_t type = 0;

			if (at >= 8u) {
				memcpy(&type, &bytes[at - 2u], sizeof(type));
			}
			if (memcmp(&bytes[at], &high_bit, 4u) == 0 && at >= 8u &&
			    (type & NLA_TYPE_MASK) == NFTA_DATA_VALUE) {
				memcpy(&bytes[at], &next_bit, 4u);
				tampered = 1;
				refused = !ncfg_nft_firewall_rule_read(message.payload,
				    message.payload_length, &one, err, sizeof(err)) &&
				    strstr(err, "packet mark") != NULL;
			}
		}
	}
	check(sets == 2, "  one meter per family, as an unaddressed guard has");
	check(unread == 0 && strcmp(order, "LVLV") == 0,
	    "  each family the log's rule then the verdict's, all read back");
	check(metered_logs == 2, "  the meter in the log's rule, and no counter there");
	check(marked == 4, "  every one of them marked");
	check(tampered && refused, "  and a log setting another bit is refused, naming the mark");
	ncfg_buf_free(&out);

	memset(&seen, 0, sizeof(seen));
	seen.chain = verdict.chain;
	seen.name = verdict.name;
	seen.digest = verdict.digest;
	seen.action = (char *)"drop";
	seen.protocol = (char *)"tcp";
	seen.port.has = 1;
	seen.port.value = 22;
	seen.packets.has = 1;
	seen.bytes.has = 1;
	seen.marked = 1;
	check(ncfg_nft_kernel_rule_matches(&verdict, &seen),
	    "  an installed verdict's rule matching the mark is the expected one");
	seen.marked = 0;
	check(!ncfg_nft_kernel_rule_matches(&verdict, &seen),
	    "  and one that is not marked is a difference");
}

/*
 * A port range (0331): one kernel rule per single port and per range, the
 * range as one `range` expression, each read back as what was written.
 */
static void a_port_range_is_one_kernel_rule(void)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_buf_t           text;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	int64_t              port = 27015;
	char                *ranges[1] = { (char *)"6000-6010" };
	char                 err[NCFG_ERROR_MAX];
	char                 seen[64] = "";
	int                  rules = 0;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"games";
	rule.action = NCFG_FIREWALL_ACCEPT;
	rule.protocol = NCFG_FIREWALL_PROTO_UDP;
	rule.ports = &port;
	rule.port_count = 1u;
	rule.port_ranges = ranges;
	rule.port_range_count = 1u;
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a rule with a port and a range is built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		rules++;
		if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			char piece[24];

			(void)snprintf(piece, sizeof(piece), "%s%s", seen[0] ? " " : "",
			    one.port_range[0] ? one.port_range : one.has_port ? "port" : "none");
			if (strlen(seen) + strlen(piece) < sizeof(seen)) {
				strcat(seen, piece);
			}
		}
	}
	check(rules == 2 && strcmp(seen, "port 6000-6010") == 0,
	    "  as two kernel rules, the range read back as written");
	ncfg_buf_free(&out);

	ncfg_buf_init(&text, 0);
	(void)ncfg_nft_firewall_rule_text("input", &rule, &text);
	check(strstr(text.data ? text.data : "", "port_range 6000-6010\n") != NULL,
	    "  and the range is part of what the digest is taken over");
	ncfg_buf_free(&text);
}

/* MSS clamping (0334): its own chain, two rules an interface, each read back
 * as the interface and the way it matches; the audit takes the chain. */
static void an_mss_clamp_is_two_rules_an_interface(void)
{
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	const char *const    clamp[1] = { "ppp0" };
	char                 err[NCFG_ERROR_MAX];
	int                  chains = 0, leaving = 0, arriving = 0;

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace_all(&out, 1u, 0, NULL, 0, NULL, NULL, 0, NULL, clamp, 1u,
	          &batch, err, sizeof(err)),
	    "a table that only clamps the MSS is built");
	check(ncfg_nft_writes_only_our_table(out.data, out.length, err, sizeof(err)),
	    "  and its `mss` chain passes the audit");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		char name[NCFG_NFT_IFNAME_MAX];
		int  way = -1;

		chains += (message.header.kind & 0xffu) == NFT_MSG_NEWCHAIN;
		if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE &&
		    ncfg_nft_rule_mss(message.payload, message.payload_length, name, sizeof(name),
		        &way) && strcmp(name, "ppp0") == 0) {
			leaving += way == 1;
			arriving += way == 0;
		}
	}
	check(chains == 1 && leaving == 1 && arriving == 1,
	    "  as one chain and two rules, one each way, read back");
	ncfg_buf_free(&out);
}

/* Slots (0340): two sets and two rules a slot, ahead of the chain's written
 * rules, each rule read back as the slot. */
static void a_slot_is_two_sets_and_two_rules_first(void)
{
	ncfg_buf_t            out;
	ncfg_nft_batch_t      batch;
	ncfg_wire_messages_t  walk;
	ncfg_wire_message_t   message;
	ncfg_firewall_t       firewall;
	ncfg_firewall_rule_t  rule;
	ncfg_firewall_slot_t  slots[1];
	char                  name[] = "quarantine";
	char                  rule_name[] = "lan-out";
	char                  err[NCFG_ERROR_MAX];
	int                   sets = 0, slot_rules = 0, first_rule_after = 0, ipv6 = 0;

	memset(&firewall, 0, sizeof(firewall));
	memset(&rule, 0, sizeof(rule));
	memset(slots, 0, sizeof(slots));
	rule.name = rule_name;
	rule.action = NCFG_FIREWALL_ACCEPT;
	slots[0].name = name;
	slots[0].action = NCFG_FIREWALL_REJECT;
	slots[0].match = NCFG_FIREWALL_SLOT_TO;
	slots[0].timeout = 600;
	firewall.forward.policy = NCFG_FIREWALL_POLICY_DROP;
	firewall.forward.rules = &rule;
	firewall.forward.rule_count = 1;
	firewall.forward.slots = slots;
	firewall.forward.slot_count = 1;
	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a firewall with a slot is built");
	check(ncfg_nft_writes_only_our_table(out.data, out.length, err, sizeof(err)),
	    "  and its sets pass the audit");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_slot_t opened;
		ncfg_nft_kernel_rule_t one;

		sets += (message.header.kind & 0xffu) == NFT_MSG_NEWSET;
		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		if (ncfg_nft_rule_slot(message.payload, message.payload_length, &opened)) {
			slot_rules += strcmp(opened.chain, "forward") == 0 &&
			    strcmp(opened.name, "quarantine") == 0 &&
			    opened.slot.action == NCFG_FIREWALL_REJECT &&
			    opened.slot.match == NCFG_FIREWALL_SLOT_TO && opened.slot.timeout == 600;
			ipv6 += opened.ipv6;
		} else if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one,
		               NULL, 0)) {
			first_rule_after = slot_rules == 2;
		}
	}
	check(sets == 2 && slot_rules == 2 && ipv6 == 1,
	    "  as a set and a rule per family, each read back as the slot");
	check(first_rule_after, "  ahead of the chain's written rule (0339)");
	ncfg_buf_free(&out);

	slots[0].name = (char *)"no spaces";
	ncfg_buf_init(&out, 0);
	check(!ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a slot name no set can carry is refused before anything is written");
	ncfg_buf_free(&out);
}

/* A slot's members carried across a replacement, and a live write (0340). */
static void slot_members_are_carried_and_written(void)
{
	ncfg_buf_t             out;
	ncfg_nft_batch_t       batch;
	ncfg_wire_messages_t   walk;
	ncfg_wire_message_t    message;
	ncfg_firewall_t        firewall;
	ncfg_firewall_slot_t   slots[1];
	ncfg_nft_slot_member_t members[3];
	char                   name[] = "quarantine";
	char                   err[NCFG_ERROR_MAX];
	int                    order_ok = 1, elements = 0, sets = 0, rules = 0;

	memset(&firewall, 0, sizeof(firewall));
	memset(slots, 0, sizeof(slots));
	memset(members, 0, sizeof(members));
	slots[0].name = name;
	slots[0].action = NCFG_FIREWALL_DROP;
	firewall.input.slots = slots;
	firewall.input.slot_count = 1;
	/* One of each family, and one of a slot the document no longer has. */
	(void)strcpy(members[0].slot, "quarantine");
	members[0].address[0] = 192;
	members[0].address[3] = 7;
	(void)strcpy(members[1].slot, "quarantine");
	members[1].ipv6 = 1;
	members[1].address[0] = 0x20;
	members[1].remaining_ms = 60000u;
	(void)strcpy(members[2].slot, "gone");
	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace_carrying(&out, 1u, 1, NULL, 0, &firewall, NULL, 0, NULL, NULL,
	          0, members, 3u, &batch, err, sizeof(err)),
	    "a replacement carrying a slot's members is built");
	check(ncfg_nft_writes_only_our_table(out.data, out.length, err, sizeof(err)),
	    "  and the members pass the audit");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		const unsigned kind = message.header.kind & 0xffu;

		if (kind == NFT_MSG_NEWSET) {
			sets++;
		} else if (kind == NFT_MSG_NEWSETELEM) {
			order_ok = order_ok && sets > elements && rules == 0;
			elements++;
		} else if (kind == NFT_MSG_NEWRULE) {
			rules++;
		}
	}
	check(elements == 2 && order_ok,
	    "  one element message a family, each after its set and before the rules");
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_slot_write(&out, 1u, "quarantine", 1, "192.0.2.7", 600u, &batch, err,
	          sizeof(err)),
	    "a live write is one audited transaction");
	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	check(!ncfg_nft_build_slot_write(&out, 1u, "quarantine", 1, "192.0.2.0/24", 0u, &batch,
	          err, sizeof(err)) && strstr(err, "single addresses") != NULL,
	    "  and a network is refused, naming why");
	check(!ncfg_nft_build_slot_write(&out, 1u, "../x", 0, "192.0.2.7", 0u, &batch, err,
	          sizeof(err)),
	    "  and so is a name no slot can have");
	check(out.length == 0u, "  with nothing written for either");
	ncfg_buf_free(&out);

	/* What offload carries, taken back behind such a write (10.1174). */
	{
		static const char *const devices[2] = { "lan0", "wan0" };
		const ncfg_nft_offload_t offload = { 0, devices, 2u };
		int                      deleted_rules = 0, deleted_table = 0, emptied = 0, written = 0;
		int                      in_order = 1;

		ncfg_buf_init(&out, 0);
		check(ncfg_nft_build_offload_again(&out, 1u, &offload, &batch, err, sizeof(err)),
		    "flow offload written again is one audited transaction");
		ncfg_wire_messages_start(&walk, out.data, out.length);
		while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
			const uint32_t of = message.header.kind & 0xffu;

			if ((message.header.kind >> 8) != NFNL_SUBSYS_NFTABLES) {
				continue;
			}
			if (of == NFT_MSG_DELRULE) {
				deleted_rules++;
			} else if (of == NFT_MSG_DELFLOWTABLE) {
				in_order = in_order && deleted_rules == 1;
				deleted_table++;
			} else if (of == NFT_MSG_DELSETELEM) {
				emptied++;
			} else if (of == NFT_MSG_NEWFLOWTABLE || of == NFT_MSG_NEWRULE) {
				in_order = in_order && deleted_table == 1 && emptied == 2;
				written++;
			}
		}
		check(deleted_rules == 1 && deleted_table == 1 && emptied == 2 &&
		          written == 1 + (int)NCFG_NFT_OFFLOAD_RULES && in_order,
		    "  its rules, its flowtable and what it remembers go, and then it is written");
		ncfg_buf_free(&out);
	}
}

/* ICMP types (0333): one kernel rule each, each read back as its type. */
static void icmp_types_are_one_kernel_rule_each(void)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	int64_t              types[2] = { 135, 136 };
	char                 err[NCFG_ERROR_MAX];
	int                  sum = 0, rules = 0;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"nd";
	rule.action = NCFG_FIREWALL_ACCEPT;
	rule.protocol = NCFG_FIREWALL_PROTO_ICMPV6;
	rule.icmp_types = types;
	rule.icmp_type_count = 2u;
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_DROP;
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;
	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "an icmpv6 rule with two types is built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		rules++;
		if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err)) && one.has_icmp_type) {
			sum += one.icmp_type;
		}
	}
	check(rules == 2 && sum == 135 + 136, "  as two kernel rules, each read back as its type");
	ncfg_buf_free(&out);
}

/* The tunnel and IPsec protocols (0335), each read back as itself, and sctp's
 * port where tcp's is. */
static void tunnel_protocols_read_back(void)
{
	static const int protocols[] = { NCFG_FIREWALL_PROTO_GRE, NCFG_FIREWALL_PROTO_ESP,
		NCFG_FIREWALL_PROTO_AH, NCFG_FIREWALL_PROTO_SCTP, NCFG_FIREWALL_PROTO_IPIP,
		NCFG_FIREWALL_PROTO_SIT };
	enum { count = sizeof(protocols) / sizeof(protocols[0]) };
	ncfg_firewall_rule_t rules[count];
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 names[count][8];
	char                 err[NCFG_ERROR_MAX];
	int64_t              port = 2905;
	size_t               at, read = 0, matched = 0;
	int                  sctp_port = 0;

	memset(rules, 0, sizeof(rules));
	for (at = 0; at < count; at++) {
		snprintf(names[at], sizeof(names[at]), "p%zu", at);
		rules[at].name = names[at];
		rules[at].action = NCFG_FIREWALL_ACCEPT;
		rules[at].protocol = protocols[at];
		if (protocols[at] == NCFG_FIREWALL_PROTO_SCTP) {
			rules[at].ports = &port;
			rules[at].port_count = 1u;
		}
	}
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_DROP;
	firewall.input.rules = rules;
	firewall.input.rule_count = count;
	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "gre, esp, ah, sctp, ipip and sit rules are built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE ||
		    !ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			continue;
		}
		read++;
		for (at = 0; at < count; at++) {
			if (strcmp(one.name, names[at]) == 0 && one.protocol == protocols[at]) {
				matched++;
			}
		}
		if (one.protocol == NCFG_FIREWALL_PROTO_SCTP && one.has_port && one.port == 2905) {
			sctp_port = 1;
		}
	}
	check(read == count && matched == count, "  each read back as its own protocol");
	check(sctp_port, "  and sctp's port read back where tcp's is");
	for (at = 0; at < count; at++) {
		const char *word = ncfg_nft_protocol_word(protocols[at]);

		check(word && *word, "  and each has a word for ncfg status");
	}
	ncfg_buf_free(&out);
}

/* A tcp reject answering with a reset (0332), read back as one. */
static void a_reset_reads_back_as_a_reset(void)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	int                  resets = 0, rules = 0;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"ident";
	rule.action = NCFG_FIREWALL_REJECT;
	rule.protocol = NCFG_FIREWALL_PROTO_TCP;
	rule.reset = 1;
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall.input.rules = &rule;
	firewall.input.rule_count = 1u;
	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a tcp reject with a reset is built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		rules++;
		if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err)) && one.reset && one.action == NCFG_FIREWALL_REJECT) {
			resets++;
		}
	}
	check(rules == 1 && resets == 1, "  and reads back as a reject answering with a reset");
	ncfg_buf_free(&out);
}

/* The kernel rules one input chain of `rules` becomes, read back; their count. */
static size_t read_back(ncfg_firewall_rule_t *rules, size_t count, ncfg_nft_kernel_rule_t *out,
    size_t out_max)
{
	ncfg_firewall_t      firewall;
	ncfg_buf_t           built;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	size_t               read = 0;

	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_DROP;
	firewall.input.rules = rules;
	firewall.input.rule_count = count;
	ncfg_buf_init(&built, 0);
	if (!ncfg_nft_build_replace(&built, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err))) {
		printf("    build: %s\n", err);
		ncfg_buf_free(&built);
		return 0;
	}
	ncfg_wire_messages_start(&walk, built.data, built.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE || read >= out_max) {
			continue;
		}
		if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &out[read],
		        err, sizeof(err))) {
			read++;
		} else {
			printf("    read: %s\n", err);
		}
	}
	ncfg_buf_free(&built);
	return read;
}

/* What a packet must not be (0345), written and read back: an address
 * exclusion with no address beside it splits by family, each kernel rule
 * testing only its own family's; every other list comes back whole. */
static void exclusions_are_written_and_read_back(void)
{
	char                  *v_from[] = { (char *)"10.0.0.5", (char *)"fd00::/8" };
	char                  *v_ports[] = { (char *)"2049", (char *)"4045-4049" };
	char                  *v_ifs[] = { (char *)"lo", (char *)"docker*" };
	char                  *v_mac[] = { (char *)"aa:bb:cc:*" };
	char                  *v_protocols[] = { (char *)"udp" };
	int64_t                v_types[] = { 5 };
	ncfg_firewall_rule_t   rules[4];
	ncfg_nft_kernel_rule_t back[8];
	size_t                 count;

	memset(rules, 0, sizeof(rules));
	rules[0].name = (char *)"ssh";
	rules[0].action = NCFG_FIREWALL_ACCEPT;
	rules[0].protocol = NCFG_FIREWALL_PROTO_TCP;
	rules[0].not_from = v_from;
	rules[0].not_from_count = 2u;
	rules[0].not_ports = v_ports;
	rules[0].not_port_count = 2u;
	rules[0].interface = (char *)"eth*";
	rules[0].not_interfaces = v_ifs;
	rules[0].not_interface_count = 2u;
	rules[1].name = (char *)"icmp";
	rules[1].action = NCFG_FIREWALL_ACCEPT;
	rules[1].protocol = NCFG_FIREWALL_PROTO_ICMP;
	rules[1].not_icmp_types = v_types;
	rules[1].not_icmp_type_count = 1u;
	rules[2].name = (char *)"rest";
	rules[2].action = NCFG_FIREWALL_DROP;
	rules[2].not_protocols = v_protocols;
	rules[2].not_protocol_count = 1u;
	rules[2].not_mac = v_mac;
	rules[2].not_mac_count = 1u;
	count = read_back(rules, 3u, back, 8u);
	check(count == 4u, "exclusions: four kernel rules, the address one split by family");
	if (count != 4u) {
		return;
	}
	check(back[0].not_from_count == 1u && strcmp(back[0].not_from[0], "10.0.0.5") == 0 &&
	        back[1].not_from_count == 1u && strcmp(back[1].not_from[0], "fd00::/8") == 0,
	    "  each family's kernel rule tests its own family's address only");
	check(back[0].not_port_count == 2u && strcmp(back[0].not_ports[0], "2049") == 0 &&
	        strcmp(back[0].not_ports[1], "4045-4049") == 0,
	    "  a port and a range excluded read back as written");
	check(strcmp(back[0].interface, "eth*") == 0 && back[0].not_interface_count == 2u &&
	        strcmp(back[0].not_interfaces[0], "lo") == 0 &&
	        strcmp(back[0].not_interfaces[1], "docker*") == 0,
	    "  an interface pattern and excluded interfaces read back as written");
	check(back[2].not_icmp_type_count == 1u && back[2].not_icmp_types[0] == 5u,
	    "  an excluded ICMP type reads back");
	check(back[3].not_protocol_count == 1u &&
	        back[3].not_protocols[0] == IPPROTO_UDP && back[3].not_mac_count == 1u &&
	        strcmp(back[3].not_mac[0], "aa:bb:cc:*") == 0,
	    "  an excluded protocol and station prefix read back");
	check(strcmp(back[0].digest, back[1].digest) == 0,
	    "  both families' rules carry the written rule's one digest");
}

/* Source ports (10.997): one kernel rule per entry, read back with the ones
 * excluded. */
static void source_ports_are_written_and_read_back(void)
{
	char                  *sports[] = { (char *)"53", (char *)"1024-65535" };
	char                  *not_sports[] = { (char *)"1900", (char *)"5000-5010" };
	ncfg_firewall_rule_t   rule;
	ncfg_nft_kernel_rule_t back[4];
	size_t                 count;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"replies";
	rule.action = NCFG_FIREWALL_ACCEPT;
	rule.protocol = NCFG_FIREWALL_PROTO_UDP;
	rule.source_ports = sports;
	rule.source_port_count = 2u;
	rule.not_source_ports = not_sports;
	rule.not_source_port_count = 2u;
	count = read_back(&rule, 1u, back, 4u);
	check(count == 2u && strcmp(back[0].source_port, "53") == 0 &&
	        strcmp(back[1].source_port, "1024-65535") == 0,
	    "source ports: a kernel rule each, read back as written");
	check(count == 2u && back[1].not_source_port_count == 2u &&
	        strcmp(back[1].not_source_ports[0], "1900") == 0 &&
	        strcmp(back[1].not_source_ports[1], "5000-5010") == 0 && !back[1].has_port,
	    "  with the ones excluded, and no destination port read into them");
}

/*
 * The undo copy (`ncfg_plan_firewall_installed`) holds to one property: what
 * it puts back is what it read. A firewall using every key is built, read back
 * as the kernel would answer, observed, put back together and compared with
 * the observation as the planner compares a document with one -- a key the
 * copy loses is a firewall a failed apply would not restore.
 */
static void the_undo_copy_restores_what_it_read(void)
{
	char                    *from[] = { (char *)"10.0.0.5", (char *)"fd00::/8" };
	char                    *ports[] = { (char *)"2049", (char *)"4045-4049" };
	char                    *ifs[] = { (char *)"lo", (char *)"docker*" };
	char                    *sports[] = { (char *)"53", (char *)"1024-2048" };
	char                    *states[] = { (char *)"new" };
	char                    *mac[] = { (char *)"aa:bb:cc:*" };
	char                    *protocols[] = { (char *)"udp" };
	char                    *ranges[] = { (char *)"6000-6010" };
	char                    *syn[] = { (char *)"syn" };
	char                    *groups[] = { (char *)"65534" };
	ncfg_firewall_rule_t     mangle[4];
	ncfg_firewall_chain_t    pre;
	ncfg_firewall_rule_t     own[4];
	ncfg_firewall_chain_t    guard;
	ncfg_firewall_chain_t    post;
	char                    *ack_rst[] = { (char *)"rst", (char *)"ack" };
	int64_t                  types[] = { 5 };
	int64_t                  dports[] = { 22 };
	ncfg_firewall_rule_t     rules[5];
	ncfg_firewall_t          firewall;
	ncfg_firewall_t         *copy;
	ncfg_buf_t               built;
	ncfg_nft_batch_t         batch;
	ncfg_wire_messages_t     walk;
	ncfg_wire_message_t      message;
	ncfg_observed_firewall_t *observed = calloc(1u, sizeof(*observed));
	char                     err[NCFG_ERROR_MAX];
	char                     refusal[NCFG_ERROR_MAX];
	int                      matches;

	memset(rules, 0, sizeof(rules));
	rules[0].name = (char *)"ssh";
	rules[0].action = NCFG_FIREWALL_REJECT;
	rules[0].protocol = NCFG_FIREWALL_PROTO_TCP;
	rules[0].reset = 1;
	rules[0].log = 1;
	rules[0].ports = dports;
	rules[0].port_count = 1u;
	rules[0].port_ranges = ranges;
	rules[0].port_range_count = 1u;
	rules[0].states = states;
	rules[0].state_count = 1u;
	rules[0].not_from = from;
	rules[0].not_from_count = 2u;
	rules[0].not_ports = ports;
	rules[0].not_port_count = 2u;
	rules[0].interface = (char *)"eth*";
	rules[0].not_interfaces = ifs;
	rules[0].not_interface_count = 2u;
	rules[0].tcp_flags = syn;
	rules[0].tcp_flag_count = 1u;
	rules[0].not_tcp_flags = ack_rst;
	rules[0].not_tcp_flag_count = 2u;
	/* A rate of the rule's own beside the log's, in both kernel rows. */
	rules[0].limit_over = (char *)"10/60s";
	rules[1].name = (char *)"answers";
	rules[1].action = NCFG_FIREWALL_REJECT;
	rules[1].protocol = NCFG_FIREWALL_PROTO_UDP;
	rules[1].reject_with = (char *)"admin-prohibited";
	rules[1].source_ports = sports;
	rules[1].source_port_count = 2u;
	rules[1].not_source_ports = ports;
	rules[1].not_source_port_count = 1u;
	/* A connection count on a rule of both families (10.1001). */
	rules[1].connections_over = 9;
	/* Bytes a second for the whole rule (10.1010). */
	rules[1].limit = (char *)"B625000/1s";
	rules[2].name = (char *)"icmp";
	rules[2].action = NCFG_FIREWALL_DROP;
	rules[2].protocol = NCFG_FIREWALL_PROTO_ICMP;
	rules[2].not_icmp_types = types;
	rules[2].not_icmp_type_count = 1u;
	rules[3].name = (char *)"rest";
	rules[3].action = NCFG_FIREWALL_DROP;
	rules[3].not_protocols = protocols;
	rules[3].not_protocol_count = 1u;
	rules[3].not_mac = mac;
	rules[3].not_mac_count = 1u;
	rules[3].mac = mac;
	rules[3].mac_count = 1u;
	/* Bytes a second per destination (10.1009). */
	rules[3].over = (char *)"B625000/1s@dst";
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.policy = NCFG_FIREWALL_POLICY_DROP;
	firewall.input.rules = rules;
	firewall.input.rule_count = 4u;
	/* Who sent it (10.1002), in output, by number so no account is asked. */
	rules[4].name = (char *)"owned";
	rules[4].action = NCFG_FIREWALL_DROP;
	rules[4].user = (char *)"0";
	rules[4].not_groups = groups;
	rules[4].not_group_count = 1u;
	firewall.output.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall.output.rules = &rules[4];
	firewall.output.rule_count = 1u;
	/* Prerouting and postrouting, and what a rule sets (0346). */
	memset(mangle, 0, sizeof(mangle));
	mangle[0].name = (char *)"voice";
	mangle[0].action = NCFG_FIREWALL_NONE;
	mangle[0].protocol = NCFG_FIREWALL_PROTO_UDP;
	mangle[0].restore_mark = 1;
	mangle[0].set_mark = (char *)"0x20/0xf0";
	mangle[0].save_mark = 1;
	mangle[0].set_dscp.has = 1;
	mangle[0].set_dscp.value = 46;
	mangle[1].name = (char *)"marked";
	mangle[1].action = NCFG_FIREWALL_DROP;
	mangle[1].mark = (char *)"0x3/0xf";
	mangle[1].ct_mark = (char *)"0x5";
	mangle[1].dscp.has = 1;
	mangle[1].dscp.value = 48;
	mangle[2].name = (char *)"untracked";
	mangle[2].action = NCFG_FIREWALL_NONE;
	mangle[2].notrack = 1;
	mangle[3].name = (char *)"conn";
	mangle[3].action = NCFG_FIREWALL_NONE;
	mangle[3].set_ct_mark = (char *)"0x100/0xff00";
	/* The htb class it queues in (10.1008). */
	mangle[3].class_id = 0x6e0012;
	memset(&pre, 0, sizeof(pre));
	pre.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	pre.rules = mangle;
	pre.rule_count = 3u;
	memset(&post, 0, sizeof(post));
	post.policy = NCFG_FIREWALL_POLICY_DROP;
	post.rules = &mangle[3];
	post.rule_count = 1u;
	firewall.prerouting = &pre;
	firewall.postrouting = &post;
	/* A chain of the firewall's own, reached by a jump and a goto (10.1011). */
	memset(own, 0, sizeof(own));
	own[0].name = (char *)"to-guard";
	own[0].action = NCFG_FIREWALL_JUMP;
	own[0].protocol = NCFG_FIREWALL_PROTO_TCP;
	own[0].jump = (char *)"guard";
	own[1].name = (char *)"away";
	own[1].action = NCFG_FIREWALL_GOTO;
	own[1].jump = (char *)"guard";
	own[2].name = (char *)"flood";
	own[2].action = NCFG_FIREWALL_DROP;
	firewall.forward.policy = NCFG_FIREWALL_POLICY_ACCEPT;
	firewall.forward.rules = own;
	firewall.forward.rule_count = 2u;
	own[3].name = (char *)"exempt";
	own[3].action = NCFG_FIREWALL_RETURN;
	own[3].protocol = NCFG_FIREWALL_PROTO_TCP;
	own[3].to_type = (char *)"multicast";
	memset(&guard, 0, sizeof(guard));
	guard.name = (char *)"guard";
	guard.rules = &own[2];
	guard.rule_count = 2u;
	firewall.chains = &guard;
	firewall.chain_count = 1u;
	if (!observed || !(observed->input = strdup("drop")) ||
	    !(observed->forward = strdup("accept")) || !(observed->output = strdup("accept")) ||
	    !(observed->prerouting = strdup("accept")) || !(observed->postrouting = strdup("drop")) ||
	    !(observed->chains = calloc(1u, sizeof(*observed->chains))) ||
	    !(observed->chains[0] = strdup("guard")) || !(observed->chain_count = 1u)) {
		check(0, "the undo copy: memory");
		ncfg_observed_firewall_free(observed);
		return;
	}
	ncfg_buf_init(&built, 0);
	if (!ncfg_nft_build_replace(&built, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err))) {
		check(0, "the undo copy: the firewall is built");
		printf("    %s\n", err);
		ncfg_buf_free(&built);
		return;
	}
	ncfg_wire_messages_start(&walk, built.data, built.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t           one;
		ncfg_observed_firewall_rule_t   *grown;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE ||
		    !ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, NULL,
		        0)) {
			continue;
		}
		grown = realloc(observed->rules, (observed->rule_count + 1u) * sizeof(*observed->rules));
		if (!grown) {
			break;
		}
		observed->rules = grown;
		(void)ncfg_observe_firewall_rule(&one, &observed->rules[observed->rule_count++]);
	}
	ncfg_buf_free(&built);
	/* The plan carries its firewall as a copy, through the type's own JSON:
	 * every key has to survive that too. */
	{
		ncfg_firewall_t *carried = ncfg_firewall_copy(&firewall);

		check(carried && ncfg_nft_firewall_matches(carried, observed, refusal, sizeof(refusal)),
		    "the firewall a plan carries, copied, is the one it was copied from");
		ncfg_firewall_free(carried);
	}
	copy = ncfg_plan_firewall_installed(observed);
	matches = copy && ncfg_nft_firewall_matches(copy, observed, refusal, sizeof(refusal));
	check(matches, "the undo copy of a firewall using every key is what was installed");
	if (!matches && copy) {
		printf("    %s\n", refusal[0] ? refusal : "(no refusal: a rule differs)");
	}
	check(copy && copy->prerouting && copy->postrouting && copy->prerouting->rule_count == 3u &&
	        copy->postrouting->rule_count == 1u &&
	        copy->postrouting->policy == NCFG_FIREWALL_POLICY_DROP &&
	        copy->prerouting->rules[0].action == NCFG_FIREWALL_NONE &&
	        copy->prerouting->rules[0].save_mark && copy->prerouting->rules[0].restore_mark &&
	        copy->prerouting->rules[2].notrack,
	    "  prerouting and postrouting come back, with what their rules set");
	check(copy && copy->output.rule_count == 1u && copy->output.rules[0].user &&
	        strcmp(copy->output.rules[0].user, "0") == 0,
	    "  an owner is kept as its id");
	check(copy && copy->input.rule_count == 4u && copy->input.rules[0].reset &&
	        copy->input.rules[0].log && copy->input.rules[1].reject_with &&
	        strcmp(copy->input.rules[1].reject_with, "admin-prohibited") == 0,
	    "  a logged reject keeps its reset, and an answer is kept");
	ncfg_firewall_free(copy);
	ncfg_observed_firewall_free(observed);
}

/* The comment's digest of a one-rule input chain, at the fixed offset. */
static void digest_of(ncfg_firewall_rule_t *rule, char *out, size_t out_size)
{
	ncfg_firewall_t      firewall;
	ncfg_buf_t           built;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];

	out[0] = '\0';
	memset(&firewall, 0, sizeof(firewall));
	firewall.input.rules = rule;
	firewall.input.rule_count = 1u;
	ncfg_buf_init(&built, 0);
	if (ncfg_nft_build_replace(&built, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err))) {
		ncfg_wire_messages_start(&walk, built.data, built.length);
		while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
			ncfg_nft_kernel_rule_t one;

			if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE &&
			    ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one,
			        NULL, 0)) {
				(void)snprintf(out, out_size, "%s", one.digest);
				break;
			}
		}
	}
	ncfg_buf_free(&built);
}

/*
 * A schedule (10.663): written in local time, built as one kernel rule per UTC
 * piece, each read back to the piece it was -- and the digest moves with the
 * offset, which is what makes a summer-time change a firewall the planner
 * replaces. An undo copy carrying the pieces digests as the rules it came from.
 */
static void a_schedule_is_written_in_utc_and_read_back(void)
{
	static char         *days[] = { (char *)"mon" };
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	char                 times[4][NCFG_NFT_TIME_TEXT];
	char                 winter[NCFG_NFT_DIGEST_HEX + 1u];
	char                 summer[NCFG_NFT_DIGEST_HEX + 1u];
	char                 restored[NCFG_NFT_DIGEST_HEX + 1u];
	char                *pieces[4];
	int                  read = 0;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"bedtime";
	rule.action = NCFG_FIREWALL_DROP;
	rule.protocol = NCFG_FIREWALL_PROTO_ANY;
	rule.hours = (char *)"22:00-07:00";
	rule.days = days;
	rule.day_count = 1u;
	memset(&firewall, 0, sizeof(firewall));
	firewall.forward.rules = &rule;
	firewall.forward.rule_count = 1u;

	/* An hour east: Monday 22:00 to Tuesday 07:00 local is Monday 21:00 to
	 * Tuesday 06:00 UTC, which is two pieces on two days. */
	ncfg_schedule_offset_fix(1, 3600);
	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a scheduled rule builds");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		if (read < 4 && ncfg_nft_firewall_rule_read(message.payload, message.payload_length,
		        &one, err, sizeof(err))) {
			ncfg_nft_kernel_rule_time(&one, times[read], sizeof(times[read]));
		} else if (read < 4) {
			(void)snprintf(times[read], sizeof(times[read]), "unread");
			printf("  said: %s\n", err);
		}
		read++;
	}
	ncfg_buf_free(&out);
	check(read == 2, "  as one kernel rule per UTC piece, two here");
	check(read == 2 && strcmp(times[0], "1 75600 86399") == 0 &&
	          strcmp(times[1], "2 0 21599") == 0,
	    "  each read back to its piece: Monday evening, then Tuesday morning, in UTC");

	digest_of(&rule, winter, sizeof(winter));
	ncfg_schedule_offset_fix(1, 7200);
	digest_of(&rule, summer, sizeof(summer));
	check(winter[0] && summer[0] && strcmp(winter, summer) != 0,
	    "the digest moves when the offset does, so the planner replaces the rules");

	/* The undo copy: the pieces as installed at an hour east, the local
	 * schedule gone. Built at two hours east, it is still those pieces. */
	pieces[0] = times[0];
	pieces[1] = times[1];
	rule.hours = NULL;
	rule.days = NULL;
	rule.day_count = 0u;
	rule.utc_pieces = pieces;
	rule.utc_piece_count = 2u;
	digest_of(&rule, restored, sizeof(restored));
	check(restored[0] && strcmp(restored, winter) == 0,
	    "an undo copy carrying the pieces digests as the rules it was read from");
	ncfg_schedule_offset_fix(0, 0);
}

/* What the kernel would hold for `firewall` built now, as the observation
 * reads it: every rule decoded and written into `out`, which holds up to
 * eight. Each string is the decoder's own buffer, so `rules` lives as long as
 * `held`. */
static size_t observe_built(const ncfg_firewall_t *firewall, ncfg_nft_kernel_rule_t *held,
    char (*times)[NCFG_NFT_TIME_TEXT], ncfg_observed_firewall_rule_t *rules)
{
	ncfg_buf_t           built;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	size_t               count = 0;

	ncfg_buf_init(&built, 0);
	if (!ncfg_nft_build_replace(&built, 1u, 0, NULL, 0, firewall, &batch, err, sizeof(err))) {
		ncfg_buf_free(&built);
		return 0;
	}
	ncfg_wire_messages_start(&walk, built.data, built.length);
	while (count < 8u && ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t *one = &held[count];

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE ||
		    !ncfg_nft_firewall_rule_read(message.payload, message.payload_length, one, NULL,
		        0)) {
			continue;
		}
		memset(&rules[count], 0, sizeof(rules[count]));
		ncfg_nft_kernel_rule_time(one, times[count], NCFG_NFT_TIME_TEXT);
		rules[count].chain = one->chain;
		rules[count].name = one->name;
		rules[count].digest = one->digest;
		rules[count].action = (char *)ncfg_nft_action_word(one->action);
		rules[count].protocol = (char *)ncfg_nft_protocol_word(one->protocol);
		rules[count].interface = one->interface[0] ? one->interface : NULL;
		rules[count].time = times[count][0] ? times[count] : NULL;
		rules[count].packets.has = one->counted;
		rules[count].bytes.has = one->counted;
		count++;
	}
	ncfg_buf_free(&built);
	return count;
}

/*
 * The loop's one firewall change no operator makes (10.663): the clock's
 * offset moving under a schedule. Recognised only where nothing else differs.
 */
static void only_the_clock_moving_is_recognised(void)
{
	static char                   *days[] = { (char *)"mon" };
	ncfg_firewall_rule_t           rule;
	ncfg_firewall_t                firewall;
	ncfg_nft_kernel_rule_t         held[8];
	char                           times[8][NCFG_NFT_TIME_TEXT];
	ncfg_observed_firewall_rule_t  rules[8];
	ncfg_observed_firewall_t       observed;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"bedtime";
	rule.action = NCFG_FIREWALL_DROP;
	rule.protocol = NCFG_FIREWALL_PROTO_ANY;
	rule.interface = (char *)"kids0";
	rule.hours = (char *)"22:00-07:00";
	rule.days = days;
	rule.day_count = 1u;
	memset(&firewall, 0, sizeof(firewall));
	firewall.forward.rules = &rule;
	firewall.forward.rule_count = 1u;
	memset(&observed, 0, sizeof(observed));
	observed.input = (char *)"accept";
	observed.forward = (char *)"accept";
	observed.output = (char *)"accept";
	observed.rules = rules;

	ncfg_schedule_offset_fix(1, 3600);
	observed.rule_count = observe_built(&firewall, held, times, rules);
	check(observed.rule_count == 2u, "an installed schedule, an hour east, is two rules");
	check(!ncfg_nft_firewall_only_schedule_moved(&firewall, &observed),
	    "at the same offset nothing has moved");

	ncfg_schedule_offset_fix(1, 7200);
	check(ncfg_nft_firewall_only_schedule_moved(&firewall, &observed),
	    "at summer time the schedule alone has moved, and the loop may put it back");

	rule.interface = (char *)"kids1";
	check(!ncfg_nft_firewall_only_schedule_moved(&firewall, &observed),
	    "  but not where anything else differs too: that is an apply's to make");
	rule.interface = (char *)"kids0";
	ncfg_schedule_offset_fix(0, 0);
}

/*
 * Port forwards (0298): a `prerouting` nat chain written only when there are
 * some, each forward one rule, read back by its own decoder and passed over
 * by the other two -- and refused before a byte is built where one cannot be
 * expressed.
 */
static void forwards_are_written_and_read_back(void)
{
	static const char *const  uplinks[] = { "wan0" };
	const ncfg_forward_rule_t forwards[2] = {
		{ NCFG_FORWARD_RULE_FORWARD, "wan0", "web", NCFG_PORT_FORWARD_TCP, 443u, "192.168.1.10",
		    8443u, NULL, NULL, NULL, NULL, 0u },
		{ NCFG_FORWARD_RULE_FORWARD, "wan0", "dns", NCFG_PORT_FORWARD_UDP, 53u, "192.168.1.11",
		    53u, NULL, NULL, NULL, NULL, 0u },
	};
	ncfg_forward_rule_t       bad;
	ncfg_buf_t                out;
	ncfg_nft_batch_t          batch;
	ncfg_wire_messages_t      walk;
	ncfg_wire_message_t       message;
	char                      err[NCFG_ERROR_MAX];
	int                       chains = 0;
	int                       read = 0;
	int                       right = 0;
	int                       others_pass = 1;

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace_all(&out, 1u, 0, uplinks, 1u, NULL, forwards, 2u, NULL, NULL, 0, &batch, err,
	          sizeof(err)) && !batch.empty,
	    "a table with an uplink and two port forwards builds");
	check(message_count(&out) == 8u,
	    "  as begin, table, nat chain, masquerade, prerouting chain, two forwards, end");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_forward_t one;
		ncfg_nft_kernel_rule_t    rule;
		char                      uplink[NCFG_NFT_IFNAME_MAX];
		ncfg_buf_t                text;
		char                      digest[NCFG_SHA256_HEX_SIZE];

		if ((message.header.kind & 0xffu) == NFT_MSG_NEWCHAIN) {
			chains++;
		}
		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE ||
		    !ncfg_nft_forward_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			continue;
		}
		read++;
		others_pass = others_pass &&
		    !ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &rule, NULL,
		        0) &&
		    !ncfg_nft_rule_uplink(message.payload, message.payload_length, uplink,
		        sizeof(uplink), NULL, 0);
		ncfg_buf_init(&text, 0);
		(void)ncfg_nft_forward_text(&forwards[read - 1], &text);
		ncfg_sha256_hex(text.data, text.length, digest);
		ncfg_buf_free(&text);
		if (strcmp(one.interface, "wan0") == 0 && strcmp(one.name, forwards[read - 1].name) == 0 &&
		    one.protocol == forwards[read - 1].protocol && one.port == forwards[read - 1].port &&
		    strcmp(one.to, forwards[read - 1].to) == 0 &&
		    one.to_port == forwards[read - 1].to_port &&
		    strncmp(one.digest, digest, NCFG_NFT_DIGEST_HEX) == 0) {
			right++;
		}
	}
	check(chains == 2, "  the prerouting chain beside the masquerade chain");
	check(read == 2 && right == 2,
	    "  each forward reads back as written, its digest the one its text gives");
	check(others_pass, "  and neither the firewall's decoder nor the uplink reader takes one");
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace_all(&out, 1u, 0, NULL, 0, NULL, forwards, 1u, NULL, NULL, 0, &batch, err,
	          sizeof(err)) && message_count(&out) == 5u,
	    "a forward alone is a table, its chain and its rule, with no masquerade chain");
	ncfg_buf_free(&out);

	/* 0305: DNS interception's IPv6 half is a plain forward to the router's
	 * own IPv6 address, read back with its family and in inet_ntop's form. */
	{
		const ncfg_forward_rule_t six = { NCFG_FORWARD_RULE_FORWARD, "lan0", "dns6+udp",
			NCFG_PORT_FORWARD_UDP, 53u, "fd00:7::1", 53u, NULL, NULL, NULL, NULL, 0u };
		int                       found = 0;

		ncfg_buf_init(&out, 0);
		check(ncfg_nft_build_replace_all(&out, 1u, 0, NULL, 0, NULL, &six, 1u, NULL, NULL, 0, &batch, err,
		          sizeof(err)),
		    "a forward to an IPv6 address builds");
		ncfg_wire_messages_start(&walk, out.data, out.length);
		while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
			ncfg_nft_kernel_forward_t one;

			if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE &&
			    ncfg_nft_forward_read(message.payload, message.payload_length, &one, err,
			        sizeof(err)) &&
			    one.kind == NCFG_FORWARD_RULE_FORWARD && strcmp(one.to, "fd00:7::1") == 0 &&
			    one.port == 53u && one.to_port == 53u && one.protocol == NCFG_PORT_FORWARD_UDP &&
			    strcmp(one.interface, "lan0") == 0 && strcmp(one.name, "dns6+udp") == 0) {
				found++;
			}
		}
		check(found == 1, "  and reads back as written, its address in inet_ntop's form");
		ncfg_buf_free(&out);
	}
	/* 0336: a forward and a reflection limited to a source, each read back
	 * with it in the compiler's spelling; and the return path never takes one. */
	{
		ncfg_forward_rule_t limited[2];
		int                 found = 0;

		limited[0] = forwards[0];
		limited[0].from = "198.51.100.0/24";
		limited[1] = limited[0];
		limited[1].kind = NCFG_FORWARD_RULE_REFLECT;
		limited[1].address = "203.0.113.1";
		limited[1].from = "198.51.100.7";
		ncfg_buf_init(&out, 0);
		check(ncfg_nft_build_replace_all(&out, 1u, 0, uplinks, 1u, NULL, limited, 2u, NULL, NULL,
		          0, &batch, err, sizeof(err)),
		    "a forward and a reflection limited to a source build");
		ncfg_wire_messages_start(&walk, out.data, out.length);
		while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
			ncfg_nft_kernel_forward_t one;
			ncfg_buf_t                text;
			char                      digest[NCFG_SHA256_HEX_SIZE];
			const ncfg_forward_rule_t *wrote;

			if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE ||
			    !ncfg_nft_forward_read(message.payload, message.payload_length, &one, err,
			        sizeof(err))) {
				continue;
			}
			wrote = one.kind == NCFG_FORWARD_RULE_REFLECT ? &limited[1] : &limited[0];
			ncfg_buf_init(&text, 0);
			(void)ncfg_nft_forward_text(wrote, &text);
			ncfg_sha256_hex(text.data, text.length, digest);
			ncfg_buf_free(&text);
			if (strcmp(one.from, wrote->from) == 0 && strcmp(one.to, "192.168.1.10") == 0 &&
			    one.port == 443u && strncmp(one.digest, digest, NCFG_NFT_DIGEST_HEX) == 0) {
				found++;
			}
		}
		check(found == 2, "  each read back with its source, a network and an address");
		ncfg_buf_free(&out);

		bad = limited[0];
		bad.kind = NCFG_FORWARD_RULE_HAIRPIN;
		bad.network = "192.168.1.0/24";
		bad.via = "lan0";
		ncfg_buf_init(&out, 0);
		check(!ncfg_nft_build_replace_all(&out, 1u, 0, uplinks, 1u, NULL, &bad, 1u, NULL, NULL, 0,
		          &batch, err, sizeof(err)) && strstr(err, "not an IPv4 source") != NULL,
		    "  and a return path limited to a source is refused");
		ncfg_buf_free(&out);
		bad = limited[0];
		bad.from = "2001:db8::/32";
		ncfg_buf_init(&out, 0);
		check(!ncfg_nft_build_replace_all(&out, 1u, 0, uplinks, 1u, NULL, &bad, 1u, NULL, NULL, 0,
		          &batch, err, sizeof(err)) && strstr(err, "not an IPv4 source") != NULL,
		    "  and so is an IPv6 source");
		ncfg_buf_free(&out);
	}
	bad = forwards[0];
	bad.kind = NCFG_FORWARD_RULE_REFLECT;
	bad.address = "203.0.113.1";
	bad.to = "2001:db8::10";
	ncfg_buf_init(&out, 0);
	check(!ncfg_nft_build_replace_all(&out, 1u, 0, uplinks, 1u, NULL, &bad, 1u, NULL, NULL, 0, &batch, err,
	          sizeof(err)) && out.length == 0u && strstr(err, "not an IPv4 address") != NULL,
	    "a reflection to an IPv6 address is refused, and nothing built");
	ncfg_buf_free(&out);
	bad = forwards[0];
	bad.interface = "a-name-far-too-long";
	ncfg_buf_init(&out, 0);
	check(!ncfg_nft_build_replace_all(&out, 1u, 0, NULL, 0, NULL, &bad, 1u, NULL, NULL, 0, &batch, err,
	          sizeof(err)) && out.length == 0u,
	    "  and one on an interface name no register holds");
}

/*
 * Hairpin (0299): a reflection in `prerouting` and a return path in
 * `postrouting`, each read back as its role with what it matches, and a
 * return path alone still bringing the `postrouting` chain with it.
 */
static void reflections_and_return_paths_are_read_back(void)
{
	const ncfg_forward_rule_t rules[3] = {
		{ NCFG_FORWARD_RULE_FORWARD, "wan0", "web", NCFG_PORT_FORWARD_TCP, 443u, "192.168.1.10",
		    8443u, NULL, NULL, NULL, NULL, 0u },
		{ NCFG_FORWARD_RULE_REFLECT, "wan0", "web", NCFG_PORT_FORWARD_TCP, 443u, "192.168.1.10",
		    8443u, "203.0.113.1", NULL, NULL, NULL, 0u },
		{ NCFG_FORWARD_RULE_HAIRPIN, "wan0", "web", NCFG_PORT_FORWARD_TCP, 8443u, "192.168.1.10",
		    8443u, NULL, "192.168.1.0/24", "lan0", NULL, 0u },
	};
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                 err[NCFG_ERROR_MAX];
	int                  kinds[3] = { 0, 0, 0 };
	int                  right = 0;
	int                  chains = 0;

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace_all(&out, 1u, 0, NULL, 0, NULL, rules, 3u, NULL, NULL, 0, &batch, err,
	          sizeof(err)),
	    "a forward with its reflection and return path builds");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_forward_t one;
		char                      uplink[NCFG_NFT_IFNAME_MAX];

		if ((message.header.kind & 0xffu) == NFT_MSG_NEWCHAIN) {
			chains++;
		}
		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE ||
		    !ncfg_nft_forward_read(message.payload, message.payload_length, &one, err,
		        sizeof(err))) {
			continue;
		}
		kinds[one.kind]++;
		if (one.kind == NCFG_FORWARD_RULE_REFLECT && strcmp(one.address, "203.0.113.1") == 0 &&
		    one.port == 443u && strcmp(one.to, "192.168.1.10") == 0 && one.to_port == 8443u) {
			right++;
		}
		if (one.kind == NCFG_FORWARD_RULE_HAIRPIN && strcmp(one.network, "192.168.1.0/24") == 0 &&
		    strcmp(one.via, "lan0") == 0 && strcmp(one.to, "192.168.1.10") == 0 &&
		    one.port == 8443u && one.to_port == 8443u && strcmp(one.interface, "wan0") == 0 &&
		    strcmp(one.name, "web") == 0 &&
		    !ncfg_nft_rule_uplink(message.payload, message.payload_length, uplink,
		        sizeof(uplink), NULL, 0)) {
			right++;
		}
	}
	check(kinds[0] == 1 && kinds[1] == 1 && kinds[2] == 1,
	    "  each rule is read back as its own role");
	check(right == 2, "  the reflection with its address, the return path with its network, "
	    "neither taken for an uplink");
	check(chains == 2, "  and a return path with no masquerade still has its postrouting chain");
	ncfg_buf_free(&out);
}

/* Ports shared with others (10.1210): each entry one rule, and read back as it was said,
 * over every way the ports can be cut. */
static void shared_ports_read_back(void)
{
	static const char *const wrong[] = { "map0 192.0.2.18 6/8/52", "map0 192.0.2.18 6/8/52 udp",
		"map0 192.0.2.18 6/8/256 keep", "map0 192.0.2.18 9/2/1 keep", "map0 192.0.2.18 6/0/0 keep",
		"map0 2001:db8::1 6/8/52 keep", "map0 192.0.2.18 6/8/52 keep x", "map0 192.0.2.18 " };
	unsigned offset;
	unsigned length;
	size_t   at;
	int      tried = 0;
	int      same = 0;

	for (offset = 0; offset <= 8u; offset++) {
		for (length = 1; offset + length <= (offset ? 16u : 14u); length++) {
			const unsigned sets[] = { 0u, 1u, (1u << length) - 1u };

			for (at = 0; at < 6u; at++) {
				char                 entry[64];
				const char          *uplinks[1];
				char                 back[64];
				char                 err[NCFG_ERROR_MAX];
				ncfg_buf_t           out;
				ncfg_nft_batch_t     batch;
				ncfg_wire_messages_t walk;
				ncfg_wire_message_t  message;

				snprintf(entry, sizeof(entry), "map0 192.0.2.18 %u/%u/%u %s", offset, length,
				    sets[at / 2u], at % 2u ? "keep" : "turn");
				uplinks[0] = entry;
				back[0] = '\0';
				ncfg_buf_init(&out, 0);
				if (ncfg_nft_build_replace_all(&out, 1u, 0, uplinks, 1u, NULL, NULL, 0u, NULL,
				        NULL, 0, &batch, err, sizeof(err))) {
					ncfg_wire_messages_start(&walk, out.data, out.length);
					while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
						if ((message.header.kind & 0xffu) == NFT_MSG_NEWRULE) {
							(void)ncfg_nft_rule_uplink(message.payload, message.payload_length,
							    back, sizeof(back), err, sizeof(err));
						}
					}
				}
				ncfg_buf_free(&out);
				tried++;
				same += strcmp(back, entry) == 0;
				if (strcmp(back, entry) != 0) {
					printf("  `%s` came back as `%s`\n", entry, back);
				}
			}
		}
	}
	check(tried > 600 && same == tried, "every way ports are shared is read back as it was written");
	same = 0;
	for (at = 0; at < sizeof(wrong) / sizeof(wrong[0]); at++) {
		ncfg_nft_uplink_t uplink;

		same += !ncfg_nft_uplink_split(wrong[at], &uplink);
	}
	check(same == (int)(sizeof(wrong) / sizeof(wrong[0])), "  and what is no such entry is refused");
}

/*
 * Flow offload's three objects (0319): one flowtable over the devices, one
 * chain, a rule each for TCP and UDP -- held to netcfgd's table by the same
 * audit, and decoded back rather than trusted.
 */
static void offload_is_written(void)
{
	static const char *const devices[] = { "wan0", "br-lan" };
	char                     err[NCFG_ERROR_MAX];
	int                      hardware;

	for (hardware = 0; hardware < 2; hardware++) {
		ncfg_buf_t           transaction;
		ncfg_wire_messages_t walk;
		ncfg_wire_message_t  message;
		uint32_t             seq = 10;
		uint32_t             acked = 0;
		int                  flowtables = 0;
		int                  chains = 0;
		int                  rules = 0;
		int                  flagged = 0;
		int                  names = 0;

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_put_offload(&transaction, &seq, &acked, hardware, devices, 2u, err,
		          sizeof(err)),
		    hardware ? "a hardware flowtable is written" : "a software flowtable is written");
		check(seq == 12u + NCFG_NFT_OFFLOAD_RULES && acked == seq - 1u,
		    "  as a flowtable, a chain and its rules, the last one acknowledged");
		check(ncfg_nft_writes_only_our_table(transaction.data, transaction.length, err,
		          sizeof(err)),
		    "  and the audit passes it as netcfgd's own");
		ncfg_wire_messages_start(&walk, transaction.data, transaction.length);
		while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
			ncfg_wire_attrs_t area;
			ncfg_wire_attr_t  attr;

			if (!ncfg_wire_message_attrs(&message, NCFG_NFT_NFGENMSG_LEN, &area, NULL, 0)) {
				continue;
			}
			switch (message.header.kind & 0xffu) {
			case NFT_MSG_NEWFLOWTABLE: {
				ncfg_wire_attrs_t    hook;
				ncfg_wire_attrs_t    devs;
				ncfg_wire_attr_t     one;
				ncfg_nft_flowtable_t read_back;

				flowtables++;
				check(ncfg_nft_flowtable_read(message.payload, message.payload_length,
				          &read_back, err, sizeof(err)) &&
				        strcmp(read_back.table, NCFG_NFT_TABLE) == 0 &&
				        strcmp(read_back.name, NCFG_NFT_FLOWTABLE) == 0 &&
				        read_back.device_count == 2u && read_back.hardware == hardware &&
				        strcmp(read_back.devices[1], "br-lan") == 0,
				    "  and the observer's reader reads the flowtable back as written");
				flagged = find(&area, NFTA_FLOWTABLE_FLAGS, &attr) && attr.length == 4u &&
				    attr.value[3] == (uint8_t)(NFT_FLOWTABLE_COUNTER | (hardware ? NFT_FLOWTABLE_HW_OFFLOAD : 0));
				if (find(&area, NFTA_FLOWTABLE_HOOK, &attr)) {
					nested(&attr, &hook);
					if (find(&hook, NFTA_FLOWTABLE_HOOK_DEVS, &attr)) {
						nested(&attr, &devs);
						while (ncfg_wire_attrs_next(&devs, &one, NULL, 0) ==
						    NCFG_WIRE_OK) {
							names++;
						}
					}
				}
				break;
			}
			case NFT_MSG_NEWCHAIN:
				chains++;
				break;
			case NFT_MSG_NEWRULE:
				rules++;
				check(ncfg_nft_rule_is_offload(message.payload, message.payload_length),
				    "  each rule is recognised as one of the offload chain's");
				break;
			default:
				break;
			}
		}
		check(flowtables == 1 && chains == 1 && rules == (int)NCFG_NFT_OFFLOAD_RULES,
		    "  decoded: one flowtable, one chain, its rules");
		check(names == 2, "  the flowtable names both devices");
		check(flagged, hardware ? "  and carries `flags offload` and `counter`"
		                        : "  and carries `counter` alone");
		ncfg_buf_free(&transaction);
	}
	{
		ncfg_buf_t transaction;
		uint32_t   seq = 1;
		uint32_t   acked = 0;

		ncfg_buf_init(&transaction, 0);
		check(!ncfg_nft_put_offload(&transaction, &seq, &acked, 0, NULL, 0u, err, sizeof(err)) &&
		        transaction.length == 0u,
		    "a flowtable over no device is refused before a byte is written");
		ncfg_buf_free(&transaction);
	}
}

/*
 * A rule's address that is a slot's set (10.932): `@slot:NAME` becomes one
 * kernel rule per family, each looking the address up in that family's set,
 * read back as written; the digest is the written rule's, so the two share
 * it. The language does not reach this yet -- a zone's live membership
 * waits on a set-only slot -- so this is the encoder's own contract.
 */
static void a_slot_in_a_rule_is_a_lookup_per_family(void)
{
	ncfg_firewall_rule_t rule;
	ncfg_firewall_t      firewall;
	ncfg_buf_t           out;
	ncfg_nft_batch_t     batch;
	ncfg_wire_messages_t walk;
	ncfg_wire_message_t  message;
	char                *to[1] = { (char *)"@slot:printers" };
	char                 err[NCFG_ERROR_MAX];
	char                 digests[2][24];
	int                  rules = 0, read_back = 0;

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"to-printers";
	rule.action = NCFG_FIREWALL_ACCEPT;
	rule.interface = (char *)"lan0";
	rule.to = to;
	rule.to_count = 1u;
	memset(&firewall, 0, sizeof(firewall));
	firewall.forward.policy = NCFG_FIREWALL_POLICY_DROP;
	firewall.forward.rules = &rule;
	firewall.forward.rule_count = 1u;
	memset(digests, 0, sizeof(digests));

	ncfg_buf_init(&out, 0);
	check(ncfg_nft_build_replace(&out, 1u, 0, NULL, 0, &firewall, &batch, err, sizeof(err)),
	    "a rule to a slot's members is built");
	ncfg_wire_messages_start(&walk, out.data, out.length);
	while (ncfg_wire_messages_next(&walk, &message, NULL, 0) == NCFG_WIRE_OK) {
		ncfg_nft_kernel_rule_t one;

		if ((message.header.kind & 0xffu) != NFT_MSG_NEWRULE) {
			continue;
		}
		if (ncfg_nft_firewall_rule_read(message.payload, message.payload_length, &one, err,
		        sizeof(err)) && strcmp(one.to, "@slot:printers") == 0 && rules < 2) {
			(void)snprintf(digests[rules], sizeof(digests[rules]), "%s", one.digest);
			read_back++;
		}
		rules++;
	}
	check(rules == 2, "  one kernel rule per family");
	check(read_back == 2, "  each read back as the slot it was written with");
	check(digests[0][0] && strcmp(digests[0], digests[1]) == 0,
	    "  and both carrying the written rule's one digest");
	ncfg_buf_free(&out);
}

/*
 * A host list's files (10.1017): what a line may be, what merging makes of
 * overlaps, that the digest is of what goes into the kernel rather than of
 * how the file spells it, and that a pinned file which does not match is left
 * out and said.
 */
static void host_lists_are_read(void)
{
	char             dir[] = "/tmp/ncfg-nft-list.XXXXXX";
	char             one[64];
	char             two[64];
	char            *files[1];
	char            *pins[1];
	char            *own[1] = { (char *)"203.0.113.7" };
	char             err[NCFG_ERROR_MAX];
	char             wrong[65];
	ncfg_host_list_t list;
	ncfg_nft_list_t  read_one;
	ncfg_nft_list_t  read_two;
	ncfg_nft_list_t  entry;
	FILE            *file;

	memset(&entry, 0, sizeof(entry));
	check(ncfg_nft_list_entry(&entry, "10.0.0.0/8") == 1 &&
	    ncfg_nft_list_entry(&entry, "192.0.2.10-192.0.2.20") == 1 &&
	    ncfg_nft_list_entry(&entry, "2001:db8::/32") == 1,
	    "a list line may be an address's network, a range or an IPv6 network");
	check(ncfg_nft_list_entry(&entry, "example.com") == -1 &&
	    ncfg_nft_list_entry(&entry, "10.0.0.0/33") == -1 &&
	    ncfg_nft_list_entry(&entry, "192.0.2.20-192.0.2.10") == -1 &&
	    ncfg_nft_list_entry(&entry, "10.0.0.1-2001:db8::1") == -1,
	    "  and not a name, a prefix past its family, a range backwards or one across families");
	ncfg_nft_list_free(&entry);

	if (!mkdtemp(dir)) {
		check(0, "a directory for the list files");
		return;
	}
	(void)snprintf(one, sizeof(one), "%s/one", dir);
	(void)snprintf(two, sizeof(two), "%s/two", dir);
	file = fopen(one, "w");
	if (file) {
		fputs("# a feed\n10.0.0.0/8\n10.1.2.3 seen today\n192.0.2.10-192.0.2.20\n"
		      "192.0.2.21\nnonsense\n2001:db8::/32\n", file);
		fclose(file);
	}
	file = fopen(two, "w");
	if (file) {
		fputs("2001:db8::/32\n192.0.2.10-192.0.2.21 ; joined\n10.0.0.0/8\n", file);
		fclose(file);
	}
	memset(&list, 0, sizeof(list));
	list.name = (char *)"feed";
	list.addresses = own;
	list.address_count = 1u;
	files[0] = one;
	list.file = files;
	list.file_count = 1u;
	check(ncfg_nft_list_load(&list, &read_one, err, sizeof(err)), "a list file is read");
	check(read_one.range_count[0] == 3u && read_one.range_count[1] == 1u,
	    "  merged: the address inside a network and the address touching a range are gone");
	check(read_one.skipped == 1u && read_one.problem[0] == '\0',
	    "  the line that is no address skipped, and nothing left out");
	files[0] = two;
	check(ncfg_nft_list_load(&list, &read_two, err, sizeof(err)) &&
	    strcmp(read_one.digest, read_two.digest) == 0,
	    "the same ranges spelled and ordered otherwise have the same digest");
	ncfg_nft_list_free(&read_two);

	memset(wrong, '0', 64u);
	wrong[64] = '\0';
	pins[0] = wrong;
	list.file_sha256 = pins;
	list.file_sha256_count = 1u;
	check(ncfg_nft_list_load(&list, &read_two, err, sizeof(err)) &&
	    read_two.range_count[0] == 1u && read_two.left_out == 1u &&
	    strstr(read_two.problem, "is not the file its sha256 pins") != NULL,
	    "a file that is not the one pinned is left out, said, and the list's own stays");
	ncfg_nft_list_free(&read_two);

	/* The binary form (10.1018): packed, it reads back as the same list,
	 * networks as networks and a range as a range; one that ends inside a
	 * record is left out whole. */
	{
		ncfg_buf_t packed;
		char       bin[80];

		list.file_sha256 = NULL;
		list.file_sha256_count = 0u;
		files[0] = one;
		(void)snprintf(bin, sizeof(bin), "%s/bin", dir);
		ncfg_buf_init(&packed, 0);
		check(ncfg_nft_list_pack(&read_one, &packed) && packed.length ==
		    NCFG_NFT_LIST_MAGIC_SIZE + 6u + 9u + 6u + 18u,
		    "a list packs: three networks and a range, at their records' sizes");
		file = fopen(bin, "wb");
		if (file) {
			fwrite(packed.data, 1u, packed.length, file);
			fclose(file);
		}
		files[0] = bin;
		check(ncfg_nft_list_load(&list, &read_two, err, sizeof(err)) &&
		    strcmp(read_one.digest, read_two.digest) == 0 && read_two.problem[0] == '\0',
		    "  and the binary file reads back as the same list");
		ncfg_nft_list_free(&read_two);
		file = fopen(bin, "wb");
		if (file) {
			fwrite(packed.data, 1u, packed.length - 3u, file);
			fclose(file);
		}
		check(ncfg_nft_list_load(&list, &read_two, err, sizeof(err)) &&
		    read_two.range_count[0] == 1u && read_two.range_count[1] == 0u &&
		    strstr(read_two.problem, "is a binary list that does not read") != NULL,
		    "  one cut short is left out whole, and said");
		ncfg_nft_list_free(&read_two);
		ncfg_buf_free(&packed);
		(void)remove(bin);
	}
	ncfg_nft_list_free(&read_one);
	(void)remove(one);
	(void)remove(two);
	(void)rmdir(dir);
}

/* What wakes the daemon (10.1059): rules moving, and not a set's elements. */
static void which_events_are_rules(void)
{
	struct nlmsghdr two[2];

	memset(two, 0, sizeof(two));
	two[0].nlmsg_len = two[1].nlmsg_len = (uint32_t)sizeof(two[0]);
	two[0].nlmsg_type = (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM);
	two[1].nlmsg_type = (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN);
	check(!ncfg_nft_event_is_rules(two, sizeof(two)), "an element added to a set is no rule moving");
	two[1].nlmsg_type = (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE);
	check(ncfg_nft_event_is_rules(two, sizeof(two)), "a table deleted is, behind another message too");
	two[0].nlmsg_len = 4000u;
	check(ncfg_nft_event_is_rules(two, sizeof(two)), "and a datagram that does not parse is looked into");
	check(!ncfg_nft_event_is_rules(two, 0u), "nothing is nothing");
}

int main(void)
{
	char err[NCFG_ERROR_MAX];
	char uplink[NCFG_NFT_IFNAME_MAX];
	static const char *const one[] = { "wan0" };
	static const char *const two[] = { "wan0", "wwan0" };

	shared_ports_read_back();
	offload_is_written();
	host_lists_are_read();

	/*
	 * **The transaction, and the only two names in it.**
	 *
	 * Six messages: a begin marker, the delete that makes this a replacement
	 * rather than an accumulation, the table, its one chain, one rule per
	 * uplink, and an end marker. Every table and chain name inside is
	 * counted, and the count of names that are neither `netcfgd` nor
	 * `postrouting` is the whole of decision 0022 in one number.
	 */
	{
		ncfg_buf_t transaction;
		ncfg_nft_batch_t batch;
		ncfg_wire_message_t message;
		int ours_table = 0;
		int ours_chain = 0;
		int foreign = 0;

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_build_replace_nat(&transaction, 7, 1, one, 1, &batch, err,
		    sizeof(err)) && !batch.empty,
		    "a table with one uplink builds, replacing what was there");
		check(message_count(&transaction) == 6,
		    "as six messages: begin, delete, table, chain, one rule, end");

		count_names(&transaction, &ours_table, &ours_chain, &foreign);
		check(foreign == 0,
		    "and not one name in it is a table or chain netcfgd does not own (0022)");
		check(ours_table == 4,
		    "`netcfgd` is named four times: the delete, the table, the chain, the rule");
		check(ours_chain == 2, "and `postrouting` twice: the chain and the rule");
		check(ncfg_nft_writes_only_our_table(transaction.data, transaction.length, err,
		    sizeof(err)),
		    "the audit agrees, on the bytes rather than on the intention");

		check(message_at(&transaction, 0, &message) &&
		    message.header.kind == NFNL_MSG_BATCH_BEGIN && message.header.seq == 7,
		    "the first message is the batch begin marker");
		check(message_at(&transaction, 5, &message) &&
		    message.header.kind == NFNL_MSG_BATCH_END,
		    "and the last is the batch end");
		/*
		 * The acknowledgement to wait for is the last message *inside* the
		 * transaction and deliberately not the end marker: the kernel
		 * acknowledges a transaction's contents and says nothing about its
		 * end, so a reply loop waiting for the end waits out its timeout
		 * and reports a failure that did not happen.
		 */
		check(batch.last_acked == 11u && batch.next_seq == 13u,
		    "and the sequence to wait for is the rule, not the end marker");
		/* And only that one asks: a hundred answers read by nobody fill the
		 * socket, and the last is then lost with them (10.1050). */
		{
			size_t at;
			size_t asking = 0;
			int    last = 0;

			for (at = 0; message_at(&transaction, at, &message); at++) {
				if (message.header.flags & NLM_F_ACK) {
					asking++;
					last = message.header.seq == batch.last_acked;
				}
			}
			check(asking == 1u && last, "one message asks for an acknowledgement, the last");
		}
		ncfg_buf_free(&transaction);
	}

	/* The three other shapes a replacement takes. */
	{
		ncfg_buf_t transaction;
		ncfg_nft_batch_t batch;
		ncfg_wire_message_t message;

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_build_replace_nat(&transaction, 1, 1, NULL, 0, &batch, err,
		    sizeof(err)) && message_count(&transaction) == 3,
		    "a document that stops asking for NAT removes the table and adds none");
		check(batch.last_acked == 2u,
		    "waiting on the delete, which is the only thing that will be acknowledged");
		ncfg_buf_free(&transaction);

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_build_replace_nat(&transaction, 1, 0, two, 2, &batch, err,
		    sizeof(err)) && message_count(&transaction) == 6,
		    "a first apply creates the table without deleting one that is not there");
		check(message_at(&transaction, 1, &message) &&
		    message.header.kind == nft_type(NFT_MSG_NEWTABLE),
		    "so the message after the marker is the table, not a delete");
		/*
		 * The delete is conditional for a reason worth keeping: deleting a
		 * table that is not there is `ENOENT`, one failure aborts the whole
		 * transaction, and the error the operator would see would not be
		 * "no table" -- it would be "no NAT".
		 */
		ncfg_buf_free(&transaction);

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_build_replace_nat(&transaction, 1, 0, NULL, 0, &batch, err,
		    sizeof(err)) && batch.empty && transaction.length == 0,
		    "no table and no uplinks builds nothing, because there is nothing to send");
		/* An empty transaction is a begin and an end, which ask for no
		 * acknowledgement and receive no reply -- so a caller that sent one
		 * would wait out its own timeout and call it a failure. */
		ncfg_buf_free(&transaction);
	}

	/*
	 * **The audit refuses what this module would never build.**
	 *
	 * This is the half that cannot be shown by building things correctly: a
	 * check that only ever sees good input has not been shown to refuse
	 * anything. Each of these is a message an nftables client could sensibly
	 * send and netcfgd may not.
	 */
	{
		ncfg_buf_t message;
		ncfg_buf_t attrs;

		ncfg_buf_init(&message, 0);
		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_TABLE_NAME, "fw4");
		nft_message(&message, nft_type(NFT_MSG_DELTABLE), NFPROTO_INET, 0, &attrs);
		check(!ncfg_nft_writes_only_our_table(message.data, message.length, err,
		    sizeof(err)) && strstr(err, "fw4") != NULL && strstr(err, "0022") != NULL,
		    "deleting `fw4` is refused, by name and with the record that forbids it");
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&message);

		ncfg_buf_init(&message, 0);
		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TABLE, NCFG_NFT_TABLE);
		/* `raw`: 0294 gave the table the three filter chains and 0298 the
		 * `prerouting` one, and a chain of any other name is still refused.
		 * This was `prerouting` until 0298 made that chain netcfgd's. */
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_NAME, "raw");
		nft_message(&message, nft_type(NFT_MSG_NEWCHAIN), NFPROTO_INET, 0, &attrs);
		check(!ncfg_nft_writes_only_our_table(message.data, message.length, err,
		    sizeof(err)),
		    "and so is a chain inside netcfgd's own table that is none of its six");
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&message);

		{
			static const char *const filters[] = { "input", "forward", "output" };
			size_t                   f;
			int                      all = 1;

			for (f = 0; f < 3u; f++) {
				ncfg_buf_init(&message, 0);
				ncfg_buf_init(&attrs, 0);
				ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TABLE, NCFG_NFT_TABLE);
				ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_NAME, filters[f]);
				nft_message(&message, nft_type(NFT_MSG_NEWCHAIN), NFPROTO_INET, 0, &attrs);
				all = all && ncfg_nft_writes_only_our_table(message.data, message.length,
				    err, sizeof(err));
				ncfg_buf_free(&attrs);
				ncfg_buf_free(&message);
			}
			check(all, "while the three filter chains 0294 added are allowed");
		}

		ncfg_buf_init(&message, 0);
		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_RULE_TABLE, NCFG_NFT_TABLE);
		ncfg_wire_attr_put_str(&attrs, NFTA_RULE_CHAIN, NCFG_NFT_CHAIN);
		nft_message(&message, nft_type(NFT_MSG_NEWSET), NFPROTO_INET, 0, &attrs);
		check(!ncfg_nft_writes_only_our_table(message.data, message.length, err,
		    sizeof(err)),
		    "a set in netcfgd's table is refused too: the set of messages is closed");
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&message);

		ncfg_buf_init(&message, 0);
		nft_message(&message, NFNL_MSG_BATCH_BEGIN, NFPROTO_UNSPEC, NFNL_SUBSYS_CTNETLINK,
		    NULL);
		check(!ncfg_nft_writes_only_our_table(message.data, message.length, err,
		    sizeof(err)),
		    "and a transaction opened for another netlink subsystem is not ours");
		ncfg_buf_free(&message);
	}

	/* Reading outside the table is allowed, and that is not a hole: 0022
	 * requires netcfgd to notice a second table doing source NAT at the same
	 * hook, and noticing means dumping every table there is. Reporting is all
	 * that ever follows. */
	{
		ncfg_buf_t request;

		ncfg_buf_init(&request, 0);
		check(ncfg_nft_build_table_dump(&request, 1, err, sizeof(err)) &&
		    ncfg_nft_writes_only_our_table(request.data, request.length, err,
		    sizeof(err)),
		    "a dump of every table on the machine passes the audit, because it reads");
		ncfg_buf_free(&request);

		ncfg_buf_init(&request, 0);
		check(ncfg_nft_build_chain_dump(&request, 1, err, sizeof(err)) &&
		    ncfg_nft_writes_only_our_table(request.data, request.length, err,
		    sizeof(err)),
		    "and so does a dump of every chain, which is the conflict check");
		ncfg_buf_free(&request);
	}

	/*
	 * **Big-endian, checked as raw bytes.**
	 *
	 * This is the one assertion in the file that cannot be made by comparing
	 * two numbers, because a native-endian encoder and a native-endian reader
	 * agree with each other perfectly. A priority sent in the host's order
	 * puts the chain at 1677721600 instead of 100, which nftables accepts and
	 * `nft list ruleset` prints without complaint.
	 */
	{
		ncfg_buf_t transaction;
		ncfg_nft_batch_t batch;
		ncfg_wire_message_t message;
		ncfg_wire_attrs_t area;
		ncfg_wire_attrs_t hook;
		ncfg_wire_attr_t attr;
		char kind[NCFG_NFT_NAME_MAX];
		static const uint8_t srcnat[4] = { 0x00, 0x00, 0x00, 0x64 };
		static const uint8_t postrouting[4] = { 0x00, 0x00, 0x00, 0x04 };

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_build_replace_nat(&transaction, 1, 0, one, 1, &batch, err,
		    sizeof(err)) && message_at(&transaction, 2, &message) &&
		    message.header.kind == nft_type(NFT_MSG_NEWCHAIN) &&
		    ncfg_wire_message_attrs(&message, NCFG_NFT_NFGENMSG_LEN, &area, NULL, 0),
		    "the chain message is the third in the transaction");
		check(find(&area, NFTA_CHAIN_TYPE, &attr) &&
		    ncfg_wire_attr_string(&attr, kind, sizeof(kind), NULL, 0) &&
		    strcmp(kind, "nat") == 0,
		    "it is a `nat` chain, which is what makes 0022's line mechanical");
		check(find(&area, NFTA_CHAIN_HOOK, &attr), "and it registers at a hook");
		nested(&attr, &hook);
		check(find(&hook, NFTA_HOOK_PRIORITY, &attr) && attr.length == 4u &&
		    memcmp(attr.value, srcnat, sizeof(srcnat)) == 0,
		    "whose priority is the four bytes 00 00 00 64 -- 100, big-endian");
		check(find(&hook, NFTA_HOOK_HOOKNUM, &attr) && attr.length == 4u &&
		    memcmp(attr.value, postrouting, sizeof(postrouting)) == 0,
		    "and whose hook number is postrouting, in network order as well");
		ncfg_buf_free(&transaction);
	}

	/*
	 * **The trailing NUL is part of the comparison, and it is what makes it
	 * exact.**
	 *
	 * Comparing `strlen` bytes would match every interface whose name has
	 * this one as a prefix, so masquerading `eth0` would also masquerade
	 * `eth0.42` -- a VLAN on the uplink, translated twice on its way out.
	 */
	{
		ncfg_buf_t transaction;
		ncfg_nft_batch_t batch;
		ncfg_wire_message_t message;
		ncfg_wire_attrs_t area;
		ncfg_wire_attrs_t expressions;
		ncfg_wire_attrs_t expression;
		ncfg_wire_attrs_t data;
		ncfg_wire_attrs_t value;
		ncfg_wire_attr_t attr;
		ncfg_wire_attr_t element;
		char name[NCFG_NFT_NAME_MAX];
		int found = 0;

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_build_replace_nat(&transaction, 1, 0, one, 1, &batch, err,
		    sizeof(err)) && message_at(&transaction, 3, &message) &&
		    message.header.kind == nft_type(NFT_MSG_NEWRULE) &&
		    ncfg_wire_message_attrs(&message, NCFG_NFT_NFGENMSG_LEN, &area, NULL, 0),
		    "the rule is the fourth message");
		check(find(&area, NFTA_RULE_EXPRESSIONS, &attr), "and carries expressions");
		nested(&attr, &expressions);
		while (ncfg_wire_attrs_next(&expressions, &element, NULL, 0) == NCFG_WIRE_OK) {
			nested(&element, &expression);
			if (!find(&expression, NFTA_EXPR_NAME, &attr) ||
			    !ncfg_wire_attr_string(&attr, name, sizeof(name), NULL, 0) ||
			    strcmp(name, "cmp") != 0) {
				continue;
			}
			if (!find(&expression, NFTA_EXPR_DATA, &attr)) {
				continue;
			}
			nested(&attr, &data);
			if (!find(&data, NFTA_CMP_DATA, &attr)) {
				continue;
			}
			nested(&attr, &value);
			if (!find(&value, NFTA_DATA_VALUE, &attr)) {
				continue;
			}
			found = attr.length == strlen("wan0") + 1u &&
			    attr.value[attr.length - 1u] == 0;
		}
		check(found,
		    "the compared value is `wan0` and a NUL, so `wan0.42` does not match it");
		ncfg_buf_free(&transaction);
	}

	/* The round trip: a rule netcfgd wrote reads back as the uplink it names,
	 * which is the observation half of the reconciliation -- what the kernel
	 * holds, in the same shape the document asks for. */
	{
		ncfg_buf_t transaction;
		ncfg_nft_batch_t batch;
		ncfg_wire_message_t message;

		ncfg_buf_init(&transaction, 0);
		check(ncfg_nft_build_replace_nat(&transaction, 1, 0, one, 1, &batch, err,
		    sizeof(err)) && message_at(&transaction, 3, &message) &&
		    ncfg_nft_rule_uplink(message.payload, message.payload_length, uplink,
		    sizeof(uplink), err, sizeof(err)) && strcmp(uplink, "wan0") == 0,
		    "a rule netcfgd wrote reads back as the interface it masquerades");
		ncfg_buf_free(&transaction);
	}

	/*
	 * **A rule from another table is refused, and the Rust does not refuse
	 * it.**
	 *
	 * The dump request asks the kernel for netcfgd's table and chain, and the
	 * Rust trusts that it was honoured. A kernel that ignored the filter --
	 * or a caller handing this the wrong dump -- would have somebody else's
	 * masquerade rules read as netcfgd's uplinks, which is the "reads another
	 * table" 0022 forbids, arriving through the reader instead of the writer.
	 */
	{
		ncfg_buf_t payload;
		rule_shape_t shape = good_rule();

		shape.table = "fw4";
		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		check(!ncfg_nft_rule_uplink(payload.data, payload.length, uplink,
		    sizeof(uplink), err, sizeof(err)) && strstr(err, "0022") != NULL,
		    "a masquerade rule in `fw4` is not netcfgd's to describe");
		ncfg_buf_free(&payload);

		shape = good_rule();
		shape.chain = "srcnat";
		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		check(!ncfg_nft_rule_uplink(payload.data, payload.length, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "nor is one in another chain of a table with the same name");
		ncfg_buf_free(&payload);

		shape = good_rule();
		shape.family = NFPROTO_IPV4;
		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		check(!ncfg_nft_rule_uplink(payload.data, payload.length, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "and `ip netcfgd` is a different table from `inet netcfgd`");
		ncfg_buf_free(&payload);
	}

	/*
	 * The four ways a rule can look like netcfgd's and not be it. Each is
	 * refused rather than guessed at, because the next apply replaces the
	 * table wholesale -- so reporting one as an uplink would produce a plan
	 * claiming to remove something it never installed.
	 */
	{
		ncfg_buf_t payload;
		rule_shape_t shape = good_rule();

		shape.with_masq = 0;
		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		check(!ncfg_nft_rule_uplink(payload.data, payload.length, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "a rule matching the uplink and not masquerading is not NAT happening");
		ncfg_buf_free(&payload);

		shape = good_rule();
		shape.meta_key = NFT_META_IIFNAME;
		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		check(!ncfg_nft_rule_uplink(payload.data, payload.length, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "a rule reading the *incoming* interface is a different rule entirely");
		ncfg_buf_free(&payload);

		/*
		 * The one that is not a near miss but the exact opposite: `oifname
		 * != "wan0" masquerade` translates everything *except* the uplink,
		 * and reading it as "wan0 is an uplink" would leave the real ones
		 * untranslated. The Rust reads the comparison's data without ever
		 * looking at its operator.
		 */
		shape = good_rule();
		shape.op = NFT_CMP_NEQ;
		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		check(!ncfg_nft_rule_uplink(payload.data, payload.length, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "`oifname != wan0 masquerade` is not `wan0 is an uplink` -- it is its opposite");
		ncfg_buf_free(&payload);

		shape = good_rule();
		shape.sreg = NFT_REG_2;
		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		check(!ncfg_nft_rule_uplink(payload.data, payload.length, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "and a comparison against another register tests something else");
		ncfg_buf_free(&payload);
	}

	/* A name no interface could have never reaches the kernel: the comparison
	 * it would compile into matches nothing, which is NAT that silently does
	 * not happen. */
	{
		ncfg_buf_t transaction;
		ncfg_nft_batch_t batch;
		static const char *const empty_name[] = { "" };
		static const char *const slashed[] = { "wan/0" };
		static const char *const spaced[] = { "wan 0" };
		static const char *const too_long[] = { "abcdefghijklmnop" };

		ncfg_buf_init(&transaction, 0);
		check(!ncfg_nft_build_replace_nat(&transaction, 1, 0, empty_name, 1, &batch, err,
		    sizeof(err)), "an empty interface name is refused");
		check(!ncfg_nft_build_replace_nat(&transaction, 1, 0, slashed, 1, &batch, err,
		    sizeof(err)), "and one with a slash in it");
		check(!ncfg_nft_build_replace_nat(&transaction, 1, 0, spaced, 1, &batch, err,
		    sizeof(err)), "and one with a space");
		check(!ncfg_nft_build_replace_nat(&transaction, 1, 0, too_long, 1, &batch, err,
		    sizeof(err)) && strstr(err, "register") != NULL,
		    "and one too long for the register the comparison reads");
		check(transaction.length == 0,
		    "and none of them left half a transaction behind to be sent");
		ncfg_buf_free(&transaction);
	}

	/* The table and chain readers, and the double-NAT conflict 0022 says to
	 * detect and report. */
	{
		ncfg_buf_t payload;
		ncfg_buf_t attrs;
		ncfg_buf_t hook;
		ncfg_nft_table_t table;
		ncfg_nft_chain_t chain;

		ncfg_buf_init(&payload, 0);
		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_TABLE_NAME, NCFG_NFT_TABLE);
		nft_payload(&payload, NFPROTO_INET, &attrs);
		check(ncfg_nft_table_read(payload.data, payload.length, &table, err,
		    sizeof(err)) && ncfg_nft_table_is_ours(&table),
		    "`inet netcfgd` is read back as the table netcfgd owns");
		table.family = NFPROTO_IPV4;
		check(!ncfg_nft_table_is_ours(&table),
		    "and `ip netcfgd` is not, because a table is a family and a name");
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&payload);

		ncfg_buf_init(&payload, 0);
		ncfg_buf_init(&attrs, 0);
		ncfg_buf_init(&hook, 0);
		put_be32(&hook, NFTA_HOOK_HOOKNUM, NF_INET_POST_ROUTING);
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TABLE, "fw4");
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_NAME, "srcnat");
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TYPE, "nat");
		ncfg_wire_attr_put_nested(&attrs, NFTA_CHAIN_HOOK, &hook);
		nft_payload(&payload, NFPROTO_INET, &attrs);
		check(ncfg_nft_chain_read(payload.data, payload.length, &chain, err,
		    sizeof(err)) && strcmp(chain.table, "fw4") == 0,
		    "somebody else's chain is read, because the conflict check has to see it");
		check(ncfg_nft_chain_is_source_nat(&chain),
		    "and is recognised as source NAT, which double-translates with netcfgd's");
		chain.hook = NF_INET_PRE_ROUTING;
		check(!ncfg_nft_chain_is_source_nat(&chain),
		    "a `nat` chain at prerouting is destination NAT and does not conflict");
		ncfg_buf_free(&hook);
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&payload);

		/* A regular chain has neither a type nor a hook, which is not a
		 * malformed record -- it is a chain another chain jumps to. */
		ncfg_buf_init(&payload, 0);
		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TABLE, "fw4");
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_NAME, "helper");
		nft_payload(&payload, NFPROTO_INET, &attrs);
		check(ncfg_nft_chain_read(payload.data, payload.length, &chain, err,
		    sizeof(err)) && !chain.has_hook && chain.kind[0] == '\0' &&
		    !ncfg_nft_chain_is_source_nat(&chain),
		    "and a regular chain reads with no hook rather than being refused");
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&payload);

		/* The family comes with it: iptables-nft makes `ip filter` and `ip6
		 * filter`, and the warning naming them read as one chain listed
		 * twice without it (project.md 10.884's rig). */
		ncfg_buf_init(&payload, 0);
		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TABLE, "filter");
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_NAME, "INPUT");
		nft_payload(&payload, NFPROTO_IPV6, &attrs);
		check(ncfg_nft_chain_read(payload.data, payload.length, &chain, err,
		    sizeof(err)) && chain.family == NFPROTO_IPV6,
		    "a chain is read with its table's family, so `ip6 filter` is not `ip filter`");
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&payload);
	}

	/* Truncation is a refusal with a sentence, never a partial answer.
	 * Copied to size so that a read past the end is a report under ASan
	 * rather than another byte of the same allocation. */
	{
		ncfg_buf_t payload;
		rule_shape_t shape = good_rule();
		uint8_t *cut;
		ncfg_nft_table_t table;

		ncfg_buf_init(&payload, 0);
		rule_payload(&payload, &shape);
		cut = exact_copy(payload.data, NCFG_NFT_NFGENMSG_LEN - 1u);
		check(cut && !ncfg_nft_rule_uplink(cut, NCFG_NFT_NFGENMSG_LEN - 1u, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "a payload too short for an nfgenmsg is refused");
		free(cut);

		cut = exact_copy(payload.data, payload.length / 2u);
		check(cut && !ncfg_nft_rule_uplink(cut, payload.length / 2u, uplink,
		    sizeof(uplink), err, sizeof(err)),
		    "and so is a rule cut in half");
		free(cut);

		cut = exact_copy(payload.data, NCFG_NFT_NFGENMSG_LEN);
		check(cut && !ncfg_nft_table_read(cut, NCFG_NFT_NFGENMSG_LEN, &table, err,
		    sizeof(err)),
		    "a table entry with no name is refused rather than left blank");
		free(cut);
		ncfg_buf_free(&payload);
	}

	/*
	 * **A kernel whose nftables vocabulary is newer than this build's.**
	 *
	 * The netfilter landscape moves: expressions, attributes and chain types
	 * are added, and a dump from a newer kernel carries numbers this binary
	 * was never compiled against. netcfgd has to read what it came for and
	 * ignore the rest. A reader that refuses an unfamiliar attribute turns
	 * every kernel upgrade into an outage, and one that refuses an unfamiliar
	 * *expression* stops recognising its own rules -- which is worse, because
	 * the ownership claim is what those expressions say.
	 *
	 * The property holds by construction: `ncfg_wire_attrs_find` looks up by
	 * number and `wire.h` separates "well-formed and absent" from
	 * "malformed". It is asserted here because construction is not a test,
	 * and because 0283 makes tolerating a moving vocabulary a standing
	 * requirement rather than a happy accident.
	 */
	{
		ncfg_buf_t   payload;
		ncfg_buf_t   attrs;
		ncfg_buf_t   expressions;
		ncfg_buf_t   meta;
		ncfg_buf_t   cmp;
		ncfg_buf_t   value;
		ncfg_buf_t   empty;
		ncfg_buf_t   future;
		rule_shape_t shape = good_rule();

		ncfg_buf_init(&meta, 0);
		put_be32(&meta, NFTA_META_KEY, shape.meta_key);
		put_be32(&meta, NFTA_META_DREG, shape.dreg);
		/* An attribute number no kernel defines today. */
		put_be32(&meta, 0x7ffeu, 1u);

		ncfg_buf_init(&value, 0);
		ncfg_wire_attr_put(&value, NFTA_DATA_VALUE, shape.name, strlen(shape.name) + 1u);
		ncfg_buf_init(&cmp, 0);
		put_be32(&cmp, NFTA_CMP_SREG, shape.sreg);
		put_be32(&cmp, NFTA_CMP_OP, shape.op);
		ncfg_wire_attr_put_nested(&cmp, NFTA_CMP_DATA, &value);

		/* An expression this build has never heard of, between the two it
		 * reads: a kernel that grew a new statement, seen from here. */
		ncfg_buf_init(&future, 0);
		put_be32(&future, 1u, 7u);

		ncfg_buf_init(&empty, 0);
		ncfg_buf_init(&expressions, 0);
		put_expression(&expressions, "meta", &meta);
		put_expression(&expressions, "something-new", &future);
		put_expression(&expressions, "cmp", &cmp);
		put_expression(&expressions, "masq", &empty);

		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_RULE_TABLE, shape.table);
		ncfg_wire_attr_put_str(&attrs, NFTA_RULE_CHAIN, shape.chain);
		put_be32(&attrs, 0x7fffu, 99u);
		ncfg_wire_attr_put_nested(&attrs, NFTA_RULE_EXPRESSIONS, &expressions);
		ncfg_buf_init(&payload, 0);
		nft_payload(&payload, shape.family, &attrs);

		uplink[0] = '\0';
		err[0] = '\0';
		check(ncfg_nft_rule_uplink(payload.data, payload.length, uplink, sizeof(uplink),
		          err, sizeof(err)) &&
		    strcmp(uplink, "wan0") == 0,
		    "a rule carrying an unknown attribute and an unknown expression still reads "
		    "as netcfgd's masquerade on wan0");
		if (err[0] != '\0') {
			printf("  said: %s\n", err);
		}

		ncfg_buf_free(&payload);
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&expressions);
		ncfg_buf_free(&future);
		ncfg_buf_free(&empty);
		ncfg_buf_free(&cmp);
		ncfg_buf_free(&value);
		ncfg_buf_free(&meta);
	}

	/* The same question of a table and of a chain: unknown attributes beside
	 * the ones netcfgd reads, including inside the hook nest. */
	{
		ncfg_buf_t       payload;
		ncfg_buf_t       attrs;
		ncfg_buf_t       hook;
		ncfg_nft_table_t table;
		ncfg_nft_chain_t chain;

		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_TABLE_NAME, NCFG_NFT_TABLE);
		put_be32(&attrs, 0x7fffu, 1u);
		ncfg_buf_init(&payload, 0);
		nft_payload(&payload, NFPROTO_INET, &attrs);
		check(ncfg_nft_table_read(payload.data, payload.length, &table, err, sizeof(err)) &&
		    ncfg_nft_table_is_ours(&table),
		    "  and a table record with an unknown attribute is still netcfgd's");
		ncfg_buf_free(&payload);
		ncfg_buf_free(&attrs);

		ncfg_buf_init(&hook, 0);
		put_be32(&hook, NFTA_HOOK_HOOKNUM, NF_INET_POST_ROUTING);
		put_be32(&hook, 0x7ffdu, 4u);
		ncfg_buf_init(&attrs, 0);
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TABLE, "fw4");
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_NAME, "srcnat");
		ncfg_wire_attr_put_str(&attrs, NFTA_CHAIN_TYPE, "nat");
		ncfg_wire_attr_put_nested(&attrs, NFTA_CHAIN_HOOK, &hook);
		put_be32(&attrs, 0x7fffu, 2u);
		ncfg_buf_init(&payload, 0);
		nft_payload(&payload, NFPROTO_INET, &attrs);
		check(ncfg_nft_chain_read(payload.data, payload.length, &chain, err, sizeof(err)) &&
		    ncfg_nft_chain_is_source_nat(&chain),
		    "  and somebody else's nat chain is recognised through them, which is the "
		    "conflict report's input");
		ncfg_buf_free(&payload);
		ncfg_buf_free(&attrs);
		ncfg_buf_free(&hook);
	}

	/*
	 * **The generation request and the answer to it.**
	 *
	 * `NFT_MSG_GETGEN` asks for the ruleset's generation counter, which is
	 * the only synchronisation nftables offers: there is no
	 * compare-and-swap, so the way to know that two dumps describe one
	 * ruleset is to read this before and after them. 0283, and
	 * `observe/netfilter.c` is where it is used.
	 *
	 * The flags matter as much as the type. `NLM_F_DUMP` is wrong here --
	 * there is one generation, not a list of them -- and asking for a dump of
	 * it is answered differently by different kernels, which is the sort of
	 * difference that shows up on one machine and not another.
	 */
	{
		ncfg_buf_t message;
		ncfg_buf_t body;
		ncfg_buf_t payload;
		ncfg_buf_t attrs;
		uint16_t   kind = 0;
		uint16_t   flags = 0;
		uint32_t   generation = 0;

		ncfg_buf_init(&message, 0);
		ncfg_buf_init(&body, 0);
		check(ncfg_nft_build_gen_request(&message, 11u, err, sizeof(err)),
		    "a generation request builds");
		check(ncfg_wire_request_parts(&message, "nftables", &kind, &flags, &body, err,
		          sizeof(err)) &&
		    kind == nft_type(NFT_MSG_GETGEN),
		    "  and asks for NFT_MSG_GETGEN in the nftables subsystem");
		check((flags & NLM_F_REQUEST) != 0 && (flags & NLM_F_DUMP) == 0,
		    "  as a request and not as a dump, which kernels answer differently");
		ncfg_buf_free(&body);
		ncfg_buf_free(&message);

		ncfg_buf_init(&attrs, 0);
		put_be32(&attrs, NFTA_GEN_ID, 4242u);
		ncfg_buf_init(&payload, 0);
		nft_payload(&payload, NFPROTO_UNSPEC, &attrs);
		check(ncfg_nft_gen_read(payload.data, payload.length, &generation, err,
		          sizeof(err)) &&
		    generation == 4242u,
		    "and the answer's generation is read big-endian, as nftables writes it");
		ncfg_buf_free(&payload);
		ncfg_buf_free(&attrs);

		/* **Absent is not zero.** A reply with no generation in it is an
		 * answer to another question, and reading it as 0 would make two
		 * unrelated replies compare equal -- which is the one way this check
		 * could report a ruleset as settled when it had moved. */
		generation = 99u;
		ncfg_buf_init(&attrs, 0);
		put_be32(&attrs, 0x7fffu, 1u);
		ncfg_buf_init(&payload, 0);
		nft_payload(&payload, NFPROTO_UNSPEC, &attrs);
		check(!ncfg_nft_gen_read(payload.data, payload.length, &generation, err,
		    sizeof(err)),
		    "  a reply carrying no generation is refused rather than read as zero");
		ncfg_buf_free(&payload);
		ncfg_buf_free(&attrs);

		check(!ncfg_nft_gen_read(NULL, 0, &generation, err, sizeof(err)),
		    "  and so is a payload too short to be one");
	}

	/*
	 * **The names a refused transaction is read by.** One errno covers three
	 * faults here -- no `nat` chain type, no `masq` expression, and a table
	 * that vanished between the dump and the send, all `ENOENT`, measured in
	 * `tests/hull/natcap/` -- so the message the kernel echoes back is the
	 * only discriminator, and it is useless unnamed.
	 */
	{
		const char *chain = ncfg_nft_message_text(
		    (uint16_t)(((unsigned)NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN));
		const char *rule = ncfg_nft_message_text(
		    (uint16_t)(((unsigned)NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE));
		const char *del = ncfg_nft_message_text(
		    (uint16_t)(((unsigned)NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE));

		check(chain && strcmp(chain, "NFT_MSG_NEWCHAIN") == 0,
		    "the chain message is named, which is the no-nft_chain_nat case");
		check(rule && strcmp(rule, "NFT_MSG_NEWRULE") == 0,
		    "  the rule message too, which is the no-nft_masq case");
		check(del && strcmp(del, "NFT_MSG_DELTABLE") == 0,
		    "  and the delete, which is the table-vanished case");
		/*
		 * The three must be *distinct*, which is the property that makes the
		 * discrimination work: a table mapping all three to one string would
		 * pass every check above and tell an operator nothing.
		 */
		check(chain && rule && del && strcmp(chain, rule) != 0 &&
		    strcmp(chain, del) != 0 && strcmp(rule, del) != 0,
		    "  and no two of them read the same, or they separate nothing");

		/*
		 * **Not a name for everything**, because `socket.c` consults this
		 * with no idea which protocol the socket speaks and relies on the
		 * ranges not colliding. A message outside nftables' subsystem gets
		 * NULL here and keeps whatever rtnetlink called it.
		 */
		check(ncfg_nft_message_text((uint16_t)RTM_NEWADDR) == NULL,
		    "  an rtnetlink type is not claimed by the nftables table");
		check(ncfg_nft_message_text((uint16_t)(((unsigned)NFNL_SUBSYS_NFTABLES << 8) |
		    NFT_MSG_NEWSET)) == NULL,
		    "  nor a set message, which 0022 says cannot reach this port");
	}

	a_rule_is_bounded_in_what_it_becomes();
	what_is_written_is_read_back();
	a_translated_rule_is_written_read_and_digested();
	a_verdict_rule_counts_and_a_log_rule_does_not();
	a_logged_guard_counts_its_meter_once();
	an_icmp_guard_counts_in_its_own_family();
	a_rule_asked_of_each_packet_keeps_its_connections();
	an_over_rule_is_a_meter_per_family();
	a_slot_in_a_rule_is_a_lookup_per_family();
	a_logged_rule_is_a_log_then_its_verdict();
	a_port_range_is_one_kernel_rule();
	a_reset_reads_back_as_a_reset();
	exclusions_are_written_and_read_back();
	source_ports_are_written_and_read_back();
	the_undo_copy_restores_what_it_read();
	icmp_types_are_one_kernel_rule_each();
	tunnel_protocols_read_back();
	an_mss_clamp_is_two_rules_an_interface();
	a_slot_is_two_sets_and_two_rules_first();
	slot_members_are_carried_and_written();
	a_schedule_is_written_in_utc_and_read_back();
	only_the_clock_moving_is_recognised();
	forwards_are_written_and_read_back();
	reflections_and_return_paths_are_read_back();

	which_events_are_rules();
	if (failures) {
		printf("nft: %d check(s) failed\n", failures);
		return 1;
	}
	printf("nft: every check passed\n");
	return 0;
}
