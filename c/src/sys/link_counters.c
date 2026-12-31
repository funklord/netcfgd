/*
 * link_counters.c -- `RTM_GETLINK` for one link, and `IFLA_STATS64` out of the
 * answer. What it is for, and why it is no part of the observation, is
 * link_counters.h's.
 */
#include "ncfg/link_counters.h"

#include "ncfg/base.h"
#include "ncfg/netlink.h"
#include "ncfg/wire.h"

#include <linux/if.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <string.h>

/* `struct rtnl_link_stats64` as far as `tx_dropped`, and with `rx_missed`. */
#define COUNTERS_LEAST offsetof(struct rtnl_link_stats64, multicast)
#define COUNTERS_WITH_MISSED offsetof(struct rtnl_link_stats64, tx_aborted_errors)

void ncfg_link_counters_request(ncfg_buf_t *body, ncfg_buf_t *attrs, const char *interface)
{
	ncfg_wire_ifinfo_t info;

	/* An index of 0 is "the one the name says". */
	memset(&info, 0, sizeof(info));
	ncfg_wire_ifinfo_encode(&info, body);
	ncfg_wire_attr_put_str(attrs, IFLA_IFNAME, interface);
}

int ncfg_link_counters_parse(const void *payload, size_t length, ncfg_link_counters_t *out,
    char *err, size_t err_size)
{
	struct rtnl_link_stats64 stats;
	ncfg_wire_ifinfo_t       info;
	ncfg_wire_attrs_t        area;
	ncfg_wire_attr_t         attr;
	ncfg_wire_step_t         step;

	memset(out, 0, sizeof(*out));
	if (!ncfg_wire_ifinfo_decode(payload, length, &info, err, err_size)) {
		return 0;
	}
	ncfg_wire_attrs_start(&area, (const uint8_t *)payload + NCFG_WIRE_IFINFO_LEN,
	    length - NCFG_WIRE_IFINFO_LEN);
	step = ncfg_wire_attrs_find(&area, IFLA_STATS64, &attr, err, err_size);
	if (step == NCFG_WIRE_BAD) {
		return 0;
	}
	if (step != NCFG_WIRE_OK) {
		ncfg_error_set(err, err_size, "the kernel said nothing of what the link has carried");
		return 0;
	}
	if (attr.length < COUNTERS_LEAST) {
		ncfg_error_set(err, err_size,
		    "the link's counters are %zu bytes, and the eight wanted are %zu", attr.length,
		    (size_t)COUNTERS_LEAST);
		return 0;
	}
	/* Copied, as a netlink attribute stands on 4 bytes and these are of 8;
	 * and no more of it than this build knows, a newer kernel's being longer. */
	memset(&stats, 0, sizeof(stats));
	memcpy(&stats, attr.value, attr.length < sizeof(stats) ? attr.length : sizeof(stats));
	out->rx_bytes = stats.rx_bytes;
	out->rx_packets = stats.rx_packets;
	out->rx_errors = stats.rx_errors;
	out->rx_dropped = stats.rx_dropped;
	if (attr.length >= COUNTERS_WITH_MISSED) {
		out->rx_dropped += stats.rx_missed_errors;
	}
	out->tx_bytes = stats.tx_bytes;
	out->tx_packets = stats.tx_packets;
	out->tx_errors = stats.tx_errors;
	out->tx_dropped = stats.tx_dropped;
	return 1;
}

int ncfg_link_counters_read(const char *interface, ncfg_link_counters_t *out, char *err,
    size_t err_size)
{
	ncfg_netlink_t       netlink;
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           body;
	ncfg_buf_t           attrs;
	int                  ok;

	memset(out, 0, sizeof(*out));
	if (!interface || !interface[0] || strlen(interface) >= IFNAMSIZ) {
		ncfg_error_set(err, err_size, "that is no name a link can have");
		return 0;
	}
	if (!ncfg_netlink_open(&netlink, err, err_size)) {
		return 0;
	}
	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&body, 0);
	ncfg_buf_init(&attrs, 0);
	ncfg_link_counters_request(&body, &attrs, interface);
	/* Acknowledged, since that is what ends the answer to a request for one. */
	ok = ncfg_netlink_request(&netlink, RTM_GETLINK, (uint16_t)(NLM_F_REQUEST | NLM_F_ACK),
	    &body, &attrs, &reply, err, err_size);
	ncfg_buf_free(&attrs);
	ncfg_buf_free(&body);
	ncfg_netlink_close(&netlink);
	if (ok && reply.count == 0u) {
		ncfg_error_set(err, err_size, "the kernel acknowledged the question and answered nothing");
		ok = 0;
	}
	ok = ok && ncfg_link_counters_parse(reply.items[0].bytes, reply.items[0].length, out, err,
	    err_size);
	ncfg_netlink_reply_free(&reply);
	return ok;
}
