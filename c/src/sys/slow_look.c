/*
 * slow_look.c -- the looking half of slow.h: counters, the radio, a ping of the router
 * and a question to each name server.
 */
#include "ncfg/slow.h"

#include "ncfg/base.h"
#include "ncfg/genl_socket.h"
#include "ncfg/log.h"
#include "ncfg/mesh_peer.h"
#include "ncfg/wds.h"
#include "ncfg/wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* More answers than were asked for are somebody else's. */
#define READ_AT_MOST 256

/* ------------------------------------------------------------------------ *
 * The radio
 * ------------------------------------------------------------------------ */

/* Bitrates are in units of 100 kbit/s; the 32-bit one where a rate passes 16 bits. */
static uint32_t kbit_of(const ncfg_wire_attr_t *nest)
{
	ncfg_wire_attrs_t rate;
	ncfg_wire_attr_t  attr;
	uint32_t          wide = 0;
	uint16_t          narrow = 0;
	char              why[NCFG_ERROR_MAX];

	ncfg_wire_attrs_start(&rate, nest->value, nest->length);
	if (ncfg_wire_attrs_find(&rate, NL80211_RATE_INFO_BITRATE32, &attr, why, sizeof(why)) ==
	        NCFG_WIRE_OK && ncfg_wire_attr_u32(&attr, &wide, why, sizeof(why)) &&
	    wide < UINT32_MAX / 100u) {
		return wide * 100u;
	}
	ncfg_wire_attrs_start(&rate, nest->value, nest->length);
	if (ncfg_wire_attrs_find(&rate, NL80211_RATE_INFO_BITRATE, &attr, why, sizeof(why)) ==
	        NCFG_WIRE_OK && ncfg_wire_attr_u16(&attr, &narrow, why, sizeof(why))) {
		return (uint32_t)narrow * 100u;
	}
	return 0;
}

static int info_find(const ncfg_wire_attr_t *info, uint16_t kind, ncfg_wire_attr_t *out)
{
	ncfg_wire_attrs_t attrs;
	char              why[NCFG_ERROR_MAX];

	ncfg_wire_attrs_start(&attrs, info->value, info->length);
	return ncfg_wire_attrs_find(&attrs, kind, out, why, sizeof(why)) == NCFG_WIRE_OK;
}

int ncfg_slow_radio_parse(const void *payload, size_t length, ncfg_slow_radio_t *out, char *err,
    size_t err_size)
{
	ncfg_wire_attrs_t attrs;
	ncfg_wire_attr_t  info;
	ncfg_wire_attr_t  attr;
	uint8_t           dbm;
	ncfg_wire_step_t  step;

	memset(out, 0, sizeof(*out));
	if (!ncfg_genl_payload_attrs(payload, length, &attrs, err, err_size)) {
		return 0;
	}
	step = ncfg_wire_attrs_find(&attrs, NL80211_ATTR_STA_INFO, &info, err, err_size);
	if (step != NCFG_WIRE_OK) {
		if (step == NCFG_WIRE_END) {
			ncfg_error_set(err, err_size, "nl80211 described an access point and said nothing of it");
		}
		return 0;
	}
	/* A u8 holding a signed dBm; the average where the driver keeps one. */
	if ((info_find(&info, NL80211_STA_INFO_SIGNAL_AVG, &attr) ||
	        info_find(&info, NL80211_STA_INFO_SIGNAL, &attr)) &&
	    ncfg_wire_attr_u8(&attr, &dbm, err, err_size) && (int)(int8_t)dbm < 0) {
		out->has_signal = 1;
		out->signal = (int)(int8_t)dbm;
	}
	if (info_find(&info, NL80211_STA_INFO_TX_BITRATE, &attr)) {
		out->tx_kbit = kbit_of(&attr);
	}
	if (info_find(&info, NL80211_STA_INFO_RX_BITRATE, &attr)) {
		out->rx_kbit = kbit_of(&attr);
	}
	out->has_sent = info_find(&info, NL80211_STA_INFO_TX_PACKETS, &attr) &&
	    ncfg_wire_attr_u32(&attr, &out->sent, err, err_size) &&
	    info_find(&info, NL80211_STA_INFO_TX_RETRIES, &attr) &&
	    ncfg_wire_attr_u32(&attr, &out->again, err, err_size);
	return 1;
}

/* One dump of MESSAGE on SOCKET. */
static int dump(ncfg_netlink_t *socket, const ncfg_buf_t *message, ncfg_netlink_reply_t *reply,
    char *why, size_t why_size)
{
	ncfg_buf_t body;
	uint16_t   kind = 0;
	uint16_t   flags = 0;
	int        ok;

	memset(reply, 0, sizeof(*reply));
	ncfg_buf_init(&body, 0);
	ok = ncfg_wire_request_parts(message, "nl80211", &kind, &flags, &body, why, why_size) &&
	    ncfg_netlink_request(socket, kind, flags, &body, NULL, reply, why, why_size);
	ncfg_buf_free(&body);
	return ok;
}

static void look_at_radio(const char *interface, ncfg_slow_radio_t *out)
{
	const unsigned       index = if_nametoindex(interface);
	ncfg_netlink_t       socket;
	ncfg_genl_family_t   family;
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	char                 why[NCFG_ERROR_MAX] = "";
	size_t               at;

	memset(out, 0, sizeof(*out));
	if (index == 0u || !ncfg_genl_family_open(NL80211_GENL_NAME, &socket, &family, why, sizeof(why))) {
		ncfg_log_emitf("slow", NCFG_LOG_NOTE, "nothing is said of %s's radio: %s", interface,
		    why[0] ? why : "it is not there");
		return;
	}
	ncfg_buf_init(&message, 0);
	/* The first of the two may fail, and the reply is given back either way. */
	memset(&reply, 0, sizeof(reply));
	if (!ncfg_mesh_peers_request(&message, &family, index, ncfg_netlink_take_seq(&socket), why,
	        sizeof(why)) || !dump(&socket, &message, &reply, why, sizeof(why)) ||
	    reply.count == 0u ||
	    !ncfg_slow_radio_parse(reply.items[0].bytes, reply.items[0].length, out, why, sizeof(why))) {
		ncfg_log_emitf("slow", NCFG_LOG_NOTE, "how %s hears its access point could not be read: %s",
		    interface, why[0] ? why : "it has none");
	}
	ncfg_netlink_reply_free(&reply);
	ncfg_buf_free(&message);
	/* Its channel is the interface's to say. */
	ncfg_buf_init(&message, 0);
	if (ncfg_wds_interfaces_request(&message, &family, ncfg_netlink_take_seq(&socket), why,
	        sizeof(why)) && dump(&socket, &message, &reply, why, sizeof(why))) {
		for (at = 0; at < reply.count; at++) {
			ncfg_wire_attrs_t attrs;
			ncfg_wire_attr_t  attr;
			uint32_t          of = 0;

			if (ncfg_genl_payload_attrs(reply.items[at].bytes, reply.items[at].length, &attrs, why,
			        sizeof(why)) &&
			    ncfg_wire_attrs_find(&attrs, NL80211_ATTR_IFINDEX, &attr, why, sizeof(why)) ==
			        NCFG_WIRE_OK && ncfg_wire_attr_u32(&attr, &of, why, sizeof(why)) && of == index &&
			    ncfg_genl_payload_attrs(reply.items[at].bytes, reply.items[at].length, &attrs, why,
			        sizeof(why)) &&
			    ncfg_wire_attrs_find(&attrs, NL80211_ATTR_WIPHY_FREQ, &attr, why, sizeof(why)) ==
			        NCFG_WIRE_OK) {
				(void)ncfg_wire_attr_u32(&attr, &out->mhz, why, sizeof(why));
			}
		}
	}
	ncfg_netlink_reply_free(&reply);
	ncfg_buf_free(&message);
	ncfg_genl_family_free(&family);
	ncfg_netlink_close(&socket);
}

/* ------------------------------------------------------------------------ *
 * The router and the name servers
 * ------------------------------------------------------------------------ */

/* The kernel stamps what it receives by this clock. */
static int64_t stamp_us(void)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_REALTIME, &now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

static socklen_t address_of(const char *text, const char *interface, uint16_t port,
    struct sockaddr_storage *out)
{
	struct sockaddr_in  *four = (struct sockaddr_in *)out;
	struct sockaddr_in6 *six = (struct sockaddr_in6 *)out;

	memset(out, 0, sizeof(*out));
	if (inet_pton(AF_INET, text, &four->sin_addr) == 1) {
		four->sin_family = AF_INET;
		four->sin_port = htons(port);
		return sizeof(*four);
	}
	if (inet_pton(AF_INET6, text, &six->sin6_addr) == 1) {
		six->sin6_family = AF_INET6;
		six->sin6_port = htons(port);
		if (IN6_IS_ADDR_LINKLOCAL(&six->sin6_addr)) {
			six->sin6_scope_id = if_nametoindex(interface);
		}
		return sizeof(*six);
	}
	return 0;
}

/* A socket whose datagrams carry when they came, connected to who is asked, so that it
 * hears nobody else. -1 with a log line. */
static int open_to(const struct sockaddr_storage *to, socklen_t length, int type, int protocol,
    const char *whom)
{
	const int on = 1;
	const int fd = socket(to->ss_family, type | SOCK_CLOEXEC | SOCK_NONBLOCK, protocol);

	if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof(on)) != 0 ||
	    connect(fd, (const struct sockaddr *)to, length) != 0) {
		ncfg_log_emitf("slow", NCFG_LOG_NOTE, "%s is not asked how fast it answers: %s", whom,
		    strerror(errno));
		if (fd >= 0) {
			(void)close(fd);
		}
		return -1;
	}
	return fd;
}

static uint16_t sum_of(const uint8_t *bytes, size_t length)
{
	uint32_t sum = 0;
	size_t   at;

	for (at = 0; at + 1u < length; at += 2u) {
		sum += (uint32_t)((bytes[at] << 8) | bytes[at + 1u]);
	}
	while (sum >> 16) {
		sum = (sum & 0xffffu) + (sum >> 16);
	}
	return (uint16_t)~sum;
}

static void ping(ncfg_slow_look_t *look)
{
	struct sockaddr_storage to;
	const socklen_t         length = address_of(look->router.address, look->interface, 0, &to);
	const int               six = to.ss_family == AF_INET6;
	unsigned                at;

	if (length == 0u) {
		return;
	}
	look->router_fd = open_to(&to, length, SOCK_RAW, six ? IPPROTO_ICMPV6 : IPPROTO_ICMP,
	    look->router.address);
	for (at = 0; look->router_fd >= 0 && at < NCFG_SLOW_PINGS; at++) {
		uint8_t  echo[64];
		uint16_t sum;

		memset(echo, 0, sizeof(echo));
		echo[0] = six ? ICMP6_ECHO_REQUEST : ICMP_ECHO;
		echo[4] = (uint8_t)(look->id >> 8);
		echo[5] = (uint8_t)look->id;
		echo[7] = (uint8_t)at;
		if (!six) { /* IPv6's the kernel fills in, over its addresses too */
			sum = sum_of(echo, sizeof(echo));
			echo[2] = (uint8_t)(sum >> 8);
			echo[3] = (uint8_t)sum;
		}
		if (send(look->router_fd, echo, sizeof(echo), MSG_NOSIGNAL) == (ssize_t)sizeof(echo)) {
			look->router.asked++;
		}
	}
}

/* Who serves the root: every name server knows, and it says nothing of who asks. */
static void question(ncfg_slow_look_t *look, size_t server)
{
	struct sockaddr_storage to;
	const socklen_t length = address_of(look->servers[server].address, look->interface, 53, &to);
	const uint8_t   ask[17] = { (uint8_t)(look->id >> 8), (uint8_t)look->id, 1, 0, 0, 1, 0, 0, 0, 0,
		0, 0, 0, 0, 2, 0, 1 };

	if (length == 0u) {
		return;
	}
	look->server_fd[server] = open_to(&to, length, SOCK_DGRAM, 0, look->servers[server].address);
	if (look->server_fd[server] >= 0 &&
	    send(look->server_fd[server], ask, sizeof(ask), MSG_NOSIGNAL) == (ssize_t)sizeof(ask)) {
		look->servers[server].asked = 1;
	}
}

int ncfg_slow_is_ping(const uint8_t *reply, size_t length, int ipv6, uint16_t id, uint16_t *sequence)
{
	size_t at = 0;

	if (!ipv6) {
		if (length < 20u || (reply[0] >> 4) != 4u) {
			return 0;
		}
		at = (size_t)(reply[0] & 0x0fu) * 4u;
	}
	if (at < (ipv6 ? 0u : 20u) || length < at + 8u ||
	    reply[at] != (ipv6 ? ICMP6_ECHO_REPLY : ICMP_ECHOREPLY) ||
	    ((uint16_t)(reply[at + 4u] << 8) | reply[at + 5u]) != id) {
		return 0;
	}
	*sequence = (uint16_t)((reply[at + 6u] << 8) | reply[at + 7u]);
	return 1;
}

int ncfg_slow_is_answer(const uint8_t *reply, size_t length, uint16_t id)
{
	/* Any answer: one that refuses the question has taken as long over it. */
	return length >= 12u && ((uint16_t)(reply[0] << 8) | reply[1]) == id && (reply[2] & 0x80u) != 0;
}

/* What came on FD, into ASKED. */
static void collect(int fd, int is_ping, const ncfg_slow_look_t *look, ncfg_slow_asked_t *asked)
{
	const int six = strchr(asked->address, ':') != NULL;
	unsigned  seen = 0;
	int       reads;

	for (reads = 0; fd >= 0 && reads < READ_AT_MOST; reads++) {
		uint8_t reply[1500];
		union {
			struct cmsghdr align;
			char           bytes[CMSG_SPACE(sizeof(struct timespec))];
		} control;
		struct iovec    part = { reply, sizeof(reply) };
		struct msghdr   message;
		struct cmsghdr *each;
		ssize_t         got;
		uint16_t        sequence = 0;
		int64_t         at = 0;

		memset(&message, 0, sizeof(message));
		message.msg_iov = &part;
		message.msg_iovlen = 1;
		message.msg_control = &control;
		message.msg_controllen = sizeof(control);
		got = recvmsg(fd, &message, MSG_DONTWAIT);
		if (got < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				return;
			}
			continue; /* a refusal by ICMP is told once, and is read past */
		}
		if (is_ping ? !ncfg_slow_is_ping(reply, (size_t)got, six, look->id, &sequence) ||
		                  sequence >= NCFG_SLOW_PINGS
		            : !ncfg_slow_is_answer(reply, (size_t)got, look->id)) {
			continue;
		}
		if (seen & (1u << sequence)) {
			continue;
		}
		seen |= 1u << sequence;
		for (each = CMSG_FIRSTHDR(&message); each; each = CMSG_NXTHDR(&message, each)) {
			if (each->cmsg_level == SOL_SOCKET && each->cmsg_type == SCM_TIMESTAMPNS) {
				struct timespec when;

				memcpy(&when, CMSG_DATA(each), sizeof(when));
				at = (int64_t)when.tv_sec * 1000000 + when.tv_nsec / 1000;
			}
		}
		/* A clock set meanwhile: counted, and no time made of it. */
		if (at > look->sent_us && (asked->answered == 0u || asked->best_us == 0 ||
		        at - look->sent_us < asked->best_us)) {
			asked->best_us = at - look->sent_us;
		}
		asked->answered++;
	}
}

/* ------------------------------------------------------------------------ *
 * A look
 * ------------------------------------------------------------------------ */

static int count_now(const char *interface, ncfg_link_counters_t *out)
{
	char why[NCFG_ERROR_MAX] = "";

	if (ncfg_link_counters_read(interface, out, why, sizeof(why))) {
		return 1;
	}
	ncfg_log_emitf("slow", NCFG_LOG_NOTE, "what %s carries could not be read: %s", interface, why);
	return 0;
}

void ncfg_slow_begin(ncfg_slow_look_t *look, uint64_t now_ms)
{
	size_t at;

	look->begun_ms = now_ms;
	look->over_ms = 0;
	look->router_fd = -1;
	for (at = 0; at < NCFG_SLOW_SERVERS; at++) {
		look->server_fd[at] = -1;
	}
	look->id = (uint16_t)((uint64_t)getpid() * 31u + now_ms);
	look->has_before = count_now(look->interface, &look->before);
	if (look->wireless) {
		look_at_radio(look->interface, &look->radio_before);
	}
	look->sent_us = stamp_us();
	ping(look);
	for (at = 0; at < look->server_count; at++) {
		question(look, at);
	}
	ncfg_log_emitf("slow", NCFG_LOG_VERBOSE, "looking for two seconds at %s, its router %s and %zu name "
	    "server(s), as somebody asked why it is slow", look->interface,
	    look->router.address[0] ? look->router.address : "(none)", look->server_count);
}

void ncfg_slow_end(ncfg_slow_look_t *look, uint64_t now_ms)
{
	size_t at;

	if (look->over_ms || now_ms <= look->begun_ms) {
		return;
	}
	look->over_ms = now_ms - look->begun_ms;
	look->has_after = count_now(look->interface, &look->after);
	if (look->wireless) {
		look_at_radio(look->interface, &look->radio);
	}
	collect(look->router_fd, 1, look, &look->router);
	for (at = 0; at < look->server_count; at++) {
		collect(look->server_fd[at], 0, look, &look->servers[at]);
	}
	ncfg_slow_let_go(look);
}

void ncfg_slow_let_go(ncfg_slow_look_t *look)
{
	size_t at;

	if (!look->begun_ms) {
		return; /* never begun, so its descriptors are nobody's */
	}
	if (look->router_fd >= 0) {
		(void)close(look->router_fd);
		look->router_fd = -1;
	}
	for (at = 0; at < NCFG_SLOW_SERVERS; at++) {
		if (look->server_fd[at] >= 0) {
			(void)close(look->server_fd[at]);
			look->server_fd[at] = -1;
		}
	}
}
