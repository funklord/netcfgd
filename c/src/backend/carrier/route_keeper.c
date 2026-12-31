/*
 * route_keeper.c -- what route_keeper.h says.
 */
#include "route_keeper.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/netlink.h"
#include "ncfg/ops.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* A whole /64's, before the kernel's own route to it by the uplink, which has 256. */
#define WHOLE_METRIC 128

typedef struct {
	uint8_t add;
	uint8_t link;
	uint8_t length;
	uint8_t address[16];
} route_word_t;

typedef struct {
	char      (*names)[IF_NAMESIZE];
	size_t      count;
	uint8_t     proto;
	size_t      routes_max;
	const char *subsystem;
} keeper_t;

static const char *text_of(const uint8_t address[16], char out[INET6_ADDRSTRLEN])
{
	return inet_ntop(AF_INET6, address, out, INET6_ADDRSTRLEN);
}

static int set_route(const keeper_t *is, ncfg_netlink_t *netlink, const route_word_t *word, char *err,
    size_t err_size)
{
	ncfg_ops_route_t     route;
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	const uint32_t       seq = ncfg_netlink_take_seq(netlink);
	int                  ok;

	memset(&route, 0, sizeof(route));
	memset(&reply, 0, sizeof(reply));
	route.index = if_nametoindex(is->names[word->link]);
	route.destination.family = AF_INET6;
	memcpy(route.destination.bytes, word->address, 16);
	route.dst_len = word->length;
	route.metric.has = word->length == 64u;
	route.metric.value = WHOLE_METRIC;
	route.proto.has = 1;
	route.proto.value = is->proto;
	ncfg_buf_init(&message, 0);
	ok = (word->add ? ncfg_ops_add_route(&message, seq, &route, err, err_size)
	                : ncfg_ops_del_route(&message, seq, &route, err, err_size)) &&
	    ncfg_netlink_send_batch(netlink, message.data, message.length, seq, &reply, err, err_size);
	ncfg_buf_free(&message);
	ncfg_netlink_reply_free(&reply);
	return ok;
}

static void keep_routes(const keeper_t *is, int from)
{
	route_word_t       *kept = calloc(is->routes_max, sizeof(*kept));
	size_t              count = 0;
	ncfg_netlink_t      netlink;
	char                err[NCFG_ERROR_MAX] = "";
	char                text[INET6_ADDRSTRLEN];
	route_word_t        word;
	size_t              at;

	ncfg_netlink_init(&netlink);
	if (!kept || !ncfg_netlink_open(&netlink, err, sizeof(err))) {
		ncfg_log_emitf(is->subsystem, NCFG_LOG_ERROR, "no route is set: %s", kept ? err : "no memory");
		free(kept);
		return;
	}
	(void)ncfg_netlink_set_timeout(&netlink, 5, NULL, 0);
	for (;;) {
		const ssize_t got = read(from, &word, sizeof(word));

		if (got < 0 && errno == EINTR) {
			continue;
		}
		if (got != (ssize_t)sizeof(word)) {
			break;
		}
		/* The other half reads what strangers send: it is believed about a LAN's address,
		 * and about nothing that would be this machine's own way anywhere. */
		if (word.link == 0u || word.link >= is->count || (word.length != 128u && word.length != 64u) ||
		    word.address[0] == 0u || word.address[0] >= 0xfeu) {
			ncfg_log_emitf(is->subsystem, NCFG_LOG_WARNING, "a route that is no such host's was asked for, and "
			    "not set");
			continue;
		}
		for (at = 0; at < count && (kept[at].length != word.length || kept[at].link != word.link ||
		         memcmp(kept[at].address, word.address, 16) != 0); at++) {
		}
		if (word.add ? at < count || count == is->routes_max : at == count) {
			continue;
		}
		if (word.add) {
			kept[count++] = word;
		} else {
			kept[at] = kept[--count];
		}
		if (!set_route(is, &netlink, &word, err, sizeof(err)) && word.add) {
			ncfg_log_emitf(is->subsystem, NCFG_LOG_WARNING, "%s on %s gets no packets from elsewhere: %s",
			    text_of(word.address, text), is->names[word.link], err);
		}
	}
	for (at = 0; at < count; at++) {
		kept[at].add = 0;
		(void)set_route(is, &netlink, &kept[at], err, sizeof(err));
	}
	ncfg_log_emitf(is->subsystem, NCFG_LOG_DEBUG, "%zu route(s) taken away", count);
	ncfg_netlink_close(&netlink);
	free(kept);
}

int ncfg_route_keeper_start(char names[][IF_NAMESIZE], size_t count, uint8_t proto, size_t routes_max,
    const char *subsystem, int closed, char *err, size_t err_size)
{
	const keeper_t is = { names, count, proto, routes_max, subsystem };
	int            pair[2];
	pid_t          child;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
		ncfg_error_set(err, err_size, "no socket to the half that sets routes: %s", strerror(errno));
		return -1;
	}
	child = fork();
	if (child == 0) {
		/* It ends when the other end is closed, and not by a signal meant for both. */
		(void)signal(SIGTERM, SIG_IGN);
		(void)signal(SIGINT, SIG_IGN);
		(void)close(pair[0]);
		if (closed >= 0) {
			(void)close(closed);
		}
		keep_routes(&is, pair[1]);
		_exit(0);
	}
	(void)close(pair[1]);
	if (child < 0) {
		ncfg_error_set(err, err_size, "the half that sets routes was not started: %s", strerror(errno));
		(void)close(pair[0]);
		return -1;
	}
	return pair[0];
}

void ncfg_route_keeper_ask(int keeper, const char *subsystem, int add, unsigned link, unsigned length,
    const uint8_t address[16])
{
	route_word_t word;

	memset(&word, 0, sizeof(word));
	word.add = (uint8_t)add;
	word.link = (uint8_t)link;
	word.length = (uint8_t)length;
	memcpy(word.address, address, 16);
	if (write(keeper, &word, sizeof(word)) != (ssize_t)sizeof(word)) {
		ncfg_log_emitf(subsystem, NCFG_LOG_WARNING, "a route was not asked for: %s", strerror(errno));
	}
}
