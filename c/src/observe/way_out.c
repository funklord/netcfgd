/*
 * way_out.c -- the name servers this machine asks, and which of them and of
 * its routers do not answer on their link (project.md 10.1152).
 *
 * NOTHING IS SENT TO FIND OUT
 *   netcfgd asks no address the operator did not name (0061, 0095), and a
 *   router named by a DHCP server is not one. The kernel already asks for the
 *   next hop's hardware address whenever something sends, and keeps the
 *   answer or its absence in the neighbour table, so that is what is read: a
 *   router nobody has sent through since it died reads as nothing at all.
 *
 * ONE QUESTION AN ADDRESS, NOT A DUMP
 *   A router's table holds every client's entry, and this runs each
 *   observation. A kernel before 5.0 refuses the single question, which
 *   leaves the list empty.
 */
#include "ncfg/observe.h"

#include "observe_internal.h"

#include "ncfg/log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The C library reads three `nameserver` lines and no more (`MAXNS`). */
#define SERVERS_MAX 3u

/* The most routers asked about: two uplinks of two families, twice over. */
#define ROUTERS_MAX 8u

/* Whether one address, without its prefix, is inside the network of another
 * with it: on that link, so that the kernel asks for it there itself. */
static int is_on_link(const char *address, const char *cidr)
{
	unsigned char one[16];
	unsigned char other[16];
	char          text[64];
	const char   *slash = strchr(cidr, '/');
	int           family = strchr(address, ':') ? AF_INET6 : AF_INET;
	size_t        length = slash ? (size_t)(slash - cidr) : 0u;
	long          bits;
	size_t        whole;

	if (!slash || length >= sizeof(text)) {
		return 0;
	}
	memcpy(text, cidr, length);
	text[length] = '\0';
	bits = strtol(slash + 1, NULL, 10);
	if (bits < 1 || bits > (family == AF_INET ? 32 : 128) ||
	    inet_pton(family, address, one) != 1 || inet_pton(family, text, other) != 1) {
		return 0;
	}
	whole = (size_t)bits / 8u;
	if (memcmp(one, other, whole) != 0) {
		return 0;
	}
	bits %= 8;
	return bits == 0 || ((one[whole] ^ other[whole]) >> (8 - bits)) == 0;
}

static int read_servers(ncfg_observed_t *observed, const char *path, char *err, size_t err_size)
{
	FILE *file = fopen(path, "re");
	char  line[512];

	observed->has_nameserver.has = 0;
	if (!file) {
		/* Not there, or a link to nothing, which is a machine with none; a
		 * file this caller may not read says nothing. */
		observed->has_nameserver.has = access(path, F_OK) != 0 && errno == ENOENT;
		observed->has_nameserver.value = 0;
		return 1;
	}
	while (observed->nameserver_count < SERVERS_MAX && fgets(line, sizeof(line), file)) {
		unsigned char ignored[16];
		char          word[64];
		size_t        length;

		if (sscanf(line, " nameserver %63s", word) != 1) {
			continue;
		}
		/* A link-local server carries its link, `%wlan0`. */
		length = strcspn(word, "%");
		word[length] = '\0';
		if (inet_pton(AF_INET, word, ignored) != 1 && inet_pton(AF_INET6, word, ignored) != 1) {
			continue;
		}
		if (!observe_list_add(&observed->nameservers, &observed->nameserver_count, word)) {
			(void)fclose(file);
			ncfg_error_set(err, err_size, "out of memory recording the name servers");
			return 0;
		}
	}
	(void)fclose(file);
	observed->has_nameserver.has = 1;
	observed->has_nameserver.value = observed->nameserver_count > 0;
	return 1;
}

/* Whether the kernel asked for `address` on the link of `index` and got no
 * answer. An entry that is not there, and a kernel that will not say, are 0. */
static int is_silent(const ncfg_observe_kernel_t *kernel, const char *address, int64_t index)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           body;
	ncfg_buf_t           attrs;
	char                 why[NCFG_ERROR_MAX];
	int                  silent = 0;

	if (index <= 0 || index > (int64_t)INT32_MAX) {
		return 0;
	}
	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&body, 0);
	ncfg_buf_init(&attrs, 0);
	why[0] = '\0';
	if (ncfg_dump_neighbour_request(&body, &attrs, address, (uint32_t)index)) {
		if (!kernel->exchange(kernel->context, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_ACK, &body,
		        &attrs, &reply, why, sizeof(why))) {
			ncfg_log_emitf("observe", NCFG_LOG_DEBUG,
			    "the kernel holds no neighbour entry for %s, so nothing is said of whether it "
			    "answers: %s", address, why);
		} else if (reply.count > 0) {
			silent = ncfg_dump_neighbour_silent(reply.items[0].bytes, reply.items[0].length);
		}
	}
	ncfg_netlink_reply_free(&reply);
	ncfg_buf_free(&body);
	ncfg_buf_free(&attrs);
	return silent;
}

static int note_if_silent(const ncfg_observe_kernel_t *kernel, ncfg_observed_t *observed,
    const char *address, const char *interface, char *err, size_t err_size)
{
	const ncfg_observed_link_t *link = ncfg_observed_link(observed, interface);

	if (!link || observe_list_has(observed->unanswered, observed->unanswered_count, address) ||
	    !is_silent(kernel, address, link->index)) {
		return 1;
	}
	if (!observe_list_add(&observed->unanswered, &observed->unanswered_count, address)) {
		ncfg_error_set(err, err_size, "out of memory recording what does not answer");
		return 0;
	}
	return 1;
}

int ncfg_observe_way_out_from(const ncfg_observe_kernel_t *kernel, const char *resolv_conf,
    ncfg_observed_t *observed, char *err, size_t err_size)
{
	size_t asked = 0;
	size_t at;
	size_t on;

	if (!observed) {
		ncfg_error_set(err, err_size, "there is no observation to read the way out into");
		return 0;
	}
	if (resolv_conf && resolv_conf[0] && !read_servers(observed, resolv_conf, err, err_size)) {
		return 0;
	}
	if (!kernel || !kernel->exchange) {
		return 1;
	}
	for (at = 0; at < observed->route_count && asked < ROUTERS_MAX; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];

		if (!route->via || !route->interface || !route->destination ||
		    strcmp(route->destination, "default") != 0) {
			continue;
		}
		asked++;
		if (!note_if_silent(kernel, observed, route->via, route->interface, err, err_size)) {
			return 0;
		}
	}
	for (at = 0; at < observed->nameserver_count; at++) {
		for (on = 0; on < observed->address_count; on++) {
			const ncfg_observed_address_t *address = &observed->addresses[on];

			if (!address->address || !address->interface ||
			    !is_on_link(observed->nameservers[at], address->address)) {
				continue;
			}
			if (!note_if_silent(kernel, observed, observed->nameservers[at],
			        address->interface, err, err_size)) {
				return 0;
			}
			break;
		}
	}
	return 1;
}
