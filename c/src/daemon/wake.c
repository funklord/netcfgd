/*
 * wake.c -- a device on one of this machine's networks switched on from here (project.md
 * 10.1189): the frame its network card listens for while the rest of it is off.
 *
 * It is sent from here because it goes no further than the network it is on: a person at work,
 * or with a phone on the sofa's wifi, is not there, and this machine is.
 */
#include "ncfg/wake.h"

#include "ncfg/base.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/value.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <sys/socket.h>

/* Wake-on-LAN's own Ethernet type, as ether-wake uses. */
#define WAKE_TYPE 0x0842u

void ncfg_wake_frame(const uint8_t mac[6], uint8_t out[NCFG_WAKE_FRAME])
{
	size_t at;

	memset(out, 0xff, 6);
	for (at = 6; at < NCFG_WAKE_FRAME; at += 6) {
		memcpy(out + at, mac, 6);
	}
}

/* What is known of the device asked for, from more places than one. */
typedef struct {
	const char *asked;
	char        mac[18];
	const char *interface; /* where it is, NULL for not known */
	int         several;
} search_t;

static int same(const char *asked, const char *known)
{
	return known && known[0] && strcasecmp(asked, known) == 0;
}

static void known_device(search_t *search, const char *mac, const char *name, const char *address,
    const char *interface)
{
	if (!mac || !mac[0] || (!same(search->asked, mac) && !same(search->asked, name) &&
	    !same(search->asked, address))) {
		return;
	}
	if (search->mac[0] && strcasecmp(search->mac, mac) != 0) {
		search->several = 1;
		return;
	}
	(void)snprintf(search->mac, sizeof(search->mac), "%s", mac);
	search->interface = interface;
}

int ncfg_wake_find(const ncfg_document_t *document, const ncfg_observed_t *observed,
    const char *asked, uint8_t mac[6], const char **interface, char *err, size_t err_size)
{
	search_t search = { asked, "", NULL, 0 };
	char     why[NCFG_ERROR_MAX];
	size_t   at;
	size_t   one;

	*interface = NULL;
	/* The names given here before those the devices give themselves, which is what a
	 * reservation's name is for. */
	for (at = 0; document && at < document->interface_count; at++) {
		const ncfg_dhcp_server_t *server = document->interfaces[at].dhcp_server;

		for (one = 0; server && one < server->host_count; one++) {
			known_device(&search, server->hosts[one].mac, server->hosts[one].name,
			    server->hosts[one].address, document->interfaces[at].name);
		}
	}
	for (at = 0; !search.mac[0] && observed && at < observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &observed->backends[at];

		for (one = 0; one < backend->lease_count; one++) {
			known_device(&search, backend->leases[one].mac, backend->leases[one].hostname,
			    backend->leases[one].address, backend->interface);
		}
	}
	if (search.several) {
		ncfg_error_set(err, err_size, "two devices are called `%s`: say which by its hardware address",
		    asked);
		return 0;
	}
	if (ncfg_ops_parse_mac(search.mac[0] ? search.mac : asked, mac, why, sizeof(why))) {
		if (mac[0] & 1u) {
			ncfg_error_set(err, err_size, "`%s` is no device's address but a group's", asked);
			return 0;
		}
		*interface = search.interface;
		return 1;
	}
	ncfg_error_set(err, err_size, "no device here is known as `%s`: its hardware address, such as "
	    "00:11:22:33:44:55, does as well, and is what is needed once its lease has run out. A fixed "
	    "address in `dhcp_server` keeps its name", asked);
	return 0;
}

/* Whether a frame to everybody on LINK reaches anybody: up, with a hardware address, and not
 * a port, whose bridge says it on every one of them. */
static int is_a_network(const ncfg_observed_link_t *link)
{
	return link->up && link->carrier && !link->master && link->mac && link->mac[0] &&
	    strcmp(link->mac, "00:00:00:00:00:00") != 0;
}

int ncfg_wake_encode(const char *device, const char *const *interfaces, size_t count, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	ncfg_json_writer_t writer;
	size_t             at;

	ncfg_json_write_init(&writer, out);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_string(&writer, "response", "wake");
	ncfg_json_write_member_string(&writer, "device", device);
	ncfg_json_write_key(&writer, "interfaces");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < count; at++) {
		ncfg_json_write_string(&writer, interfaces[at]);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_object_end(&writer);
	if (!ncfg_json_write_done(&writer)) {
		out->failed = 1;
		ncfg_error_set(err, err_size, "out of memory saying what was woken");
		return 0;
	}
	return 1;
}

int ncfg_wake(const ncfg_document_t *document, const ncfg_observed_t *observed, const char *asked,
    const char *interface, ncfg_buf_t *out, char *err, size_t err_size)
{
	const char       **called;
	struct sockaddr_ll to;
	uint8_t            mac[6];
	uint8_t            frame[NCFG_WAKE_FRAME];
	char               shown[18];
	const char        *where;
	size_t             sent = 0;
	size_t             at;
	int                port;
	int                failed = 0;
	int                ok;

	if (!ncfg_wake_find(document, observed, asked, mac, &where, err, err_size)) {
		return 0;
	}
	where = interface ? interface : where;
	(void)snprintf(shown, sizeof(shown), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2],
	    mac[3], mac[4], mac[5]);
	called = calloc((observed ? observed->link_count : 0u) + 1u, sizeof(*called));
	port = called ? socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
	if (port < 0) {
		ncfg_error_set(err, err_size, "no socket to wake %s with: %s", shown,
		    strerror(called ? errno : ENOMEM));
		free(called);
		return 0;
	}
	ncfg_wake_frame(mac, frame);
	for (at = 0; observed && at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];

		if (!is_a_network(link) || (where && strcmp(link->name, where) != 0)) {
			continue;
		}
		memset(&to, 0, sizeof(to));
		to.sll_family = AF_PACKET;
		to.sll_protocol = htons(WAKE_TYPE);
		to.sll_ifindex = (int)link->index;
		to.sll_halen = 6;
		memset(to.sll_addr, 0xff, 6);
		if (sendto(port, frame, sizeof(frame), 0, (const struct sockaddr *)&to, sizeof(to)) < 0) {
			failed = errno;
			ncfg_log_emitf("wake", NCFG_LOG_WARNING, "the call to wake %s was not sent on %s: %s", shown,
			    link->name, strerror(errno));
			continue;
		}
		ncfg_log_emitf("wake", NCFG_LOG_NOTE, "%s is called to wake on %s", shown, link->name);
		called[sent++] = link->name;
	}
	(void)close(port);
	ok = sent > 0;
	if (!ok) {
		if (failed) {
			ncfg_error_set(err, err_size, "the call to wake %s could not be sent: %s", shown,
			    strerror(failed));
		} else if (where) {
			ncfg_error_set(err, err_size, "%s is not up with a network on it, so nothing there can be "
			    "woken", where);
		} else {
			ncfg_error_set(err, err_size, "no network here is up, so nothing can be woken");
		}
	}
	ok = ok && ncfg_wake_encode(shown, called, sent, out, err, err_size);
	free(called);
	return ok;
}
