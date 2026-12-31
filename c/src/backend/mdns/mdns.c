/*
 * mdns.c -- mDNS carried between this router's networks, by a carrier (project.md
 * 10.1176, `mdns.h`, `carrier.h`).
 *
 * A socket for each network and family, bound to the link and to the group's own
 * address: what is sent to this host alone is left to whatever answers mDNS here, and
 * nothing arrives by another link. What is read on one is sent on the others.
 */
#include "ncfg/base.h"
#include "ncfg/carrier.h"
#include "ncfg/log.h"
#include "ncfg/mdns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MDNS_PORT          5353
/* RFC 6762 6: an answer is not repeated within a second, a probe comes each 250 ms. */
#define MDNS_AGAIN_MS      500u
#define MDNS_HEADER        12u
#define MDNS_QUESTIONS_MAX 256u

/* ---- a packet ------------------------------------------------------------- */

/* Past the name at *AT, which ends at a zero or at a pointer to one before it. */
static int skip_name(const uint8_t *packet, size_t length, size_t *at)
{
	size_t used = 0;

	for (;;) {
		uint8_t label;

		if (*at >= length) {
			return 0;
		}
		label = packet[*at];
		if ((label & 0xc0u) == 0xc0u) {
			*at += 2u;
			return *at <= length;
		}
		if ((label & 0xc0u) != 0u) {
			return 0;
		}
		*at += 1u + label;
		used += 1u + label;
		if (label == 0u) {
			return 1;
		}
		if (used > 255u) {
			return 0;
		}
	}
}

int ncfg_mdns_carry(uint8_t *packet, size_t length)
{
	size_t at = MDNS_HEADER;
	size_t asked;

	/* RFC 6762 18: an operation or an answer code other than zero is ignored. */
	if (!packet || length < MDNS_HEADER || (packet[2] & 0x78u) || (packet[3] & 0x0fu)) {
		return 0;
	}
	asked = ((size_t)packet[4] << 8) | packet[5];
	if (asked > MDNS_QUESTIONS_MAX) {
		return 0;
	}
	for (; asked > 0u; asked--) {
		if (!skip_name(packet, length, &at) || length - at < 4u) {
			return 0;
		}
		/* The class's top bit: "answer me alone" (RFC 6762 5.4). */
		packet[at + 2u] &= 0x7fu;
		at += 4u;
	}
	return 1;
}

int ncfg_mdns_allowed(ncfg_mdns_lately_t *lately, const uint8_t *packet, size_t length, uint64_t now_ms)
{
	const size_t slots = sizeof(lately->seen) / sizeof(lately->seen[0]);
	uint64_t     hash = 1469598103934665603u; /* FNV-1a */
	size_t       at;

	for (at = 0; at < length; at++) {
		hash = (hash ^ packet[at]) * 1099511628211u;
	}
	hash |= 1u; /* never the empty slot's */
	for (at = 0; at < slots; at++) {
		if (lately->seen[at].hash == hash && now_ms - lately->seen[at].at_ms < MDNS_AGAIN_MS) {
			return 0;
		}
	}
	if (now_ms / 1000u != lately->second) {
		lately->second = now_ms / 1000u;
		lately->this_second = 0;
	}
	if (lately->this_second >= NCFG_MDNS_PER_SECOND) {
		return 0;
	}
	lately->this_second++;
	lately->seen[lately->next].hash = hash;
	lately->seen[lately->next].at_ms = now_ms;
	lately->next = (lately->next + 1u) % slots;
	return 1;
}

/* ---- the program ---------------------------------------------------------- */

typedef struct {
	char     name[IF_NAMESIZE];
	unsigned index;   /* what its sockets are bound to; 0 for none */
	int      fd[2];   /* IPv4's, IPv6's; -1 for none */
	int      said;    /* that it could not be opened has been said */
} mdns_link_t;

/* The group's address on this link, for either family. */
static socklen_t group_of(int ipv6, unsigned index, struct sockaddr_storage *out)
{
	memset(out, 0, sizeof(*out));
	if (ipv6) {
		struct sockaddr_in6 *six = (struct sockaddr_in6 *)out;

		six->sin6_family = AF_INET6;
		six->sin6_port = htons(MDNS_PORT);
		six->sin6_scope_id = index;
		(void)inet_pton(AF_INET6, "ff02::fb", &six->sin6_addr);
		return sizeof(*six);
	}
	((struct sockaddr_in *)out)->sin_family = AF_INET;
	((struct sockaddr_in *)out)->sin_port = htons(MDNS_PORT);
	((struct sockaddr_in *)out)->sin_addr.s_addr = htonl(0xe00000fbu); /* 224.0.0.251 */
	return sizeof(struct sockaddr_in);
}

static int set(int fd, int level, int option, int value)
{
	return setsockopt(fd, level, option, &value, sizeof(value)) == 0;
}

static int open_on(const char *name, unsigned index, int ipv6)
{
	struct sockaddr_storage group;
	const socklen_t         length = group_of(ipv6, index, &group);
	const int               fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	int                     ok;

	if (fd < 0) {
		return -1;
	}
	/* Beside whatever else answers mDNS on this host. What is sent is not heard back. */
	ok = set(fd, SOL_SOCKET, SO_REUSEADDR, 1) && set(fd, SOL_SOCKET, SO_REUSEPORT, 1) &&
	    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, (socklen_t)strlen(name) + 1u) == 0;
	if (ipv6) {
		struct ipv6_mreq join;

		memset(&join, 0, sizeof(join));
		join.ipv6mr_multiaddr = ((struct sockaddr_in6 *)&group)->sin6_addr;
		join.ipv6mr_interface = index;
		ok = ok && set(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1) && set(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, 0) &&
		    set(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 255) &&
		    set(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, (int)index) &&
		    setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &join, sizeof(join)) == 0;
	} else {
		struct ip_mreqn join;

		memset(&join, 0, sizeof(join));
		join.imr_multiaddr = ((struct sockaddr_in *)&group)->sin_addr;
		join.imr_ifindex = (int)index;
		ok = ok && set(fd, IPPROTO_IP, IP_MULTICAST_LOOP, 0) && set(fd, IPPROTO_IP, IP_MULTICAST_TTL, 255) &&
		    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &join, sizeof(join)) == 0 &&
		    setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &join, sizeof(join)) == 0;
	}
	if (!ok || bind(fd, (struct sockaddr *)&group, length) != 0) {
		const int why = errno;

		(void)close(fd);
		errno = why;
		return -1;
	}
	return fd;
}

/* Each link as it is now: one that went is let go, one that came is opened. */
static void look_at_links(mdns_link_t *links, size_t count)
{
	size_t at;
	int    six;

	for (at = 0; at < count; at++) {
		mdns_link_t   *link = &links[at];
		const unsigned index = if_nametoindex(link->name);

		if (index != link->index) {
			for (six = 0; six < 2; six++) {
				if (link->fd[six] >= 0) {
					(void)close(link->fd[six]);
					link->fd[six] = -1;
				}
			}
			if (link->index) {
				ncfg_log_emitf("mdns", NCFG_LOG_INFO, "%s is %s", link->name,
				    index ? "another link of the name now" : "gone; it is looked for again");
			}
			link->index = index;
			link->said = 0;
		}
		for (six = 0; index && six < 2; six++) {
			if (link->fd[six] >= 0) {
				continue;
			}
			link->fd[six] = open_on(link->name, index, six);
			if (link->fd[six] >= 0) {
				ncfg_log_emitf("mdns", NCFG_LOG_INFO, "listening on %s, IPv%d", link->name, six ? 6 : 4);
			} else if (!(link->said & (1 << six))) {
				link->said |= 1 << six;
				ncfg_log_emitf("mdns", NCFG_LOG_NOTE, "not on %s by IPv%d yet: %s", link->name, six ? 6 : 4,
				    strerror(errno));
			}
		}
	}
}

/* Whether FROM is an address of this host's: what answers mDNS here says it on every
 * link by itself. */
static int is_ours(const struct ifaddrs *ours, const struct sockaddr_storage *from)
{
	for (; ours; ours = ours->ifa_next) {
		if (!ours->ifa_addr || ours->ifa_addr->sa_family != from->ss_family) {
			continue;
		}
		if (from->ss_family == AF_INET
		        ? ((const struct sockaddr_in *)from)->sin_addr.s_addr ==
		              ((const struct sockaddr_in *)(const void *)ours->ifa_addr)->sin_addr.s_addr
		        : memcmp(&((const struct sockaddr_in6 *)from)->sin6_addr,
		              &((const struct sockaddr_in6 *)(const void *)ours->ifa_addr)->sin6_addr, 16u) == 0) {
			return 1;
		}
	}
	return 0;
}

static in_port_t port_of(const struct sockaddr_storage *from)
{
	return ntohs(from->ss_family == AF_INET ? ((const struct sockaddr_in *)from)->sin_port
	                                        : ((const struct sockaddr_in6 *)from)->sin6_port);
}

static void carry_one(mdns_link_t *links, size_t count, size_t on, int six, const struct ifaddrs *ours,
    ncfg_mdns_lately_t *lately)
{
	static uint8_t          packet[NCFG_MDNS_PACKET_MAX + 1u];
	struct sockaddr_storage from;
	socklen_t               from_length = sizeof(from);
	const ssize_t           got = recvfrom(links[on].fd[six], packet, sizeof(packet), 0,
	    (struct sockaddr *)&from, &from_length);
	size_t                  at;

	if (got < 0) {
		if (errno != EAGAIN && errno != EINTR) {
			/* The link went; the next look finds it again. */
			(void)close(links[on].fd[six]);
			links[on].fd[six] = -1;
		}
		return;
	}
	if ((size_t)got > NCFG_MDNS_PACKET_MAX || port_of(&from) != MDNS_PORT || is_ours(ours, &from) ||
	    !ncfg_mdns_carry(packet, (size_t)got) ||
	    !ncfg_mdns_allowed(lately, packet, (size_t)got, ncfg_carrier_now_ms())) {
		ncfg_log_emitf("mdns", NCFG_LOG_DEBUG, "%zd bytes heard on %s and not carried", got, links[on].name);
		return;
	}
	for (at = 0; at < count; at++) {
		struct sockaddr_storage group;
		socklen_t               length;

		if (at == on || links[at].fd[six] < 0) {
			continue;
		}
		length = group_of(six, links[at].index, &group);
		if (sendto(links[at].fd[six], packet, (size_t)got, 0, (struct sockaddr *)&group, length) < 0) {
			ncfg_log_emitf("mdns", NCFG_LOG_DEBUG, "%zd bytes from %s not sent on %s: %s", got,
			    links[on].name, links[at].name, strerror(errno));
		}
	}
}

static int carry_until_stopped(mdns_link_t *links, size_t count, int stop)
{
	static ncfg_mdns_lately_t lately;
	struct ifaddrs           *ours = NULL;
	uint64_t                  look_at = 0;

	for (;;) {
		struct pollfd   fds[1u + 2u * NCFG_CARRIER_LINKS_MAX];
		const uint64_t  now = ncfg_carrier_now_ms();
		size_t          at;

		if (now >= look_at) {
			look_at_links(links, count);
			if (ours) {
				freeifaddrs(ours);
				ours = NULL;
			}
			(void)getifaddrs(&ours);
			look_at = now + NCFG_CARRIER_LOOK_MS;
		}
		fds[0].fd = stop;
		fds[0].events = POLLIN;
		fds[0].revents = 0;
		for (at = 0; at < 2u * count; at++) {
			fds[1u + at].fd = links[at / 2u].fd[at % 2u]; /* below 0 is passed over */
			fds[1u + at].events = POLLIN;
			fds[1u + at].revents = 0;
		}
		if (poll(fds, (nfds_t)(1u + 2u * count), (int)(look_at - now)) < 0 && errno != EINTR) {
			ncfg_log_emitf("mdns", NCFG_LOG_ERROR, "ended: poll: %s", strerror(errno));
			return 1;
		}
		if (fds[0].revents) {
			return 0;
		}
		for (at = 0; at < 2u * count; at++) {
			if (fds[1u + at].revents) {
				carry_one(links, count, at / 2u, (int)(at % 2u), ours, &lately);
			}
		}
	}
}

static mdns_link_t carried[NCFG_CARRIER_LINKS_MAX];
static size_t      carried_count;

static int prepare(char names[][IF_NAMESIZE], size_t count, char *err, size_t err_size)
{
	size_t at;

	(void)err;
	(void)err_size;
	for (at = 0; at < count; at++) {
		carried[at].fd[0] = carried[at].fd[1] = -1;
		(void)snprintf(carried[at].name, sizeof(carried[at].name), "%s", names[at]);
	}
	carried_count = count;
	/* Before root is given up: a kernel before 5.7 binds to a link for root alone. */
	look_at_links(carried, count);
	return 1;
}

static int carry(int stop)
{
	return carry_until_stopped(carried, carried_count, stop);
}

int ncfg_mdns_main(int argc, char **argv)
{
	return ncfg_carrier_main(argc, argv, prepare, carry);
}
