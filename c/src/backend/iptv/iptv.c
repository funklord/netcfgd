/*
 * iptv.c -- the program that carries a provider's television to the LANs (iptv.h, project.md
 * 10.1178). Who listens is listeners.c's; this holds the sockets.
 *
 * One raw IGMP socket is the kernel's multicast router (`MRT_INIT`): all IGMP comes to it,
 * and so does a word for each stream no route is there for. Opening it is root's; the
 * kernel lets the same socket set routes ever after, so the rest runs as nobody. A
 * membership upstream is a socket of its own for each group, since one may hold only
 * twenty (igmp_max_memberships).
 */
#include "ncfg/base.h"
#include "ncfg/carrier.h"
#include "ncfg/iptv.h"
#include "ncfg/log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/mroute.h>

#define ROUTES_MAX 256u
/* A route whose stream has stopped is taken away at the second look that finds it so. */
#define SWEEP_MS   60000u
#define ALL_HOSTS  0xe0000001u
#define ROUTERS    0xe0000002u
#define V3_REPORTS 0xe0000016u

typedef struct {
	char     name[IF_NAMESIZE];
	unsigned index; /* what its interface in the kernel's router is made of; 0 for none */
	int      fd;    /* on a LAN, its memberships of the groups reports are sent to */
	int      said;
} link_t;

typedef struct {
	uint32_t group;
	int      fd;
	int      any;
	size_t   count;
	uint32_t sources[NCFG_IPTV_SOURCES_MAX];
} membership_t;

typedef struct {
	uint32_t      source;
	uint32_t      group;
	unsigned      from;
	uint32_t      to; /* a bit for each link */
	unsigned long packets;
} route_t;

/* links[0] is the uplink. A link's number here is its number to the kernel's router. */
static link_t            links[NCFG_CARRIER_LINKS_MAX];
static size_t            link_count;
static int               router = -1;
static ncfg_iptv_table_t table;
static membership_t      joined[NCFG_IPTV_GROUPS_MAX];
static size_t            joined_count;
static route_t           routes[ROUTES_MAX];
static size_t            route_count;

static const char *text_of(uint32_t address, char out[INET_ADDRSTRLEN])
{
	const struct in_addr raw = { htonl(address) };

	return inet_ntop(AF_INET, &raw, out, INET_ADDRSTRLEN);
}

/* ---- routes ---------------------------------------------------------------- */

static uint32_t wanted_by(uint32_t group, uint32_t source, unsigned from)
{
	uint32_t to = 0;
	unsigned at;

	/* From the uplink and to the LANs, and no other way. */
	for (at = 1; from == 0u && at < link_count; at++) {
		if (links[at].index && ncfg_iptv_wants(&table, at, group, source)) {
			to |= 1u << at;
		}
	}
	return to;
}

static int route_op(const route_t *route, int option)
{
	struct mfcctl entry;
	size_t        at;

	memset(&entry, 0, sizeof(entry));
	entry.mfcc_origin.s_addr = htonl(route->source);
	entry.mfcc_mcastgrp.s_addr = htonl(route->group);
	entry.mfcc_parent = (vifi_t)route->from;
	for (at = 0; at < link_count; at++) {
		entry.mfcc_ttls[at] = (route->to >> at) & 1u;
	}
	return setsockopt(router, IPPROTO_IP, option, &entry, sizeof(entry)) == 0;
}

static void say_route(const route_t *route, const char *what)
{
	char group[INET_ADDRSTRLEN];
	char source[INET_ADDRSTRLEN];

	ncfg_log_emitf("iptv", NCFG_LOG_DEBUG, "%s from %s on %s: %s, networks 0x%x", text_of(route->group, group),
	    text_of(route->source, source), links[route->from].name, what, route->to);
}

/* A stream has come that no route is there for. One nobody wants gets a route to
 * nowhere, or the kernel would ask again for each of its packets. */
static void stream_came(uint32_t source, uint32_t group, unsigned from)
{
	route_t *route = NULL;
	size_t   at;

	if (from >= link_count) {
		return;
	}
	for (at = 0; at < route_count; at++) {
		if (routes[at].source == source && routes[at].group == group) {
			route = &routes[at];
		}
	}
	if (!route) {
		if (route_count == ROUTES_MAX) {
			ncfg_log_emitf("iptv", NCFG_LOG_DEBUG, "more than %u streams at once: one is not carried", ROUTES_MAX);
			return;
		}
		route = &routes[route_count++];
	}
	memset(route, 0, sizeof(*route));
	route->source = source;
	route->group = group;
	route->from = from;
	route->to = wanted_by(group, source, from);
	if (!route_op(route, MRT_ADD_MFC)) {
		ncfg_log_emitf("iptv", NCFG_LOG_WARNING, "a stream is not carried: the kernel took no route for it: %s",
		    strerror(errno));
		*route = routes[--route_count];
		return;
	}
	say_route(route, "carried");
}

static void forget_routes(void)
{
	while (route_count > 0u) {
		(void)route_op(&routes[--route_count], MRT_DEL_MFC);
	}
}

static void sweep_routes(void)
{
	size_t at = 0;

	while (at < route_count) {
		struct sioc_sg_req asked;

		memset(&asked, 0, sizeof(asked));
		asked.src.s_addr = htonl(routes[at].source);
		asked.grp.s_addr = htonl(routes[at].group);
		if (ioctl(router, SIOCGETSGCNT, &asked) == 0 && asked.pktcnt != routes[at].packets) {
			routes[at++].packets = asked.pktcnt;
			continue;
		}
		say_route(&routes[at], "its stream has ended");
		(void)route_op(&routes[at], MRT_DEL_MFC);
		routes[at] = routes[--route_count];
	}
}

/* ---- memberships upstream --------------------------------------------------- */

/* The sources wanted, or all of them, on a socket that is a member already. */
static int narrow(const membership_t *one)
{
	union {
		struct group_filter filter;
		char                room[GROUP_FILTER_SIZE(NCFG_IPTV_SOURCES_MAX)];
	} ask;
	struct sockaddr_in address;
	size_t             at;

	memset(&ask, 0, sizeof(ask));
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(one->group);
	ask.filter.gf_interface = links[0].index;
	memcpy(&ask.filter.gf_group, &address, sizeof(address));
	ask.filter.gf_fmode = one->any ? MCAST_EXCLUDE : MCAST_INCLUDE;
	ask.filter.gf_numsrc = (uint32_t)one->count;
	for (at = 0; at < one->count; at++) {
		address.sin_addr.s_addr = htonl(one->sources[at]);
		memcpy(&ask.filter.gf_slist[at], &address, sizeof(address));
	}
	return setsockopt(one->fd, IPPROTO_IP, MCAST_MSFILTER, &ask.filter,
	    (socklen_t)GROUP_FILTER_SIZE(one->count)) == 0;
}

static int join(membership_t *one)
{
	struct sockaddr_in address;
	int                ok;

	one->fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (one->fd < 0) {
		return 0;
	}
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(one->group);
	if (one->any) {
		struct group_req all;

		memset(&all, 0, sizeof(all));
		all.gr_interface = links[0].index;
		memcpy(&all.gr_group, &address, sizeof(address));
		ok = setsockopt(one->fd, IPPROTO_IP, MCAST_JOIN_GROUP, &all, sizeof(all)) == 0;
	} else {
		struct group_source_req from;

		memset(&from, 0, sizeof(from));
		from.gsr_interface = links[0].index;
		memcpy(&from.gsr_group, &address, sizeof(address));
		address.sin_addr.s_addr = htonl(one->sources[0]);
		memcpy(&from.gsr_source, &address, sizeof(address));
		ok = setsockopt(one->fd, IPPROTO_IP, MCAST_JOIN_SOURCE_GROUP, &from, sizeof(from)) == 0 &&
		    (one->count == 1u || narrow(one));
	}
	if (!ok) {
		const int why = errno;

		(void)close(one->fd);
		one->fd = -1;
		errno = why;
	}
	return ok;
}

/* The uplink's memberships and the routes, as those listening now want them. */
static void follow(void)
{
	uint32_t groups[NCFG_IPTV_GROUPS_MAX];
	size_t   count = ncfg_iptv_groups(&table, groups, NCFG_IPTV_GROUPS_MAX);
	char     text[INET_ADDRSTRLEN];
	size_t   at = 0;
	size_t   one;

	if (links[0].index == 0u) {
		count = 0;
	}
	while (at < joined_count) {
		for (one = 0; one < count && groups[one] != joined[at].group; one++) {
		}
		if (one < count) {
			at++;
			continue;
		}
		ncfg_log_emitf("iptv", NCFG_LOG_INFO, "%s is left on %s: nobody listens to it any more",
		    text_of(joined[at].group, text), links[0].name);
		if (joined[at].fd >= 0) {
			(void)close(joined[at].fd);
		}
		joined[at] = joined[--joined_count];
	}
	for (one = 0; one < count; one++) {
		membership_t wants;

		memset(&wants, 0, sizeof(wants));
		wants.group = groups[one];
		wants.any = ncfg_iptv_asked(&table, groups[one], wants.sources, &wants.count);
		for (at = 0; at < joined_count && joined[at].group != groups[one]; at++) {
		}
		if (at == joined_count) {
			joined[joined_count++].fd = -1;
		} else if (joined[at].fd >= 0 && joined[at].any == wants.any && joined[at].count == wants.count &&
		    memcmp(joined[at].sources, wants.sources, sizeof(wants.sources)) == 0) {
			continue;
		}
		wants.fd = joined[at].fd;
		if (wants.fd >= 0 ? !narrow(&wants) : !join(&wants)) {
			ncfg_log_emitf("iptv", NCFG_LOG_WARNING, "%s cannot be asked for on %s: %s",
			    text_of(wants.group, text), links[0].name, strerror(errno));
		} else if (joined[at].fd < 0) {
			ncfg_log_emitf("iptv", NCFG_LOG_INFO, "%s is asked for on %s, of %s", text_of(wants.group, text),
			    links[0].name, wants.any ? "any source" : "the sources its listeners name");
		}
		joined[at] = wants;
	}
	for (at = 0; at < route_count; at++) {
		const uint32_t to = wanted_by(routes[at].group, routes[at].source, routes[at].from);

		if (to != routes[at].to) {
			routes[at].to = to;
			(void)route_op(&routes[at], MRT_ADD_MFC);
			say_route(&routes[at], "changed");
		}
	}
}

/* ---- the LANs ---------------------------------------------------------------- */

static void ask_who_listens(const link_t *link, uint32_t group)
{
	uint8_t            question[12];
	struct sockaddr_in to;
	struct ip_mreqn    out;
	struct iovec       part = { question, sizeof(question) };
	struct msghdr      message;
	union {
		struct cmsghdr head;
		char           room[CMSG_SPACE(sizeof(struct in_pktinfo))];
	} control;
	struct in_pktinfo  on;

	ncfg_iptv_question(group, question);
	memset(&to, 0, sizeof(to));
	to.sin_family = AF_INET;
	to.sin_addr.s_addr = htonl(group ? group : ALL_HOSTS);
	memset(&out, 0, sizeof(out));
	out.imr_ifindex = (int)link->index;
	(void)setsockopt(router, IPPROTO_IP, IP_MULTICAST_IF, &out, sizeof(out));
	memset(&control, 0, sizeof(control));
	memset(&message, 0, sizeof(message));
	message.msg_name = &to;
	message.msg_namelen = sizeof(to);
	message.msg_iov = &part;
	message.msg_iovlen = 1;
	message.msg_control = &control;
	message.msg_controllen = sizeof(control);
	control.head.cmsg_level = IPPROTO_IP;
	control.head.cmsg_type = IP_PKTINFO;
	control.head.cmsg_len = CMSG_LEN(sizeof(on));
	memset(&on, 0, sizeof(on));
	on.ipi_ifindex = (int)link->index;
	memcpy(CMSG_DATA(&control.head), &on, sizeof(on));
	if (sendmsg(router, &message, 0) < 0) {
		ncfg_log_emitf("iptv", NCFG_LOG_DEBUG, "who listens on %s was not asked: %s", link->name, strerror(errno));
	}
}

static int hear_reports(link_t *link)
{
	static const uint32_t groups[] = { V3_REPORTS, ROUTERS };
	struct ip_mreqn       one;
	size_t                at;

	link->fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	for (at = 0; link->fd >= 0 && at < sizeof(groups) / sizeof(groups[0]); at++) {
		memset(&one, 0, sizeof(one));
		one.imr_multiaddr.s_addr = htonl(groups[at]);
		one.imr_ifindex = (int)link->index;
		if (setsockopt(link->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &one, sizeof(one)) != 0) {
			const int why = errno;

			(void)close(link->fd);
			link->fd = -1;
			errno = why;
		}
	}
	return link->fd >= 0;
}

static int vif_op(unsigned at, int option)
{
	struct vifctl vif;

	memset(&vif, 0, sizeof(vif));
	vif.vifc_vifi = (vifi_t)at;
	vif.vifc_flags = VIFF_USE_IFINDEX;
	vif.vifc_threshold = 1;
	vif.vifc_lcl_ifindex = (int)links[at].index;
	return setsockopt(router, IPPROTO_IP, option, &vif, sizeof(vif)) == 0;
}

/* One that went is let go, and one that came is taken into the kernel's router. */
static void look_at_links(void)
{
	unsigned at;
	size_t   one;

	for (at = 0; at < link_count; at++) {
		link_t        *link = &links[at];
		const unsigned index = if_nametoindex(link->name);

		if (index == link->index) {
			continue;
		}
		if (link->index) {
			ncfg_log_emitf("iptv", NCFG_LOG_INFO, "%s is %s", link->name,
			    index ? "another link of the name now" : "gone; it is looked for again");
			(void)vif_op(at, MRT_DEL_VIF); /* the kernel's own doing where the link went */
			forget_routes();
			ncfg_iptv_forget_link(&table, at);
			if (link->fd >= 0) {
				(void)close(link->fd);
				link->fd = -1;
			}
			for (one = 0; at == 0u && one < joined_count; one++) {
				(void)close(joined[one].fd);
			}
			joined_count = at == 0u ? 0u : joined_count;
			link->index = 0;
			link->said = 0;
		}
		if (!index) {
			continue;
		}
		link->index = index;
		if (!vif_op(at, MRT_ADD_VIF) || (at > 0u && !hear_reports(link))) {
			if (!link->said) {
				ncfg_log_emitf("iptv", NCFG_LOG_NOTE, "not on %s yet: %s", link->name, strerror(errno));
				link->said = 1;
			}
			(void)vif_op(at, MRT_DEL_VIF);
			link->index = 0;
			continue;
		}
		ncfg_log_emitf("iptv", NCFG_LOG_INFO, at ? "asking who listens on %s" : "television comes by %s",
		    link->name);
		if (at) {
			ask_who_listens(link, 0);
		}
	}
	follow();
}

static void read_one(void)
{
	static uint8_t     packet[65536];
	struct iovec       part = { packet, sizeof(packet) };
	struct msghdr      message;
	union {
		struct cmsghdr head;
		char           room[CMSG_SPACE(sizeof(struct in_pktinfo))];
	} control;
	struct cmsghdr    *one;
	struct iphdr       head;
	struct in_pktinfo  on;
	size_t             start;
	unsigned           at;
	ssize_t            got;

	memset(&message, 0, sizeof(message));
	message.msg_iov = &part;
	message.msg_iovlen = 1;
	message.msg_control = &control;
	message.msg_controllen = sizeof(control);
	got = recvmsg(router, &message, 0);
	if (got < (ssize_t)sizeof(head)) {
		return;
	}
	memcpy(&head, packet, sizeof(head));
	if (head.protocol == 0) {
		struct igmpmsg word;

		/* The kernel's own word, in the shape of a packet with no protocol. */
		memcpy(&word, packet, sizeof(word));
		if (word.im_msgtype == IGMPMSG_NOCACHE) {
			stream_came(ntohl(word.im_src.s_addr), ntohl(word.im_dst.s_addr), word.im_vif);
		}
		return;
	}
	start = (size_t)head.ihl * 4u;
	memset(&on, 0, sizeof(on));
	for (one = CMSG_FIRSTHDR(&message); one; one = CMSG_NXTHDR(&message, one)) {
		if (one->cmsg_level == IPPROTO_IP && one->cmsg_type == IP_PKTINFO) {
			memcpy(&on, CMSG_DATA(one), sizeof(on));
		}
	}
	/* What the uplink's side asks is this host's own kernel's to answer. */
	for (at = 1; at < link_count && (!links[at].index || links[at].index != (unsigned)on.ipi_ifindex); at++) {
	}
	if (at >= link_count || head.protocol != IPPROTO_IGMP || start < sizeof(head) || start > (size_t)got) {
		return;
	}
	if (ncfg_iptv_hear(&table, at, ntohl(head.saddr), packet + start, (size_t)got - start,
	        ncfg_carrier_now_ms())) {
		if (table.ask) {
			ask_who_listens(&links[at], table.ask);
		}
		follow();
	}
}

/* ---- the program ---------------------------------------------------------- */

/* Where television has a link of its own, the way back to a stream's sender is the
 * internet's, and the strict check of where a packet came from drops each of its packets
 * (RFC 3704 2.4). The loose one is content with a route by any link. */
static void loosen(const char *name)
{
	static const char *const places[] = { "all", NULL };
	char                     path[96];
	size_t                   at;
	int                      strict = 0;
	FILE                    *file;

	for (at = 0; at < 2u; at++) {
		(void)snprintf(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/rp_filter", places[at] ? places[at] : name);
		file = fopen(path, "re");
		if (file) {
			const int is = fgetc(file);

			/* The larger of the two holds, so 2 for the link is enough. */
			strict = is == '1' || (strict && is == '0');
			(void)fclose(file);
		}
	}
	file = strict ? fopen(path, "we") : NULL;
	if (file) {
		const int written = fputs("2\n", file) >= 0;

		ncfg_log_emitf("iptv", NCFG_LOG_NOTE, fclose(file) == 0 && written
		        ? "%s takes packets from senders that are answered by another link now (rp_filter 2, "
		          "from 1): a television stream's is one"
		        : "%s drops a stream whose sender is answered by another link (rp_filter), and could not be "
		          "told otherwise", name);
	}
}

static int prepare(char names[][IF_NAMESIZE], size_t count, char *err, size_t err_size)
{
	const int on = 1;
	const int off = 0;
	size_t    at;

	link_count = count;
	for (at = 0; at < count; at++) {
		links[at].fd = -1;
		(void)snprintf(links[at].name, sizeof(links[at].name), "%s", names[at]);
	}
	router = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_IGMP);
	if (router < 0) {
		ncfg_error_set(err, err_size, "no socket for IGMP: %s", strerror(errno));
		return 0;
	}
	if (setsockopt(router, IPPROTO_IP, MRT_INIT, &on, sizeof(on)) != 0) {
		ncfg_error_set(err, err_size, errno == EADDRINUSE
		        ? "another program routes multicast on this machine already, igmpproxy or pimd perhaps, and "
		          "the kernel has room for one"
		        : errno == ENOPROTOOPT ? "this kernel routes no multicast (CONFIG_IP_MROUTE)"
		                               : "the kernel's multicast router cannot be taken: %s", strerror(errno));
		return 0;
	}
	if (setsockopt(router, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) != 0 ||
	    setsockopt(router, IPPROTO_IP, IP_MULTICAST_LOOP, &off, sizeof(off)) != 0 ||
	    setsockopt(router, IPPROTO_IP, IP_OPTIONS, "\x94\x04\0\0", 4) != 0) {
		ncfg_error_set(err, err_size, "the socket for IGMP cannot be set up: %s", strerror(errno));
		return 0;
	}
	loosen(names[0]);
	look_at_links();
	return 1;
}

static int carry(int stop)
{
	uint64_t look_at = ncfg_carrier_now_ms() + NCFG_CARRIER_LOOK_MS;
	uint64_t ask_at = 0; /* at once, after the first look's own: a start asks twice */
	uint64_t sweep_at = look_at + SWEEP_MS;

	for (;;) {
		struct pollfd  fds[2] = { { stop, POLLIN, 0 }, { router, POLLIN, 0 } };
		const uint64_t now = ncfg_carrier_now_ms();
		uint64_t       next;
		size_t         at;

		if (now >= look_at) {
			look_at_links();
			look_at = now + NCFG_CARRIER_LOOK_MS;
		}
		if (now >= ask_at) {
			for (at = 1; at < link_count; at++) {
				if (links[at].index) {
					ask_who_listens(&links[at], 0);
				}
			}
			ask_at = now + NCFG_IPTV_ASK_MS;
		}
		if (now >= sweep_at) {
			sweep_routes();
			sweep_at = now + SWEEP_MS;
		}
		if (ncfg_iptv_forget(&table, now)) {
			follow();
		}
		next = look_at < ask_at ? look_at : ask_at;
		for (at = 0; at < table.count; at++) {
			next = table.listeners[at].until_ms < next ? table.listeners[at].until_ms : next;
		}
		if (poll(fds, 2, next > now ? (int)(next - now) : 0) < 0 && errno != EINTR) {
			ncfg_log_emitf("iptv", NCFG_LOG_ERROR, "ended: poll: %s", strerror(errno));
			return 1;
		}
		if (fds[0].revents) {
			return 0;
		}
		if (fds[1].revents) {
			read_one();
		}
	}
}

int ncfg_iptv_main(int argc, char **argv)
{
	return ncfg_carrier_main(argc, argv, prepare, carry);
}
