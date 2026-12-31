/*
 * ipv6_relay.c -- the program that lets the LANs share the uplink's /64 (ipv6_relay.h,
 * project.md 10.1179). What a message says is messages.c's; this holds the sockets.
 *
 * One packet socket hears neighbour discovery on every link, whoever it is to, and sends:
 * the kernel's own answers are for the addresses it has, and a raw ICMPv6 socket hears only
 * what those listen to. It sees a packet before the firewall does, so none has to let it in.
 * The kernel's word that it found nobody at an address is heard too, and asked on the other
 * links: that is how a packet of the router's own finds a host behind it.
 */
#include "ncfg/base.h"
#include "ncfg/carrier.h"
#include "ncfg/ipv6_relay.h"
#include "ncfg/log.h"
#include "ncfg/netlink.h"
#include "ncfg/ops.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#define OWN_MAX         128u
#define QUESTIONS_MAX   64u
/* Of those, the most asked from the uplink: from there every address of a /64 can be asked
 * for in turn, and each is a multicast to every LAN. */
#define FROM_UPLINK_MAX 16u
#define QUESTION_MS     1500u
/* The LANs are told what the router says this often, though it said nothing new. */
#define SAY_MS          200000u
#define SAY_APART_MS    3000u
/* A host not heard of so long is asked for, again after so long, and forgotten at the last. */
#define SILENT_MS       120000u
#define ASK_AGAIN_MS    30000u
#define MISSES_MAX      10u
/* Before the kernel's own route to the /64 by the uplink, which has 256. */
#define WHOLE_METRIC    128

typedef struct {
	char     name[IF_NAMESIZE];
	unsigned index;     /* 0 where it is not there, or not up */
	int      neighbours; /* whether hosts there are asked for: a modem's link has none */
	uint8_t  mac[6];
	uint8_t  local[16];
	int      has_local;
	uint64_t said_ms;
} link_t;

typedef struct {
	uint8_t  target[16];
	uint8_t  asker[16];
	uint8_t  asker_mac[6];
	unsigned from;
	int      answer;    /* 0 where the kernel asked, and needs a route and no message */
	uint64_t until_ms;
} question_t;

typedef struct {
	uint8_t  address[16];
	unsigned index;
	int      whole; /* a /64 on the uplink */
} own_t;

/* What the root half is told: a route to ADDRESS/LENGTH by the link of that number. */
typedef struct {
	uint8_t add;
	uint8_t link;
	uint8_t length;
	uint8_t address[16];
} route_word_t;

/* links[0] is the uplink. */
static link_t              links[NCFG_CARRIER_LINKS_MAX];
static size_t              link_count;
static int                 wire = -1;
static int                 keeper = -1;
static ncfg_netlink_t      failures;
static ncfg_relay_router_t router;
static ncfg_relay_hosts_t  hosts;
static question_t          questions[QUESTIONS_MAX];
static size_t              question_count;
static own_t               own[OWN_MAX];
static size_t              own_count;
static uint8_t             whole[16]; /* the /64 that is the first LAN's altogether */
static int                 whole_set;

static const uint8_t nobody[16];

static const char *text_of(const uint8_t address[16], char out[INET6_ADDRSTRLEN])
{
	return inet_ntop(AF_INET6, address, out, INET6_ADDRSTRLEN);
}

/* ---- the root half: routes, and nothing else --------------------------------- */

static int set_route(ncfg_netlink_t *netlink, const route_word_t *word, char *err, size_t err_size)
{
	ncfg_ops_route_t     route;
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	const uint32_t       seq = ncfg_netlink_take_seq(netlink);
	int                  ok;

	memset(&route, 0, sizeof(route));
	memset(&reply, 0, sizeof(reply));
	route.index = if_nametoindex(links[word->link].name);
	route.destination.family = AF_INET6;
	memcpy(route.destination.bytes, word->address, 16);
	route.dst_len = word->length;
	route.metric.has = word->length == 64u;
	route.metric.value = WHOLE_METRIC;
	route.proto.has = 1;
	route.proto.value = NCFG_RELAY_ROUTE_PROTO;
	ncfg_buf_init(&message, 0);
	ok = (word->add ? ncfg_ops_add_route(&message, seq, &route, err, err_size)
	                : ncfg_ops_del_route(&message, seq, &route, err, err_size)) &&
	    ncfg_netlink_send_batch(netlink, message.data, message.length, seq, &reply, err, err_size);
	ncfg_buf_free(&message);
	ncfg_netlink_reply_free(&reply);
	return ok;
}

static void keep_routes(int from)
{
	static route_word_t kept[NCFG_RELAY_HOSTS_MAX + 1u];
	size_t              count = 0;
	ncfg_netlink_t      netlink;
	char                err[NCFG_ERROR_MAX] = "";
	char                text[INET6_ADDRSTRLEN];
	route_word_t        word;
	size_t              at;

	ncfg_netlink_init(&netlink);
	if (!ncfg_netlink_open(&netlink, err, sizeof(err))) {
		ncfg_log_emitf("ipv6_relay", NCFG_LOG_ERROR, "no host behind this router gets a route: %s", err);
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
		if (word.link == 0u || word.link >= link_count || (word.length != 128u && word.length != 64u) ||
		    word.address[0] == 0u || word.address[0] >= 0xfeu) {
			ncfg_log_emitf("ipv6_relay", NCFG_LOG_WARNING, "a route that is no LAN host's was asked for, and "
			    "not set");
			continue;
		}
		for (at = 0; at < count && (kept[at].length != word.length || kept[at].link != word.link ||
		         memcmp(kept[at].address, word.address, 16) != 0); at++) {
		}
		if (word.add ? at < count || count == sizeof(kept) / sizeof(kept[0]) : at == count) {
			continue;
		}
		if (word.add) {
			kept[count++] = word;
		} else {
			kept[at] = kept[--count];
		}
		if (!set_route(&netlink, &word, err, sizeof(err)) && word.add) {
			ncfg_log_emitf("ipv6_relay", NCFG_LOG_WARNING, "%s on %s gets no packets from elsewhere: %s",
			    text_of(word.address, text), links[word.link].name, err);
		}
	}
	for (at = 0; at < count; at++) {
		kept[at].add = 0;
		(void)set_route(&netlink, &kept[at], err, sizeof(err));
	}
	ncfg_log_emitf("ipv6_relay", NCFG_LOG_DEBUG, "%zu route(s) to hosts on the LANs taken away", count);
	ncfg_netlink_close(&netlink);
}

static int start_keeper(char *err, size_t err_size)
{
	int   pair[2];
	pid_t child;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
		ncfg_error_set(err, err_size, "no socket to the half that sets routes: %s", strerror(errno));
		return 0;
	}
	child = fork();
	if (child == 0) {
		/* It ends when the other end is closed, and not by a signal meant for both. */
		(void)signal(SIGTERM, SIG_IGN);
		(void)signal(SIGINT, SIG_IGN);
		(void)close(pair[0]);
		(void)close(wire);
		keep_routes(pair[1]);
		_exit(0);
	}
	(void)close(pair[1]);
	if (child < 0) {
		ncfg_error_set(err, err_size, "the half that sets routes was not started: %s", strerror(errno));
		(void)close(pair[0]);
		return 0;
	}
	keeper = pair[0];
	return 1;
}

static void ask_route(int add, unsigned link, unsigned length, const uint8_t address[16])
{
	route_word_t word;

	memset(&word, 0, sizeof(word));
	word.add = (uint8_t)add;
	word.link = (uint8_t)link;
	word.length = (uint8_t)length;
	memcpy(word.address, address, 16);
	if (write(keeper, &word, sizeof(word)) != (ssize_t)sizeof(word)) {
		ncfg_log_emitf("ipv6_relay", NCFG_LOG_WARNING, "a route was not asked for: %s", strerror(errno));
	}
}

/* ---- sending ------------------------------------------------------------------ */

static void send_on(const link_t *link, const uint8_t *packet, size_t length, const uint8_t *mac)
{
	struct sockaddr_ll to;

	memset(&to, 0, sizeof(to));
	to.sll_family = AF_PACKET;
	to.sll_protocol = htons(ETH_P_IPV6);
	to.sll_ifindex = (int)link->index;
	to.sll_halen = 6;
	if (mac) {
		memcpy(to.sll_addr, mac, 6);
	} else {
		/* A multicast address's own on Ethernet (RFC 2464 7). */
		to.sll_addr[0] = to.sll_addr[1] = 0x33;
		memcpy(to.sll_addr + 2, packet + 24 + 12, 4);
	}
	if (sendto(wire, packet, length, 0, (const struct sockaddr *)&to, sizeof(to)) < 0) {
		ncfg_log_emitf("ipv6_relay", NCFG_LOG_DEBUG, "a message was not sent on %s: %s", link->name,
		    strerror(errno));
	}
}

static void ask_on(const link_t *link, const uint8_t target[16])
{
	uint8_t packet[NCFG_RELAY_PACKET_MAX];

	if (link->index && link->has_local && link->neighbours) {
		send_on(link, packet, ncfg_nd_build_solicit(link->local, link->mac, target, packet), NULL);
	}
}

static void answer_on(const link_t *link, const uint8_t target[16], const uint8_t asker[16],
    const uint8_t mac[6])
{
	uint8_t packet[NCFG_RELAY_PACKET_MAX];

	if (link->index && link->has_local) {
		send_on(link, packet, ncfg_nd_build_advert(link->local, link->mac, asker, target, packet),
		    memcmp(asker, nobody, 16) == 0 ? NULL : mac);
	}
}

static void ask_router(void)
{
	uint8_t packet[NCFG_RELAY_PACKET_MAX];

	if (links[0].index && links[0].has_local) {
		send_on(&links[0], packet, ncfg_nd_build_router_solicit(links[0].local, packet), NULL);
	}
}

/* What the uplink's router said, on one LAN: to one host, or to all with MAC NULL. */
static void say_router(link_t *link, const uint8_t *to, const uint8_t *mac, int withdrawn)
{
	const uint64_t now = ncfg_carrier_now_ms();
	uint8_t        packet[NCFG_RELAY_PACKET_MAX];

	if (!link->index || !link->has_local || !router.heard) {
		return;
	}
	send_on(link, packet, ncfg_relay_build_router(&router, link->local, link->mac, mac ? to : NULL, withdrawn,
	    now, packet), mac);
	if (!mac) {
		link->said_ms = now;
	}
}

static void say_everywhere(int withdrawn)
{
	size_t at;

	for (at = 1; at < link_count; at++) {
		say_router(&links[at], NULL, NULL, withdrawn);
	}
}

/* ---- who has an address --------------------------------------------------------- */

static int is_own(const uint8_t address[16])
{
	size_t at;

	for (at = 0; at < own_count; at++) {
		if (memcmp(own[at].address, address, 16) == 0) {
			return 1;
		}
	}
	return 0;
}

/* The route a host found needs, and no other: by the LAN it is on, or none on the uplink. */
static void follow_host(ncfg_relay_host_t *host)
{
	char text[INET6_ADDRSTRLEN];

	if (host->routed == host->link) {
		return;
	}
	if (host->routed) {
		ask_route(0, host->routed, 128, host->address);
	}
	if (host->link) {
		ask_route(1, host->link, 128, host->address);
	}
	ncfg_log_emitf("ipv6_relay", NCFG_LOG_DEBUG, "%s is on %s", text_of(host->address, text),
	    links[host->link].name);
	host->routed = host->link;
}

static void forget_host(ncfg_relay_host_t *host)
{
	if (host->routed) {
		ask_route(0, host->routed, 128, host->address);
	}
	ncfg_relay_forget(&hosts, host);
}

static void found(const uint8_t address[16], unsigned link, int sure, uint64_t now)
{
	static int         said_full;
	ncfg_relay_host_t *host;
	char               text[INET6_ADDRSTRLEN];

	if (!ncfg_relay_shared(&router, address) || is_own(address)) {
		return;
	}
	host = ncfg_relay_seen(&hosts, address, link, sure, now);
	if (host) {
		follow_host(host);
	} else if (hosts.count == NCFG_RELAY_HOSTS_MAX && !said_full) {
		ncfg_log_emitf("ipv6_relay", NCFG_LOG_WARNING, "more than %u addresses in use at once: those after "
		    "them get no packets from elsewhere", NCFG_RELAY_HOSTS_MAX);
		said_full = 1;
	} else {
		ncfg_log_emitf("ipv6_relay", NCFG_LOG_NOTE, "%s is said to be on %s, and was on another link a "
		    "moment ago: not believed yet", text_of(address, text), links[link].name);
	}
}

/* Asked on FROM, and nobody there has it: whether somebody has on the other links. */
static void ask_others(const uint8_t target[16], unsigned from, const uint8_t *asker, const uint8_t *mac,
    int answer, uint64_t now)
{
	question_t *question = NULL;
	size_t      from_uplink = 0;
	size_t      at;

	for (at = 0; at < question_count; at++) {
		if (questions[at].from == from && questions[at].answer == answer &&
		    memcmp(questions[at].target, target, 16) == 0 && memcmp(questions[at].asker, asker, 16) == 0) {
			question = &questions[at];
		}
		from_uplink += questions[at].from == 0u;
	}
	if (!question) {
		if (question_count == QUESTIONS_MAX || (from == 0u && from_uplink >= FROM_UPLINK_MAX)) {
			ncfg_log_emitf("ipv6_relay", NCFG_LOG_DEBUG, "too many addresses asked for at once on %s: one is "
			    "not looked for", links[from].name);
			return;
		}
		question = &questions[question_count++];
	}
	memset(question, 0, sizeof(*question));
	memcpy(question->target, target, 16);
	memcpy(question->asker, asker, 16);
	memcpy(question->asker_mac, mac, 6);
	question->from = from;
	question->answer = answer;
	question->until_ms = now + QUESTION_MS;
	for (at = 0; at < link_count; at++) {
		if (at != from) {
			ask_on(&links[at], target);
		}
	}
}

static void answer_questions(const uint8_t target[16], unsigned link)
{
	size_t at = 0;

	while (at < question_count) {
		const question_t asked = questions[at];

		if (asked.from == link || memcmp(asked.target, target, 16) != 0) {
			at++;
			continue;
		}
		questions[at] = questions[--question_count];
		if (asked.answer) {
			answer_on(&links[asked.from], target, asked.asker, asked.asker_mac);
		}
	}
}

static void drop_questions(uint64_t now)
{
	size_t at = 0;

	while (at < question_count) {
		const question_t asked = questions[at];

		if (asked.until_ms > now) {
			at++;
			continue;
		}
		questions[at] = questions[--question_count];
		/* A host about to take the address, and nobody has it: it is the host's now. */
		if (asked.from && asked.answer && memcmp(asked.asker, nobody, 16) == 0) {
			found(asked.target, asked.from, 1, now);
		}
	}
}

static void asked(unsigned link, const ncfg_nd_message_t *message, const uint8_t mac[6], uint64_t now)
{
	const int          taking = memcmp(message->source, nobody, 16) == 0;
	ncfg_relay_host_t *host;

	if (!taking) {
		found(message->source, link, 0, now);
	}
	if (!ncfg_relay_shared(&router, message->target)) {
		return;
	}
	if (is_own(message->target)) {
		size_t at;

		/* The kernel answers for an address on the link that has it, and on no other. */
		for (at = 0; at < own_count; at++) {
			if (own[at].index == links[link].index && memcmp(own[at].address, message->target, 16) == 0) {
				return;
			}
		}
		answer_on(&links[link], message->target, message->source, mac);
		return;
	}
	host = ncfg_relay_find(&hosts, message->target);
	if (host && host->link == link && !taking) {
		return; /* its neighbour, who answers */
	}
	if (host && host->link != link && now - host->seen_ms < NCFG_RELAY_FRESH_MS) {
		answer_on(&links[link], message->target, message->source, mac);
		return;
	}
	ask_others(message->target, link, message->source, mac, 1, now);
}

static void read_wire(void)
{
	uint8_t            packet[2048];
	struct sockaddr_ll from;
	socklen_t          from_size = sizeof(from);
	ncfg_nd_message_t  message;
	const uint64_t     now = ncfg_carrier_now_ms();
	unsigned           at;
	const ssize_t      got = recvfrom(wire, packet, sizeof(packet), MSG_TRUNC, (struct sockaddr *)&from, &from_size);

	if (got <= 0 || got > (ssize_t)sizeof(packet) || from.sll_pkttype == PACKET_OUTGOING ||
	    from.sll_pkttype == PACKET_OTHERHOST) {
		return;
	}
	for (at = 0; at < link_count && (!links[at].index || links[at].index != (unsigned)from.sll_ifindex); at++) {
	}
	if (at == link_count || !ncfg_nd_read(packet, (size_t)got, &message)) {
		return;
	}
	switch (message.type) {
	case NCFG_ND_ROUTER_ADVERT:
		if (at == 0u) {
			if (router.heard != 1) {
				char text[INET6_ADDRSTRLEN];

				ncfg_log_emitf("ipv6_relay", NCFG_LOG_INFO, "%s is the router on %s; the LANs are told what it says",
				    text_of(message.source, text), links[0].name);
			}
			(void)ncfg_relay_hear_router(&router, &message, now);
			say_everywhere(0);
			ncfg_relay_expire(&router, now);
		}
		break;
	case NCFG_ND_ROUTER_SOLICIT:
		if (at == 0u) {
			break;
		}
		if (!router.heard) {
			ask_router(); /* and its answer goes to everybody */
		} else if (message.has_hardware && memcmp(message.source, nobody, 16) != 0) {
			say_router(&links[at], message.source, message.hardware, 0);
		} else if (now - links[at].said_ms >= SAY_APART_MS) {
			say_router(&links[at], NULL, NULL, 0);
		}
		break;
	case NCFG_ND_SOLICIT:
		asked(at, &message, message.has_hardware ? message.hardware : from.sll_addr, now);
		break;
	case NCFG_ND_ADVERT:
		found(message.target, at, 0, now);
		answer_questions(message.target, at);
		break;
	default:
		break;
	}
}

/* The kernel asked for an address on a link and nobody answered. */
static void read_failures(void)
{
	_Alignas(struct nlmsghdr) uint8_t bytes[16384];
	size_t                            length = 0;
	int                               gap = 0;
	struct nlmsghdr                  *one;
	size_t                            left;

	if (!ncfg_netlink_next_event(&failures, bytes, sizeof(bytes), &length, &gap, NULL, 0)) {
		return;
	}
	left = length;
	for (one = (struct nlmsghdr *)(void *)bytes; NLMSG_OK(one, left); one = NLMSG_NEXT(one, left)) {
		struct ndmsg   head;
		struct rtattr *attribute;
		size_t         room;
		unsigned       at;

		if (one->nlmsg_type != RTM_NEWNEIGH || one->nlmsg_len < NLMSG_LENGTH(sizeof(head))) {
			continue;
		}
		memcpy(&head, NLMSG_DATA(one), sizeof(head));
		for (at = 0; at < link_count && (!links[at].index || links[at].index != (unsigned)head.ndm_ifindex); at++) {
		}
		if (head.ndm_family != AF_INET6 || !(head.ndm_state & NUD_FAILED) || at == link_count) {
			continue;
		}
		room = one->nlmsg_len - NLMSG_LENGTH(sizeof(head));
		for (attribute = (struct rtattr *)(void *)((uint8_t *)NLMSG_DATA(one) + NLMSG_ALIGN(sizeof(head)));
		     RTA_OK(attribute, room); attribute = RTA_NEXT(attribute, room)) {
			if (attribute->rta_type == NDA_DST && RTA_PAYLOAD(attribute) == 16u &&
			    ncfg_relay_shared(&router, RTA_DATA(attribute)) && !is_own(RTA_DATA(attribute))) {
				ask_others(RTA_DATA(attribute), at, nobody, nobody, 0, ncfg_carrier_now_ms());
			}
		}
	}
}

/* ---- links ----------------------------------------------------------------------- */

/* The addresses this machine has, and what each link has of its own. */
static void read_own(void)
{
	struct ifaddrs *list = NULL;
	struct ifaddrs *one;
	size_t          at;

	if (getifaddrs(&list) != 0) {
		return;
	}
	own_count = 0;
	for (at = 0; at < link_count; at++) {
		links[at].has_local = 0;
	}
	for (one = list; one; one = one->ifa_next) {
		struct sockaddr_in6 address;
		struct sockaddr_in6 mask;

		if (!one->ifa_addr || one->ifa_addr->sa_family != AF_INET6) {
			continue;
		}
		memcpy(&address, one->ifa_addr, sizeof(address));
		memset(&mask, 0, sizeof(mask));
		if (one->ifa_netmask) {
			memcpy(&mask, one->ifa_netmask, sizeof(mask));
		}
		for (at = 0; at < link_count && strcmp(links[at].name, one->ifa_name) != 0; at++) {
		}
		if (IN6_IS_ADDR_LINKLOCAL(&address.sin6_addr)) {
			if (at < link_count) {
				memcpy(links[at].local, &address.sin6_addr, 16);
				links[at].has_local = 1;
			}
		} else if (own_count < OWN_MAX) {
			own[own_count].index = if_nametoindex(one->ifa_name);
			own[own_count].whole = at == 0u && mask.sin6_addr.s6_addr[7] == 0xffu &&
			    mask.sin6_addr.s6_addr[8] == 0u;
			memcpy(own[own_count++].address, &address.sin6_addr, 16);
		}
	}
	freeifaddrs(list);
}

static void withdraw(const char *why)
{
	if (!router.heard) {
		return;
	}
	say_everywhere(1);
	ncfg_log_emitf("ipv6_relay", NCFG_LOG_INFO, "the LANs are told there is no way to the internet by IPv6: %s",
	    why);
	memset(&router, 0, sizeof(router));
}

/* Its number, hardware address and whether it is up, as they are now; 0 where it is not. */
static unsigned look_at(link_t *link)
{
	struct ifreq   ask;
	const unsigned index = if_nametoindex(link->name);
	const int      asker = index ? socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
	unsigned       up = 0;

	if (asker < 0) {
		return 0;
	}
	memset(&ask, 0, sizeof(ask));
	memcpy(ask.ifr_name, link->name, sizeof(ask.ifr_name));
	if (ioctl(asker, SIOCGIFFLAGS, &ask) == 0 && (ask.ifr_flags & IFF_UP) && (ask.ifr_flags & IFF_RUNNING)) {
		up = index;
		link->neighbours = !(ask.ifr_flags & (IFF_NOARP | IFF_POINTOPOINT));
		if (ioctl(asker, SIOCGIFHWADDR, &ask) == 0) {
			link->neighbours = link->neighbours && ask.ifr_hwaddr.sa_family == ARPHRD_ETHER;
			memcpy(link->mac, ask.ifr_hwaddr.sa_data, 6);
		}
	}
	(void)close(asker);
	return up;
}

static void forget_link(unsigned link)
{
	size_t at = 0;

	while (at < hosts.count) {
		if (hosts.hosts[at].link == link) {
			forget_host(&hosts.hosts[at]);
		} else {
			at++;
		}
	}
}

/* Where nobody can be asked who is there, a modem's link, a packet for the /64 comes with
 * no question before it. All of it is the first LAN's then, and the kernel's finding nobody
 * there is what has the others asked. */
static void follow_whole(uint64_t now)
{
	const uint8_t *is = NULL;
	size_t         at;

	for (at = 0; at < own_count && links[0].index && !links[0].neighbours; at++) {
		if (own[at].whole) {
			is = own[at].address;
			ncfg_relay_assume(&router, is, now);
		}
	}
	if (whole_set && (!is || memcmp(whole, is, 8) != 0)) {
		ask_route(0, 1, 64, whole);
		whole_set = 0;
	}
	if (is && !whole_set) {
		memset(whole, 0, sizeof(whole));
		memcpy(whole, is, 8);
		ask_route(1, 1, 64, whole);
		whole_set = 1;
	}
}

static void look_at_links(void)
{
	const uint64_t now = ncfg_carrier_now_ms();
	const int      had_router = router.heard;
	unsigned       came = 0;
	unsigned       at;

	for (at = 0; at < link_count; at++) {
		link_t            *link = &links[at];
		const unsigned     before = link->index;
		const unsigned     index = look_at(link);
		struct packet_mreq all;

		if (index == before) {
			continue;
		}
		if (before) {
			if (at == 0u) {
				withdraw("the uplink is down");
			}
			ncfg_log_emitf("ipv6_relay", NCFG_LOG_INFO, "%s is %s", link->name,
			    index ? "another link of the name now" : "down or gone; it is looked for again");
			forget_link(at);
		}
		link->index = index;
		if (!index) {
			continue;
		}
		/* Not promiscuous: that is every packet of a bridge given to the host as well. What
		 * hosts ask is multicast. The kernel drops this with the link, or by its number. */
		memset(&all, 0, sizeof(all));
		all.mr_ifindex = (int)index;
		all.mr_type = PACKET_MR_ALLMULTI;
		(void)setsockopt(wire, SOL_PACKET, PACKET_DROP_MEMBERSHIP, &all, sizeof(all));
		if (setsockopt(wire, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &all, sizeof(all)) != 0) {
			ncfg_log_emitf("ipv6_relay", NCFG_LOG_WARNING, "not all that is asked on %s is heard: %s", link->name,
			    strerror(errno));
		}
		came |= 1u << at;
		ncfg_log_emitf("ipv6_relay", NCFG_LOG_INFO, at ? "%s shares the uplink's network" : "the network shared "
		    "is %s's", link->name);
	}
	read_own();
	follow_whole(now);
	/* Asked at every look until something is heard, since a link just up has no address yet. */
	if (router.heard != 1) {
		ask_router();
	}
	for (at = 1; at < link_count; at++) {
		if (router.heard && ((came >> at) & 1u || !had_router || now - links[at].said_ms >= SAY_MS)) {
			say_router(&links[at], NULL, NULL, 0);
		}
	}
}

/* Prefixes and hosts whose time is up. */
static void look_at_hosts(uint64_t now)
{
	size_t at = 0;

	ncfg_relay_expire(&router, now);
	if (router.heard && router.prefix_count == 0u && router.router_until <= now) {
		withdraw("the router there has not said anything for the time it gave");
	}
	while (at < hosts.count) {
		ncfg_relay_host_t *host = &hosts.hosts[at];

		if (!ncfg_relay_shared(&router, host->address) || host->misses >= MISSES_MAX ||
		    (host->link == 0u && now - host->seen_ms >= SILENT_MS)) {
			forget_host(host);
			continue;
		}
		if (now - host->seen_ms >= SILENT_MS && now - host->asked_ms >= ASK_AGAIN_MS) {
			host->asked_ms = now;
			host->misses++;
			ask_on(&links[host->link], host->address);
		}
		at++;
	}
}

/* ---- the program ------------------------------------------------------------------ */

static int prepare(char names[][IF_NAMESIZE], size_t count, char *err, size_t err_size)
{
	/* ICMPv6, the four types: what else goes by is none of its business. */
	static struct sock_filter only[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ICMPV6, 0, 4),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 40),
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, NCFG_ND_ROUTER_SOLICIT, 0, 2),
		BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, NCFG_ND_ADVERT, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, 0xffff),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	const struct sock_fprog filter = { sizeof(only) / sizeof(only[0]), only };
	struct sockaddr_ll      every;
	size_t                  at;

	link_count = count;
	for (at = 0; at < count; at++) {
		(void)snprintf(links[at].name, sizeof(links[at].name), "%s", names[at]);
	}
	/* Of no protocol until the filter is on, so that nothing comes before it. */
	wire = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	memset(&every, 0, sizeof(every));
	every.sll_family = AF_PACKET;
	every.sll_protocol = htons(ETH_P_IPV6);
	if (wire < 0 || setsockopt(wire, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) != 0 ||
	    bind(wire, (const struct sockaddr *)&every, sizeof(every)) != 0) {
		ncfg_error_set(err, err_size, "no socket for neighbour discovery: %s", strerror(errno));
		return 0;
	}
	ncfg_netlink_init(&failures);
	if (!start_keeper(err, err_size) || !ncfg_netlink_open_groups(&failures, RTMGRP_NEIGH, err, err_size)) {
		return 0;
	}
	(void)fcntl(ncfg_netlink_descriptor(&failures), F_SETFL, O_NONBLOCK);
	return 1;
}

static int carry(int stop)
{
	uint64_t look_at_ms = 0;

	for (;;) {
		struct pollfd fds[3] = { { stop, POLLIN, 0 }, { wire, POLLIN, 0 },
			{ ncfg_netlink_descriptor(&failures), POLLIN, 0 } };
		uint64_t      now = ncfg_carrier_now_ms();
		uint64_t      next;
		size_t        at;

		if (now >= look_at_ms) {
			look_at_links();
			look_at_hosts(now);
			look_at_ms = now + NCFG_CARRIER_LOOK_MS;
		}
		drop_questions(now);
		next = look_at_ms;
		for (at = 0; at < question_count; at++) {
			next = questions[at].until_ms < next ? questions[at].until_ms : next;
		}
		now = ncfg_carrier_now_ms();
		if (poll(fds, 3, next > now ? (int)(next - now) : 0) < 0 && errno != EINTR) {
			ncfg_log_emitf("ipv6_relay", NCFG_LOG_ERROR, "ended: poll: %s", strerror(errno));
			withdraw("the relay has ended");
			return 1;
		}
		if (fds[0].revents) {
			withdraw("the relay is stopped");
			return 0;
		}
		if (fds[1].revents) {
			read_wire();
		}
		if (fds[2].revents) {
			read_failures();
		}
	}
}

int ncfg_ipv6_relay_main(int argc, char **argv)
{
	return ncfg_carrier_main(argc, argv, prepare, carry);
}
