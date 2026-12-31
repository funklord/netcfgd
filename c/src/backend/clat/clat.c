/*
 * clat.c -- the program that translates IPv4 where a provider has IPv6 only (clat.h,
 * project.md 10.1181). What becomes of a packet is translate.c's; this holds the sockets.
 *
 * Both sides are the TUN device's. IPv4 the kernel sends into it comes out as IPv6 from the
 * one address, and goes on to the uplink as any forwarded packet does; that address has a
 * route into the device, so what comes back takes the same way. So the packets are in pieces
 * the size of a packet, with their checksums, past the firewall and counted, and a packet
 * too long for the uplink is refused by the kernel, whose refusal is translated like any.
 *
 * A packet socket on the uplink answers whoever asks there for the address, and hears the
 * router say the provider's prefix. Where it says none, a DNS64 is asked (RFC 7050).
 */
#include "../carrier/route_keeper.h"

#include "ncfg/base.h"
#include "ncfg/carrier.h"
#include "ncfg/clat.h"
#include "ncfg/ipv6_relay.h"
#include "ncfg/log.h"
#include "ncfg/own_address.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>

#define PACKET_MAX    65535u
/* How many packets are read before the other sockets are looked at. */
#define PACKETS_AT_ONCE 64
/* A DNS64 is asked this often until it says a prefix, and then only to hear of another. */
#define ASK_SOON_MS   10000u
#define ASK_AGAIN_MS  600000u
#define ASK_SECONDS   20u
/* What it said is believed so long after it stopped saying it. */
#define ANSWER_LASTS_MS (6u * ASK_AGAIN_MS)
#define SIX_MTU_MIN   1280u

enum { UPLINK, DEVICE };

static char               names[2][IF_NAMESIZE];
static int                tun = -1;
static int                wire = -1;
static int                keeper = -1;
static unsigned           uplink;     /* its number, 0 where it is not there or not up */
static unsigned           uplink_mtu;
static int                neighbours; /* whether anybody there asks who has an address */
static uint8_t            uplink_mac[6];
static uint8_t            uplink_local[16];
static int                has_local;
static int                device_up;
static ncfg_clat_t        clat;
static int                translating;
static ncfg_clat_prefix_t said; /* by the router */
static uint64_t           said_until;
static ncfg_clat_prefix_t answered; /* by a DNS64 */
static uint64_t           answered_until;
static uint64_t           ask_at;
static int                answer = -1; /* a question under way */
static pid_t              asker;

static const char *text_of(const uint8_t address[16], char out[INET6_ADDRSTRLEN])
{
	return inet_ntop(AF_INET6, address, out, INET6_ADDRSTRLEN);
}

/* ---- the provider's prefix ------------------------------------------------- */

/* In a process of its own, since the resolver waits. */
static void ask_dns(void)
{
	int pair[2];

	if (answer >= 0 || pipe(pair) != 0) {
		return;
	}
	asker = fork();
	if (asker == 0) {
		struct addrinfo  want;
		struct addrinfo *list = NULL;
		struct addrinfo *one;

		(void)signal(SIGTERM, SIG_DFL);
		(void)alarm(ASK_SECONDS);
		(void)close(pair[0]);
		memset(&want, 0, sizeof(want));
		want.ai_family = AF_INET6;
		want.ai_socktype = SOCK_DGRAM;
		if (getaddrinfo("ipv4only.arpa", NULL, &want, &list) == 0) {
			for (one = list; one; one = one->ai_next) {
				struct sockaddr_in6 address;
				ncfg_clat_prefix_t  is;

				memcpy(&address, one->ai_addr, sizeof(address));
				if (ncfg_clat_prefix_of_answer(address.sin6_addr.s6_addr, &is)) {
					(void)!write(pair[1], &address.sin6_addr, 16);
					break;
				}
			}
		}
		_exit(0);
	}
	(void)close(pair[1]);
	if (asker < 0) {
		(void)close(pair[0]);
		return;
	}
	answer = pair[0];
}

static void read_answer(uint64_t now)
{
	uint8_t            address[16];
	ncfg_clat_prefix_t is;
	const ssize_t      got = read(answer, address, sizeof(address));

	if (got < 0 && errno == EINTR) {
		return;
	}
	(void)close(answer);
	answer = -1;
	(void)waitpid(asker, NULL, 0);
	ask_at = now + ASK_SOON_MS;
	if (got == (ssize_t)sizeof(address) && ncfg_clat_prefix_of_answer(address, &is)) {
		answered = is;
		answered_until = now + ANSWER_LASTS_MS;
		ask_at = now + ASK_AGAIN_MS;
	}
}

/* The router's word before a DNS64's, which anybody's resolver may be. */
static const ncfg_clat_prefix_t *prefix_now(uint64_t now)
{
	return said.length && said_until > now ? &said : answered.length && answered_until > now ? &answered : NULL;
}

/* ---- the one address ------------------------------------------------------- */

static void stop_translating(const char *why)
{
	if (translating) {
		ncfg_route_keeper_ask(keeper, "clat", 0, DEVICE, 128, clat.six);
		ncfg_log_emitf("clat", NCFG_LOG_INFO, "IPv4 is not translated any more: %s", why);
	}
	translating = 0;
}

static int device_address(uint8_t out[4])
{
	struct ifaddrs *list = NULL;
	struct ifaddrs *one;
	int             found = 0;

	if (getifaddrs(&list) != 0) {
		return 0;
	}
	has_local = 0;
	for (one = list; one; one = one->ifa_next) {
		if (one->ifa_addr && one->ifa_addr->sa_family == AF_INET && strcmp(one->ifa_name, names[DEVICE]) == 0 &&
		    !found) {
			struct sockaddr_in address;

			memcpy(&address, one->ifa_addr, sizeof(address));
			memcpy(out, &address.sin_addr, 4);
			found = 1;
		}
		if (one->ifa_addr && one->ifa_addr->sa_family == AF_INET6 && strcmp(one->ifa_name, names[UPLINK]) == 0) {
			struct sockaddr_in6 address;

			memcpy(&address, one->ifa_addr, sizeof(address));
			if (IN6_IS_ADDR_LINKLOCAL(&address.sin6_addr)) {
				memcpy(uplink_local, &address.sin6_addr, 16);
				has_local = 1;
			}
		}
	}
	freeifaddrs(list);
	return found;
}

/* An address in the uplink's /64 that is nobody's: by chance, of 2^62. */
static int take_address(const uint8_t beside[16], uint8_t out[16])
{
	memcpy(out, beside, 8);
	if (getrandom(out + 8, 8, 0) != 8) {
		return 0;
	}
	out[8] &= 0xfcu; /* made up, and no multicast's or hardware's */
	return memcmp(out, beside, 16) != 0;
}

/* What is translated, and as what, from how things stand now. */
static void settle(uint64_t now, int device_came)
{
	const ncfg_clat_prefix_t *provider = prefix_now(now);
	ncfg_wire_ip_t            far;
	ncfg_wire_ip_t            own;
	uint8_t                   four[4];
	char                      text[INET6_ADDRSTRLEN];
	char                      prefix[INET6_ADDRSTRLEN];
	char                      why[NCFG_ERROR_MAX] = "";
	const int                 addressed = device_address(four);

	if (!uplink || !device_up || !addressed) {
		stop_translating(!uplink ? "the uplink is down" : !device_up ? "its device is down"
		                                                             : "its device has no IPv4 address");
		return;
	}
	if (!provider) {
		stop_translating("the provider says no NAT64 prefix");
		return;
	}
	memset(&far, 0, sizeof(far));
	far.family = AF_INET6;
	memcpy(far.bytes, provider->address, 16);
	if (!ncfg_own_address_towards(&far, names[UPLINK], 0, &own, why, sizeof(why))) {
		stop_translating(why);
		return;
	}
	if (translating && memcmp(clat.six, own.bytes, 8) == 0) {
		if (device_came) {
			/* Its routes went with it. */
			ncfg_route_keeper_ask(keeper, "clat", 0, DEVICE, 128, clat.six);
			ncfg_route_keeper_ask(keeper, "clat", 1, DEVICE, 128, clat.six);
		}
		if (memcmp(clat.four, four, 4) == 0 && memcmp(&clat.provider, provider, sizeof(*provider)) == 0) {
			return;
		}
	} else {
		stop_translating("the uplink has another network");
		if (!take_address(own.bytes, clat.six)) {
			return;
		}
		ncfg_route_keeper_ask(keeper, "clat", 1, DEVICE, 128, clat.six);
	}
	memcpy(clat.four, four, 4);
	clat.provider = *provider;
	translating = 1;
	ncfg_log_emitf("clat", NCFG_LOG_INFO, "IPv4 goes out as %s on %s, to the provider's NAT64 at %s/%u, which "
	    "%s said", text_of(clat.six, text), names[UPLINK], text_of(provider->address, prefix), provider->length,
	    provider == &said ? "the router there" : "the DNS");
}

/* ---- the uplink ------------------------------------------------------------- */

static void send_on_uplink(const uint8_t *packet, size_t length, const uint8_t *mac)
{
	struct sockaddr_ll to;

	memset(&to, 0, sizeof(to));
	to.sll_family = AF_PACKET;
	to.sll_protocol = htons(ETH_P_IPV6);
	to.sll_ifindex = (int)uplink;
	to.sll_halen = 6;
	if (mac) {
		memcpy(to.sll_addr, mac, 6);
	} else {
		to.sll_addr[0] = to.sll_addr[1] = 0x33;
		memcpy(to.sll_addr + 2, packet + 24 + 12, 4);
	}
	if (sendto(wire, packet, length, 0, (const struct sockaddr *)&to, sizeof(to)) < 0) {
		ncfg_log_emitf("clat", NCFG_LOG_DEBUG, "a message was not sent on %s: %s", names[UPLINK], strerror(errno));
	}
}

static void read_wire(uint64_t now)
{
	static const uint8_t nobody[16];
	uint8_t              packet[2048];
	uint8_t              reply[NCFG_RELAY_PACKET_MAX];
	struct sockaddr_ll   from;
	socklen_t            from_size = sizeof(from);
	ncfg_nd_message_t    message;
	ncfg_clat_prefix_t   prefix;
	unsigned             lifetime = 0;
	const ssize_t        got = recvfrom(wire, packet, sizeof(packet), MSG_TRUNC, (struct sockaddr *)&from, &from_size);

	if (got <= 0 || got > (ssize_t)sizeof(packet) || !uplink || (unsigned)from.sll_ifindex != uplink ||
	    from.sll_pkttype == PACKET_OUTGOING || from.sll_pkttype == PACKET_OTHERHOST ||
	    !ncfg_nd_read(packet, (size_t)got, &message)) {
		return;
	}
	if (message.type == NCFG_ND_ROUTER_ADVERT &&
	    ncfg_clat_prefix_of_advert(message.icmp, message.length, &prefix, &lifetime)) {
		if (lifetime == 0u && memcmp(&prefix, &said, sizeof(said)) != 0) {
			return; /* another's than the one in use taken back */
		}
		said = prefix;
		said_until = now + (uint64_t)lifetime * 1000u;
		settle(now, 0);
	}
	if (message.type == NCFG_ND_SOLICIT && translating && has_local && neighbours &&
	    memcmp(message.target, clat.six, 16) == 0) {
		send_on_uplink(reply, ncfg_nd_build_advert(uplink_local, uplink_mac, message.source, clat.six, reply),
		    memcmp(message.source, nobody, 16) == 0 ? NULL
		        : message.has_hardware                ? message.hardware
		                                              : from.sll_addr);
	}
}

static int is_up(const char *name, struct ifreq *ask, int with)
{
	memset(ask, 0, sizeof(*ask));
	(void)snprintf(ask->ifr_name, sizeof(ask->ifr_name), "%s", name);
	return ioctl(with, SIOCGIFFLAGS, ask) == 0 && (ask->ifr_flags & IFF_UP) && (ask->ifr_flags & IFF_RUNNING);
}

static void look(uint64_t now)
{
	const unsigned before = uplink;
	const int      was_up = device_up;
	const int      with = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq   ask;

	if (with < 0) {
		return;
	}
	device_up = is_up(names[DEVICE], &ask, with);
	uplink = is_up(names[UPLINK], &ask, with) ? if_nametoindex(names[UPLINK]) : 0u;
	if (uplink) {
		neighbours = !(ask.ifr_flags & (IFF_NOARP | IFF_POINTOPOINT));
		if (ioctl(with, SIOCGIFHWADDR, &ask) == 0) {
			memcpy(uplink_mac, ask.ifr_hwaddr.sa_data, 6);
		}
		uplink_mtu = ioctl(with, SIOCGIFMTU, &ask) == 0 && ask.ifr_mtu > (int)SIX_MTU_MIN ? (unsigned)ask.ifr_mtu
		                                                                                  : SIX_MTU_MIN;
	}
	(void)close(with);
	if (uplink != before) {
		/* Another network, perhaps: what was said of the last one is not true of it. */
		memset(&said, 0, sizeof(said));
		memset(&answered, 0, sizeof(answered));
		ask_at = now;
		if (uplink) {
			struct packet_mreq all;

			memset(&all, 0, sizeof(all));
			all.mr_ifindex = (int)uplink;
			all.mr_type = PACKET_MR_ALLMULTI;
			(void)setsockopt(wire, SOL_PACKET, PACKET_DROP_MEMBERSHIP, &all, sizeof(all));
			if (setsockopt(wire, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &all, sizeof(all)) != 0) {
				ncfg_log_emitf("clat", NCFG_LOG_WARNING, "not all that is asked on %s is heard: %s", names[UPLINK],
				    strerror(errno));
			}
		}
	}
	settle(now, device_up && !was_up);
	if (uplink && (!said.length || said_until <= now) && !translating && has_local && neighbours) {
		uint8_t packet[NCFG_RELAY_PACKET_MAX];

		send_on_uplink(packet, ncfg_nd_build_router_solicit(uplink_local, packet), NULL);
	}
	if (uplink && now >= ask_at && (!said.length || said_until <= now)) {
		ask_dns();
	}
}

/* ---- the packets ------------------------------------------------------------ */

static void pass_on(const uint8_t *packet, size_t length)
{
	if (length && write(tun, packet, length) != (ssize_t)length) {
		ncfg_log_emitf("clat", NCFG_LOG_DEBUG, "a packet of %zu was not passed on: %s", length, strerror(errno));
	}
}

/* 0 where the device has gone. */
static int read_packets(void)
{
	static uint8_t in[PACKET_MAX];
	static uint8_t part[PACKET_MAX];
	static uint8_t out[PACKET_MAX + NCFG_CLAT_GROWTH];
	int            count;

	for (count = 0; count < PACKETS_AT_ONCE; count++) {
		const ssize_t got = read(tun, in, sizeof(in));

		if (got < 0) {
			return errno == EAGAIN || errno == EINTR;
		}
		if (!translating || got == 0) {
			continue;
		}
		if (in[0] >> 4 == 4u) {
			size_t at = 0;
			size_t length;

			while ((length = ncfg_clat_part(in, (size_t)got, uplink_mtu, &at, part)) != 0u) {
				pass_on(out, ncfg_clat_to_six(&clat, part, length, out, sizeof(out)));
			}
		} else {
			pass_on(out, ncfg_clat_to_four(&clat, in, (size_t)got, out, sizeof(out)));
		}
	}
	return 1;
}

/* ---- the program ------------------------------------------------------------ */

static int prepare(char given[][IF_NAMESIZE], size_t count, char *err, size_t err_size)
{
	/* ICMPv6, a router's word and a neighbour's question. */
	static struct sock_filter only[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ICMPV6, 0, 4),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 40),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NCFG_ND_ROUTER_ADVERT, 1, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NCFG_ND_SOLICIT, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0xffff),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	const struct sock_fprog filter = { sizeof(only) / sizeof(only[0]), only };
	struct sockaddr_ll      every;
	struct ifreq            device;

	if (count != 2u) {
		ncfg_error_set(err, err_size, "it is given an uplink and a device, and not %zu names", count);
		return 0;
	}
	memcpy(names, given, sizeof(names));
	/* Before the device is opened, which the other half would else keep open after this one. */
	keeper = ncfg_route_keeper_start(names, count, NCFG_CLAT_ROUTE_PROTO, 4u, "clat", -1, err, err_size);
	if (keeper < 0) {
		return 0;
	}
	memset(&device, 0, sizeof(device));
	(void)snprintf(device.ifr_name, sizeof(device.ifr_name), "%s", names[DEVICE]);
	device.ifr_flags = IFF_TUN | IFF_NO_PI;
	tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (tun < 0 || !if_nametoindex(names[DEVICE]) || ioctl(tun, TUNSETIFF, &device) != 0) {
		ncfg_error_set(err, err_size, "%s was not opened: %s", names[DEVICE], strerror(errno));
		return 0;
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
	return 1;
}

static int carry(int stop)
{
	uint64_t look_at_ms = 0;

	for (;;) {
		struct pollfd fds[4] = { { stop, POLLIN, 0 }, { tun, POLLIN, 0 }, { wire, POLLIN, 0 },
			{ answer, POLLIN, 0 } };
		uint64_t      now = ncfg_carrier_now_ms();

		if (now >= look_at_ms) {
			look(now);
			look_at_ms = now + NCFG_CARRIER_LOOK_MS;
			fds[3].fd = answer;
		}
		if (poll(fds, 4, look_at_ms > now ? (int)(look_at_ms - now) : 0) < 0 && errno != EINTR) {
			ncfg_log_emitf("clat", NCFG_LOG_ERROR, "ended: poll: %s", strerror(errno));
			return 1;
		}
		now = ncfg_carrier_now_ms();
		if (fds[0].revents) {
			stop_translating("it is stopped");
			return 0;
		}
		if (fds[1].revents && !read_packets()) {
			ncfg_log_emitf("clat", NCFG_LOG_WARNING, "ended: %s has gone: %s", names[DEVICE], strerror(errno));
			return 1;
		}
		if (fds[2].revents) {
			read_wire(now);
		}
		if (fds[3].revents) {
			read_answer(now);
			settle(now, 0);
		}
	}
}

int ncfg_clat_main(int argc, char **argv)
{
	return ncfg_carrier_main(argc, argv, prepare, carry);
}
