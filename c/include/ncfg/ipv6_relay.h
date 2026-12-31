/*
 * ipv6_relay.h -- IPv6 for the LANs where the provider gives one /64 and no more (project.md
 * 10.1179).
 *
 * WHY
 *   A LAN has IPv6 of its own where the provider delegates a prefix. Many do not: a router
 *   behind another router, a mobile connection, a rented server's network. There is one /64
 *   there, on the uplink, and the hosts behind this router get nothing of it, or addresses
 *   this router has to translate. `global { ipv6_relay { uplink = "wan0"; lan = ["lan0"] } }`
 *   lets them take addresses in that /64 itself, as if they stood on the uplink.
 *
 * WHAT IT IS
 *   A carrier (carrier.h), `netcfgd-ipv6-relay`, after RFC 4389 and what odhcpd calls relay.
 *   What a router says on the uplink (router advertisements) is said again on the LANs, as
 *   this router's own. Who has an address is asked on the other links when it is asked on
 *   one, and answered there for whoever has it; so an address taken twice is found out as
 *   well. Each host found on a LAN gets a route there. The packets are the kernel's to carry.
 *
 * WHAT IT IS NOT
 *   A way round a provider that delegates: with a prefix of its own each LAN has its own
 *   /64, and nobody has to be asked for. DHCPv6 is not relayed, so the two flags that send a
 *   host to it are not passed on.
 *
 * ROOT
 *   What reads the packets is `nobody`. The routes are set by a second process, the first
 *   one's child, which reads nothing but "this address, by that LAN" from it, and takes all
 *   of them away when the first has ended, however it ended.
 */
#ifndef NCFG_IPV6_RELAY_H
#define NCFG_IPV6_RELAY_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_IPV6_RELAY_PROGRAM_NAME "netcfgd-ipv6-relay"
/* What marks a route of its as nobody else's: not NCFG_ROUTE_PROTO, or the plan would take
 * each away for not being in the document. */
#define NCFG_RELAY_ROUTE_PROTO  111

#define NCFG_RELAY_HOSTS_MAX    1024u
#define NCFG_RELAY_PREFIXES_MAX 8u
#define NCFG_RELAY_EXTRA_MAX    512u
/* The longest message built here, an IPv6 packet as every link takes it. */
#define NCFG_RELAY_PACKET_MAX   1280u
/* So lately seen that another link's claim to the address is not believed. */
#define NCFG_RELAY_FRESH_MS     30000u
#define NCFG_RELAY_FOR_EVER     UINT64_MAX

typedef enum {
	NCFG_ND_ROUTER_SOLICIT = 133,
	NCFG_ND_ROUTER_ADVERT,
	NCFG_ND_SOLICIT,
	NCFG_ND_ADVERT
} ncfg_nd_type_t;

/* A neighbour discovery message, checked as RFC 4861 6.1 and 7.1 say. */
typedef struct {
	int            type; /* ncfg_nd_type_t */
	uint8_t        source[16];
	uint8_t        destination[16];
	uint8_t        target[16];   /* of a solicitation or an advertisement */
	uint8_t        hardware[6];  /* the sender's, or the target's in an advertisement */
	int            has_hardware;
	const uint8_t *icmp;         /* in the packet, from the type on */
	size_t         length;
} ncfg_nd_message_t;

int ncfg_nd_read(const uint8_t *packet, size_t length, ncfg_nd_message_t *out);

typedef struct {
	uint8_t  address[16];
	uint8_t  length;
	uint8_t  flags; /* on this link 0x80, make an address of it 0x40 */
	uint64_t valid_until;
	uint64_t preferred_until;
} ncfg_relay_prefix_t;

/* What the uplink's router has said, to be said again with what is left of its times. */
typedef struct {
	int                 heard;      /* 1 by an advertisement, 2 assumed from an address */
	uint8_t             source[16];
	uint8_t             hop_limit;
	uint8_t             flags;      /* its preference, and nothing else */
	uint32_t            reachable;
	uint32_t            retransmit;
	uint64_t            router_until;
	ncfg_relay_prefix_t prefixes[NCFG_RELAY_PREFIXES_MAX];
	size_t              prefix_count;
	uint8_t             extra[NCFG_RELAY_EXTRA_MAX]; /* MTU, DNS, NAT64: options as they came */
	size_t              extra_length;
} ncfg_relay_router_t;

/* An advertisement heard on the uplink. 1 where it was one. */
int ncfg_relay_hear_router(ncfg_relay_router_t *router, const ncfg_nd_message_t *message, uint64_t now_ms);
/* The same for a link where no router says anything, a modem's: its own address's /64. */
void ncfg_relay_assume(ncfg_relay_router_t *router, const uint8_t address[16], uint64_t now_ms);
/* Prefixes whose time is up are forgotten. */
void ncfg_relay_expire(ncfg_relay_router_t *router, uint64_t now_ms);
/* Whether an address is in what the uplink's hosts share. */
int ncfg_relay_shared(const ncfg_relay_router_t *router, const uint8_t address[16]);

/* A host found, and by which link (0 is the uplink). */
typedef struct {
	uint8_t  address[16];
	unsigned link;
	unsigned routed;  /* the link it has a route by, 0 for none: the caller's to keep */
	unsigned misses;
	uint64_t seen_ms;
	uint64_t asked_ms;
} ncfg_relay_host_t;

typedef struct {
	ncfg_relay_host_t hosts[NCFG_RELAY_HOSTS_MAX];
	size_t            count;
} ncfg_relay_hosts_t;

ncfg_relay_host_t *ncfg_relay_find(ncfg_relay_hosts_t *table, const uint8_t address[16]);
/*
 * ADDRESS was seen by LINK. The host, or NULL where that is not believed -- another link
 * had it within NCFG_RELAY_FRESH_MS, and SURE is 0 -- or there is no room.
 */
ncfg_relay_host_t *ncfg_relay_seen(ncfg_relay_hosts_t *table, const uint8_t address[16], unsigned link,
    int sure, uint64_t now_ms);
void ncfg_relay_forget(ncfg_relay_hosts_t *table, ncfg_relay_host_t *host);

/*
 * Messages, each a whole IPv6 packet from SOURCE with MAC in it; the length written. An
 * advertisement for an asker that has no address yet goes to every host.
 */
size_t ncfg_nd_build_solicit(const uint8_t source[16], const uint8_t mac[6], const uint8_t target[16],
    uint8_t out[NCFG_RELAY_PACKET_MAX]);
size_t ncfg_nd_build_advert(const uint8_t source[16], const uint8_t mac[6], const uint8_t to[16],
    const uint8_t target[16], uint8_t out[NCFG_RELAY_PACKET_MAX]);
size_t ncfg_nd_build_router_solicit(const uint8_t source[16], uint8_t out[NCFG_RELAY_PACKET_MAX]);
/* TO NULL for every host. WITHDRAWN: no router here any more, and prefixes not for new use. */
size_t ncfg_relay_build_router(const ncfg_relay_router_t *router, const uint8_t source[16],
    const uint8_t mac[6], const uint8_t *to, int withdrawn, uint64_t now_ms,
    uint8_t out[NCFG_RELAY_PACKET_MAX]);

/* The program, as carrier.h has it. */
int ncfg_ipv6_relay_main(int argc, char **argv);

#endif /* NCFG_IPV6_RELAY_H */
