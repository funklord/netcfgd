/*
 * clat.h -- IPv4 on a network that has IPv6 only and a translator of its own (464XLAT,
 * RFC 6877; project.md 10.1181).
 *
 * WHY
 *   Most mobile networks, and some others, give an IPv6 address and nothing else. What
 *   speaks to names is translated for by their NAT64 and DNS64; what holds an IPv4 address,
 *   or knows no IPv6 at all, as half the machines on a LAN do, reaches nothing. Translated
 *   here a first time, its packets are ones that NAT64 takes.
 *
 * WHAT IT IS
 *   `device clat0 { tunnel { mode = "464xlat"; parent = "wan0" } }`: a TUN device the plan
 *   makes and addresses like any other, and a carrier (carrier.h), `netcfgd-clat`, between
 *   it and the uplink. One IPv4 address becomes one IPv6 address, which nobody else has;
 *   everything behind this router is that one address already, by `nat`.
 *
 * WHAT IT IS NOT
 *   NAT64: that is the provider's. Nor for a provider with DS-Lite (10.1180), which carries
 *   IPv4 as it is and in the kernel.
 *
 * Here are the packets, and what tells the provider's prefix; clat.c has the sockets.
 */
#ifndef NCFG_CLAT_H
#define NCFG_CLAT_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_CLAT_PROGRAM_NAME "netcfgd-clat"
/* The mark of its route, for the reason NCFG_RELAY_ROUTE_PROTO is one. */
#define NCFG_CLAT_ROUTE_PROTO  112
/* What a packet may grow by: the longer header, and one that says it is a fragment. */
#define NCFG_CLAT_GROWTH       28u

/* A provider's NAT64 prefix (RFC 6052). */
typedef struct {
	uint8_t  address[16];
	unsigned length; /* 32, 40, 48, 56, 64 or 96; 0 where there is none */
} ncfg_clat_prefix_t;

typedef struct {
	uint8_t            four[4]; /* the TUN device's address */
	uint8_t            six[16]; /* what that is on the uplink */
	ncfg_clat_prefix_t provider;
} ncfg_clat_t;

/* "64:ff9b::/96"; 0 where it is no such prefix. */
int ncfg_clat_prefix_parse(const char *text, ncfg_clat_prefix_t *out);
/* The prefix in a DNS64's answer about ipv4only.arpa (RFC 7050); 0 where none is. */
int ncfg_clat_prefix_of_answer(const uint8_t address[16], ncfg_clat_prefix_t *out);
/* The prefix a router says (RFC 8781), from the ICMPv6 type on; 0 where it says none. Its
 * lifetime in seconds is 0 where it takes one back. */
int ncfg_clat_prefix_of_advert(const uint8_t *icmp, size_t length, ncfg_clat_prefix_t *out,
    unsigned *lifetime);

/*
 * PACKET translated into OUT; the length written, or 0 for one that is not to be passed on:
 * malformed, from or to somebody else, or with nothing to say it by (RFC 7915). A checksum
 * that was wrong stays so.
 */
size_t ncfg_clat_to_six(const ncfg_clat_t *clat, const uint8_t *packet, size_t length, uint8_t *out,
    size_t room);
size_t ncfg_clat_to_four(const ncfg_clat_t *clat, const uint8_t *packet, size_t length, uint8_t *out,
    size_t room);

/*
 * The next piece of an IPv4 packet that would be longer than MTU as IPv6, from *AT, 0 at
 * first; 0 past the last. One that fits, or whose sender forbade it, is one piece. OUT has
 * room for LENGTH.
 */
size_t ncfg_clat_part(const uint8_t *packet, size_t length, unsigned mtu, size_t *at, uint8_t *out);

/* The program, as carrier.h has it. */
int ncfg_clat_main(int argc, char **argv);

#endif /* NCFG_CLAT_H */
