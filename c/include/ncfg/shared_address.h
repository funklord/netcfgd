/*
 * shared_address.h -- an IPv4 address shared with other customers by its ports,
 * reached through IPv6: MAP-E (RFC 7597) and lightweight 4over6 (RFC 7596);
 * project.md 10.1210.
 *
 * A provider with IPv6 alone gives each customer part of an IPv4 address: the
 * address and the ports that are theirs. The router translates everybody behind
 * it to that address and only those ports, and sends the result through a tunnel
 * over IPv6 to the provider's relay, from an IPv6 address that says the same two
 * things. Which address, which ports and from where are worked out here, from a
 * rule the provider gives to all its customers and the IPv6 prefix it gave to this
 * one.
 *
 * Arithmetic alone: nothing is looked up, and nothing allocated.
 */
#ifndef NCFG_SHARED_ADDRESS_H
#define NCFG_SHARED_ADDRESS_H

#include <stddef.h>
#include <stdint.h>

/* The longest rule, or rules, a provider's word is taken at. */
#define NCFG_SHARED_RULE_MAX 2048u
/* Past this many runs of ports a rule is refused: each is a rule in the kernel. A
 * provider's `offset` is 4 or 6, which is 15 or 63. */
#define NCFG_SHARED_RUNS_MAX 255u

typedef struct {
	char     address[16]; /* the IPv4 address, which others have too */
	char     local[46];   /* this router's end of the tunnel, IPv6 */
	char     relay[46];   /* the provider's */
	unsigned offset;      /* the `a` bits, by which the lowest ports are nobody's */
	unsigned length;      /* of the port set's number, in bits; 0: every port is ours */
	unsigned set;         /* that number */
} ncfg_shared_address_t;

/*
 * `rules` as odhcp6c and OpenWrt write them, one or more with a space between:
 *
 *     type=map-e,ealen=16,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,
 *     ipv6prefix=2001:db8::,offset=6,psidlen=8,psid=13312,br=2001:db8:ffff::1
 *
 * `psid` is the 16 bits DHCPv6 carries, the number at their left. `type` may be
 * left out; one that says another than `type` is passed over. `draft3` among the
 * words is the address of the draft some providers in Japan stayed with.
 *
 * `held` is what this machine has of IPv6 from the provider, `ADDRESS/LENGTH` each:
 * the rule that matches the longest of it is the one. 0 with why in `err` where none
 * does, or what it says cannot be.
 */
int ncfg_shared_address_of(const char *type, const char *rules, const char *const *held,
    size_t held_count, ncfg_shared_address_t *out, char *err, size_t err_size);

/* Whether `rules` can be read at all, whatever this machine holds: for a rule written by
 * hand, refused where it is written. */
int ncfg_shared_rules_valid(const char *type, const char *rules, char *err, size_t err_size);

/* How many runs of ports are this customer's, and the one at `at`. All ports is one run,
 * from 1. */
size_t ncfg_shared_runs(const ncfg_shared_address_t *shared);
void   ncfg_shared_run(const ncfg_shared_address_t *shared, size_t at, uint16_t *from, uint16_t *to);
/* Whether a port is this customer's, and so whether a connection to it can arrive. */
int    ncfg_shared_port_is_ours(const ncfg_shared_address_t *shared, unsigned port);

#endif
