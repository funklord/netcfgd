/*
 * mdns.h -- multicast DNS carried between this router's networks (project.md 10.1176).
 *
 * WHY
 *   A television, a printer and a speaker are found by mDNS (RFC 6762), which stays on
 *   its own link. On a router that keeps such devices on a network of their own, the
 *   phone on the other one finds none of them. `global { mdns_between = ["lan0",
 *   "iot0"] }` carries what is asked and answered on each to the others. What the
 *   devices may then open to each other is the firewall's, as before.
 *
 * WHAT IT IS
 *   A carrier (carrier.h), `netcfgd-mdns`. Port 5353 asks for no privilege, so it runs
 *   as `nobody` from its first packet on.
 *
 * WHAT IT CHANGES IN A PACKET
 *   One bit. A question may ask to be answered to the asker alone, and the asker would
 *   be this router, where nobody waits for it: the bit is cleared (`ncfg_mdns_carry`),
 *   so the answer is sent to everybody and carried back. Names, addresses and lifetimes
 *   are as they were. A question from a port other than 5353 expects its answer at that
 *   port, where a carried one never comes, so it is not carried.
 *
 * HOW IT DOES NOT GO ROUND FOR EVER
 *   Two routers that both carry between the same two networks would pass each other's
 *   packets on without end. A packet carried within the last half second is not carried
 *   again, whichever way it comes, and no more than NCFG_MDNS_PER_SECOND are.
 */
#ifndef NCFG_MDNS_H
#define NCFG_MDNS_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_MDNS_PROGRAM_NAME "netcfgd-mdns"
/* RFC 6762 17: the largest message, headers and all. */
#define NCFG_MDNS_PACKET_MAX   9000u
#define NCFG_MDNS_PER_SECOND   200u

/*
 * Whether PACKET is mDNS to be carried, its questions' "answer me alone" bits cleared in
 * place: 0 where it is cut short, a name in it runs away, or it is no plain question or
 * answer. Nothing past the questions is read.
 */
int ncfg_mdns_carry(uint8_t *packet, size_t length);

/* What was carried lately, and how much this second. All zero to begin with. */
typedef struct {
	struct {
		uint64_t hash;
		uint64_t at_ms;
	} seen[64];
	size_t   next;
	uint64_t second;
	unsigned this_second;
} ncfg_mdns_lately_t;

/* Whether PACKET may be carried at NOW_MS, which is then remembered: not one carried
 * within the half second, nor one more than a second allows. */
int ncfg_mdns_allowed(ncfg_mdns_lately_t *lately, const uint8_t *packet, size_t length, uint64_t now_ms);

/* The program, as carrier.h has it. */
int ncfg_mdns_main(int argc, char **argv);

#endif /* NCFG_MDNS_H */
