/*
 * iptv.h -- a provider's television carried to the LAN (project.md 10.1178).
 *
 * WHY
 *   Many providers send television as multicast: a set-top box asks for a channel by
 *   joining a group (IGMP), and the network sends the channel to whoever has joined. A
 *   router passes neither on by itself, so the picture ends at the router unless it asks
 *   in the box's place and forwards what comes. `global { iptv { uplink = "wan0"; lan =
 *   ["lan0"] } }` does that, which is what igmpproxy is installed for.
 *
 * WHAT IT IS
 *   A carrier (carrier.h), `netcfgd-iptv`, after RFC 4605. On each LAN it asks who
 *   listens and hears the answers, IGMP version 2 and 3; on the uplink it joins the sum
 *   of them, by this host's own membership, so that the version spoken there is the
 *   kernel's to choose; and it tells the kernel to forward a group to the networks that
 *   have a listener and to no other. The stream itself is the kernel's to carry.
 *
 * WHAT IT DOES NOT CARRY
 *   Groups that are a home's own business: 224.0.0.0/24, which no router forwards, and
 *   239.255.255.0/24, where UPnP announces what the LAN has. Nothing from the LAN to the
 *   uplink. And nothing by IPv6, which no provider known here sends television by.
 *
 * WHO ASKED
 *   Kept for each host, where IGMP version 3 says it: a box that leaves a channel ends
 *   it at once if nobody else has it. Version 2 has hosts keep quiet when another has
 *   answered, so there a leaving is asked about, and the channel ends in two seconds.
 */
#ifndef NCFG_IPTV_H
#define NCFG_IPTV_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_IPTV_PROGRAM_NAME "netcfgd-iptv"
/* Groups at once, listeners in all, and sources one listener names (the kernel's own
 * default most, igmp_max_msf); one that names more is taken to want every source. */
#define NCFG_IPTV_GROUPS_MAX    64u
#define NCFG_IPTV_LISTENERS_MAX 256u
#define NCFG_IPTV_SOURCES_MAX   10u
/* How often the LANs are asked who listens, and how long an answer holds (RFC 3376 8.4). */
#define NCFG_IPTV_ASK_MS        125000u
#define NCFG_IPTV_HOLDS_MS      260000u
#define NCFG_IPTV_LAST_MS       2000u

/* Addresses are as in a packet, read as one big-endian number: 0xe0000001 is 224.0.0.1. */
typedef struct {
	uint32_t group;
	uint32_t host;  /* 0 for whoever speaks version 2 on that link */
	unsigned link;
	int      any;   /* every source, or only those named */
	size_t   source_count;
	uint32_t sources[NCFG_IPTV_SOURCES_MAX];
	uint64_t until_ms;
} ncfg_iptv_listener_t;

typedef struct {
	ncfg_iptv_listener_t listeners[NCFG_IPTV_LISTENERS_MAX];
	size_t               count;
	uint32_t             ask; /* after a hearing: a group to ask about there, or 0 */
} ncfg_iptv_table_t;

/* Whether a group is one that is carried at all. */
int ncfg_iptv_carried(uint32_t group);

/*
 * An IGMP message (from its type on) heard on LINK of HOST. Returns 1 where the table is
 * changed or was renewed; 0 where it was no report, was cut short, or its checksum is off.
 */
int ncfg_iptv_hear(ncfg_iptv_table_t *table, unsigned link, uint32_t host, const uint8_t *message,
    size_t length, uint64_t now_ms);
/* Who has not answered in time is forgotten: 1 where anybody was. */
int ncfg_iptv_forget(ncfg_iptv_table_t *table, uint64_t now_ms);
/* Everybody on one link, which has gone. */
void ncfg_iptv_forget_link(ncfg_iptv_table_t *table, unsigned link);

/* The groups listened to, each once; at most ROOM. */
size_t ncfg_iptv_groups(const ncfg_iptv_table_t *table, uint32_t *out, size_t room);
/* What the uplink is asked for GROUP: 1 for every source, 0 for those put in SOURCES,
 * whose number goes to *COUNT. */
int ncfg_iptv_asked(const ncfg_iptv_table_t *table, uint32_t group, uint32_t *sources, size_t *count);
/* Whether somebody on LINK wants GROUP from SOURCE. */
int ncfg_iptv_wants(const ncfg_iptv_table_t *table, unsigned link, uint32_t group, uint32_t source);

/* The question "who listens (to GROUP, or to anything for 0)?", version 3's, 12 bytes. */
void ncfg_iptv_question(uint32_t group, uint8_t out[12]);

/* The program, as carrier.h has it. */
int ncfg_iptv_main(int argc, char **argv);

#endif /* NCFG_IPTV_H */
