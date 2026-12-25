/*
 * unifi_private.h -- what a UniFi controller's private API says and its
 * documented one does not, **read and never written** (project.md 10.1115).
 *
 * WHAT, AND WHY ONLY READ
 *   The roaming inputs -- which BSSID is which ESSID on which radio, each
 *   radio's clients and channel utilisation -- and each switch port as it
 *   stands: link, speed, PoE, its native and tagged networks. The documented
 *   Integration API (10.1114) has none of it. The holder's answer, 2026-12-25:
 *   "UniFi private API: read-only". So this module has no write path at all:
 *   it asks three fixed paths, by GET, through one function that takes no
 *   method and no path (`private.c`), and unifi_test records every request a
 *   whole observation sends and fails on any other method to these paths.
 *
 * ONLY ON A NETWORK THIS WAS MADE FOR
 *   The private API changes between versions (Network 11.0 broke its stats
 *   reports). It is read on Network NCFG_UNIFI_PRIVATE_FROM up to, not
 *   including, NCFG_UNIFI_PRIVATE_BEFORE; on any other the rows are not read
 *   and `private_note` says "not read: Network X is not one this reads".
 *   Inside the range, a field that is missing or of another type is "not
 *   given" -- NULL or -1 -- and never read as zero or false.
 *
 * Tested against Network 10.6.109 (tests/hull/unifi, UniFi OS Server 6.0.24),
 * whose own classes name every field read here; the range's other versions
 * are declared, not tested.
 *
 * SAME KEY, SAME PIN
 *   `/proxy/network/api/s/SITE/...` with the same `X-API-KEY` and over the
 *   same pinned connection as the Integration API: measured on 10.6.109, the
 *   key reaches these paths (200), a wrong one is 401.
 */
#ifndef NCFG_UNIFI_PRIVATE_H
#define NCFG_UNIFI_PRIVATE_H

#include "ncfg/observed.h"
#include "ncfg/unifi.h"

#define NCFG_UNIFI_PRIVATE_BASE "/proxy/network/api/s/"

/* Read on 10.1 (the Integration API's floor) to 11.0, not included. */
#define NCFG_UNIFI_PRIVATE_FROM_MAJOR   10
#define NCFG_UNIFI_PRIVATE_FROM_MINOR   1
#define NCFG_UNIFI_PRIVATE_BEFORE_MAJOR 11
#define NCFG_UNIFI_PRIVATE_BEFORE_MINOR 0

/* Rows of each kind kept at most; past it the rest are left, and said. */
#define NCFG_UNIFI_PRIVATE_ROWS_MAX 4096u

/* Whether Network MAJOR.MINOR is one this reads. */
int ncfg_unifi_private_reads(int major, int minor);

/*
 * The rows into SEEN out of `stat/device`'s answer, `rest/networkconf`'s and
 * `rest/portconf`'s (NETWORKS may be NULL: no network is then named;
 * PROFILES may be NULL: a port that follows its profile then has no
 * networks given). A port's networks are its override's where the override
 * carries any, else its profile's. 1 where DEVICES was an
 * answer of the shape `{"meta":{"rc":"ok"},"data":[...]}`, with every row it
 * held; 0 with a sentence in ERR otherwise, SEEN's rows left empty. A device
 * or a member of another shape is skipped or not given, never a failure.
 * Allocations are SEEN's, freed with it. -1 where memory ran out.
 */
int ncfg_unifi_private_parse(const char *devices, size_t devices_length, const char *networks,
    size_t networks_length, const char *profiles, size_t profiles_length,
    ncfg_observed_unifi_t *seen, char *err, size_t err_size);

/*
 * Read the rows of the controller CLIENT reached, into SEEN: gated by its
 * version, then the three GETs and the parse. Sets `private_read` or
 * `private_note`; 0 only where memory ran out.
 */
int ncfg_unifi_private_read(ncfg_unifi_client_t *client, ncfg_observed_unifi_t *seen);

#endif /* NCFG_UNIFI_PRIVATE_H */
