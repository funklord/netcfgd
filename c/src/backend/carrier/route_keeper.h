/*
 * route_keeper.h -- the half of a carrier that sets routes (project.md 10.1179, 10.1181).
 *
 * What reads the packets is `nobody` and may set none. A second process, its child, keeps
 * root for this alone: it reads nothing but "this address, by that link" from the first,
 * and takes away all it has set when that one has ended, however it ended.
 */
#ifndef NCFG_ROUTE_KEEPER_H
#define NCFG_ROUTE_KEEPER_H

#include "ncfg/carrier.h"

#include <net/if.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Starts it, as root; the socket it is asked by, or -1. NAMES are the links a route may be
 * by, of which the first is the uplink and never one of them. PROTO marks its routes as
 * nobody else's. SUBSYSTEM is what it logs under, a string that stays. CLOSED is a socket
 * of the caller's that it has no business with, or -1.
 */
int ncfg_route_keeper_start(char names[][IF_NAMESIZE], size_t count, uint8_t proto, size_t routes_max,
    const char *subsystem, int closed, char *err, size_t err_size);

/* A route to ADDRESS/LENGTH, 128 or 64, by the link of that number: set, or taken away. */
void ncfg_route_keeper_ask(int keeper, const char *subsystem, int add, unsigned link, unsigned length,
    const uint8_t address[16]);

#endif /* NCFG_ROUTE_KEEPER_H */
