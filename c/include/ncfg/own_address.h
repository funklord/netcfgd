/*
 * own_address.h -- which of this machine's IPv6 addresses to be known by.
 *
 * The routing table's answer, asked through a socket that sends nothing. For
 * what has to name its own end to somebody far away and be told nothing by the
 * operator: a tunnel over IPv6, IPv4 translated into it (10.1180, 10.1181).
 */
#ifndef NCFG_OWN_ADDRESS_H
#define NCFG_OWN_ADDRESS_H

#include "ncfg/wire.h"

#include <stddef.h>

/* Whether this machine has the address, settled: one still being looked for on
 * the link (duplicate detection) is not its own yet. */
int ncfg_own_address_held(const ncfg_wire_ip_t *address);

/*
 * The address `far` is reached from, over the interface `parent` where it is not
 * NULL: a lasting one before a privacy one. 0, with why, where there is no way
 * there or no address for it yet -- and with `wait`, only after the second or two
 * a new address takes to settle.
 */
int ncfg_own_address_towards(const ncfg_wire_ip_t *far, const char *parent, int wait,
    ncfg_wire_ip_t *out, char *err, size_t err_size);

#endif /* NCFG_OWN_ADDRESS_H */
