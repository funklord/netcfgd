/*
 * link_counters.h -- what one link has carried, asked of the kernel when
 * somebody asks (project.md 10.1155).
 *
 * WHY IT IS NOT IN THE OBSERVATION
 *   An observation is compared with the last one, written to `/run` and
 *   announced when it differs, and a counter differs every time. Decision 0040
 *   met this with an access point's stations and answered with a live query;
 *   this is the same answer. So there is no member for these in `observed.h`,
 *   and nothing here is ever kept.
 *
 * ONE LINK, BY NAME
 *   One `RTM_GETLINK` for one link and not a dump, on a socket that lives as
 *   long as the question. Over netlink rather than `/sys/class/net`, which
 *   shows the network namespace that mounted it and not the one asking.
 */
#ifndef NCFG_LINK_COUNTERS_H
#define NCFG_LINK_COUNTERS_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/buf.h"

/* Since the link was made, or its driver last put them to nothing. */
typedef struct {
	uint64_t rx_bytes;
	uint64_t rx_packets;
	uint64_t rx_errors;
	/* With what the card had no room for, as `/proc/net/dev` counts it. */
	uint64_t rx_dropped;
	uint64_t tx_bytes;
	uint64_t tx_packets;
	uint64_t tx_errors;
	uint64_t tx_dropped;
} ncfg_link_counters_t;

/* The body and attributes that ask for the link called `interface`. */
void ncfg_link_counters_request(ncfg_buf_t *body, ncfg_buf_t *attrs, const char *interface);

/*
 * The counters in one `RTM_NEWLINK` payload.
 *
 * 0 with a sentence where the payload is not one, or carries no 64-bit
 * counters, or fewer than the eight above: a link whose counters were not
 * said is not one that has carried nothing.
 */
int ncfg_link_counters_parse(const void *payload, size_t length, ncfg_link_counters_t *out,
    char *err, size_t err_size);

/* Ask the kernel now. 0 with a sentence, where there is no such link too. */
int ncfg_link_counters_read(const char *interface, ncfg_link_counters_t *out, char *err,
    size_t err_size);

#endif /* NCFG_LINK_COUNTERS_H */
