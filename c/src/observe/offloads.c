/*
 * offloads.c -- which of the driver offloads netcfgd manages are on, per link.
 *
 * WHY THIS IS A ROUND OF ITS OWN, AND ITS OWN SEAM
 *   `collect.c` takes seven dumps over `NETLINK_ROUTE` and `netfilter.c` two
 *   over `NETLINK_NETFILTER`. ethtool is neither: it is a generic netlink
 *   family, which is a third protocol on a third socket -- `netlink.h` says a
 *   family id resolved on one socket is meaningless on another -- so this is a
 *   third `ncfg_observe_kernel_t` rather than an eighth dump or a third
 *   nftables question.
 *
 *   **The seam is named for the protocol and not for the family.** A generic
 *   netlink socket carries every family on the machine, and the two WireGuard
 *   passes `observe.h` still defers are the same protocol asked a different
 *   family. Calling it `ethtool` would be naming a socket after one of the
 *   questions it can be asked, and would be a fourth seam the day the second
 *   question lands.
 *
 * ONE REQUEST PER LINK, BECAUSE ETHTOOL HAS NO DUMP
 *   Its messages are per-device by construction: there is no `NLM_F_DUMP` form
 *   of `FEATURES_GET` that answers for every interface at once. So this is a
 *   handful of round trips on a laptop and a few dozen on a router, each
 *   costing microseconds -- which is the Rust's arithmetic and its conclusion.
 *
 * WHAT ITS ABSENCE COST, WHICH IS THE NAT PASS'S COST AGAIN
 *   `link.set_offloads` is planned by comparing the document's `ethtool` block
 *   against `ncfg_observed_link_t.offloads`, and with nothing filling that
 *   list the comparison was against an empty one: a machine whose offloads
 *   were already right was planned a `link.set_offloads` on every pass and
 *   never converged, and the op's *inverse* -- which is built out of the same
 *   list -- would have turned every named feature off rather than putting back
 *   what was there. `netfilter.c` has the identical paragraph about `nat`, and
 *   it is identical because it is the same defect one field along.
 *
 * NOTHING HERE FAILS AN OBSERVATION BECAUSE A DEVICE WOULD NOT ANSWER
 *   A kernel older than 5.6 has no `ethtool` family at all; a device with no
 *   ethtool operations answers `EOPNOTSUPP`, which is most virtual interfaces;
 *   a container's netlink may be denied outright. All three are ordinary, and
 *   `observed.h` already says what an absent name means where the field is
 *   declared -- off, or unsupported, which the kernel does not distinguish
 *   either. So each of them leaves a link's list empty and says so in a note,
 *   and none of them costs the operator the rest of the observation.
 *
 *   **A device that answered partly is not read partly.** Where a payload will
 *   not decode, what was gathered for that device is thrown away rather than
 *   stored, because a short list is not a smaller answer to the same question:
 *   it is a feature the planner believes is off and sets on every pass. That
 *   is `collect.c`'s argument about a truncated dump, applied to the one list
 *   here that is input to a planner.
 *
 * WHAT `ACTIVE` DOES NOT SAY, MEASURED RATHER THAN ASSUMED
 *   A `FEATURES_GET` reply carries four bitsets -- `HW`, `WANTED`, `ACTIVE`
 *   and `NOCHANGE` -- and this reads one of them, which is the Rust's shape.
 *   The gap is real and both languages have it: the executor writes `WANTED`
 *   and this reads `ACTIVE`, and a feature the device forces on cannot be
 *   moved by the first and goes on being reported by the second. On this
 *   machine `rx-checksum` is in `ACTIVE` and absent from `WANTED` on the
 *   loopback, on `docker0` and on both WireGuard devices -- the state a refused
 *   set leaves behind, sitting there with nothing having been applied -- so a
 *   document naming it `off` there plans `link.set_offloads` on every pass for
 *   ever. Reading the third fact needs somewhere to put it, and `offloads` is a
 *   list of names with no room for "asked for and refused"; doc/journal.md 10.216
 *   has the measurement and 0263 the entry.
 *
 * WHERE THE NAMES COME FROM
 *   `document.h`, and nowhere else. `ncfg_offload_field_names` is the table the
 *   planner writes from, and this is the reader that has to agree with it --
 *   which is the whole reason it is in the model rather than in either module.
 *   Nothing in this file spells a feature name.
 */
#include "ncfg/observe.h"

#include "observe_internal.h"

#include "ncfg/document.h"
#include "ncfg/ethtool.h"
#include "ncfg/genl.h"
#include "ncfg/log.h"
#include "ncfg/wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Whether a kernel feature name is one the model can express.
 *
 * Derived from `ncfg_offload_field_names` rather than kept beside it, so this
 * is not a second list: a feature added to the model is in this answer the
 * moment it is in that table. A device reports dozens of features and storing
 * all of them would put a page of driver detail in `/run` for five fields,
 * which is what `observed.h` says where the field is declared.
 */
static int managed(const char *name)
{
	size_t field;

	if (!name) {
		return 0;
	}
	for (field = 0; field < NCFG_OFFLOAD_FIELD_COUNT; field++) {
		const char *const *names;
		size_t             count = 0;
		size_t             at;

		names = ncfg_offload_field_names((int)field, &count);
		for (at = 0; names && at < count; at++) {
			if (strcmp(names[at], name) == 0) {
				return 1;
			}
		}
	}
	return 0;
}

/*
 * The `ethtool` family, resolved over the caller's exchange.
 *
 * 0 is a machine this port cannot ask -- a kernel that predates the family, a
 * netlink this process may not open, a controller that answered about nothing
 * -- and the sentence comes back in `why` for a note rather than for a
 * refusal. It is deliberately not told apart from a controller that refused:
 * `ncfg_genl_lookup_failed` already distinguishes them inside the sentence,
 * and to this pass all of them mean the same thing, which is that no device's
 * offloads can be read.
 */
static int family_of(const ncfg_observe_kernel_t *genl, ncfg_genl_family_t *family, char *why,
    size_t why_size)
{
	return observe_genl_family(genl, NCFG_ETHTOOL_FAMILY, family, why, why_size);
}

/*
 * Every feature one device has on, whatever their names.
 *
 * 1 with `out` filled in, 0 with a sentence for a device that could not be
 * asked or whose answer would not decode. `out` is the caller's to free on
 * either answer -- a partial set is exactly what must not be stored, and
 * leaving it owned by one side keeps the failure path one line.
 */
static int features_of(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    const char *device, ncfg_ethtool_names_t *out, ncfg_ethtool_names_t *asked, char *why,
    size_t why_size)
{
	ncfg_buf_t           message;
	ncfg_buf_t           body;
	ncfg_netlink_reply_t reply;
	uint16_t             kind = 0;
	uint16_t             flags = 0;
	size_t               at;
	int                  ok;

	memset(out, 0, sizeof(*out));
	if (asked) {
		memset(asked, 0, sizeof(*asked));
	}
	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	ok = ncfg_ethtool_features_get_request(&message, family, device, 0, why, why_size) &&
	    ncfg_wire_request_parts(&message, "generic netlink", &kind, &flags, &body, why, why_size);
	ncfg_buf_free(&message);
	if (ok) {
		ok = genl->exchange(genl->context, kind, flags, &body, NULL, &reply, why,
		    why_size);
	}
	ncfg_buf_free(&body);
	for (at = 0; ok && at < reply.count; at++) {
		/*
		 * Every payload, because the kernel answers about some devices in
		 * more than one message and only one of them carries the active
		 * set -- which is why a payload without one adds nothing and is
		 * not a failure. `ncfg_ethtool_active_merge` says so, and folds
		 * them in sorted and deduplicated.
		 */
		ok = ncfg_ethtool_bitset_merge(out, reply.items[at].bytes,
		    reply.items[at].length, NCFG_ETHTOOL_BITSET_ACTIVE, why, why_size);
		/*
		 * And what the device was last *asked* for, out of the same reply.
		 * Two merges of one message rather than two round trips: the kernel
		 * carries both bitsets in the payload already, and asking twice would
		 * let the machine change between them -- which is the one thing that
		 * would make the comparison below say a request did not take when it
		 * had.
		 */
		if (ok && asked) {
			ok = ncfg_ethtool_bitset_merge(asked, reply.items[at].bytes,
			    reply.items[at].length, NCFG_ETHTOOL_BITSET_WANTED, why, why_size);
		}
	}
	ncfg_netlink_reply_free(&reply);
	return ok;
}

/*
 * One device's autonegotiation, speed and duplex, stored on `link` where it
 * answered. A device that would not -- `EOPNOTSUPP` from most virtual ones --
 * leaves the three absent and costs nothing else: unlike the offloads there is
 * no list here that a partial answer could shorten, so nothing is noted.
 */
static void link_modes_of(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    ncfg_observed_link_t *link)
{
	ncfg_buf_t                message;
	ncfg_buf_t                body;
	ncfg_netlink_reply_t      reply;
	ncfg_ethtool_link_modes_t modes;
	uint16_t                  kind = 0;
	uint16_t                  flags = 0;
	size_t                    at;
	char                      why[NCFG_ERROR_MAX];
	int                       ok;

	memset(&reply, 0, sizeof(reply));
	memset(&modes, 0, sizeof(modes));
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	ok = ncfg_ethtool_link_modes_get_request(&message, family, link->name, 0, why, sizeof(why)) &&
	    ncfg_wire_request_parts(&message, "generic netlink", &kind, &flags, &body, why, sizeof(why));
	ncfg_buf_free(&message);
	if (ok) {
		ok = genl->exchange(genl->context, kind, flags, &body, NULL, &reply, why, sizeof(why));
	}
	ncfg_buf_free(&body);
	for (at = 0; ok && at < reply.count; at++) {
		ok = ncfg_ethtool_link_modes_merge(&modes, reply.items[at].bytes, reply.items[at].length,
		    why, sizeof(why));
	}
	ncfg_netlink_reply_free(&reply);
	if (!ok || !modes.known) {
		return;
	}
	link->autoneg.has = 1;
	/* A port with no cable in it has negotiated nothing, and a ConnectX-3
	 * says so as autonegotiation being off; that it offers to is the setting. */
	link->autoneg.value = modes.autoneg || (!link->carrier && modes.advertises_autoneg);
	if (modes.advertises) {
		link->advertised_speed.has = 1;
		link->advertised_speed.value = (int64_t)modes.advertised_speed;
		link->speed_restricted = modes.restricted;
	}
	if (modes.speed != 0u) {
		link->speed.has = 1;
		link->speed.value = (int64_t)modes.speed;
	}
	if (modes.duplex >= 0) {
		link->duplex = strdup(modes.duplex == DUPLEX_FULL ? "full" : "half");
	}
}

/* One device's wake-on-LAN modes and the ones it supports, where it says them;
 * the same bargain as `rings_of`. A device that supports none -- every virtual
 * one, and e1000e under qemu -- is left absent rather than recorded as `off`,
 * so the plan can tell "cannot" from "is not". */
static void wol_of(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    ncfg_observed_link_t *link)
{
	ncfg_buf_t           message;
	ncfg_buf_t           body;
	ncfg_netlink_reply_t reply;
	ncfg_ethtool_wol_t   wol;
	uint16_t             kind = 0;
	uint16_t             flags = 0;
	size_t               at;
	char                 why[NCFG_ERROR_MAX];
	int                  ok;

	memset(&reply, 0, sizeof(reply));
	memset(&wol, 0, sizeof(wol));
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	ok = ncfg_ethtool_wol_get_request(&message, family, link->name, 0, why, sizeof(why)) &&
	    ncfg_wire_request_parts(&message, "generic netlink", &kind, &flags, &body, why, sizeof(why));
	ncfg_buf_free(&message);
	if (ok) {
		ok = genl->exchange(genl->context, kind, flags, &body, NULL, &reply, why, sizeof(why));
	}
	ncfg_buf_free(&body);
	for (at = 0; ok && at < reply.count; at++) {
		ok = ncfg_ethtool_wol_merge(&wol, reply.items[at].bytes, reply.items[at].length, why,
		    sizeof(why));
	}
	ncfg_netlink_reply_free(&reply);
	if (!ok || !wol.known || wol.supported == 0u) {
		return;
	}
	link->wol.has = 1;
	link->wol.value = (int64_t)wol.active;
	link->wol_supported.has = 1;
	link->wol_supported.value = (int64_t)wol.supported;
}

/* One device's ring sizes and their maxima, where it says them; the same
 * bargain as `link_modes_of`. */
static void rings_of(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    ncfg_observed_link_t *link)
{
	ncfg_buf_t           message;
	ncfg_buf_t           body;
	ncfg_netlink_reply_t reply;
	ncfg_ethtool_rings_t rings;
	uint16_t             kind = 0;
	uint16_t             flags = 0;
	size_t               at;
	char                 why[NCFG_ERROR_MAX];
	int                  ok;

	memset(&reply, 0, sizeof(reply));
	memset(&rings, 0, sizeof(rings));
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	ok = ncfg_ethtool_rings_get_request(&message, family, link->name, 0, why, sizeof(why)) &&
	    ncfg_wire_request_parts(&message, "generic netlink", &kind, &flags, &body, why, sizeof(why));
	ncfg_buf_free(&message);
	if (ok) {
		ok = genl->exchange(genl->context, kind, flags, &body, NULL, &reply, why, sizeof(why));
	}
	ncfg_buf_free(&body);
	for (at = 0; ok && at < reply.count; at++) {
		ok = ncfg_ethtool_rings_merge(&rings, reply.items[at].bytes, reply.items[at].length, why,
		    sizeof(why));
	}
	ncfg_netlink_reply_free(&reply);
	if (!ok || !rings.known) {
		return;
	}
	link->rx_ring.has = 1;
	link->rx_ring.value = (int64_t)rings.rx;
	link->tx_ring.has = 1;
	link->tx_ring.value = (int64_t)rings.tx;
	link->rx_ring_max.has = rings.rx_max != 0u;
	link->rx_ring_max.value = (int64_t)rings.rx_max;
	link->tx_ring_max.has = rings.tx_max != 0u;
	link->tx_ring_max.value = (int64_t)rings.tx_max;
}

/* Everything the model can express out of one device's active set, in the
 * order the set is already in -- which is sorted and without repeats, so two
 * observations of one machine compare equal. */
static int keep_managed(const ncfg_ethtool_names_t *active, ncfg_observed_link_t *link,
    char *err, size_t err_size)
{
	char **kept = NULL;
	size_t count = 0;
	size_t at;

	for (at = 0; at < active->count; at++) {
		if (!managed(active->items[at])) {
			continue;
		}
		if (!observe_list_add(&kept, &count, active->items[at])) {
			ncfg_error_set(err, err_size,
			    "out of memory recording the offloads %s has on",
			    link->name ? link->name : "?");
			observe_names_free(kept, count);
			return 0;
		}
	}
	observe_names_free(link->offloads, link->offload_count);
	link->offloads = kept;
	link->offload_count = count;
	return 1;
}

/* Whether a name is in a set the kernel handed back, which is sorted and
 * deduplicated -- a plain walk, because these are five to a few dozen names. */
static int names_has(const ncfg_ethtool_names_t *set, const char *name)
{
	size_t at;

	for (at = 0; at < set->count; at++) {
		if (set->items[at] && name && strcmp(set->items[at], name) == 0) {
			return 1;
		}
	}
	return 0;
}

/*
 * The features this device holds regardless of what it was asked for.
 *
 * **`ACTIVE` disagreeing with `WANTED` is the whole test**, and it is the
 * condition rather than the cause: `WANTED` is the bitset a `set_features`
 * writes and `ACTIVE` is what the device is doing, so a name in one and not
 * the other is a request that did not take. Whether the driver never supported
 * it, or forces it on, or the kernel never changes it, the planner's question
 * is the same -- asking again will not help -- and `ethtool -k` prints exactly
 * these as `[fixed]`.
 *
 * **Both directions, because they fail the same way.** A feature active and
 * not wanted cannot be turned off; one wanted and not active cannot be turned
 * on. Without this the first makes a document saying `off` plan
 * `link.set_offloads` on every pass for ever, and the second does the same for
 * a document saying `on` -- which is the shape of convergence failure this
 * port has found in the NAT pass and twice in WireGuard.
 *
 * Only the names the model can express, like the active list beside it: a
 * device reports dozens and `observed.h` says why storing all of them would be
 * a page of driver detail in `/run` for five fields.
 */
static int keep_fixed(const ncfg_ethtool_names_t *active, const ncfg_ethtool_names_t *asked,
    ncfg_observed_link_t *link, char *err, size_t err_size)
{
	char **kept = NULL;
	size_t count = 0;
	size_t at;

	for (at = 0; at < active->count; at++) {
		if (!managed(active->items[at]) || names_has(asked, active->items[at])) {
			continue;
		}
		if (!observe_list_add(&kept, &count, active->items[at])) {
			goto no_memory;
		}
	}
	for (at = 0; at < asked->count; at++) {
		if (!managed(asked->items[at]) || names_has(active, asked->items[at])) {
			continue;
		}
		if (!observe_list_add(&kept, &count, asked->items[at])) {
			goto no_memory;
		}
	}
	observe_names_free(link->offloads_fixed, link->offloads_fixed_count);
	link->offloads_fixed = kept;
	link->offloads_fixed_count = count;
	return 1;

no_memory:
	ncfg_error_set(err, err_size, "out of memory recording the offloads %s holds fixed",
	    link->name ? link->name : "?");
	observe_names_free(kept, count);
	return 0;
}

/* Nothing is known about any device's offloads. Cleared rather than left, so a
 * second observation through a source without this seam does not carry the
 * first one's answer -- `netfilter.c`'s rule, for its reason. */
static void nothing_is_known(ncfg_observed_t *observed)
{
	size_t at;

	for (at = 0; at < observed->link_count; at++) {
		observe_names_free(observed->links[at].offloads,
		    observed->links[at].offload_count);
		observed->links[at].offloads = NULL;
		observed->links[at].offload_count = 0;
		observe_names_free(observed->links[at].offloads_fixed,
		    observed->links[at].offloads_fixed_count);
		observed->links[at].offloads_fixed = NULL;
		observed->links[at].offloads_fixed_count = 0;
		observed->links[at].autoneg.has = 0;
		observed->links[at].advertised_speed.has = 0;
		observed->links[at].speed_restricted = 0;
		observed->links[at].rx_ring.has = 0;
		observed->links[at].tx_ring.has = 0;
		observed->links[at].rx_ring_max.has = 0;
		observed->links[at].tx_ring_max.has = 0;
		observed->links[at].wol.has = 0;
		observed->links[at].wol_supported.has = 0;
		observed->links[at].speed.has = 0;
		free(observed->links[at].duplex);
		observed->links[at].duplex = NULL;
	}
}

int ncfg_observe_offloads_from(const ncfg_observe_kernel_t *genl, ncfg_observed_t *observed,
    char *err, size_t err_size)
{
	ncfg_genl_family_t family;
	char               why[NCFG_ERROR_MAX];
	char               note[NCFG_ERROR_MAX];
	size_t             unreadable = 0;
	size_t             at;

	if (!observed) {
		ncfg_error_set(err, err_size,
		    "there is no observation to read the offloads into");
		return 0;
	}
	nothing_is_known(observed);
	if (!genl || !genl->exchange) {
		/*
		 * **A seam that is absent costs exactly what it says.** A caller
		 * with no generic netlink exchange observes everything else and
		 * reports no offload on, which is `ncfg_reconcile_world_t`'s
		 * bargain and is what lets a test install only the seam its case
		 * is about.
		 */
		return 1;
	}
	why[0] = '\0';
	if (!family_of(genl, &family, why, sizeof(why))) {
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "the ethtool generic netlink family could not be resolved (%s), so this "
		    "observation reports no driver offload on any interface",
		    why[0] ? why : "no sentence was given");
		ncfg_genl_family_free(&family);
		return 1;
	}

	note[0] = '\0';
	for (at = 0; at < observed->link_count; at++) {
		ncfg_observed_link_t *link = &observed->links[at];
		ncfg_ethtool_names_t  active;
		ncfg_ethtool_names_t  asked;
		int                   read;

		why[0] = '\0';
		read = features_of(genl, &family, link->name, &active, &asked, why, sizeof(why));
		if (!read) {
			/*
			 * Counted rather than fatal, and the whole device's answer
			 * dropped rather than half-stored. A device with no ethtool
			 * operations is the commonest reason and is most virtual
			 * interfaces; a name this port would not put in a request is
			 * the other, and neither is a machine an operator should be
			 * refused an observation of.
			 */
			if (note[0] == '\0') {
				ncfg_error_set(note, sizeof(note), "%s", why);
			}
			unreadable++;
			ncfg_ethtool_names_free(&active);
			ncfg_ethtool_names_free(&asked);
			continue;
		}
		if (!keep_managed(&active, link, err, err_size) ||
		    !keep_fixed(&active, &asked, link, err, err_size)) {
			ncfg_ethtool_names_free(&active);
			ncfg_ethtool_names_free(&asked);
			ncfg_genl_family_free(&family);
			return 0;
		}
		ncfg_ethtool_names_free(&active);
		ncfg_ethtool_names_free(&asked);
	}
	/*
	 * **The link modes after every link's features, as a round of their
	 * own**, not interleaved: a replayed exchange answers in the order it was
	 * recorded, and a question asked between two links' features would take
	 * the second link's answer. A link that will not say is left with none,
	 * so a replay that has run out costs only these.
	 */
	for (at = 0; at < observed->link_count; at++) {
		link_modes_of(genl, &family, &observed->links[at]);
	}
	for (at = 0; at < observed->link_count; at++) {
		rings_of(genl, &family, &observed->links[at]);
		wol_of(genl, &family, &observed->links[at]);
	}
	ncfg_genl_family_free(&family);
	if (unreadable != 0) {
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "%zu interface(s) could not be asked which offloads they have on, so "
		    "this observation reports none for them: %s", unreadable,
		    note[0] ? note : "no sentence was kept");
	}
	return 1;
}

int observe_genl_open(ncfg_netlink_t *socket, ncfg_observe_kernel_t *out)
{
	char why[NCFG_ERROR_MAX];

	ncfg_netlink_init(socket);
	memset(out, 0, sizeof(*out));
	why[0] = '\0';
	if (!ncfg_netlink_open_protocol(socket, NETLINK_GENERIC, 0, why, sizeof(why)) ||
	    !ncfg_netlink_set_timeout(socket, NCFG_OBSERVE_TIMEOUT_SECONDS, why, sizeof(why))) {
		/*
		 * A container whose netlink is denied has no socket to open, and
		 * that is the commonest reason this fails. It is the same "nothing
		 * is known about any device's offloads" the family lookup answers
		 * with, so it is a note rather than a refusal -- and the
		 * observation goes on being taken.
		 */
		ncfg_netlink_close(socket);
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "no generic netlink socket could be opened (%s), so this observation "
		    "reports no driver offload on any interface", why);
		return 0;
	}
	/* Without a timeout a lost message wedges the caller for ever, which is
	 * `ncfg_observe_collect`'s argument and is asked above rather than here so
	 * that a socket which opened and could not be timed out is closed with the
	 * one that never opened. */
	out->exchange = ncfg_observe_exchange_socket;
	out->context = socket;
	return 1;
}

/* ------------------------------------------------------------------------ *
 * What was forced, for a link that cannot say
 * ------------------------------------------------------------------------ */

int ncfg_observe_link_modes_record_path(const char *run_dir, const char *iface, char *out,
    size_t out_size, char *err, size_t err_size)
{
	int written;

	if (!out || out_size == 0u || !run_dir || !run_dir[0] || !iface || !iface[0] ||
	    strchr(iface, '/')) {
		ncfg_error_set(err, err_size, "a link-modes record needs a run directory and a link");
		return 0;
	}
	written = snprintf(out, out_size, "%s/link_modes/%s", run_dir, iface);
	if (written < 0 || (size_t)written >= out_size) {
		out[0] = '\0';
		ncfg_error_set(err, err_size, "the link-modes record path for `%s` is too long", iface);
		return 0;
	}
	return 1;
}

int ncfg_observe_link_modes_recorded(ncfg_observed_t *observed, const char *run_dir, char *err,
    size_t err_size)
{
	size_t at;

	(void)err;
	(void)err_size;
	if (!observed || !run_dir) {
		return 1;
	}
	for (at = 0; at < observed->link_count; at++) {
		ncfg_observed_link_t *link = &observed->links[at];
		char                  path[NCFG_OBSERVE_WG_RECORD_PATH_MAX];
		char                  line[64];
		FILE                 *record;

		if (!link->autoneg.has || link->autoneg.value || (link->speed.has && link->duplex) ||
		    !ncfg_observe_link_modes_record_path(run_dir, link->name, path, sizeof(path), NULL,
		        0)) {
			continue;
		}
		record = fopen(path, "re");
		if (!record) {
			continue;
		}
		while (fgets(line, sizeof(line), record)) {
			unsigned long speed;
			char          duplex[8];

			if (!link->speed.has && sscanf(line, "speed %lu", &speed) == 1 && speed > 0 &&
			    speed <= 4000000000UL) {
				link->speed.has = 1;
				link->speed.value = (int64_t)speed;
			} else if (!link->duplex && sscanf(line, "duplex %7s", duplex) == 1 &&
			    (strcmp(duplex, "full") == 0 || strcmp(duplex, "half") == 0)) {
				link->duplex = strdup(duplex);
			}
		}
		(void)fclose(record);
	}
	return 1;
}
