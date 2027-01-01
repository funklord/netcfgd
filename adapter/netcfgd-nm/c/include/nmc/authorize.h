/*
 * nmc/authorize.h -- who is calling, and whether they may write.
 *
 * THE CONFUSED DEPUTY, WHICH IS THE WHOLE REASON THIS FILE EXISTS
 *   netcfgd authorizes its SOCKET PEER. The adapter is that peer, so asking
 *   netcfgd "may this be done" answers for the ADAPTER and not for the client
 *   on the bus -- and the adapter is the more privileged of the two. A write
 *   forwarded on that answer is a deputy confused: every local process would
 *   get the adapter's rights.
 *
 *   **So `ncfg_client_tiers` must not be used here**, and it is the obvious
 *   wrong turn: it exists, it answers in one call, and what it answers is what
 *   this connection may do. The question is what the CALLER may do, and only
 *   the bus can say who the caller is.
 *
 * WHERE THE UID COMES FROM
 *   From the bus, never from the message. A sender name is whatever the client
 *   put in the header; `GetConnectionCredentials` is the bus reporting what it
 *   knows about the connection it accepted, its groups among it (10.1198).
 *   That distinction is the whole security of this.
 */
#ifndef NMC_AUTHORIZE_H
#define NMC_AUTHORIZE_H

#include <dbus/dbus.h>

/* `nmc_permitted` takes the state the client hangs off. `nmc_state_t` is
 * an anonymous struct typedef, so there is no `struct nmc_state` to forward
 * declare -- an attempt at one compiles and is a different, unrelated type. */
#include "nmc/state.h"

#include <stddef.h>

typedef enum {
	NMC_PRINCIPAL_ROOT = 0,
	NMC_PRINCIPAL_ANY,
	NMC_PRINCIPAL_USER,
	NMC_PRINCIPAL_GROUP,
	/* A spelling this build does not know. Refused, never widened: an
	 * unrecognised principal must not read as `any`. */
	NMC_PRINCIPAL_UNKNOWN
} nmc_principal_kind_t;

typedef struct {
	nmc_principal_kind_t kind;
	char                 name[64];
} nmc_principal_t;

/*
 * netcfgd's spelling of a principal: `root`, `any`, `user:NAME`, `group:NAME`.
 *
 * Always fills `out`. An empty or unknown spelling becomes
 * `NMC_PRINCIPAL_UNKNOWN`, which `nmc_holds` refuses -- **the one direction
 * this may fail in.** A parser that fell back to `any` would turn a typo in
 * netcfgd.conf into an open door.
 */
void nmc_principal_parse(const char *text, nmc_principal_t *out);

/* Somebody on the bus, as the bus reports them. */
typedef struct {
	unsigned long uid;
	/* Their groups, the process's own and not its user's: a bus says so since
	 * D-Bus 1.14, and one that does not leaves `knows_groups` 0. */
	unsigned int  groups[256];
	size_t        group_count;
	int           knows_groups;
} nmc_caller_t;

/*
 * Whoever sent `call`, as the bus reports them.
 *
 * 1 having filled `who`, or 0 with a sentence. A failure is a refusal: not
 * knowing who is asking is not permission to proceed.
 */
int nmc_caller(DBusConnection *connection, DBusMessage *call, nmc_caller_t *who, char *err,
    size_t err_size);

/* netcfgd's tiers, those of them this adapter asks of anybody (`authorize.c` of
 * the daemon says which request is which). */
typedef enum {
	/* To join and leave networks, and turn Wi-Fi off. */
	NMC_TIER_LAPTOP = 0,
	/* To change the configuration. */
	NMC_TIER_ROOT
} nmc_tier_t;

/*
 * Whether `who` holds `tier`, opened to `principal`.
 *
 * 1 for yes, 0 with a sentence naming what the machine opens the tier to. The
 * sentence is for an operator, so it says how to change the answer.
 */
int nmc_holds(const nmc_caller_t *who, nmc_tier_t tier, const nmc_principal_t *principal, char *err,
    size_t err_size);

/*
 * Whether whoever sent `call` may do what needs `tier`: the three questions
 * above in one, which is what every write asks before anything else.
 *
 * **Who holds a tier is read per call rather than cached**: `control` is
 * ordinary configuration a person edits, and a policy cached at startup is one
 * that goes on granting after it was narrowed. Where the daemon cannot be asked
 * the answer is no: one that is not answering must not read as `any`.
 *
 * `root` includes `laptop`, as in netcfgd.
 */
int nmc_permitted(DBusConnection *connection, DBusMessage *call, nmc_state_t *state,
    nmc_tier_t tier, char *err, size_t err_size);

#endif /* NMC_AUTHORIZE_H */
