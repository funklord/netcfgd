/* nmc/join.h -- a network nobody has configured yet, joined from a desktop's menu. */
#ifndef NMC_JOIN_H
#define NMC_JOIN_H

/*
 * `AddAndActivateConnection` (project.md 10.1200): what every desktop's menu, and
 * `nmcli device wifi connect`, calls for a network that is not saved. A client says
 * as little as an access point's path and leaves the rest to be worked out, its
 * password among it, which a secret agent is asked for.
 *
 * WHY THE ANSWER IS SENT LATER
 *   A person types the password, and a desktop's menu and its secret agent are often
 *   one process on one connection. Asked from inside the call, as `ActivateConnection`
 *   did until 10.1201 (0107), that agent could never answer, and nobody else was served meanwhile.
 *   So the call is kept, the loop goes on, and the reply follows the join.
 *
 * WHO MAY
 *   `laptop`, as `ncfg wifi add` (0124): an SSID and a password. Settings that say
 *   more than that, a fixed address or a login, are configuration, and ask `root`.
 */
#include "nmc/bus.h"
#include "nmc/settings.h"
#include "nmc/store.h"

/* `nmc_method_t`'s `call` for the two spellings, with the state for an object. */
int nmc_join_new(DBusConnection *connection, DBusMessage *call, DBusMessage *reply, void *object,
    char *err, size_t err_size);
int nmc_join_new2(DBusConnection *connection, DBusMessage *call, DBusMessage *reply, void *object,
    char *err, size_t err_size);

/*
 * `ActivateConnection` for a saved network: joined, its password asked for first where
 * netcfgd has none, and again where the one it has is refused (10.1201). Answers as
 * `nmc_method_t`'s `call` does, `reply` being one object path.
 */
int nmc_join_saved(DBusConnection *connection, DBusMessage *call, DBusMessage *reply,
    nmc_state_t *state, const nmc_device_slot_t *device, const char *id, char *err, size_t err_size);

/* Gives up a password nobody has typed in three minutes. From the loop's tick, since
 * libdbus counts no timeout here itself. */
void nmc_join_tick(DBusConnection *connection);

/* How a network is joined, from what the client said and what was heard of it. */
typedef enum {
	NMC_JOIN_OPEN = 0,
	NMC_JOIN_OWE,
	NMC_JOIN_PASSWORD,
	/* By a login or a certificate, which its settings have to carry whole. */
	NMC_JOIN_ENTERPRISE
} nmc_join_kind_t;

/* `key_mgmt` and `has_password` are the client's, "" and 0 where it said none; `heard`
 * is whether an access point of the network was, and the rest what it announces. */
nmc_join_kind_t nmc_join_kind(const char *key_mgmt, int has_password, int heard, int secured,
    int enterprise, int owe);

#endif /* NMC_JOIN_H */
