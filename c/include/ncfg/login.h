/*
 * The FreeRADIUS beside a `login` access point (project.md 10.954).
 *
 * A station's 802.1X login ends on the access point's own host -- fuzznet's
 * answer to 10.947's property 7 -- in FreeRADIUS, since 0016 keeps EAP and a
 * TLS stack out of netcfgd. hostapd asks it on loopback; it ends the TLS
 * with the document's certificate and asks `ncfg login radius` the inner
 * name and password, which asks the daemon's fuzznet node.
 *
 * One FreeRADIUS per access point, started just before its hostapd and
 * stopped with it, so it has no lifetime of its own to plan: everything it
 * reads is in `<run>/hostapd/<radio>.login/`, the shared secret hostapd and
 * it agree on in `<run>/hostapd/<radio>.login-secret`, and it listens on
 * `ncfg_login_port(radio)` on 127.0.0.1 alone.
 */
#ifndef NCFG_LOGIN_H
#define NCFG_LOGIN_H

#include "ncfg/document.h"
#include "ncfg/secrets.h"

#include <stddef.h>
#include <sys/types.h>

/* 32 random bytes as hex, and its NUL. */
#define NCFG_LOGIN_SECRET_SIZE 65u

/* `<run>/hostapd/<radio>.login`, FreeRADIUS's whole configuration. */
int ncfg_login_dir(const char *run, const char *device, char *out, size_t out_size);

/*
 * The secret hostapd and FreeRADIUS share for `device`, read from its file,
 * or made and written (0600) where there is none: kept across restarts so
 * that a running hostapd's file can be compared with it. 1, or 0 with `err`.
 */
int ncfg_login_secret(const char *run, const char *device, char out[NCFG_LOGIN_SECRET_SIZE],
    char *err, size_t err_size);

/*
 * radiusd.conf for `point`, as FreeRADIUS reads it: listening on
 * 127.0.0.1:ncfg_login_port, knowing hostapd by `secret`, ending TLS with
 * `<dir>/server.pem`, and asking `client` (the `ncfg` program) with
 * NCFG_RUN_DIR set to `run`. NULL with `err` for a path that a FreeRADIUS
 * file or command line could not carry. **Holds the secret.**
 */
char *ncfg_login_config_text(const ncfg_access_point_t *point, const char *run,
    const char *dir, const char *secret, const char *client, char *err, size_t err_size);

/* The FreeRADIUS serving `device`'s logins, by its pid file and its `-d`
 * directory in its command line; 0 for none. */
pid_t ncfg_login_running_pid(const char *run, const char *device);

/*
 * 1 where the access point on `device` was started with a FreeRADIUS beside
 * it and has not been stopped since: its `radiusd.conf` is there. Liveness
 * reads it so that a FreeRADIUS which died under a live hostapd is the
 * access point down, not stations refused while the plan says nothing.
 */
int ncfg_login_expected(const char *run, const char *device);

/*
 * Write `point`'s FreeRADIUS configuration and certificate, then start it,
 * stopping one already serving the radio first so a changed certificate is
 * read. `program` NULL finds freeradius (or radiusd) on the PATH, `client`
 * NULL the `ncfg` beside this program. 1 once it has started, or 0 with its
 * complaint in `err`.
 */
int ncfg_login_start(const char *run, const ncfg_access_point_t *point,
    const ncfg_secret_resolver_t *resolver, const char *program, const char *client, char *err,
    size_t err_size);

/* Stop `device`'s FreeRADIUS, if one runs: TERM, three seconds, then KILL.
 * 1 when none is left, its `radiusd.conf` then removed; the certificate and
 * the shared secret stay. */
int ncfg_login_stop(const char *run, const char *device, char *err, size_t err_size);

#endif
