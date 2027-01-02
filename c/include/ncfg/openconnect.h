/*
 * openconnect.h -- a VPN of the kind a workplace hands out: AnyConnect, GlobalProtect,
 * Fortinet, Pulse, Juniper, F5 and Array (project.md 10.1215).
 *
 * WHAT RUNS
 *   openconnect, and a small process of netcfgd's own that holds it: the program itself
 *   under another name, as the station is. openconnect signs in once and leaves where it
 *   cannot, whether the network was not there yet or the password was wrong, and the two
 *   ask for opposite things. Trying again is right for the first and locks the person's
 *   account for the second. So the holder reads which it was: it tries again by itself
 *   where no password was turned down, and waits for somebody where one was.
 *
 * WHAT IT WRITES, under <run>/openconnect/
 *   IFACE.conf     what openconnect is started from, and what the observation compares
 *   IFACE.auth     the password or the session's cookie, 0600, which openconnect reads
 *                  from a pipe and never from its command line
 *   IFACE.session  a person's sign-in, 0600: the server it is good at, and its cookie
 *   IFACE.report   the script openconnect calls, which writes the interface report
 *   IFACE.state    `joining`, `up`, `waiting: SENTENCE`, `ended refused: SENTENCE`, or
 *                  `ended sign-in: SENTENCE` where a person has to
 *   IFACE.log      what openconnect said in its last try
 *   IFACE.pid      the holder's
 *
 * A PERSON'S SIGN-IN (10.1217)
 *   Where the workplace asks for a code from a phone, or has a web page for it, no stored
 *   password signs in. `ncfg tunnel login` runs openconnect as the person, with their
 *   terminal and their browser, for the cookie it ends with, and the holder goes on from
 *   that. A cookie is good for one session, so nothing of it is kept past the tunnel.
 *
 * WHAT IS NETCFGD'S
 *   The addresses, routes and name servers, as for openvpn (0047): the script reports
 *   them and the plan puts them in place, the way to the VPN server outside the tunnel
 *   included (10.859).
 */
#ifndef NCFG_OPENCONNECT_H
#define NCFG_OPENCONNECT_H

#include "ncfg/document.h"

#include <stddef.h>
#include <sys/types.h>

#define NCFG_OPENCONNECT_PATH_MAX     512
#define NCFG_OPENCONNECT_SAID_MAX     400
/* The name of the holder, its argv[0], which multicall.c knows it by. */
#define NCFG_OPENCONNECT_PROGRAM_NAME "netcfgd-openconnect"
/* A program to start in openconnect's place, for a test. */
#define NCFG_OPENCONNECT_PROGRAM_ENV  "NCFG_OPENCONNECT"

/* IFACE's file with SUFFIX, ".conf" and the others above. */
int ncfg_openconnect_path(const char *run, const char *iface, const char *suffix, char *out,
    size_t out_size, char *err, size_t err_size);

/* What openconnect is started from, or NULL with the reason in ERR: a value with a control
 * character in it would be read as an option of its own, and is refused. */
char *ncfg_openconnect_config_text(const char *run, const char *iface,
    const ncfg_openconnect_config_t *config, char *err, size_t err_size);

/*
 * Keep SESSION, a person's sign-in to the VPN on IFACE, for the start after this: COOKIE, and
 * SERVER, where openconnect was when it was given one. Refused where that is no server of
 * CONFIG's: its own, or one beside it in the same domain, which is where a workplace with
 * several sends people on to.
 */
int ncfg_openconnect_session_put(const char *run, const char *iface, const ncfg_openconnect_config_t *config,
    const char *server, const char *cookie, char *err, size_t err_size);

/* The script openconnect calls with each change of the tunnel. */
char *ncfg_openconnect_report_script(const char *iface, const char *report, const char *state,
    char *err, size_t err_size);

/*
 * Why a try ended, from LOG, what openconnect said in it, and whether the tunnel had been
 * up: 1 where it is to be tried again, 0 where somebody has to do something first. SAID is
 * the sentence for whoever that is.
 */
int ncfg_openconnect_ending(const char *log, int was_up, char *said, size_t said_size);

/* PASSWORD is NULL for a login by certificate alone. SELF is the image the holder is, and
 * PROGRAM openconnect; NULL is this program and the one installed. */
int   ncfg_openconnect_start(const char *run, const char *iface, const ncfg_openconnect_config_t *config,
      const char *password, const char *report, const char *self, const char *program, char *err,
      size_t err_size);
int   ncfg_openconnect_stop(const char *run, const char *iface, const char *report, char *err,
      size_t err_size);
pid_t ncfg_openconnect_running_pid(const char *run, const char *iface);

/* The first line of its state, or 0. */
int ncfg_openconnect_state(const char *run, const char *iface, char *out, size_t out_size);

/* Whether the running one was started from CONFIG, and from PASSWORD: 1, 0, or -1 where it
 * cannot be told, its files not being there or not this caller's to read. */
int ncfg_openconnect_config_current(const char *run, const char *iface,
    const ncfg_openconnect_config_t *config);
int ncfg_openconnect_password_current(const char *run, const char *iface, const char *password);

/* The holder: CONFIG PID PROGRAM, as ncfg_openconnect_start runs it. */
int ncfg_openconnect_main(int argc, char **argv);

#endif /* NCFG_OPENCONNECT_H */
