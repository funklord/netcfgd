/*
 * ncfg_ovpn.h -- an OpenVPN file, taken in whole as netcfgd's configuration.
 *
 * WHY THIS EXISTS
 *   An `.ovpn` had to lie on the machine already, at a path somebody typed,
 *   which a phone or an operator somewhere else has no way to arrange. This
 *   turns one into what `ncfg tunnel add` and the window send: the file as a
 *   secret of the tunnel's name, since it usually holds a private key, and a
 *   drop-in that names it (project.md 10.1157).
 *
 * WHAT IS READ OF IT
 *   Nothing for meaning: the file is its author's and goes to openvpn as it
 *   came (doc/decision/0046). But openvpn runs as root and its file can have it
 *   run a program, load a library, or read and write any file, and choosing
 *   those is for uid 0 on the machine itself (0327). So a file netcfgd keeps is
 *   held to a list of directives that do none of it, and a word that is not on
 *   the list is refused, whoever sent it. netcfgd asks before each start, which
 *   is the check that counts; here it is asked early, so as to say why.
 */
#ifndef NCFG_OVPN_H
#define NCFG_OVPN_H

#include "ncfg_wgquick.h"

/* What a file is held to: more than any with its certificates inline. */
#define NCFG_OVPN_MAX 65536u

/* Whether TEXT is OpenVPN's rather than a `wg-quick` file. */
int ncfg_ovpn_is(const char *text);

/* Whether it has openvpn ask for a name and a password, which a daemon cannot. */
int ncfg_ovpn_asks_login(const char *text);

/*
 * Whether the LENGTH bytes of TEXT hold nothing but what a kept file may. 0 with
 * the first line that does and what to do about it, and the numbers of others.
 * A line is never quoted, and its first word only where it is one of openvpn's.
 */
int ncfg_ovpn_allowed(const char *text, size_t length, char *err, size_t err_size);

/*
 * TEXT without the lines it is refused for and the tunnel does without -- its
 * scripts for DNS and routes, which netcfgd sets, and openvpn's log and process,
 * which it keeps -- with LEFT_OUT naming each, so that somebody can be asked.
 * NULL where there is none, or where the rest is refused all the same. The
 * caller's to wipe and free: it holds what the file held.
 */
char *ncfg_ovpn_without(const char *text, char *left_out, size_t size);

/*
 * TEXT as the tunnel NAME, switched off like a `wg-quick` one, and freed as one
 * is, by `ncfg_wgquick_free`. USERNAME and PASSWORD are both NULL, or both what
 * the server knows somebody by. 0 with a reason, which never quotes the file.
 */
int ncfg_ovpn_take(const char *name, const char *text, const char *username, const char *password,
    ncfg_wgquick_t *out, char *err, size_t err_size);

#endif /* NCFG_OVPN_H */
