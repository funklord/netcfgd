/*
 * tunnel.c -- `ncfg tunnel add FILE [NAME]` and `ncfg tunnel remove NAME`.
 *
 * A VPN as its provider hands it out, a `wg-quick` file, taken in whole: its keys
 * as secrets and the rest as a drop-in of the tunnel's name (project.md 10.975).
 * Or an OpenVPN one, kept unread as a secret itself (10.1157). What the file
 * becomes is `client/ncfg_wgquick.c`'s and `ncfg_ovpn.c`'s, which the window
 * shares; here is where it is read from and what is put back when it cannot be
 * kept.
 *
 * At the `root` tier, since it writes configuration and credentials. Turning the
 * tunnel on and off afterwards is the `laptop` one's (0329).
 */
#include "ncfg/cli.h"

#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/log.h"
#include "ncfg/secrets.h"
#include "subcommand_internal.h"

#include "../../../client/ncfg_ovpn.h"
#include "../../../client/ncfg_wgquick.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* More than any provider's file, and little enough to hold. */
#define FILE_BYTES_MAX 65536u

/* Store a secret, or take it away where VALUE is NULL; by the daemon where one
 * listens and in the directory where none does, as every other writer here. */
static int secret(const ncfg_cli_options_t *options, const char *name, const char *value,
    char *err, size_t err_size)
{
	char                 socket_path[NCFG_CLI_PATH_MAX];
	char                 config_dir[NCFG_CLI_PATH_MAX];
	char                 said[NCFG_ERROR_MAX] = "";
	ncfg_proto_request_t request;
	int                  ok;

	if (!ncfg_cli_daemon_socket(options, socket_path, sizeof(socket_path))) {
		ncfg_error_set(err, err_size,
		    "the run directory makes a socket path too long to connect to");
		return 0;
	}
	if (ncfg_cli_daemon_listening(socket_path)) {
		memset(&request, 0, sizeof(request));
		if (value) {
			request.kind = NCFG_PROTO_REQ_SECRET_PUT;
			request.u.secret_put.name = ncfg_proto_str(name);
			request.u.secret_put.value = ncfg_proto_str(value);
			request.u.secret_put.replace = (unsigned char)(options->replace ? 1 : 0);
		} else {
			request.kind = NCFG_PROTO_REQ_SECRET_DELETE;
			request.u.name = ncfg_proto_str(name);
		}
		return ncfg_cli_ask_ok(socket_path, &request, err, err_size);
	}
	if (!ncfg_cli_may_write_here(options, socket_path, err, err_size)) {
		return 0;
	}
	(void)ncfg_config_resolve_dir(options->config_dir, config_dir, sizeof(config_dir));
	ok = value ? ncfg_secret_store_put(config_dir, name, value, options->replace, NULL, said,
	        sizeof(said)) : ncfg_secret_store_remove(config_dir, name, said, sizeof(said));
	if (!ok) {
		ncfg_cli_refused_locally(1, said, socket_path, err, err_size);
	}
	return ok;
}

static char *whole_file(const char *path, char *err, size_t err_size)
{
	FILE  *file = strcmp(path, "-") == 0 ? stdin : fopen(path, "re");
	char  *text = calloc(1, FILE_BYTES_MAX + 1u);
	size_t got = 0;

	if (file && text) {
		got = fread(text, 1, FILE_BYTES_MAX + 1u, file);
	}
	if (!file || !text || got == 0u || got > FILE_BYTES_MAX || strlen(text) != got) {
		ncfg_error_set(err, err_size, !file ? "could not read %s" : got == 0u ?
		    "%s is empty" : "%s is no VPN's file: it is longer than 65536 bytes, or not text", path);
		free(text);
		text = NULL;
	}
	if (file && file != stdin) {
		(void)fclose(file);
	}
	return text;
}

/*
 * TEXT, whichever kind it is, as the tunnel NAME. An OpenVPN file that leaves the
 * login to a console is asked about here, there being none behind the daemon.
 */
static int taken_in(const char *name, const char *text, const ncfg_cli_options_t *options,
    int from_stdin, ncfg_wgquick_t *out, char *err, size_t err_size)
{
	const char    *user = options->wifi.identity;
	char          *password = NULL;
	char          *without;
	char           left[256];
	char           why[NCFG_ERROR_MAX] = "";
	volatile char *at;
	int            ok;

	memset(out, 0, sizeof(*out));
	if (!ncfg_ovpn_is(text)) {
		if (user) {
			ncfg_error_set(err, err_size, "--identity is an OpenVPN login's, and this is no "
			    "OpenVPN file");
			return 0;
		}
		return ncfg_wgquick_read(name, text, out, err, err_size);
	}
	ncfg_log_emitf("cli", NCFG_LOG_VERBOSE, "taking %s in as an OpenVPN file of %lu bytes%s", name,
	    (unsigned long)strlen(text), user ? ", with a login" : "");
	/* What netcfgd would refuse to start, said while somebody is here to act on
	 * it; its own look is the one that counts (10.1157). */
	if (!ncfg_ovpn_allowed(text, strlen(text), why, sizeof(why))) {
		without = ncfg_ovpn_without(text, left, sizeof(left));
		if (without && options->tunnel_leave_out) {
			ncfg_log_emitf("cli", NCFG_LOG_INFO, "taking %s in without %s", name, left);
			ok = taken_in(name, without, options, from_stdin, out, err, err_size);
			if (ok && !options->json) {
				ncfg_out_writef("left out: %s\n", left);
			}
		} else {
			ncfg_error_set(err, err_size, "%s%s%s", why, without ? ". Or --leave-out takes it in "
			    "without " : "", without ? left : "");
			ok = 0;
		}
		for (at = without; at && *at; at++) {
			*at = '\0';
		}
		free(without);
		return ok;
	}
	if (!user && ncfg_ovpn_asks_login(text)) {
		ncfg_error_set(err, err_size, "this file has openvpn ask for a name and a password, and "
		    "netcfgd has no console to ask on: give the name with --identity, and the password is "
		    "asked for here and stored");
		return 0;
	}
	if (user && from_stdin) {
		ncfg_error_set(err, err_size, "the password is read from standard input, so with --identity "
		    "the file is given by its path");
		return 0;
	}
	if (user && !ncfg_cli_read_secret("password", &password, err, err_size)) {
		return 0;
	}
	ok = ncfg_ovpn_take(name, text, user, password, out, err, err_size);
	if (password) {
		explicit_bzero(password, strlen(password));
		free(password);
	}
	return ok;
}

static int add(const char **rest, size_t count, const ncfg_cli_options_t *options, char *err,
    size_t err_size)
{
	ncfg_wgquick_t   tunnel;
	ncfg_cli_wrote_t wrote = { 0, 0, NULL, NULL };
	char             name[16];
	char             subject[64];
	char            *text;
	volatile char   *at;
	size_t           stored;
	int              ok;

	if (count == 0u || count > 2u) {
		ncfg_error_set(err, err_size, "usage: ncfg tunnel add FILE [NAME], where FILE is what "
		    "the VPN's provider hands out for WireGuard or OpenVPN, or `-`");
		return 0;
	}
	if (count == 2u ? snprintf(name, sizeof(name), "%s", rest[1]) >= (int)sizeof(name) :
	        !ncfg_wgquick_name_of(rest[0], name, sizeof(name))) {
		ncfg_error_set(err, err_size, "a tunnel's name is at most fifteen letters, digits, `-` and "
		    "`_`: `ncfg tunnel add %.200s NAME` chooses one", rest[0]);
		return 0;
	}
	text = whole_file(rest[0], err, err_size);
	if (!text) {
		return 0;
	}
	ok = taken_in(name, text, options, strcmp(rest[0], "-") == 0, &tunnel, err, err_size);
	for (at = text; *at; at++) {
		*at = '\0';
	}
	free(text);
	if (!ok) {
		return 0;
	}
	/* The keys first, since the configuration is refused without them; and taken
	 * away again if it is refused with them. One that was there before is not
	 * touched without `--replace`, and then is not this command's to remove. */
	for (stored = 0; ok && stored < tunnel.secret_count; stored++) {
		ok = secret(options, tunnel.secrets[stored].name, tunnel.secrets[stored].value, err,
		    err_size);
		if (!ok) {
			break;
		}
	}
	(void)snprintf(subject, sizeof(subject), "`%s`", name);
	ok = ok && ncfg_cli_put_text(name, tunnel.text, options->replace, subject, options, &wrote, err,
	    err_size);
	if (!ok && !options->replace) {
		while (stored > 0u) {
			stored--;
			(void)secret(options, tunnel.secrets[stored].name, NULL, NULL, 0);
		}
	}
	if (ok && options->json) {
		ncfg_out_line("{\"ok\":true}");
	} else if (ok) {
		ncfg_out_writef("%s%s is off: `ncfg tunnel up %s` turns it on%s\n", tunnel.notes, name, name,
		    tunnel.takes_everything ? ", and everything this machine sends then goes through it" : "");
	}
	ncfg_cli_wrote_free(&wrote);
	ncfg_wgquick_free(&tunnel);
	return ok;
}

static int take_away(const char **rest, size_t count, const ncfg_cli_options_t *options, char *err,
    size_t err_size)
{
	ncfg_cli_options_t quiet = *options;
	char               name[16];
	char               other[64];
	char               socket_path[NCFG_CLI_PATH_MAX];
	int                peer;

	if (count != 1u || !ncfg_wgquick_name_of(rest[0], name, sizeof(name)) ||
	    strcmp(name, rest[0]) != 0) {
		ncfg_error_set(err, err_size, "usage: ncfg tunnel remove NAME, for one that `ncfg tunnel "
		    "add` took in");
		return 0;
	}
	/* Off before it is gone: what is in no configuration is taken away by the next
	 * apply and not before, and until then it would go on carrying everything. */
	if (ncfg_cli_daemon_socket(options, socket_path, sizeof(socket_path)) &&
	    ncfg_cli_daemon_listening(socket_path)) {
		ncfg_proto_request_t request;

		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_TUNNEL_SET;
		request.u.tunnel_set.interface = ncfg_proto_str(name);
		if (!ncfg_cli_ask_ok(socket_path, &request, err, err_size)) {
			return 0;
		}
	}
	/* Its switch first: one that names no interface does not compile. */
	quiet.json = 1;
	(void)snprintf(other, sizeof(other), "tunnel-%s", name);
	if (!ncfg_cli_remove_named(other, "its switch", &quiet, NULL, err, err_size) ||
	    !ncfg_cli_remove_named(name, name, options, NULL, err, err_size) ||
	    !secret(options, name, NULL, err, err_size)) {
		return 0;
	}
	(void)snprintf(other, sizeof(other), "%s.login", name);
	if (!secret(options, other, NULL, err, err_size)) {
		return 0;
	}
	/* Absent is success, so each that it can have had is asked for. */
	for (peer = 1; peer <= 64; peer++) {
		(void)snprintf(other, sizeof(other), "%s-psk%d", name, peer);
		if (!secret(options, other, NULL, err, err_size)) {
			return 0;
		}
	}
	if (options->json) {
		ncfg_out_line("{\"ok\":true}");
	} else {
		ncfg_out_writef("it is off and its file and keys are gone; its device goes with the next `ncfg "
		    "apply`\n");
	}
	return 1;
}

int ncfg_cli_tunnel(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	if (count > 0u && strcmp(positional[0], "add") == 0) {
		return add(positional + 1, count - 1u, options, err, err_size);
	}
	if (count > 0u && strcmp(positional[0], "device") == 0) {
		return ncfg_cli_tunnel_device(options, positional + 1, count - 1u, err, err_size);
	}
	return take_away(positional + 1, count - 1u, options, err, err_size);
}
