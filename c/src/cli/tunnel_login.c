/*
 * tunnel_login.c -- `ncfg tunnel login IFACE`: a person signs in to a workplace's VPN
 * (project.md 10.1217).
 *
 * openconnect asks on this terminal, or in this person's browser, whatever the workplace
 * asks for: a password, a code from a phone, a web page. It is run as them and without any
 * rights of its own, ends with the session's cookie, and the daemon takes that from here
 * and holds the tunnel. The password goes nowhere but to the server.
 *
 * The window runs this same command, with pipes for a terminal.
 */
#include "ncfg/cli.h"

#include "../backend/backend_internal.h"
#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/openconnect.h"
#include "subcommand_internal.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define PRINTED_MAX 16384u
#define ARGS_MAX    12u

/* openconnect with ARGV, what it prints in OUT; its questions go to whoever is here. 1 where
 * it ended well. */
static int asked(char *const *argv, char *out, size_t out_size, char *err, size_t err_size)
{
	int     printed[2];
	int     status = 0;
	size_t  used = 0;
	ssize_t got;
	pid_t   child;

	if (pipe(printed) != 0 || (child = fork()) < 0) {
		ncfg_error_set(err, err_size, "%s could not be started: %s", argv[0], strerror(errno));
		return 0;
	}
	if (child == 0) {
		/* It may be waiting for a browser, and nobody is left to hear of it. */
		(void)prctl(PR_SET_PDEATHSIG, SIGTERM);
		(void)dup2(printed[1], STDOUT_FILENO);
		(void)close(printed[0]);
		(void)close(printed[1]);
		execv(argv[0], argv);
		(void)fprintf(stderr, "ncfg: %s: %s\n", argv[0], strerror(errno));
		_exit(127);
	}
	(void)close(printed[1]);
	while ((got = read(printed[0], out + used, out_size - used - 1u)) > 0 || (got < 0 && errno == EINTR)) {
		used += got > 0 ? (size_t)got : 0u;
		if (used + 1u >= out_size) {
			break;
		}
	}
	out[used] = '\0';
	(void)close(printed[0]);
	while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		ncfg_error_set(err, err_size, "not signed in; openconnect says why above");
		return 0;
	}
	return 1;
}

/* The value of NAME='VALUE' in PRINTED, or NULL. */
static char *value_of(const char *printed, const char *name)
{
	const size_t length = strlen(name);
	const char  *line = printed;

	while (line) {
		if (strncmp(line, name, length) == 0 && line[length] == '=' && line[length + 1u] == '\'') {
			const char *from = line + length + 2u;

			return strndup(from, strcspn(from, "'\n"));
		}
		line = strchr(line, '\n');
		line = line ? line + 1 : NULL;
	}
	return NULL;
}

/* "--NAME=VALUE" into ARGV's next place, where there is a VALUE. */
static void option(char **argv, size_t *count, const char *name, const char *value)
{
	char *text;

	if (!value || *count + 1u >= ARGS_MAX) {
		return;
	}
	text = malloc(strlen(name) + strlen(value) + 4u);
	if (text) {
		(void)sprintf(text, "--%s=%s", name, value);
		argv[(*count)++] = text;
	}
}

static int sign_in(const ncfg_openconnect_config_t *vpn, const char *program, char **server, char **cookie,
    char *err, size_t err_size)
{
	char  *argv[ARGS_MAX] = { NULL };
	char   printed[PRINTED_MAX];
	char   host[512];
	size_t count = 0;
	size_t at;
	int    ok;

	argv[count++] = strdup(program);
	argv[count++] = strdup("--authenticate");
	option(argv, &count, "protocol", vpn->protocol);
	option(argv, &count, "user", vpn->username);
	option(argv, &count, "authgroup", vpn->group);
	option(argv, &count, "servercert", vpn->server_pin);
	option(argv, &count, "cafile", vpn->ca_cert);
	/* root's to read as a rule, and then openconnect says that the server wants one. */
	if (vpn->client_cert && access(vpn->private_key ? vpn->private_key : vpn->client_cert, R_OK) == 0) {
		option(argv, &count, "certificate", vpn->client_cert);
		option(argv, &count, "sslkey", vpn->private_key);
	}
	argv[count++] = strdup(vpn->server);
	for (at = 0, ok = 1; at < count; at++) {
		ok = ok && argv[at];
	}
	if (!ok) {
		ncfg_error_set(err, err_size, "out of memory");
	}
	ok = ok && asked(argv, printed, sizeof(printed), err, err_size);
	for (at = 0; at < count; at++) {
		free(argv[at]);
	}
	if (ok) {
		*cookie = value_of(printed, "COOKIE");
		*server = value_of(printed, "CONNECT_URL");
		if (!*server) {
			/* Before openconnect 9, the host alone with its port. */
			char *name = value_of(printed, "HOST");

			if (name) {
				(void)snprintf(host, sizeof(host), "https://%s/", name);
				*server = strdup(host);
			}
			free(name);
		}
		if (!*cookie || !*server) {
			ncfg_error_set(err, err_size, "openconnect ended well and named no session, so there is "
			    "nothing to bring the VPN up by");
			ok = 0;
		}
	}
	explicit_bzero(printed, sizeof(printed));
	return ok;
}

int ncfg_cli_tunnel_login(const ncfg_cli_options_t *options, const char *interface, char *err, size_t err_size)
{
	char                 socket_path[NCFG_CLI_PATH_MAX];
	ncfg_document_t     *document = NULL;
	const ncfg_device_t *device;
	ncfg_proto_request_t request;
	const char          *named = getenv(NCFG_OPENCONNECT_PROGRAM_ENV);
	char                *program = NULL;
	char                *server = NULL;
	char                *cookie = NULL;
	int                  ok = 0;

	if (!ncfg_cli_daemon_socket(options, socket_path, sizeof(socket_path)) ||
	    !ncfg_cli_daemon_listening(socket_path)) {
		ncfg_error_set(err, err_size, "netcfgd is not running here, and it is what holds the VPN once you "
		    "have signed in");
		return 0;
	}
	if (!ncfg_cli_current(options, &document, err, err_size)) {
		return 0;
	}
	device = document ? ncfg_document_device(document, interface) : NULL;
	program = named && named[0] ? strdup(named) : ncfg_backend_find_program("openconnect");
	if (!device || device->kind.kind != NCFG_KIND_OPENCONNECT) {
		ncfg_error_set(err, err_size, "%s is not an `openconnect` VPN, which is the kind a person signs in "
		    "to", interface);
	} else if (!program) {
		ncfg_error_set(err, err_size, "no openconnect here to sign in with: it is in the openconnect "
		    "package");
	} else if (sign_in(&device->kind.openconnect, program, &server, &cookie, err, err_size)) {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_TUNNEL_SET;
		request.u.tunnel_set.interface = ncfg_proto_str(interface);
		request.u.tunnel_set.activate = 1;
		request.u.tunnel_set.server = ncfg_proto_str(server);
		request.u.tunnel_set.cookie = ncfg_proto_str(cookie);
		ncfg_log_emitf("cli", NCFG_LOG_VERBOSE, "signed in to the VPN on %s at %s; its session goes to "
		    "netcfgd", interface, server);
		ok = ncfg_cli_ask_ok(socket_path, &request, err, err_size);
	}
	if (ok) {
		ncfg_out_writef("signed in; %s is coming up, and `ncfg status` shows whether it is\n", interface);
	}
	if (cookie) {
		explicit_bzero(cookie, strlen(cookie));
	}
	free(cookie);
	free(server);
	free(program);
	ncfg_document_free(document);
	return ok;
}
