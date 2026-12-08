/*
 * `ncfg login`: who may log in to this machine's networks (10.954).
 *
 * The logins are fuzznet's, not netcfgd's: the holder placed authentication
 * in fuzznet (10.947), and fuzznet keeps them as estate settings, carried to
 * every host and decided on through a partition (its sec 1737). This file is
 * only the operator's spelling of fuzznet's verbs for one audience,
 * `network`, on the daemon's node, whose user is the only one fuzznet
 * answers -- root, where the daemon runs as root.
 *
 *   ncfg login add NAME [vlan=N]   NAME may log in; its stations go to VLAN N
 *   ncfg login password NAME       NAME's password, read as a secret is; only
 *                                  fuzznet's verifier of it is kept
 *   ncfg login remove NAME         the login and its password, both gone
 *   ncfg login list                every login, by principal
 *   ncfg login check NAME          the verdict for NAME and a password read
 *                                  from the terminal, as a station would get
 *   ncfg login radius              the same, for FreeRADIUS's `exec` (below)
 *
 * NAME without a colon is `login:NAME`, a user this estate keeps and nobody
 * else's; with one it is the principal as fuzznet spells it
 * (`fuzznet:KEYHEX`, `radius:corp`, ...).
 *
 * **netcfgd ends no TLS and speaks no EAP** (0016). A station's 802.1X
 * login ends in FreeRADIUS on the access point's own host -- fuzznet's
 * answer to 10.947's property 7 -- and FreeRADIUS asks `ncfg login radius`
 * only the inner question, a name and a password, through its `exec`
 * module. That reads both from the environment FreeRADIUS gives it
 * (`USER_NAME`, `USER_PASSWORD`), never from argv, which every user of the
 * machine can read; prints the reply attributes a `vlan=N` login carries, as
 * `exec` reads them; and exits 0 to admit, 1 to refuse, 2 when nothing could
 * be decided -- `exec`'s ok, reject and fail.
 */
#include "cli_internal.h"
#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/state.h"
#include "subcommand_internal.h"
#include "ncfg_fuzznet.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The audience netcfgd answers for: fuzznet's `fuzznet.auth/network`. */
#define LOGIN_AUDIENCE "network"

/* fuzznet's FZN_AUTH_PRINCIPAL_MAX and FZN_AUTH_PASSWORD_MAX (node/auth.h). */
#define LOGIN_PRINCIPAL_MAX (16u + 1u + 96u)
#define LOGIN_PASSWORD_MAX  128u

/* How long a verdict may take: a relayed one crosses the estate (fuzznet's
 * stage 2), and hostapd's RADIUS client waits 3 s per try by default. */
#define LOGIN_WAIT_MS 2500

/* `ncfg login radius`'s exits, as FreeRADIUS's `exec` reads them. */
#define LOGIN_RADIUS_ADMIT  0
#define LOGIN_RADIUS_REFUSE 1
#define LOGIN_RADIUS_FAIL   2

/* NAME as fuzznet's principal: `login:NAME` unless it names its source. */
static int principal_of(const char *name, char *out, size_t out_size)
{
	int length;

	if (name[0] == '\0') {
		return 0;
	}
	length = strchr(name, ':') ? snprintf(out, out_size, "%s", name)
	                           : snprintf(out, out_size, "login:%s", name);
	return length > 0 && (size_t)length < out_size && (size_t)length <= LOGIN_PRINCIPAL_MAX;
}

/* `vlan=N`, the one attribute netcfgd gives a meaning: 1 with N, else 0. */
static int vlan_of(const char *attributes, long *vlan)
{
	const char *at = attributes;
	char       *end;

	while (at && *at) {
		while (*at == ' ') {
			at++;
		}
		if (strncmp(at, "vlan=", 5u) == 0) {
			*vlan = strtol(at + 5, &end, 10);
			return end != at + 5 && (*end == '\0' || *end == ' ') && *vlan >= 1 &&
			    *vlan <= 4094;
		}
		at = strchr(at, ' ');
	}
	return 0;
}

static int ask(const char *socket_path, const char *line, char *reply, size_t reply_size,
    char *err, size_t err_size)
{
	char why[256];
	int  silent = 0;

	why[0] = '\0';
	if (!ncfg_fuzznet_ask(socket_path, line, reply, reply_size, LOGIN_WAIT_MS, &silent, why,
	        sizeof(why))) {
		ncfg_error_set(err, err_size, "%s", why[0] ? why
		    : "the daemon's fuzznet node did not answer; is netcfgd running?");
		return 0;
	}
	return 1;
}

/* A reply that is not `ok`, as the operator's sentence. */
static int refused(const char *reply, char *err, size_t err_size)
{
	if (strncmp(reply, "denied ", 7u) == 0) {
		ncfg_error_set(err, err_size,
		    "fuzznet keeps the logins for its node's own user: run this as the user "
		    "netcfgd runs as (%s)", reply + 7);
		return 0;
	}
	ncfg_error_set(err, err_size, "fuzznet refused: %s", reply);
	return 0;
}

static int login_add(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char   principal[LOGIN_PRINCIPAL_MAX + 1u];
	char   escaped[3u * LOGIN_PRINCIPAL_MAX + 1u];
	char   attributes[160];
	char   escaped_attributes[3u * sizeof(attributes)];
	char   line[NCFG_FUZZNET_REQUEST_MAX];
	char   reply[512];
	size_t which;
	size_t used = 0;
	long   vlan;
	int    length;

	if (count < 1u || !principal_of(rest[0], principal, sizeof(principal))) {
		ncfg_error_set(err, err_size, "`ncfg login add NAME [vlan=N]`");
		return 0;
	}
	attributes[0] = '\0';
	for (which = 1; which < count; which++) {
		if (!vlan_of(rest[which], &vlan)) {
			ncfg_error_set(err, err_size,
			    "`%.*s` is not an attribute netcfgd knows; the only one is vlan=N, "
			    "N from 1 to 4094", (int)NCFG_CLI_TEXT_MAX, rest[which]);
			return 0;
		}
		length = snprintf(attributes + used, sizeof(attributes) - used, "%svlan=%ld",
		    used ? " " : "", vlan);
		if (length < 0 || (size_t)length >= sizeof(attributes) - used) {
			ncfg_error_set(err, err_size, "the attributes do not fit");
			return 0;
		}
		used += (size_t)length;
	}
	if (!ncfg_fuzznet_escape(principal, escaped, sizeof(escaped)) ||
	    !ncfg_fuzznet_escape(attributes, escaped_attributes, sizeof(escaped_attributes))) {
		ncfg_error_set(err, err_size, "that login does not fit in a request to fuzznet");
		return 0;
	}
	length = snprintf(line, sizeof(line), "set login " LOGIN_AUDIENCE " %s%s%s", escaped,
	    used ? " " : "", escaped_attributes);
	if (length < 0 || (size_t)length >= sizeof(line)) {
		ncfg_error_set(err, err_size, "that login does not fit in a request to fuzznet");
		return 0;
	}
	if (!ask(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok", 2u) != 0) {
		return refused(reply, err, err_size);
	}
	ncfg_out_writef("%s may log in to this estate's networks%s%s\n", principal,
	    used ? ", with " : "", attributes);
	return 1;
}

static int login_password(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char  principal[LOGIN_PRINCIPAL_MAX + 1u];
	char  escaped[3u * LOGIN_PRINCIPAL_MAX + 1u];
	char  escaped_password[3u * LOGIN_PASSWORD_MAX + 1u];
	char  line[NCFG_FUZZNET_REQUEST_MAX];
	char  reply[512];
	char *password = NULL;
	int   fits;
	int   length;
	int   answered;

	if (count != 1u || !principal_of(rest[0], principal, sizeof(principal))) {
		ncfg_error_set(err, err_size, "`ncfg login password NAME`");
		return 0;
	}
	if (!ncfg_cli_read_secret("password", &password, err, err_size)) {
		return 0;
	}
	fits = password[0] != '\0' && strlen(password) <= LOGIN_PASSWORD_MAX &&
	    ncfg_fuzznet_escape(principal, escaped, sizeof(escaped)) &&
	    ncfg_fuzznet_escape(password, escaped_password, sizeof(escaped_password));
	explicit_bzero(password, strlen(password));
	free(password);
	length = fits ? snprintf(line, sizeof(line), "set login-password %s %s", escaped,
	                    escaped_password)
	              : -1;
	explicit_bzero(escaped_password, sizeof(escaped_password));
	if (length < 0 || (size_t)length >= sizeof(line)) {
		explicit_bzero(line, sizeof(line));
		ncfg_error_set(err, err_size, "a password is 1 to %u bytes",
		    (unsigned)LOGIN_PASSWORD_MAX);
		return 0;
	}
	answered = ask(socket_path, line, reply, sizeof(reply), err, err_size);
	explicit_bzero(line, sizeof(line));
	if (!answered) {
		return 0;
	}
	if (strncmp(reply, "ok", 2u) != 0) {
		return refused(reply, err, err_size);
	}
	ncfg_out_writef("%s's password is set; fuzznet keeps only its verifier\n", principal);
	return 1;
}

static int login_remove(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char principal[LOGIN_PRINCIPAL_MAX + 1u];
	char escaped[3u * LOGIN_PRINCIPAL_MAX + 1u];
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[512];

	if (count != 1u || !principal_of(rest[0], principal, sizeof(principal)) ||
	    !ncfg_fuzznet_escape(principal, escaped, sizeof(escaped))) {
		ncfg_error_set(err, err_size, "`ncfg login remove NAME`");
		return 0;
	}
	/* The login first: once it is gone nobody is admitted, whatever happens
	 * to the password after. */
	(void)snprintf(line, sizeof(line), "remove login " LOGIN_AUDIENCE " %s", escaped);
	if (!ask(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok", 2u) != 0) {
		return refused(reply, err, err_size);
	}
	(void)snprintf(line, sizeof(line), "remove login-password %s", escaped);
	if (!ask(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok", 2u) != 0) {
		return refused(reply, err, err_size);
	}
	ncfg_out_writef("%s may no longer log in, and its password is gone\n", principal);
	return 1;
}

/* One `PRINCIPAL,ATTRIBUTES` of a list, both escaped, as a line. */
static void list_row(const char *row, size_t length, int *printed)
{
	const char *comma = memchr(row, ',', length);
	char        principal[LOGIN_PRINCIPAL_MAX + 1u];
	char        attributes[192];
	long        got;

	if (!comma) {
		return;
	}
	got = ncfg_fuzznet_unescape(row, (size_t)(comma - row), principal, sizeof(principal) - 1u);
	if (got < 0) {
		return;
	}
	principal[got] = '\0';
	length -= (size_t)(comma - row) + 1u;
	if (length == 1u && comma[1] == '-') {
		attributes[0] = '\0';
	} else {
		got = ncfg_fuzznet_unescape(comma + 1, length, attributes, sizeof(attributes) - 1u);
		if (got < 0) {
			return;
		}
		attributes[got] = '\0';
	}
	if (!*printed) {
		ncfg_out_writef("%-40s %s\n", "PRINCIPAL", "ATTRIBUTES");
		*printed = 1;
	}
	ncfg_out_writef("%-40s %s\n", principal, attributes[0] ? attributes : "-");
}

static int login_list(const char *socket_path, size_t count, char *err, size_t err_size)
{
	char          line[64];
	char          reply[4096];
	unsigned long from = 0;
	unsigned long first;
	unsigned long shown;
	int           more = 1;
	int           printed = 0;
	int           skip;

	if (count != 0u) {
		ncfg_error_set(err, err_size, "`ncfg login list` takes nothing more");
		return 0;
	}
	while (more) {
		const char *at;

		(void)snprintf(line, sizeof(line), "list login " LOGIN_AUDIENCE " %lu", from);
		if (!ask(socket_path, line, reply, sizeof(reply), err, err_size)) {
			return 0;
		}
		if (sscanf(reply, "ok %lu %lu %d%n", &first, &shown, &more, &skip) != 3) {
			return refused(reply, err, err_size);
		}
		at = reply + skip;
		while (*at == ' ') {
			const char *end;

			at++;
			end = strchr(at, ' ');
			list_row(at, end ? (size_t)(end - at) : strlen(at), &printed);
			at = end ? end : at + strlen(at);
		}
		if (shown == 0u) {
			break;
		}
		from = first + shown;
	}
	if (!printed) {
		ncfg_out_writef("nobody may log in to this estate's networks yet; "
		                "`ncfg login add NAME` names somebody\n");
	}
	return 1;
}

/*
 * The verdict for `principal` and `password`, into `verdict` (`admit` or
 * `refuse`), the principal admitted, its attributes or the refusal's words.
 * 0 with `err` set where nothing was decided.
 */
typedef struct {
	int  admit;
	char principal[LOGIN_PRINCIPAL_MAX + 1u];
	char source[16];
	char words[192];
} login_verdict_t;

static int decide(const char *socket_path, const char *principal, const char *password,
    login_verdict_t *verdict, char *err, size_t err_size)
{
	char escaped[3u * LOGIN_PRINCIPAL_MAX + 1u];
	char escaped_password[3u * LOGIN_PASSWORD_MAX + 1u];
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[1024];
	char first[3u * LOGIN_PRINCIPAL_MAX + 1u];
	char second[3u * 192u + 1u];
	char third[80];
	char fourth[3u * 192u + 1u];
	int  length;
	int  answered;
	int  words;
	long got;

	memset(verdict, 0, sizeof(*verdict));
	if (strlen(password) == 0u || strlen(password) > LOGIN_PASSWORD_MAX ||
	    !ncfg_fuzznet_escape(principal, escaped, sizeof(escaped)) ||
	    !ncfg_fuzznet_escape(password, escaped_password, sizeof(escaped_password))) {
		explicit_bzero(escaped_password, sizeof(escaped_password));
		ncfg_error_set(err, err_size, "a password is 1 to %u bytes",
		    (unsigned)LOGIN_PASSWORD_MAX);
		return 0;
	}
	length = snprintf(line, sizeof(line), "ask login " LOGIN_AUDIENCE " password %s %s",
	    escaped, escaped_password);
	explicit_bzero(escaped_password, sizeof(escaped_password));
	if (length < 0 || (size_t)length >= sizeof(line)) {
		explicit_bzero(line, sizeof(line));
		ncfg_error_set(err, err_size, "that login does not fit in a request to fuzznet");
		return 0;
	}
	answered = ask(socket_path, line, reply, sizeof(reply), err, err_size);
	explicit_bzero(line, sizeof(line));
	if (!answered) {
		return 0;
	}
	/* `ok admit PRINCIPAL SOURCE DECIDER ATTRIBUTES` or
	 * `ok refuse WHY DECIDER`, the escaped words `-` when empty. */
	if (strncmp(reply, "ok admit ", 9u) == 0) {
		words = sscanf(reply + 9, "%339s %15s %79s %576s", first, verdict->source, third,
		    fourth);
		if (words != 4) {
			return refused(reply, err, err_size);
		}
		got = ncfg_fuzznet_unescape(first, strlen(first), verdict->principal,
		    sizeof(verdict->principal) - 1u);
		if (got < 0) {
			return refused(reply, err, err_size);
		}
		verdict->principal[got] = '\0';
		got = strcmp(fourth, "-") == 0 ? 0
		    : ncfg_fuzznet_unescape(fourth, strlen(fourth), verdict->words,
		          sizeof(verdict->words) - 1u);
		if (got < 0) {
			return refused(reply, err, err_size);
		}
		verdict->words[got] = '\0';
		verdict->admit = 1;
		return 1;
	}
	if (strncmp(reply, "ok refuse ", 10u) == 0) {
		if (sscanf(reply + 10, "%576s", second) != 1) {
			return refused(reply, err, err_size);
		}
		got = strcmp(second, "-") == 0 ? 0
		    : ncfg_fuzznet_unescape(second, strlen(second), verdict->words,
		          sizeof(verdict->words) - 1u);
		if (got < 0) {
			return refused(reply, err, err_size);
		}
		verdict->words[got] = '\0';
		return 1;
	}
	return refused(reply, err, err_size);
}

static int login_check(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char            principal[LOGIN_PRINCIPAL_MAX + 1u];
	char           *password = NULL;
	login_verdict_t verdict;
	int             decided;

	if (count != 1u || !principal_of(rest[0], principal, sizeof(principal))) {
		ncfg_error_set(err, err_size, "`ncfg login check NAME`");
		return 0;
	}
	if (!ncfg_cli_read_secret("password", &password, err, err_size)) {
		return 0;
	}
	decided = decide(socket_path, principal, password, &verdict, err, err_size);
	explicit_bzero(password, strlen(password));
	free(password);
	if (!decided) {
		return 0;
	}
	if (!verdict.admit) {
		ncfg_error_set(err, err_size, "%s would be refused: %s", principal,
		    verdict.words[0] ? verdict.words : "fuzznet gave no reason");
		return 0;
	}
	ncfg_out_writef("%s would be admitted, from %s%s%s\n", verdict.principal, verdict.source,
	    verdict.words[0] ? ", with " : "", verdict.words);
	return 1;
}

/*
 * FreeRADIUS quotes a value it puts in the environment when its `exec`
 * module says `shell_escape = yes`: `"..."` with `\"` and `\\` inside. Taken
 * off here so that either setting works; a value without the quotes is used
 * as it is.
 */
static int unquote(const char *value, char *out, size_t out_size)
{
	size_t length = strlen(value);
	size_t at = 0;
	size_t which;

	if (length < 2u || value[0] != '"' || value[length - 1u] != '"') {
		if (length >= out_size) {
			return 0;
		}
		memcpy(out, value, length + 1u);
		return 1;
	}
	for (which = 1; which + 1u < length; which++) {
		if (value[which] == '\\' && which + 2u < length) {
			which++;
		}
		if (at + 1u >= out_size) {
			return 0;
		}
		out[at++] = value[which];
	}
	out[at] = '\0';
	return 1;
}

/* `ncfg login radius`: its exit is the verdict, so it never returns. */
static void login_radius(const char *socket_path)
{
	const char     *name = getenv("USER_NAME");
	const char     *given = getenv("USER_PASSWORD");
	char            user[LOGIN_PRINCIPAL_MAX + 1u];
	char            principal[LOGIN_PRINCIPAL_MAX + 1u];
	char            password[LOGIN_PASSWORD_MAX + 1u];
	char            err[NCFG_ERROR_MAX];
	login_verdict_t verdict;
	long            vlan;
	int             decided;

	if (!name || !given || !unquote(name, user, sizeof(user)) ||
	    !principal_of(user, principal, sizeof(principal)) ||
	    !unquote(given, password, sizeof(password))) {
		/* `exec` turns what a refusal prints into the Reply-Message. */
		printf("Reply-Message = \"no name or password to check\"\n");
		exit(LOGIN_RADIUS_REFUSE);
	}
	err[0] = '\0';
	decided = decide(socket_path, principal, password, &verdict, err, sizeof(err));
	explicit_bzero(password, sizeof(password));
	if (!decided) {
		fprintf(stderr, "ncfg login radius: %s\n", err);
		exit(LOGIN_RADIUS_FAIL);
	}
	if (!verdict.admit) {
		exit(LOGIN_RADIUS_REFUSE);
	}
	/* The attributes hostapd's dynamic_vlan reads (RFC 3580 sec 3.31): its
	 * tunnel type 13, medium 6, and the VLAN as text. */
	if (vlan_of(verdict.words, &vlan)) {
		printf("Tunnel-Type = VLAN\nTunnel-Medium-Type = IEEE-802\n"
		       "Tunnel-Private-Group-Id = \"%ld\"\n", vlan);
	}
	fflush(stdout);
	exit(LOGIN_RADIUS_ADMIT);
}

int ncfg_cli_login(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	char run_dir[NCFG_CLI_TEXT_MAX];
	char socket_path[1100];

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (!ncfg_fuzznet_daemon_socket(run_dir, socket_path, sizeof(socket_path))) {
		ncfg_error_set(err, err_size, "the daemon's fuzznet socket path does not fit");
		return 0;
	}
	if (count == 0u) {
		ncfg_error_set(err, err_size,
		    "`ncfg login` needs a subcommand: add, password, remove, list, check, radius");
		return 0;
	}
	if (strcmp(positional[0], "add") == 0) {
		return login_add(socket_path, positional + 1, count - 1u, err, err_size);
	}
	if (strcmp(positional[0], "password") == 0) {
		return login_password(socket_path, positional + 1, count - 1u, err, err_size);
	}
	if (strcmp(positional[0], "remove") == 0) {
		return login_remove(socket_path, positional + 1, count - 1u, err, err_size);
	}
	if (strcmp(positional[0], "list") == 0) {
		return login_list(socket_path, count - 1u, err, err_size);
	}
	if (strcmp(positional[0], "check") == 0) {
		return login_check(socket_path, positional + 1, count - 1u, err, err_size);
	}
	if (strcmp(positional[0], "radius") == 0 && count == 1u) {
		login_radius(socket_path);
	}
	ncfg_error_set(err, err_size, "unknown `ncfg login` subcommand `%.*s`; there are add, "
	    "password, remove, list, check and radius", (int)NCFG_CLI_TEXT_MAX, positional[0]);
	return 0;
}
