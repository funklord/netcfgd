/*
 * `ncfg login`: who may log in to this machine's networks (10.954).
 *
 * The logins are fuzznet's, not netcfgd's: the holder placed authentication
 * in fuzznet (10.947), and fuzznet keeps them as estate settings, carried to
 * every host and decided on through a partition (its sec 1737). This file is
 * only the operator's spelling of fuzznet's verbs for one audience,
 * `network`, on the daemon's node. fuzznet answers that node's own user --
 * root, where the daemon runs as root -- and whoever holds netcfgd's `root`
 * tier, which the daemon grants them to (`ncfg_main_node_permit_login`).
 *
 *   ncfg login add NAME [vlan=N]   NAME may log in; its stations go to VLAN N
 *   ncfg login password NAME       NAME's password, read as a secret is; only
 *                                  fuzznet's verifier of it is kept
 *   ncfg login remove NAME         the login, and with NAME's last one anywhere
 *                                  the password and certificates
 *   ncfg login list                every login, by principal
 *   ncfg login check NAME          the verdict for NAME and a password read
 *                                  from the terminal, as a station would get
 *   ncfg login certificate add NAME FILE [LABEL]
 *                                  the certificate in FILE is NAME's, on the
 *                                  device LABEL: it logs in with no password
 *   ncfg login certificate list    every one, whose and on what
 *   ncfg login certificate remove SHA256
 *                                  a device lost: refused at its next login
 *   ncfg login authority list      the hosts that may say whether a password
 *                                  is right, and whether each answers
 *   ncfg login authority add HOST  one more, by its key; on the estate's root
 *   ncfg login radius ...          what FreeRADIUS asks (below)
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
 *
 * **A certificate takes two calls**, as FreeRADIUS offers no one place for
 * them. `radius certificate FILE` is its `verify` command, run inside the TLS
 * handshake with the station's certificate in FILE: FreeRADIUS has checked who
 * signed it and until when, and this asks fuzznet whose it is, by the SHA-256
 * of its bytes. A refusal ends the handshake. What it prints is dropped, and
 * the station has not yet proved it holds the key, so the verdict is left
 * beside FILE under the station's address, and `radius certified DIRECTORY`,
 * run once the handshake is done, says it and removes it. hostapd holds one
 * login at a time for an address and every handshake comes by `verify` first,
 * so what is there is always the one that has just finished.
 */
#include "cli_internal.h"
#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/login.h"
#include "ncfg/sha256.h"
#include "ncfg/state.h"
#include "subcommand_internal.h"
#include "ncfg_fuzznet.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* `ncfg login radius`'s exits, as FreeRADIUS's `exec` reads them. */
#define LOGIN_RADIUS_ADMIT  0
#define LOGIN_RADIUS_REFUSE 1
#define LOGIN_RADIUS_FAIL   2

/* NAME, the one word each of these takes, as a principal. */
static int named(const char **rest, size_t count, const char *usage,
    char out[NCFG_LOGIN_PRINCIPAL_MAX + 1u], char *err, size_t err_size)
{
	if (count == 1u && ncfg_login_principal(rest[0], out, NCFG_LOGIN_PRINCIPAL_MAX + 1u)) {
		return 1;
	}
	ncfg_error_set(err, err_size, "`ncfg login %s NAME`", usage);
	return 0;
}

static int login_add(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char attributes[NCFG_LOGIN_ATTRIBUTES_MAX + 1u] = "";
	long vlan;

	if (count < 1u || count > 2u ||
	    !ncfg_login_principal(rest[0], principal, sizeof(principal))) {
		ncfg_error_set(err, err_size, "`ncfg login add NAME [vlan=N]`");
		return 0;
	}
	if (count == 2u && (!ncfg_login_vlan(rest[1], &vlan) || strchr(rest[1], ' ') ||
	        !ncfg_login_with_vlan("", vlan, attributes, sizeof(attributes)))) {
		ncfg_error_set(err, err_size,
		    "`%.*s` is not an attribute netcfgd knows; the only one is vlan=N, N from 1 to 4094",
		    (int)NCFG_CLI_TEXT_MAX, rest[1]);
		return 0;
	}
	if (!ncfg_login_set(socket_path, principal, attributes, err, err_size)) {
		return 0;
	}
	ncfg_out_writef("%s may log in to this estate's networks%s%s\n", principal,
	    attributes[0] ? ", with " : "", attributes);
	return 1;
}

static int login_password(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char  principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char *password = NULL;
	int   kept;

	if (!named(rest, count, "password", principal, err, err_size) ||
	    !ncfg_cli_read_secret("password", &password, err, err_size)) {
		return 0;
	}
	kept = ncfg_login_password(socket_path, principal, password, err, err_size);
	explicit_bzero(password, strlen(password));
	free(password);
	if (kept) {
		ncfg_out_writef("%s's password is set; fuzznet keeps only its verifier\n", principal);
	}
	return kept;
}

static int login_remove(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];

	if (!named(rest, count, "remove", principal, err, err_size) ||
	    !ncfg_login_remove(socket_path, principal, err, err_size)) {
		return 0;
	}
	ncfg_out_writef("%s may no longer log in; a station it has connected is put off within seconds of "
	                "its access point hearing. Their password "
	                "and certificates are gone too, unless they log in to something else\n", principal);
	return 1;
}

static const char *login_cell(const void *list, size_t row, size_t key)
{
	const ncfg_login_t *one = (const ncfg_login_t *)list + row;

	return key == 0u ? one->principal : one->attributes;
}

static const char *certificate_cell(const void *list, size_t row, size_t key)
{
	const ncfg_login_certificate_t *one = (const ncfg_login_certificate_t *)list + row;

	return key == 0u ? one->print : key == 1u ? one->principal : one->label;
}

static int login_list(const char *socket_path, size_t count, int json, char *err, size_t err_size)
{
	ncfg_login_t *logins;
	size_t        found;
	size_t        at;

	if (count != 0u) {
		ncfg_error_set(err, err_size, "`ncfg login list` takes nothing more");
		return 0;
	}
	if (!ncfg_login_list(socket_path, &logins, &found, err, err_size)) {
		return 0;
	}
	if (json) {
		static const char *const names[] = { "principal", "attributes" };
		const int said = ncfg_cli_say_rows("who may log in", names, 2u, found, login_cell, logins,
		    err, err_size);

		free(logins);
		return said;
	}
	if (!found) {
		ncfg_out_writef("nobody may log in to this estate's networks yet; "
		                "`ncfg login add NAME` names somebody\n");
	} else {
		ncfg_out_writef("%-40s %s\n", "PRINCIPAL", "ATTRIBUTES");
	}
	for (at = 0; at < found; at++) {
		ncfg_out_writef("%-40s %s\n", logins[at].principal,
		    logins[at].attributes[0] ? logins[at].attributes : "-");
	}
	free(logins);
	return 1;
}

static int login_check(const char *socket_path, const char **rest, size_t count, char *err,
    size_t err_size)
{
	char                 principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char                *password = NULL;
	ncfg_login_verdict_t verdict;
	int                  decided;

	if (!named(rest, count, "check", principal, err, err_size) ||
	    !ncfg_cli_read_secret("password", &password, err, err_size)) {
		return 0;
	}
	decided = ncfg_login_decide(socket_path, principal, password, &verdict, err, err_size);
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

/* The SHA-256 of the certificate in `path`, in hex. */
static int print_of(const char *path, char out[NCFG_LOGIN_PRINT_TEXT], char *err, size_t err_size)
{
	char          text[16384];
	unsigned char der[sizeof(text)];
	size_t        length;
	FILE         *file = fopen(path, "re");

	if (!file) {
		ncfg_error_set(err, err_size, "cannot read `%.*s`", (int)NCFG_CLI_TEXT_MAX, path);
		return 0;
	}
	length = fread(text, 1u, sizeof(text), file);
	(void)fclose(file);
	length = ncfg_login_certificate_der(text, length, der, sizeof(der));
	if (!length) {
		ncfg_error_set(err, err_size, "`%.*s` holds no certificate: PEM (a `BEGIN CERTIFICATE` "
		    "block) or DER, at most 16 KiB", (int)NCFG_CLI_TEXT_MAX, path);
		return 0;
	}
	ncfg_sha256_hex(der, length, out);
	return 1;
}

static int login_certificate(const char *socket_path, const char **rest, size_t count, int json,
    char *err, size_t err_size)
{
	char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char print[NCFG_LOGIN_PRINT_TEXT];

	if (count == 1u && strcmp(rest[0], "list") == 0) {
		ncfg_login_certificate_t *found;
		size_t                    many;
		size_t                    at;

		if (!ncfg_login_certificate_list(socket_path, &found, &many, err, err_size)) {
			return 0;
		}
		if (json) {
			static const char *const names[] = { "sha256", "principal", "device" };
			const int said = ncfg_cli_say_rows("the certificates", names, 3u, many, certificate_cell,
			    found, err, err_size);

			free(found);
			return said;
		}
		if (!many) {
			ncfg_out_writef("no certificate logs anybody in yet; "
			                "`ncfg login certificate add NAME FILE` adds one\n");
		} else {
			ncfg_out_writef("%-64s  %-24s %s\n", "SHA256", "PRINCIPAL", "DEVICE");
		}
		for (at = 0; at < many; at++) {
			ncfg_out_writef("%-64s  %-24s %s\n", found[at].print, found[at].principal,
			    found[at].label[0] ? found[at].label : "-");
		}
		free(found);
		return 1;
	}
	if (count == 2u && strcmp(rest[0], "remove") == 0) {
		if (strlen(rest[1]) != 64u || strspn(rest[1], "0123456789abcdef") != 64u) {
			ncfg_error_set(err, err_size, "a certificate is removed by its SHA256, 64 digits, as "
			    "`ncfg login certificate list` shows it");
			return 0;
		}
		if (!ncfg_login_certificate_remove(socket_path, rest[1], err, err_size)) {
			return 0;
		}
		ncfg_out_writef("that certificate logs nobody in; a station connected by it is off "
		                "within seconds of its access point hearing\n");
		return 1;
	}
	if ((count == 3u || count == 4u) && strcmp(rest[0], "add") == 0 &&
	    ncfg_login_principal(rest[1], principal, sizeof(principal))) {
		if (!print_of(rest[2], print, err, err_size) ||
		    !ncfg_login_certificate_set(socket_path, principal, print, count == 4u ? rest[3] : "",
		        err, err_size)) {
			return 0;
		}
		ncfg_out_writef("%s logs in by certificate %s\n", principal, print);
		return 1;
	}
	ncfg_error_set(err, err_size,
	    "`ncfg login certificate add NAME FILE [LABEL]`, `list` or `remove SHA256`");
	return 0;
}

/* The reply attributes of a login admitted with `attributes`: hostapd's
 * dynamic_vlan reads these (RFC 3580 sec 3.31), tunnel type 13, medium 6,
 * and the VLAN as text. */
static void say_vlan(const char *attributes)
{
	long vlan;

	if (ncfg_login_vlan(attributes, &vlan)) {
		printf("Tunnel-Type = VLAN\nTunnel-Medium-Type = IEEE-802\n"
		       "Tunnel-Private-Group-Id = \"%ld\"\n", vlan);
	}
}

/* FreeRADIUS's program exits with the verdict, so none of these returns. */
static _Noreturn void radius_undecided(const char *why)
{
	fprintf(stderr, "ncfg login radius: %s\n", why);
	exit(LOGIN_RADIUS_FAIL);
}

/* Where a station's verdict waits between the two calls, and is kept after
 * them: `dir` is FreeRADIUS's own, whose `handshake` both are in. `station` is
 * its address as FreeRADIUS has it. */
static int carried_path(const char *dir, const char *station, char *waiting, char *admitted,
    size_t size)
{
	char *name;

	if (!station || !ncfg_login_admitted_path(dir, station, admitted, size)) {
		return 0;
	}
	(void)snprintf(waiting, size, "%s", admitted);
	name = strrchr(waiting, '/') + 1;
	/* `admitted-` and `carrying-` are as long as each other. */
	memcpy(name, "carrying", 8u);
	return 1;
}

/* A verdict left for the end of the login: who, their attributes, and the
 * certificate it was by, "" for a password. */
static void carry(const char *path, const ncfg_login_verdict_t *verdict, const char *print)
{
	const char *name = strncmp(verdict->principal, "login:", 6u) == 0 ? verdict->principal + 6
	                                                                  : verdict->principal;
	const int   carried = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);

	if (carried < 0 ||
	    dprintf(carried, "%s\n%s\n%s\n", name, verdict->words, print) < 0 || close(carried) != 0) {
		(void)unlink(path);
		radius_undecided("the verdict could not be kept for the end of the login");
	}
}

static void login_radius_certificate(const char *socket_path, const char *file)
{
	char                 directory[512];
	char                 path[600];
	char                 admitted[600];
	char                 print[NCFG_LOGIN_PRINT_TEXT];
	char                 err[NCFG_ERROR_MAX] = "";
	char                *slash;
	ncfg_login_verdict_t verdict;

	if ((size_t)snprintf(directory, sizeof(directory), "%s", file) >= sizeof(directory) ||
	    !(slash = strrchr(directory, '/'))) {
		radius_undecided("the certificate's path is not one");
	}
	*slash = '\0';
	/* FreeRADIUS writes it in `handshake`, in its own directory. */
	slash = strrchr(directory, '/');
	if (slash) {
		*slash = '\0';
	}
	if (!slash || !carried_path(directory, getenv("CALLING_STATION_ID"), path, admitted, sizeof(path))) {
		radius_undecided("no station's address to decide for");
	}
	/* An earlier login's, whatever comes of this one. */
	(void)unlink(path);
	if (!print_of(file, print, err, sizeof(err)) ||
	    !ncfg_login_decide_certificate(socket_path, print, &verdict, err, sizeof(err))) {
		radius_undecided(err);
	}
	if (!verdict.admit) {
		exit(LOGIN_RADIUS_REFUSE);
	}
	carry(path, &verdict, print);
	exit(LOGIN_RADIUS_ADMIT);
}

/* What was carried, said once: to the end of a handshake by certificate, or of
 * a challenge answered. */
static void login_radius_carried(const char *directory, const char *station)
{
	char  path[600];
	char  admitted[600];
	char  name[NCFG_LOGIN_PRINCIPAL_MAX + 2u];
	char  attributes[NCFG_LOGIN_ATTRIBUTES_MAX + 2u];
	char  print[NCFG_LOGIN_PRINT_TEXT + 1u];
	FILE *carried;
	int   whole;

	if (!carried_path(directory, station, path, admitted, sizeof(path)) ||
	    !(carried = fopen(path, "re"))) {
		radius_undecided("nothing was decided for this station");
	}
	whole = fgets(name, sizeof(name), carried) && fgets(attributes, sizeof(attributes), carried) &&
	    fgets(print, sizeof(print), carried);
	(void)fclose(carried);
	/* Kept for the daemon, which puts the station off when the certificate is
	 * taken away (10.958). */
	if (!whole || print[0] == '\n' || rename(path, admitted) != 0) {
		(void)unlink(path);
		(void)unlink(admitted);
	}
	/* The name goes inside FreeRADIUS's quotes; one that could end them is an
	 * estate's odd choice and is not reported rather than passed on. */
	if (!whole) {
		radius_undecided("the verdict kept for this station is cut short");
	}
	name[strcspn(name, "\n")] = '\0';
	attributes[strcspn(attributes, "\n")] = '\0';
	if (!strpbrk(name, "\"\\%`$")) {
		printf("User-Name = \"%s\"\n", name);
	}
	say_vlan(attributes);
	fflush(stdout);
	exit(LOGIN_RADIUS_ADMIT);
}

/*
 * FreeRADIUS's `ntlm_auth`, which is how its MSCHAPv2 asks somebody else
 * whether an answer is right (10.962). `NT_KEY: ` and 16 bytes say it is, and
 * are what it proves the server to the station by; nothing here or there is
 * given what the password could be had from. The rest of the verdict it has no
 * use for, so that is carried to `challenged`.
 */
static void login_radius_challenge(const char *socket_path, const char *const *given)
{
	char                 path[600];
	char                 admitted[600];
	char                 principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char                 err[NCFG_ERROR_MAX] = "";
	ncfg_login_verdict_t verdict;

	if (!carried_path(given[0], given[1], path, admitted, sizeof(path))) {
		radius_undecided("no station's address to decide for");
	}
	(void)unlink(path);
	/* `user=NAME`, or a name beginning `-` would be read as an option. */
	if (strncmp(given[2], "user=", 5u) != 0 ||
	    !ncfg_login_principal(given[2] + 5, principal, sizeof(principal))) {
		exit(LOGIN_RADIUS_REFUSE);
	}
	if (!ncfg_login_decide_challenge(socket_path, principal, given[3], given[4], &verdict, err,
	        sizeof(err))) {
		radius_undecided(err);
	}
	if (!verdict.admit) {
		exit(LOGIN_RADIUS_REFUSE);
	}
	carry(path, &verdict, "");
	printf("NT_KEY: %s\n", verdict.proof);
	explicit_bzero(verdict.proof, sizeof(verdict.proof));
	fflush(stdout);
	exit(LOGIN_RADIUS_ADMIT);
}

/* `directory` FreeRADIUS's own and `station` the address that asks, or NULL
 * for nobody to tell. */
static void login_radius(const char *socket_path, const char *directory, const char *station)
{
	char                 path[600];
	char                 admitted[600];
	const char          *name = getenv("USER_NAME");
	const char          *given = getenv("USER_PASSWORD");
	char                 user[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char                 principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char                 password[NCFG_LOGIN_PASSWORD_MAX + 1u];
	char                 err[NCFG_ERROR_MAX] = "";
	ncfg_login_verdict_t verdict;
	int                  decided;

	if (!name || !given || !unquote(name, user, sizeof(user)) ||
	    !ncfg_login_principal(user, principal, sizeof(principal)) ||
	    !unquote(given, password, sizeof(password))) {
		/* `exec` turns what a refusal prints into the Reply-Message. */
		printf("Reply-Message = \"no name or password to check\"\n");
		exit(LOGIN_RADIUS_REFUSE);
	}
	decided = ncfg_login_decide(socket_path, principal, password, &verdict, err, sizeof(err));
	explicit_bzero(password, sizeof(password));
	if (!decided) {
		radius_undecided(err);
	}
	if (!verdict.admit) {
		exit(LOGIN_RADIUS_REFUSE);
	}
	/* By a password this time, whatever it came with before. */
	if (directory && carried_path(directory, station, path, admitted, sizeof(path))) {
		(void)unlink(admitted);
	}
	say_vlan(verdict.words);
	fflush(stdout);
	exit(LOGIN_RADIUS_ADMIT);
}

/* As fuzznet's own words for how each stands, and how many it did not list: a
 * program is told of the rest, as a person is. */
static int authorities_json(const ncfg_login_authority_t *found, size_t many, size_t counted,
    char *err, size_t err_size)
{
	ncfg_buf_t         out;
	ncfg_json_writer_t writer;
	size_t             at;
	int                said;

	ncfg_buf_init(&out, 0);
	ncfg_json_write_init(&writer, &out);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_key(&writer, "authorities");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < many; at++) {
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "host", found[at].host);
		ncfg_json_write_member_string(&writer, "how", found[at].how);
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_member_int(&writer, "unlisted", counted > many ? (int64_t)(counted - many) : 0);
	ncfg_json_write_member_bool(&writer, "at_hand", ncfg_login_authority_at_hand(found, many));
	ncfg_json_write_object_end(&writer);
	said = ncfg_cli_say_json(&writer, "who may say whether a password is right", err, err_size);
	ncfg_buf_free(&out);
	return said;
}

static int login_authority(const char *socket_path, const char **rest, size_t count, int json,
    char *err, size_t err_size)
{
	if (count == 1u && strcmp(rest[0], "list") == 0) {
		ncfg_login_authority_t *found;
		size_t                  many;
		size_t                  counted;
		size_t                  at;

		if (!ncfg_login_authorities(socket_path, &found, &many, &counted, err, err_size)) {
			return 0;
		}
		if (json) {
			const int said = authorities_json(found, many, counted, err, err_size);

			free(found);
			return said;
		}
		for (at = 0; at < many; at++) {
			ncfg_out_writef("%s  %s\n", found[at].host,
			    strcmp(found[at].how, "here") == 0 ? "this host" :
			    strcmp(found[at].how, "answers") == 0 ? "answers" :
			    strcmp(found[at].how, "away") == 0 ? "did not answer lately" :
			    strcmp(found[at].how, "unmet") == 0 ? "never reached from here" :
			    strcmp(found[at].how, "waiting") == 0 ? "waiting to be sent the passwords" :
			    found[at].how);
		}
		if (counted > many) {
			ncfg_out_writef("and %zu more\n", counted - many);
		}
		if (!ncfg_login_authority_at_hand(found, many)) {
			ncfg_out_writef("none of them can be asked from here now, so nobody can log in by a "
			                "password at this host's access points; certificates still work\n");
		} else if (counted == 1u) {
			ncfg_out_writef("the only one: while it is off, nobody logs in by a password. `ncfg login "
			                "authority add HOST`, on the estate's root, names another\n");
		}
		free(found);
		return 1;
	}
	if (count == 2u && strcmp(rest[0], "add") == 0) {
		if (!ncfg_login_authority_add(socket_path, rest[1], err, err_size)) {
			return 0;
		}
		ncfg_out_writef("%s may say whether a password is right, once it has been sent them\n", rest[1]);
		return 1;
	}
	ncfg_error_set(err, err_size, "`ncfg login authority list`, or `add HOST`, a key as `ncfg hosts` "
	    "lists them");
	return 0;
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
		    "`ncfg login` needs a subcommand: add, password, certificate, remove, list, check, "
		    "authority, radius");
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
		return login_list(socket_path, count - 1u, options->json, err, err_size);
	}
	if (strcmp(positional[0], "check") == 0) {
		return login_check(socket_path, positional + 1, count - 1u, err, err_size);
	}
	if (strcmp(positional[0], "certificate") == 0) {
		return login_certificate(socket_path, positional + 1, count - 1u, options->json, err, err_size);
	}
	if (strcmp(positional[0], "authority") == 0) {
		return login_authority(socket_path, positional + 1, count - 1u, options->json, err, err_size);
	}
	if (strcmp(positional[0], "radius") == 0 && count == 1u) {
		login_radius(socket_path, NULL, NULL);
	}
	if (strcmp(positional[0], "radius") == 0 && count == 4u &&
	    strcmp(positional[1], "password") == 0) {
		login_radius(socket_path, positional[2], positional[3]);
	}
	if (strcmp(positional[0], "radius") == 0 && count == 7u &&
	    strcmp(positional[1], "challenge") == 0) {
		login_radius_challenge(socket_path, positional + 2);
	}
	if (strcmp(positional[0], "radius") == 0 && count == 3u &&
	    strcmp(positional[1], "certificate") == 0) {
		login_radius_certificate(socket_path, positional[2]);
	}
	if (strcmp(positional[0], "radius") == 0 && count == 4u &&
	    (strcmp(positional[1], "certified") == 0 || strcmp(positional[1], "challenged") == 0)) {
		login_radius_carried(positional[2], positional[3]);
	}
	ncfg_error_set(err, err_size, "unknown `ncfg login` subcommand `%.*s`; there are add, "
	    "password, certificate, remove, list, check, authority and radius", (int)NCFG_CLI_TEXT_MAX, positional[0]);
	return 0;
}
