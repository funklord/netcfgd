/*
 * visitor.c -- `ncfg visitor`, who from outside the estate may log in to this
 * machine, and `ncfg visit`, logging in to somebody else's (project.md 10.1049).
 *
 * The logins and the grants are fuzznet's (10.1047); these are the operator's
 * words for them, so that a machine with netcfgd and no other fuzznet program can
 * let somebody in, and somebody with netcfgd alone can go there.
 *
 *   ncfg visitor                     everybody who may visit, and what each may do
 *   ncfg visitor let NAME [TIER]     NAME may: view (unless said), laptop or admin
 *   ncfg visitor forbid NAME         and no longer
 *   ncfg visitor code [new]          what a visitor finds this machine by
 *   ncfg visitor address [WHERE]     where people outside find it, "HOST PORT"
 *   ncfg visitor hand-over ...       the daemon's own, for its `visitor_let`
 *
 *   ncfg visit                       where this user was let in before
 *   ncfg visit CODE|MACHINE [NAME]   log in there, for as long as this runs
 *   ncfg visit name MACHINE [NAME]   what to call it, which `--at` takes
 *   ncfg visit forget MACHINE        no longer remembered
 *
 * **A visit lasts as long as `ncfg visit` runs**: it lives in this user's host,
 * which stops with its last client (0315), and a login kept past the person who
 * typed it would be one nobody remembers is open.
 */
#include "cli_internal.h"
#include "ncfg/base.h"
#include "ncfg/node.h"
#include "ncfg/plan.h"
#include "ncfg/state.h"
#include "ncfg/visit.h"
#include "subcommand_internal.h"
#include "ncfg_fuzznet.h"

#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const char *const tier_words[] = { "none", "view", "laptop", "admin" };

/* `login:al` as the person typed it, which is how they give it to somebody. */
static const char *short_name(const char *principal)
{
	return strncmp(principal, "login:", 6) == 0 ? principal + 6 : principal;
}

/* What opening the way for a visitor came to. */
typedef struct {
	int  read;   /* the configuration compiled, without which none of this is known */
	int  here;   /* how far netcfgd let a visitor go before */
	int  raised; /* 1 far enough now, 2 the block is the operator's own, 0 not, with `why` */
	int  served; /* the port they come in by */
	int  passes; /* netcfgd's own firewall lets them */
	char why[NCFG_ERROR_MAX];
} doorway_t;

/* What netcfgd itself allows, where that is less than was just given, raised to
 * it. And its own firewall, where that shuts the port they come to: a code that
 * leads nowhere looks the same as a machine that is off. Nothing where the
 * configuration does not compile, which its own verbs say. */
static void open_the_door(const ncfg_cli_options_t *options, const char *run_dir,
    ncfg_visitors_t given, doorway_t *way)
{
	char             socket[NCFG_CLI_TEXT_MAX];
	ncfg_document_t *document;
	int              waited;
	char             value[16];
	char             fresh[256];

	memset(way, 0, sizeof(*way));
	way->here = (int)NCFG_VISITORS_NONE;
	way->raised = 1;
	document = ncfg_cli_compile_to_read(options, way->why, sizeof(way->why));
	if (!document) {
		return;
	}
	way->read = 1;
	if (document->globals.remote.visitors.has) {
		way->here = (int)document->globals.remote.visitors.value;
	}
	if (way->here < (int)given) {
		(void)snprintf(value, sizeof(value), "\"%s\"", tier_words[given]);
		(void)snprintf(fresh, sizeof(fresh), "# `ncfg visitor let`: how far somebody from outside "
		    "this machine's estate may go.\n# Remove this file to keep everybody out.\nglobal {\n"
		    "\tremote {\n\t\tvisitors = \"%s\"\n\t}\n}\n", tier_words[given]);
		way->raised = ncfg_cli_socket_path(run_dir, socket, sizeof(socket))
		    ? ncfg_cli_remote_set(socket, "visitors", value, "visitors", fresh, way->why,
		          sizeof(way->why)) : 0;
	}
	/* netcfgd starts over to open its port (10.1061), a few seconds off. */
	for (waited = 0; way->raised == 1 && waited < 60 && !ncfg_cli_port_is_served(); waited++) {
		(void)poll(NULL, 0, 250);
	}
	way->served = ncfg_cli_port_is_served();
	way->passes = ncfg_plan_lets_the_estate_in(document);
	ncfg_document_free(document);
}

static void say_doorway(const doorway_t *way, ncfg_visitors_t given)
{
	if (!way->read) {
		return;
	}
	if (way->raised != 1) {
		ncfg_out_writef("\nnetcfgd here lets a visitor go as far as `%s`%s, and that was not raised: "
		                "%s. To let them\nuse what you gave, set this in the `remote` block, as root:\n\n"
		                "global {\n\tremote {\n\t\tvisitors = \"%s\"\n\t}\n}\n",
		    tier_words[way->here], way->here == 0 ? ", so nobody can use it yet" : "",
		    way->raised == 2 ? "that block is in netcfgd.conf, which is yours to edit" : way->why,
		    tier_words[given]);
	}
	if (way->raised == 1 && !way->served) {
		ncfg_out_writef("\nUDP %u, which they come in by, is not served yet: netcfgd's log says "
		                "why\n", NCFG_FUZZNET_PORT);
	}
	if (!way->passes) {
		ncfg_out_writef("\nnetcfgd's firewall here drops what they come in by. Add to its `input`:\n\n"
		                "accept \"visitors\" { protocol = \"udp\"; port = [%u] }\n", NCFG_FUZZNET_PORT);
	}
}

static void say_door(const ncfg_visit_door_t *door)
{
	ncfg_out_writef("code      %s\n", door->code);
	if (door->inside) {
		ncfg_out_writef("\nthat code says %s, which only this machine's own network reaches. For "
		                "somebody outside,\nhave the router pass a UDP port on to port %u here, then "
		                "`ncfg visitor address \"ROUTER PORT\"`,\nand give them the code drawn after\n",
		    door->where, NCFG_FUZZNET_PORT);
	}
}

static int visitor_list(const char *socket, int json, char *err, size_t err_size)
{
	ncfg_visitor_t *rows = calloc(NCFG_VISIT_MAX, sizeof(*rows));
	size_t          count = 0;
	size_t          at;
	int             open = 0;

	if (!rows) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	if (!ncfg_visitor_list(socket, rows, NCFG_VISIT_MAX, &count, &open, err, err_size)) {
		free(rows);
		return 0;
	}
	if (json) {
		ncfg_buf_t         out;
		ncfg_json_writer_t writer;
		int                said;

		ncfg_buf_init(&out, 0);
		ncfg_json_write_init(&writer, &out);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_bool(&writer, "open", open);
		ncfg_json_write_key(&writer, "visitors");
		ncfg_json_write_array_begin(&writer);
		for (at = 0; at < count; at++) {
			ncfg_json_write_object_begin(&writer);
			ncfg_json_write_member_string(&writer, "principal", rows[at].principal);
			ncfg_json_write_member_string(&writer, "tier", tier_words[rows[at].tier]);
			ncfg_json_write_member_bool(&writer, "in", rows[at].in);
			ncfg_json_write_object_end(&writer);
		}
		ncfg_json_write_array_end(&writer);
		ncfg_json_write_object_end(&writer);
		said = ncfg_cli_say_json(&writer, "who may visit", err, err_size);
		ncfg_buf_free(&out);
		free(rows);
		return said;
	}
	if (!count) {
		ncfg_out_writef("nobody from outside this machine's estate may log in here; "
		                "`ncfg visitor let NAME` lets somebody\n");
	} else {
		ncfg_out_writef("%-40s %-8s %s\n", "NAME", "MAY", "NOW");
	}
	for (at = 0; at < count; at++) {
		ncfg_out_writef("%-40s %-8s %s\n", short_name(rows[at].principal), tier_words[rows[at].tier],
		    rows[at].in ? "logged in" : "-");
	}
	if (count && !open) {
		ncfg_out_writef("the door is shut, so none of them can: `ncfg visitor let` opens it\n");
	}
	free(rows);
	return 1;
}

static int visitor_let(const ncfg_cli_options_t *options, const char *run_dir, const char *socket,
    const char **rest, size_t count, char *err, size_t err_size)
{
	char               principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	ncfg_visitor_let_t told;
	ncfg_visit_door_t  door;
	doorway_t          way;
	size_t             tier = NCFG_VISITORS_VIEW;
	int                let;
	int                drawn;

	if (count == 2u) {
		for (tier = NCFG_VISITORS_VIEW; tier <= NCFG_VISITORS_ADMIN; tier++) {
			if (strcmp(rest[1], tier_words[tier]) == 0) {
				break;
			}
		}
	}
	if (count < 1u || count > 2u || tier > NCFG_VISITORS_ADMIN ||
	    !ncfg_login_principal(rest[0], principal, sizeof(principal))) {
		ncfg_error_set(err, err_size, "`ncfg visitor let NAME [view|laptop|admin]`");
		return 0;
	}
	let = ncfg_visitor_let(socket, principal, (ncfg_visitors_t)tier, &told, err, err_size);
	if (!let) {
		/* Theirs already, and said nowhere else. */
		if (told.password[0]) {
			ncfg_out_writef("password  %s\n", told.password);
		}
		explicit_bzero(&told, sizeof(told));
		return 0;
	}
	ncfg_out_writef("%s may log in here%s: %s\n\n", short_name(principal),
	    told.opened ? ", the first who may" : "",
	    tier == NCFG_VISITORS_ADMIN  ? "everything on this machine that fuzznet offers, not its network alone"
	    : tier == NCFG_VISITORS_LAPTOP ? "to see its network and change what a laptop's user would"
	                                   : "to see its network");
	drawn = ncfg_cli_have_address(socket, err, err_size) &&
	    ncfg_visit_door(socket, 0, &door, err, err_size);
	ncfg_out_writef("give them\nname      %s\n", short_name(principal));
	if (told.password[0]) {
		ncfg_out_writef("password  %s\n", told.password);
	}
	explicit_bzero(told.password, sizeof(told.password));
	if (!drawn) {
		return 0;
	}
	say_door(&door);
	if (told.standing != NCFG_VISIT_PASSWORD_GOOD) {
		ncfg_out_writef("\ntheir password lets nobody in at a machine's door, being %s: `ncfg login "
		                "password %s` sets another,\nwhich every other login of theirs then asks for\n",
		    told.standing == NCFG_VISIT_PASSWORD_SHORT ? "under 15 characters"
		                                               : "set by somebody who only manages logins",
		    short_name(principal));
	}
	open_the_door(options, run_dir, (ncfg_visitors_t)tier, &way);
	say_doorway(&way, (ncfg_visitors_t)tier);
	ncfg_cli_note_firewall(run_dir);
	return 1;
}

/* One more sentence of what is still to be done. */
static void add_note(ncfg_visitor_told_t *told, const char *format, ...)
{
	size_t  length = strlen(told->note);
	va_list arguments;

	va_start(arguments, format);
	(void)vsnprintf(told->note + length, sizeof(told->note) - length, format, arguments);
	va_end(arguments);
}

/*
 * `ncfg visitor hand-over PRINCIPAL PATH`: what `let` does, to view, for the daemon,
 * which was asked by an admin who need not be root (10.1077). What came of it goes to
 * PATH. **Somebody who may do more than view is not touched**: `let` sets what they
 * have, so it would take root's grant from them.
 */
static int hand_over(const ncfg_cli_options_t *options, const char *run_dir, const char *socket,
    const char *principal, const char *path, char *err, size_t err_size)
{
	ncfg_visitor_told_t told;
	ncfg_visitor_let_t  let;
	ncfg_visit_door_t   door;
	doorway_t           way;
	ncfg_visitor_t     *rows = calloc(NCFG_VISIT_MAX, sizeof(*rows));
	size_t              count = 0;
	size_t              at;
	int                 open = 0;
	int                 ok;

	memset(&told, 0, sizeof(told));
	memset(&let, 0, sizeof(let));
	(void)snprintf(told.name, sizeof(told.name), "%s", short_name(principal));
	if (!rows) {
		ncfg_error_set(err, err_size, "out of memory");
	}
	ok = rows && ncfg_visitor_list(socket, rows, NCFG_VISIT_MAX, &count, &open, err, err_size);
	for (at = 0; ok && at < count; at++) {
		if (strcmp(rows[at].principal, principal) == 0 && rows[at].tier > NCFG_VISITORS_VIEW) {
			ncfg_error_set(err, err_size, "%s may log in already and do more than view, which "
			    "only root changes: `ncfg visitor let`", short_name(principal));
			ok = 0;
		}
	}
	free(rows);
	ok = ok && ncfg_visitor_let(socket, principal, NCFG_VISITORS_VIEW, &let, err, err_size);
	/* Made, it is theirs whatever came after. */
	(void)snprintf(told.password, sizeof(told.password), "%s", let.password);
	ok = ok && ncfg_cli_have_address(socket, err, err_size) &&
	    ncfg_visit_door(socket, 0, &door, err, err_size);
	if (ok) {
		(void)snprintf(told.code, sizeof(told.code), "%s", door.code);
		if (!let.password[0]) {
			add_note(&told, "They have a login here already, and its password is the one they use. ");
		}
		if (let.standing != NCFG_VISIT_PASSWORD_GOOD) {
			add_note(&told, "That password lets nobody in from outside, being %s. ",
			    let.standing == NCFG_VISIT_PASSWORD_SHORT ? "under 15 characters"
			                                              : "set by somebody who only manages logins");
		}
		if (door.inside) {
			add_note(&told, "The code says %s, which only this machine's own network reaches: for "
			                "somebody outside, the router has to pass a UDP port on to port %u here, "
			                "and root says which with `ncfg visitor address`. ", door.where,
			    NCFG_FUZZNET_PORT);
		}
		open_the_door(options, run_dir, NCFG_VISITORS_VIEW, &way);
		if (way.read && way.raised != 1) {
			add_note(&told, "netcfgd lets no visitor in yet: %s. ",
			    way.raised == 2 ? "its `remote` block is in netcfgd.conf, and wants "
			                      "`visitors = \"view\"`" : way.why);
		} else if (way.read && !way.served) {
			add_note(&told, "UDP %u, which they come in by, is not served yet. ", NCFG_FUZZNET_PORT);
		}
		if (way.read && !way.passes) {
			add_note(&told, "netcfgd's firewall drops what they come in by: its `input` wants "
			                "`accept \"visitors\" { protocol = \"udp\"; port = [%u] }`. ",
			    NCFG_FUZZNET_PORT);
		}
	} else {
		(void)snprintf(told.why, sizeof(told.why), "%s", err);
	}
	ok = ncfg_visitor_told_write(path, &told) && ok;
	explicit_bzero(&told, sizeof(told));
	explicit_bzero(&let, sizeof(let));
	return ok;
}

int ncfg_cli_visitor(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	char run_dir[NCFG_CLI_TEXT_MAX];
	char socket[1100];

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (!ncfg_fuzznet_daemon_socket(run_dir, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "the daemon's fuzznet socket path does not fit");
		return 0;
	}
	if (count == 0u || (count == 1u && strcmp(positional[0], "list") == 0)) {
		return visitor_list(socket, options->json, err, err_size);
	}
	if (strcmp(positional[0], "let") == 0) {
		return visitor_let(options, run_dir, socket, positional + 1, count - 1u, err, err_size);
	}
	if (count == 3u && strcmp(positional[0], "hand-over") == 0) {
		return hand_over(options, run_dir, socket, positional[1], positional[2], err, err_size);
	}
	if (count == 2u && strcmp(positional[0], "forbid") == 0) {
		char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];

		if (!ncfg_login_principal(positional[1], principal, sizeof(principal))) {
			ncfg_error_set(err, err_size, "`ncfg visitor forbid NAME`");
			return 0;
		}
		if (!ncfg_visitor_forbid(socket, principal, err, err_size)) {
			return 0;
		}
		ncfg_out_writef("%s may no longer log in here, and is out if they were in\n",
		    short_name(principal));
		return 1;
	}
	if (strcmp(positional[0], "code") == 0 &&
	    (count == 1u || (count == 2u && strcmp(positional[1], "new") == 0))) {
		ncfg_visit_door_t door;

		if (!ncfg_cli_have_address(socket, err, err_size) ||
		    !ncfg_visit_door(socket, count == 2u, &door, err, err_size)) {
			return 0;
		}
		say_door(&door);
		return 1;
	}
	if (strcmp(positional[0], "address") == 0 && count <= 2u) {
		ncfg_visit_door_t door;

		if ((count == 2u && !ncfg_visit_address(socket,
		                        strcmp(positional[1], "none") == 0 ? NULL : positional[1], err,
		                        err_size)) ||
		    !ncfg_cli_have_address(socket, err, err_size) ||
		    !ncfg_visit_door(socket, 0, &door, err, err_size)) {
			return 0;
		}
		ncfg_out_writef("%s%s\n", door.where,
		    door.inside ? ", which only this machine's own network reaches" : "");
		return 1;
	}
	ncfg_error_set(err, err_size, "`ncfg visitor`, or one of `let NAME [view|laptop|admin]`, "
	                              "`forbid NAME`, `code [new]` and `address [\"HOST PORT\"|none]`");
	return 0;
}

/* ------------------------------------------------------------------------ *
 * Going there
 * ------------------------------------------------------------------------ */

static volatile sig_atomic_t stopped;

static void on_stop(int signal_number)
{
	(void)signal_number;
	stopped = 1;
}

/* The machine TEXT means among those that let this user in before. */
static int known(const char *socket, const char *text, ncfg_visited_t *out, char *err,
    size_t err_size)
{
	ncfg_visited_t *rows = calloc(NCFG_VISIT_MAX, sizeof(*rows));
	size_t          count = 0;
	size_t          at = 0;
	int             found;

	if (!rows) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	if (!ncfg_visited_list(socket, rows, NCFG_VISIT_MAX, &count, err, err_size)) {
		free(rows);
		return 0;
	}
	found = ncfg_visited_find(rows, count, text, &at);
	if (found == 1) {
		*out = rows[at];
	} else {
		ncfg_error_set(err, err_size, found ? "`%s` is more than one machine: give more of the key"
		                                    : "no machine that let you in before is `%s`: `ncfg visit` "
		                                      "lists them, and a new one takes its code", text);
	}
	free(rows);
	return found == 1;
}

static int visit_list_json(const ncfg_visited_t *rows, size_t count, char *err, size_t err_size)
{
	ncfg_buf_t         out;
	ncfg_json_writer_t writer;
	size_t             at;
	int                said;

	ncfg_buf_init(&out, 0);
	ncfg_json_write_init(&writer, &out);
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < count; at++) {
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "host", rows[at].host);
		ncfg_json_write_member_string(&writer, "where", rows[at].where);
		ncfg_json_write_member_string(&writer, "principal", rows[at].principal);
		ncfg_json_write_member_string(&writer, "name", rows[at].name);
		ncfg_json_write_member_bool(&writer, "password", !ncfg_visited_by_key(&rows[at]));
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	said = ncfg_cli_say_json(&writer, "where you were let in", err, err_size);
	ncfg_buf_free(&out);
	return said;
}

static int visit_list(const char *socket, int json, char *err, size_t err_size)
{
	ncfg_visited_t *rows = calloc(NCFG_VISIT_MAX, sizeof(*rows));
	size_t          count = 0;
	size_t          at;

	if (!rows) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	if (!ncfg_visited_list(socket, rows, NCFG_VISIT_MAX, &count, err, err_size)) {
		free(rows);
		return 0;
	}
	if (json) {
		const int said = visit_list_json(rows, count, err, err_size);

		free(rows);
		return said;
	}
	if (!count) {
		ncfg_out_writef("no machine has let you in yet; `ncfg visit CODE NAME` goes to one\n");
	} else {
		ncfg_out_writef("%-17s %-24s %-20s %s\n", "KEY", "WHERE", "AS", "CALLED");
	}
	for (at = 0; at < count; at++) {
		ncfg_out_writef("%-17.16s %-24s %-20s %s\n", rows[at].host, rows[at].where,
		    ncfg_visited_by_key(&rows[at]) ? "your own key" : short_name(rows[at].principal),
		    rows[at].name[0] ? rows[at].name : "-");
	}
	free(rows);
	return 1;
}

/* In, until told to stop or until it ends at the other side. */
static int stay(const char *socket, const char *host, char *err, size_t err_size)
{
	struct sigaction   action;
	ncfg_visit_state_t state = NCFG_VISIT_ASKING;
	struct timespec    look = { 0, 150000000L };
	int                looks;

	/* The node gives each step up within seconds, so this ends before a person
	 * would wonder: fifteen. */
	for (looks = 0; looks < 100 && state == NCFG_VISIT_ASKING; looks++) {
		(void)nanosleep(&look, NULL);
		if (!ncfg_visit_state(socket, host, &state, err, err_size)) {
			return 0;
		}
	}
	if (state != NCFG_VISIT_IN) {
		ncfg_error_set(err, err_size, "%s", ncfg_visit_why(state == NCFG_VISIT_ASKING
		                                                       ? NCFG_VISIT_SILENT : state));
		return 0;
	}
	memset(&action, 0, sizeof(action));
	action.sa_handler = on_stop;
	(void)sigaction(SIGINT, &action, NULL);
	(void)sigaction(SIGTERM, &action, NULL);
	(void)sigaction(SIGHUP, &action, NULL);
	ncfg_out_writef("in at %s\nYou are for as long as this runs. In another terminal, `ncfg status --at "
	                "%.8s`;\nCtrl-C leaves.\n", host, host);
	(void)fflush(stdout);
	look.tv_sec = 2;
	look.tv_nsec = 0;
	while (!stopped) {
		(void)nanosleep(&look, NULL);
		if (stopped) {
			break;
		}
		if (!ncfg_visit_state(socket, host, &state, err, err_size)) {
			return 0;
		}
		if (state != NCFG_VISIT_IN && state != NCFG_VISIT_ASKING) {
			ncfg_error_set(err, err_size, "%s. Go again with `ncfg visit %.8s`",
			    ncfg_visit_why(NCFG_VISIT_OVER), host);
			return 0;
		}
	}
	return ncfg_visit_leave(socket, host, err, err_size);
}

int ncfg_cli_visit(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	char           socket[1100];
	char           principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u] = "";
	char           host[NCFG_FUZZNET_KEY_TEXT] = "";
	char          *password = NULL;
	ncfg_visited_t there;
	const char    *where;
	int            begun;

	if (count > 0u && (strcmp(positional[0], "name") == 0 || strcmp(positional[0], "forget") == 0)
	        ? count < 2u || count > (positional[0][0] == 'n' ? 3u : 2u)
	        : count > 2u) {
		ncfg_error_set(err, err_size, "`ncfg visit`, `ncfg visit CODE|MACHINE [NAME]`, "
		                              "`ncfg visit name MACHINE [NAME]` or `ncfg visit forget MACHINE`");
		return 0;
	}
	/* A visitor is a host of their own (0314), and only going somewhere makes one:
	 * listing where nobody has been would leave a store behind for nothing. */
	if (!ncfg_fuzznet_user_host(count ? NCFG_FUZZNET_HOST_MAKE : NCFG_FUZZNET_HOST_USE, err,
	        err_size)) {
		if (!count && !ncfg_fuzznet_user_joined()) {
			err[0] = '\0';
			if (options->json) {
				return visit_list_json(NULL, 0, err, err_size);
			}
			ncfg_out_writef("no machine has let you in yet; `ncfg visit CODE NAME` goes to one\n");
			return 1;
		}
		return 0;
	}
	if (!ncfg_fuzznet_user_socket(socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "this user's host socket path does not fit");
		return 0;
	}
	if (!count) {
		return visit_list(socket, options->json, err, err_size);
	}
	if (strcmp(positional[0], "name") == 0) {
		if (!known(socket, positional[1], &there, err, err_size) ||
		    !ncfg_visited_name(socket, there.host, count == 3u ? positional[2] : "", err, err_size)) {
			return 0;
		}
		if (count == 3u) {
			ncfg_out_writef("%.16s is `%s`, which `--at` takes while you are there\n", there.host,
			    positional[2]);
		} else {
			ncfg_out_writef("%.16s has no name now\n", there.host);
		}
		return 1;
	}
	if (strcmp(positional[0], "forget") == 0) {
		if (!known(socket, positional[1], &there, err, err_size) ||
		    !ncfg_visited_forget(socket, there.host, err, err_size)) {
			return 0;
		}
		ncfg_out_writef("%.16s is forgotten\n", there.host);
		return 1;
	}
	where = positional[0];
	if (strncmp(where, "FZL", 3) != 0) {
		if (!known(socket, where, &there, err, err_size)) {
			return 0;
		}
		where = there.host;
		/* As whoever they were there, by a password where it was one. */
		if (count == 1u && !ncfg_visited_by_key(&there)) {
			(void)snprintf(principal, sizeof(principal), "%s", there.principal);
		}
	}
	if (count == 2u && !ncfg_login_principal(positional[1], principal, sizeof(principal))) {
		ncfg_error_set(err, err_size, "`%.64s` is too long for a name", positional[1]);
		return 0;
	}
	if (principal[0] && !ncfg_cli_read_secret("password", &password, err, err_size)) {
		return 0;
	}
	begun = ncfg_visit_begin(socket, where, principal[0] ? principal : NULL, password, host, err,
	    err_size);
	if (password) {
		explicit_bzero(password, strlen(password));
		free(password);
	}
	return begun && stay(socket, host, err, err_size);
}
