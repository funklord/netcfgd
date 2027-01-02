/*
 * run.c -- which verb, and what it leaves with.
 *
 * WHY THE DISPATCH IS A LIST AND THE HELP IS A LIST
 *   `reload` drifted for a whole milestone: the request was in the protocol,
 *   in `doc/schema/socket.json` and in the authorisation table, and no shipped
 *   client could send it. Nothing was red, because nothing compared the two
 *   lists. So every command named in the usage text has an arm here, and the
 *   test walks the usage looking for one that does not.
 *
 * WHAT AN ARM CAN BE
 *   Two things now. A verb this build carries, which runs. And a verb that is
 *   a refusal in the Rust too, like `ncfg secret get`, which keeps the Rust's
 *   sentence because the sentence is the point.
 *
 *   There was a third -- a verb whose module was not ported, which said so and
 *   named the module, `ncfg_cli_print_status` waiting on an observer that had
 *   not landed. No arm is that any more, and `ncfg --help` is byte-identical
 *   between the two programs, which the agree gate compares. The shape is
 *   recorded because it is the honest answer if a verb ever gets ahead of what
 *   feeds it again: refuse naming the module, rather than pretend the command
 *   does not exist.
 *
 * WHY ERRORS GO TO stderr WITHOUT GOING THROUGH out.c
 *   0261 changed `println!` and left `eprintln!` alone deliberately: stderr is
 *   not usually the pipe that closes, and by the time it matters stdout has
 *   already ended the process. This is that rule, so a diagnostic is a plain
 *   write to stderr whose failure is ignored -- the same shape
 *   `ncfg_log_emit` has, without the daemon's prefix, because `ncfg: ` is what
 *   this program has always said.
 */
#include "cli_internal.h"
#include "subcommand_internal.h"

#include "ncfg/managed_switch.h"
#include "ncfg/apply.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/config.h"
#include "ncfg/daemon.h"
#include "ncfg/dhcp_server.h"
#include "ncfg/draft.h"
#include "ncfg/explain.h"
#include "ncfg_fuzznet.h"
#include "ncfg/hooks.h"
#include "ncfg/lower.h"
#include "ncfg/log.h"
#include "ncfg/observe.h"
#include "ncfg/plan.h"
#include "ncfg/slow.h"
#include "ncfg/data_use.h"
#include "ncfg/hostapd.h"
#include "ncfg/nft.h"
#include "ncfg/state.h"
#include "ncfg/supplicant.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

/*
 * `describe_answer` lived here as a `static` copy of the table in `client.c`,
 * which is the same ten cases written twice. This tree has been bitten by two
 * lists of one thing more than once, and the copy was checked against the
 * public one case by case before it was deleted: they agreed exactly, which is
 * the only reason this is a deletion rather than a reconciliation.
 */

/*
 * `ncfg: <sentence>` on stderr, which is what this program has always said.
 *
 * **An empty message is one that has already been printed**, and the case is
 * `compile_config`: it renders every diagnostic itself, with the file, line and
 * column that a single `err` string cannot carry, and then returns NULL to a
 * caller whose next move is `fail(err)`. That printed each complaint twice --
 * once findable and once not -- and the second copy is the worse of the two,
 * because it is the one without the line number. Measured on `ncfg plan` over a
 * relative `.ovpn` path: `grep -c` counted two where the Rust says one.
 *
 * The empty string is set deliberately at the point of printing rather than
 * left to chance, so that a caller reaching here with nothing to say has been
 * told rather than forgotten.
 */
static int fail(const char *message)
{
	if (message && message[0] != '\0') {
		(void)fprintf(stderr, "ncfg: %s\n", message);
	}
	return NCFG_CLI_EXIT_FAILED;
}

/*
 * The same, composed.
 *
 * **Straight to the stream rather than through a buffer**, which is the point:
 * a sentence rendered into a fixed array first is a sentence that can be
 * truncated, and the half that gets cut is the end -- which is where every one
 * of these says what to do about it.
 */
static int failf(const char *format, ...)
{
	va_list args;

	(void)fprintf(stderr, "ncfg: ");
	va_start(args, format);
	(void)vfprintf(stderr, format, args);
	va_end(args);
	(void)fputc('\n', stderr);
	return NCFG_CLI_EXIT_FAILED;
}

/*
 * `not_in_this_wave` stood here, with `NEEDS_WRITERS` beside it: a refusal
 * that named the module a verb was waiting for -- "the settings writer that
 * puts a drop-in where netcfgd reads it" -- for the three that had none, `wifi
 * add`, `wifi forget` and `reset`. `wifi_profile.h` and `reset.c` landed and
 * they were its last callers, so both are gone rather than left pointing at
 * something that exists. That is what `NEEDS_OBSERVER` did before them and for
 * the reason written there: a refusal naming a module that is present is worse
 * than one naming a module that is absent, because it looks right. The next
 * verb to need one writes the sentence it needs.
 *
 * The three are dispatch arms now. `reset` reaches the adapter every write
 * verb goes through; the two under `ncfg wifi` carry their own error buffer
 * where they are dispatched, because that adapter is defined below
 * `command_wifi` and the local it would be declared over is called
 * `subcommand` too.
 */

/*
 * One JSON document on stdout, or the sentence saying why there is not one.
 *
 * **`--json` is answered rather than ignored**, which is what this arm used to
 * refuse it for: somebody who passed the flag and got a table would read the
 * table as the machine-readable form. Every verb below that renders something
 * now renders it both ways, and `cli.h` says what the object holds.
 *
 * **Nothing is printed when the render failed**, and that is the whole reason
 * this is one function rather than three lines repeated. `ncfg_buf_t` hands
 * out the empty string for a buffer that failed rather than the part that
 * fitted, so a caller that printed anyway would emit `{` and a newline and
 * exit 0 -- half a document that looks whole, which is the failure mode the
 * buffer's rule exists for. The refusal a reader actually meets here is the
 * JSON writer's: a name that is not valid UTF-8 is refused rather than
 * repaired (0263), because every repair -- the raw bytes, `\u00XX` per byte,
 * U+FFFD -- puts a value in front of somebody that nobody typed. So the
 * sentence says what could not be written and points at the form that can
 * still show it, which is the table.
 */
static int say_json(const ncfg_buf_t *rendered, int wrote, const char *err)
{
	if (!wrote) {
		return failf("%s.\nnothing is printed rather than a document with a value in "
		    "it that nobody typed; the same command without `--json` renders it as "
		    "text", err);
	}
	/*
	 * **Indented here and compact everywhere else**, which is the port's
	 * convention meeting the one place it does not serve. `plan.h` says
	 * compact, and it is right about what it is about: the control socket, the
	 * files under `/run`, and the frozen witnesses in `doc/schema/` that are
	 * compared against compact bytes. None of those is a person at a terminal.
	 *
	 * The Rust prints every `--json` verb through `to_string_pretty`, and its
	 * own live scripts read the result with `sed` -- `nat.sh` takes the
	 * masqueraded uplinks out of a `"nat": [` block, which on one long line is
	 * not there to find. So a script written against `ncfg` broke against this
	 * port for the shape of its whitespace, with every value correct.
	 *
	 * A failure to lay it out prints the compact form: a document the operator
	 * asked for is worth more badly laid out than not at all, and the only way
	 * this fails is input that is not the JSON this program writes.
	 */
	ncfg_out_line(ncfg_buf_text(rendered));
	return NCFG_CLI_EXIT_OK;
}

/*
 * The same, laid out for a person.
 *
 * **Which of the two a verb uses is decided by whether the Rust prints JSON
 * for it at all**, and that is the whole rule. `status`, `plan`, `apply`,
 * `show` and `explain` are printed by both programs, the Rust through
 * `to_string_pretty`, and its own live scripts read the result with `sed` --
 * `nat.sh` takes the masqueraded uplinks out of a `"nat": [` block, which on
 * one long line is not there to find.
 *
 * `wifi`, `modem`, `control`, `profile`, `secret`, `reset` and the bare `ok`
 * are the other kind: the Rust ignores `--json` for them and prints its text
 * table, so there is no shape to match and this port chose one object on one
 * line for `jq`. `cli_test.c` asserts that line by line, which is what caught
 * an earlier version of this laying out everything.
 */
static int say_json_for_a_person(const ncfg_buf_t *rendered, int wrote, const char *err)
{
	if (!wrote) {
		return say_json(rendered, wrote, err);
	}
	ncfg_cli_out_json(rendered);
	return NCFG_CLI_EXIT_OK;
}

/* `{"ok":true}`, for a verb whose whole answer is that it worked. */
static int say_json_ok(void)
{
	ncfg_buf_t buf;
	char       err[NCFG_ERROR_MAX];
	int        code;

	ncfg_buf_init(&buf, 0);
	code = say_json(&buf, ncfg_cli_json_ok(&buf, err, sizeof(err)), err);
	ncfg_buf_free(&buf);
	return code;
}

/* ------------------------------------------------------------------------ *
 * The socket verbs
 * ------------------------------------------------------------------------ */

/* Where the socket is, from `--run-dir`, `NCFG_RUN_DIR` or the default. */
static const char *socket_for(const ncfg_cli_options_t *options, char *out, size_t out_size)
{
	char run_dir[NCFG_CLI_TEXT_MAX];

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	return ncfg_cli_socket_path(run_dir, out, out_size);
}

/*
 * Ask, and hand back the message, or print the refusal and say what to exit
 * with.
 *
 * **A refusal is an answer**, which is a different thing from not reaching the
 * daemon, and the sentence names the tier that would have been needed (0013).
 * Replacing it with wording of this program's own would throw away the part
 * that says what to do about it.
 */
static int ask_or_fail_noting(const ncfg_cli_options_t *options,
    const ncfg_proto_request_t *request, ncfg_proto_message_t *out, int *code, int *absent)
{
	char path[NCFG_CLI_TEXT_MAX];
	char err[NCFG_ERROR_MAX];

	if (!socket_for(options, path, sizeof(path))) {
		*code = fail("the run directory makes a socket path too long to connect to");
		return 0;
	}
	if (!ncfg_cli_ask_if_there(path, request, out, absent, err, sizeof(err))) {
		/* Nobody there is not a failure to a caller that asked to be told:
		 * it does the work itself, and says nothing about a daemon. */
		if (!(absent && *absent)) {
			*code = fail(err);
		}
		return 0;
	}
	if (out->kind != NCFG_PROTO_MESSAGE_RESPONSE) {
		ncfg_proto_message_free(out);
		*code = fail("the daemon sent something that is not a response");
		return 0;
	}
	if (out->u.response.kind == NCFG_PROTO_RESP_ERROR) {
		char message[NCFG_ERROR_MAX];
		char remedy[NCFG_CLI_SENTENCE_MAX];

		/* Copied out before the message is freed: the daemon's sentence
		 * points into the line the decoder owns, and the refusal is what the
		 * caller is about to print. */
		(void)ncfg_cli_text(out->u.response.u.error.message, message, sizeof(message));
		ncfg_proto_message_free(out);
		*code = fail(message);
		if (ncfg_cli_join_remedy(request, message, remedy, sizeof(remedy))) {
			(void)fail(remedy);
		}
		return 0;
	}
	return 1;
}

static int ask_or_fail(const ncfg_cli_options_t *options, const ncfg_proto_request_t *request,
    ncfg_proto_message_t *out, int *code)
{
	return ask_or_fail_noting(options, request, out, code, NULL);
}

/*
 * One request whose whole answer is `ok`.
 *
 * What to say afterwards is the caller's, because every one of them says
 * something different about what it just did -- and the sentence names the
 * interface or the network it was given, which this does not have.
 */
static int ask_for_ok(const ncfg_cli_options_t *options, const ncfg_proto_request_t *request)
{
	ncfg_proto_message_t message;
	int                  code = NCFG_CLI_EXIT_FAILED;

	if (!ask_or_fail(options, request, &message, &code)) {
		return code;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_OK) {
		char what[NCFG_CLI_SENTENCE_MAX];

		code = failf("the daemon sent %s",
		    ncfg_cli_describe_answer(&message.u.response, what, sizeof(what)));
		ncfg_proto_message_free(&message);
		return code;
	}
	ncfg_proto_message_free(&message);
	return NCFG_CLI_EXIT_OK;
}

/*
 * Where the tunnel just turned on stays down for now (10.1186), say so and why: the
 * sentence that it is up would send somebody looking for a fault. 0 where it does not,
 * or could not be asked, which is for `ncfg status` to tell.
 */
static int held_off_said(const ncfg_cli_options_t *options, const char *interface)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	ncfg_observed_t     *seen = NULL;
	char                 path[NCFG_CLI_TEXT_MAX];
	char                 said[256] = "";
	char                 drawn[512];
	char                 ignored[NCFG_ERROR_MAX];
	int                  absent = 0;

	if (!socket_for(options, path, sizeof(path))) {
		return 0;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_STATUS;
	if (!ncfg_cli_ask_if_there(path, &request, &message, &absent, ignored, sizeof(ignored))) {
		return 0;
	}
	if (message.kind == NCFG_PROTO_MESSAGE_RESPONSE &&
	    message.u.response.kind == NCFG_PROTO_RESP_STATUS) {
		seen = ncfg_observed_from_status(message.u.response.u.payload.doc,
		    message.u.response.u.payload.object, ignored, sizeof(ignored));
	}
	ncfg_held_off_says(ncfg_observed_held_off(seen, interface), said, sizeof(said));
	ncfg_observed_free(seen);
	ncfg_proto_message_free(&message);
	if (!said[0]) {
		return 0;
	}
	(void)ncfg_fuzznet_shown(said, strlen(said), drawn, sizeof(drawn));
	ncfg_out_writef("%s is on, and %s\n", interface, drawn);
	return 1;
}

/*
 * Which wireless interface, when the command line did not say.
 *
 * Naming an interface every time is friction on the machine this is for -- a
 * laptop with one radio -- so where there is exactly one, that is the answer,
 * and where there are several the error lists them rather than picking.
 *
 * **The list comes from the daemon here and from the configuration in the
 * Rust**, which is a divergence and is why the sentences differ. The Rust
 * compiles the config and counts `device` blocks carrying a `wifi` section;
 * this wave has no loader, and `radios` is the same question asked of the
 * machine. Saying "no wireless device in the configuration" while having read
 * the kernel would be a sentence that sends somebody to edit a file about a
 * fact that came from somewhere else.
 */
/* Compile the configuration. Declared here because `wireless_interface` asks
 * the document which radio it means, and the definition is with the verbs that
 * use it. */
static ncfg_document_t *compile_config(const ncfg_cli_options_t *options, char *run_dir,
    size_t run_dir_size, ncfg_provenance_t *provenance, int runs_hooks, char *err,
    size_t err_size);

/*
 * Which wireless interface, when the command line did not say.
 *
 * Naming an interface every time is friction on the machine this is for -- a
 * laptop with one radio -- so one is the answer and several is a list.
 *
 * **From the configuration rather than from the kernel**, which is the Rust's
 * source and is the one that answers. This asked the daemon for its radio
 * list, which is built from `ObservedLink::wireless` -- the kernel's own view
 * -- so a `device` block with a `wifi` section on something the kernel does
 * not call a radio was invisible. That is not a corner: `tests/live/wifi.sh`
 * drives `wpa_supplicant -Dwired` on `lo`, which is how a wired 802.1X port is
 * configured and how the suite tests a radio without one.
 *
 * It also needs no daemon. Every `ncfg wifi` verb is the daemon's to carry
 * out, but working out *which* radio is a question the configuration answers,
 * and asking the socket first made a missing daemon the error for a question
 * that had nothing to do with it.
 */
static int wireless_interface(const ncfg_cli_options_t *options, const char *given, char *out,
    size_t out_size, int *code)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             err[NCFG_ERROR_MAX];
	ncfg_document_t *document;
	ncfg_buf_t       listed;
	const char      *only = NULL;
	size_t           count = 0;
	size_t           at;

	if (given) {
		(void)snprintf(out, out_size, "%s", given);
		return 1;
	}
	/* The radio is found in this machine's configuration, which does not say
	 * which another node has (10.694). */
	if (ncfg_cli_asking_elsewhere()) {
		*code = fail("with --at, name the interface: this machine's configuration "
		             "does not say which radio that node has. `ncfg wifi radios --at` "
		             "lists them");
		return 0;
	}
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, sizeof(err));
	if (!document) {
		*code = fail(err);
		return 0;
	}
	ncfg_buf_init(&listed, 0);
	for (at = 0; at < document->device_count; at++) {
		const ncfg_device_t *device = &document->devices[at];

		if (!device->wifi || !device->name) {
			continue;
		}
		if (count > 0u) {
			ncfg_buf_add_text(&listed, ", ");
		}
		ncfg_buf_add_text(&listed, device->name);
		only = device->name;
		count++;
	}
	if (count == 1u) {
		(void)snprintf(out, out_size, "%s", only);
		ncfg_buf_free(&listed);
		ncfg_document_free(document);
		return 1;
	}
	if (count == 0u) {
		*code = fail("no wireless device in the configuration. Name the interface, or "
		    "add a `device` block with a `wifi` section.");
	} else {
		*code = failf("the configuration has %zu wireless devices (%s); name the one "
		    "you mean", count, ncfg_buf_text(&listed));
	}
	ncfg_buf_free(&listed);
	ncfg_document_free(document);
	return 0;
}

/*
 * `ncfg tunnel up|down IFACE`: a tunnel on or off, at the `laptop` tier.
 *
 * Two shapes behind one verb, and the daemon chooses by the device's kind.
 * An IPsec tunnel's XFRM interface (10.864): the daemon asks strongSwan, and
 * what it brings arrives as the tunnel's report. A WireGuard or OpenVPN one
 * (0329): the daemon holds its interface with a `switch` and applies it
 * before answering. So this says it asked, and `ncfg status` says what is.
 */
/*
 * `ncfg switch show NAME` (10.1117): the switch a `managed_switch` block names,
 * read over SNMP now and printed in the block's own spelling, so an operator
 * starts a block from what the switch holds. Its secrets are the block's
 * references, under the configuration directory this invocation resolved.
 *
 * `ncfg switch neighbours NAME` (10.1118): what each of its ports hears over
 * LLDP, read from the switch's own LLDP agent; `show` lists the same as
 * comments under the ports.
 */
static void print_neighbours(const ncfg_msw_neighbour_t *list, size_t count, const char *lead)
{
	size_t at;

	for (at = 0; at < count; at++) {
		const ncfg_msw_neighbour_t *neighbour = &list[at];

		ncfg_out_writef("%sport \"%s\" hears \"%s\" on %s%s%s%s, chassis %s\n", lead, neighbour->local_port,
		    neighbour->system_name[0] ? neighbour->system_name : "(no system name)", neighbour->port_id,
		    neighbour->port_description[0] ? " (\"" : "", neighbour->port_description,
		    neighbour->port_description[0] ? "\")" : "", neighbour->chassis);
	}
}

static int command_switch(const ncfg_cli_options_t *options, const char **positional, size_t count)
{
	char                   err[NCFG_ERROR_MAX] = "";
	char                   run_dir[NCFG_CLI_TEXT_MAX];
	char                   config_dir[NCFG_CLI_TEXT_MAX];
	char                   secrets_dir[NCFG_CLI_TEXT_MAX];
	ncfg_secret_resolver_t secrets;
	ncfg_document_t       *document;
	ncfg_snmp_session_t   *session;
	ncfg_msw_state_t       state;
	size_t                 at;
	int                    found = -1;
	int                    listing;
	ncfg_msw_neighbour_t  *neighbours = NULL;
	size_t                 neighbour_count = 0;
	char                   note[NCFG_ERROR_MAX + 64] = "";

	if (count != 2u || (strcmp(positional[0], "show") != 0 && strcmp(positional[0], "neighbours") != 0)) {
		return fail("usage: ncfg switch show|neighbours NAME, where NAME is a `managed_switch` block's");
	}
	listing = strcmp(positional[0], "neighbours") == 0;
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, sizeof(err));
	if (!document) {
		return fail(err);
	}
	for (at = 0; at < document->managed_switch_count; at++) {
		if (strcmp(document->managed_switches[at].name, positional[1]) == 0) {
			found = (int)at;
		}
	}
	if (found < 0) {
		ncfg_document_free(document);
		(void)snprintf(err, sizeof(err), "no `managed_switch` block is named `%s`", positional[1]);
		return fail(err);
	}
	memset(&secrets, 0, sizeof(secrets));
	(void)ncfg_config_resolve_dir(options ? options->config_dir : NULL, config_dir, sizeof(config_dir));
	if (config_dir[0] && (size_t)snprintf(secrets_dir, sizeof(secrets_dir), "%s/secrets", config_dir) <
	                         sizeof(secrets_dir)) {
		secrets.secrets_dir = secrets_dir;
	}
	session = ncfg_msw_connect(&document->managed_switches[found], secrets.secrets_dir ? &secrets : NULL,
	    err, sizeof(err));
	if (!session || !ncfg_msw_read(session, positional[1], &state, err, sizeof(err))) {
		ncfg_snmp_close(session);
		ncfg_document_free(document);
		return fail(err);
	}
	if (!ncfg_msw_neighbours(session, positional[1], &state, &neighbours, &neighbour_count, note,
	        sizeof(note), err, sizeof(err))) {
		if (listing) {
			ncfg_msw_state_free(&state);
			ncfg_snmp_close(session);
			ncfg_document_free(document);
			return fail(err);
		}
		/* `show` is the block; a switch whose LLDP cannot be read still has one. */
		(void)snprintf(note, sizeof(note), "its LLDP neighbours could not be read: %s", err);
	}
	if (listing) {
		ncfg_out_writef("switch %s at %s: %zu LLDP neighbour%s%s%s\n", positional[1],
		    document->managed_switches[found].address, neighbour_count, neighbour_count == 1u ? "" : "s",
		    note[0] ? "; " : "", note);
		print_neighbours(neighbours, neighbour_count, "  ");
		free(neighbours);
		ncfg_msw_state_free(&state);
		ncfg_snmp_close(session);
		ncfg_document_free(document);
		return NCFG_CLI_EXIT_OK;
	}
	ncfg_out_writef("switch %s at %s: sysObjectID %s, sysName \"%s\"\n", positional[1],
	    document->managed_switches[found].address, state.object_id[0] ? state.object_id : "none",
	    state.system_name);
	if (!state.standard_vlans) {
		ncfg_out_writef("  no dot1qVlanStaticTable: it does not take VLANs over SNMP's standard MIB\n");
	}
	ncfg_out_writef("\tvlans = [");
	for (at = 0; at < state.vlan_count; at++) {
		ncfg_buf_t line;

		ncfg_buf_init(&line, 0);
		ncfg_msw_vlan_text(&state, &state.vlans[at], &line);
		ncfg_out_writef("%s\"%s\"", at ? ", " : "", ncfg_buf_text(&line));
		ncfg_buf_free(&line);
	}
	ncfg_out_writef("]\n\tvlan_names = [");
	for (at = 0, count = 0; at < state.vlan_count; at++) {
		if (state.vlans[at].name[0]) {
			ncfg_out_writef("%s\"%u: %s\"", count++ ? ", " : "", state.vlans[at].vid, state.vlans[at].name);
		}
	}
	ncfg_out_writef("]\n");
	for (at = 0; at < state.port_count; at++) {
		const ncfg_msw_port_t *port = &state.ports[at];

		if (!port->bridge_port) {
			continue;
		}
		ncfg_out_writef("\t# port \"%s\": PVID %u, %s, PoE %s%s%s\n", port->name, port->pvid,
		    port->enabled == 1 ? "enabled" : port->enabled == 0 ? "disabled" : "state unread",
		    port->poe == 1 ? "on" : port->poe == 0 ? "off" : "none",
		    port->alias[0] ? ", alias " : "", port->alias);
	}
	print_neighbours(neighbours, neighbour_count, "\t# ");
	if (note[0]) {
		ncfg_out_writef("\t# LLDP: %s\n", note);
	}
	free(neighbours);
	ncfg_msw_state_free(&state);
	ncfg_snmp_close(session);
	ncfg_document_free(document);
	return NCFG_CLI_EXIT_OK;
}

static int command_tunnel(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	ncfg_proto_request_t request;
	int                  up;
	int                  code;

	if (count > 0u && (strcmp(positional[0], "add") == 0 ||
	    strcmp(positional[0], "remove") == 0 || strcmp(positional[0], "device") == 0)) {
		char err[NCFG_ERROR_MAX] = "";

		return ncfg_cli_tunnel(options, positional, count, err, sizeof(err)) ?
		    NCFG_CLI_EXIT_OK : fail(err);
	}
	if (count == 2u && strcmp(positional[0], "login") == 0) {
		char err[NCFG_ERROR_MAX] = "";

		return ncfg_cli_tunnel_login(options, positional[1], err, sizeof(err)) ?
		    NCFG_CLI_EXIT_OK : fail(err);
	}
	if (count != 2u || (strcmp(positional[0], "up") != 0 &&
	    strcmp(positional[0], "down") != 0)) {
		return fail("usage: ncfg tunnel up|down IFACE, where IFACE is a `wireguard`, "
		    "`openvpn`, `openconnect` or `xfrm` device; or ncfg tunnel login IFACE, add FILE [NAME], remove NAME, or device IFACE NAME [ENDPOINT]");
	}
	up = strcmp(positional[0], "up") == 0;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_TUNNEL_SET;
	request.u.tunnel_set.interface = ncfg_proto_str(positional[1]);
	request.u.tunnel_set.activate = (unsigned char)(up ? 1 : 0);
	code = ask_for_ok(options, &request);
	if (code != NCFG_CLI_EXIT_OK) {
		return code;
	}
	if (options->json) {
		return say_json_ok();
	}
	if (up && held_off_said(options, positional[1])) {
		return NCFG_CLI_EXIT_OK;
	}
	ncfg_out_writef("asked for %s %s; `ncfg status` shows whether it is, and an IPsec "
	    "tunnel's addressing once strongSwan reports it\n", positional[1], up ? "up" : "down");
	return NCFG_CLI_EXIT_OK;
}

/*
 * `ncfg slot add|remove SLOT ADDRESS [LIFETIME]` (0340): a member written
 * into a firewall slot live, at the `root` tier, at once and without an
 * apply. A name the configuration does not open as a slot is refused by the
 * daemon -- a static value is not written live (0339). With `--at`, on that
 * host; with `--at` naming many, on each of them: one quarantine, the
 * estate's.
 */
static int command_slot(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	ncfg_proto_request_t request;
	int                  add;
	int                  code;

	if (count < 3u || count > 4u ||
	    (strcmp(positional[0], "add") != 0 && strcmp(positional[0], "remove") != 0) ||
	    (count == 4u && strcmp(positional[0], "add") != 0)) {
		return fail("usage: ncfg slot add SLOT ADDRESS [LIFETIME], or ncfg slot remove SLOT "
		    "ADDRESS; LIFETIME is \"30m\" and the like, and without it the slot's own");
	}
	add = strcmp(positional[0], "add") == 0;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SLOT_SET;
	request.u.slot_set.slot = ncfg_proto_str(positional[1]);
	request.u.slot_set.address = ncfg_proto_str(positional[2]);
	request.u.slot_set.add = (unsigned char)(add ? 1 : 0);
	if (count == 4u) {
		request.u.slot_set.lifetime = ncfg_proto_str(positional[3]);
	}
	code = ask_for_ok(options, &request);
	if (code != NCFG_CLI_EXIT_OK) {
		return code;
	}
	if (options->json) {
		return say_json_ok();
	}
	ncfg_out_writef("%s %s %s slot `%s`\n", add ? "added" : "removed", positional[2],
	    add ? "to" : "from", positional[1]);
	return NCFG_CLI_EXIT_OK;
}

/*
 * `ncfg wifi activate|deactivate <radio>`.
 *
 * **The interface is named rather than defaulted**, unlike `scan` and
 * `status`. Those act on "the radio", which is unambiguous on a machine with
 * one. This decides *which* radio netcfgd takes on, and a machine with two is
 * exactly where that question is being asked -- defaulting would pick one of
 * them for somebody who has more than one for a reason.
 */
static int radio_set(const ncfg_cli_options_t *options, const char *subcommand,
    const char *interface)
{
	ncfg_proto_request_t request;
	int                  activate = strcmp(subcommand, "activate") == 0;
	int                  code;

	if (!interface) {
		return failf("`ncfg wifi %s` needs the name of a radio. `ncfg wifi radios` "
		    "lists them", subcommand);
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_RADIO_SET;
	request.u.radio_set.interface = ncfg_proto_str(interface);
	request.u.radio_set.activate = (unsigned char)(activate ? 1 : 0);
	code = ask_for_ok(options, &request);
	if (code != NCFG_CLI_EXIT_OK) {
		return code;
	}
	if (options->json) {
		return say_json_ok();
	}
	if (activate) {
		ncfg_out_writef("netcfgd manages `%s` now, and will run a supplicant on it. "
		    "`ncfg wifi scan %s` should find something\n", interface, interface);
	} else {
		ncfg_out_writef("`%s` is no longer netcfgd's\n", interface);
	}
	return NCFG_CLI_EXIT_OK;
}

/* `ncfg wifi share NAME`: composed by the daemon, on the machine asked. */
static int wifi_share(const ncfg_cli_options_t *options, const char *name, size_t count)
{
	ncfg_proto_request_t request;
	char                 err[NCFG_ERROR_MAX];
	char                *passphrase = NULL;
	int                  code;

	if (count != 2u) {
		return fail("`ncfg wifi share` takes the name of the network to run: `ncfg wifi share "
		    "\"Our guests\" --guests`. Its password is asked for, or read from standard input");
	}
	if (!ncfg_cli_read_passphrase(name, &passphrase, err, sizeof(err))) {
		return fail(err);
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_SHARE;
	request.u.wifi_share.name = ncfg_proto_str(name);
	request.u.wifi_share.passphrase = ncfg_proto_str(passphrase);
	request.u.wifi_share.guests = (unsigned char)(options->wifi.guests != 0);
	if (options->wifi.interface) {
		request.u.wifi_share.interface = ncfg_proto_str(options->wifi.interface);
	}
	if (options->confirm.has && options->confirm.value > 0) {
		request.u.wifi_share.confirm.present = 1;
		request.u.wifi_share.confirm.value = options->confirm.value;
	}
	code = ask_for_ok(options, &request);
	ncfg_cli_forget(passphrase);
	if (code != NCFG_CLI_EXIT_OK) {
		return code;
	}
	if (options->json) {
		return say_json_ok();
	}
	ncfg_out_writef("the wifi \"%s\" shares this machine's internet%s: an access point, its "
	    "network and DHCP server, and the uplink's forwarding and NAT, each an ordinary block "
	    "`ncfg config list` shows\n", name, options->wifi.guests ? " with guests, who reach "
	    "nothing else" : "");
	if (request.u.wifi_share.confirm.present) {
		ncfg_out_writef("it is all taken back in %lld s unless `ncfg confirm` keeps it\n",
		    (long long)options->confirm.value);
	}
	return NCFG_CLI_EXIT_OK;
}

/* A station's two minutes, and a little for the answer to come. */
#define BUTTON_SECONDS 125

/* `ncfg wifi button`: pressed, then asked of until somebody has joined or nobody will. */
static int wifi_button(const ncfg_cli_options_t *options, const char *interface)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 state[32] = "";
	char                 name[NCFG_CLI_TEXT_MAX];
	char                 station[NCFG_CLI_TEXT_MAX];
	char                 stale[NCFG_CLI_SENTENCE_MAX];
	int                  code = NCFG_CLI_EXIT_FAILED;
	int                  seconds;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_BUTTON;
	request.u.wifi_button.interface = ncfg_proto_str(interface);
	request.u.wifi_button.press = 1;
	for (seconds = 0; seconds <= BUTTON_SECONDS; seconds++) {
		const struct timespec between = { 1, 0 };

		if (!ask_or_fail(options, &request, &message, &code)) {
			return code;
		}
		if (message.u.response.kind != NCFG_PROTO_RESP_WIFI_BUTTON) {
			code = failf("the daemon sent %s",
			    ncfg_cli_describe_answer(&message.u.response, stale, sizeof(stale)));

			ncfg_proto_message_free(&message);
			return code;
		}
		(void)ncfg_cli_text(message.u.response.u.wifi_button.state, state, sizeof(state));
		(void)ncfg_cli_text(message.u.response.u.wifi_button.access_point, name, sizeof(name));
		(void)ncfg_cli_text(message.u.response.u.wifi_button.station, station, sizeof(station));
		ncfg_proto_message_free(&message);
		if (strcmp(state, "waiting") != 0) {
			break;
		}
		if (request.u.wifi_button.press && !options->json) {
			ncfg_out_writef("press the button on the device within two minutes: it joins \"%s\"\n",
			    name);
		}
		request.u.wifi_button.press = 0;
		(void)nanosleep(&between, NULL);
	}
	if (options->json) {
		ncfg_out_writef("{\"interface\":\"%s\",\"state\":\"%s\"%s%s%s}\n", interface, state,
		    station[0] ? ",\"station\":\"" : "", station, station[0] ? "\"" : "");
		return strcmp(state, "joined") == 0 ? NCFG_CLI_EXIT_OK : NCFG_CLI_EXIT_FAILED;
	}
	if (strcmp(state, "joined") == 0) {
		ncfg_out_writef("%s has joined \"%s\"\n", station[0] ? station : "the device", name);
		return NCFG_CLI_EXIT_OK;
	}
	return fail(strcmp(state, "overlap") == 0
	    ? "two devices had their button pressed at once, so neither was let in: wait two "
	      "minutes and press one"
	    : strcmp(state, "failed") == 0
	    ? "a device tried and did not get through it; try it again"
	    : "no device came within two minutes");
}

static int command_wifi(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	const char          *subcommand;
	const char          *first = count > 1 ? positional[1] : NULL;
	char                 interface[NCFG_CLI_TEXT_MAX];
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 stale[NCFG_CLI_TEXT_MAX];
	int                  looks;
	int                  code = NCFG_CLI_EXIT_FAILED;

	if (count == 0) {
		/*
		 * **`clients` was missing from this list and not from the code.** It
		 * has worked since access points did, and `netcfgd.conf.example` tells
		 * the reader to use it -- so the one place somebody looks to find out
		 * what `ncfg wifi` can do was the only place that did not mention it.
		 * 0201.
		 */
		return fail("`ncfg wifi` needs a subcommand: radios, activate, deactivate, "
		    "scan, status, add, import, password, forget, share, code, button, connect, disconnect, on, off or clients");
	}
	subcommand = positional[0];

	/* `add` writes the configuration and `forget` is the same write backwards;
	 * both need the loader, and neither needs a daemon -- which is the point,
	 * since a machine with no network yet is a machine where nothing else is
	 * running either. */
	if (strcmp(subcommand, "add") == 0 || strcmp(subcommand, "forget") == 0 ||
	    strcmp(subcommand, "import") == 0 || strcmp(subcommand, "password") == 0 ||
	    strcmp(subcommand, "code") == 0) {
		char err[NCFG_ERROR_MAX];
		int  wrote;

		err[0] = '\0';
		wrote = strcmp(subcommand, "add") == 0
		    ? ncfg_cli_wifi_add(options, positional + 1, count - 1, err, sizeof(err))
		    : strcmp(subcommand, "import") == 0
		    ? ncfg_cli_wifi_import(options, positional + 1, count - 1, err, sizeof(err))
		    : strcmp(subcommand, "password") == 0
		    ? ncfg_cli_wifi_password(options, positional + 1, count - 1, err, sizeof(err))
		    : strcmp(subcommand, "code") == 0
		    ? ncfg_cli_wifi_code(options, positional + 1, count - 1, err, sizeof(err))
		    : ncfg_cli_wifi_forget(options, positional + 1, count - 1, err, sizeof(err));
		if (wrote) {
			return NCFG_CLI_EXIT_OK;
		}
		return fail(err[0] != '\0' ? err : "it did not say what went wrong");
	}

	if (strcmp(subcommand, "share") == 0) {
		return wifi_share(options, first, count);
	}

	if (strcmp(subcommand, "button") == 0) {
		return wireless_interface(options, first, interface, sizeof(interface), &code)
		    ? wifi_button(options, interface) : code;
	}

	memset(&request, 0, sizeof(request));
	if (strcmp(subcommand, "on") == 0 || strcmp(subcommand, "off") == 0) {
		request.kind = NCFG_PROTO_REQ_WIFI_SWITCH;
		request.u.wifi_on = strcmp(subcommand, "on") == 0;
		code = ask_for_ok(options, &request);
		if (code == NCFG_CLI_EXIT_OK && options->json) {
			return say_json_ok();
		}
		if (code == NCFG_CLI_EXIT_OK) {
			ncfg_out_writef("Wi-Fi is %s\n", subcommand);
		}
		return code;
	}
	if (strcmp(subcommand, "radios") == 0) {
		request.kind = NCFG_PROTO_REQ_RADIOS;
	} else if (strcmp(subcommand, "activate") == 0 ||
	    strcmp(subcommand, "deactivate") == 0) {
		return radio_set(options, subcommand, first);
	} else if (strcmp(subcommand, "scan") == 0 || strcmp(subcommand, "status") == 0 ||
	    strcmp(subcommand, "disconnect") == 0 || strcmp(subcommand, "clients") == 0) {
		if (!wireless_interface(options, first, interface, sizeof(interface), &code)) {
			return code;
		}
		request.kind = strcmp(subcommand, "scan") == 0 ? NCFG_PROTO_REQ_WIFI_SCAN
		    : strcmp(subcommand, "status") == 0 ? NCFG_PROTO_REQ_WIFI_STATUS
		    : strcmp(subcommand, "disconnect") == 0 ? NCFG_PROTO_REQ_WIFI_DISCONNECT
		    : NCFG_PROTO_REQ_AP_STATIONS;
		request.u.interface = ncfg_proto_str(interface);
	} else if (strcmp(subcommand, "connect") == 0) {
		if (!first) {
			return fail("`ncfg wifi connect` needs the id of a `network` block. It "
			    "joins networks the configuration already describes; adding one "
			    "means editing the config.");
		}
		if (!wireless_interface(options, count > 2 ? positional[2] : NULL, interface,
		    sizeof(interface), &code)) {
			return code;
		}
		request.kind = NCFG_PROTO_REQ_WIFI_CONNECT;
		request.u.wifi_connect.interface = ncfg_proto_str(interface);
		request.u.wifi_connect.network = ncfg_proto_str(first);
	} else {
		return failf("unknown wifi subcommand `%s`; try scan, status, clients, add, "
		    "password, forget, share, connect, disconnect, on or off", subcommand);
	}

	if (request.kind == NCFG_PROTO_REQ_WIFI_DISCONNECT) {
		code = ask_for_ok(options, &request);
		if (code == NCFG_CLI_EXIT_OK) {
			if (options->json) {
				return say_json_ok();
			}
			ncfg_out_line("disconnected");
		}
		return code;
	}
	if (request.kind == NCFG_PROTO_REQ_WIFI_CONNECT) {
		code = ask_for_ok(options, &request);
		if (code == NCFG_CLI_EXIT_OK) {
			if (options->json) {
				return say_json_ok();
			}
			/* **It has joined by the time this prints.** Since 0197 the
			 * daemon waits for the association and reports what happened, so
			 * a failure arrives as an error and never reaches here. The old
			 * text -- "joining; `ncfg wifi status` says whether it worked" --
			 * was the program admitting it did not know the answer to the
			 * question it had just been asked. */
			ncfg_out_writef("joined `%s` on %s\n", first, interface);
		}
		return code;
	}

	if (!ask_or_fail(options, &request, &message, &code)) {
		return code;
	}
	/* A radio with 6 GHz has more to look through than netcfgd waits for, and
	 * asking again joins the sweep under way: twice more at the most, or what it
	 * found is there only for the next time somebody asks (10.972). */
	for (looks = 0; looks < 2 && message.u.response.kind == NCFG_PROTO_RESP_WIFI_SCAN &&
	    strncmp(ncfg_cli_text(message.u.response.u.wifi_scan.stale, stale, sizeof(stale)),
	        "the scan did not finish", 23) == 0; looks++) {
		ncfg_proto_message_free(&message);
		if (!ask_or_fail(options, &request, &message, &code)) {
			return code;
		}
	}
	/*
	 * **The same answer, rendered twice, from the same decoded structure.**
	 * Not two requests and not two readers: what the daemon sent is already an
	 * `ncfg_proto_*` value by this point, so the table and the document are two
	 * spellings of one thing rather than two ideas of what was asked.
	 */
	if (options->json) {
		ncfg_buf_t buf;
		char       said[NCFG_ERROR_MAX];
		int        wrote = 0;

		ncfg_buf_init(&buf, 0);
		switch (message.u.response.kind) {
		case NCFG_PROTO_RESP_WIFI_SCAN:
			wrote = ncfg_cli_json_scan(&message.u.response.u.wifi_scan, &buf, said,
			    sizeof(said));
			break;
		case NCFG_PROTO_RESP_WIFI_STATUS:
			wrote = ncfg_cli_json_wifi_status(&message.u.response.u.wifi_status,
			    &buf, said, sizeof(said));
			break;
		case NCFG_PROTO_RESP_AP_STATIONS:
			wrote = ncfg_cli_json_stations(&message.u.response.u.ap_stations, &buf,
			    said, sizeof(said));
			break;
		case NCFG_PROTO_RESP_RADIOS:
			wrote = ncfg_cli_json_radios(message.u.response.u.radios.items,
			    message.u.response.u.radios.count, &buf, said, sizeof(said));
			break;
		default:
			(void)ncfg_cli_describe_answer(&message.u.response, said, sizeof(said));
			code = failf("the daemon sent %s", said);
			ncfg_buf_free(&buf);
			ncfg_proto_message_free(&message);
			return code;
		}
		code = say_json(&buf, wrote, said);
		ncfg_buf_free(&buf);
		ncfg_proto_message_free(&message);
		return code;
	}
	switch (message.u.response.kind) {
	case NCFG_PROTO_RESP_WIFI_SCAN:
		ncfg_cli_print_scan(&message.u.response.u.wifi_scan);
		break;
	case NCFG_PROTO_RESP_WIFI_STATUS:
		ncfg_cli_print_wifi_status(&message.u.response.u.wifi_status);
		break;
	case NCFG_PROTO_RESP_AP_STATIONS:
		ncfg_cli_print_stations(&message.u.response.u.ap_stations);
		break;
	case NCFG_PROTO_RESP_RADIOS:
		ncfg_cli_print_radios(message.u.response.u.radios.items,
		    message.u.response.u.radios.count);
		break;
	default: {
		char what[NCFG_CLI_SENTENCE_MAX];

		code = failf("the daemon sent %s",
		    ncfg_cli_describe_answer(&message.u.response, what, sizeof(what)));
		ncfg_proto_message_free(&message);
		return code;
	}
	}
	ncfg_proto_message_free(&message);
	return NCFG_CLI_EXIT_OK;
}

/*
 * `ncfg modem` -- which SIM source each modem is on.
 *
 * One subcommand and it is the default, so `ncfg modem` on its own works. A
 * name that is not `status` is refused rather than ignored: silently listing
 * for `ncfg modem swtich` would read as the typo having worked.
 */
/*
 * `ncfg unifi fingerprint URL` and `ncfg unifi devices NAME` (10.1114): read
 * on this machine, from the controller itself, with the key the
 * configuration's block names -- so `devices` compiles the configuration and
 * reads the secret store, as `ncfg status` does.
 */
static int command_unifi(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	char                   run_dir[NCFG_CLI_TEXT_MAX];
	char                   config_dir[NCFG_CLI_TEXT_MAX];
	char                   secrets_dir[NCFG_CLI_TEXT_MAX];
	char                   err[NCFG_ERROR_MAX];
	ncfg_secret_resolver_t secrets;
	ncfg_document_t       *document;
	int                    code;

	if (count == 2 && strcmp(positional[0], "fingerprint") == 0) {
		return ncfg_cli_unifi_fingerprint(positional[1]);
	}
	if (count != 2 || strcmp(positional[0], "devices") != 0) {
		return failf("usage: ncfg unifi fingerprint https://HOST[:PORT], or ncfg unifi "
		    "devices NAME, NAME a `unifi` block's");
	}
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, sizeof(err));
	if (!document) {
		return fail(err);
	}
	memset(&secrets, 0, sizeof(secrets));
	(void)ncfg_config_resolve_dir(options->config_dir, config_dir, sizeof(config_dir));
	if (config_dir[0] && (size_t)snprintf(secrets_dir, sizeof(secrets_dir), "%s/secrets",
	        config_dir) < sizeof(secrets_dir)) {
		secrets.secrets_dir = secrets_dir;
	}
	code = ncfg_cli_unifi_devices(document, &secrets, positional[1], options->json);
	ncfg_document_free(document);
	return code;
}

static int command_modem(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	int                  code = NCFG_CLI_EXIT_FAILED;

	if (count > 0 && strcmp(positional[0], "status") != 0) {
		return failf("unknown modem subcommand `%s`; `ncfg modem` and `ncfg modem "
		    "status` both report what each modem is on", positional[0]);
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_MODEM_LIST;
	if (!ask_or_fail(options, &request, &message, &code)) {
		return code;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_MODEMS) {
		char what[NCFG_CLI_SENTENCE_MAX];

		code = failf("the daemon sent %s",
		    ncfg_cli_describe_answer(&message.u.response, what, sizeof(what)));
		ncfg_proto_message_free(&message);
		return code;
	}
	if (options->json) {
		ncfg_buf_t buf;
		char       said[NCFG_ERROR_MAX];
		int        wrote;

		ncfg_buf_init(&buf, 0);
		wrote = ncfg_cli_json_modems(message.u.response.u.modems.items,
		    message.u.response.u.modems.count, &buf, said, sizeof(said));
		code = say_json(&buf, wrote, said);
		ncfg_buf_free(&buf);
		ncfg_proto_message_free(&message);
		return code;
	}
	ncfg_cli_print_modems(message.u.response.u.modems.items,
	    message.u.response.u.modems.count);
	ncfg_proto_message_free(&message);
	return NCFG_CLI_EXIT_OK;
}

/* Stream events from the daemon until interrupted. */
/*
 * `ncfg monitor --at HOST` (10.703): another node's events, which no stream
 * carries across the estate (fuzznet sec 866). So this polls that node's
 * `events` cursor every two seconds and prints each event as its word --
 * thin, as fuzznet's events are: what changed, to be re-read with `status
 * --at`. A gap, or the node restarting, is said as such. Runs until it is
 * interrupted, as the local monitor runs until its stream ends; a call that
 * fuzznet cannot carry ends it, with the reason, rather than retrying for
 * ever against a node that has gone.
 */
static int command_monitor_at(const ncfg_cli_options_t *options)
{
	static char subjects[256][NCFG_FUZZNET_SUBJECT_TEXT];
	char        socket[1100];
	char        err[NCFG_ERROR_MAX];
	size_t      cursor = (size_t)-1 / 2u; /* past the end: answers where it is now */
	size_t      next = 0;
	size_t      first = 0;
	size_t      count = 0;
	size_t      at;

	if (!ncfg_fuzznet_at_socket(socket, sizeof(socket))) {
		return fail("this user's host socket path does not fit");
	}
	if (!ncfg_fuzznet_events_at(socket, options->at, cursor, &next, &first, subjects,
	        sizeof(subjects) / sizeof(subjects[0]), &count, err, sizeof(err))) {
		return fail(err);
	}
	cursor = next;
	if (!options->json) {
		ncfg_out_writef("watching node %s\n", options->at);
	}
	for (;;) {
		struct timespec pause = { 2, 0 };

		(void)nanosleep(&pause, NULL);
		if (!ncfg_fuzznet_events_at(socket, options->at, cursor, &next, &first, subjects,
		        sizeof(subjects) / sizeof(subjects[0]), &count, err, sizeof(err))) {
			return fail(err);
		}
		if (next < cursor) {
			ncfg_out_writef(options->json ? "{\"event\":\"restarted\"}\n"
			                              : "that node restarted; re-read its status\n");
		} else if (first > cursor) {
			ncfg_out_writef(options->json ? "{\"event\":\"missed\"}\n"
			                              : "some events on that node were missed; re-read "
			                                "its status\n");
		}
		for (at = 0; at < count; at++) {
			/* `net-observed` and the rest: the word after `net-`; anything
			 * else that node published is fuzznet's own and shown whole. */
			const char *word = strncmp(subjects[at], "net-", 4) == 0 ? subjects[at] + 4
			                                                         : subjects[at];

			if (options->json) {
				ncfg_out_writef("{\"event\":\"%s\"}\n", word);
			} else {
				ncfg_out_writef("%s\n", word);
			}
		}
		cursor = next;
		(void)fflush(stdout);
	}
}

static int command_monitor(const ncfg_cli_options_t *options)
{
	char path[NCFG_CLI_TEXT_MAX];
	char err[NCFG_ERROR_MAX];

	if (options->at) {
		return command_monitor_at(options);
	}

	if (!socket_for(options, path, sizeof(path))) {
		return fail("the run directory makes a socket path too long to connect to");
	}
	/*
	 * **The only `--json` here that writes nothing.** An event arrives as one
	 * JSON value on a line and that is already the machine-readable form, so
	 * the flag switches the rendering off rather than switching a writer on --
	 * which is also what keeps an event this build has never heard of whole,
	 * the one property `ncfg monitor` is argued for on.
	 */
	if (!ncfg_cli_stream(path, options->json, err, sizeof(err))) {
		return fail(err);
	}
	return NCFG_CLI_EXIT_OK;
}

/*
 * One request that is answered `ok` and nothing else: reload, confirm, revert.
 *
 * `reload` exits non-zero on a config that does not compile, and that is
 * deliberate: a config that does not compile leaves the last good state in
 * effect, so this is a report and not a failed change -- but the file on disk
 * is not what is running, and a script must not read that as success. The
 * daemon's own diagnostics, which name a file and a line, are the message.
 */
static int command_simple(const ncfg_cli_options_t *options, ncfg_proto_request_kind_t kind,
    const char *said)
{
	ncfg_proto_request_t request;
	int                  code;

	memset(&request, 0, sizeof(request));
	request.kind = kind;
	code = ask_for_ok(options, &request);
	if (code == NCFG_CLI_EXIT_OK) {
		/*
		 * **These three were ignoring `--json`, and the Rust still does.**
		 * They were not among the six arms that refused it, which made them
		 * the one place left where the flag was accepted and changed nothing
		 * -- a script that asked for a document and got "reloaded; the
		 * configuration compiles" is the fault those six refusals existed to
		 * prevent, arriving through the verbs nobody had looked at.
		 */
		if (options->json) {
			return say_json_ok();
		}
		ncfg_out_line(said);
	}
	return code;
}

/* ------------------------------------------------------------------------ *
 * The verbs that begin with a compile
 * ------------------------------------------------------------------------ */

/*
 * Compile the configuration, and hand back the document.
 *
 * **An empty config directory is not an error**, and used to be one. It is the
 * state a fresh install is in: the package ships no configuration and
 * `debian/postinst` says so, so every `ncfg` command that compiled met a fatal
 * `no configuration found` on a machine that was working exactly as designed.
 * The daemon has always disagreed -- it compiles the same empty source set to
 * the default document and serves a socket from it -- and two answers to "what
 * does an empty directory mean" is the drift `netcfgd-host` exists to prevent.
 *
 * **The hooks are recorded and not written.** Of the paths through here, only
 * `apply` needs the scripts on disk; every other one is read-only and used to
 * write them anyway, because the compiler did it on their behalf. `ncfg plan`'s
 * own help says it changes nothing.
 *
 * **`provenance` is the caller's only when it wants the table**, which is
 * `explain` and nothing else: zeroed by the caller, filled in here, and freed
 * by the caller however the compile ended.
 *
 * **But one is built and written either way**, which it was not, and the
 * omission was a real inconsistency rather than a missing feature. This writes
 * `desired.json` to `/run` on every compile; it was leaving `provenance.json`
 * alone, so `/run` could hold a document compiled from one configuration
 * beside a provenance recorded from another, and `ncfg explain` reads both.
 * The Rust writes it on every compile and says why -- "so that what is in
 * /run describes the current configuration whichever binary last ran" -- and
 * `make footprint` is what noticed, on the day it was pointed at this binary.
 *
 * A failure to write is not a failure of the compile, for the reason
 * `command_show` gives about the document beside it: `/run` may be read-only
 * in a container, and the caller asked for a configuration rather than for a
 * file.
 */
/*
 * Compile the configuration, and put the hook bodies on disk where a verb is
 * going to run them.
 *
 * **`hooks.h` states the rule and nothing here obeyed it**: "a caller that
 * compiles to read the configuration has a document that names them and no
 * reason to put them on disk; the one that runs them does." Every verb got the
 * writing sink and none of them ever called `ncfg_pending_hooks_write`, so
 * `ncfg apply` planned `hook.run` against a path in `<run>/hooks/` that
 * nothing had created -- `cannot read ...: No such file or directory`, and an
 * operator's `pre_up` never ran.
 *
 * So `runs_hooks` picks the sink. `apply` is the one caller that passes 1, and
 * it is also where the write's failure has to be the command's: a hook body
 * netcfgd could not write is a script that will not run, and reporting the
 * apply as successful is 0180's whole subject.
 */
static ncfg_document_t *compile_config(const ncfg_cli_options_t *options, char *run_dir,
    size_t run_dir_size, ncfg_provenance_t *provenance, int runs_hooks, char *err,
    size_t err_size)
{
	char                  config_dir[NCFG_CLI_TEXT_MAX];
	char                  factory_dir[NCFG_CLI_TEXT_MAX];
	ncfg_config_sources_t sources = { 0 };
	ncfg_lower_diags_t    diags = { NULL, 0, 0, 0 };
	ncfg_pending_hooks_t *pending;
	ncfg_document_t      *document;
	ncfg_provenance_t     mine;
	ncfg_provenance_t    *table = provenance;

	(void)ncfg_config_resolve_dir(options->config_dir, config_dir, sizeof(config_dir));
	(void)ncfg_config_resolve_factory_dir(options->factory_dir, factory_dir,
	    sizeof(factory_dir));
	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, run_dir_size);

	if (!ncfg_config_load_with_profile(factory_dir, config_dir, &sources, err, err_size)) {
		ncfg_config_sources_free(&sources);
		return NULL;
	}
	pending = runs_hooks ? ncfg_pending_hooks_new(run_dir, err, err_size) : NULL;
	if (runs_hooks && !pending) {
		ncfg_config_sources_free(&sources);
		return NULL;
	}
	if (!table) {
		memset(&mine, 0, sizeof(mine));
		table = &mine;
	}
	document = ncfg_config_compile_with_provenance(&sources,
	    pending ? ncfg_pending_hooks_sink(pending) : ncfg_hook_sink_unwritten(), table,
	    &diags, err, err_size);
	if (!document) {
		size_t at;

		/*
		 * **Every diagnostic, not just the first.** A configuration with three
		 * mistakes in it is three round trips if only one is reported, and
		 * each of the others is a file and a line somebody has to find again.
		 * `total` past `count` is said rather than dropped, because "64 of
		 * 100" is more than a hundred nobody scrolls through (0263).
		 */
		for (at = 0; at < diags.count; at++) {
			char rendered[NCFG_CLI_SENTENCE_MAX];

			ncfg_lower_diag_render(&diags.at[at], rendered, sizeof(rendered));
			(void)fprintf(stderr, "ncfg: %s\n", rendered);
		}
		if (diags.total > diags.count) {
			(void)fprintf(stderr, "ncfg: and %zu more\n", diags.total - diags.count);
		}
		/*
		 * Said, so the caller's `fail(err)` does not say it again without the
		 * line number. A compile that failed with no diagnostic at all -- an
		 * unreadable file, a run directory that will not take the pending
		 * hooks -- keeps its `err`, which is the only thing the operator gets.
		 */
		if (diags.count > 0) {
			err[0] = '\0';
		}
	}
	ncfg_lower_diags_free(&diags);
	/*
	 * **After the document, because a configuration that does not compile has
	 * no hooks to write** -- and before anything acts on it, because the
	 * runner opens these files rather than being handed their contents.
	 *
	 * A failure here fails the compile. The alternative is an apply that
	 * reports success having silently not run somebody's `pre_up`, which is
	 * the case 0180 exists for: the file is opened and the write is what
	 * fails, so what is on disk is a prefix of the operator's script.
	 */
	if (document && pending && !ncfg_pending_hooks_write(pending, err, err_size)) {
		ncfg_document_free(document);
		document = NULL;
	}
	if (document) {
		char ignored[NCFG_ERROR_MAX];

		(void)ncfg_state_write_provenance(run_dir, table, ignored, sizeof(ignored));
	}
	if (table == &mine) {
		ncfg_provenance_free(&mine);
	}
	ncfg_pending_hooks_free(pending);
	ncfg_config_sources_free(&sources);
	return document;
}

/*
 * `ncfg show`: the compiled desired-state document.
 *
 * The desired state is written to `/run` on the way past, as every path that
 * compiles does: answering "why is it like this?" from a file is the product,
 * and it should not require an apply first. A failure to write it is not a
 * failure of the command -- `/run` may be read-only in a container, and the
 * document the operator asked for is on stdout either way.
 */
static int command_show(const ncfg_cli_options_t *options)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             err[NCFG_ERROR_MAX];
	ncfg_document_t *document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err,
	    sizeof(err));
	int              code;

	if (!document) {
		return fail(err);
	}
	(void)ncfg_state_write_desired(run_dir, document, err, sizeof(err));
	code = ncfg_cli_print_document(document, err, sizeof(err)) ? NCFG_CLI_EXIT_OK
	    : fail(err);
	ncfg_document_free(document);
	return code;
}

/*
 * `ncfg block fetch [LIST...]` (0305): download each block list's files from
 * the `url` beside them. The daemon never fetches, so this is what a timer
 * runs; the files it replaces are a changed summary, which the next plan
 * restarts the servers for. Every list with a `url` where none is named.
 */
/*
 * `ncfg list pack TEXT BINARY` (10.1018): a host list's text file as the
 * binary form, which the daemon reads by its magic wherever `file` names it.
 * What it packs is what the daemon would load from TEXT -- merged, the lines
 * that are no entry skipped and counted -- so packing changes nothing about
 * what a rule matches. Written beside BINARY and renamed onto it, so a
 * daemon reading it meanwhile reads the old one whole or the new one whole.
 */
static int command_list(const char **positional, size_t count)
{
	char             err[NCFG_ERROR_MAX];
	char            *files[1];
	ncfg_host_list_t list;
	ncfg_nft_list_t  loaded;
	ncfg_buf_t       packed;
	int              wrote;

	if (count != 3u || strcmp(positional[0], "pack") != 0) {
		return failf("`ncfg list` needs a subcommand: pack TEXT BINARY");
	}
	memset(&list, 0, sizeof(list));
	list.name = (char *)"pack";
	files[0] = (char *)(uintptr_t)positional[1];
	list.file = files;
	list.file_count = 1u;
	if (!ncfg_nft_list_load(&list, &loaded, err, sizeof(err))) {
		return fail(err);
	}
	if (loaded.problem[0]) {
		(void)snprintf(err, sizeof(err), "%s", loaded.problem);
		ncfg_nft_list_free(&loaded);
		return fail(err);
	}
	ncfg_buf_init(&packed, 0);
	wrote = ncfg_nft_list_pack(&loaded, &packed) &&
	    ncfg_write_atomically(positional[2], packed.data, packed.length, 0644u, err, sizeof(err));
	if (wrote) {
		ncfg_out_writef("%s: %zu IPv4 and %zu IPv6 networks and ranges, %zu bytes; %zu "
		    "line(s) skipped\n", positional[2], loaded.range_count[0], loaded.range_count[1],
		    packed.length, loaded.skipped);
	}
	ncfg_buf_free(&packed);
	ncfg_nft_list_free(&loaded);
	return wrote ? NCFG_CLI_EXIT_OK : fail(err[0] ? err : "out of memory packing the list");
}

static int command_block(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             err[NCFG_ERROR_MAX];
	ncfg_document_t *document;
	size_t           at;
	size_t           fetched = 0;
	size_t           failed = 0;

	if (count == 0 || strcmp(positional[0], "fetch") != 0) {
		return failf("`ncfg block` needs a subcommand: fetch [LIST...]");
	}
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, sizeof(err));
	if (!document) {
		return fail(err);
	}
	for (at = 1; at < count; at++) {
		size_t find;
		int    known = 0;

		for (find = 0; find < document->block_list_count; find++) {
			known = known || strcmp(document->block_lists[find].name, positional[at]) == 0;
		}
		if (!known) {
			ncfg_document_free(document);
			return failf("no `block_list` is named `%s`", positional[at]);
		}
	}
	for (at = 0; at < document->block_list_count; at++) {
		const ncfg_block_list_t *list = &document->block_lists[at];
		size_t                   one;
		int                      named = count == 1u;

		for (one = 1; !named && one < count; one++) {
			named = strcmp(positional[one], list->name) == 0;
		}
		if (!named) {
			continue;
		}
		if (!list->url_count && count > 1u) {
			printf("%s: no `url`, so nothing to fetch\n", list->name);
		}
		for (one = 0; one < list->url_count; one++) {
			size_t names = 0;

			if (ncfg_block_list_fetch(list->url[one], list->file[one], NULL, &names, err,
			        sizeof(err))) {
				printf("%s: %s: %zu names\n", list->name, list->file[one], names);
				fetched++;
			} else {
				fprintf(stderr, "%s: %s\n", list->name, err);
				failed++;
			}
		}
	}
	ncfg_document_free(document);
	if (fetched) {
		printf("the next `ncfg apply` restarts the servers whose lists changed\n");
	}
	return failed ? failf("%zu of %zu file(s) could not be fetched", failed, failed + fetched)
	              : NCFG_CLI_EXIT_OK;
}

/* ------------------------------------------------------------------------ *
 * The verbs that begin with a local observation
 * ------------------------------------------------------------------------ */

/*
 * Read the machine.
 *
 * `ncfg_observe_current` is the whole of it -- the round of dumps, the record
 * in the run directory, the files the kernel cannot answer for and the derived
 * answers -- and the reason this program calls that rather than the four
 * underneath it is the reason it exists: the daemon takes the same observation
 * on every tick, and two assemblies of one sequence is how the two would come
 * to disagree about what netcfgd can see.
 *
 * `desired` may be NULL, and here that is not a failure mode but the ordinary
 * one: somebody runs `ncfg status` because something is wrong, and a
 * configuration that has stopped compiling is exactly when.
 */
static int observe_now(const ncfg_cli_options_t *options, const char *run_dir,
    const ncfg_document_t *desired, ncfg_observed_t **out, char *err, size_t err_size)
{
	ncfg_observe_roots_t   roots;
	ncfg_secret_resolver_t secrets;
	char                   secrets_dir[NCFG_CLI_TEXT_MAX];

	if (!ncfg_observe_roots_default(&roots, err, err_size)) {
		return 0;
	}
	/*
	 * **And the resolver file, which `ncfg_observe_roots_default` leaves empty
	 * on purpose.** An observation given no path says nothing about a delivery
	 * rather than reading whatever `/etc/resolv.conf` this machine has -- so
	 * the caller that means the machine's has to say so, and this one does:
	 * `ncfg status` answering nothing about whether netcfgd's own delivery is
	 * still in effect is the question an operator runs it to ask. The daemon
	 * says the same thing a few files away, through the same call, so what is
	 * written and what is compared cannot become two files.
	 */
	(void)ncfg_dns_resolve_conf_path(NULL, roots.resolv_conf, sizeof(roots.resolv_conf));
	/* The hostapd an apply from here would start, for 10.600's question:
	 * the start's own search, so the two cannot name different programs. */
	{
		char *hostapd = ncfg_hostapd_binary();

		(void)snprintf(roots.hostapd, sizeof(roots.hostapd), "%s", hostapd ? hostapd : "");
		free(hostapd);
	}
	/*
	 * The one question an observation asks the secret store, and it is asked
	 * **under the directory this invocation resolved** -- through
	 * `ncfg_config_resolve_dir`, which is the same call `compile_config` makes
	 * a few lines earlier and the only place the three answers are folded into
	 * one: `--config-dir`, then `$NCFG_CONFIG_DIR`, then the machine's.
	 *
	 * This used to read `options->config_dir` alone, and the effect was not
	 * "a default it declined to reach for": an `ncfg` pointed by the
	 * environment -- which is how a unit file and a container image point it
	 * -- compiled the document out of that tree and then asked the secret
	 * store nothing, so `key_matches` and `preshared_matches` came back
	 * unanswered and a rotated WireGuard key could not be noticed by the
	 * program that was looking straight at it. Two rules for one directory,
	 * and the half that read credentials had the narrower one.
	 *
	 * A name that does not fit leaves the question unasked, which is the
	 * honest answer rather than a wrong one.
	 */
	memset(&secrets, 0, sizeof(secrets));
	{
		char config_dir[NCFG_CLI_TEXT_MAX];

		(void)ncfg_config_resolve_dir(options ? options->config_dir : NULL, config_dir,
		    sizeof(config_dir));
		if (config_dir[0] &&
		    (size_t)snprintf(secrets_dir, sizeof(secrets_dir), "%s/secrets",
		    config_dir) < sizeof(secrets_dir)) {
			secrets.secrets_dir = secrets_dir;
		}
	}
	return ncfg_observe_current(run_dir, &roots, secrets.secrets_dir ? &secrets : NULL,
	    desired, out, err, err_size);
}

/*
 * `ncfg status`: what the machine is doing.
 *
 * **The document is wanted and not required.** It reaches the observation
 * through `ncfg_observe_derive`, which needs it to classify links the way the
 * configuration names them and to judge connectivity by the policy it states;
 * without one the links are classified by their kernel kind and the default
 * policy applies, which is a smaller answer rather than a wrong one.
 *
 * **The diagnostics are printed where the Rust swallows them.** `compile` there
 * is called through `.ok()` and a configuration that does not compile produces
 * a status listing with no hint that the desired half of the answer is missing.
 * This prints them and then answers anyway, which is `explain`'s arrangement in
 * the Rust already -- and the exit status stays 0, because the question asked
 * was about the kernel and the kernel answered.
 *
 * **Its own observation, and from a running daemon only who set the
 * regulatory domain** -- `take_regdom_setter` says why each half.
 */
/*
 * Say so if a network the document wants joined has been left disabled.
 *
 * WHY THIS IS A NOTE AND NOT A PLAN ACTION
 *   doc/journal.md 10.337. `ncfg wifi connect` sends `SELECT_NETWORK`, which
 *   disables every other network -- deliberately, because that is what "join
 *   this one" means. Nothing re-enables them: the supplicant's network set is
 *   rewritten only when its recorded hash changes, and the hash is over the
 *   SET rather than over which of them are enabled. So one deliberate join
 *   takes the others out of autoconnect until something puts them back, while
 *   the document goes on saying `autoconnect`.
 *
 *   **Whether a reconcile should undo that is not settled**, and it is the
 *   holder's: an operator who asked for one network may mean "and stay there".
 *   So this says it and changes nothing, which is useful under every answer
 *   that decision could take.
 *
 * WHY IT ASKS THE SUPPLICANT RATHER THAN READING THE OBSERVATION
 *   The observation does not carry the flag. `observe/supplicants.c` reads
 *   `LIST_NETWORKS` in one place and uses `count == 0` from it, freeing
 *   entries whose flags it holds -- and adding the field to the observed model
 *   is a cross-language change, because `observed_test.c` compares it byte for
 *   byte against a witness the Rust model round-trips too.
 *
 * SILENT WHERE IT CANNOT ASK, WHICH IS THE ORDINARY CASE FOR A PERSON
 *   The control socket is root-owned and 0770, so an unprivileged `ncfg
 *   status` cannot open it -- and 10.364 is what happens when that is reported
 *   as a fact about the machine instead of about the caller. No connection is
 *   no sentence.
 */
static void warn_about_disabled_networks(const ncfg_document_t *document,
    const ncfg_observed_t *observed)
{
	char directory[NCFG_SUPPLICANT_PATH_MAX];
	size_t at;

	if (!document || document->network_count == 0u || !observed) {
		return;
	}
	if (!ncfg_supplicant_ctrl_dir(directory, sizeof(directory), NULL, 0)) {
		return;
	}
	for (at = 0; at < observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &observed->backends[at];
		ncfg_supplicant_client_t      *client;
		ncfg_supplicant_entry_t       *entries = NULL;
		size_t                         count = 0;
		size_t                         one;
		char                           body[NCFG_SUPPLICANT_REPLY_MAX];
		char                           why[NCFG_ERROR_MAX];
		int                            said = 0;

		if (backend->kind != NCFG_BACKEND_SUPPLICANT || !backend->running ||
		    !backend->interface) {
			continue;
		}
		client = ncfg_supplicant_connect_within(directory, backend->interface,
		    NCFG_SUPPLICANT_IMPATIENT_MS, NULL, 0);
		if (!client) {
			continue;
		}
		body[0] = '\0';
		why[0] = '\0';
		if (ncfg_supplicant_ask(client, "LIST_NETWORKS", body, sizeof(body), why,
		        sizeof(why)) &&
		    ncfg_supplicant_parse_network_list(body, &entries, &count, why, sizeof(why))) {
			for (one = 0; one < count; one++) {
				const ncfg_wifi_network_t *network;

				if (!ncfg_supplicant_entry_is_disabled(&entries[one])) {
					continue;
				}
				/* The tree's own matcher, so this agrees with what a
				 * join credits a network by rather than comparing
				 * SSIDs a second way. No bssid and no security to
				 * narrow by: a `LIST_NETWORKS` row carries neither. */
				network = ncfg_wifi_network_for(document->networks,
				    document->network_count, &entries[one].ssid, NULL, -1);
				/* A network the document does not name is not this
				 * machine's business, and one it names with
				 * `autoconnect = false` is disabled because it asked
				 * to be. */
				if (!network || !network->autoconnect) {
					continue;
				}
				if (!said) {
					ncfg_out_line("");
					said = 1;
				}
				ncfg_out_writef("`%s` is configured to join automatically and "
				    "%s has it disabled,\n",
				    network->id ? network->id : "?", backend->interface);
				ncfg_out_line("so this machine will not join it on its own. An "
				    "earlier `ncfg wifi connect`");
				ncfg_out_writef("to another network does that. `ncfg wifi connect "
				    "%s` joins it now.\n",
				    network->id ? network->id : "?");
			}
		}
		ncfg_supplicant_entries_free(entries, count);
		ncfg_supplicant_client_free(client);
	}
}

/*
 * What only the daemon knows, from a daemon that is there: who set the
 * regulatory domain, and the stations read back from fuzznet's records
 * (10.674), which `ncfg plan` needs to plan an allow list's prefix the way
 * the daemon will.
 *
 * **Only that, and not the daemon's whole observation**, which is what this
 * first did and what `tests/live/qdisc.sh` refused: the daemon re-observes on
 * the netlink groups it watches and on its tick, so a qdisc set by `tc`, a
 * sysctl or an ethtool setting is not in its observation for up to a pass,
 * and `ncfg status` is run to see the machine now. Making a status request
 * cost the daemon an observation is the other way to get both, and the loop
 * declines it on purpose -- a client polling once a second would hold it at
 * an observation per second (`ncfg_main_woke_for`).
 *
 * So this program observes for itself, as it always has, and asks the daemon
 * for the one thing only a process subscribed at the time can know (0296).
 * Quietly: a daemon that is not there, refuses this caller's tier or answers
 * something unreadable costs the listing that one fact and nothing else.
 */
/* What only the daemon knows, from its own status, onto this observation. */
static void take_theirs(const ncfg_json_doc_t *doc, uint32_t object, ncfg_observed_t *observed)
{
	char             ignored[NCFG_ERROR_MAX];
	ncfg_observed_t *theirs = ncfg_observed_from_status(doc, object, ignored, sizeof(ignored));

	if (theirs) {
		ncfg_cli_take_regdom_setter(observed, theirs);
		ncfg_cli_take_seen(observed, theirs);
		ncfg_cli_take_diagnosis(observed, theirs);
		ncfg_observed_free(theirs);
	}
}

/*
 * **Over fuzznet first** (0311: everything internal goes over its protocols,
 * 10.689): the `status` procedure, on the socket `ncfg_fuzznet_daemon_socket`
 * finds without configuration, judged by the daemon's tiers and fuzznet's
 * permit -- the same function the GUI's client asks through. 1 where it
 * answered whole.
 */
static int take_over_fuzznet(const ncfg_cli_options_t *options, ncfg_observed_t *observed)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             ignored[NCFG_ERROR_MAX];
	char            *json = NULL;
	size_t           length = 0;
	ncfg_json_doc_t *doc = NULL;

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (ncfg_fuzznet_status(run_dir, &json, &length, ignored, sizeof(ignored))) {
		doc = ncfg_json_parse(json, length, ignored, sizeof(ignored));
	}
	free(json);
	if (!doc) {
		return 0;
	}
	take_theirs(doc, ncfg_json_root(doc), observed);
	ncfg_json_free(doc);
	return 1;
}

static void take_from_daemon(const ncfg_cli_options_t *options, ncfg_observed_t *observed)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 path[NCFG_CLI_TEXT_MAX];
	char                 ignored[NCFG_ERROR_MAX];
	int                  absent = 0;

	if (take_over_fuzznet(options, observed)) {
		return;
	}
	/* A daemon with no node, or a fuzznet that would not answer this
	 * caller: the control socket, as before. */
	if (!socket_for(options, path, sizeof(path))) {
		return;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_STATUS;
	if (!ncfg_cli_ask_if_there(path, &request, &message, &absent, ignored, sizeof(ignored))) {
		return;
	}
	if (message.kind == NCFG_PROTO_MESSAGE_RESPONSE &&
	    message.u.response.kind == NCFG_PROTO_RESP_STATUS) {
		take_theirs(message.u.response.u.payload.doc, message.u.response.u.payload.object,
		    observed);
	}
	ncfg_proto_message_free(&message);
}

/*
 * **Another node of the estate** (0311's fleet, 10.691): its own
 * observation, asked through this user's host -- the third of fuzznet's
 * models, a client and its daemon calling a remote one -- and judged there
 * by that node's `remote` block. Nothing of this machine is observed or
 * written: the answer is that node's, and this one is not the subject.
 */
static ncfg_observed_t *status_of(const ncfg_cli_options_t *options, const char *socket,
    char *err, size_t err_size)
{
	char            *json = NULL;
	size_t           length = 0;
	ncfg_json_doc_t *doc;
	ncfg_observed_t *observed;

	err[0] = '\0';
	if (!ncfg_fuzznet_status_at(socket, options->at, &json, &length, err, err_size)) {
		if (!err[0]) {
			ncfg_error_set(err, err_size, "the node did not answer");
		}
		return NULL;
	}
	doc = ncfg_json_parse(json, length, err, err_size);
	free(json);
	if (!doc) {
		return NULL;
	}
	observed = ncfg_observed_from_status(doc, ncfg_json_root(doc), err, err_size);
	ncfg_json_free(doc);
	return observed;
}

static int command_status_at(const ncfg_cli_options_t *options)
{
	char             socket[1100];
	char             err[NCFG_ERROR_MAX];
	ncfg_observed_t *observed;
	int              code = NCFG_CLI_EXIT_OK;

	if (!ncfg_fuzznet_at_socket(socket, sizeof(socket))) {
		return fail("this user's host socket path does not fit");
	}
	observed = status_of(options, socket, err, sizeof(err));
	if (!observed) {
		return fail(err);
	}
	if (options->json) {
		ncfg_buf_t buf;

		ncfg_buf_init(&buf, 0);
		code = say_json_for_a_person(&buf, ncfg_observed_write(observed, &buf, err, sizeof(err)),
		    err);
		ncfg_buf_free(&buf);
	} else {
		char name[64];

		/* By what the estate calls it, beside the key (10.1138), the key still
		 * the line's second word: a script reads it so (tests/hull/home). */
		if (ncfg_fuzznet_host_name(socket, options->at, name, sizeof(name))) {
			ncfg_out_writef("node %s (%s)\n", options->at, name);
		} else {
			ncfg_out_writef("node %s\n", options->at);
		}
		ncfg_cli_print_status(observed);
		ncfg_cli_print_upnp(observed);
		ncfg_cli_print_own_stations(observed);
		ncfg_cli_print_diagnosis(observed, 0);
	}
	ncfg_observed_free(observed);
	return code;
}

/*
 * The other nodes of this user's estate (10.692): the keys `status --at`
 * takes, from this user's host, contacts left out. Every member, not
 * only netcfgd's -- which of them answers `status` is each node's to say,
 * and asking all of them would turn a listing into a fleet-wide wait.
 */
/*
 * `ncfg hosts member HOST GROUP` (10.711): an operator's word that HOST is in
 * GROUP, which is what a sealed value reaches it by. A host may say so of
 * itself and be placed for the group's plain values; only this reaches sealed
 * ones (fuzznet sec 879), so it is here and not left to the host.
 */
static int command_nodes_member(const char *socket, const char **rest, size_t count)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[256];
	char why[NCFG_ERROR_MAX];
	int  silent = 0;

	if (count != 2u) {
		return fail("`ncfg hosts member` takes a host's key and a group");
	}
	if (strlen(rest[0]) != 64u || strspn(rest[0], "0123456789abcdef") != 64u) {
		return fail("a host is its key: 64 lower-case hex digits, as `ncfg hosts` lists them");
	}
	if (rest[1][0] == '\0' || strlen(rest[1]) > 48u ||
	    strspn(rest[1], "abcdefghijklmnopqrstuvwxyz0123456789._/-") != strlen(rest[1])) {
		return fail("a group is a-z 0-9 . _ / -, at most 48 bytes");
	}
	(void)snprintf(line, sizeof(line), "set setting host=%s group/member %s", rest[0], rest[1]);
	why[0] = '\0';
	if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 5000, &silent, why, sizeof(why))) {
		return fail(why[0] ? why : "this user's host did not answer: start one with `ncfg host`");
	}
	if (strcmp(reply, "ok") != 0 && strncmp(reply, "ok ", 3u) != 0) {
		return fail(reply);
	}
	ncfg_out_writef("%.16s is in %s\n", rest[0], rest[1]);
	return NCFG_CLI_EXIT_OK;
}

static int command_nodes(const ncfg_cli_options_t *options, const char **positional, size_t count_of)
{
	static char keys[4096][NCFG_FUZZNET_KEY_TEXT];
	char        socket[1100];
	char        err[NCFG_ERROR_MAX];
	size_t      count = 0;
	size_t      at;

	if (!ncfg_fuzznet_user_socket(socket, sizeof(socket))) {
		return fail("this user's host socket path does not fit");
	}
	if (count_of > 0u && strcmp(positional[0], "let") == 0) {
		err[0] = '\0';
		return ncfg_cli_hosts_let(options, positional + 1, count_of - 1u, err, sizeof(err))
		    ? NCFG_CLI_EXIT_OK : fail(err);
	}
	if (count_of > 0u && strcmp(positional[0], "member") != 0) {
		return fail("`ncfg hosts` lists them, and has two subcommands: member and let");
	}
	/* A person who has joined sees what their host does; one who has not is a
	 * client of this machine, and sees what its root does (0314). */
	if (ncfg_fuzznet_user_host(NCFG_FUZZNET_HOST_USE, err, sizeof(err))) {
		if (count_of > 0u) {
			return command_nodes_member(socket, positional + 1, count_of - 1u);
		}
		err[0] = '\0';
		if (!ncfg_fuzznet_members(socket, keys, sizeof(keys) / sizeof(keys[0]), &count, err,
		        sizeof(err))) {
			return fail(err[0] ? err : "this user's host did not answer");
		}
		/* A host of their own in no estate, as one who only visits is: the
		 * estate they can reach is still this machine's (10.1049). */
		if (count == 0u) {
			char run_dir[NCFG_CLI_TEXT_MAX];

			(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
			if (!ncfg_fuzznet_root_members(run_dir, keys, sizeof(keys) / sizeof(keys[0]), &count,
			        err, sizeof(err))) {
				count = 0;
			}
		}
	} else {
		char run_dir[NCFG_CLI_TEXT_MAX];
		char why[NCFG_ERROR_MAX];

		if (count_of > 0u || ncfg_fuzznet_user_joined()) {
			return fail(err);
		}
		(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
		why[0] = '\0';
		if (!ncfg_fuzznet_root_members(run_dir, keys, sizeof(keys) / sizeof(keys[0]), &count,
		        why, sizeof(why))) {
			char both[NCFG_ERROR_MAX];

			ncfg_error_set(both, sizeof(both), "%s; and this machine's netcfgd did not list "
			               "its estate: %s", err, why);
			return fail(both);
		}
	}
	if (options->json) {
		ncfg_out_writef("[");
		for (at = 0; at < count; at++) {
			ncfg_out_writef("%s\"%s\"", at ? "," : "", keys[at]);
		}
		ncfg_out_writef("]\n");
		return NCFG_CLI_EXIT_OK;
	}
	for (at = 0; at < count; at++) {
		ncfg_out_writef("%s\n", keys[at]);
	}
	/* **Nothing at all read as a fault**: a host in no estate lists no member,
	 * itself included, and printed nothing. Said on stderr, so a script reading
	 * the keys still reads none. */
	if (count == 0u) {
		(void)fprintf(stderr, "ncfg: no hosts: this machine is in no estate yet; "
		                      "`ncfg pair` makes one or joins one\n");
	}
	return NCFG_CLI_EXIT_OK;
}

/*
 * `ncfg join CODE`: what the phone's first screen does, for a person at a
 * keyboard (10.734). `add join` answers at once and asks the host from then on,
 * for fifteen minutes, restarting the daemon once it has joined, so a look may meet
 * no node at all; `idle` means something only after that has had time.
 */
/*
 * fuzznet's holds on a machine (10.1022), through this machine's netcfgd: a
 * local user is no estate member and has none of fuzznet's own verbs, so the
 * root daemon writes the hold for them, judged by their grant (0347).
 *
 *     ncfg hold HOST MINUTES [WHY]     keep HOST up, waking it if it is off
 *     ncfg release HOST [WHY]          let this user's hold go
 *     ncfg holds [HOST]                what holds which machine
 *     ncfg turn-on HOST                wake it, and keep it on until turned off
 *     ncfg turn-off HOST               off now unless held; holds rule it again
 */
/* Every hold in the estate, a page of fuzznet's `list hostup` at a time, as
 * `ncfg_cli_hostup_list_text` says them. Bounded: a page that does not move
 * FROM forward ends it. */
static int holds_listed(const ncfg_cli_options_t *options)
{
	char               run_dir[NCFG_CLI_TEXT_MAX];
	unsigned long      from = 0;
	unsigned           pages;
	int                any = 0;
	ncfg_buf_t         json;
	ncfg_json_writer_t writer;

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	/* `--json` is for a program -- the window's fleet view reads it -- so it
	 * says the same holds as fields, not sentences. */
	if (options->json) {
		ncfg_buf_init(&json, 0);
		ncfg_json_write_init(&writer, &json);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_key(&writer, "holds");
		ncfg_json_write_array_begin(&writer);
	}
	for (pages = 0; pages < 64u; pages++) {
		char          args[40];
		char          answer[4096];
		char          shown[8192];
		char          err[NCFG_ERROR_MAX];
		unsigned long next = 0;

		(void)snprintf(args, sizeof(args), "list %lu", from);
		err[0] = '\0';
		if (!ncfg_fuzznet_root_hostup(run_dir, args, answer, sizeof(answer), err, sizeof(err)) ||
		    strncmp(answer, "ok", 2) != 0) {
			if (options->json) {
				ncfg_buf_free(&json);
			}
			return fail(err[0] ? err : answer);
		}
		if (options->json) {
			if (!ncfg_cli_hostup_list_json(answer, &writer, &next)) {
				ncfg_buf_free(&json);
				return fail(answer);
			}
			if (next <= from) {
				break;
			}
			from = next;
			continue;
		}
		if (!ncfg_cli_hostup_list_text(answer, time(NULL), shown, sizeof(shown), &next)) {
			ncfg_out_writef("%s%s", answer,
			    answer[0] && answer[strlen(answer) - 1u] == '\n' ? "" : "\n");
			return NCFG_CLI_EXIT_OK;
		}
		any |= shown[0] != '\0';
		ncfg_out_writef("%s", shown);
		if (next <= from) {
			break;
		}
		from = next;
	}
	if (options->json) {
		int written;

		ncfg_json_write_array_end(&writer);
		ncfg_json_write_object_end(&writer);
		written = ncfg_json_write_done(&writer);
		if (written) {
			ncfg_out_writef("%.*s\n", (int)json.length, json.data);
		}
		ncfg_buf_free(&json);
		return written ? NCFG_CLI_EXIT_OK : fail("the holds would not write as JSON");
	}
	if (!any) {
		ncfg_out_writef("nothing holds any machine of this estate\n");
	}
	return NCFG_CLI_EXIT_OK;
}

static int command_hostup(const ncfg_cli_options_t *options, const char *command,
    const char **positional, size_t count)
{
	char        run_dir[NCFG_CLI_TEXT_MAX];
	char        args[320];
	char        answer[4096];
	char        err[NCFG_ERROR_MAX];
	char        machine[3u * 64u + 1u];
	const char *why = NULL;

	/*
	 * **HOST as one word of fuzznet's line** (its sec 2094): `self`, a key's
	 * start, or a host's name as its person wrote it, past ASCII and with
	 * spaces, each escaped as the local grammar escapes -- "\xc3\x85sas
	 * telefon" is `\xc3\x85sas%20telefon` -- at most 64 bytes before it. Sent
	 * raw, a name with a space was two words, and fuzznet read the second as
	 * the minutes.
	 */
	if (count >= 1u && (strlen(positional[0]) > 64u ||
	        !ncfg_fuzznet_escape(positional[0], machine, sizeof(machine)))) {
		return fail("HOST is `self`, a host's name or the start of its key: at most 64 bytes");
	}
	if (strcmp(command, "hold") == 0) {
		char         *end = NULL;
		unsigned long minutes = count >= 2u ? strtoul(positional[1], &end, 10) : 0ul;

		if (count < 2u || count > 3u || !end || *end || minutes == 0ul || minutes > 10080ul) {
			return fail("`ncfg hold HOST MINUTES [WHY]`: HOST is `self`, a host's name or the "
			            "start of its key; MINUTES 1 to 10080");
		}
		why = count == 3u ? positional[2] : NULL;
		(void)snprintf(args, sizeof(args), "hold %s %lu%s%.40s", machine, minutes * 60ul,
		    why ? " " : "", why ? why : "");
	} else if (strcmp(command, "release") == 0) {
		if (count < 1u || count > 2u) {
			return fail("`ncfg release HOST [WHY]` lets go of this user's hold");
		}
		why = count == 2u ? positional[1] : NULL;
		(void)snprintf(args, sizeof(args), "release %s%s%.40s", machine,
		    why ? " " : "", why ? why : "");
	} else if (strcmp(command, "turn-on") == 0 || strcmp(command, "turn-off") == 0) {
		if (count != 1u) {
			return fail("`ncfg turn-on HOST` and `ncfg turn-off HOST`: HOST is `self`, a "
			            "host's name or the start of its key");
		}
		(void)snprintf(args, sizeof(args), "%s %s", command + 5, machine);
	} else if (count == 1u) {
		(void)snprintf(args, sizeof(args), "get %s", machine);
	} else if (count == 0u) {
		return holds_listed(options);
	} else {
		return fail("`ncfg holds [HOST]`");
	}
	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	err[0] = '\0';
	if (!ncfg_fuzznet_root_hostup(run_dir, args, answer, sizeof(answer), err, sizeof(err))) {
		return fail(err);
	}
	if (strncmp(answer, "ok", 2) != 0) {
		return fail(answer);
	}
	if (count == 1u && strcmp(command, "holds") == 0) {
		char shown[512];

		if (ncfg_cli_hostup_get_text(positional[0], answer, time(NULL), shown, sizeof(shown))) {
			ncfg_out_writef("%s", shown);
			return NCFG_CLI_EXIT_OK;
		}
	}
	ncfg_out_writef("%s%s", answer, answer[0] && answer[strlen(answer) - 1u] == '\n' ? "" : "\n");
	return NCFG_CLI_EXIT_OK;
}

/*
 * `ncfg control user NAME TIER [estate] --at HOST`, or `NAME default`: a grant
 * on another machine, set there by its `grant` procedure as root's helper sets
 * one here (0347's "from anywhere", 10.1025). That host's `remote` block must
 * give this one `admin`, and through root's node only an admin's grant with
 * `estate` may ask it.
 */
static int command_grant_at(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	char socket[1100];
	char args[160];
	char answer[1024];
	char err[NCFG_ERROR_MAX];

	if (count < 3u || count > 4u || strcmp(positional[0], "user") != 0) {
		return fail("with --at, `ncfg control` sets one user's grant there: `ncfg control "
		            "user NAME TIER [estate] --at HOST`, or `NAME default`");
	}
	if (snprintf(args, sizeof(args), "%s %s%s%s", positional[1], positional[2],
	        count == 4u ? " " : "", count == 4u ? positional[3] : "") >= (int)sizeof(args)) {
		return fail("that grant is too long to send");
	}
	if (!ncfg_fuzznet_at_socket(socket, sizeof(socket))) {
		return fail("this user's host socket path does not fit");
	}
	err[0] = '\0';
	if (!ncfg_fuzznet_grant_at(socket, options->at, args, answer, sizeof(answer), err,
	        sizeof(err))) {
		return fail(err);
	}
	if (strncmp(answer, "ok", 2) != 0) {
		return fail(answer);
	}
	ncfg_out_writef("%s: %s\n", options->at, answer[2] == ' ' ? answer + 3 : answer);
	return NCFG_CLI_EXIT_OK;
}

/*
 * The estate's alarms (fuzznet sec 1817, project.md 10.1026), through this
 * machine's netcfgd, whose node keeps the estate's list:
 *
 *     ncfg alarms                      HOST LEVEL SUBJECT SEEN: TEXT, a line each
 *     ncfg alarms seen HOST SUBJECT    a person has seen it; it stays until mended
 */
static int command_alarms(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	char   run_dir[NCFG_CLI_TEXT_MAX];
	char   args[160];
	char   answer[4096];
	char   err[NCFG_ERROR_MAX];
	size_t from = 0;
	int    page;
	ncfg_buf_t         out;
	ncfg_json_writer_t writer;

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (count > 0u && strcmp(positional[0], "seen") == 0) {
		if (count != 3u || snprintf(args, sizeof(args), "seen %.64s %.64s", positional[1],
		                       positional[2]) >= (int)sizeof(args)) {
			return fail("`ncfg alarms seen HOST SUBJECT`: HOST the 16 digits `ncfg alarms` "
			            "names it by");
		}
		err[0] = '\0';
		if (!ncfg_fuzznet_root_call(run_dir, "alarms", args, answer, sizeof(answer), err,
		        sizeof(err))) {
			return fail(err);
		}
		if (strncmp(answer, "ok", 2) != 0) {
			return fail(answer);
		}
		return NCFG_CLI_EXIT_OK;
	}
	if (count > 0u) {
		return fail("`ncfg alarms` lists them; `ncfg alarms seen HOST SUBJECT` marks one seen");
	}
	ncfg_buf_init(&out, 0);
	ncfg_json_write_init(&writer, &out);
	ncfg_json_write_array_begin(&writer);
	/* A page at a time, as fuzznet gives them, and no more pages than a list
	 * of 64 each could need: a node answering `more` for ever is a fault, not
	 * a reason to ask for ever. */
	for (page = 0; page < 256; page++) {
		size_t shown = 0;
		int    more = 0;
		char  *word;
		char  *rest;
		int    at;

		(void)snprintf(args, sizeof(args), "list %zu", from);
		err[0] = '\0';
		if (!ncfg_fuzznet_root_call(run_dir, "alarms", args, answer, sizeof(answer), err,
		        sizeof(err))) {
			ncfg_buf_free(&out);
			return fail(err);
		}
		if (strncmp(answer, "ok ", 3) != 0) {
			ncfg_buf_free(&out);
			return fail(answer);
		}
		rest = answer + 3;
		for (at = 0; (word = strtok_r(at == 0 ? rest : NULL, " \r\n", &rest)) != NULL; at++) {
			char       *field[6];
			char        text[512];
			long        n;
			int         f;
			char       *cut = word;

			if (at == 1) {
				shown = (size_t)strtoul(word, NULL, 10);
			} else if (at == 2) {
				more = word[0] == '1';
			}
			if (at < 3) {
				continue;
			}
			for (f = 0; f < 6; f++) {
				field[f] = cut;
				cut = f < 5 ? strchr(cut, ',') : NULL;
				if (f < 5 && !cut) {
					break;
				}
				if (cut) {
					*cut++ = '\0';
				}
			}
			if (f < 5) {
				continue;
			}
			n = ncfg_fuzznet_unescape(field[5], strlen(field[5]), text, sizeof(text) - 1u);
			text[n > 0 ? n : 0] = '\0';
			if (options->json) {
				ncfg_json_write_object_begin(&writer);
				ncfg_json_write_member_string(&writer, "host", field[0]);
				ncfg_json_write_member_string(&writer, "subject", field[1]);
				ncfg_json_write_member_string(&writer, "level", field[2]);
				ncfg_json_write_member_int(&writer, "since_ms",
				    (int64_t)strtoll(field[3], NULL, 10));
				ncfg_json_write_member_bool(&writer, "seen", strcmp(field[4], "0") != 0);
				ncfg_json_write_member_string(&writer, "text", text);
				ncfg_json_write_object_end(&writer);
				continue;
			}
			{
				/* Another host's sentence, on this person's terminal: UTF-8 as
				 * it came, a control or what hides as `%XX` (10.1138). */
				char drawn[3u * sizeof(text)];

				(void)ncfg_fuzznet_shown(text, strlen(text), drawn, sizeof(drawn));
				ncfg_out_writef("%s %s %s %s: %s\n", field[0], field[2], field[1],
				    strcmp(field[4], "0") != 0 ? "seen" : "unseen", drawn);
			}
		}
		if (!more || shown == 0u) {
			int said = 1;

			if (options->json) {
				ncfg_json_write_array_end(&writer);
				said = ncfg_cli_say_json(&writer, "the estate's alarms", err, sizeof(err));
			}
			ncfg_buf_free(&out);
			return said ? NCFG_CLI_EXIT_OK : fail(err);
		}
		from += shown;
	}
	ncfg_buf_free(&out);
	return fail("the alarm list did not end after 256 pages");
}

static int command_join(const char *const *positional, size_t count_of)
{
	static char     keys[16][NCFG_FUZZNET_KEY_TEXT];
	const struct timespec look = {0, 500000000L};
	char            socket[1100];
	char            line[NCFG_FUZZNET_REQUEST_MAX];
	char            reply[1024];
	char            why[NCFG_ERROR_MAX];
	int             silent = 0;
	int             looks;

	if (count_of != 1u) {
		return fail("`ncfg join` takes one code, which `ncfg pair` drew");
	}
	if (!ncfg_fuzznet_user_host(NCFG_FUZZNET_HOST_MAKE, why, sizeof(why))) {
		return fail(why);
	}
	if (!ncfg_fuzznet_user_socket(socket, sizeof(socket))) {
		return fail("this user's host socket path does not fit");
	}
	/*
	 * **One estate a person, and said before anything is asked.** A host starts
	 * as an estate of its own, so joining a second one looked like the way to
	 * reach a second machine. This answered at once with the first one's key,
	 * and the code had meanwhile paired the two in a way that kept them from
	 * ever reaching each other once the machine was brought into the estate
	 * (project.md 10.968).
	 */
	{
		size_t members = 0;

		if (ncfg_fuzznet_members(socket, keys, sizeof(keys) / sizeof(keys[0]), &members, why,
		        sizeof(why)) && members > 0u) {
			return failf("you are in an estate already, the one %.16s is in, and a person is in "
			    "one. To reach another machine from here too, bring it in: `sudo ncfg pair` on a "
			    "machine of that estate prints a code, and on the new one it is `sudo ncfg pair "
			    "open` and `sudo ncfg pair join CODE`", keys[0]);
		}
	}
	if (snprintf(line, sizeof(line), "add join %s", positional[0]) >= (int)sizeof(line)) {
		return fail("that code is too long to be one");
	}
	if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 5000, &silent, why, sizeof(why))) {
		return fail(why);
	}
	if (strncmp(reply, "ok", 2u) != 0) {
		return fail(reply);
	}
	for (looks = 0; looks < 1860; looks++) {
		size_t members = 0;

		why[0] = '\0';
		if (ncfg_fuzznet_members(socket, keys, sizeof(keys) / sizeof(keys[0]), &members, why,
		        sizeof(why)) && members > 0u) {
			ncfg_out_writef("%s\n", keys[0]);
			return NCFG_CLI_EXIT_OK;
		}
		if (looks > 10 && ncfg_fuzznet_ask(socket, "get join", reply, sizeof(reply), 1000,
		        &silent, why, sizeof(why)) && strstr(reply, "idle")) {
			return fail("the host did not let this user in");
		}
		/* Ten seconds is long on any network. Silence is all a firewall
		 * that drops says, so this is where it has to be said. */
		if (looks == 20) {
			(void)fprintf(stderr, "ncfg: no answer yet. The host that drew the code has to be "
			    "on, the code not used or run out, and its firewall has to let UDP port %u "
			    "in; `ncfg pair` there says more. Still asking.\n", NCFG_FUZZNET_PORT);
		}
		(void)nanosleep(&look, NULL);
	}
	return fail("the host did not answer");
}

static int command_status(const ncfg_cli_options_t *options)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             err[NCFG_ERROR_MAX];
	ncfg_document_t *document;
	ncfg_observed_t *observed = NULL;
	int              code = NCFG_CLI_EXIT_OK;

	if (options->at) {
		return command_status_at(options);
	}
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, sizeof(err));
	if (!observe_now(options, run_dir, document, &observed, err, sizeof(err))) {
		ncfg_document_free(document);
		return fail(err);
	}
	take_from_daemon(options, observed);
	/* As every path that observes does: answering "why is it like this?" from
	 * a file is the product. A `/run` that will not take it is not a failure
	 * of the command -- the listing the operator asked for is on stdout. */
	(void)ncfg_state_write_observed(run_dir, observed, err, sizeof(err));
	if (options->json) {
		/*
		 * **The file that was just written, on stdout**, and deliberately the
		 * same writer: `observed.json` under the run directory and this are
		 * one document, and a second spelling of it so that a pipe looks
		 * different from a file is the drift 0263 spends its length refusing.
		 * `doc/schema/observed.json` is the witness for both.
		 */
		ncfg_buf_t buf;

		ncfg_buf_init(&buf, 0);
		code = say_json_for_a_person(&buf, ncfg_observed_write(observed, &buf, err, sizeof(err)),
		    err);
		ncfg_buf_free(&buf);
	} else {
		ncfg_cli_print_status(observed);
		ncfg_cli_print_node(run_dir);
		ncfg_cli_print_upnp(observed);
		ncfg_cli_print_own_stations(observed);
		/* After the listing, like the two notes under `plan`: it is a fact
		 * about the machine rather than a member of the answer. */
		warn_about_disabled_networks(document, observed);
		ncfg_cli_print_diagnosis(observed, 0);
	}
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return code;
}

/*
 * Say that the configuration directory is empty, where that explains the plan.
 *
 * A bare `nothing to do` is ambiguous in the one case it matters: somebody who
 * pointed `--config-dir` at the wrong directory gets the same two words as
 * somebody whose machine genuinely has nothing to change. So the fact is a note
 * under the answer rather than instead of one.
 *
 * Unreadable rather than empty is silent, and `compile_config` has already
 * failed with the real error by then -- a second, vaguer sentence about the
 * same directory helps nobody.
 */
static void note_empty_config(const ncfg_cli_options_t *options)
{
	char                  config_dir[NCFG_CLI_TEXT_MAX];
	char                  factory_dir[NCFG_CLI_TEXT_MAX];
	char                  err[NCFG_ERROR_MAX];
	ncfg_config_sources_t sources = { 0 };

	(void)ncfg_config_resolve_dir(options->config_dir, config_dir, sizeof(config_dir));
	(void)ncfg_config_resolve_factory_dir(options->factory_dir, factory_dir,
	    sizeof(factory_dir));
	if (!ncfg_config_load_with_profile(factory_dir, config_dir, &sources, err, sizeof(err))) {
		ncfg_config_sources_free(&sources);
		return;
	}
	if (sources.count == 0) {
		ncfg_out_line("");
		ncfg_out_writef("there is no configuration in %s, so netcfgd manages nothing "
		    "here.\n", config_dir);
		ncfg_out_line("`ncfg draft` writes one from how the machine runs now, and "
		    "`ncfg wifi add SSID`");
		ncfg_out_line("a wireless network.");
	}
	ncfg_config_sources_free(&sources);
}

/*
 * Say so if another daemon manages an interface this plan touches.
 *
 * After the plan rather than as a plan warning: it is not a fact about the
 * plan, which is correct either way. It is a fact about the machine that makes
 * the plan unlikely to stick.
 */
static void warn_about_contention(const ncfg_document_t *document,
    const ncfg_observed_t *observed)
{
	ncfg_contention_where_t where;
	ncfg_interface_claim_t *claims;
	ncfg_contenders_t       found;
	char                    err[NCFG_ERROR_MAX];
	size_t                  count = 0;
	size_t                  at;

	if (!document || document->interface_count == 0) {
		return;
	}
	claims = calloc(document->interface_count, sizeof(*claims));
	if (!claims) {
		return;
	}
	for (at = 0; at < document->interface_count; at++) {
		const ncfg_observed_link_t *link =
		    ncfg_observed_link(observed, document->interfaces[at].name);

		/*
		 * Only the ones the machine actually has. A claim carries a kernel
		 * index, and an interface the document names and the kernel does not
		 * has none to compare against.
		 *
		 * **The index is checked rather than cast**, which is 0263's narrowing
		 * rule where the model's `int64_t` meets a field the width of the
		 * kernel's. An index outside the range is skipped rather than
		 * truncated: a claim carrying the low half of somebody else's number
		 * would match a contender against an interface nobody named.
		 */
		if (link && link->index > 0 && link->index <= (int64_t)UINT32_MAX) {
			claims[count].name = document->interfaces[at].name;
			claims[count].index = (uint32_t)link->index;
			claims[count].radio = link->wireless;
			claims[count].kind = link->kind;
			count++;
		}
	}
	memset(&found, 0, sizeof(found));
	ncfg_contention_machine(&where);
	/*
	 * The daemon's seam, read the daemon's way (`daemon_world.c`): a named run
	 * root is a fixture, so the namespace question does not arise. Without it
	 * a plan run by a test read the host's own `/run`, and a warnings test
	 * gained a line the day ifupdown became a contender, on a machine whose
	 * ifupdown held `eth0` (10.846).
	 */
	{
		const char *run = getenv(NCFG_CONTENTION_RUN_ROOT_ENV);
		const char *proc = getenv(NCFG_CONTENTION_PROC_ROOT_ENV);

		if (run && run[0]) {
			where.run_root = run;
			where.run_root_is_the_machines = 0;
			where.etc_root = NULL;
		}
		if (proc && proc[0]) {
			where.proc_root = proc;
		}
	}
	if (count > 0 && ncfg_contenders_find(&where, claims, count, &found, err, sizeof(err))) {
		for (at = 0; at < found.count; at++) {
			ncfg_buf_t said;

			ncfg_buf_init(&said, 0);
			if (ncfg_contender_describe(&found.at[at], &said, err, sizeof(err))) {
				ncfg_out_line("");
				ncfg_out_writef("warning: %s\n", ncfg_buf_text(&said));
			}
			ncfg_buf_free(&said);
		}
	}
	ncfg_contenders_free(&found);
	free(claims);
}

/*
 * What the planner is told, from what was typed.
 *
 * `revert_to` is deliberately absent: it is the hash of the document a window
 * would revert to, and this build arms no window. `ncfg_plan_confirm_window`
 * still answers from `global { confirm = ... }`, so the plan says a window
 * would be armed -- which is true of the plan and, in this build, of nothing
 * that happens afterwards. It is one more reason `apply` is refused below.
 */
static void plan_options_of(const ncfg_cli_options_t *options, ncfg_plan_options_t *out)
{
	memset(out, 0, sizeof(*out));
	out->confirm_window = options->confirm;
	out->allow_disruption = options->allow_disruption.items;
	out->allow_disruption_count = options->allow_disruption.count;
	/* The two consents that used to be parsed and dropped: `--strand-credentials`
	 * and `--restart-wedged` reached `ncfg_cli_options_t` and stopped there,
	 * so a plan refused a stranding the operator had consented to and declined
	 * to restart a backend they had named. `strand.c` and `wedged.c` read
	 * them. */
	out->strand_credentials = options->strand_credentials.items;
	out->strand_credentials_count = options->strand_credentials.count;
	out->restart_wedged = options->restart_wedged.items;
	out->restart_wedged_count = options->restart_wedged.count;
}

/*
 * **A user's plan is the daemon's** (10.1016). This program observes for
 * itself, and a user may not read the nftables dumps or root's processes'
 * namespaces, so a user's own plan replaced a firewall that was installed
 * and started a dhcpcd that was running. The daemon's plan, which the window
 * and the TUI show, sees both, and the view tier may ask for it. So where the
 * caller is not root and named nothing that would make the plan its own -- a
 * configuration, a consent, JSON -- that is what is printed; `--run-dir` says
 * only which daemon to ask.
 * 1 where it was; 0 to plan here, as root does and as a user does where no
 * daemon answers or this one refuses.
 */
static int plan_from_daemon(const ncfg_cli_options_t *options)
{
	ncfg_proto_request_t ask;
	ncfg_proto_message_t answer;
	char                 path[NCFG_CLI_TEXT_MAX];
	char                 ignored[NCFG_ERROR_MAX];
	int                  absent = 0;
	int                  printed = 0;

	if (geteuid() == 0 || options->json || options->config_dir ||
	    options->confirm.has || options->allow_disruption.count ||
	    options->restart_wedged.count || options->strand_credentials.count) {
		return 0;
	}
	if (!socket_for(options, path, sizeof(path))) {
		return 0;
	}
	memset(&ask, 0, sizeof(ask));
	ask.kind = NCFG_PROTO_REQ_PLAN;
	if (!ncfg_cli_ask_if_there(path, &ask, &answer, &absent, ignored, sizeof(ignored))) {
		return 0;
	}
	if (answer.kind == NCFG_PROTO_MESSAGE_RESPONSE &&
	    answer.u.response.kind == NCFG_PROTO_RESP_PLAN) {
		ncfg_cli_print_plan_answer(answer.u.response.u.payload.doc,
		    answer.u.response.u.payload.object);
		printed = 1;
	}
	ncfg_proto_message_free(&answer);
	return printed;
}

/* `ncfg plan`: what would change, changing nothing. */
static int command_plan(const ncfg_cli_options_t *options)
{
	char                run_dir[NCFG_CLI_TEXT_MAX];
	char                err[NCFG_ERROR_MAX];
	ncfg_document_t    *document;
	ncfg_observed_t    *observed = NULL;
	ncfg_plan_options_t how;
	ncfg_plan_t        *plan;
	int                 code = NCFG_CLI_EXIT_OK;

	if (options->at) {
		ncfg_proto_request_t ask;
		ncfg_proto_message_t answer;

		if (options->json) {
			return fail("`plan --at` prints for a person, and has no --json");
		}
		memset(&ask, 0, sizeof(ask));
		ask.kind = NCFG_PROTO_REQ_PLAN;
		if (!ask_or_fail(options, &ask, &answer, &code)) {
			return code;
		}
		if (answer.u.response.kind == NCFG_PROTO_RESP_PLAN) {
			ncfg_cli_print_plan_answer(answer.u.response.u.payload.doc,
			    answer.u.response.u.payload.object);
		} else {
			code = fail("that host answered something else than a plan");
		}
		ncfg_proto_message_free(&answer);
		return code;
	}
	if (plan_from_daemon(options)) {
		return NCFG_CLI_EXIT_OK;
	}
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, sizeof(err));
	if (!document) {
		return fail(err);
	}
	if (!observe_now(options, run_dir, document, &observed, err, sizeof(err))) {
		ncfg_document_free(document);
		return fail(err);
	}
	take_from_daemon(options, observed);
	if (geteuid() != 0 && !options->json) {
		(void)fprintf(stderr, "ncfg: planned from what this user can see, which is not "
		    "the firewall or root's processes;\n"
		    "ncfg:   the daemon's own plan is a member of the netcfgd group's, or root's\n");
	}
	/* Even a plan writes what it decided and what it saw. */
	(void)ncfg_state_write_desired(run_dir, document, err, sizeof(err));
	(void)ncfg_state_write_observed(run_dir, observed, err, sizeof(err));

	plan_options_of(options, &how);
	plan = ncfg_plan_build(document, observed, &how, err, sizeof(err));
	if (!plan) {
		ncfg_observed_free(observed);
		ncfg_document_free(document);
		return fail(err);
	}
	if (options->json) {
		/*
		 * **The plan alone, and neither note under it.** The empty-config
		 * note and the contention warning are sentences addressed to a person
		 * -- one says where to write a first configuration, the other says
		 * another daemon is fighting for an interface -- and both are facts
		 * about the machine rather than members of the plan. Printing them
		 * beside a JSON document would put two lines that are not JSON on a
		 * stream that promised to be one value. The Rust skips them here too.
		 */
		ncfg_buf_t buf;

		ncfg_buf_init(&buf, 0);
		code = say_json_for_a_person(&buf, ncfg_plan_write(plan, &buf, err, sizeof(err)), err);
		ncfg_buf_free(&buf);
	} else {
		ncfg_cli_print_plan(plan);
		note_empty_config(options);
		warn_about_contention(document, observed);
	}
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return code;
}

/*
 * The `uplink` set, written here where no daemon is listening: the console
 * of a machine with no network, which is who `ncfg wifi add` writes files
 * directly for. The daemon composes the same set through the same calls
 * (`ncfg_uplink_make`), so the two cannot disagree about what it holds.
 */
int ncfg_cli_uplink_here(const ncfg_cli_options_t *options, char *err, size_t err_size)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             config_dir[NCFG_CLI_TEXT_MAX];
	char             factory_dir[NCFG_CLI_TEXT_MAX];
	ncfg_document_t *document;
	ncfg_observed_t *observed = NULL;
	ncfg_uplink_t    uplink;
	int              denied = 0;
	int              ok;

	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, err_size);
	if (!document) {
		return 0;
	}
	if (!observe_now(options, run_dir, document, &observed, err, err_size)) {
		ncfg_document_free(document);
		return 0;
	}
	(void)ncfg_config_resolve_dir(options->config_dir, config_dir, sizeof(config_dir));
	(void)ncfg_config_resolve_factory_dir(options->factory_dir, factory_dir,
	    sizeof(factory_dir));
	ok = ncfg_uplink_compose(config_dir, document, observed, &uplink, err, err_size) &&
	    ncfg_uplink_write(config_dir, factory_dir, &uplink, &denied, err, err_size);
	ncfg_uplink_free(&uplink);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return ok;
}

/* `ncfg uplink`: through the daemon where one listens, here where none does. */
static int command_uplink(const ncfg_cli_options_t *options, size_t count)
{
	char                 socket_path[NCFG_CLI_PATH_MAX];
	char                 err[NCFG_ERROR_MAX];
	ncfg_proto_request_t request;
	int                  ok;

	if (count > 0u) {
		return fail("`ncfg uplink` takes nothing: it groups the cable and the wifi this "
		    "machine already has");
	}
	if (!ncfg_cli_daemon_socket(options, socket_path, sizeof(socket_path))) {
		return fail("the run directory makes a socket path too long to connect to");
	}
	if (ncfg_cli_daemon_listening(socket_path)) {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_UPLINK_MAKE;
		ok = ncfg_cli_ask_ok(socket_path, &request, err, sizeof(err));
	} else {
		ok = ncfg_cli_may_write_here(options, socket_path, err, sizeof(err)) &&
		    ncfg_cli_uplink_here(options, err, sizeof(err));
	}
	if (!ok) {
		return fail(err);
	}
	/* Not "`ncfg apply` puts it to work": `on_drift` defaults to `reconcile`,
	 * so the daemon acts on the write at once, and on funklapthai it did. */
	ncfg_out_line("wrote the `uplink` group: the cable while one is in, the wifi when not. "
	    "netcfgd acts on it now, or at `ncfg apply` where `on_drift` is `report`");
	return NCFG_CLI_EXIT_OK;
}

/*
 * `ncfg draft`: a configuration for this machine as it runs now, on stdout.
 * `ncfg draft write` keeps it, as the drop-ins the window and `ncfg config`
 * change, where there is no configuration yet.
 *
 * Compiled here before anything is done with it, so what somebody keeps is
 * never refused the first time netcfgd reads it. It answers 1, and `write`
 * keeps nothing, where it would take the machine off the network: the default
 * route leaves by a link a draft cannot carry (0342).
 */
static int command_draft(const ncfg_cli_options_t *options, const char **positional, size_t count)
{
	char                    run_dir[NCFG_CLI_TEXT_MAX];
	char                    config_dir[NCFG_CLI_TEXT_MAX];
	char                    resolv_conf[NCFG_CLI_TEXT_MAX];
	char                    err[NCFG_ERROR_MAX];
	const char             *proc = getenv(NCFG_CONTENTION_PROC_ROOT_ENV);
	const int               keep = count == 1u && strcmp(positional[0], "write") == 0;
	ncfg_contention_where_t where;
	ncfg_observed_t        *observed = NULL;
	ncfg_draft_facts_t      facts;
	ncfg_draft_t            draft;
	ncfg_buf_t              text;
	ncfg_config_file_t      file;
	ncfg_config_sources_t   sources = { .at = &file, .count = 1u, .capacity = 1u };
	ncfg_document_t        *document;
	int                     code = NCFG_CLI_EXIT_OK;

	if (count > 0u && !keep) {
		return fail("`ncfg draft` prints one, and `ncfg draft write` keeps it");
	}
	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	(void)ncfg_config_resolve_dir(options->config_dir, config_dir, sizeof(config_dir));
	if (!observe_now(options, run_dir, NULL, &observed, err, sizeof(err))) {
		return fail(err);
	}
	ncfg_contention_machine(&where);
	(void)ncfg_dns_resolve_conf_path(NULL, resolv_conf, sizeof(resolv_conf));
	ncfg_draft_facts_read(proc && proc[0] ? proc : where.proc_root, resolv_conf, &facts);
	if (!ncfg_draft_make(observed, &facts, &draft, err, sizeof(err))) {
		ncfg_observed_free(observed);
		return fail(err);
	}
	ncfg_observed_free(observed);
	ncfg_buf_init(&text, 0);
	ncfg_draft_print(&draft, &text);
	if (!keep) {
		ncfg_out_write(ncfg_buf_text(&text));
	}

	file.name = strdup("draft");
	file.length = text.length;
	file.text = ncfg_buf_take(&text, NULL);
	document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, err, sizeof(err));
	free(file.name);
	free(file.text);
	if (!document) {
		code = failf("what `ncfg draft` wrote does not compile, which is a fault in it: %s", err);
	} else if (keep && draft.uplink_is_radio) {
		/* Everything but the one thing nobody can read off the machine, so that
		 * what is left to do is one command and not a configuration. */
		code = !ncfg_draft_store(&draft, config_dir, err, sizeof(err)) ? fail(err)
		    : failf("this machine is on the network by %s, a wifi network whose passphrase is "
		      "nothing to be read here. The rest is written, in %s/conf.d", draft.uplink_missing,
		      config_dir);
	} else if (draft.uplink_missing[0] != '\0') {
		code = failf("the default route leaves by %s, which a draft cannot configure: with it "
		    "alone the machine would be off the network", draft.uplink_missing);
	} else if (draft.addressed == 0) {
		code = fail("no interface here has an address, so there is none to write down");
	} else if (keep) {
		if (ncfg_draft_store(&draft, config_dir, err, sizeof(err))) {
			ncfg_out_writef("wrote %zu files to %s/conf.d, and %s/netcfgd.conf says what they "
			    "are\n", draft.file_count, config_dir, config_dir);
		} else {
			code = fail(err);
		}
	}
	ncfg_document_free(document);
	ncfg_draft_free(&draft);
	return code;
}

/*
 * `ncfg explain internet`, and `ncfg explain` alone: why is there no internet?
 *
 * For somebody who does not know which interface to ask about, so it is the
 * bare verb's answer too (project.md 10.1152). This machine's own observation
 * with the daemon's answer over it, as `status` has it, so that it works with
 * no daemon running; another host's answer is in its status, and one from
 * before the answer was there is worked out here from what it did send.
 */
static int command_explain_internet(const ncfg_cli_options_t *options)
{
	char                  text[1100];
	char                  err[NCFG_ERROR_MAX];
	ncfg_document_t      *document = NULL;
	ncfg_observed_t      *observed = NULL;
	ncfg_connectivity_t  *verdict;
	int                   code = NCFG_CLI_EXIT_OK;

	err[0] = '\0';
	if (options->at) {
		if (!ncfg_fuzznet_at_socket(text, sizeof(text))) {
			return fail("this user's host socket path does not fit");
		}
		observed = status_of(options, text, err, sizeof(err));
	} else {
		document = compile_config(options, text, sizeof(text), NULL, 0, err, sizeof(err));
		if (observe_now(options, text, document, &observed, err, sizeof(err))) {
			take_from_daemon(options, observed);
		}
	}
	if (!observed) {
		ncfg_document_free(document);
		return fail(err);
	}
	verdict = observed->connectivity;
	if (!verdict || (!verdict->diagnosis &&
	    !ncfg_diagnose(observed, verdict, document, &verdict->diagnosis, err, sizeof(err)))) {
		code = fail(verdict ? err : "that host does not say how far its network got");
	} else if (options->json) {
		ncfg_buf_t         buf;
		ncfg_json_writer_t writer;

		ncfg_buf_init(&buf, 0);
		ncfg_json_write_init(&writer, &buf);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "step",
		    ncfg_step_name(verdict->diagnosis->step));
		if (verdict->diagnosis->interface) {
			ncfg_json_write_member_string(&writer, "interface", verdict->diagnosis->interface);
		}
		ncfg_json_write_member_string(&writer, "what", verdict->diagnosis->what);
		ncfg_json_write_member_string(&writer, "advice", verdict->diagnosis->advice);
		ncfg_json_write_object_end(&writer);
		if (!ncfg_cli_say_json(&writer, "what keeps the machine offline", err, sizeof(err))) {
			code = fail(err);
		}
		ncfg_buf_free(&buf);
	} else {
		ncfg_cli_print_diagnosis(observed, 1);
	}
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return code;
}

/* The daemon's answer, as one of ours. NULL where there was no memory for it. */
static ncfg_explanation_t *explanation_of(const ncfg_proto_explanation_t *answer)
{
	ncfg_explanation_t *made = calloc(1u, sizeof(*made));
	size_t              at;

	if (made) {
		made->subject = strndup(answer->subject.bytes ? answer->subject.bytes : "",
		    answer->subject.length);
	}
	for (at = 0; made && at < answer->fact_count; at++) {
		const ncfg_proto_fact_t *fact = &answer->facts[at];
		char                     topic[32];
		char                     source[32];

		(void)snprintf(topic, sizeof(topic), "%.*s", (int)fact->topic.length, fact->topic.bytes);
		(void)snprintf(source, sizeof(source), "%.*s", (int)fact->source.length,
		    fact->source.bytes ? fact->source.bytes : "");
		ncfg_explanation_add(made, topic, source[0] ? source : NULL, "%.*s", (int)fact->detail.length,
		    fact->detail.bytes);
	}
	return made;
}

static int is_looking(const ncfg_explanation_t *explanation)
{
	return explanation && explanation->count && explanation->facts[0].topic &&
	    strcmp(explanation->facts[0].topic, NCFG_SLOW_LOOKING) == 0;
}

/* The look taken by this process, where no daemon runs: root's, for the ping. */
static ncfg_explanation_t *slow_without_a_daemon(const ncfg_cli_options_t *options, char *err,
    size_t err_size)
{
	const struct timespec wait = { NCFG_SLOW_LEAST_MS / 1000u, (NCFG_SLOW_LEAST_MS % 1000u) * 1000000L };
	char                  run_dir[NCFG_CLI_TEXT_MAX];
	char                  used[256] = "";
	ncfg_document_t      *document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err,
	    err_size);
	ncfg_observed_t      *observed = NULL;
	ncfg_explanation_t   *explanation = NULL;
	ncfg_slow_look_t      look;

	if (observe_now(options, run_dir, document, &observed, err, err_size)) {
		if (ncfg_slow_of(observed, &look)) {
			ncfg_slow_begin(&look, 1u);
			(void)nanosleep(&wait, NULL);
			ncfg_slow_end(&look, 1u + NCFG_SLOW_LEAST_MS);
			(void)ncfg_data_use_says(run_dir, document, look.interface, (int64_t)time(NULL), used,
			    sizeof(used));
		}
		explanation = ncfg_slow_explain(observed, document, &look, used, err, err_size);
	}
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return explanation;
}

/*
 * `ncfg explain slow`: why is the internet slow (project.md 10.1195)?
 *
 * **The daemon's answer where there is one**, unlike the rest of `explain`: a ping of the
 * router is root's to send, and who asks this is mostly not root. Asked until the look it
 * began has ended, which another asker's may put off once or twice.
 */
static int command_explain_slow(const ncfg_cli_options_t *options)
{
	const struct timespec wait = { 2, 0 };
	char                  err[NCFG_ERROR_MAX] = "";
	ncfg_explanation_t   *explanation = NULL;
	ncfg_proto_request_t  ask;
	int                   absent = 0;
	int                   tries;
	int                   measured = 0;
	size_t                at;

	memset(&ask, 0, sizeof(ask));
	ask.kind = NCFG_PROTO_REQ_EXPLAIN;
	ask.u.explain.kind = NCFG_PROTO_SUBJECT_SLOW;
	for (tries = 0; tries < 5 && !absent && (!explanation || is_looking(explanation)); tries++) {
		ncfg_proto_message_t answer;
		int                  code = NCFG_CLI_EXIT_OK;

		if (tries) {
			(void)nanosleep(&wait, NULL);
		}
		if (!ask_or_fail_noting(options, &ask, &answer, &code, options->at ? NULL : &absent)) {
			if (!absent) {
				ncfg_explanation_free(explanation);
				return code;
			}
			break;
		}
		ncfg_explanation_free(explanation);
		explanation = answer.u.response.kind == NCFG_PROTO_RESP_EXPLANATION
		    ? explanation_of(&answer.u.response.u.explanation)
		    : NULL;
		ncfg_proto_message_free(&answer);
		if (!explanation) {
			return fail("netcfgd answered something else than an explanation");
		}
	}
	if (absent) {
		ncfg_explanation_free(explanation);
		explanation = slow_without_a_daemon(options, err, sizeof(err));
		if (!explanation) {
			return fail(err);
		}
	}
	if (is_looking(explanation)) {
		ncfg_explanation_free(explanation);
		return fail("others are asking the same, and the look was not finished: try again in a moment");
	}
	if (options->json) {
		ncfg_buf_t rendered;
		int        wrote;

		ncfg_buf_init(&rendered, 0);
		wrote = ncfg_cli_json_explanation(explanation, &rendered, err, sizeof(err));
		if (wrote) {
			ncfg_cli_out_json(&rendered);
		}
		ncfg_buf_free(&rendered);
		ncfg_explanation_free(explanation);
		return wrote ? NCFG_CLI_EXIT_OK : fail(err);
	}
	/* Words to read, a paragraph each, and the numbers after them. */
	for (at = 0; at < explanation->count; at++) {
		const int number = strcmp(explanation->facts[at].topic, "measured") == 0;
		char      drawn[3200];

		(void)ncfg_fuzznet_shown(explanation->facts[at].detail, strlen(explanation->facts[at].detail),
		    drawn, sizeof(drawn));
		if (number && !measured) {
			measured = 1;
			ncfg_out_writef("%smeasured:\n", at ? "\n" : "");
		} else if (!number && at) {
			ncfg_out_line("");
		}
		ncfg_out_writef("%s%s\n", number ? "  " : "", drawn);
	}
	ncfg_explanation_free(explanation);
	return NCFG_CLI_EXIT_OK;
}

/*
 * `ncfg explain`: why is it like this?
 *
 * **Deliberately not routed through the daemon.** Design section 4.4 makes
 * daemon-optional a property rather than a fallback, and this is exactly the
 * command somebody reaches for when things are broken -- which is when a daemon
 * is least likely to be running.
 *
 * **The compile here is the one that carries a positions table**, which is the
 * whole difference between "because the configuration says so" and "because
 * `/etc/netcfgd/conf.d/10-lan.conf` line 4 says so". Every other verb passes
 * NULL: a side table nobody reads is a second thing that has to go on agreeing
 * with the document.
 *
 * It is freed whether or not the compile succeeded, because a compile that
 * stopped part way still recorded what it had reached -- and where it produced
 * nothing at all, `ncfg_explain` says so as the first fact of its own output
 * rather than quietly naming no files, which a reader could not tell from a
 * configuration with nothing to name.
 */
static int command_explain(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	char                 run_dir[NCFG_CLI_TEXT_MAX];
	char                 err[NCFG_ERROR_MAX];
	ncfg_proto_subject_t subject;
	ncfg_document_t     *document;
	ncfg_observed_t     *observed = NULL;
	ncfg_explanation_t  *explanation;
	ncfg_provenance_t    provenance;
	ncfg_buf_t           rendered;
	int                  wrote;

	if (count == 0 || (count == 1 && strcmp(positional[0], "internet") == 0)) {
		return command_explain_internet(options);
	}
	if (count == 1 && strcmp(positional[0], "slow") == 0) {
		return command_explain_slow(options);
	}
	memset(&provenance, 0, sizeof(provenance));

	memset(&subject, 0, sizeof(subject));
	if (count == 2 && strcmp(positional[0], "interface") == 0) {
		subject.kind = NCFG_PROTO_SUBJECT_INTERFACE;
		subject.name = ncfg_proto_str(positional[1]);
	} else if (count == 3 && strcmp(positional[0], "address") == 0) {
		subject.kind = NCFG_PROTO_SUBJECT_ADDRESS;
		subject.interface = ncfg_proto_str(positional[1]);
		subject.address = ncfg_proto_str(positional[2]);
	} else if (count == 3 && strcmp(positional[0], "route") == 0) {
		subject.kind = NCFG_PROTO_SUBJECT_ROUTE;
		subject.interface = ncfg_proto_str(positional[1]);
		subject.destination = ncfg_proto_str(positional[2]);
	} else {
		return fail("explain what? try `ncfg explain internet`, which says why there is no "
		    "internet, `ncfg explain slow`, `ncfg explain interface eth0`, `ncfg explain "
		    "address eth0 10.0.0.1/24`, or `ncfg explain route eth0 default`");
	}
	if (options->at) {
		ncfg_proto_request_t ask;
		ncfg_proto_message_t answer;
		int                  code = NCFG_CLI_EXIT_OK;

		memset(&ask, 0, sizeof(ask));
		ask.kind = NCFG_PROTO_REQ_EXPLAIN;
		ask.u.explain = subject;
		if (!ask_or_fail(options, &ask, &answer, &code)) {
			return code;
		}
		if (answer.u.response.kind == NCFG_PROTO_RESP_EXPLANATION) {
			ncfg_cli_print_explanation_answer(&answer.u.response.u.explanation);
		} else {
			code = fail("that host answered something else than an explanation");
		}
		ncfg_proto_message_free(&answer);
		return code;
	}
	/*
	 * Compiled fresh rather than read from `/run`, so the answer describes the
	 * configuration as it is now and not as it was when something last wrote
	 * there. One that no longer compiles is reported as such and the
	 * observation half of the answer is given anyway -- it is worth having on
	 * its own, and this is the command for the moment it is all there is.
	 */
	document = compile_config(options, run_dir, sizeof(run_dir), &provenance, 0, err,
	    sizeof(err));
	if (!document) {
		(void)fprintf(stderr, "ncfg: the configuration does not compile, so this "
		    "explains what the machine is doing and not what was asked for\n");
	}
	if (!observe_now(options, run_dir, document, &observed, err, sizeof(err))) {
		ncfg_provenance_free(&provenance);
		ncfg_document_free(document);
		return fail(err);
	}
	explanation = ncfg_explain(&subject, document, observed, &provenance, err, sizeof(err));
	ncfg_provenance_free(&provenance);
	if (!explanation) {
		ncfg_observed_free(observed);
		ncfg_document_free(document);
		return fail(err);
	}
	ncfg_explain_traffic(explanation, &subject, document, run_dir);
	ncfg_buf_init(&rendered, 0);
	if (options->json) {
		/*
		 * **The one answer here whose JSON is not what the socket sends.** An
		 * `explanation` response carries the facts and no count, because the
		 * Rust has no bound to report; this one is bounded at
		 * `NCFG_EXPLAIN_FACTS_MAX`, and the text form ends with "showing 256
		 * of 1202" when it bites. `cli.h` argues the extra member.
		 *
		 * **And the subject came off `argv`**, which is where the UTF-8
		 * refusal is actually met: `ncfg explain interface $'\xff'` reaches
		 * here with a name no JSON string may hold, and what it gets is a
		 * sentence rather than a document with a name in it nobody typed.
		 */
		wrote = ncfg_cli_json_explanation(explanation, &rendered, err, sizeof(err));
		if (wrote) {
			ncfg_cli_out_json(&rendered);
		}
	} else {
		wrote = ncfg_explanation_render(explanation, &rendered, err, sizeof(err));
		if (wrote) {
			ncfg_out_write(ncfg_buf_text(&rendered));
		}
	}
	ncfg_buf_free(&rendered);
	ncfg_explanation_free(explanation);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	return wrote ? NCFG_CLI_EXIT_OK : fail(err);
}

/*
 * `ncfg wait-online [SECONDS]`.
 *
 * **This exists because netcfgd's selector masks the other ones.** Every
 * network manager ships a wait-online helper and `network-online.target` means
 * nothing without one, so until this there was nothing in their place (0190).
 *
 * A local observation rather than a request to the daemon, deliberately: this
 * runs while the machine is still coming up, and a helper that needed the
 * control socket to be listening could not report on the seconds before it is.
 * A failure to observe is not a failure to be online for the same reason -- the
 * netlink socket can be refused at exactly that moment -- so the loop keeps
 * going and the deadline is what ends it.
 *
 * **The configuration is compiled once, before the loop, where the Rust
 * recompiles inside it.** The document is here only so the observation is the
 * one `ncfg status` would show; recompiling the directory every 250ms for the
 * length of a DHCP timeout is a read of every configuration file forty times a
 * second, and the diagnostics of a config that does not compile would be
 * printed just as often into a boot log nobody is watching.
 */
static int command_wait_online(const ncfg_cli_options_t *options, const char **positional,
    size_t count)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             err[NCFG_ERROR_MAX];
	ncfg_document_t *document;
	long             seconds = NCFG_CLI_WAIT_ONLINE_DEFAULT;
	struct timespec  deadline;
	struct timespec  pause;
	int              online = 0;
	ncfg_observed_t *last = NULL;

	if (count > 0) {
		char *end = NULL;

		errno = 0;
		seconds = strtol(positional[0], &end, 10);
		if (errno != 0 || !end || *end != '\0' || end == positional[0] || seconds < 0) {
			return failf("`%.*s` is not a number of seconds",
			    (int)NCFG_CLI_TEXT_MAX, positional[0]);
		}
	}
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 0, err, sizeof(err));

	if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
		ncfg_document_free(document);
		return fail("this machine has no monotonic clock to wait against");
	}
	deadline.tv_sec += (time_t)seconds;
	pause.tv_sec = 0;
	pause.tv_nsec = 250L * 1000L * 1000L;

	for (;;) {
		struct timespec now;
		ncfg_observed_t *observed = NULL;

		if (observe_now(options, run_dir, document, &observed, err, sizeof(err))) {
			online = ncfg_cli_is_online(observed);
			ncfg_observed_free(last);
			last = observed;
			if (online) {
				break;
			}
		}
		if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
		    now.tv_sec > deadline.tv_sec ||
		    (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
			break;
		}
		(void)nanosleep(&pause, NULL);
	}
	ncfg_document_free(document);
	if (online) {
		ncfg_observed_free(last);
		return NCFG_CLI_EXIT_OK;
	}
	/*
	 * **Say which half is missing.** "Timed out" sends the reader to the wrong
	 * place half the time, and this runs at boot where nobody is watching: the
	 * journal line is the whole report. The observation reported on is the last
	 * one that succeeded rather than a fresh one, which is what makes the
	 * sentence describe the machine the loop actually gave up on.
	 */
	if (!last) {
		return failf("still not online after %lds: the machine could not be observed "
		    "at all. `ncfg status` says what each interface is doing, and `ncfg plan` "
		    "says what netcfgd would still do about it", seconds);
	}
	{
		size_t addresses = 0;
		int    routed = 0;
		size_t at;

		for (at = 0; at < last->address_count; at++) {
			if (last->addresses[at].interface &&
			    strcmp(last->addresses[at].interface, "lo") != 0) {
				addresses++;
			}
		}
		for (at = 0; at < last->route_count; at++) {
			if (last->routes[at].destination &&
			    strcmp(last->routes[at].destination, "default") == 0) {
				routed = 1;
				break;
			}
		}
		ncfg_observed_free(last);
		return failf("still not online after %lds: %zu address(es) outside loopback "
		    "and %s default route. `ncfg status` says what each interface is doing, "
		    "and `ncfg plan` says what netcfgd would still do about it", seconds,
		    addresses, routed ? "a" : "no");
	}
}

/*
 * What the daemon did, as it comes back over the socket.
 *
 * **This printed nothing at all, and an apply through the daemon was silent.**
 * The comment here said no journal was encoded yet; by the time one was, the
 * arm that checks for it was added and the printing was not -- so `ncfg apply
 * --confirm-within N` did the work, got the record of it, freed it and exited
 * 0 with an empty terminal. `tests/live/hooks.sh` is what noticed, by looking
 * for a refusal that the daemon had made and nobody had shown.
 *
 * **The record's own error is printed under it**, and dropping it is the same
 * defect one level down: the Rust's comment on this line records that a
 * failure over the socket once said `Failed hook.run` and nothing about why,
 * while the same failure applied locally printed the reason (0063).
 *
 * The shape is the daemon's rather than the local apply's -- `Done hook.run`
 * rather than `ok hook.run wlan0  hooks[pre_up]: ...` -- because what comes
 * over the wire is the outcome and the op's name, and inventing the columns
 * the local renderer fills would mean inventing their contents.
 */
static int say_journal(const ncfg_proto_payload_t *payload, const ncfg_cli_options_t *options)
{
	/*
	 * **The local journal's own marks** (`plan.c`'s `ncfg_cli_print_journal`),
	 * because one command must not print two vocabularies depending on whether
	 * a daemon is running. This said `Done`, `Failed` and so on, and had no
	 * word for `unmet` at all: 0293's red outcome was printed as its raw wire
	 * word and not counted, so an apply through the daemon with something red
	 * exited 0, against 0293's "unmet is a failure" -- found by
	 * `make hull-natcap`, whose checks were written against the local marks.
	 */
	static const struct {
		const char *wire;
		const char *shown;
	} outcomes[] = { { "done", "ok  " }, { "failed", "FAIL" }, { "unmet", "red " },
		{ "skipped", "skip" }, { "reverted", "back" } };
	uint32_t records;
	uint32_t count;
	uint32_t at;
	int      failed = 0;
	/* Records that changed the machine, as against the one that armed the
	 * window -- see the end of this function for why that count matters. */
	uint32_t changed = 0;
	uint32_t done = 0;
	uint32_t unmet = 0;

	if (!payload->doc) {
		return fail("the daemon's journal could not be read");
	}
	if (options->json) {
		ncfg_buf_t buf;
		char       err[NCFG_ERROR_MAX];
		int        code;

		ncfg_buf_init(&buf, 0);
		/* Laid out as the local apply's journal is, since `apply` is one of
		 * the verbs a script reads with `sed`. */
		code = say_json_for_a_person(&buf, ncfg_cli_json_journal(payload->doc, payload->object,
		    &buf, err, sizeof(err)), err);
		ncfg_buf_free(&buf);
		if (code != NCFG_CLI_EXIT_OK) {
			return code;
		}
	}
	records = ncfg_json_member(payload->doc, payload->object, "records");
	count = ncfg_json_count(payload->doc, records);
	for (at = 0; at < count; at++) {
		uint32_t    record = ncfg_json_at(payload->doc, records, at);
		uint32_t    outcome = ncfg_json_member(payload->doc, record, "outcome");
		size_t      op_length = 0;
		size_t      why_length = 0;
		size_t      outcome_length = 0;
		const char *op = ncfg_json_string(payload->doc,
		    ncfg_json_member(payload->doc, record, "op"), &op_length);
		const char *why = ncfg_json_string(payload->doc,
		    ncfg_json_member(payload->doc, record, "error"), &why_length);
		const char *raw = ncfg_json_string(payload->doc, outcome, &outcome_length);
		const char *shown = NULL;
		size_t      which;

		/*
		 * **Counted, never terminated**, which is `ncfg_json_string`'s
		 * contract and this function ignored: every string it handed out ran
		 * to the end of the buffer, so one `strcmp` against `"done"` failed,
		 * the lookup fell through to the raw bytes, and `%s` printed the rest
		 * of the document. `ncfg apply --confirm-within N` therefore answered
		 * with the whole journal's text run together with its separators
		 * stripped -- for every record but the last, whose value happens to
		 * sit at the end of the buffer and so compared equal.
		 *
		 * So the outcome is matched with `ncfg_json_string_equals`, which
		 * exists for exactly this and says so, and the op and the reason are
		 * printed with their lengths.
		 */
		for (which = 0; which < sizeof(outcomes) / sizeof(outcomes[0]); which++) {
			if (ncfg_json_string_equals(payload->doc, outcome,
			    outcomes[which].wire)) {
				shown = outcomes[which].shown;
				break;
			}
		}
		if (shown && (strcmp(shown, "FAIL") == 0 || strcmp(shown, "red ") == 0)) {
			failed = 1;
		}
		if (shown && strcmp(shown, "red ") == 0) {
			unmet++;
		}
		if (shown && strcmp(shown, "ok  ") == 0) {
			done++;
		}
		if (shown && strcmp(shown, "ok  ") == 0 &&
		    !(op && op_length == strlen("commit.arm") &&
		    memcmp(op, "commit.arm", op_length) == 0)) {
			changed++;
		}
		if (!options->json) {
			if (shown) {
				size_t      iface_length = 0;
				const char *iface = ncfg_json_string(payload->doc,
				    ncfg_json_member(payload->doc, record, "interface"), &iface_length);

				/* The op and the interface it is about, as the local journal
				 * starts its line. */
				ncfg_out_writef("%s %.*s%s%.*s\n", shown, (int)op_length, op ? op : "",
				    iface ? " " : "", (int)iface_length, iface ? iface : "");
			} else {
				/* An outcome word this build does not know is said as it
				 * came, rather than as `?`: the daemon and the client can
				 * be different versions, and the word is the news. */
				ncfg_out_writef("%.*s %.*s\n", (int)outcome_length,
				    raw ? raw : "", (int)op_length, op ? op : "");
			}
			if (why) {
				/* Five spaces, under the outcome word, which is where the
				 * local renderer puts an action's detail too. */
				ncfg_out_writef("     %.*s\n", (int)why_length, why);
			}
		}
	}
	/*
	 * A window the operator asked for is worth a line: the point of the flag
	 * is to override a default, and silence would look the same as the
	 * default having been applied. Zero is the operator declining one, and
	 * saying a window is open would be a false statement about the safety net.
	 */
	/*
	 * **A window over nothing is said as one** (doc/journal.md 10.41.3). The
	 * daemon applies an edited file the moment it is written, so `ncfg apply
	 * --confirm-within N` run after an edit usually finds the change already
	 * in effect: the journal is `commit.arm` alone, and the window has nothing
	 * to put back if the change took the machine off the network. Saying
	 * "window open" there would describe a safety net that is not under the
	 * change. The one that is, for edits, is `confirm = N` in the file, which
	 * the daemon arms on the pass that applies the edit.
	 */
	if (!options->json && options->confirm.value > 0) {
		if (changed == 0) {
			ncfg_out_line("the machine already matched this configuration -- the daemon "
			    "applies an edited");
			ncfg_out_line("file as soon as it is written -- so this window covers no "
			    "change and `ncfg revert`");
			ncfg_out_line("would put back nothing. To protect edits, set `confirm = N` "
			    "in `global { }`:");
			ncfg_out_line("the daemon then arms the window on the pass that applies "
			    "them.");
		} else {
			char host[NCFG_CLI_TEXT_MAX];

			(void)ncfg_cli_at_words(options, host, sizeof(host));
			ncfg_out_writef("confirm window open for %llds -- run `ncfg confirm%s` to "
			    "keep this, or `ncfg revert%s` to undo it now\n",
			    (long long)options->confirm.value, host, host);
		}
	}
	/* The local path's summary, in its words, so that what an operator reads
	 * does not depend on whether a daemon carried the apply out. */
	if (!options->json && unmet > 0) {
		(void)failf("%u done, %u unmet: the rest of the plan applied and what failed is "
		    "listed above, red", (unsigned)done, (unsigned)unmet);
		(void)fail("the machine is configured apart from those; re-run `ncfg apply` once "
		    "the kernel or the hardware can carry them");
	}
	return failed ? NCFG_CLI_EXIT_FAILED : NCFG_CLI_EXIT_OK;
}

/*
 * An apply the daemon carries out: always for `--confirm-within N`, and for a
 * plain `ncfg apply` whenever a daemon is there.
 *
 * **A plain apply is the daemon's too, where there is one.** It used to run in
 * this process whatever was running, and that made two programs apply one
 * configuration: a daemon started with `--no-apply-on-start` was released by
 * a request and never by a local apply, so its watcher went on ignoring every
 * later edit (doc/journal.md 10.41.2), and a document's own `confirm = N` was
 * armed by one path and not the other. `ncfg` is a client; the daemon applies.
 * With no daemon, or with `--config-dir` naming a tree the daemon is not
 * reading, the apply is this process's -- running without a daemon is a
 * property of the design (section 4.4), not a fallback.
 *
 * **One implementation of the safety net, in the program that is still
 * running when the window expires.** A `ncfg` that armed one itself would have
 * to stay alive to resolve it, and two implementations of the mechanism that
 * saves a machine from a bad configuration is two chances to get it wrong --
 * with the one that ran depending on how it was invoked.
 *
 * So this sends the request and prints what came back. Where the daemon
 * refuses, its sentence is what an operator reads: this build's does, and says
 * why, which is a better answer than a second refusal composed here.
 */
static int apply_through_daemon(const ncfg_cli_options_t *options, int *absent)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	int                  code = NCFG_CLI_EXIT_OK;

	ncfg_proto_str_t     consent[NCFG_CLI_LIST_MAX];
	ncfg_proto_str_t     strand[NCFG_CLI_LIST_MAX];
	ncfg_proto_str_t     wedged[NCFG_CLI_LIST_MAX];
	size_t               at;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_APPLY;
	/* A window only where one was asked for: absent, the daemon arms the
	 * document's `confirm = N` if it has one, as the planner resolves it. */
	request.u.apply.confirm.present = options->confirm.has ? 1u : 0u;
	request.u.apply.confirm.value = options->confirm.value;
	/* **The consent travels.** This sent an empty list, so `--confirm-within`
	 * with `--allow-disruption` dropped the consent and a guarded interface
	 * was refused although the operator had said yes. */
	for (at = 0; at < options->allow_disruption.count && at < NCFG_CLI_LIST_MAX; at++) {
		consent[at] = ncfg_proto_str(options->allow_disruption.items[at]);
	}
	request.u.apply.allow_disruption.items = at > 0 ? consent : NULL;
	request.u.apply.allow_disruption.count = at;
	/*
	 * **And the other two consents, which did not.** `--strand-credentials`
	 * and `--restart-wedged` were sent as nothing, which was a corner while
	 * only `--confirm-within` came this way and became every apply when a
	 * plain one did (7e13290e): the daemon planned without them, refused the
	 * restart the operator had named, and answered an empty journal.
	 * `tests/live/hwsim.sh` met it as a station that never moved to its
	 * preferred network.
	 */
	for (at = 0; at < options->strand_credentials.count && at < NCFG_CLI_LIST_MAX; at++) {
		strand[at] = ncfg_proto_str(options->strand_credentials.items[at]);
	}
	request.u.apply.strand_credentials.items = at > 0 ? strand : NULL;
	request.u.apply.strand_credentials.count = at;
	for (at = 0; at < options->restart_wedged.count && at < NCFG_CLI_LIST_MAX; at++) {
		wedged[at] = ncfg_proto_str(options->restart_wedged.items[at]);
	}
	request.u.apply.restart_wedged.items = at > 0 ? wedged : NULL;
	request.u.apply.restart_wedged.count = at;
	if (options->no_rollback) {
		request.u.apply.no_rollback = ncfg_proto_str(options->reason);
	}
	if (!ask_or_fail_noting(options, &request, &message, &code, absent)) {
		return code;
	}
	/*
	 * A journal is what an apply answers with. Anything else is the two halves
	 * disagreeing rather than a fact about this machine, and is said as one.
	 */
	if (message.u.response.kind != NCFG_PROTO_RESP_JOURNAL) {
		ncfg_proto_message_free(&message);
		return fail("the daemon answered an apply with something that is not a "
		    "journal");
	}
	code = say_journal(&message.u.response.u.payload, options);
	ncfg_proto_message_free(&message);
	return code;
}

/*
 * Where this program is allowed to reach the machine, or NULL.
 *
 * Set once by `ncfg_cli_main_on` before anything is dispatched. A file-scope
 * pointer rather than an argument threaded through `dispatch`: every other
 * verb would have to carry a parameter it never reads, and the one that does
 * read it is the one that must not be reachable by accident.
 */
static const ncfg_cli_machine_t *the_machine;

/*
 * The exit status a plan that did not fail leaves with.
 *
 * A refusal means the desired state was not reached, whether or not some
 * actions ran; exiting zero there would tell a script that convergence
 * happened when the very change it asked for is the one that did not.
 * Stranding is a separate code because it has a separate remedy, and refusal
 * wins when both apply -- it is the one where netcfgd did not do something it
 * was asked.
 */
static int outcome_of(const ncfg_plan_t *plan)
{
	if (ncfg_plan_was_refused(plan)) {
		return NCFG_CLI_EXIT_REFUSED;
	}
	if (ncfg_plan_strands_credentials(plan)) {
		return NCFG_CLI_EXIT_STRANDED;
	}
	return NCFG_CLI_EXIT_OK;
}

/* Where this run was told the configuration is, resolved once. The executor
 * resolves credentials under it, so it is part of what an apply is pointed at
 * rather than something the seam may answer for itself. */
static const char *config_dir_of(const ncfg_cli_options_t *options, char *out, size_t out_size)
{
	return ncfg_config_resolve_dir(options->config_dir, out, out_size);
}

/* Give the apply lock back, on every path out of an apply. Nothing where this
 * build has no machine seam or took none. */
static void release_serialisation(void)
{
	if (the_machine && the_machine->unserialise) {
		the_machine->unserialise(the_machine->context);
	}
}

/*
 * `ncfg apply`: make the machine match the configuration.
 *
 * **The order is observe, plan, act, and the lock covers all three.** Two
 * applies racing plan against a machine the other is changing: the Rust
 * measured two simultaneous runs producing a failed `route.add` every time,
 * because the second had planned against a route the first then installed
 * (0184). The lock is the executor seam's to take, which is why it is opened
 * before the plan is carried out and closed after the record is written.
 *
 * **What is recorded is written before what happened is printed.** A journal
 * that exists only in the terminal is no use to whoever finds the machine
 * afterwards, and the fold into `owned.json` is what decides whether netcfgd
 * may ever remove these objects again.
 *
 * **`--confirm-within` goes to the daemon**, and that is not a shortcut: the
 * window is a timer that outlives this process, so a `ncfg` that armed one
 * itself would have to stay alive to resolve it. One implementation of the
 * safety net, in the one program that is still running when it expires.
 *
 * **This verb was refused by name for several waves**, and the argument for
 * refusing it -- four facts, each said to be enough on its own -- stood in
 * this file for several more after the verb landed, attached to nothing.
 * Every one of the four has since closed: the planner holds back one
 * addressing source and says so per plan rather than a list of blocks; the
 * executor's refusals are by kind and are counted by `make ledger` rather
 * than written out here; the fold is the `ncfg_apply_record` below; and the
 * window is the paragraph above. What is left of that argument is the
 * instruction in it that outlived it -- **do not write a count of what this
 * build cannot do into a comment**, because a number has to be swept whenever
 * a pass lands and the ones written here went stale inside a wave
 * (doc/journal.md 10.291).
 */
static int command_apply(const ncfg_cli_options_t *options)
{
	char             run_dir[NCFG_CLI_TEXT_MAX];
	char             config_dir[NCFG_CLI_TEXT_MAX];
	char             err[NCFG_ERROR_MAX];
	ncfg_document_t *document;
	ncfg_observed_t *observed = NULL;
	ncfg_plan_options_t how;
	ncfg_plan_t     *plan;
	ncfg_journal_t   journal;
	ncfg_executor_t  executor;
	ncfg_dns_scopes_t      *scopes = NULL;
	const ncfg_dns_scope_t *delivered = NULL;
	size_t                  delivered_count = 0;
	int                     code;

	/*
	 * **A window is the daemon's, and the daemon applies what it reads.** So
	 * `--config-dir` or `--factory-dir` beside `--confirm-within` names a tree
	 * that would not be applied -- the daemon's own would be, with the window
	 * over it -- and that is refused rather than carried out as something the
	 * command line did not say.
	 */
	if (options->confirm.has && (options->config_dir || options->factory_dir)) {
		return fail("`--confirm-within` is carried out by the daemon, which applies the "
		    "configuration it reads, so `--config-dir` and `--factory-dir` cannot go with "
		    "it. Apply that tree without a window, or point the daemon at it");
	}
	if (options->confirm.has) {
		return apply_through_daemon(options, NULL);
	}
	/* Either directory names a tree the daemon may not be reading, so either
	 * keeps the apply in this process. `--factory-dir` was not asked about, so
	 * a running daemon applied its own factory layer instead of the one named. */
	if (!options->config_dir && !options->factory_dir) {
		int absent = 0;
		int answered = apply_through_daemon(options, &absent);

		if (!absent) {
			return answered;
		}
	}
	if (!the_machine || !the_machine->executor_open) {
		return fail("this build of `ncfg` was started with no way to reach the "
		    "machine, so it will not apply. That is the seam `src/main/` installs; a "
		    "program embedding this library without one can plan and explain and "
		    "cannot change anything");
	}
	/*
	 * **Before anything is observed**, which is the whole of decision 0184's
	 * second half. An apply is observe, plan, act; a lock taken when the
	 * executor opens covers the acting alone, so two applies observe a machine
	 * neither has changed, plan the same `route.add`, and the second fails
	 * with `EEXIST`. Measured by `tests/live/apply_race.sh`: five rounds, five
	 * failed actions, one per round.
	 *
	 * The run directory is resolved here rather than taken from
	 * `compile_config`, because that is the call this has to come before.
	 */
	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (the_machine->serialise &&
	    !the_machine->serialise(the_machine->context, run_dir, err, sizeof(err))) {
		return failf("cannot start an apply: %s", err);
	}
	document = compile_config(options, run_dir, sizeof(run_dir), NULL, 1, err, sizeof(err));
	if (!document) {
		release_serialisation();
		return fail(err);
	}
	if (!observe_now(options, run_dir, document, &observed, err, sizeof(err))) {
		ncfg_document_free(document);
		release_serialisation();
		return fail(err);
	}
	(void)ncfg_state_write_desired(run_dir, document, err, sizeof(err));
	(void)ncfg_state_write_observed(run_dir, observed, err, sizeof(err));
	/* Before the plan, as the daemon does on adopting a document (10.868):
	 * an existing tunnel's report directory for a writer named since. */
	if (!ncfg_apply_report_dirs(run_dir, document, err, sizeof(err))) {
		ncfg_out_writef("warning: %s\n", err);
	}

	plan_options_of(options, &how);
	plan = ncfg_plan_build(document, observed, &how, err, sizeof(err));
	if (!plan) {
		ncfg_observed_free(observed);
		ncfg_document_free(document);
		release_serialisation();
		return fail(err);
	}
	/*
	 * **An empty plan opens no socket.** Nothing to do is the ordinary answer
	 * on a converged machine, and reaching for netlink to discover that is
	 * both slower and a chance to fail where there was no work.
	 */
	if (ncfg_plan_is_empty(plan)) {
		if (!options->json) {
			if (ncfg_plan_was_refused(plan) || ncfg_plan_strands_credentials(plan)) {
				ncfg_cli_print_plan_notes(plan);
			} else {
				ncfg_out_line("nothing to do");
			}
		}
		code = outcome_of(plan);
		ncfg_plan_free(plan);
		ncfg_observed_free(observed);
		ncfg_document_free(document);
		release_serialisation();
		return code;
	}

	err[0] = '\0';
	if (!the_machine->executor_open(the_machine->context, config_dir_of(options, config_dir,
	        sizeof(config_dir)), run_dir, document, observed, &executor, err, sizeof(err))) {
		ncfg_plan_free(plan);
		ncfg_observed_free(observed);
		ncfg_document_free(document);
		release_serialisation();
		return failf("cannot start an apply: %s", err);
	}
	ncfg_journal_init(&journal);
	err[0] = '\0';
	/*
	 * **The engine's per-action log is a duplicate HERE and nowhere else.**
	 * `ncfg_apply` logs each action -- `INFO` on success, `ERROR` on failure
	 * with the executor's own words -- because in the daemon that log IS how
	 * an operator sees what happened. This caller prints the journal instead,
	 * every action with its outcome and its error, so the log line says the
	 * same thing a second time and says it less well.
	 *
	 * `main.c` accepts `WARNING`, which dropped the `INFO` lines and kept the
	 * `ERROR` one, so exactly the failing action was said twice: measured
	 * against the Rust, `tests/live/ap.sh` counts `hostapd` in the output and
	 * wants 1, `acl.sh` counts `did not answer its control socket` and wants
	 * 1, and the C gave 2 for each.
	 *
	 * **Asking the engine to stay quiet, rather than turning the log down.**
	 * This was first written as `ncfg_log_accept(NCFG_LOG_CRITICAL)` around the
	 * call, which silenced every line the BACKENDS emit while the plan ran as
	 * well -- and the dhcp adoption notice is one of those.
	 * `tests/live/dhcpcd_orphan.sh` reads that notice to tell adoption from a
	 * blind re-run, because the client count cannot: a second `dhcpcd -b`
	 * against a running one is a silent no-op, so the count is 1 either way.
	 * Suppressing it made a correct adoption indistinguishable from netcfgd
	 * having started a second client on an interface that already had one.
	 */
	(void)ncfg_apply_silently(plan, &executor, &journal, err, sizeof(err));

	/*
	 * The scopes a `dns.apply` in this plan delivered, which is what the fold
	 * needs: `dns.apply` is the one op that is not its own effect. The same
	 * pure function on the same pair the executor was built from, so the
	 * record says what the delivery did.
	 */
	err[0] = '\0';
	scopes = ncfg_dns_scopes_of(document, observed, err, sizeof(err));
	if (scopes) {
		delivered = ncfg_dns_scopes_items(scopes, &delivered_count);
	}
	err[0] = '\0';
	if (!ncfg_apply_record(run_dir, plan, &journal, delivered, delivered_count, observed, err,
	        sizeof(err))) {
		(void)failf("could not record ownership: %s", err);
	}
	ncfg_dns_scopes_free(scopes);
	err[0] = '\0';
	if (!ncfg_apply_write_journal(run_dir, &journal, err, sizeof(err))) {
		(void)failf("could not write the journal: %s", err);
	}
	if (the_machine->executor_close) {
		the_machine->executor_close(the_machine->context, &executor);
	}

	if (options->json) {
		ncfg_buf_t buf;

		ncfg_buf_init(&buf, 0);
		code = say_json_for_a_person(&buf, ncfg_journal_write(&journal, &buf, err, sizeof(err)), err);
		ncfg_buf_free(&buf);
		if (code != NCFG_CLI_EXIT_OK) {
			ncfg_journal_free(&journal);
			ncfg_plan_free(plan);
			ncfg_observed_free(observed);
			ncfg_document_free(document);
			release_serialisation();
			return code;
		}
	} else {
		ncfg_cli_print_journal(&journal);
		ncfg_cli_print_plan_notes(plan);
	}

	code = outcome_of(plan);
	if (ncfg_journal_failure(&journal)) {
		const ncfg_record_t *failure = ncfg_journal_failure(&journal);

		if (!options->json) {
			(void)failf("stopped at action %u (%s); %zu done, %zu unmet, "
			    "%zu not attempted",
			    (unsigned)failure->id, failure->op ? failure->op : "an action",
			    ncfg_journal_done(&journal), ncfg_journal_unmet(&journal),
			    ncfg_journal_skipped(&journal));
			(void)fail("re-run `ncfg apply` to resume from current state");
		}
		code = NCFG_CLI_EXIT_FAILED;
	} else if (ncfg_journal_unmet(&journal) > 0) {
		/*
		 * **An apply that finished with something red is not a success**,
		 * and without this arm it would have exited 0: `ncfg_journal_failure`
		 * answers for the action that *stopped* the plan, and an unmet one
		 * by definition did not stop it (0293). The journal's own
		 * `succeeded` already counts unmet as a failure, so this is the
		 * caller catching up with it rather than a second opinion.
		 */
		if (!options->json) {
			(void)failf("%zu done, %zu unmet: the rest of the plan applied and "
			    "what failed is listed above, red",
			    ncfg_journal_done(&journal), ncfg_journal_unmet(&journal));
			(void)fail("the machine is configured apart from those; re-run "
			    "`ncfg apply` once the kernel or the hardware can carry them");
		}
		code = NCFG_CLI_EXIT_FAILED;
	}
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	release_serialisation();
	return code;
}

/* ------------------------------------------------------------------------ *
 * The program
 * ------------------------------------------------------------------------ */

/*
 * The four subcommands that write, which share a shape `dispatch` does not.
 *
 * Each answers 1 or 0 with a sentence, because that is `base.h`'s convention
 * and they are library calls before they are commands. `dispatch` answers an
 * exit status. One adapter rather than four copies of the same `err` buffer:
 * the buffer is the part that is easy to get subtly wrong, and a wrong one is
 * a command that fails silently.
 */
static int subcommand(int (*run)(const ncfg_cli_options_t *, const char **, size_t,
    char *, size_t), const ncfg_cli_options_t *options, const char **positional, size_t count)
{
	char err[NCFG_ERROR_MAX];

	err[0] = '\0';
	if (run(options, positional, count, err, sizeof(err))) {
		return NCFG_CLI_EXIT_OK;
	}
	return fail(err[0] != '\0' ? err : "it did not say what went wrong");
}

/* Which verb, once the options are off the front. */
/*
 * `--at HOST` (0312, 10.694): the commands whose whole answer is the
 * daemon's are asked of that node instead; any other is refused, by name,
 * because it works on this machine -- compiles here, observes here, writes
 * here -- and doing that while the operator believes it reached another node
 * is the worst thing `--at` could do. `apply` is carried only with a window,
 * which the node insists on as well.
 */
static int at_refused(const char *command, const ncfg_cli_options_t *options,
    const char **positional, size_t count)
{
	static const char *const carried[] = { "plan", "explain", "wifi", "modem", "reload", "confirm",
		"revert", "apply", "config", "secret", "profile", "tui", "monitor", "tunnel", "slot",
		"firewall", "log", "traffic", "wake" };
	char   why[NCFG_ERROR_MAX];
	size_t at;

	/* **Many hosts** (10.708): only what changes something is propagated,
	 * since each host's answer is not carried back -- a read across them
	 * would be a table of "ok" with nothing read. */
	if (ncfg_fuzznet_target_is_many(options->at)) {
		static const char *const changing[] = { "reload", "apply", "confirm", "revert",
			"config", "secret", "profile", "slot" };

		for (at = 0; at < sizeof(changing) / sizeof(changing[0]); at++) {
			if (strcmp(command, changing[at]) == 0) {
				break;
			}
		}
		if (at == sizeof(changing) / sizeof(changing[0])) {
			(void)snprintf(why, sizeof(why),
			    "`--at %s` runs a change on many hosts and brings back only whether each "
			    "carried it out, so `ncfg %s` is refused: ask each node with `--at HOST`",
			    options->at, command);
			return fail(why);
		}
		if (strcmp(command, "apply") == 0 &&
		    (!options->confirm.has || options->confirm.value <= 0)) {
			return fail("`apply` on many hosts needs --confirm-within, so that a change "
			            "which cuts you off from them undoes itself on each");
		}
		ncfg_cli_ask_through(options->at);
		return 0;
	}
	if (strcmp(command, "status") == 0) {
		return 0; /* its own path, the `status` procedure */
	}
	/* A grant there: its own path too, the `grant` procedure (10.1025). */
	if (strcmp(command, "control") == 0 && count > 0 && strcmp(positional[0], "user") == 0) {
		return 0;
	}
	for (at = 0; at < sizeof(carried) / sizeof(carried[0]); at++) {
		if (strcmp(command, carried[at]) == 0) {
			break;
		}
	}
	if (at == sizeof(carried) / sizeof(carried[0])) {
		(void)snprintf(why, sizeof(why),
		    "`--at` asks another node, and `ncfg %s` works on this machine, so it is "
		    "refused rather than done here", command);
		return fail(why);
	}
	/* `wifi add` and `forget` read this machine's configuration and radios to
	 * decide what to write, so they would decide for the wrong machine. */
	if (strcmp(command, "wifi") == 0 && count > 0 &&
	    (strcmp(positional[0], "add") == 0 || strcmp(positional[0], "forget") == 0 ||
	        strcmp(positional[0], "password") == 0)) {
		(void)snprintf(why, sizeof(why),
		    "`ncfg wifi %s` reads this machine's configuration and radios to decide what "
		    "to write, so it is refused with --at rather than deciding for the wrong "
		    "machine. `config put --at` carries a network block", positional[0]);
		return fail(why);
	}
	/* The network would be looked up in this machine's configuration, and its
	 * passphrase is shown only on the machine that holds it (0328). */
	if (strcmp(command, "wifi") == 0 && count > 0 && strcmp(positional[0], "code") == 0) {
		return fail("`ncfg wifi code` shows a stored passphrase, and that is done only on the "
		            "machine that holds it, so it is refused with --at");
	}
	if (strcmp(command, "tunnel") == 0 && count > 0 && strcmp(positional[0], "device") == 0) {
		return fail("`ncfg tunnel device` reads this machine's configuration and addresses, so it "
		            "is refused with --at rather than deciding for the wrong machine. The window, "
		            "opened on that host, adds one there");
	}
	if (strcmp(command, "tunnel") == 0 && count > 0 && strcmp(positional[0], "login") == 0) {
		return fail("`ncfg tunnel login` signs in by this machine's configuration, so it is refused "
		            "with --at rather than deciding for the wrong machine");
	}
	if (strcmp(command, "apply") == 0 && options->no_rollback) {
		if (strcmp(options->no_rollback, options->at) != 0) {
			return fail("--no-rollback has to name the same host as --at, and they differ");
		}
		(void)fprintf(stderr, "ncfg: this apply has no confirm window, so nothing will undo "
		              "it, and %s will log it as an error\n", options->at);
	} else if (strcmp(command, "apply") == 0 &&
	           (!options->confirm.has || options->confirm.value <= 0)) {
		return fail("`apply --at` needs --confirm-within, so that a change which cuts you "
		            "off from that node undoes itself; a change that must not be undone "
		            "is --no-rollback");
	}
	ncfg_cli_ask_through(options->at);
	return 0;
}

/* Whether NAME is what TEXT asks for, NAME's domain given or left out. */
static int name_is(const char *name, const char *text)
{
	const size_t first = strcspn(name, ".");

	return strcasecmp(name, text) == 0 ||
	    (strlen(text) == first && strncasecmp(name, text, first) == 0);
}

/* Whether the estate says the host of KEY is called TEXT. Asks nobody over the
 * network, so a host that is off costs nothing. */
static int host_is_named(const char *socket, const char *key, const char *text)
{
	char name[64];

	return ncfg_fuzznet_host_name(socket, key, name, sizeof(name)) && name_is(name, text);
}

/* Whether the host of KEY answers, and calls itself TEXT. */
static int host_is_called(const char *socket, const char *key, const char *text)
{
	char             why[NCFG_ERROR_MAX];
	char            *json = NULL;
	size_t           size = 0;
	ncfg_json_doc_t *doc = NULL;
	ncfg_observed_t *observed = NULL;
	int              is = 0;

	if (ncfg_fuzznet_status_at(socket, key, &json, &size, why, sizeof(why))) {
		doc = ncfg_json_parse(json, size, why, sizeof(why));
	}
	free(json);
	if (doc) {
		observed = ncfg_observed_from_status(doc, ncfg_json_root(doc), why, sizeof(why));
		ncfg_json_free(doc);
	}
	is = observed && observed->hostname && name_is(observed->hostname, text);
	ncfg_observed_free(observed);
	return is;
}

/*
 * Whose key `--at TEXT` means: a key whole, the start of one, or the name a
 * host calls itself -- `--at nas`, where the key is 64 digits nobody types.
 *
 * A name is looked for in what the estate says each host is called, which is
 * here already, and only where no host is called so there is every one asked
 * over the network: one that is off kept `--at` waiting 6 seconds for a machine
 * that was up (2026-12-20). Two of one name are refused rather than chosen
 * between, as what follows may change a machine. A key or its start asks nobody.
 */
static int resolve_at(const char *run_dir, const char *text, char *out, size_t out_size,
    char *err, size_t err_size)
{
	static char  keys[4096][NCFG_FUZZNET_KEY_TEXT];
	char         socket[1100];
	char         why[NCFG_ERROR_MAX];
	const char  *found = NULL;
	const size_t length = strlen(text);
	const int    hex = length >= 4u && strspn(text, "0123456789abcdef") == length;
	size_t       count = 0;
	int          by;
	enum { BY_KEY, BY_ESTATE, BY_ASKING, BY_END };

	if (ncfg_fuzznet_target_is_many(text) || (hex && length >= 64u)) {
		(void)snprintf(out, out_size, "%s", text);
		return 1;
	}
	why[0] = '\0';
	/* **A machine this user visited by the name they gave it** (10.1049), before
	 * any host is asked what it calls itself: the word is their own, and the
	 * key behind it is known here. One let in by a key goes in again unasked, so
	 * it need not be in now; one by a password must be, and fuzznet says so. */
	if (!ncfg_fuzznet_at_is_root() && ncfg_fuzznet_at_socket(socket, sizeof(socket))) {
		ncfg_visited_t *rows = calloc(NCFG_VISIT_MAX, sizeof(*rows));
		size_t          known = 0;
		size_t          row = 0;
		int             named = 0;

		if (rows && ncfg_visited_list(socket, rows, NCFG_VISIT_MAX, &known, why, sizeof(why))) {
			named = ncfg_visited_find(rows, known, text, &row);
		}
		if (named == 1) {
			(void)snprintf(out, out_size, "%s", rows[row].host);
		}
		free(rows);
		if (named == 1) {
			return 1;
		}
	}
	why[0] = '\0';
	/* Through root's node the estate is root's `hosts` procedure: a user who
	 * is no host may not ask fuzznet's `list peer` (0314). */
	if (!ncfg_fuzznet_at_socket(socket, sizeof(socket)) ||
	    !(ncfg_fuzznet_at_is_root()
	            ? ncfg_fuzznet_root_members(run_dir, keys, sizeof(keys) / sizeof(keys[0]), &count,
	                  why, sizeof(why))
	            : ncfg_fuzznet_members(socket, keys, sizeof(keys) / sizeof(keys[0]), &count, why,
	                  sizeof(why)))) {
		ncfg_error_set(err, err_size, "%s", why[0] ? why : "this user's host did not answer");
		return 0;
	}
	/* **And the machines this user is visiting** (10.1047), whose keys no
	 * estate lists: fuzznet's live test found `--at` reached one only by all
	 * 64 digits. Through root's node there are none, visits being a user
	 * host's own. Not listed is not a failure: the estate is still searched. */
	if (!ncfg_fuzznet_at_is_root() && count < sizeof(keys) / sizeof(keys[0])) {
		size_t visited = 0;

		why[0] = '\0';
		if (ncfg_fuzznet_visits(socket, keys + count, sizeof(keys) / sizeof(keys[0]) - count,
		        &visited, why, sizeof(why))) {
			count += visited;
		}
	}
	for (by = hex ? BY_KEY : BY_ESTATE; !found && by < BY_END; by++) {
		size_t at;

		for (at = 0; at < count; at++) {
			const int is = by == BY_KEY ? strncmp(keys[at], text, length) == 0
			    : by == BY_ESTATE       ? host_is_named(socket, keys[at], text)
			                            : host_is_called(socket, keys[at], text);

			if (!is) {
				continue;
			}
			if (found) {
				ncfg_error_set(err, err_size, "`%s` is both %.16s and %.16s: give enough of "
				    "the key to tell them apart", text, found, keys[at]);
				return 0;
			}
			found = keys[at];
		}
	}
	if (!found) {
		ncfg_error_set(err, err_size, "no host of your estate that answers, nor one you are "
		    "visiting, is `%s`; `ncfg hosts` lists the estate's keys, and the start of one "
		    "will do", text);
		return 0;
	}
	(void)snprintf(out, out_size, "%s", found);
	return 1;
}

/*
 * Whether this user's own host is the way to TEXT: it is in an estate, or TEXT is
 * a machine it visits or visited. **One in no estate knows nobody else**, and a
 * person becomes such a host by `ncfg visit` (10.1049) or by any other fuzznet
 * program of theirs; the estate they reached through this machine's node until
 * then is still reached that way (10.1023).
 */
static int own_host_knows(const char *text)
{
	static char     keys[4096][NCFG_FUZZNET_KEY_TEXT];
	char            socket[1100];
	char            why[NCFG_ERROR_MAX];
	ncfg_visited_t *rows;
	size_t          count = 0;
	size_t          at = 0;
	int             known = 0;

	if (!ncfg_fuzznet_user_socket(socket, sizeof(socket)) ||
	    !ncfg_fuzznet_members(socket, keys, sizeof(keys) / sizeof(keys[0]), &count, why,
	        sizeof(why)) || count > 0u) {
		return 1;
	}
	if (ncfg_fuzznet_visits(socket, keys, sizeof(keys) / sizeof(keys[0]), &count, why,
	        sizeof(why))) {
		for (at = 0; at < count && !known; at++) {
			known = strlen(text) >= 4u && strncmp(keys[at], text, strlen(text)) == 0;
		}
	}
	rows = known ? NULL : calloc(NCFG_VISIT_MAX, sizeof(*rows));
	if (rows && ncfg_visited_list(socket, rows, NCFG_VISIT_MAX, &count, why, sizeof(why))) {
		known = ncfg_visited_find(rows, count, text, &at) != 0;
	}
	free(rows);
	return known;
}

/* Reaching another host is what this user's host is for, so asking to
 * starts it. Nothing else does: this machine's own verbs need none. A
 * user who is no host goes through root's node instead, as `ncfg hosts`
 * does, judged by their grant there (10.1023). */
int ncfg_cli_reach(const ncfg_cli_options_t *options, const char *at, char *out, size_t out_size,
    char *err, size_t err_size)
{
	char run_dir[NCFG_CLI_TEXT_MAX];

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	err[0] = '\0';
	if (!ncfg_fuzznet_user_host(NCFG_FUZZNET_HOST_USE, err, err_size)) {
		/* With no node here to go through either, what is left is to join. */
		if (ncfg_fuzznet_user_joined() || !ncfg_fuzznet_at_through_root(run_dir, 1)) {
			return 0;
		}
	} else if (!own_host_knows(at)) {
		/* Where none answers here, its own host says that nobody is called so. */
		(void)ncfg_fuzznet_at_through_root(run_dir, 1);
	}
	return resolve_at(run_dir, at, out, out_size, err, err_size);
}

int ncfg_cli_estate_hosts(const ncfg_cli_options_t *options, char (*keys)[NCFG_FUZZNET_KEY_TEXT],
    size_t cap, size_t *count, char *err, size_t err_size)
{
	char run_dir[NCFG_CLI_TEXT_MAX];
	char socket[1100];

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	err[0] = '\0';
	if (!ncfg_fuzznet_user_host(NCFG_FUZZNET_HOST_USE, err, err_size) &&
	    (ncfg_fuzznet_user_joined() || !ncfg_fuzznet_at_through_root(run_dir, 1))) {
		return 0;
	}
	err[0] = '\0';
	if (!ncfg_fuzznet_at_socket(socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "this user's host did not answer");
		return 0;
	}
	/* Through root's node the estate is root's `hosts` procedure (0314). */
	return ncfg_fuzznet_at_is_root()
	    ? ncfg_fuzznet_root_members(run_dir, keys, cap, count, err, err_size)
	    : ncfg_fuzznet_members(socket, keys, cap, count, err, err_size);
}

int ncfg_cli_estate_host_name(const char *key, char *out, size_t out_size)
{
	char socket[1100];

	return ncfg_fuzznet_at_socket(socket, sizeof(socket)) &&
	    ncfg_fuzznet_host_name(socket, key, out, out_size);
}

static int dispatch(const char *command, const ncfg_cli_options_t *options,
    const char **positional, size_t count)
{
	ncfg_cli_options_t resolved;
	char               host[NCFG_FUZZNET_KEY_TEXT + 64];
	int                refused;

	if (options->no_rollback && (!options->at || strcmp(command, "apply") != 0)) {
		return fail("--no-rollback is for `apply --at HOST`: on this machine "
		            "`--confirm-within 0` declines a window");
	}
	if (options->at && (refused = at_refused(command, options, positional, count)) != 0) {
		return refused;
	}
	if (options->at) {
		char why[NCFG_ERROR_MAX];

		if (!ncfg_cli_reach(options, options->at, host, sizeof(host), why, sizeof(why))) {
			return fail(why);
		}
		resolved = *options;
		resolved.at = host;
		options = &resolved;
		if (strcmp(command, "status") != 0) {
			ncfg_cli_ask_through(host);
		}
	}
	if (strcmp(command, "wifi") == 0) {
		return command_wifi(options, positional, count);
	}
	if (strcmp(command, "wake") == 0) {
		char err[NCFG_ERROR_MAX] = "";

		return ncfg_cli_wake(options, positional, count, err, sizeof(err)) ? NCFG_CLI_EXIT_OK :
		    fail(err);
	}
	if (strcmp(command, "modem") == 0) {
		return command_modem(options, positional, count);
	}
	if (strcmp(command, "unifi") == 0) {
		return command_unifi(options, positional, count);
	}
	if (strcmp(command, "tunnel") == 0) {
		return command_tunnel(options, positional, count);
	}
	if (strcmp(command, "switch") == 0) {
		return command_switch(options, positional, count);
	}
	if (strcmp(command, "slot") == 0) {
		return command_slot(options, positional, count);
	}
	if (strcmp(command, "monitor") == 0) {
		return command_monitor(options);
	}
	if (strcmp(command, "reload") == 0) {
		return command_simple(options, NCFG_PROTO_REQ_RELOAD,
		    "reloaded; the configuration compiles");
	}
	if (strcmp(command, "confirm") == 0) {
		return command_simple(options, NCFG_PROTO_REQ_CONFIRM,
		    "confirmed; the change stands");
	}
	if (strcmp(command, "revert") == 0) {
		return command_simple(options, NCFG_PROTO_REQ_REVERT,
		    "reverted to the last-good configuration");
	}

	/* The verbs whose first step is a local compile or a local observation.
	 * Four of them read the machine and print, and are wired; the fifth
	 * changes it, and `command_apply` is where that is argued out. */
	if (strcmp(command, "status") == 0) {
		return command_status(options);
	}
	if (strcmp(command, "hosts") == 0) {
		return command_nodes(options, positional, count);
	}
	if (strcmp(command, "together") == 0) {
		return ncfg_cli_together(options, positional, count);
	}
	if (strcmp(command, "hold") == 0 || strcmp(command, "release") == 0 ||
	    strcmp(command, "holds") == 0 || strcmp(command, "turn-on") == 0 ||
	    strcmp(command, "turn-off") == 0) {
		return command_hostup(options, command, positional, count);
	}
	if (strcmp(command, "join") == 0) {
		return command_join(positional, count);
	}
	if (strcmp(command, "alarms") == 0) {
		return command_alarms(options, positional, count);
	}
	/* `ncfg host` first on the line is `main`'s, whose options are fuzznet's and
	 * not this parser's. Here is one with an option of `ncfg`'s before it. */
	if (strcmp(command, "host") == 0) {
		return fail("`node` comes first: its options are fuzznet's, not ncfg's");
	}
	if (strcmp(command, "plan") == 0) {
		return command_plan(options);
	}
	if (strcmp(command, "draft") == 0) {
		return command_draft(options, positional, count);
	}
	if (strcmp(command, "uplink") == 0) {
		return command_uplink(options, count);
	}
	if (strcmp(command, "apply") == 0) {
		return command_apply(options);
	}
	if (strcmp(command, "show") == 0) {
		return command_show(options);
	}
	if (strcmp(command, "explain") == 0) {
		return command_explain(options, positional, count);
	}
	if (strcmp(command, "list") == 0) {
		return command_list(positional, count);
	}
	if (strcmp(command, "block") == 0) {
		return command_block(options, positional, count);
	}
	if (strcmp(command, "control") == 0 && options->at) {
		return command_grant_at(options, positional, count);
	}
	if (strcmp(command, "control") == 0) {
		return subcommand(ncfg_cli_control, options, positional, count);
	}
	if (strcmp(command, "config") == 0) {
		return subcommand(ncfg_cli_config, options, positional, count);
	}
	if (strcmp(command, "profile") == 0) {
		return subcommand(ncfg_cli_profile, options, positional, count);
	}
	if (strcmp(command, "secret") == 0) {
		return subcommand(ncfg_cli_secret, options, positional, count);
	}
	if (strcmp(command, "login") == 0) {
		return subcommand(ncfg_cli_login, options, positional, count);
	}
	if (strcmp(command, "pair") == 0) {
		return subcommand(ncfg_cli_pair, options, positional, count);
	}
	if (strcmp(command, "firewall") == 0) {
		return subcommand(ncfg_cli_firewall, options, positional, count);
	}
	if (strcmp(command, "traffic") == 0) {
		return subcommand(ncfg_cli_traffic, options, positional, count);
	}
	if (strcmp(command, "log") == 0) {
		return subcommand(ncfg_cli_log, options, positional, count);
	}
	if (strcmp(command, "visitor") == 0) {
		return subcommand(ncfg_cli_visitor, options, positional, count);
	}
	if (strcmp(command, "visit") == 0) {
		return subcommand(ncfg_cli_visit, options, positional, count);
	}
	/* `reset` is `netcfgd-cli`'s own `lib.rs` rather than one of the four
	 * modules above, so it is `reset.c` here -- and it goes through the same
	 * adapter, because it answers a sentence like the rest of them. */
	if (strcmp(command, "reset") == 0) {
		return subcommand(ncfg_cli_reset, options, positional, count);
	}
	if (strcmp(command, "wait-online") == 0) {
		return command_wait_online(options, positional, count);
	}
	if (strcmp(command, "tui") == 0) {
		return ncfg_tui_run(options);
	}

	return failf("unknown command `%s`; try `ncfg --help`", command);
}


/* Once a command: one of several requests would say it for each. */
static void say_it_waits(void)
{
	static int said;

	if (!said) {
		said = 1;
		(void)fputs("ncfg: netcfgd has not answered yet, and is still waited for: it may be at "
		    "work, or just started and reading its store\n", stderr);
	}
}

int ncfg_cli_main(int argc, char **argv)
{
	return ncfg_cli_main_on(argc, argv, NULL);
}

int ncfg_cli_main_on(int argc, char **argv, const ncfg_cli_machine_t *machine)
{
	ncfg_cli_options_t options;
	const char       **positional;
	const char        *command;
	size_t             count = 0;
	char               err[NCFG_ERROR_MAX];
	int                code;

	the_machine = machine;
	/* A person waits for a command: longer than a round of the node's goes on. */
	ncfg_fuzznet_root_patience(15000);
	ncfg_fuzznet_on_wait(5000, say_it_waits);
	if (argc < 2) {
		ncfg_cli_print_usage();
		return NCFG_CLI_EXIT_USAGE;
	}
	command = argv[1];
	if (strcmp(command, "-h") == 0 || strcmp(command, "--help") == 0 ||
	    strcmp(command, "help") == 0) {
		ncfg_cli_print_usage();
		return NCFG_CLI_EXIT_OK;
	}
	if (strcmp(command, "--version") == 0 || strcmp(command, "version") == 0) {
		ncfg_cli_print_version();
		return NCFG_CLI_EXIT_OK;
	}

	/*
	 * Room for every remaining argument, because that is the most that can be
	 * positional. Sized from `argc` rather than from a constant this file
	 * would have to pick: a bound invented here is one that is wrong on
	 * somebody's machine, and `argv` is already bounded by `ARG_MAX`.
	 */
	positional = calloc((size_t)argc, sizeof(*positional));
	if (!positional) {
		return fail("out of memory reading the command line");
	}
	if (!ncfg_cli_parse(argc - 2, argv + 2, &options, positional, &count, err,
	    sizeof(err))) {
		free(positional);
		return fail(err);
	}
	code = dispatch(command, &options, positional, count);
	free(positional);
	return code;
}

void ncfg_cli_print_usage(void)
{
	ncfg_out_write(ncfg_cli_usage());
}

void ncfg_cli_print_version(void)
{
	ncfg_out_writef("ncfg %s\n", NCFG_CLI_VERSION);
	ncfg_out_line(NCFG_CLI_COPYRIGHT);
}
