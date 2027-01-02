/*
 * daemon_answer.c -- what a request means, once the socket has let it through.
 *
 * WHAT THIS IS AND WHAT IT IS NOT
 *   `ncfg_daemon_answer_fn` is the seam `server.c` calls with its lock held,
 *   and it is the last thing this port owed before `netcfgd` could start.
 *   Everything above it -- the framing, the peer credentials, the two
 *   authorisation gates -- has already happened, so nothing here re-decides
 *   who may do what: two answers to "may I" is what 0092 exists to prevent.
 *
 *   Nothing here computes anything either. Every arm is a call into the
 *   library and a buffer handed back, which is `main_internal.h`'s rule for
 *   this whole directory.
 *
 * WHY HALF OF IT REFUSES, AND WHY THAT IS NOT THE THING 0263 REFUSED
 *   `daemon_main.c` would not start this program because a daemon with no
 *   answer seam "would bind the control socket, let a client through and then
 *   answer `error` to everything asked of it" -- an operator reads a bare
 *   refusal as a request the daemon did not recognise. Two things make this
 *   different from that, and both are properties rather than intentions:
 *
 *     * twenty-five of the thirty-two kinds are answered: every wifi verb,
 *       `reload`, `status`, `show`, `plan`, `explain`, every listing, and
 *       everything that writes a drop-in, a secret, a profile or a probe
 *       script;
 *     * every other kind is refused with a sentence that **names the request
 *       and says what is missing**, so it cannot be read as "unrecognised".
 *       `ncfg_main_answer_unported` is that table, reachable on its own so
 *       that a test walks all thirty-two rather than the handful somebody
 *       remembered.
 *
 *   The refusals are not a policy decision either: nothing in `c/src/` encodes
 *   a `journal` response -- which is what an *apply* answers with, because `proto.h` decodes every
 *   response and encodes none and the encoders belong beside the requests that
 *   produce them. When one lands, one row of the table becomes an arm --
 *   `status` and `document` are the two that have, and `daemon.h` has them.
 */
#include "loop_internal.h"
#include "main_internal.h"

#include "ncfg/wake.h"
#include "ncfg/wifi_import.h"
#include "ncfg/wifi_profile.h"
#include "ncfg_fuzznet.h"

#include "ncfg/config.h"
#include "ncfg/firewall_import.h"
#include "ncfg/log.h"
#include "ncfg/secrets.h"
#include "ncfg/unifi.h"
#include "ncfg/visit.h"
#include "ncfg/node.h"
#include "ncfg/observe.h"
#include "ncfg/openconnect.h"
#include "ncfg/parse.h"
#include "ncfg/rfkill.h"
#include "ncfg/snapshot.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* The longest a name that becomes a path component may be. A drop-in name, a
 * secret name, a profile name and an interface name are all short, and each of
 * the calls below validates its own; this is only about getting the bytes off
 * the wire into something NUL-terminated. */
#define NAME_MAX_BYTES 256

/* What a credential may be, which is `src/cli/secret.c`'s ceiling for its
 * reason: both halves read to end of file in the Rust, so `ncfg secret set x <
 * /dev/zero` allocates until the machine stops. The refusal names the ceiling
 * rather than truncating -- a credential that is quietly half of itself fails
 * later and somewhere else. */
#define SECRET_MAX_BYTES (64u * 1024u)

/* ------------------------------------------------------------------------ *
 * Getting the bytes off the wire
 * ------------------------------------------------------------------------ */

/*
 * A counted field as a NUL-terminated name, into `out`.
 *
 * **A field carrying a NUL is refused rather than taken as the part before
 * it**, which is `explain.h`'s rule for a subject and is here for the same
 * reason: every call below turns one of these into a path component or an
 * interface, and the part before a NUL names something nobody asked about.
 */
static int name_of(ncfg_proto_str_t text, const char *what, char *out, size_t out_size,
    char *err, size_t err_size)
{
	if (!ncfg_proto_str_present(text)) {
		ncfg_error_set(err, err_size, "this request carries no %s", what);
		return 0;
	}
	if (text.length + 1u > out_size) {
		ncfg_error_set(err, err_size, "the %s is longer than the %zu bytes one may be",
		    what, out_size - 1u);
		return 0;
	}
	if (memchr(text.bytes, '\0', text.length)) {
		ncfg_error_set(err, err_size, "the %s carries a NUL, which no name may", what);
		return 0;
	}
	memcpy(out, text.bytes, text.length);
	out[text.length] = '\0';
	return 1;
}

/*
 * A counted field as NUL-terminated text the caller frees.
 *
 * Bounded and named, never truncated: half a drop-in that looks whole is the
 * failure 0263 refuses this for, and the ceiling is in the sentence so that an
 * operator knows what to do rather than that it was "too big".
 */
static char *text_of(ncfg_proto_str_t text, const char *what, size_t max, char *err,
    size_t err_size)
{
	char *copy;

	if (!ncfg_proto_str_present(text)) {
		ncfg_error_set(err, err_size, "this request carries no %s", what);
		return NULL;
	}
	if (text.length > max) {
		ncfg_error_set(err, err_size,
		    "this %s is %zu bytes and the most one may carry is %zu", what, text.length,
		    max);
		return NULL;
	}
	if (memchr(text.bytes, '\0', text.length)) {
		/* The store and the compiler both read what they are given as a C
		 * string, so a NUL inside would silently shorten it -- a credential or
		 * a configuration file that is quietly half of itself. */
		ncfg_error_set(err, err_size, "this %s carries a NUL, which it may not", what);
		return NULL;
	}
	copy = malloc(text.length + 1u);
	if (!copy) {
		ncfg_error_set(err, err_size, "there was not enough memory for this %s", what);
		return NULL;
	}
	memcpy(copy, text.bytes, text.length);
	copy[text.length] = '\0';
	return copy;
}

/*
 * A counted list of counted fields, as an array of C strings the caller frees.
 *
 * One allocation for the pointers and one per name, freed by `names_free`. An
 * empty list answers NULL with a count of zero, which is what every consent
 * list means when nobody named anything -- and is why this answers 1 for it
 * rather than treating it as a failure.
 */
static void names_free(char **names, size_t count)
{
	size_t at;

	if (!names) {
		return;
	}
	for (at = 0; at < count; at++) {
		free(names[at]);
	}
	free(names);
}

static int names_of(ncfg_proto_strs_t list, const char *what, char ***out, size_t *count_out,
    char *err, size_t err_size)
{
	char **names;
	size_t at;

	*out = NULL;
	*count_out = 0;
	if (list.count == 0u || !list.items) {
		return 1;
	}
	names = calloc(list.count, sizeof(*names));
	if (!names) {
		ncfg_error_set(err, err_size, "there was not enough memory for the %s list", what);
		return 0;
	}
	for (at = 0; at < list.count; at++) {
		names[at] = text_of(list.items[at], what, NAME_MAX_BYTES, err, err_size);
		if (!names[at]) {
			names_free(names, at);
			return 0;
		}
	}
	*out = names;
	*count_out = list.count;
	return 1;
}

/* ------------------------------------------------------------------------ *
 * What this build cannot answer, and why
 * ------------------------------------------------------------------------ */

const char *ncfg_main_answer_unported(ncfg_proto_request_kind_t kind)
{
	/*
	 * Written as a switch rather than a table indexed by the enum, so that
	 * `-Wswitch` notices a request added to the protocol and not answered
	 * here. `NCFG_PROTO_REQ_COUNT` is the bound every exhaustive walk in this
	 * port uses in place of the `match` the Rust is checked for.
	 */
	switch (kind) {
	case NCFG_PROTO_REQ_HELLO:
		/* Never reaches the seam: everything `hello` carries is the server's
		 * -- the two versions and the tiers this connection satisfies -- and
		 * a seam computing the tier list would be the second implementation
		 * of "may I" that 0092 forbids. Named here anyway, because a kind
		 * with no row is a kind nothing walks. */
		return "`hello` is answered by the control socket itself, so nothing here "
		    "answers it; reaching this is a bug in the server rather than in the "
		    "request";
	case NCFG_PROTO_REQ_MONITOR:
		/* Never reaches the seam either, and for `hello`'s reason one step
		 * further out: the answer to `monitor` is the connection itself, and
		 * this seam is handed a request and a buffer and no descriptor at
		 * all. `server.c` takes it after the gate and hands it to
		 * `ncfg_daemon_stream_fn`, which is the Rust's arrangement too. Named
		 * here anyway, because a kind with no row is a kind nothing walks. */
		return "`monitor` is taken by the control socket itself, which hands the "
		    "connection to the event stream; reaching this is a bug in the server "
		    "rather than in the request";
	/* The three that change the machine. `daemon.h` has them beside the
	 * reconcile pass, whose seams they share, and `desk->loop` is how this
	 * seam reaches one -- a desk without it refuses them by name rather than
	 * applying through a loop nobody gave it. */
	case NCFG_PROTO_REQ_APPLY:
	case NCFG_PROTO_REQ_CONFIRM:
	case NCFG_PROTO_REQ_REVERT:
	case NCFG_PROTO_REQ_RELOAD:
	case NCFG_PROTO_REQ_WIFI_SCAN:
	case NCFG_PROTO_REQ_WIFI_STATUS:
	case NCFG_PROTO_REQ_WIFI_CONNECT:
	case NCFG_PROTO_REQ_WIFI_DISCONNECT:
	/* 0117's path, answered since `wifi_profile.h` landed. The refusal that
	 * used to stand here said the profile writer was a seam with no
	 * implementation, which stopped being true when that module was written
	 * and went on being said. */
	case NCFG_PROTO_REQ_WIFI_ADD:
	case NCFG_PROTO_REQ_WIFI_FORGET:
	case NCFG_PROTO_REQ_CONFIG_PUT:
	case NCFG_PROTO_REQ_PROFILE_SAVE:
	case NCFG_PROTO_REQ_PROFILE_SET:
	case NCFG_PROTO_REQ_PROFILE_DELETE:
	case NCFG_PROTO_REQ_SECRET_PUT:
	case NCFG_PROTO_REQ_CONFIG_DELETE:
	case NCFG_PROTO_REQ_SECRET_DELETE:
	case NCFG_PROTO_REQ_AP_STATIONS:
	case NCFG_PROTO_REQ_RADIOS:
	case NCFG_PROTO_REQ_RADIO_SET:
	case NCFG_PROTO_REQ_TUNNEL_SET:
	case NCFG_PROTO_REQ_SLOT_SET:
	case NCFG_PROTO_REQ_UPLINK_MAKE:
	case NCFG_PROTO_REQ_WIFI_SHARE:
	/* The three that are a model and an envelope: `daemon.h` encodes each
	 * from the model's own writer, so none can come to disagree with the file
	 * of the same shape under `/run`. */
	case NCFG_PROTO_REQ_STATUS:
	case NCFG_PROTO_REQ_SHOW:
	case NCFG_PROTO_REQ_PLAN:
	/* And the two lists whose producers were already here: the credential
	 * names and the profiles, each a call in `secrets.h` and `config.h` that
	 * this only had to wrap in an envelope. */
	case NCFG_PROTO_REQ_SECRET_LIST:
	case NCFG_PROTO_REQ_PROFILE_LIST:
	case NCFG_PROTO_REQ_CONFIG_LIST:
	case NCFG_PROTO_REQ_FIREWALL_IMPORT:
	case NCFG_PROTO_REQ_VISITOR_LET:
	case NCFG_PROTO_REQ_TOGETHER:
	case NCFG_PROTO_REQ_UNIFI_FINGERPRINT:
	case NCFG_PROTO_REQ_LOG:
	case NCFG_PROTO_REQ_TRAFFIC:
	case NCFG_PROTO_REQ_WIFI_BUTTON:
	case NCFG_PROTO_REQ_WIFI_IMPORT:
	case NCFG_PROTO_REQ_WAKE:
	case NCFG_PROTO_REQ_WIFI_PASSWORD:
	case NCFG_PROTO_REQ_WIFI_SWITCH:
	case NCFG_PROTO_REQ_CONFIG_HISTORY:
	case NCFG_PROTO_REQ_CONFIG_SNAPSHOT:
	case NCFG_PROTO_REQ_CONFIG_RESTORE:
	case NCFG_PROTO_REQ_HOOK_LIST:
	case NCFG_PROTO_REQ_EXPLAIN:
	case NCFG_PROTO_REQ_PROBE_LIST:
	case NCFG_PROTO_REQ_MODEM_LIST:
	case NCFG_PROTO_REQ_PROBE_PUT:
	/* A stored credential's value, the store's own reader behind it (0327). */
	case NCFG_PROTO_REQ_SECRET_GET:
		return NULL;
	case NCFG_PROTO_REQ_COUNT:
	default:
		return "that is not a request this daemon speaks";
	}
}

/* ------------------------------------------------------------------------ *
 * The arms
 * ------------------------------------------------------------------------ */

static int answer_reload(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_proto_event_t event;
	int                took;

	took = ncfg_daemon_state_reload(desk->state, err, err_size);
	/*
	 * Told either way, which is the Rust's arrangement: a client watching a
	 * machine wants to know that somebody asked and that it did not compile,
	 * and a `reloaded` event carrying the diagnostics is the only place it
	 * learns the second half.
	 */
	memset(&event, 0, sizeof(event));
	event.kind = NCFG_PROTO_EVENT_RELOADED;
	event.ok = took ? 1u : 0u;
	if (!took && desk->state->diagnostics) {
		event.diagnostics = ncfg_proto_str(desk->state->diagnostics);
	}
	ncfg_main_subscribers_tell(desk->subscribers, &event);
	if (!took) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/* ------------------------------------------------------------------------ *
 * The three that change the machine
 * ------------------------------------------------------------------------ *
 *
 * Each of these is a decode and a call: `daemon.h` has the arms themselves,
 * beside the reconcile pass whose executor seam, confirm window and ownership
 * record they share. What is left here is what this file is for -- turning
 * counted fields into C strings, and a refusal into a sentence naming the
 * request.
 *
 * **A desk with no loop refuses all three by name.** That is this struct's
 * rule and it is load-bearing here rather than tidy: the loop is what carries
 * the way to the machine, so a desk without one is a daemon that was never
 * given permission to change anything.
 */

static int answer_apply(ncfg_main_desk_t *desk, const ncfg_proto_apply_t *ask, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	ncfg_daemon_apply_ask_t wanted;
	ncfg_confirm_window_t   open_window;
	ncfg_journal_t          journal;
	char                  **disruption = NULL;
	char                  **strand = NULL;
	char                  **wedged = NULL;
	size_t                  disruption_count = 0;
	size_t                  strand_count = 0;
	size_t                  wedged_count = 0;
	int                     encoded;

	if (!desk->loop) {
		ncfg_error_set(err, err_size, "this daemon was given no way to change the "
		    "machine, so it observes and reports and applies nothing");
		return 0;
	}
	/*
	 * **An apply is the operator saying go, so `--no-apply-on-start` is over.**
	 * `ncfg_reconcile_releases_hold` says the same of the requests a pass is
	 * handed -- but a daemon with a node is answered here, by fuzznet's loop,
	 * and its passes are handed none, so that release never came: a daemon
	 * started held repaired no drift at all until it was restarted, an address
	 * taken off an interface or a table `fw4 flush` deleted staying gone
	 * (doc/journal.md 10.820). Any apply, as there: with a window or without one,
	 * and whether or not it then succeeds.
	 */
	desk->loop->holding = 0;
	/* An open window would put this back when it closes, which is the one thing
	 * the caller said must not happen (0316). */
	if (ask->no_rollback.bytes &&
	    ncfg_confirm_read_window(desk->loop->state->paths.run, &open_window)) {
		ncfg_error_set(err, err_size, "a confirm window is open here, and it would undo this "
		    "when it closes: settle it with `confirm` or `revert` first");
		return 0;
	}
	if (!names_of(ask->allow_disruption, "allow_disruption name", &disruption,
	        &disruption_count, err, err_size) ||
	    !names_of(ask->strand_credentials, "strand_credentials name", &strand, &strand_count,
	        err, err_size) ||
	    !names_of(ask->restart_wedged, "restart_wedged name", &wedged, &wedged_count, err,
	        err_size)) {
		names_free(disruption, disruption_count);
		names_free(strand, strand_count);
		names_free(wedged, wedged_count);
		return 0;
	}
	memset(&wanted, 0, sizeof(wanted));
	wanted.confirm.has = ask->confirm.present ? 1 : 0;
	wanted.confirm.value = ask->confirm.value;
	wanted.allow_disruption = (const char *const *)disruption;
	wanted.allow_disruption_count = disruption_count;
	wanted.strand_credentials = (const char *const *)strand;
	wanted.strand_credentials_count = strand_count;
	wanted.restart_wedged = (const char *const *)wedged;
	wanted.restart_wedged_count = wedged_count;

	encoded = ncfg_daemon_apply_request(desk->loop, &wanted, &journal, err, err_size);
	names_free(disruption, disruption_count);
	names_free(strand, strand_count);
	names_free(wedged, wedged_count);
	if (!encoded) {
		return 0;
	}
	if (ask->no_rollback.bytes) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR, "NO ROLLBACK: applied, and it stands");
	}
	encoded = ncfg_daemon_journal_encode(&journal, out, err, err_size);
	ncfg_journal_free(&journal);
	return encoded;
}

/*
 * The host that asked for the change open here, heard from after it (0343).
 *
 * Its first call shows that it reaches this machine and its second that the
 * answer to the first came back: a lost default route lets the one through and
 * not the other. The sentences are `ncfg_fuzznet_settle_at`'s to read.
 */
static int answer_reached(ncfg_main_desk_t *desk, int64_t times, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_confirm_window_t open;

	switch (ncfg_guard_reached(desk->state,
	    ncfg_confirm_read_window(desk->state->paths.run, &open), times)) {
	case NCFG_REACHED_NOT_YET:
		ncfg_error_set(err, err_size, "reached: the change is not in effect yet");
		return 0;
	case NCFG_REACHED_UNDONE:
		ncfg_error_set(err, err_size, "reached: the change was undone");
		return 0;
	case NCFG_REACHED_ONCE:
		ncfg_error_set(err, err_size, "reached: heard, and to be heard again");
		return 0;
	case NCFG_REACHED_A_PERSONS:
		ncfg_error_set(err, err_size, "reached: `confirm` is set there, so a person keeps it");
		return 0;
	case NCFG_REACHED_KEEP:
		if (!ncfg_daemon_confirm_request(desk->loop, err, err_size)) {
			return 0;
		}
		break;
	case NCFG_REACHED_NOTHING:
	default:
		break;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_confirm(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err, size_t err_size)
{
	if (!desk->loop) {
		ncfg_error_set(err, err_size, "this daemon was given no way to change the "
		    "machine, so there is no window of its own to confirm");
		return 0;
	}
	if (!ncfg_daemon_confirm_request(desk->loop, err, err_size)) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_revert(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err, size_t err_size)
{
	if (!desk->loop) {
		ncfg_error_set(err, err_size, "this daemon was given no way to change the "
		    "machine, so it cannot put anything back");
		return 0;
	}
	/* The reason the log line carries, and it is the Rust's word: a revert
	 * asked for over the socket is not the same event as one a window's timer
	 * caused, and somebody reading the log afterwards is entitled to know
	 * which of the two happened. */
	if (!ncfg_daemon_revert_request(desk->loop, "asked to", err, err_size)) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/*
 * What a settings write does to a chosen profile, on this side of 0117.
 *
 * **The rule was written into the CLI's own write path and missing here.** A
 * client that may write the file itself came off its profile; one that had to
 * ask the daemon kept both the profile and the edit -- and the next reload had
 * the profile override the edit, which is the thing 0151 exists to prevent. It
 * is `ncfg_profile_fold_for_write` for both now.
 *
 * Said in the log rather than to the client: the answer to `config put` is
 * `ok` and has no room for a second sentence, and this is a change to the
 * machine's configuration that nobody asked for directly -- which is exactly
 * what a log is for.
 */
static void say_folded(const char *folded)
{
	if (folded) {
		ncfg_log_emitf("profile", NCFG_LOG_NOTE,
		    "a setting was changed by hand, so the `%s` profile was folded into conf.d "
		    "and no profile is chosen now; what is running has not changed", folded);
	}
}

/*
 * **A window asked for is a window, or the change does not go in** (10.1057). The
 * pass that follows applies what is written, and one that could not arm would only
 * say so on the log -- after the firewall that let the asker in was gone.
 */
static int window_may_open(const ncfg_main_desk_t *desk, ncfg_proto_int_t confirm, char *err,
    size_t err_size)
{
	ncfg_document_t *back;
	int              empty;

	if (!confirm.present || confirm.value <= 0) {
		return 1;
	}
	back = ncfg_confirm_may_arm(desk->state, err, err_size);
	empty = back && ncfg_reconcile_document_is_empty(back);
	ncfg_document_free(back);
	if (empty) {
		ncfg_error_set(err, err_size, "nothing was changed: netcfgd has applied no "
		    "configuration here yet, so there is none to go back to if this is not confirmed");
	}
	return back && !empty;
}

static int answer_config_put(ncfg_main_desk_t *desk, const ncfg_proto_put_t *put,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char  name[NAME_MAX_BYTES];
	char *text;
	char *folded = NULL;
	int   denied = 0;
	int   wrote;

	if (!name_of(put->name, "drop-in name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	if (!window_may_open(desk, put->confirm, err, err_size)) {
		return 0;
	}
	text = text_of(put->text, "configuration text", (size_t)NCFG_CONFIG_FILE_MAX, err,
	    err_size);
	if (!text) {
		return 0;
	}
	/* **Before the write**, because a fold made afterwards would have to
	 * preserve a document in which the profile still overrides the new edit. */
	if (!ncfg_profile_fold_for_write(desk->state->paths.config, desk->state->paths.factory,
	        name, &folded, err, err_size)) {
		free(text);
		return 0;
	}
	wrote = ncfg_config_install_drop_in(desk->state->paths.config, desk->state->paths.factory,
	    name, text, put->replace ? 1 : 0, NULL, &denied, err, err_size);
	free(text);
	if (!wrote) {
		/* A rejected edit must move nothing, including the selection. */
		ncfg_profile_put_back(desk->state->paths.config, folded, err, err_size);
		free(folded);
		return 0;
	}
	say_folded(folded);
	free(folded);
	if (put->confirm.present && put->confirm.value > 0) {
		desk->state->guard_window = put->confirm.value;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/* Sharing the internet over wifi: the composer's (share.c), and the window's. */
static int answer_wifi_share(ncfg_main_desk_t *desk, const ncfg_proto_wifi_share_t *asked,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_share_ask_t ask;
	char             interface[NAME_MAX_BYTES];
	char            *name = NULL;
	char            *passphrase = NULL;
	int              ok;

	memset(&ask, 0, sizeof(ask));
	if (asked->interface.bytes) {
		if (!name_of(asked->interface, "interface", interface, sizeof(interface), err, err_size)) {
			return 0;
		}
		ask.interface = interface;
	}
	if (!window_may_open(desk, asked->confirm, err, err_size)) {
		return 0;
	}
	name = text_of(asked->name, "wifi network's name", NCFG_SSID_MAX_LEN, err, err_size);
	passphrase = name ? text_of(asked->passphrase, "wifi password", 64u, err, err_size) : NULL;
	ask.ssid = name;
	ask.passphrase = passphrase;
	ask.guests = asked->guests != 0;
	ok = passphrase && ncfg_share_make(desk->state, &ask, err, err_size);
	if (passphrase) {
		memset(passphrase, 0, strlen(passphrase));
	}
	free(passphrase);
	free(name);
	if (!ok) {
		return 0;
	}
	if (asked->confirm.present && asked->confirm.value > 0) {
		desk->state->guard_window = asked->confirm.value;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/*
 * Put a link-detection script on disk.
 *
 * **The privilege question is not asked here and that is deliberate.**
 * `ncfg_authz_check_content` refuses this request from anyone but local root
 * before it reaches this dispatcher, because a probe is a program netcfgd runs
 * as root on an interval -- and an authorization question answered in two
 * places is one where the two come to disagree. By the time execution is here
 * the answer is yes.
 *
 * The ceiling is a configuration file's rather than a credential's: a probe is
 * a script somebody wrote, and `NCFG_CONFIG_FILE_MAX` is the number this port
 * already reluctantly picked for "a file a person edits".
 */
static int answer_probe_put(ncfg_main_desk_t *desk, const ncfg_proto_put_t *put,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char  name[NAME_MAX_BYTES];
	char *text;
	int   wrote;

	if (!name_of(put->name, "probe name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	text = text_of(put->text, "probe script", (size_t)NCFG_CONFIG_FILE_MAX, err, err_size);
	if (!text) {
		return 0;
	}
	wrote = ncfg_probe_install(desk->state->paths.config, name, text, put->replace ? 1 : 0,
	    NULL, err, err_size);
	free(text);
	if (!wrote) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_config_delete(ncfg_main_desk_t *desk, ncfg_proto_str_t which, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	char  name[NAME_MAX_BYTES];
	char *folded = NULL;
	int   denied = 0;
	int   removed = 0;

	if (!name_of(which, "drop-in name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	/* Taking a drop-in away is a settings change like any other. */
	if (!ncfg_profile_fold_for_write(desk->state->paths.config, desk->state->paths.factory,
	        name, &folded, err, err_size)) {
		return 0;
	}
	if (!ncfg_config_remove_drop_in(desk->state->paths.config, desk->state->paths.factory,
	    name, &removed, &denied, err, err_size)) {
		ncfg_profile_put_back(desk->state->paths.config, folded, err, err_size);
		free(folded);
		return 0;
	}
	say_folded(folded);
	free(folded);
	/* Absent is success and `removed` is how a caller could tell -- but this
	 * response has nowhere to carry it, exactly as the Rust's does not. What
	 * 0263 fixes is the *client's* half, which asks the filesystem. */
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_secret_put(ncfg_main_desk_t *desk, const ncfg_proto_secret_put_t *put,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char  name[NAME_MAX_BYTES];
	char *value;
	int   stored;

	if (!name_of(put->name, "secret name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	value = text_of(put->value, "credential", (size_t)SECRET_MAX_BYTES, err, err_size);
	if (!value) {
		return 0;
	}
	stored = ncfg_secret_store_put(desk->state->paths.config, name, value,
	    put->replace ? 1 : 0, NULL, err, err_size);
	/* Overwritten before it is released: this process holds a passphrase or a
	 * private key and the only reason it exists here is the length of this
	 * call. `supplicant.h` takes the same trade. */
	memset(value, 0, strlen(value));
	free(value);
	if (!stored) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_secret_delete(ncfg_main_desk_t *desk, ncfg_proto_str_t which, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	char name[NAME_MAX_BYTES];

	if (!name_of(which, "secret name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	if (!ncfg_secret_store_remove(desk->state->paths.config, name, err, err_size)) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/*
 * One stored credential's value (0327).
 *
 * **The `root` tier, where showing a credential stops being a question**: a
 * caller who may choose the machine's resolvers and repoint an SSID at their
 * own access point gains nothing from being shown a passphrase, and somebody
 * at their own laptop who wants to give a guest the wifi password should not
 * have to go and find a file. `ncfg_authz_check` has already refused it from
 * off the machine, because a credential does not travel (0029).
 *
 * Read through the resolver, as a backend reads one, so the name means here
 * exactly what `@secret:NAME` means in the configuration. The value is copied
 * into the answer and the resolver's buffer is wiped on release; the answer
 * itself is the server's to send and free.
 */
static int answer_secret_get(ncfg_main_desk_t *desk, ncfg_proto_str_t which, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	char                   name[NAME_MAX_BYTES];
	char                   dir[4096];
	ncfg_secret_resolver_t resolver;
	ncfg_secret_ref_t      reference;
	ncfg_secret_error_t    why;
	ncfg_secret_t         *secret;
	int                    wrote;

	if (!name_of(which, "secret name", name, sizeof(name), err, err_size) ||
	    !ncfg_secret_name_usable(name, err, err_size)) {
		return 0;
	}
	if (snprintf(dir, sizeof(dir), "%s/secrets", desk->state->paths.config) >=
	    (int)sizeof(dir)) {
		ncfg_error_set(err, err_size, "the secrets directory's path is too long");
		return 0;
	}
	memset(&resolver, 0, sizeof(resolver));
	resolver.secrets_dir = dir;
	memset(&reference, 0, sizeof(reference));
	reference.provider = (int)NCFG_SECRET_PROVIDER_FILE;
	reference.name = name;
	secret = ncfg_secret_resolve(&resolver, &reference, &why, err, err_size);
	if (!secret) {
		return 0;
	}
	wrote = ncfg_daemon_secret_encode(name, ncfg_secret_expose(secret),
	    ncfg_secret_length(secret), out, err, err_size);
	ncfg_secret_free(secret);
	return wrote;
}

static int answer_profile_set(ncfg_main_desk_t *desk, ncfg_proto_str_t which, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	char name[NAME_MAX_BYTES];
	int  denied = 0;
	int  removed = 0;

	/*
	 * **An absent name is the default state and not a profile called
	 * "none"** (0151): a machine with hand-written configuration and no
	 * selection is not running a profile, and spelling that as one would make
	 * it permanently confusable with the shipped `offline` profile.
	 */
	if (!ncfg_proto_str_present(which)) {
		if (!ncfg_profile_unset(desk->state->paths.config, desk->state->paths.factory,
		    &removed, &denied, err, err_size)) {
			return 0;
		}
		return ncfg_daemon_ok_encode(out, err, err_size);
	}
	if (!name_of(which, "profile name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	if (!ncfg_profile_set(desk->state->paths.config, desk->state->paths.factory, name,
	    NULL, &denied, err, err_size)) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/*
 * Delete a saved profile (10.801). Not a configuration write: a profile
 * directory is read only while it is the chosen one, and the chosen one is
 * refused -- by the name in the document this daemon is running, which is the
 * selection that matters here rather than one written and not yet loaded.
 */
static int answer_profile_delete(ncfg_main_desk_t *desk, ncfg_proto_str_t which,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char        name[NAME_MAX_BYTES];
	const char *chosen = desk->state->desired ? desk->state->desired->globals.profile : NULL;

	if (!name_of(which, "profile name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	if (!ncfg_profile_delete(desk->state->paths.config, desk->state->paths.factory, name,
	    chosen, NULL, NULL, err, err_size)) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_profile_save(ncfg_main_desk_t *desk, const ncfg_proto_profile_save_t *save,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char name[NAME_MAX_BYTES];
	int  denied = 0;

	if (!name_of(save->name, "profile name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	if (!desk->state->desired) {
		/* Saving what is running means saving the compiled document, and
		 * there is none. Said rather than saved empty, which would put a
		 * profile on the machine that restores nothing. */
		ncfg_error_set(err, err_size,
		    "there is no configuration in force to save: the directory does not "
		    "compile");
		return 0;
	}
	if (!ncfg_profile_save(desk->state->paths.config, desk->state->paths.factory, name,
	    save->replace ? 1 : 0, desk->state->desired, "`--replace`", NULL, &denied, err,
	    err_size)) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/*
 * The activation's apply seam: start this radio's supplicant now.
 *
 * A thin adapter rather than the work, because the work needs a plan, an
 * executor and the run directory's record -- all of which belong to the loop.
 * `ncfg_wifi_apply_fn`'s contract is the whole of what is promised here:
 * nothing to do is success, and a failure is a sentence naming what failed.
 */
static int start_the_supplicant(void *context, const char *interface, char *err,
    size_t err_size)
{
	return ncfg_daemon_start_supplicant_request(context, interface, err, err_size);
}

/*
 * An IPsec tunnel up or down, by its XFRM interface (10.864).
 *
 * strongSwan's own service loads the connection and charon negotiates it
 * (0325); this only asks charon, through `swanctl`, to bring up the child the
 * device's block names, or to take the connection down. **Started and not
 * waited for**: an initiate waits for IKE to finish, which takes seconds or
 * longer, and every request is answered on the loop's thread -- 0111 is what
 * a wait there costs. What comes of it arrives as the tunnel's report, which
 * is how the interface gets its addressing anyway.
 *
 * `NCFG_SWANCTL` names another program, the seam `NCFG_OPENVPN` is for
 * openvpn, read here because a request is answered in the daemon's own
 * process.
 */
static const char *swanctl_program(void)
{
	static const char *const places[] = { "/usr/sbin/swanctl", "/usr/bin/swanctl",
		"/sbin/swanctl", "/bin/swanctl" };
	const char *named = getenv("NCFG_SWANCTL");
	size_t      at;

	if (named && named[0]) {
		return access(named, X_OK) == 0 ? named : NULL;
	}
	for (at = 0; at < sizeof(places) / sizeof(places[0]); at++) {
		if (access(places[at], X_OK) == 0) {
			return places[at];
		}
	}
	return NULL;
}

/* Run `argv` detached: a child that forks the program and leaves at once, so
 * the program is init's to reap and this loop waits for nothing. */
static int start_detached(const char *program, char *const argv[])
{
	pid_t child = fork();

	if (child < 0) {
		return 0;
	}
	if (child == 0) {
		pid_t grandchild;
		int   null = open("/dev/null", O_RDWR);

		(void)setsid();
		if (null >= 0) {
			(void)dup2(null, 0);
			(void)dup2(null, 1);
			(void)dup2(null, 2);
			if (null > 2) {
				(void)close(null);
			}
		}
		grandchild = fork();
		if (grandchild == 0) {
			execv(program, argv);
			_exit(127);
		}
		_exit(grandchild < 0 ? 1 : 0);
	}
	while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
	}
	return 1;
}

/* The interface block a tunnel is held up or down by, or NULL. */
static const ncfg_interface_t *interface_named(const ncfg_document_t *document,
    const char *name)
{
	size_t at;

	for (at = 0; document && at < document->interface_count; at++) {
		if (strcmp(document->interfaces[at].name, name) == 0) {
			return &document->interfaces[at];
		}
	}
	return NULL;
}

/* Write the `switch` drop-in, `up` as given, replacing one already there. */
static int hold_switch(ncfg_main_desk_t *desk, const char *drop_in, const char *interface,
    int up, char *err, size_t err_size)
{
	char text[NAME_MAX_BYTES + 64];

	(void)snprintf(text, sizeof(text), "switch %s { up = %s }\n", interface,
	    up ? "true" : "false");
	return ncfg_config_install_drop_in(desk->state->paths.config, desk->state->paths.factory,
	    drop_in, text, 1, NULL, NULL, err, err_size);
}

/*
 * A WireGuard or OpenVPN tunnel on or off, at the `laptop` tier (0327, 0329).
 *
 * netcfgd runs these two itself, so "off" is configuration rather than a
 * command to another daemon, as it is for strongSwan above. **A drop-in of its
 * own, `tunnel-NAME`, holding a `switch` block**: a drop-in cannot change one
 * key of the operator's `interface` block without restating it, and a `switch`
 * is a block nobody else writes. The radio's pattern (`radio-NAME`), with one
 * difference: removing the file gives the operator's word back, and if that
 * word is `enabled = false`, "on" writes `up = true` rather than leaving the
 * tunnel off having said it was turned on.
 *
 * **Applied before answering**, the whole interface (see
 * `ncfg_daemon_apply_interface_request`): `on_drift` defaults to `report`, so
 * a written switch that nothing ran would leave a VPN the window says is off
 * carrying traffic. A caller with no loop to apply through is refused before
 * anything is written, for the radio's reason.
 */
/*
 * A workplace's VPN that was turned down waits for somebody (10.1215), and being told to be
 * on is somebody: its holder is ended, and the apply after this starts another, which signs
 * in once. In the observation too, which that apply's plan is made of.
 */
static int try_login_again(ncfg_main_desk_t *desk, const char *interface, char *err, size_t err_size)
{
	ncfg_observed_t *observed = desk->state->observed;
	size_t           at;

	for (at = 0; observed && at < observed->backend_count; at++) {
		ncfg_observed_backend_t *one = &observed->backends[at];
		char                     said[NCFG_OPENCONNECT_SAID_MAX + 32];

		if (one->kind != NCFG_BACKEND_OPENCONNECT || !one->running || !one->interface ||
		    strcmp(one->interface, interface) != 0 ||
		    !ncfg_openconnect_state(desk->state->paths.run, interface, said, sizeof(said)) ||
		    strncmp(said, "ended ", 6) != 0) {
			continue;
		}
		ncfg_log_emitf("apply", NCFG_LOG_INFO, "the VPN on %s is asked for again after `%s`, so it is "
		    "signed in to once more", interface, said);
		if (!ncfg_openconnect_stop(desk->state->paths.run, interface, NULL, err, err_size)) {
			return 0;
		}
		one->running = 0;
	}
	return 1;
}

static int switch_tunnel(ncfg_main_desk_t *desk, const char *interface, int up,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char drop_in[NAME_MAX_BYTES + 16];
	char why[NCFG_ERROR_MAX];
	int  written;

	if (!interface_named(desk->state->desired, interface)) {
		ncfg_error_set(err, err_size,
		    "%s has no `interface` block, and a tunnel is turned %s by holding its "
		    "interface block %s: add `interface %s { }` with its addressing",
		    interface, up ? "on" : "off", up ? "up" : "down", interface);
		return 0;
	}
	if (!desk->loop) {
		ncfg_error_set(err, err_size,
		    "%s cannot be turned %s here: this caller was given no way to apply it, and "
		    "a switch written and not run is a tunnel that says one thing and does "
		    "another", interface, up ? "on" : "off");
		return 0;
	}
	written = snprintf(drop_in, sizeof(drop_in), "tunnel-%s", interface);
	if (written < 0 || (size_t)written >= sizeof(drop_in)) {
		ncfg_error_set(err, err_size, "`%s` is too long a name for a drop-in", interface);
		return 0;
	}
	if (!up) {
		if (!hold_switch(desk, drop_in, interface, 0, err, err_size)) {
			return 0;
		}
	} else {
		const ncfg_interface_t *now;

		if (!try_login_again(desk, interface, err, err_size)) {
			return 0;
		}
		if (!ncfg_config_remove_drop_in(desk->state->paths.config,
		        desk->state->paths.factory, drop_in, NULL, NULL, err, err_size)) {
			return 0;
		}
		(void)ncfg_daemon_state_reload(desk->state, why, sizeof(why));
		now = interface_named(desk->state->desired, interface);
		if (now && !now->enabled &&
		    !hold_switch(desk, drop_in, interface, 1, err, err_size)) {
			return 0;
		}
	}
	/* The install proved the whole configuration compiles, so a failure here
	 * is a race with another writer, and the daemon keeps what it had. */
	(void)ncfg_daemon_state_reload(desk->state, why, sizeof(why));
	/* The plan is made of the observation there is, whose `held_off` (10.1186) was
	 * worked out from the configuration before this. */
	if (desk->state->observed) {
		(void)ncfg_observe_derive(desk->state->observed, desk->state->desired, why, sizeof(why));
	}
	if (!ncfg_daemon_apply_interface_request(desk->loop, interface, err, err_size)) {
		return 0;
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/* A person's sign-in to DEVICE, kept for the start that turning it on makes (10.1217). */
static int take_session(ncfg_main_desk_t *desk, const ncfg_device_t *device, const ncfg_proto_tunnel_set_t *set,
    char *err, size_t err_size)
{
	const char *run = desk->state->paths.run;
	char       *server = NULL;
	char       *cookie = NULL;
	size_t      at;
	int         ok = 0;

	if (device->kind.kind != (int)NCFG_KIND_OPENCONNECT || !set->activate) {
		ncfg_error_set(err, err_size, "a sign-in is for turning on an `openconnect` VPN, and %s is %s",
		    device->name, set->activate ? "none" : "being turned off");
		return 0;
	}
	server = strndup(set->server.bytes ? set->server.bytes : "", set->server.length);
	cookie = strndup(set->cookie.bytes, set->cookie.length);
	/* What holds it now is ended first: its session is another, and ending it forgets
	 * what was kept. */
	ok = server && cookie && ncfg_openconnect_stop(run, device->name, NULL, err, err_size) &&
	    ncfg_openconnect_session_put(run, device->name, &device->kind.openconnect, server, cookie, err, err_size);
	for (at = 0; ok && desk->state->observed && at < desk->state->observed->backend_count; at++) {
		ncfg_observed_backend_t *one = &desk->state->observed->backends[at];

		if (one->kind == NCFG_BACKEND_OPENCONNECT && one->interface &&
		    strcmp(one->interface, device->name) == 0) {
			one->running = 0;
		}
	}
	if (ok) {
		ncfg_log_emitf("apply", NCFG_LOG_INFO, "somebody signed in to the VPN on %s, at %s", device->name,
		    server);
	}
	if (cookie) {
		explicit_bzero(cookie, strlen(cookie));
	}
	free(server);
	free(cookie);
	return ok;
}

static int answer_tunnel_set(ncfg_main_desk_t *desk, const ncfg_proto_tunnel_set_t *set,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char                 interface[NAME_MAX_BYTES];
	const ncfg_device_t *device;
	const char          *program;
	const char          *connection;
	const char          *child;

	if (!name_of(set->interface, "interface", interface, sizeof(interface), err, err_size)) {
		return 0;
	}
	device = desk->state && desk->state->desired ?
	    ncfg_document_device(desk->state->desired, interface) : NULL;
	if (device && (device->kind.kind == (int)NCFG_KIND_WIREGUARD ||
	                  device->kind.kind == (int)NCFG_KIND_OPENVPN ||
	                  device->kind.kind == (int)NCFG_KIND_OPENCONNECT)) {
		if (set->cookie.bytes && !take_session(desk, device, set, err, err_size)) {
			return 0;
		}
		return switch_tunnel(desk, interface, set->activate ? 1 : 0, out, err, err_size);
	}
	if (!device || device->kind.kind != (int)NCFG_KIND_XFRM) {
		ncfg_error_set(err, err_size,
		    "%s is not a tunnel this configuration describes: a tunnel is a "
		    "`wireguard`, `openvpn`, `openconnect` or `xfrm` device", interface);
		return 0;
	}
	connection = device->kind.xfrm.connection;
	child = device->kind.xfrm.child;
	if (!connection || (set->activate && !child)) {
		ncfg_error_set(err, err_size,
		    "%s's `xfrm` block names no %s, so there is nothing to ask strongSwan to "
		    "bring %s: `connection` is the swanctl connection, `child` its child, and "
		    "up needs both -- an initiate of the connection alone brings up no child",
		    interface, !connection ? "connection" : "child", set->activate ? "up" : "down");
		return 0;
	}
	program = swanctl_program();
	if (!program) {
		ncfg_error_set(err, err_size,
		    "swanctl is not installed, so strongSwan cannot be asked to bring %s %s",
		    interface, set->activate ? "up" : "down");
		return 0;
	}
	{
		char *const up[] = { (char *)(uintptr_t)program, (char *)(uintptr_t)"--initiate",
			(char *)(uintptr_t)"--child", (char *)(uintptr_t)child,
			(char *)(uintptr_t)"--ike", (char *)(uintptr_t)connection, NULL };
		char *const down[] = { (char *)(uintptr_t)program, (char *)(uintptr_t)"--terminate",
			(char *)(uintptr_t)"--ike", (char *)(uintptr_t)connection, NULL };

		if (!start_detached(program, set->activate ? up : down)) {
			ncfg_error_set(err, err_size, "could not start swanctl for %s: %s", interface,
			    strerror(errno));
			return 0;
		}
	}
	/* The protocol's `ok`: what comes of it arrives as the tunnel's report,
	 * which `status` shows, so there is nothing more to answer with. */
	return ncfg_daemon_ok_encode(out, err, err_size);
}

/*
 * A live write into a firewall slot (0340), against the document in force:
 * a slot it does not declare is a static value and refused (0339). Straight
 * to the kernel, without a plan or an apply -- a membership change is not a
 * configuration change, and is never drift.
 */
static int answer_slot_set(ncfg_main_desk_t *desk, const ncfg_proto_slot_set_t *set,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char slot[NCFG_FIREWALL_SLOT_NAME_MAX + 1u];
	char address[64];
	char lifetime[16];

	if (!name_of(set->slot, "slot", slot, sizeof(slot), err, err_size) ||
	    !name_of(set->address, "address", address, sizeof(address), err, err_size)) {
		return 0;
	}
	lifetime[0] = '\0';
	if (set->lifetime.bytes &&
	    !name_of(set->lifetime, "lifetime", lifetime, sizeof(lifetime), err, err_size)) {
		return 0;
	}
	if (!ncfg_firewall_slot_write(desk->state ? desk->state->desired : NULL, slot,
	        set->add ? 1 : 0, address, lifetime[0] ? lifetime : NULL, err, err_size)) {
		return 0;
	}
	ncfg_log_emitf("firewall", NCFG_LOG_INFO, "slot `%s`: %s %s%s%s", slot,
	    set->add ? "added" : "removed", address, lifetime[0] ? " for " : "", lifetime);
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_radio_set(ncfg_main_desk_t *desk, const ncfg_proto_radio_set_t *set,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char interface[NAME_MAX_BYTES];

	if (!name_of(set->interface, "interface", interface, sizeof(interface), err, err_size)) {
		return 0;
	}
	/*
	 * **The apply seam, which this refused to supply on a reason that stopped
	 * being true.** The comment here said `backend.start` was among the ops
	 * this build's executor refused, so a seam could only ever report that --
	 * and `netcfgd --supported` now answers `backend.start supplicant: true`,
	 * as it does for every op that is not a deliberate refusal. The sentence
	 * outlived its subject and took `ncfg wifi activate` with it: every
	 * activation was refused, on every build, with a message about a caller
	 * that was given no way to start a supplicant.
	 *
	 * `desk->loop` is that way. It needs the loop rather than the state
	 * because applying anything needs an executor, and the executor is the
	 * world's -- which is `ncfg_reconcile_world_t`'s whole bargain.
	 */
	if (!desk->loop) {
		return ncfg_wifi_set_radio(desk->state, interface, set->activate ? 1 : 0, NULL,
		    NULL, out, err, err_size);
	}
	return ncfg_wifi_set_radio(desk->state, interface, set->activate ? 1 : 0,
	    start_the_supplicant, desk->loop, out, err, err_size);
}

/*
 * A scan, split at the wait.
 *
 * **Ten seconds is what this can take**, waiting for the supplicant to
 * announce results, and everything a request means runs on the loop's thread.
 * Under that arrangement a scan of a radio with nothing to look at stops the
 * whole daemon: `tests/live/wifi_trouble.sh` asks for `wifi status` on an
 * unrelated interface while a silent scan is out and measured it queued for
 * nine seconds. 0111 is the record of what a blocking wait costs here, and its
 * answer was to stop waiting in the loop rather than to wait faster.
 *
 * So the half that needs the daemon's state runs here, on the loop, as
 * everything else does: read the switch, copy the document. The half that only
 * needs the copies is handed back to the connection's own thread, where
 * `server.c` already argues blocking belongs.
 *
 * **The copies are the price and they are the Rust's.** Its loop clones the
 * document into the thread it spawns, and clones the one rfkill switch beside
 * it, because the thread outlives the borrow. Here the borrow ends when this
 * function returns -- the reconcile loop frees and replaces the observation on
 * every tick and may replace the document on a reload -- so nothing the
 * deferred half touches may point into `desk`. The document is copied by
 * writing it and reading it back, which `document.h` says reproduces one; that
 * is a serialise and a parse against a ten-second wait.
 *
 * **A copy that cannot be made is not a reason to refuse the scan.** It is a
 * reason not to defer: the scan runs here, exactly as it did before, and the
 * only thing lost is that the daemon is busy while it does. The same is true
 * when there is no slot to defer into, which is what a test driving the seam
 * directly looks like.
 */
typedef struct {
	const ncfg_wifi_where_t *where;
	ncfg_document_t         *document;
	ncfg_observed_rfkill_t   switched_off;
	int                      blocked;
	char                     interface[NAME_MAX_BYTES];
} scan_snapshot_t;

static int scan_with_the_snapshot(void *context, ncfg_buf_t *out, char *err, size_t err_size)
{
	scan_snapshot_t *taken = context;

	return ncfg_wifi_scan(taken->where, taken->document,
	    taken->blocked ? &taken->switched_off : NULL, taken->interface, out, err, err_size);
}

static void scan_snapshot_free(void *context)
{
	scan_snapshot_t *taken = context;

	if (!taken) {
		return;
	}
	ncfg_document_free(taken->document);
	if (taken->blocked) {
		free(taken->switched_off.switch_);
	}
	free(taken);
}

static int scan_off_the_loop(ncfg_main_desk_t *desk, const char *interface, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	const ncfg_observed_rfkill_t *borrowed;
	scan_snapshot_t              *taken;
	ncfg_buf_t                    text;
	char                          ignored[NCFG_ERROR_MAX];
	int                           done;

	taken = calloc(1u, sizeof(*taken));
	if (!taken) {
		return ncfg_wifi_scan(&desk->where, desk->state->desired,
		    ncfg_wifi_blocked_switch(desk->state->observed, interface), interface, out, err,
		    err_size);
	}
	/* `where` is the daemon's own paths and outlives every request; everything
	 * else here is copied. */
	taken->where = &desk->where;
	(void)snprintf(taken->interface, sizeof(taken->interface), "%s", interface);
	borrowed = ncfg_wifi_blocked_switch(desk->state->observed, interface);
	if (borrowed) {
		taken->switched_off = *borrowed;
		/* The switch name is the only pointer in it, and it belongs to the
		 * observation this is about to stop holding. */
		taken->switched_off.switch_ = borrowed->switch_ ? strdup(borrowed->switch_) : NULL;
		taken->blocked = 1;
	}
	ncfg_buf_init(&text, 0);
	if (desk->state->desired &&
	    ncfg_document_write(desk->state->desired, &text, ignored, sizeof(ignored))) {
		taken->document = ncfg_document_read(ncfg_buf_text(&text),
		    strlen(ncfg_buf_text(&text)), ignored, sizeof(ignored));
	}
	ncfg_buf_free(&text);
	if ((!desk->state->desired || taken->document) &&
	    ncfg_main_answer_after_the_loop(scan_with_the_snapshot, taken, scan_snapshot_free)) {
		/* The result is the deferred half's. What is returned here is not
		 * read: `wait_for_the_loop` replaces it with the work's. */
		return 1;
	}
	done = ncfg_wifi_scan(&desk->where, taken->document ? taken->document : desk->state->desired,
	    taken->blocked ? &taken->switched_off : NULL, interface, out, err, err_size);
	scan_snapshot_free(taken);
	return done;
}

/* The four that take an interface and read through the supplicant or hostapd.
 * One place that gets the name off the wire, because four call sites each
 * getting it themselves is four chances to forget the NUL. */
static int answer_for_interface(ncfg_main_desk_t *desk, ncfg_proto_request_kind_t kind,
    ncfg_proto_str_t which, ncfg_buf_t *out, char *err, size_t err_size)
{
	char interface[NAME_MAX_BYTES];

	if (!name_of(which, "interface", interface, sizeof(interface), err, err_size)) {
		return 0;
	}
	if (kind == NCFG_PROTO_REQ_WIFI_SCAN) {
		return scan_off_the_loop(desk, interface, out, err, err_size);
	}
	if (kind == NCFG_PROTO_REQ_WIFI_STATUS) {
		return ncfg_wifi_status(&desk->where, desk->state->desired, desk->state->observed,
		    interface, out, err, err_size);
	}
	if (kind == NCFG_PROTO_REQ_WIFI_DISCONNECT) {
		return ncfg_wifi_disconnect(&desk->where, desk->state->desired, interface, out, err,
		    err_size);
	}
	return ncfg_wifi_ap_stations(&desk->where, desk->state->desired, interface, out, err,
	    err_size);
}

/*
 * 0117's path: write a `network` block for a client that may not write the
 * file itself.
 *
 * **The rendering is `ncfg_wifi_configure_network`'s and the writing is
 * `wifi_profile.h`'s**, joined through the seam `daemon.h` declares. Two
 * implementations of "what a `network` block looks like" is the drift this tree
 * keeps finding, so the CLI and this arm reach the same two functions -- the
 * CLI calls the writer directly because it already holds the directories, and
 * this one hands them over as the seam's context.
 *
 * The credential travels as the request's own bytes and is never copied here:
 * `wifi_profile.h`'s rule is that a passphrase exists in exactly one place for
 * exactly as long as the decoded line does, and this arm is inside that line's
 * lifetime.
 */
static int answer_wifi_add(ncfg_main_desk_t *desk, const ncfg_proto_wifi_add_t *wanted,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_wifi_installer_t installer;
	int                   ok;

	if (!desk->config_dir || !desk->factory_dir) {
		ncfg_error_set(err, err_size,
		    "this daemon was not told where configuration is written, so it will not "
		    "write a `network` block: there is no default for it, because a daemon "
		    "pointed at a scratch tree must not write into the machine's own");
		return 0;
	}
	memset(&installer, 0, sizeof(installer));
	installer.config_dir = desk->config_dir;
	installer.factory_dir = desk->factory_dir;
	ok = ncfg_wifi_configure_network(desk->state->desired, wanted,
	    ncfg_wifi_profile_installer, &installer, out, err, err_size);
	ncfg_wifi_installed_free(&installer.installed);
	return ok;
}

/*
 * The networks other programs saved (10.1187), and with `take` those asked for written as
 * `wifi_add` writes one. Which were taken and which were not is said of each.
 */
static int answer_wifi_import(ncfg_main_desk_t *desk, const ncfg_proto_request_t *request,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	const ncfg_proto_strs_t *asked = &request->u.wifi_import.names;
	/* A test's machine, which is not this one. */
	const char        *root = getenv("NCFG_SAVED_WIFI_ROOT");
	ncfg_wifi_import_t import;
	char             **names = NULL;
	size_t             unreadable = 0;
	size_t             at;
	int                ok;

	if (request->u.wifi_import.take && (!desk->config_dir || !desk->factory_dir)) {
		ncfg_error_set(err, err_size, "this daemon was not told where configuration is written, so "
		    "it will not write a `network` block");
		return 0;
	}
	if (!ncfg_wifi_import_read(root ? root : "", desk->state->desired, &import, &unreadable, err,
	        err_size)) {
		return 0;
	}
	if (unreadable) {
		ncfg_log_emitf("wifi", NCFG_LOG_WARNING, "%zu place(s) where other programs save wireless networks could not "
		    "be read, so what is there is not offered", unreadable);
	}
	names = calloc(asked->count + 1u, sizeof(*names));
	ok = names != NULL;
	for (at = 0; ok && at < asked->count; at++) {
		names[at] = strndup(asked->items[at].bytes, asked->items[at].length);
		ok = names[at] != NULL;
	}
	if (!ok) {
		ncfg_error_set(err, err_size, "out of memory taking the networks other programs saved");
	}
	if (ok && request->u.wifi_import.take) {
		ok = ncfg_wifi_import_take(&import, desk->config_dir, desk->factory_dir,
		    (const char *const *)names, asked->count, err, err_size);
	}
	for (at = 0; ok && at < import.count; at++) {
		const ncfg_wifi_found_t *found = &import.items[at];

		if (found->state == NCFG_WIFI_FOUND_TAKEN) {
			ncfg_log_emitf("wifi", NCFG_LOG_INFO, "`%s` is taken over from %s", found->id, found->from);
		} else if (found->state == NCFG_WIFI_FOUND_REFUSED) {
			ncfg_log_emitf("wifi", NCFG_LOG_WARNING, "`%s` could not be taken over from %s: %s", found->id, found->from,
			    found->why ? found->why : "out of memory");
		}
	}
	ok = ok && ncfg_wifi_import_encode(&import, out, err, err_size);
	for (at = 0; names && at < asked->count; at++) {
		free(names[at]);
	}
	free(names);
	ncfg_wifi_import_free(&import);
	return ok;
}

/*
 * The same for `wifi forget`, which needs no seam.
 *
 * `ncfg_wifi_configure_network` exists because *rendering* a block is the
 * daemon's and *writing* one is the host module's; a forget renders nothing,
 * so this calls the writer straight. The drop-in goes before the credential,
 * which is `ncfg_wifi_profile_forget`'s rule: the other order takes a
 * passphrase away from a network that is still configured.
 */
static int answer_wifi_forget(ncfg_main_desk_t *desk, ncfg_proto_str_t id, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	ncfg_wifi_forgotten_t forgotten;
	char                  label[NAME_MAX_BYTES];
	int                   denied = 0;
	int                   ok;

	/* Through `name_of`, which is what every other arm takes a
	 * `ncfg_proto_str_t` through: the protocol carries bytes and a length, and
	 * turning one into a C string is where an embedded NUL or a missing
	 * terminator becomes somebody else's problem. */
	if (!name_of(id, "network", label, sizeof(label), err, err_size)) {
		return 0;
	}
	if (!desk->config_dir || !desk->factory_dir) {
		ncfg_error_set(err, err_size,
		    "this daemon was not told where configuration is written, so it will not "
		    "take a `network` block away either");
		return 0;
	}
	memset(&forgotten, 0, sizeof(forgotten));
	ok = ncfg_wifi_profile_forget(desk->config_dir, desk->factory_dir, desk->state->desired,
	    label, &forgotten, &denied, err, err_size);
	ncfg_wifi_forgotten_free(&forgotten);
	if (!ok) {
		return 0;
	}
	/*
	 * A plain acknowledgement, which is what `ncfg_wifi_configure_network`
	 * answers for an add and what the client expects: `ncfg wifi forget`
	 * renders the credentials it removed only when *it* did the removing, and
	 * prints `daemon: true` otherwise. Sending the detail here would be a
	 * second shape of one reply for the client to handle.
	 */
	(void)denied;
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_wifi_connect(ncfg_main_desk_t *desk, const ncfg_proto_wifi_connect_t *join,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	char interface[NAME_MAX_BYTES];
	char network[NAME_MAX_BYTES];

	if (!name_of(join->interface, "interface", interface, sizeof(interface), err, err_size)) {
		return 0;
	}
	if (!name_of(join->network, "network", network, sizeof(network), err, err_size)) {
		return 0;
	}
	return ncfg_wifi_connect(&desk->where, desk->state->desired, desk->secrets_dir,
	    desk->certs_dir, interface, network, out, err, err_size);
}

/*
 * What netcfgd would do, with what stands in the way.
 *
 * **Built fresh rather than kept**, which is the Rust's arrangement: a plan is
 * a function of the document and the observation, and a stored one is a fourth
 * thing that has to be invalidated whenever either moves.
 *
 * A configuration that did not compile answers with the diagnostics rather
 * than with a plan for the last one that did. `ncfg_daemon_document_encode`
 * says why for `show` and it is the same reason: the asker wants to know what
 * went wrong, and a plan built from a document they can no longer see is worse
 * than a refusal.
 *
 * **The contention warnings are part of the answer and not an extra.** They
 * were only ever rendered by `ncfg plan` locally, so the one client that read
 * `/run` was the one that needed them least and every other client was told
 * nothing -- the report that produced them is a GUI wifi tab with no way to
 * say why scans on a contended radio fail every other attempt. One warning per
 * interface rather than one naming several, because a client filters by the
 * interface it is showing and a warning naming three belongs to none of them.
 *
 * The claims are the document's interfaces that the kernel knows, not the
 * backends netcfgd is running: this asks "who else manages what this
 * configuration claims", which is a wider question than
 * `ncfg_main_world_release_contended`'s "what is netcfgd holding that it
 * should give back", and the two are kept apart for that reason.
 */
static void warn_about_contenders(ncfg_main_desk_t *desk, ncfg_plan_t *plan)
{
	ncfg_interface_claim_t claims[NCFG_MAIN_CLAIMS_MAX];
	ncfg_contenders_t      found;
	ncfg_buf_t             said;
	char                   message[NCFG_ERROR_MAX];
	size_t                 claim_count = 0;
	size_t                 at;
	size_t                 which;

	/* Both roots, because `ncfg_contenders_find` needs both -- it reads the
	 * other daemons' state under `/run` and asks `/proc` whether they are
	 * running at all. A desk given neither says nothing rather than logging a
	 * note per plan. */
	if (!desk->contention.run_root || !desk->contention.proc_root ||
	    !desk->state->desired || !desk->state->observed) {
		return;
	}
	for (at = 0; at < desk->state->desired->interface_count &&
	    claim_count < (size_t)NCFG_MAIN_CLAIMS_MAX; at++) {
		const char                 *name = desk->state->desired->interfaces[at].name;
		const ncfg_observed_link_t *link = name ?
		    ncfg_observed_link(desk->state->observed, name) : NULL;

		/* `ncfg_main_claims_of`'s narrowing rule, for its reason: an index
		 * that does not fit is skipped rather than truncated, because a
		 * truncated one matches a contender against an interface nobody
		 * named. */
		if (!link || link->index < 0 || link->index > (int64_t)UINT32_MAX) {
			continue;
		}
		claims[claim_count].name = name;
		claims[claim_count].index = (uint32_t)link->index;
		claim_count++;
	}
	if (claim_count == 0u) {
		return;
	}
	memset(&found, 0, sizeof(found));
	message[0] = '\0';
	if (!ncfg_contenders_find(&desk->contention, claims, claim_count, &found, message,
	        sizeof(message))) {
		/* An allocation failure and nothing else -- `apply.h` says every
		 * ordinary absence reads as "nothing found". The plan is still the
		 * answer, so this is a note rather than a refusal. */
		ncfg_log_emitf("contention", NCFG_LOG_NOTE,
		    "the plan could not say who else manages these interfaces (%s)", message);
		return;
	}
	for (at = 0; at < found.count; at++) {
		ncfg_buf_init(&said, 0);
		message[0] = '\0';
		if (!ncfg_contender_describe(&found.at[at], &said, message, sizeof(message))) {
			ncfg_buf_free(&said);
			continue;
		}
		for (which = 0; which < found.at[at].interface_count; which++) {
			ncfg_plan_warn(plan, found.at[at].interfaces[which],
			    ncfg_buf_text(&said));
		}
		ncfg_buf_free(&said);
	}
	ncfg_contenders_free(&found);
}

/*
 * Every credential this machine knows about, and who wants it.
 *
 * **The document is passed where there is one and NULL where there is not**,
 * which is `ncfg_secret_list`'s own distinction and the reason this can answer
 * a machine whose configuration has stopped compiling: the store's contents
 * are still worth listing, and what is lost is only the `used_by` half.
 *
 * Nothing here reads a value. The list says whether a file exists and who
 * refers to the name, which is what makes it a thing a client may be told.
 */
static int answer_secret_list(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_secret_entry_t *entries = NULL;
	size_t               count = 0;
	int                  wrote;

	if (!ncfg_secret_list(desk->state->paths.config, desk->state->desired, &entries, &count,
	        err, err_size)) {
		return 0;
	}
	wrote = ncfg_daemon_secrets_encode(entries, count, out, err, err_size);
	ncfg_secret_entries_free(entries, count);
	return wrote;
}

/*
 * What profiles this machine has and which one it is running.
 *
 * **`chosen` comes from the compiled document rather than from the directory**,
 * which is the distinction `cli/profile.c` exists to preserve: listing the
 * local selection would show what is on disk, and the answer a client wants is
 * what netcfgd is actually running -- those differ for as long as it takes
 * somebody to edit a file without reloading.
 */
static int answer_profile_list(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_profile_entry_t *entries = NULL;
	size_t                count = 0;
	int                   wrote;

	if (!ncfg_profile_list(desk->state->paths.config, desk->state->paths.factory, &entries,
	        &count, err, err_size)) {
		return 0;
	}
	wrote = ncfg_daemon_profiles_encode(entries, count,
	    desk->state->desired ? desk->state->desired->globals.profile : NULL, out, err,
	    err_size);
	ncfg_profile_entries_free(entries, count);
	return wrote;
}

/*
 * Every configuration file netcfgd reads, with its text.
 *
 * The listing is `ncfg_config_list_drop_ins`', which enumerates exactly what
 * the loader reads: a client shown a different set would offer an editor for a
 * file that configures nothing, or hide one that does.
 */
static int answer_config_list(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_config_entry_t *entries = NULL;
	size_t               count = 0;
	int                  wrote;

	if (!ncfg_config_list_drop_ins(desk->state->paths.config, &entries, &count, err,
	        err_size)) {
		return 0;
	}
	wrote = ncfg_daemon_configs_encode(entries, count, out, err, err_size);
	ncfg_config_entries_free(entries, count);
	return wrote;
}

static int is_local_root(const ncfg_peer_t *peer, ncfg_arrival_t arrival)
{
	return arrival == NCFG_ARRIVED_LOCAL && ncfg_peer_is_root(peer);
}

static int answer_config_history(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	const ncfg_proto_int_t a_minute = { .value = 60, .present = 1 };
	char                   why[NCFG_ERROR_MAX];

	return ncfg_history_encode(desk->state->paths.run, desk->loop &&
	    window_may_open(desk, a_minute, why, sizeof(why)), out, err, err_size);
}

/* The one kept as NUMBER, or what is there now. */
static int answer_config_snapshot(ncfg_main_desk_t *desk, const ncfg_peer_t *peer,
    ncfg_arrival_t arrival, ncfg_proto_int_t number, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_snapshot_t set = { NULL, 0 };
	ncfg_buf_t      left_out;
	const char     *closed;
	int             ok;

	if (number.present && (number.value < 1 || number.value > (int64_t)UINT32_MAX)) {
		ncfg_error_set(err, err_size, "a kept configuration has a number from 1 up");
		return 0;
	}
	ncfg_buf_init(&left_out, 0);
	ok = number.present
	    ? ncfg_history_read(desk->state->paths.run, (unsigned)number.value, &set, err, err_size)
	    : ncfg_snapshot_take(desk->state->paths.config, desk->state->paths.factory, &set, &left_out,
	          err, err_size);
	closed = ok ? ncfg_snapshot_private(&set) : NULL;
	if (closed && !is_local_root(peer, arrival)) {
		ncfg_error_set(err, err_size, "not permitted: `%s` is part of this configuration, and not "
		    "everybody on the machine may read that file, so only uid 0 there is shown the whole",
		    closed);
		ok = 0;
	}
	ok = ok && ncfg_daemon_snapshot_encode(&set, ncfg_buf_text(&left_out), out, err, err_size);
	ncfg_buf_free(&left_out);
	ncfg_snapshot_free(&set);
	return ok;
}

/* A file that a restore changes, judged as the request that would change it alone. */
static int may_change(const ncfg_peer_t *peer, ncfg_arrival_t arrival,
    const ncfg_snapshot_file_t *old, const ncfg_snapshot_file_t *new, char *err, size_t err_size)
{
	const char                *file = old ? old->file : new->file;
	const ncfg_snapshot_kind_t kind = ncfg_snapshot_kind_of(file);
	ncfg_ast_file_t           *parsed = NULL;

	if (is_local_root(peer, arrival)) {
		return 1;
	}
	if (kind == NCFG_SNAPSHOT_PROBE || kind == NCFG_SNAPSHOT_NAMED) {
		ncfg_error_set(err, err_size, "`%s` would change, which needs uid 0 on this machine, not only "
		    "the `root` tier: %s. Nothing was changed; send it as root", file,
		    kind == NCFG_SNAPSHOT_PROBE ? "a probe is a program netcfgd runs as root, on an interval"
		                                : "a configuration that reads another file is uid 0's to write");
		return 0;
	}
	if (new && !ncfg_authz_check_text(arrival, peer, new->text, new->length, err, err_size)) {
		return 0;
	}
	if (kind == NCFG_SNAPSHOT_DROP_IN) {
		return 1;
	}
	/* No other request writes these two for such a caller, so what uid 0 put in one is not
	 * taken out of it either; and a profile nobody has chosen is compiled by nothing, so
	 * one that does not even parse is not let past. */
	if (old && !ncfg_authz_check_text(arrival, peer, old->text, old->length, err, err_size)) {
		return 0;
	}
	if (new && !ncfg_parse(new->text, new->length, &parsed, NULL, err, err_size)) {
		return 0;
	}
	ncfg_ast_file_free(parsed);
	return 1;
}

/* How many files differ, each allowed; -1 with a sentence for one that is not. */
static int count_changes(const ncfg_peer_t *peer, ncfg_arrival_t arrival, const ncfg_snapshot_t *now,
    const ncfg_snapshot_t *then, char *err, size_t err_size)
{
	int    changes = 0;
	size_t at;

	for (at = 0; at < then->count; at++) {
		const ncfg_snapshot_file_t *new = &then->at[at];
		const ncfg_snapshot_file_t *old = ncfg_snapshot_find(now, new->file);

		if (old && old->length == new->length && memcmp(old->text, new->text, new->length) == 0) {
			continue;
		}
		if (!may_change(peer, arrival, old, new, err, err_size)) {
			return -1;
		}
		changes++;
	}
	for (at = 0; at < now->count; at++) {
		if (!ncfg_snapshot_find(then, now->at[at].file)) {
			if (!may_change(peer, arrival, &now->at[at], NULL, err, err_size)) {
				return -1;
			}
			changes++;
		}
	}
	return changes;
}

static int asked_for(ncfg_main_desk_t *desk, const ncfg_proto_restore_t *ask, ncfg_snapshot_t *out,
    char *err, size_t err_size)
{
	char   why[NCFG_ERROR_MAX];
	size_t at;

	if (ask->number.present) {
		if (ask->number.value < 1 || ask->number.value > (int64_t)UINT32_MAX) {
			ncfg_error_set(err, err_size, "a kept configuration has a number from 1 up");
			return 0;
		}
		return ncfg_history_read(desk->state->paths.run, (unsigned)ask->number.value, out, err,
		    err_size);
	}
	for (at = 0; at < ask->file_count; at++) {
		const ncfg_proto_snapshot_file_t *one = &ask->files[at];
		char                              file[NCFG_SNAPSHOT_NAME_MAX + 1u];

		if (one->file.length >= sizeof(file) || memchr(one->file.bytes, '\0', one->file.length)) {
			ncfg_error_set(err, err_size, "a file in it has a name no configuration has");
			return 0;
		}
		memcpy(file, one->file.bytes, one->file.length);
		file[one->file.length] = '\0';
		if (!ncfg_snapshot_add(out, file, one->text.bytes, one->text.length, 0u, why, sizeof(why))) {
			ncfg_error_set(err, err_size, "nothing was changed: %s", why);
			return 0;
		}
	}
	return 1;
}

/* NOW made into THEN, once all of it is judged. */
static int restore(ncfg_main_desk_t *desk, const ncfg_snapshot_t *now, const ncfg_snapshot_t *then,
    ncfg_arrival_t arrival, char *err, size_t err_size)
{
	ncfg_document_t *document;
	char             why[NCFG_ERROR_MAX];
	int              shut_out;
	int              made = 0;

	document = ncfg_snapshot_try(desk->state->paths.config, desk->state->paths.factory,
	    desk->state->paths.run, then, why, sizeof(why));
	if (!document) {
		ncfg_error_set(err, err_size, "nothing was changed: %s", why);
		return 0;
	}
	/* `wrote_configuration`'s rule, asked before there is anything to take back. */
	shut_out = arrival == NCFG_ARRIVED_REMOTE && ncfg_plan_lets_the_estate_in(desk->state->desired) &&
	    !ncfg_plan_lets_the_estate_in(document);
	ncfg_document_free(document);
	if (shut_out) {
		ncfg_error_set(err, err_size, "not done: that configuration's firewall would shut out the "
		    "host that asks for it, and every other of the estate, with no rule accepting UDP %u",
		    NCFG_FUZZNET_PORT);
		return 0;
	}
	if (!ncfg_guard_keep_whole(desk->state, now, &made, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "nothing was changed: what is there now could not be kept to be "
		    "put back: %s", why);
		return 0;
	}
	if (!ncfg_snapshot_put(desk->state->paths.config, now, then, NULL, err, err_size)) {
		if (made) {
			ncfg_guard_forget_whole(desk->state);
		}
		return 0;
	}
	return 1;
}

/*
 * A whole configuration put back: every file judged before the first is written, and all
 * of them kept, `netcfgd.conf` and the profiles too, so that a window which closes
 * unconfirmed has the files that were there and not only the drop-ins (10.1164).
 */
static int answer_config_restore(ncfg_main_desk_t *desk, const ncfg_proto_restore_t *ask,
    const ncfg_peer_t *peer, ncfg_arrival_t arrival, int *changed, char *err, size_t err_size)
{
	const int       window = ask->confirm.present && ask->confirm.value > 0;
	ncfg_snapshot_t now = { NULL, 0 };
	ncfg_snapshot_t then = { NULL, 0 };
	int             changes = -1;
	int             ok;

	*changed = 0;
	ok = window_may_open(desk, ask->confirm, err, err_size) &&
	    asked_for(desk, ask, &then, err, err_size) &&
	    ncfg_snapshot_take(desk->state->paths.config, desk->state->paths.factory, &now, NULL, err,
	        err_size);
	if (ok) {
		changes = count_changes(peer, arrival, &now, &then, err, err_size);
		ok = changes >= 0;
	}
	if (ok && changes > 0) {
		ok = restore(desk, &now, &then, arrival, err, err_size);
		*changed = ok;
	}
	if (ok) {
		if (ask->number.present) {
			ncfg_log_emitf("config", NCFG_LOG_NOTE, "the configuration kept as number %lld is put "
			    "back: %d files changed, %zu in it", (long long)ask->number.value, changes, then.count);
		} else {
			ncfg_log_emitf("config", NCFG_LOG_NOTE, "a configuration from a backup is put in place: "
			    "%d files changed, %zu in it", changes, then.count);
		}
	}
	if (*changed && window) {
		desk->state->guard_window = ask->confirm.value;
	}
	ncfg_snapshot_free(&now);
	ncfg_snapshot_free(&then);
	return ok;
}

/* Longer than it takes to make a login, open the door and have netcfgd start over
 * to serve the port (10.1061), and then it is taken to have died. */
#define VISITOR_LET_SECONDS 90

/* A name somebody is let in by: what a person types in a login, and nothing that
 * could be another kind of principal or an option. */
static int visitor_name_usable(const char *name)
{
	const char *at;

	for (at = name; *at; at++) {
		if (!isalnum((unsigned char)*at) && !(strchr("._@-", *at) && at != name)) {
			return 0;
		}
	}
	return at != name && at - name <= 64;
}

/*
 * Somebody from outside let in, to view, for an admin who need not be root
 * (10.1077). Begun with a name; asked without one, what came of it.
 *
 * **In a process of its own**: the node answers from this very loop, so a question
 * to it from here would wait for itself, and opening the door may have this
 * program start over for the port. `ncfg visitor hand-over` does what `let` does,
 * and leaves what came of it in a file that is taken once, by whoever asked.
 */
static int answer_visitor_let(ncfg_main_desk_t *desk, const ncfg_peer_t *peer,
    ncfg_proto_str_t which, ncfg_buf_t *out, char *err, size_t err_size)
{
	char                name[NAME_MAX_BYTES];
	char                path[4096];
	char                making[4096];
	char                principal[NAME_MAX_BYTES + 8];
	ncfg_visitor_told_t told;
	struct stat         seen;
	int                 under_way;
	int                 fd;
	int                 wrote;
	char *argv[] = { (char *)(uintptr_t)"ncfg", (char *)(uintptr_t)"visitor",
		(char *)(uintptr_t)"hand-over", principal, path, (char *)(uintptr_t)"--run-dir",
		desk->state->paths.run, (char *)(uintptr_t)"--config-dir", desk->state->paths.config,
		(char *)(uintptr_t)"--factory-dir", desk->state->paths.factory, NULL };

	if (!peer) {
		ncfg_error_set(err, err_size, "nobody is let in for a caller who is not known");
		return 0;
	}
	if (!ncfg_visitor_told_path(desk->state->paths.run, (unsigned long)peer->uid, 0, path,
	        sizeof(path)) ||
	    !ncfg_visitor_told_path(desk->state->paths.run, (unsigned long)peer->uid, 1, making,
	        sizeof(making))) {
		ncfg_error_set(err, err_size, "the run directory's path is too long");
		return 0;
	}
	under_way = stat(making, &seen) == 0 && time(NULL) - seen.st_mtime < VISITOR_LET_SECONDS;
	if (!which.bytes) {
		if (ncfg_visitor_told_take(path, &told)) {
			wrote = ncfg_daemon_visitor_encode(told.why[0] ? "refused" : "let", told.name,
			    told.password, told.code, told.note, told.why, out, err, err_size);
			explicit_bzero(&told, sizeof(told));
			return wrote;
		}
		if (under_way) {
			return ncfg_daemon_visitor_encode("working", NULL, NULL, NULL, NULL, NULL, out, err,
			    err_size);
		}
		ncfg_error_set(err, err_size, "nobody is being let in, or it ended with nothing said: "
		    "`ncfg visitor`, as root, lists who may come");
		return 0;
	}
	if (!name_of(which, "visitor's name", name, sizeof(name), err, err_size)) {
		return 0;
	}
	if (!visitor_name_usable(name)) {
		ncfg_error_set(err, err_size, "a visitor's name is up to 64 letters, digits and . _ @ -, "
		    "with a letter or a digit first");
		return 0;
	}
	if (under_way) {
		ncfg_error_set(err, err_size, "somebody is being let in for you already: a moment");
		return 0;
	}
	(void)unlink(path);
	(void)unlink(making);
	fd = open(making, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0) {
		ncfg_error_set(err, err_size, "could not write %s: %s", making, strerror(errno));
		return 0;
	}
	(void)close(fd);
	(void)snprintf(principal, sizeof(principal), "login:%s", name);
	if (!desk->state->paths.factory) {
		argv[9] = NULL;
	}
	ncfg_log_emitf("visit", NCFG_LOG_NOTE, "user %lu lets `%s` log in from outside, to view",
	    (unsigned long)peer->uid, name);
	if (!start_detached("/proc/self/exe", argv)) {
		(void)unlink(making);
		ncfg_error_set(err, err_size, "could not start what lets a visitor in: %s", strerror(errno));
		return 0;
	}
	return ncfg_daemon_visitor_encode("asked", name, NULL, NULL, NULL, NULL, out, err, err_size);
}

/* The firewall iptables holds, in netcfgd's words (10.1057). Converted at the
 * moment it is asked for, and written nowhere: the client shows it, and what is
 * to be taken over comes back by `config_put`. */
static int answer_firewall_import(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_firewall_import_t import;
	int                    wrote;

	if (!ncfg_firewall_import_machine(desk->state->observed, desk->state->desired, &import, err,
	        err_size)) {
		return 0;
	}
	wrote = ncfg_daemon_firewall_import_encode(&import, out, err, err_size);
	ncfg_firewall_import_free(&import);
	return wrote;
}

/*
 * The certificate a UniFi controller presents at a URL, as this host meets it
 * (10.1123): what `ncfg unifi fingerprint` prints, asked of the daemon so that
 * a window -- on a phone, or showing another host -- learns it from the host
 * that will talk to the controller. A handshake and nothing sent, bounded by
 * NCFG_UNIFI_CONNECT_MS as every connection to a controller is; on the loop,
 * as the observation's own connections are.
 */
static int answer_unifi_fingerprint(ncfg_proto_str_t which, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	char url[300];
	char pin[NCFG_UNIFI_PIN_SIZE];
	char why[NCFG_ERROR_MAX];

	if (!which.bytes || which.length == 0u || which.length >= sizeof(url) ||
	    memchr(which.bytes, '\0', which.length)) {
		ncfg_error_set(err, err_size, "a fingerprint needs a URL, https://HOST[:PORT]");
		return 0;
	}
	memcpy(url, which.bytes, which.length);
	url[which.length] = '\0';
	if (strncmp(url, "https://", 8) != 0 || strchr(url + 8, '/') || !url[8]) {
		ncfg_error_set(err, err_size, "`%s` is not https://HOST[:PORT], which is all a "
		    "controller's `url` may be", url);
		return 0;
	}
	why[0] = '\0';
	if (!ncfg_unifi_fingerprint(url, pin, why, sizeof(why))) {
		ncfg_log_emitf("unifi", NCFG_LOG_NOTE, "a fingerprint of %s was asked for and none was "
		    "read: %s", url, why);
		ncfg_error_set(err, err_size, "%s", why[0] ? why : "the controller presented nothing");
		return 0;
	}
	ncfg_log_emitf("unifi", NCFG_LOG_INFO, "a fingerprint of %s was asked for: it presented %s",
	    url, pin);
	return ncfg_daemon_fingerprint_encode(url, pin, out, err, err_size);
}

/*
 * The latest lines of this daemon's log (10.1167). Reading them writes no line of
 * its own: a window asking every few seconds would fill what it reads.
 */
static int answer_log(ncfg_proto_int_t since, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_log_kept_t *lines = calloc(NCFG_LOG_KEPT_LINES, sizeof(*lines));
	size_t           count;
	int              wrote;

	if (!lines) {
		ncfg_error_set(err, err_size, "out of memory reading the log");
		return 0;
	}
	count = ncfg_log_kept(since.present && since.value > 0 ? (uint64_t)since.value : 0u, lines,
	    NCFG_LOG_KEPT_LINES);
	wrote = ncfg_daemon_log_encode(lines, count, out, err, err_size);
	free(lines);
	return wrote;
}

/*
 * Every hook the document declares, with the script that would run.
 *
 * Read from disk at the moment it is asked for rather than remembered, which
 * `hooks.h` argues: a copy kept here is a second answer to "what runs at
 * `post_up`" and can disagree with the file the runner opens.
 */
static int answer_hook_list(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_hook_script_t *scripts = NULL;
	size_t              count = 0;
	int                 wrote;

	if (!ncfg_hooks_list(desk->state->desired, &scripts, &count, err, err_size)) {
		return 0;
	}
	wrote = ncfg_daemon_hooks_encode(scripts, count, out, err, err_size);
	ncfg_hook_scripts_free(scripts, count);
	return wrote;
}

/*
 * Why something is the way it is.
 *
 * **The positions are read from the run directory rather than kept.** Every
 * compile that succeeds writes them there -- the daemon's reload does, and so
 * does every `ncfg` that compiles -- so what an explanation names is the
 * configuration in force whichever binary compiled it last. A table held here
 * would be a second answer that disagrees with the file the moment somebody
 * runs `ncfg show`.
 *
 * An absent or unreadable file reads as an empty table, which
 * `ncfg_state_read_provenance` guarantees: an explanation that cannot name
 * files is still worth having, and `ncfg_explain` says so as its first fact
 * rather than quietly naming none.
 *
 * A document that does not compile is not a refusal here. `explain.h` argues
 * it: the moment somebody reaches for this is often the moment the
 * configuration has stopped compiling, and the observation half of the answer
 * is worth having on its own.
 */
/*
 * Every probe script, the operator's copy of a name hiding the shipped one.
 *
 * The listing is `ncfg_probe_list`', which reads in the order the probe runner
 * does -- a listing that showed both copies would offer an editor for a script
 * that never executes.
 */
static int answer_probe_list(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_probe_entry_t *entries = NULL;
	size_t              count = 0;
	int                 wrote;

	if (!ncfg_probe_list(desk->state->paths.config, desk->state->paths.factory, &entries,
	        &count, err, err_size)) {
		return 0;
	}
	wrote = ncfg_daemon_probes_encode(entries, count, out, err, err_size);
	ncfg_probe_entries_free(entries, count);
	return wrote;
}

/*
 * Every modem device, what it asks for and what is in force.
 *
 * **Refused where this desk was given no selection**, which is
 * `ncfg_main_desk_t`'s rule and right here rather than merely consistent: what
 * a client wants is where netcfgd has *got to*, and that is the loop's memory
 * rather than anything the document says. Answering from the document alone
 * would describe a machine on its first SIM whatever had happened since.
 */
static int answer_modem_list(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_proto_modem_t *modems = NULL;
	size_t              count = 0;
	int                 wrote;

	if (!desk->sims) {
		ncfg_error_set(err, err_size,
		    "this daemon was not given a SIM selection to report, so it cannot say "
		    "which source each modem is on");
		return 0;
	}
	if (!ncfg_sims_status(desk->sims, desk->state->desired, &modems, &count, err, err_size)) {
		return 0;
	}
	wrote = ncfg_daemon_modems_encode(modems, count, out, err, err_size);
	ncfg_sims_status_free(modems, count);
	return wrote;
}

/*
 * Wi-Fi on or off, because a person said so (project.md 10.1196).
 *
 * The write is the kernel's whole `wlan` switch. Off is not taken from another host where
 * this machine may be reached by Wi-Fi alone: nobody could turn it on again from there.
 */
static int answer_wifi_switch(ncfg_main_desk_t *desk, int on, ncfg_arrival_t arrival, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	const ncfg_observed_t *observed = desk->state->observed;
	const ncfg_primary_t  *primary = observed && observed->connectivity ? observed->connectivity->primary
	                                                                    : NULL;
	size_t                 at;

	if (!desk->rfkill_device) {
		ncfg_error_set(err, err_size, "this daemon was not told where the switch of this machine's radios "
		    "is, so it cannot turn Wi-Fi %s", on ? "on" : "off");
		return 0;
	}
	if (!on && arrival == NCFG_ARRIVED_REMOTE && (!primary || primary->wireless)) {
		ncfg_error_set(err, err_size, "Wi-Fi is this machine's way to everybody else, and turned off from "
		    "elsewhere nobody could turn it on again: do it on the machine itself");
		return 0;
	}
	if (!ncfg_rfkill_switch(desk->rfkill_device, on, err, err_size)) {
		return 0;
	}
	ncfg_log_emitf("wifi", NCFG_LOG_NOTE, "every Wi-Fi radio here was switched %s, as somebody asked",
	    on ? "on" : "off");
	for (at = 0; on && observed && at < observed->link_count; at++) {
		const ncfg_observed_rfkill_t *radio = observed->links[at].rfkill;

		if (radio && radio->hard) {
			ncfg_error_set(err, err_size, "%s is still off: a switch or key on the machine itself turned it "
			    "off, and no program can turn it on", observed->links[at].name);
			return 0;
		}
	}
	return ncfg_daemon_ok_encode(out, err, err_size);
}

static int answer_explain(ncfg_main_desk_t *desk, const ncfg_proto_subject_t *subject,
    ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_provenance_t   provenance;
	ncfg_explanation_t *explanation;
	int                 wrote;

	memset(&provenance, 0, sizeof(provenance));
	(void)ncfg_state_read_provenance(desk->state->paths.run, &provenance, NULL, 0);
	explanation = ncfg_explain(subject, desk->state->desired, desk->state->observed,
	    &provenance, err, err_size);
	ncfg_provenance_free(&provenance);
	if (!explanation) {
		return 0;
	}
	ncfg_explain_traffic(explanation, subject, desk->state->desired, desk->state->paths.run);
	wrote = ncfg_daemon_explanation_encode(explanation, out, err, err_size);
	ncfg_explanation_free(explanation);
	return wrote;
}

static int answer_plan(ncfg_main_desk_t *desk, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_plan_t *plan;
	int          wrote;

	if (!desk->state->desired) {
		ncfg_error_set(err, err_size, "%s",
		    desk->state->diagnostics && desk->state->diagnostics[0] ?
		        desk->state->diagnostics : "no configuration");
		return 0;
	}
	if (!desk->state->observed) {
		ncfg_error_set(err, err_size,
		    "this daemon has not managed to observe the machine, so it cannot say what "
		    "it would do to it");
		return 0;
	}
	plan = ncfg_plan_build(desk->state->desired, desk->state->observed, NULL, err, err_size);
	if (!plan) {
		return 0;
	}
	warn_about_contenders(desk, plan);
	wrote = ncfg_daemon_plan_encode(plan, out, err, err_size);
	ncfg_plan_free(plan);
	return wrote;
}

/* ------------------------------------------------------------------------ *
 * The dispatch
 * ------------------------------------------------------------------------ */

/*
 * One host's part of a change many hosts make at one instant (0349). Whatever the step,
 * the answer is where the change is now, so whoever asks needs one shape.
 */
static int answer_together(ncfg_main_desk_t *desk, const ncfg_proto_together_t *ask, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	ncfg_daemon_state_t *state = desk->state;
	char                 id[NCFG_TOGETHER_ID_MAX];
	char                 step[16];
	int                  ok;

	if (ask->id.length >= sizeof(id) || ask->step.length >= sizeof(step) || !desk->loop) {
		ncfg_error_set(err, err_size, desk->loop ? "that is neither a change's name nor a step of one"
		    : "this daemon was given no way to change the machine");
		return 0;
	}
	(void)snprintf(id, sizeof(id), "%.*s", (int)ask->id.length, ask->id.bytes);
	(void)snprintf(step, sizeof(step), "%.*s", (int)ask->step.length, ask->step.bytes);
	if (strcmp(step, "hold") == 0) {
		char  name[NAME_MAX_BYTES];
		char *text = NULL;

		if (!name_of(ask->name, "drop-in name", name, sizeof(name), err, err_size) ||
		    (ask->text.bytes && !(text = text_of(ask->text, "configuration text",
		         (size_t)NCFG_CONFIG_FILE_MAX, err, err_size)))) {
			return 0;
		}
		ok = ncfg_together_hold(state, id, name, text, err, err_size);
		free(text);
	} else if (strcmp(step, "check") == 0) {
		char at[64];

		ok = ncfg_together_check(state, id, ncfg_main_address_published(at, sizeof(at)) ? at : NULL, err,
		    err_size);
	} else if (strcmp(step, "arm") == 0) {
		ok = ask->wait.present && ask->within.present && ask->within.value > 0 &&
		    ask->within.value <= NCFG_TOGETHER_WAIT_MAX;
		if (!ok) {
			ncfg_error_set(err, err_size, "`arm` wants `wait` in milliseconds and `within` in seconds");
		}
		ok = ok && ncfg_together_arm(state, id, ask->wait.value, (uint32_t)ask->within.value, err,
		    err_size);
		if (ok && desk->loop->world.instant) {
			desk->loop->world.instant(desk->loop->world.context, (uint32_t)ask->wait.value);
		}
	} else if (strcmp(step, "drop") == 0) {
		ok = ncfg_together_drop(state, id, err, err_size);
	} else {
		ok = ncfg_together_look(state, id, err, err_size);
		if (ok && strcmp(step, "state") != 0) {
			const int stand = strcmp(step, "stand") == 0;

			/* Only this change's own window, which another's `revert` is not to end. */
			if (!stand && strcmp(step, "undo") != 0) {
				ncfg_error_set(err, err_size, "`%s` is no step of a change for many hosts", step);
				return 0;
			}
			if (state->together.stage == NCFG_TOGETHER_IN_FORCE) {
				ok = stand ? ncfg_daemon_confirm_request(desk->loop, err, err_size)
				           : ncfg_daemon_revert_request(desk->loop, "another host could not do its part",
				                 err, err_size);
				ok = ok && ncfg_together_look(state, id, err, err_size);
				if (ok && stand && state->together.moves_to[0]) {
					ncfg_main_address_moved(state->together.moves_to);
				}
			} else if (stand && state->together.stage != NCFG_TOGETHER_STANDS) {
				ncfg_error_set(err, err_size, "this change is %s here, so it cannot be told to stand%s%s",
				    ncfg_together_word(state->together.stage), state->together.why[0] ? ": " : "",
				    state->together.why);
				ok = 0;
			}
		}
	}
	return ok && ncfg_daemon_together_encode(&state->together, out, err, err_size);
}

/* Who the change is by, for the history: a user here, or the name another host of the
 * estate says it asks for, which is a claim; the log has that host's key (10.1148). */
static void note_who(ncfg_daemon_state_t *state, const ncfg_peer_t *peer, ncfg_arrival_t arrival)
{
	const char   *name = NULL;
	struct passwd *user;
	char         *at;

	if (arrival == NCFG_ARRIVED_REMOTE) {
		name = ncfg_node_visitor();
		name = name && name[0] ? name : ncfg_node_claimed_user();
		(void)snprintf(state->changed_by, sizeof(state->changed_by), "%.48s@estate",
		    name && name[0] ? name : "unnamed");
	} else if (peer) {
		user = getpwuid(peer->uid);
		if (user) {
			(void)snprintf(state->changed_by, sizeof(state->changed_by), "%.48s", user->pw_name);
		} else {
			(void)snprintf(state->changed_by, sizeof(state->changed_by), "uid-%lu",
			    (unsigned long)peer->uid);
		}
	}
	/* It becomes part of a file's name, and one a peer chose. */
	for (at = state->changed_by; *at; at++) {
		if (!isalnum((unsigned char)*at) && !strchr("_-@", *at)) {
			*at = '_';
		}
	}
}

/*
 * A request that changed the configuration, answered only once the daemon has
 * read it back.
 *
 * **`ok` has to mean "in force", and it did not.** Six kinds write something
 * the compiler reads -- the two `config` verbs, the two `wifi` ones, and the
 * two `profile` ones -- and every one of them left the re-read to the config
 * watcher, which is asynchronous. So the next request saw the document as it
 * was before the write, and `ncfg config put` has been printing "stored `x`
 * and re-read its configuration" about a re-read nothing performed.
 *
 * Measured (project.md 10.478): `ncfg wifi add TestNet --open` followed
 * immediately by `ncfg profile save` handed the save a document with no
 * networks, so the snapshot could not reproduce a directory that had one and
 * the save was refused -- correctly, about an input that was wrong. With a
 * `reload` wedged between the two it saves. A script writing `ncfg wifi add X
 * && ncfg profile save P` was racing the watcher, and the other outcome is a
 * profile quietly missing the network.
 *
 * **It changes when the reload happens, not whether.** The watcher fires on
 * the same write a moment later, so this adds no recompile and no hook
 * re-materialisation that was not already coming -- which is what makes it
 * safe beside 0063, whose hash control was once disarmed by a *spurious*
 * reload (10.470). This one is not spurious: the configuration really did
 * change.
 *
 * Secrets are deliberately not here. A `@secret:` reference is a name in the
 * document and the store holds the value, so writing one changes nothing the
 * compiler reads.
 *
 * A reload that fails is logged rather than turned into a failed write: the
 * file is on disk either way, `reload` keeps the previous desired document
 * when the new one does not compile, and reporting the write as having failed
 * would be the one untrue answer available.
 */
static int wrote_configuration(ncfg_main_desk_t *desk, ncfg_guard_look_t *before,
    const ncfg_peer_t *peer, ncfg_arrival_t arrival, int answered, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	char      why[NCFG_ERROR_MAX];
	const int was_let_in = ncfg_plan_lets_the_estate_in(desk->state->desired);

	if (answered && before && arrival == NCFG_ARRIVED_REMOTE && was_let_in &&
	    ncfg_daemon_state_reload(desk->state, why, sizeof(why)) &&
	    !ncfg_plan_lets_the_estate_in(desk->state->desired)) {
		ncfg_guard_take_back(desk->state, before);
		(void)ncfg_daemon_state_reload(desk->state, why, sizeof(why));
		out->length = 0;
		ncfg_error_set(err, err_size, "not done: this firewall would shut out the host that "
		    "asks for it, and every other of the estate, with no rule accepting UDP %u. Add "
		    "`accept \"estate\" { protocol = \"udp\"; port = %u }` to its `input`",
		    NCFG_FUZZNET_PORT, NCFG_FUZZNET_PORT);
		return 0;
	}
	if (before) {
		ncfg_guard_changed(desk->state, before, arrival == NCFG_ARRIVED_REMOTE);
	} else if (answered) {
		ncfg_guard_restored(desk->state, arrival == NCFG_ARRIVED_REMOTE);
	}
	if (!answered) {
		return answered;
	}
	note_who(desk->state, peer, arrival);
	why[0] = '\0';
	if (!ncfg_daemon_state_reload(desk->state, why, sizeof(why))) {
		ncfg_log_emitf("config", NCFG_LOG_WARNING,
		    "the write succeeded and re-reading the configuration did not: %s", why);
		return answered;
	}
	/*
	 * **And observed again, before the answer goes**, so a caller that wrote
	 * something and asks next sees it (10.768). The inventory, and so every
	 * link the document names and the machine does not have, lives in the
	 * observation, which a reload leaves alone until the next pass. A client
	 * that wrote two `interface` blocks and asked for the inventory at once
	 * found neither -- once in four runs of `live_linkset`, which is how long a
	 * pass took to come round under load. Published as a pass publishes, since
	 * a client reads the status through fuzznet first. A failed observation
	 * keeps the one there was, as it does in a pass.
	 */
	why[0] = '\0';
	if (ncfg_daemon_state_reobserve(desk->state, NULL, why, sizeof(why))) {
		ncfg_daemon_state_publish(desk->state);
	}
	return answered;
}

static uint64_t monotonic_ms(void)
{
	struct timespec now = { 0, 0 };

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

int ncfg_main_answer(void *context, const ncfg_proto_request_t *request,
    const ncfg_peer_t *peer, ncfg_arrival_t arrival, ncfg_buf_t *out, char *err,
    size_t err_size)
{
	ncfg_main_desk_t *desk = context;
	ncfg_guard_look_t before;
	const char       *unported;

	/*
	 * Neither decides what is allowed, and that is a property rather than an
	 * oversight: the request has already been through `ncfg_authz_permitted`,
	 * which is the one place in this library that decides who may do what.
	 * The arrival says only whether a change may have cut its asker off, and the
	 * peer whose a password made here is.
	 */

	if (!desk || !desk->state || !request || !out) {
		ncfg_error_set(err, err_size, "this daemon has nothing to answer a request with");
		return 0;
	}

	ncfg_main_traffic_let_go(monotonic_ms());
	ncfg_main_slow_let_go(monotonic_ms());
	unported = ncfg_main_answer_unported(request->kind);
	if (unported) {
		const char *name = ncfg_proto_request_name((int)request->kind);

		/* The request is named in the refusal, always. A sentence that says
		 * only what is missing reads as a complaint about something else, and
		 * a client showing the operator a bare message has no other way to
		 * say which of its calls this answered. */
		ncfg_error_set(err, err_size, "%s: %s", name ? name : "that request", unported);
		return 0;
	}

	switch (request->kind) {
	case NCFG_PROTO_REQ_RELOAD:
		return answer_reload(desk, out, err, err_size);
	case NCFG_PROTO_REQ_APPLY:
		return answer_apply(desk, &request->u.apply, out, err, err_size);
	case NCFG_PROTO_REQ_CONFIRM:
		return request->u.reached.present && desk->loop
		    ? answer_reached(desk, request->u.reached.value, out, err, err_size)
		    : answer_confirm(desk, out, err, err_size);
	case NCFG_PROTO_REQ_REVERT:
		return answer_revert(desk, out, err, err_size);
	/*
	 * The two that are a model and an envelope. Both refuse rather than
	 * inventing an empty answer, and `daemon.h` argues each: an observation
	 * with no links is not a machine with nothing on it, and the reason a
	 * configuration did not compile is the answer to "show me the
	 * configuration".
	 */
	case NCFG_PROTO_REQ_STATUS:
		return ncfg_daemon_status_encode(desk->state->observed, out, err, err_size);
	case NCFG_PROTO_REQ_SHOW:
		return ncfg_daemon_document_encode(desk->state->desired, desk->state->diagnostics,
		    out, err, err_size);
	case NCFG_PROTO_REQ_PLAN:
		return answer_plan(desk, out, err, err_size);
	case NCFG_PROTO_REQ_SECRET_LIST:
		return answer_secret_list(desk, out, err, err_size);
	case NCFG_PROTO_REQ_PROFILE_LIST:
		return answer_profile_list(desk, out, err, err_size);
	case NCFG_PROTO_REQ_CONFIG_LIST:
		return answer_config_list(desk, out, err, err_size);
	case NCFG_PROTO_REQ_FIREWALL_IMPORT:
		return answer_firewall_import(desk, out, err, err_size);
	case NCFG_PROTO_REQ_VISITOR_LET:
		return answer_visitor_let(desk, peer, request->u.name, out, err, err_size);
	case NCFG_PROTO_REQ_TOGETHER:
		return answer_together(desk, &request->u.together, out, err, err_size);
	case NCFG_PROTO_REQ_UNIFI_FINGERPRINT:
		return answer_unifi_fingerprint(request->u.name, out, err, err_size);
	case NCFG_PROTO_REQ_TRAFFIC:
		return ncfg_main_answer_traffic(desk->state, monotonic_ms(), out, err, err_size);
	case NCFG_PROTO_REQ_WIFI_BUTTON: {
		char interface[NAME_MAX_BYTES];

		return name_of(request->u.wifi_button.interface, "interface", interface, sizeof(interface),
		           err, err_size) &&
		    ncfg_wifi_button(&desk->where, desk->state->desired, interface,
		        request->u.wifi_button.press, out, err, err_size);
	}
	case NCFG_PROTO_REQ_LOG:
		return answer_log(request->u.since, out, err, err_size);
	case NCFG_PROTO_REQ_HOOK_LIST:
		return answer_hook_list(desk, out, err, err_size);
	case NCFG_PROTO_REQ_EXPLAIN:
		return request->u.explain.kind == NCFG_PROTO_SUBJECT_SLOW
		           ? ncfg_main_answer_slow(desk->state, monotonic_ms(), out, err, err_size)
		           : answer_explain(desk, &request->u.explain, out, err, err_size);
	case NCFG_PROTO_REQ_PROBE_LIST:
		return answer_probe_list(desk, out, err, err_size);
	case NCFG_PROTO_REQ_MODEM_LIST:
		return answer_modem_list(desk, out, err, err_size);
	case NCFG_PROTO_REQ_PROBE_PUT:
		return answer_probe_put(desk, &request->u.put, out, err, err_size);
	case NCFG_PROTO_REQ_WIFI_SCAN:
	case NCFG_PROTO_REQ_WIFI_STATUS:
	case NCFG_PROTO_REQ_WIFI_DISCONNECT:
	case NCFG_PROTO_REQ_AP_STATIONS:
		return answer_for_interface(desk, request->kind, request->u.interface, out, err,
		    err_size);
	case NCFG_PROTO_REQ_WIFI_CONNECT:
		return answer_wifi_connect(desk, &request->u.wifi_connect, out, err, err_size);
	case NCFG_PROTO_REQ_WIFI_ADD:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_wifi_add(desk, &request->u.wifi_add, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_WIFI_PASSWORD: {
		char label[NAME_MAX_BYTES];

		if (!name_of(request->u.wifi_password.id, "network", label, sizeof(label), err, err_size)) {
			return 0;
		}
		if (!desk->config_dir) {
			ncfg_error_set(err, err_size, "this daemon was not told where configuration is written, so "
			    "it stores no password either");
			return 0;
		}
		return ncfg_wifi_profile_password(desk->config_dir, desk->state->desired, label,
		        request->u.wifi_password.passphrase.bytes, request->u.wifi_password.passphrase.length,
		        NULL, err, err_size) && ncfg_daemon_ok_encode(out, err, err_size);
	}
	case NCFG_PROTO_REQ_WIFI_SWITCH:
		return answer_wifi_switch(desk, request->u.wifi_on, arrival, out, err, err_size);
	case NCFG_PROTO_REQ_WAKE: {
		char device[NAME_MAX_BYTES];
		char interface[NAME_MAX_BYTES];

		return name_of(request->u.wake.device, "device", device, sizeof(device), err, err_size) &&
		    (!request->u.wake.interface.bytes ||
		        name_of(request->u.wake.interface, "interface", interface, sizeof(interface), err,
		            err_size)) &&
		    ncfg_wake(desk->state->desired, desk->state->observed, device,
		        request->u.wake.interface.bytes ? interface : NULL, out, err, err_size);
	}
	case NCFG_PROTO_REQ_WIFI_IMPORT:
		if (!request->u.wifi_import.take) {
			return answer_wifi_import(desk, request, out, err, err_size);
		}
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_wifi_import(desk, request, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_WIFI_FORGET:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_wifi_forget(desk, request->u.id, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_RADIOS:
		return ncfg_wifi_radios(&desk->where, desk->state->desired, desk->state->observed,
		    out, err, err_size);
	case NCFG_PROTO_REQ_RADIO_SET:
		return answer_radio_set(desk, &request->u.radio_set, out, err, err_size);
	case NCFG_PROTO_REQ_TUNNEL_SET:
		return answer_tunnel_set(desk, &request->u.tunnel_set, out, err, err_size);
	case NCFG_PROTO_REQ_SLOT_SET:
		return answer_slot_set(desk, &request->u.slot_set, out, err, err_size);
	case NCFG_PROTO_REQ_UPLINK_MAKE:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    ncfg_uplink_make(desk->state, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_WIFI_SHARE:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_wifi_share(desk, &request->u.wifi_share, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_CONFIG_PUT:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_config_put(desk, &request->u.put, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_CONFIG_HISTORY:
		return answer_config_history(desk, out, err, err_size);
	case NCFG_PROTO_REQ_CONFIG_SNAPSHOT:
		return answer_config_snapshot(desk, peer, arrival, request->u.snapshot, out, err, err_size);
	case NCFG_PROTO_REQ_CONFIG_RESTORE: {
		int changed;

		return answer_config_restore(desk, &request->u.restore, peer, arrival, &changed, err,
		           err_size) &&
		    ncfg_daemon_ok_encode(out, err, err_size) &&
		    (!changed || wrote_configuration(desk, NULL, peer, arrival, 1, out, err, err_size));
	}
	case NCFG_PROTO_REQ_CONFIG_DELETE:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_config_delete(desk, request->u.name, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_SECRET_PUT:
		return answer_secret_put(desk, &request->u.secret_put, out, err, err_size);
	case NCFG_PROTO_REQ_SECRET_DELETE:
		return answer_secret_delete(desk, request->u.name, out, err, err_size);
	case NCFG_PROTO_REQ_SECRET_GET:
		return answer_secret_get(desk, request->u.name, out, err, err_size);
	case NCFG_PROTO_REQ_PROFILE_SET:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_profile_set(desk, request->u.name, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_PROFILE_SAVE:
		ncfg_guard_look(desk->state, &before);
		return wrote_configuration(desk, &before, peer, arrival,
		    answer_profile_save(desk, &request->u.profile_save, out, err, err_size), out, err, err_size);
	case NCFG_PROTO_REQ_PROFILE_DELETE:
		return answer_profile_delete(desk, request->u.name, out, err, err_size);
	/*
	 * Every kind `ncfg_main_answer_unported` answered with a sentence, listed
	 * so that `-Wswitch` notices a request added to the protocol and reaching
	 * neither the table above nor an arm here. Reaching this is the table and
	 * this switch having come to disagree, which is what the test that walks
	 * both is for.
	 */
	case NCFG_PROTO_REQ_HELLO:
	case NCFG_PROTO_REQ_MONITOR:
	case NCFG_PROTO_REQ_COUNT:
	default:
		ncfg_error_set(err, err_size,
		    "this daemon has no arm for that request, which is a bug rather than a "
		    "refusal");
		return 0;
	}
}

/*
 * What `monitor` does, once the socket has let it through.
 *
 * WHY IT IS HERE RATHER THAN IN `server.c`
 *   The same reason the arms above are: that file owns sockets and threads,
 *   and what a request *means* is this one's. What `monitor` means is one
 *   line -- the connection joins the list an announcement is written to.
 *
 * WHY IT IS SAFE TO TOUCH THAT LIST FROM HERE
 *   Because this does not run on the connection's thread. It is reached
 *   through `ncfg_main_mailbox_stream`, which parks the connection and hands
 *   the descriptor over from inside `ncfg_main_mailbox_settle` -- so every
 *   call on the subscriber list, the pass announcing through it and this one
 *   adding to it, happens on the loop's thread, which is what lets that list
 *   hold no lock.
 */
int ncfg_main_stream(void *context, int fd, char *err, size_t err_size)
{
	ncfg_main_desk_t *desk = context;

	if (!desk || !desk->subscribers) {
		/*
		 * Refused rather than accepted and dropped. A daemon assembled
		 * without a subscriber list would otherwise take the connection,
		 * close nothing, and leave a client watching a socket that will never
		 * carry a line -- which is indistinguishable from a quiet machine.
		 */
		ncfg_error_set(err, err_size,
		    "this daemon has nowhere to put a subscribed connection, so it would "
		    "never be told anything");
		return 0;
	}
	/* The list's own rules from here: it takes the descriptor, puts it in
	 * non-blocking mode so that a client which stopped reading cannot stop
	 * the daemon reconciling, and refuses past its bound with a sentence the
	 * server sends back. */
	return ncfg_main_subscribers_add(desk->subscribers, fd, err, err_size);
}

/*
 * A request from a socket's server, which judged it by the policy it was started
 * with: judged once more by the one in force, so that a right taken away is gone
 * at once (project.md 10.972). Only ever stricter, as the first gate stands.
 */
int ncfg_main_answer_again_permitted(void *context, const ncfg_proto_request_t *request,
    const ncfg_peer_t *peer, ncfg_arrival_t arrival, ncfg_buf_t *out, char *err, size_t err_size)
{
	const ncfg_main_desk_t   *desk = context;
	const ncfg_authz_roots_t  roots = ncfg_authz_roots_default();

	if (desk && desk->state && desk->state->desired && request &&
	    !ncfg_authz_permitted(&roots, &desk->state->desired->globals.control,
	        &desk->state->desired->globals.remote, arrival, peer, request, err, err_size)) {
		return 0;
	}
	/*
	 * **An apply from off this machine carries its window here too**
	 * (project.md 10.1146). fuzznet's `ask` asked it of every operator's apply
	 * (0312) and this socket, the estate's agent's, did not, so the same apply
	 * from the same estate went in with nothing to undo it by the other path.
	 */
	if (request && arrival == NCFG_ARRIVED_REMOTE && request->kind == NCFG_PROTO_REQ_APPLY) {
		/* Refused without a line of its own: `server.c` logs every refusal. */
		if (!ncfg_authz_remote_apply(&request->u.apply, err, err_size)) {
			return 0;
		}
		if (request->u.apply.no_rollback.bytes) {
			ncfg_log_emitf("apply", NCFG_LOG_ERROR, "NO ROLLBACK: the agent on the remote "
			    "socket, as uid %lu, asked for an apply nothing will undo, because: %.*s",
			    peer ? (unsigned long)peer->uid : 0ul, (int)request->u.apply.no_rollback.length,
			    request->u.apply.no_rollback.bytes);
		}
	}
	return ncfg_main_answer(context, request, peer, arrival, out, err, err_size);
}
