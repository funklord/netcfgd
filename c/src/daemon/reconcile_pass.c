/*
 * reconcile_pass.c -- the order the decisions are carried out in.
 *
 * **Nothing in this file decides anything.** Every rule it applies is a call
 * into `reconcile.c`, and everything it reaches the world with is a seam in
 * `ncfg_reconcile_world_t`. What is left is a sequence, and the sequence is
 * the part of the Rust's loop that carries the most reasons per line:
 *
 *   * the `drift` hooks run **before** the reconcile, so a script sees the
 *     machine as it drifted rather than as netcfgd has just put it back --
 *     which is the only ordering that makes the hook worth having under
 *     `reconcile`, where the window between the two is milliseconds;
 *   * the portal checks run **after** the drift hooks and before the
 *     reconcile, for the same reason;
 *   * a contended radio is given back **before** the reconcile and not inside
 *     it, because once netcfgd holds a backend the plan says "nothing to do"
 *     for that interface and a claim appearing afterwards would never be
 *     looked at again;
 *   * the observation is **never** held by `--no-apply-on-start`; only the
 *     acting is, because a daemon planning against what it saw at startup
 *     answers `apply` with work for a machine that has since moved;
 *   * and the documents either side of a reload are compared, because "the
 *     file was written" is not "the configuration changed" and a confirm
 *     window turns on the difference.
 *
 * A comment can claim an order. `reconcile_test.c` reads it back: every seam
 * records the step it was called for, and the assertion is the list.
 *
 * WHAT IS DEFERRED HERE, RATHER THAN QUIETLY MISSING
 *   **Not `plan.last.json` any more**, and not the fold beside it. Both run in
 *   `ncfg_daemon_record_what_ran`, under the apply lock and before the
 *   executor is closed, and both are the same pair on the revert path in
 *   `confirm.c`. The fold was
 *   never waiting on an effect list -- `ncfg_apply_record` takes the plan, the
 *   journal and the scopes a `dns.apply` delivered -- and the journal writer
 *   was waiting on nothing but being written.
 *
 *   The `cycle` option a plan is built with. `ncfg_plan_options_t` has none
 *   yet, so this build's planner emits no link cycle for a modem that has
 *   advanced -- and the note is therefore **not cleared**, because clearing a
 *   note whose cycle never happened is the exact defect `ncfg_sims_cycled`
 *   exists to refuse. The filter below expresses "a plan carrying that cycle"
 *   directly, so it is right now and stays right when the option lands.
 */
#include "ncfg/daemon.h"

#include "daemon_internal.h"
#include "ncfg/log.h"
#include "ncfg/observe.h"
#include "ncfg/portal.h"
#include "ncfg/nft.h"
#include "ncfg/seen.h"
#include "ncfg/state.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* For `ncfg_apply_failure_repeated`, which wants a clock that does not go
 * back; never 0. */
static int64_t monotonic_seconds(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return 1;
	}
	return (int64_t)now.tv_sec + 1;
}

/*
 * How many devices one pass may clear a SIM note for.
 *
 * A machine has one modem, or two. Overflowing this leaves the note in place,
 * which is the safe direction and the same one `NCFG_RESOLV_OURS_MAX` takes:
 * a note that survives costs one more cycle attempt, and a note dropped
 * without its cycle leaves the modem on a source nothing ever selected.
 */
#define CYCLES_MAX 16

/* ------------------------------------------------------------------------ *
 * The seams, with what a missing one costs
 * ------------------------------------------------------------------------ */

static uint64_t now_of(const ncfg_reconcile_world_t *world)
{
	if (world->now) {
		return world->now(world->context);
	}
	return ncfg_confirm_now();
}

void ncfg_daemon_announce(const ncfg_reconcile_world_t *world, const ncfg_proto_event_t *event)
{
	if (world->announce) {
		world->announce(world->context, event);
	}
}

/* One drift as the event it is announced as: interface, summary and action,
 * FNV-1a over the three with a separator, so the same text is the same drift
 * and any change in what is said is a new one (10.785). */
static uint64_t drift_fingerprint(const ncfg_drift_t *drift)
{
	const char *const parts[3] = { drift->interface, drift->summary, drift->action };
	uint64_t          hash = 1469598103934665603ull;
	size_t            part;

	for (part = 0; part < 3u; part++) {
		const unsigned char *at = (const unsigned char *)(parts[part] ? parts[part] : "");

		for (; *at; at++) {
			hash ^= *at;
			hash *= 1099511628211ull;
		}
		hash ^= 0x1fu;
		hash *= 1099511628211ull;
	}
	return hash;
}

/* An `observed` event, which is what a client redraws on. */
static void announce_summary(const ncfg_reconcile_world_t *world, const char *summary)
{
	ncfg_proto_event_t event;

	memset(&event, 0, sizeof(event));
	event.kind = NCFG_PROTO_EVENT_OBSERVED;
	event.summary = ncfg_proto_str(summary);
	ncfg_daemon_announce(world, &event);
}

int ncfg_daemon_open_executor(const ncfg_reconcile_world_t *world, ncfg_executor_t *out,
    char *err, size_t err_size)
{
	memset(out, 0, sizeof(*out));
	if (!world->executor_open) {
		ncfg_error_set(err, err_size,
		    "this loop was given no way to change the machine, so it observes and "
		    "reports and does nothing else");
		return 0;
	}
	return world->executor_open(world->context, out, err, err_size);
}

void ncfg_daemon_close_executor(const ncfg_reconcile_world_t *world, ncfg_executor_t *executor)
{
	if (world->executor_close) {
		world->executor_close(world->context, executor);
	}
}

void ncfg_reconcile_hook_run(void *context, const ncfg_hook_ref_t *hook,
    const ncfg_hook_env_t *env, const char *variable, const char *value)
{
	ncfg_hook_env_t carried;
	char            message[NCFG_ERROR_MAX];

	(void)context;
	/*
	 * **The two lines this comment used to say would go here.** `variable`
	 * and `value` were dropped for several waves, and what was dropped with
	 * them is `NCFG_ACTION`, `NCFG_BSSID` and `NCFG_URL` -- three names
	 * section 5.2 fixes as a contract, so a `roam` hook written against
	 * `$NCFG_BSSID` was told nothing and nothing said so. `ncfg_hook_env_t`
	 * carries a general pair now (doc/journal.md 10.291).
	 *
	 * Copied rather than cast: the env is the caller's and `const`, and this
	 * is the one place the phase's own variable is joined to it.
	 */
	if (env) {
		carried = *env;
	} else {
		memset(&carried, 0, sizeof(carried));
	}
	carried.variable = variable;
	carried.value = value;
	env = &carried;
	message[0] = '\0';
	/* Never a veto at any of the three phases this runs: the drift has
	 * happened, the station has moved, the portal has answered. There is
	 * nothing left to stop. */
	if (ncfg_hook_run(hook, env, message, sizeof(message)) != NCFG_HOOK_OK) {
		ncfg_log_emitf("hook", NCFG_LOG_NOTE, "%s", message);
	}
}

/*
 * The probes started and not yet answered, one a URL (10.983). A URL rather
 * than a device because the helper asks along the machine's own routes, so two
 * radios checking one URL get one answer. Bounded: more URLs than this pending
 * at once are answered `unreachable` and asked again next time.
 */
#define PORTALS_PENDING 8

static ncfg_portal_pending_t portals[PORTALS_PENDING];
static int                   portals_asked[PORTALS_PENDING];

void ncfg_reconcile_portal_end(void)
{
	size_t at;

	for (at = 0; at < PORTALS_PENDING; at++) {
		ncfg_portal_abandon(&portals[at]);
		portals_asked[at] = 0;
	}
}

void ncfg_reconcile_portal_probe(void *context, const char *url, ncfg_portal_result_t *out)
{
	size_t at;
	size_t free_at = PORTALS_PENDING;

	(void)context;
	/* No URL: the pass is over, and a probe no device asked about this pass
	 * is killed and reaped rather than left to whenever one asks again. */
	if (!url) {
		for (at = 0; at < PORTALS_PENDING; at++) {
			if (!portals_asked[at]) {
				ncfg_portal_abandon(&portals[at]);
			}
			portals_asked[at] = 0;
		}
		return;
	}
	for (at = 0; at < PORTALS_PENDING; at++) {
		if (portals[at].child > 0 && strcmp(portals[at].url, url) == 0) {
			portals_asked[at] = 1;
			if (!ncfg_portal_collect(&portals[at], 0, out)) {
				out->verdict = (int)NCFG_PORTAL_VERDICT_PENDING;
			}
			return;
		}
		if (portals[at].child <= 0 && free_at == PORTALS_PENDING) {
			free_at = at;
		}
	}
	if (free_at == PORTALS_PENDING) {
		out->verdict = (int)NCFG_PORTAL_VERDICT_UNREACHABLE;
		(void)snprintf(out->detail, sizeof(out->detail),
		    "too many portal checks at once; %s is asked again later", url);
		return;
	}
	/* This process' own image, run under the helper's name with the URL as
	 * its one argument, which is what `portal.h` says a caller in the daemon
	 * passes. There is no default in the struct and none invented here. The
	 * answer is read on a later tick: the daemon's loop never waits for it. */
	if (ncfg_portal_start(&portals[free_at], NCFG_PORTAL_OWN_IMAGE, url,
	    NCFG_PORTAL_EXPECT_DEFAULT, out)) {
		portals_asked[free_at] = 1;
		out->verdict = (int)NCFG_PORTAL_VERDICT_PENDING;
	}
}

/* Every hook of one phase in one list, run on the interface named. A name
 * rather than a block: a radio's network hooks run on it whether or not it has
 * an `interface` block of its own. */
static void run_listed(const ncfg_reconcile_world_t *world, const char *iface,
    const ncfg_hook_ref_t *hooks, size_t count, ncfg_hook_phase_t phase, const char *reason,
    const char *variable, const char *value)
{
	ncfg_hook_env_t env;
	size_t          at;

	for (at = 0; at < count; at++) {
		if (hooks[at].phase != (int)phase) {
			continue;
		}
		memset(&env, 0, sizeof(env));
		env.iface = iface;
		env.reason = reason;
		world->hook(world->context, &hooks[at], &env, variable, value);
	}
}

/*
 * Run every hook of one phase this interface declares, and then those of the
 * network it is on.
 *
 * **A network's hooks mean "while this machine is on this network"** (the
 * holder, 2026-10-28; project.md 10.34), so a roam, a portal or drift on the
 * interface associated to it is the network's event too. They run on the
 * interface, with its name, because that is where the event happened.
 */
static void run_hooks(const ncfg_reconcile_t *loop, const ncfg_interface_t *interface,
    ncfg_hook_phase_t phase, const char *reason, const char *variable, const char *value)
{
	const ncfg_wifi_network_t *network;

	if (!loop->world.hook) {
		return;
	}
	run_listed(&loop->world, interface->name, interface->hooks, interface->hook_count, phase,
	    reason, variable, value);
	network = ncfg_observed_joined_network(loop->state->observed, loop->state->desired,
	    interface->name);
	if (network) {
		run_listed(&loop->world, interface->name, network->hooks, network->hook_count, phase,
		    reason, variable, value);
	}
}

/* The interface block of this name, or NULL. */
static const ncfg_interface_t *interface_of(const ncfg_document_t *document, const char *name)
{
	size_t at;

	if (!document || !name) {
		return NULL;
	}
	for (at = 0; at < document->interface_count; at++) {
		if (document->interfaces[at].name &&
		    strcmp(document->interfaces[at].name, name) == 0) {
			return &document->interfaces[at];
		}
	}
	return NULL;
}

/* ------------------------------------------------------------------------ *
 * What a phase was told, written back to /run
 * ------------------------------------------------------------------------ */

/* A drift's summary, or a portal's record with the page the helper named, whose
 * whole line is NCFG_ERROR_MAX. */
#define TELLING_MAX (NCFG_ERROR_MAX + 16)

/* One interface and the thing it was last told, on its way to the record. */
typedef struct {
	const char *interface;
	char        value[TELLING_MAX];
} telling_t;

typedef struct {
	telling_t at[NCFG_DRIFT_MAX];
	size_t    count;
	int       phase;
} tellings_t;

static void tell(tellings_t *told, const char *interface, const char *value)
{
	telling_t *one;

	if (told->count >= NCFG_DRIFT_MAX) {
		return;
	}
	one = &told->at[told->count++];
	one->interface = interface;
	(void)snprintf(one->value, sizeof(one->value), "%s", value ? value : "");
}

static int note_them(ncfg_owned_state_t *owned, void *context)
{
	const tellings_t *told = context;
	size_t            at;

	for (at = 0; at < told->count; at++) {
		if (!ncfg_owned_note_hook_state(owned, told->at[at].interface, told->phase,
		    told->at[at].value)) {
			return 0;
		}
	}
	return 1;
}

/*
 * Record what a phase was last told, per interface, and nowhere else.
 *
 * Written to `/run` alone: every observation reads the record back, so an
 * in-memory copy beside it would be a second answer that can disagree (0084).
 * A failure is a note rather than a refusal -- the run directory is derived
 * and disposable, and the cost of losing this is a hook that fires twice.
 */
static void remember(const char *run_dir, tellings_t *told)
{
	char message[NCFG_ERROR_MAX];

	if (told->count == 0u) {
		return;
	}
	message[0] = '\0';
	if (!ncfg_owned_update(run_dir, note_them, told, message, sizeof(message))) {
		ncfg_log_emitf("apply", NCFG_LOG_NOTE,
		    "what the %s hooks were told could not be recorded (%s), so they may "
		    "fire again",
		    ncfg_hook_phase_name(told->phase), message);
	}
}

/* ------------------------------------------------------------------------ *
 * The window, the reload, the probes
 * ------------------------------------------------------------------------ */

/*
 * Resolve a window whose timer fired -- or whose timer never started.
 *
 * **A timer resolves the window it was spawned for, and no other.** The
 * message carries no identity, so a timer outliving its own window used to
 * revert whatever window happened to be open when it fired: measured in the
 * Rust, a window confirmed at three seconds left its six-second timer
 * running, a second change armed a new window at five, and at six the first
 * timer reverted the second window two seconds into its life. Asking the
 * window whether it has really expired costs one clock read and cannot be
 * fooled by an extra timer.
 */
static void resolve_window(ncfg_reconcile_t *loop, ncfg_reconcile_report_t *report)
{
	ncfg_confirm_window_t window;
	ncfg_executor_t       executor;
	ncfg_proto_event_t    event;
	char                  message[NCFG_ERROR_MAX];

	if (!ncfg_confirm_read_window(loop->state->paths.run, &window)) {
		return;
	}
	if (!ncfg_confirm_expired_at(&window, now_of(&loop->world))) {
		return;
	}
	message[0] = '\0';
	if (!ncfg_daemon_open_executor(&loop->world, &executor, message, sizeof(message))) {
		ncfg_log_emitf("confirm", NCFG_LOG_ERROR,
		    "a commit-confirm window closed unconfirmed and cannot be put back: %s",
		    message);
		return;
	}
	if (ncfg_confirm_revert(loop->state, loop->armed, &executor,
	    "the window closed unconfirmed", &event, message, sizeof(message))) {
		ncfg_daemon_announce(&loop->world, &event);
		report->window_resolved = 1;
	} else {
		ncfg_log_emitf("confirm", NCFG_LOG_ERROR, "the window could not be resolved: %s",
		    message);
	}
	ncfg_daemon_close_executor(&loop->world, &executor);
}

/*
 * Publish which SIM source each modem device is on, and clear up after one
 * that has left.
 *
 * **On the reload and at the start, which is where `daemon.h` says this is
 * called and where nothing called it.** The file under `<run>/modem/` is the
 * whole of how a selection reaches the hardware: netcfgd says which source is
 * wanted and a `pre_up` hook drives the mux, because driving a select line is
 * board enablement. So while nothing published it, a modem device that had
 * never advanced had no file at all and the hook had nothing to read -- and a
 * device that left the document kept a stale one, read as current by a hook
 * with no other way of knowing (doc/journal.md 10.238).
 *
 * `ncfg_sims_advance` publishes the one device it moves, and its own comment
 * relies on this to republish from the index afterwards: without it a `/run`
 * that was full for a moment left this module and the file permanently
 * disagreeing.
 *
 * A failure is a note. The in-memory selection is brought into line either
 * way, so the next reload publishes from a selection that is still following
 * the document.
 */
static void publish_sims(ncfg_reconcile_t *loop)
{
	char message[NCFG_ERROR_MAX];

	if (!loop->sims || !loop->state || !loop->state->desired) {
		return;
	}
	message[0] = '\0';
	if (!ncfg_sims_sync(loop->sims, loop->state->desired, loop->state->paths.run, message,
	        sizeof(message))) {
		ncfg_log_emitf("modem", NCFG_LOG_NOTE,
		    "the SIM selection could not be published (%s), so a `pre_up` hook reads "
		    "whatever was there before", message);
	}
}

/*
 * Say in the log that the configuration directory stopped compiling, or
 * started again.
 *
 * **The announcement above reaches whoever is connected at that instant, and
 * that was the whole of the telling.** A reload that cannot compile leaves the
 * previous document standing and the machine exactly as it was -- so from
 * outside it is indistinguishable from a write nobody noticed, which is
 * doc/journal.md 10.338's shape and was measured in `config_arrives.sh`: a
 * deliberately broken drop-in, a machine that correctly did not move, and a
 * journal with nothing in it at all.
 *
 * The same defect as 10.361's drift, one layer up and found the same way: an
 * event to a listener is not a record, and the listener is usually nobody.
 *
 * **Both edges are said**, because an operator who has been told the
 * configuration is broken needs to be told when it is not. Recovery is the
 * cheaper half and the one nothing else would ever mention.
 */
static void say_reload(ncfg_reconcile_t *loop, int compiled)
{
	const char *why = loop->state->diagnostics ? loop->state->diagnostics : "";

	if (compiled) {
		if (loop->said[0] != '\0') {
			loop->said[0] = '\0';
			ncfg_log_emitf("config", NCFG_LOG_NOTE,
			    "the configuration compiles again");
		}
		return;
	}
	/* Said once per distinct failure: the watch fires per write and a broken
	 * file stays broken, so the alternative is this line on every pass. */
	if (strncmp(loop->said, why, sizeof(loop->said) - 1u) == 0) {
		return;
	}
	(void)snprintf(loop->said, sizeof(loop->said), "%s", why);
	ncfg_log_emitf("config", NCFG_LOG_ERROR,
	    "the configuration does not compile, so netcfgd is still running the one it "
	    "had and the machine will not change: %s",
	    why[0] != '\0' ? why : "no diagnostic was recorded");
}

/*
 * Recompile, and say whether the desired document actually moved.
 *
 * Comparing the document either side is what makes the exclusion true rather
 * than intended: an editor writing the same bytes, or a reload that fails to
 * compile, is a write that leaves the desired document exactly as it was --
 * and either of those on a pass that is also correcting drift would otherwise
 * arm a window over the drift correction, which 0157 says never happens.
 */
static int reload(ncfg_reconcile_t *loop)
{
	char               before[NCFG_DAEMON_HASH_MAX];
	char               after[NCFG_DAEMON_HASH_MAX];
	char               message[NCFG_ERROR_MAX];
	ncfg_proto_event_t event;
	int                had_before;
	int                had_after;
	int                compiled;

	message[0] = '\0';
	had_before = loop->state->desired && ncfg_daemon_document_hash(loop->state->desired, before,
	    message, sizeof(message));
	message[0] = '\0';
	compiled = ncfg_daemon_state_reload(loop->state, message, sizeof(message));
	had_after = loop->state->desired &&
	    ncfg_daemon_document_hash(loop->state->desired, after, message, sizeof(message));

	memset(&event, 0, sizeof(event));
	event.kind = NCFG_PROTO_EVENT_RELOADED;
	event.ok = compiled ? 1u : 0u;
	event.diagnostics = ncfg_proto_str(loop->state->diagnostics);
	ncfg_daemon_announce(&loop->world, &event);
	say_reload(loop, compiled);

	/*
	 * After the recompile and whether or not the document moved: a reload that
	 * failed to compile leaves the previous document standing, and publishing
	 * from it again is how a selection that could not be written last time
	 * catches up. A document that did move is the case this exists for -- a
	 * device that gained a modem block, lost one, or had its source list
	 * shortened under an index already past the end.
	 */
	publish_sims(loop);

	if (had_before != had_after) {
		return 1;
	}
	return had_before && strcmp(before, after) != 0 ? 1 : 0;
}

/*
 * Move a modem to its next SIM source when its probe says the link is dead.
 *
 * Only a *decided* failure counts (0119, 0152): switching a SIM on no
 * information is what that rule exists to prevent, so a modem with no `probe`
 * block never falls back. Called only when a verdict moved, so a link that has
 * been down for an hour costs nothing.
 */
static void advance_failed_sims(ncfg_reconcile_t *loop, int probes_changed)
{
	size_t at;
	size_t failing;

	if (!probes_changed || !loop->state->desired || !loop->sims) {
		return;
	}
	failing = ncfg_probes_failing_count(loop->probes);
	for (at = 0; at < failing; at++) {
		const char *interface = ncfg_probes_failing_at(loop->probes, at);
		const char *moved_to = NULL;
		char        message[NCFG_ERROR_MAX];

		message[0] = '\0';
		if (!ncfg_sims_advance(loop->sims, loop->state->desired, interface,
		    loop->state->paths.run, &moved_to, message, sizeof(message))) {
			/* Most failing links are not modems at all, which is what the
			 * Rust folds into `None`. Said at verbose so that the two cases
			 * that are real -- a selection that could not be published, and
			 * no memory -- can be found by somebody looking. */
			ncfg_log_emitf("modem", NCFG_LOG_VERBOSE, "%s: %s", interface, message);
			continue;
		}
		if (moved_to) {
			ncfg_log_emitf("modem", NCFG_LOG_NOTE,
			    "%s: probe says this link is dead; trying SIM `%s`", interface,
			    moved_to);
		}
	}
}

/* ------------------------------------------------------------------------ *
 * The hooks that fire on what an observation found
 * ------------------------------------------------------------------------ */

/*
 * Run the `roam` hooks for stations that have just moved.
 *
 * **No de-duplication, unlike `drift`.** That one fires on a condition which
 * persists; a roam is a thing that happened once, and the watcher already
 * reports only a *change* of access point. Suppressing a second would mean a
 * station that moved back and forth told the script once.
 */
static void roam_hooks(ncfg_reconcile_t *loop, const ncfg_reconcile_roam_t *roams,
    size_t roam_count)
{
	size_t at;

	if (!roams || !loop->state->desired) {
		return;
	}
	for (at = 0; at < roam_count; at++) {
		const ncfg_interface_t *interface =
		    interface_of(loop->state->desired, roams[at].interface);
		char reason[NCFG_DRIFT_SUMMARY_MAX];

		if (!interface) {
			continue;
		}
		(void)snprintf(reason, sizeof(reason), "moved to %s",
		    roams[at].bssid ? roams[at].bssid : "");
		run_hooks(loop, interface, NCFG_HOOK_PHASE_ROAM, reason, "NCFG_BSSID",
		    roams[at].bssid);
	}
}

/*
 * Say what has just moved: in the log, and to the `drift` hooks.
 *
 * **Not through the plan**, which every other phase goes through, and the
 * reason is the phase's whole point: drift under `report` produces no apply at
 * all, so a planned hook action would never be executed and the one policy
 * whose purpose is "tell me, do not touch it" would be the one where nothing
 * told anybody.
 *
 * **This used to say "the hook IS the telling", and that was the gap.** A hook
 * tells whoever wrote one. An operator who has not written one -- which is
 * every operator until they have a reason to -- got nothing at all: the drift
 * went to a `/run` marker and to any client connected at that instant, and the
 * journal stayed empty. 10.338 is fifty-two minutes of exactly that shape, and
 * `drift.sh` had already written down the argument for why `report` must tell
 * somebody without noticing that it only told a script.
 *
 * So the log line goes out first and the hook runs after it, both under the
 * same "is this new" test -- see below for why that matters.
 *
 * Recorded whether or not the script succeeded, and whether or not the
 * interface declared one: a hook that failed and was retried on every
 * observation is the storm this exists to avoid, and recording it for an
 * interface with no hook costs one line in `/run` and keeps "has this drift
 * been seen" independent of whether anybody was listening.
 */
static void announce_drift(const ncfg_drift_t *drift)
{
	/*
	 * **Only what this pass is not going to put back.** A drift that is
	 * about to be reconciled is announced by the reconcile itself, and a
	 * second line per pass saying it is coming would be noise on the path
	 * that works. What has no other voice is the one nobody will act on.
	 */
	if (drift->acting) {
		return;
	}
	ncfg_log_emitf("drift", NCFG_LOG_WARNING,
	    "%s: %s [%s] -- this machine does not match its configuration, and this "
	    "pass will not change it; `ncfg plan` lists what is outstanding",
	    drift->interface ? drift->interface : "?", drift->summary, drift->action);
}

/*
 * **Why `ncfg_reconcile_restrict` stays silent about what it drops, and must.**
 * An action dropped there because its interface is not reconciled is the
 * NORMAL case under `report`, and that function runs every pass -- so naming
 * each drop there would print the same lines for as long as the drift stood.
 * The de-duplication lives here, keyed on the drift text in `/run`, which is
 * why this is the right place for the sentence and that one is not.
 */
static void drift_hooks(ncfg_reconcile_t *loop, const ncfg_drifts_t *drifts)
{
	tellings_t told;
	size_t     at;

	memset(&told, 0, sizeof(told));
	told.phase = (int)NCFG_HOOK_PHASE_DRIFT;
	for (at = 0; at < drifts->count; at++) {
		const ncfg_drift_t     *drift = &drifts->at[at];
		const ncfg_interface_t *interface =
		    interface_of(loop->state->desired, drift->interface);
		const char             *last;

		if (!interface) {
			continue;
		}
		last = ncfg_reconcile_told(loop->state->observed, drift->interface,
		    (int)NCFG_HOOK_PHASE_DRIFT);
		if (!ncfg_reconcile_tells(last, drift->summary)) {
			continue;
		}
		/* Before the hook, so that a hook which hangs or fails still leaves
		 * the fact in the journal -- the failure this closes is the absence
		 * of any record at all. */
		announce_drift(drift);
		run_hooks(loop, interface, NCFG_HOOK_PHASE_DRIFT, drift->summary,
		    "NCFG_ACTION", drift->action);
		tell(&told, drift->interface, drift->summary);
	}
	remember(loop->state->paths.run, &told);
}

/* Whether netcfgd can see an address on this device that could reach
 * anything. A portal hands out a perfectly ordinary lease, so "addressed" is
 * exactly the moment the machine looks configured and may not be. */
static int is_addressed(const ncfg_observed_t *observed, const char *device)
{
	size_t at;

	if (!observed) {
		return 0;
	}
	for (at = 0; at < observed->address_count; at++) {
		if (observed->addresses[at].interface &&
		    strcmp(observed->addresses[at].interface, device) == 0 &&
		    ncfg_portal_is_routable(observed->addresses[at].address)) {
			return 1;
		}
	}
	return 0;
}

/* Say what the check found, in the words the operator needs. */
static void say_about_portal(const char *device, int verdict,
    const ncfg_portal_answer_t *answer, const char *detail)
{
	if (answer->retrying) {
		ncfg_log_emitf("portal", NCFG_LOG_WARNING,
		    "%s could not be checked: %s (attempt %u of %u)", device, detail,
		    answer->attempt, (unsigned)NCFG_PORTAL_RECORD_ATTEMPTS);
		return;
	}
	if (verdict == (int)NCFG_PORTAL_VERDICT_UNREACHABLE) {
		ncfg_log_emitf("portal", NCFG_LOG_WARNING,
		    "%s could not be checked after %u attempts, giving up until it is "
		    "addressed again: %s",
		    device, (unsigned)NCFG_PORTAL_RECORD_ATTEMPTS, detail);
		return;
	}
	if (verdict == (int)NCFG_PORTAL_VERDICT_PORTAL) {
		ncfg_log_emitf("portal", NCFG_LOG_NOTE, "%s looks like a captive portal: %s",
		    device, detail);
	}
	/* `Clear` is said to nobody: a hook that ran on every successful join is a
	 * hook nobody keeps, and a log line on every one is the same thing said to
	 * the journal. */
}

/* What the lease on this interface says of a captive portal's API, or NULL. */
static const char *announced_portal(const ncfg_observed_t *observed, const char *device)
{
	size_t at;

	for (at = 0; observed && at < observed->report_count; at++) {
		if (observed->reports[at].interface && observed->reports[at].portal &&
		    strcmp(observed->reports[at].interface, device) == 0) {
			return observed->reports[at].portal;
		}
	}
	return NULL;
}

/* The record of a portal that stands, with the page to sign in at where one is known. */
static void portal_record(const char *page, char *out, size_t out_size)
{
	/* Whole or not at all, as the page is everywhere. */
	if (!page[0] || (size_t)snprintf(out, out_size, "%s %s", NCFG_PORTAL_RECORD_PORTAL, page) >=
	    out_size) {
		(void)snprintf(out, out_size, "%s", NCFG_PORTAL_RECORD_PORTAL);
	}
}

/* One interface asked about at `url`: once per joining, and while a portal stands. */
static void portal_check(ncfg_reconcile_t *loop, const char *device, const char *url,
    tellings_t *told)
{
	const ncfg_interface_t *interface;
	const char             *was;
	ncfg_portal_step_t      step;
	ncfg_portal_result_t    found;
	ncfg_portal_answer_t    answer;
	/* The prefix plus a whole detail: `NCFG_REASON` reaches a root
	 * shell and `portal.h` has already made it legible, so what must
	 * not happen here is losing the end of it to a shorter buffer. */
	char                    reason[NCFG_ERROR_MAX + 32];
	char                    record[TELLING_MAX];
	unsigned                attempts = 0;

	was = ncfg_reconcile_told(loop->state->observed, device, (int)NCFG_HOOK_PHASE_PORTAL);
	step = ncfg_portal_step(is_addressed(loop->state->observed, device), was, &attempts);
	if (step == NCFG_PORTAL_STEP_NOTHING) {
		return;
	}
	if (step == NCFG_PORTAL_STEP_BARE) {
		tell(told, device, NCFG_PORTAL_RECORD_BARE);
		return;
	}

	memset(&found, 0, sizeof(found));
	/* Always a verdict: everything that can go wrong on netcfgd's side
	 * is `unreachable` with a sentence, because a probe that could not
	 * be run has not found a portal. */
	found.verdict = (int)NCFG_PORTAL_VERDICT_UNREACHABLE;
	loop->world.portal(loop->world.context, url, &found);
	/* Still at it: asked again next tick, and no attempt counted. */
	if (found.verdict == (int)NCFG_PORTAL_VERDICT_PENDING) {
		return;
	}
	portal_record(found.page, record, sizeof(record));
	/* **Behind a portal already** (10.1029): asked again to see whether
	 * a person has signed in. Still a portal, or not answering, is the
	 * same news as last time and said to nobody; clear is the news. */
	if (ncfg_portal_record_stands(was)) {
		if (found.verdict == (int)NCFG_PORTAL_VERDICT_CLEAR) {
			ncfg_log_emitf("portal", NCFG_LOG_NOTE,
			    "%s: the captive portal lets traffic through now", device);
			tell(told, device, NCFG_PORTAL_RECORD_DONE);
		} else {
			tell(told, device, found.verdict == (int)NCFG_PORTAL_VERDICT_PORTAL ? record : was);
		}
		return;
	}
	ncfg_portal_answered(found.verdict, attempts, &answer);
	say_about_portal(device, found.verdict, &answer, found.detail);
	tell(told, device, answer.run_hooks ? record : answer.record);
	if (!answer.run_hooks) {
		return;
	}
	interface = interface_of(loop->state->desired, device);
	if (!interface) {
		return;
	}
	(void)snprintf(reason, sizeof(reason), "a captive portal answered: %s", found.detail);
	run_hooks(loop, interface, NCFG_HOOK_PHASE_PORTAL, reason, "NCFG_URL",
	    found.page[0] ? found.page : url);
}

/*
 * The first thing that keeps this machine from the internet, logged as it
 * changes (10.1152): one line where it breaks or moves on to the next step,
 * one where nothing is seen broken any more, and none for the same news.
 */
static void say_what_is_broken(ncfg_reconcile_t *loop)
{
	const ncfg_observed_t  *observed = loop->state->observed;
	const ncfg_diagnosis_t *found;

	if (!observed || !observed->connectivity || !observed->connectivity->diagnosis) {
		return;
	}
	found = observed->connectivity->diagnosis;
	if (found->step == loop->diagnosed) {
		return;
	}
	loop->diagnosed = found->step;
	ncfg_log_emitf("connectivity", NCFG_LOG_NOTE, "the way to the internet, %s: %s",
	    ncfg_step_name(found->step), found->what);
}

/*
 * What the checks just learned, on this pass's own observation, and the
 * verdict worked out again from it.
 *
 * The record is read back by the next observation, a whole tick of the loop
 * away on a quiet machine: until then a window, a tray and `ncfg status` went on
 * telling somebody who had just signed in to sign in (10.1151).
 */
static void show_portals(ncfg_reconcile_t *loop, const tellings_t *told)
{
	ncfg_observed_t *observed = loop->state->observed;
	char             message[NCFG_ERROR_MAX];
	size_t           at;
	size_t           of;
	int              moved = 0;

	for (at = 0; observed && at < told->count; at++) {
		ncfg_observed_hook_state_t *known = NULL;
		char                       *value;

		for (of = 0; of < observed->hook_state_count && !known; of++) {
			if (observed->hook_state[of].phase == told->phase &&
			    observed->hook_state[of].interface &&
			    strcmp(observed->hook_state[of].interface, told->at[at].interface) == 0) {
				known = &observed->hook_state[of];
			}
		}
		if (known && known->value && strcmp(known->value, told->at[at].value) == 0) {
			continue;
		}
		if (!known) {
			ncfg_observed_hook_state_t *grown = realloc(observed->hook_state,
			    (observed->hook_state_count + 1u) * sizeof(*grown));
			char                       *interface = strdup(told->at[at].interface);

			if (grown) {
				observed->hook_state = grown;
			}
			if (!grown || !interface) {
				free(interface);
				continue;
			}
			known = &grown[observed->hook_state_count];
			memset(known, 0, sizeof(*known));
			known->interface = interface;
			known->phase = told->phase;
		}
		value = strdup(told->at[at].value);
		if (!value) {
			/* A record without a value is not counted in. */
			if (known == &observed->hook_state[observed->hook_state_count]) {
				free(known->interface);
			}
			continue;
		}
		if (known == &observed->hook_state[observed->hook_state_count]) {
			observed->hook_state_count++;
		}
		free(known->value);
		known->value = value;
		moved = 1;
	}
	if (!moved) {
		return;
	}
	message[0] = '\0';
	if (!ncfg_observe_derive(observed, loop->state->desired, message, sizeof(message))) {
		ncfg_log_emitf("portal", NCFG_LOG_NOTE,
		    "what the portal checks found is not in the status until the next observation: "
		    "%s", message);
		return;
	}
	say_what_is_broken(loop);
}

/*
 * Ask, once per joining, whether something is intercepting traffic.
 *
 * **Not a plan action.** A probe is not a change, so an action would run on
 * every apply and no plan would ever converge. It is also not something an
 * observation can answer: netcfgd has to *ask*, which is I/O, and doing it on
 * every netlink event would be a request to somebody else's server every time
 * a cable moved. So it fires on a transition, and only where the operator gave
 * a URL (0061, 0095) or the network says it has a portal and where to ask it
 * (10.1168), which tells nobody but the network anything. A URL of the
 * operator's goes before that one.
 */
static void portal_checks(ncfg_reconcile_t *loop)
{
	const ncfg_document_t *document = loop->state->desired;
	const ncfg_observed_t *observed = loop->state->observed;
	tellings_t             told;
	size_t                 at;
	size_t                 of;

	if (!document || !loop->world.portal) {
		return;
	}
	memset(&told, 0, sizeof(told));
	told.phase = (int)NCFG_HOOK_PHASE_PORTAL;

	for (at = 0; at < document->device_count; at++) {
		const ncfg_device_t *device = &document->devices[at];
		const char          *url = device->wifi ? device->wifi->portal_check : NULL;

		if (!url || !device->name || strcmp(url, NCFG_PORTAL_CHECK_NONE) == 0) {
			continue;
		}
		portal_check(loop, device->name, url, &told);
	}
	for (at = 0; observed && at < observed->link_count; at++) {
		const char *name = observed->links[at].name;
		const char *url = name ? announced_portal(observed, name) : NULL;
		const char *was;
		int         said = 0;

		for (of = 0; name && of < document->device_count && !said; of++) {
			said = document->devices[of].name && strcmp(document->devices[of].name, name) == 0 &&
			    document->devices[of].wifi && document->devices[of].wifi->portal_check;
		}
		if (!name || said) {
			continue;
		}
		if (url) {
			portal_check(loop, name, url, &told);
			continue;
		}
		/* A network that announces none after one that did, the lease gone or
		 * another: what was found on the last one is not said of this one. */
		was = ncfg_reconcile_told(observed, name, (int)NCFG_HOOK_PHASE_PORTAL);
		if (was && strcmp(was, NCFG_PORTAL_RECORD_BARE) != 0) {
			tell(&told, name, NCFG_PORTAL_RECORD_BARE);
		}
	}
	/* The pass is over: what nobody asked about is ended (10.983). */
	loop->world.portal(loop->world.context, NULL, NULL);
	remember(loop->state->paths.run, &told);
	show_portals(loop, &told);
}

/* ------------------------------------------------------------------------ *
 * Putting back what drifted
 * ------------------------------------------------------------------------ */

/*
 * The pending devices whose cycle this plan actually carries.
 *
 * `ncfg_sims_cycled` reads "no records at all" as "no cycle was needed", so
 * asking the plan for the `link.down` is what tells a note that was acted on
 * from one that was not. **The option has landed**, and this is why it is
 * still asked rather than assumed: the planner declines a cycle for a device
 * it will not touch -- an unmanaged one, or a link that is already down -- so
 * a note whose cycle the planner refused must stay, and clearing it on the
 * strength of having asked would leave the modem on a source nothing selected.
 */
size_t ncfg_daemon_cycles_in(const ncfg_plan_t *plan, const ncfg_sims_t *sims,
    const char **out, size_t out_max)
{
	size_t kept = 0;
	size_t at;
	size_t pending = ncfg_sims_pending_count(sims);

	for (at = 0; at < pending; at++) {
		const char *device = ncfg_sims_pending_at(sims, at);
		size_t      action;

		if (!device) {
			continue;
		}
		for (action = 0; action < plan->action_count; action++) {
			const char *interface = ncfg_op_interface(&plan->actions[action].op);

			if (plan->actions[action].op.kind != (int)NCFG_OP_LINK_DOWN ||
			    !interface || strcmp(interface, device) != 0) {
				continue;
			}
			if (kept < out_max) {
				out[kept] = device;
			}
			kept++;
			break;
		}
	}
	return kept < out_max ? kept : out_max;
}

/* What a window over this change would be, and what it would fall back to. */
typedef struct {
	ncfg_arm_t       answer;
	uint32_t         seconds;
	ncfg_document_t *last_good;
	int              reach; /* the host that asked closes it, by being heard */
} arming_t;

/*
 * Decide the window before anything is applied, and arm it afterwards.
 *
 * Asked of the planner rather than re-derived: the rule has three cases --
 * the caller's number, the caller's zero meaning "no window despite the
 * default", and the document's own -- and a second copy of it beside this one
 * is how the two would stop agreeing.
 */
static void decide_arming(ncfg_reconcile_t *loop, int config_is_new, arming_t *out)
{
	ncfg_optint_t window;
	char          message[NCFG_ERROR_MAX];

	memset(out, 0, sizeof(*out));
	window = ncfg_plan_confirm_window(loop->state->desired, NULL);
	/* What whoever made the change asked for, over the document's own. */
	if (loop->state->guard_window > 0) {
		window.has = 1;
		window.value = loop->state->guard_window;
	}
	/* From another host, a change waits to hear from it again whatever the
	 * document says of windows: it may be the one that cut it off (0343). */
	if (loop->state->guard_remote && !(window.has && window.value > 0)) {
		window.has = 1;
		window.value = NCFG_GUARD_SECONDS;
		out->reach = 1;
	}
	if (config_is_new && window.has && window.value > 0) {
		message[0] = '\0';
		out->last_good = ncfg_confirm_may_arm(loop->state, message, sizeof(message));
		if (!out->last_good) {
			/* Said out loud rather than swallowed: nobody asked for this
			 * window, so an operator who set the key and watched the change
			 * apply would otherwise believe they had one. */
			ncfg_log_emitf("confirm", NCFG_LOG_WARNING,
			    "not arming a window for this change: %s", message);
		}
	}
	out->answer = ncfg_reconcile_arms(config_is_new, window, out->last_good);
	if (out->answer == NCFG_ARM_YES) {
		out->seconds = (uint32_t)window.value;
		return;
	}
	if (out->answer == NCFG_ARM_EMPTY_LAST_GOOD) {
		ncfg_log_emitf("confirm", NCFG_LOG_WARNING, "not arming a window for this change: %s",
		    ncfg_reconcile_arm_why(out->answer));
	}
}

/*
 * Open the window, after the apply and even where the apply failed part-way:
 * a half-applied change is exactly what a window is for, and refusing to arm
 * one there would withhold the safety net from the case that needs it most.
 */
void ncfg_daemon_arm_window(ncfg_reconcile_t *loop, const ncfg_plan_t *applied,
    const ncfg_journal_t *journal, uint32_t seconds, const ncfg_document_t *last_good,
    int *armed_out)
{
	ncfg_proto_event_t event;
	char               message[NCFG_ERROR_MAX];

	message[0] = '\0';
	/* What to undo if nobody confirms, set *before* the window is opened, so
	 * there is no instant in which a window is open with nothing recorded
	 * against it. */
	if (loop->armed && loop->state->desired) {
		ncfg_confirm_armed_free(loop->armed);
		if (!ncfg_confirm_armed_from(applied, journal, loop->state->desired, loop->armed,
		    message, sizeof(message))) {
			ncfg_log_emitf("confirm", NCFG_LOG_ERROR,
			    "what this change would undo could not be recorded (%s), so the "
			    "window falls back to re-planning against the last-good "
			    "configuration",
			    message);
		}
	}
	message[0] = '\0';
	if (!ncfg_confirm_arm(loop->state, seconds, last_good, &event, message,
	    sizeof(message))) {
		/* **Refused rather than announced.** The Rust logs this and hands
		 * back the event anyway, so a full or read-only `/run` told every
		 * client the change was covered while nothing on disk would ever
		 * resolve it. */
		ncfg_log_emitf("confirm", NCFG_LOG_ERROR, "the window could not be opened: %s",
		    message);
		if (loop->armed) {
			ncfg_confirm_armed_free(loop->armed);
		}
		return;
	}
	if (loop->world.expiry) {
		loop->world.expiry(loop->world.context, seconds);
	}
	ncfg_daemon_announce(&loop->world, &event);
	if (armed_out) {
		*armed_out = 1;
	}
}

/* The reconcile pass's own call, which arms only where `decide_arming` said
 * yes. Split from the body above so the request path can share it: the two
 * differ in how the window is *decided* and in nothing about how it is
 * opened. */
static void arm_window(ncfg_reconcile_t *loop, const ncfg_plan_t *applied,
    const ncfg_journal_t *journal, arming_t *arming, ncfg_reconcile_report_t *report)
{
	if (arming->answer != NCFG_ARM_YES) {
		return;
	}
	ncfg_daemon_arm_window(loop, applied, journal, arming->seconds, arming->last_good,
	    &report->armed);
	if (report->armed) {
		ncfg_guard_armed(loop->state, arming->reach);
	}
}

/*
 * A change that went in with no window is what the next window falls back to.
 *
 * Only the start recorded one, so a window over a later change put back the
 * configuration the daemon had started with, and every edit made in between
 * went with the one that was refused (0343).
 */
static void change_stands(ncfg_reconcile_t *loop)
{
	char message[NCFG_ERROR_MAX] = "";

	if (!ncfg_confirm_stood(loop->state->paths.run, loop->state->desired, message,
	        sizeof(message))) {
		ncfg_log_emitf("confirm", NCFG_LOG_WARNING, "this configuration could not be recorded "
		    "as the one to fall back to: %s", message);
	}
	ncfg_history_stood(loop->state, loop->state->desired);
	ncfg_guard_stands(loop->state);
}

/* Count the reclaim, and sweep where something will not stop taking
 * `/etc/resolv.conf` back. */
static void guard_resolv(ncfg_reconcile_t *loop, const ncfg_plan_t *applied,
    ncfg_reconcile_report_t *report)
{
	const uint64_t delivered = ncfg_reconcile_delivered(applied);

	if (delivered != 0u && delivered != loop->reclaimed) {
		loop->reclaims = 0;
		loop->reclaimed = delivered;
	}
	if (!ncfg_reconcile_sweeps(&loop->reclaims, ncfg_reconcile_reclaimed(applied))) {
		return;
	}
	report->swept = 1;
	if (!loop->world.resolv) {
		/* The seam has no default and this is not the place to invent one:
		 * whoever sweeps says what they are sweeping. */
		ncfg_log_emitf("dns", NCFG_LOG_WARNING,
		    "/etc/resolv.conf has been taken back %d times running and this daemon "
		    "was given no way to look at what is doing it",
		    NCFG_RESOLV_PATIENCE);
		loop->resolv_fought_at = now_of(&loop->world);
		return;
	}
	report->signalled = ncfg_resolv_sweep(loop->state->paths.run, loop->world.resolv);
	if (loop->resolv_episodes < UINT_MAX) {
		loop->resolv_episodes++;
	}
	if (report->signalled == 0u) {
		loop->resolv_fought_at = now_of(&loop->world);
		/*
		 * Said here rather than inside the sweep, which is this function's
		 * own rule one line up: whoever sweeps says what they are sweeping.
		 * The sweep is a library call with no memory between runs, and the
		 * episode number is the whole content of this line beyond the first
		 * time it is printed.
		 */
		ncfg_log_emitf("resolv", NCFG_LOG_WARNING,
		    "resolv.conf has been taken back %d times and netcfgd found nothing it "
		    "could signal (the %u%s time since this daemon started)",
		    (int)NCFG_RESOLV_PATIENCE, loop->resolv_episodes,
		    loop->resolv_episodes == 1u   ? "st"
		        : loop->resolv_episodes == 2u ? "nd"
		        : loop->resolv_episodes == 3u ? "rd"
		                                      : "th");
	}
}

/*
 * The firewall replacement, carried across where the clock alone moved it.
 *
 * A firewall replace names no interface, so the restriction never keeps one:
 * the firewall changes when somebody applies. **The one change no operator
 * makes is the clock's** (10.663). A schedule is held by the kernel in UTC
 * pieces worked out at the offset in force, so a summer-time change leaves
 * every scheduled rule an hour out until the next apply -- the children's
 * bedtime an hour early or late, on a router nobody is watching. So where the
 * installed firewall differs from the document's only in those pieces, the
 * plan's replacement goes through: the same rules, at the hours they say.
 */
static void schedule_follows_clock(const ncfg_reconcile_t *loop, const ncfg_plan_t *plan,
    ncfg_plan_t *restricted)
{
	const ncfg_document_t *desired = loop->state->desired;
	const ncfg_observed_t *observed = loop->state->observed;
	size_t                 at;

	if (!desired || !desired->firewall || !observed || !observed->firewall) {
		return;
	}
	for (at = 0; at < restricted->action_count; at++) {
		if (restricted->actions[at].op.kind == (int)NCFG_OP_NFTABLES_REPLACE) {
			return;
		}
	}
	for (at = 0; at < plan->action_count; at++) {
		const ncfg_action_t *action = &plan->actions[at];

		if (action->op.kind != (int)NCFG_OP_NFTABLES_REPLACE || action->depends_count != 0u) {
			continue;
		}
		if (!ncfg_nft_firewall_only_schedule_moved(desired->firewall, observed->firewall)) {
			return;
		}
		ncfg_log_emitf("firewall", NCFG_LOG_NOTE,
		    "the clock's offset has moved, so the firewall's schedules are put back at the "
		    "hours they say");
		(void)ncfg_plan_add(restricted, &action->op, &action->reason, NULL, 0u,
		    action->has_inverse ? &action->inverse : NULL);
		return;
	}
}

/*
 * The firewall this one replaced, kept out (10.1057).
 *
 * A boot script that loads the old rules runs after netcfgd does, and a drift
 * pass would only have reported them: both firewalls in force, and every port
 * opened since the import shut until somebody applied. The document names
 * these chains as not to be in force, so nobody's change is being undone.
 */
static void replaced_stay_out(const ncfg_plan_t *plan, ncfg_plan_t *restricted)
{
	size_t at;

	for (at = 0; at < restricted->action_count; at++) {
		if (restricted->actions[at].op.kind == (int)NCFG_OP_FIREWALL_REPLACES) {
			return;
		}
	}
	for (at = 0; at < plan->action_count; at++) {
		const ncfg_action_t *action = &plan->actions[at];

		if (action->op.kind != (int)NCFG_OP_FIREWALL_REPLACES || action->depends_count != 0u ||
		    action->op.u.replaces.count == 0u) {
			continue;
		}
		ncfg_log_emitf("firewall", NCFG_LOG_NOTE,
		    "something has loaded rules this firewall replaces; they are taken out again");
		(void)ncfg_plan_add(restricted, &action->op, &action->reason, NULL, 0u,
		    action->has_inverse ? &action->inverse : NULL);
		return;
	}
}

/*
 * Put back what drifted, on the interfaces whose policy says to.
 *
 * **Not `nothing reconciles` alone.** A host whose only reconcilable state is
 * `resolv.conf` has no interface in that answer -- a `global { dns { .. } }`
 * block with no `interface` block at all is an ordinary configuration -- so
 * the host-wide half is asked separately and an empty restriction is what
 * decides there is nothing to do (0165).
 */
static void reconcile_drift(ncfg_reconcile_t *loop, const ncfg_plan_t *plan, int config_is_new,
    ncfg_reconcile_report_t *report)
{
	ncfg_plan_t    *restricted;
	ncfg_buf_t      dropped;
	ncfg_journal_t  journal;
	ncfg_executor_t executor;
	arming_t        arming;
	const char     *cycled[CYCLES_MAX];
	size_t          cycles;
	char            message[NCFG_ERROR_MAX];
	char            summary[NCFG_DRIFT_SUMMARY_MAX];
	int             moved = 0;

	ncfg_buf_init(&dropped, NCFG_LOG_MAX);
	message[0] = '\0';
	restricted = ncfg_reconcile_restrict(plan, loop->state->desired, loop->sims,
	    ncfg_reconcile_host_wide(loop->state->desired), &dropped, message, sizeof(message));
	if (!restricted) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR, "this pass could not be planned: %s",
		    message);
		ncfg_buf_free(&dropped);
		return;
	}
	schedule_follows_clock(loop, plan, restricted);
	replaced_stay_out(plan, restricted);
	if (restricted->action_count == 0u) {
		/*
		 * **Stands only where the machine already matches it.** Under
		 * `on_drift = "report"` the restricted plan is empty because the
		 * drift was reported rather than applied, and recording the new
		 * document then made a configuration that never touched the machine
		 * the one a window falls back to: `ncfg apply --confirm-within`
		 * after an edit armed against the edit itself, the expiry "reverted"
		 * onto it and put the refused change straight back (10.985).
		 */
		const int asked = config_is_new && loop->state->guard_window > 0;

		if (asked ||
		    (loop->state->together.stage == NCFG_TOGETHER_GOING && plan->action_count == 0u)) {
			/* Whoever asked for a window was told that the files go back unless it is
			 * confirmed, and that holds where they change nothing here: a comment, or
			 * a device no interface uses (10.1164). For a change made together it is
			 * undone with the others, where one of them fails (0349). */
			ncfg_journal_init(&journal);
			decide_arming(loop, 1, &arming);
			arm_window(loop, restricted, &journal, &arming, report);
			ncfg_document_free(arming.last_good);
			ncfg_journal_free(&journal);
			/* Refused, which has been said: not asked for again at every pass. */
			loop->state->guard_window = 0;
		}
		if (config_is_new && !report->armed && plan->action_count == 0u &&
		    loop->state->together.stage != NCFG_TOGETHER_GOING) {
			change_stands(loop);
		}
		ncfg_plan_free(restricted);
		ncfg_buf_free(&dropped);
		return;
	}
	if (!ncfg_buf_failed(&dropped) && ncfg_buf_text(&dropped)[0] != '\0') {
		ncfg_log_emitf("apply", NCFG_LOG_NOTE, "not reconciled in isolation: %s",
		    ncfg_buf_text(&dropped));
	}
	ncfg_buf_free(&dropped);

	/* After the early returns, not before them: computing it earlier
	 * announced a refusal to arm on a pass that then applied nothing at all,
	 * which is a message about a change that never happened. */
	decide_arming(loop, config_is_new, &arming);

	/* The cycles waiting to happen, taken before the plan and cleared only
	 * after it ran: a plan that could not be applied leaves the note in place
	 * so the next pass tries again. */
	cycles = ncfg_sims_pending_count(loop->sims) == 0u
	    ? 0u
	    : ncfg_daemon_cycles_in(restricted, loop->sims, cycled, CYCLES_MAX);

	message[0] = '\0';
	if (!ncfg_daemon_open_executor(&loop->world, &executor, message, sizeof(message))) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR,
		    "cannot start an apply to reconcile drift: %s", message);
		ncfg_document_free(arming.last_good);
		ncfg_plan_free(restricted);
		return;
	}
	ncfg_journal_init(&journal);
	message[0] = '\0';
	/* Best-effort, being the daemon's own convergence (0286, 10.796): what
	 * cannot happen, and what waits on it, is reported and the rest goes on
	 * -- where one failure used to stop every other change on every pass. */
	(void)ncfg_apply_as(restricted, &executor, NCFG_APPLY_BEST_EFFORT, 1, &journal, message,
	    sizeof(message));
	ncfg_daemon_record_what_ran(loop->state, "apply", restricted, &journal);
	ncfg_daemon_close_executor(&loop->world, &executor);

	guard_resolv(loop, restricted, report);
	ncfg_sims_cycled(loop->sims, cycled, cycles, &journal);
	(void)ncfg_daemon_state_reobserve(loop->state, &moved, message, sizeof(message));
	arm_window(loop, restricted, &journal, &arming, report);
	/* And only where all of it went in: what a policy held back -- an
	 * interface that only reports -- is not on the machine (10.986). */
	if (config_is_new && !report->armed && ncfg_journal_succeeded(&journal) &&
	    restricted->action_count == plan->action_count) {
		change_stands(loop);
	}

	/*
	 * **A failed reconcile used to say nothing at all.** The startup apply
	 * prints the action that failed and this path did not, so the only trace
	 * of a broken pass was a count in an event nobody is subscribed to and a
	 * file under `/run` that has to be gone looking for.
	 */
	if (!ncfg_journal_succeeded(&journal)) {
		const ncfg_record_t *failure = ncfg_journal_failure(&journal);
		char                 unmet[256];

		(void)snprintf(unmet, sizeof(unmet), "%zu of its actions could not be carried out%s%s",
		    ncfg_journal_unmet(&journal) + ncfg_journal_skipped(&journal) + (failure ? 1u : 0u),
		    failure && failure->error ? ": " : "", failure && failure->error ? failure->error : "");
		ncfg_together_unmet(loop->state, unmet);
	}
	if (ncfg_journal_failure(&journal)) {
		const ncfg_record_t *failure = ncfg_journal_failure(&journal);
		char                 said[NCFG_ERROR_MAX * 2];

		/* Said again on every retry of the same failure, it is said more
		 * quietly for ten minutes, as the failure's own line is (10.982). */
		(void)snprintf(said, sizeof(said),
		    "reconcile stopped at %s: %s; %zu done, %zu unmet, %zu not attempted",
		    failure->op, failure->error ? failure->error : "no detail",
		    ncfg_journal_done(&journal), ncfg_journal_unmet(&journal),
		    ncfg_journal_skipped(&journal));
		ncfg_log_emit("apply", ncfg_apply_failure_repeated("reconcile", NULL, said,
		    monotonic_seconds()) ? NCFG_LOG_VERBOSE : NCFG_LOG_ERROR, said);
	} else if (ncfg_journal_unmet(&journal) > 0) {
		/*
		 * **A pass that left something red said nothing at all without
		 * this**, which is the same gap the sentence above was written for
		 * one case earlier: `ncfg_journal_failure` answers for the action
		 * that stopped the pass, and an unmet one did not stop it (0293).
		 * One line rather than one per action, since the per-action detail
		 * is already in the journal and in `plan.last.json`.
		 */
		char said[NCFG_ERROR_MAX];

		(void)snprintf(said, sizeof(said),
		    "reconcile left %zu action(s) unmet; %zu done. This part of the "
		    "configuration is not in effect and the rest of the pass applied",
		    ncfg_journal_unmet(&journal), ncfg_journal_done(&journal));
		ncfg_log_emit("apply", ncfg_apply_failure_repeated("reconcile", NULL, said,
		    monotonic_seconds()) ? NCFG_LOG_VERBOSE : NCFG_LOG_WARNING, said);
	}
	report->reconciled = 1;
	report->actions_done = ncfg_journal_done(&journal);
	if (ncfg_journal_unmet(&journal) > 0) {
		(void)snprintf(summary, sizeof(summary), "reconciled %zu actions, %zu unmet",
		    ncfg_journal_done(&journal), ncfg_journal_unmet(&journal));
	} else {
		(void)snprintf(summary, sizeof(summary), "reconciled %zu actions",
		    ncfg_journal_done(&journal));
	}
	announce_summary(&loop->world, summary);

	ncfg_journal_free(&journal);
	ncfg_document_free(arming.last_good);
	ncfg_plan_free(restricted);
}

/* ------------------------------------------------------------------------ *
 * Joining and leaving a network
 * ------------------------------------------------------------------------ *
 *
 * **A network's up and down hooks are its association and disassociation**
 * (the holder, 2026-10-28; project.md 10.34). The observation says which
 * network each radio is on, so a change between the observation this pass
 * replaces and the one it takes is a radio leaving one network and joining
 * another -- seen here, where both are in hand, with nothing to persist. The
 * supplicant's own events carry only its numeric id, and netcfgd writes no
 * `id_str`; the observation is where the name is.
 */

/* Radios a machine has, comfortably; a radio past this is not compared, which
 * costs its network's up and down hooks and nothing else. */
#define ASSOCIATIONS_MAX 16u
#define NO_PREVIOUS      ((size_t)-1)

/* `IFNAMSIZ`, and room for a network id that is an SSID's 64 hex characters
 * with a prefix. A longer id is cut, and the network it names is then not
 * found, so its up and down hooks do not run -- for an id nobody writes. */
typedef struct {
	char link[16];
	char network[160];
} association_t;

/* Each radio and the network it is on, "" for none. NO_PREVIOUS where there
 * is no observation yet. Copied rather than pointed at, since the observation
 * they come from is about to be freed. */
static size_t associations_of(const ncfg_observed_t *observed, association_t *out)
{
	size_t count = 0;
	size_t at;

	if (!observed) {
		return NO_PREVIOUS;
	}
	for (at = 0; at < observed->link_count && count < ASSOCIATIONS_MAX; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];

		if (!link->wireless || !link->name) {
			continue;
		}
		(void)snprintf(out[count].link, sizeof(out[count].link), "%s", link->name);
		(void)snprintf(out[count].network, sizeof(out[count].network), "%s",
		    link->network ? link->network : "");
		count++;
	}
	return count;
}

static const ncfg_wifi_network_t *network_named(const ncfg_document_t *desired, const char *id)
{
	size_t at;

	if (!desired || !id || !id[0]) {
		return NULL;
	}
	for (at = 0; at < desired->network_count; at++) {
		if (desired->networks[at].id && strcmp(desired->networks[at].id, id) == 0) {
			return &desired->networks[at];
		}
	}
	return NULL;
}

/* One network's three hooks of a direction, in order, on one radio. */
static void run_network_phases(const ncfg_reconcile_t *loop, const char *link,
    const ncfg_wifi_network_t *network, const ncfg_hook_phase_t *phases, const char *reason)
{
	size_t at;

	if (!network || !loop->world.hook) {
		return;
	}
	for (at = 0; at < 3u; at++) {
		run_listed(&loop->world, link, network->hooks, network->hook_count, phases[at], reason,
		    "NCFG_NETWORK", network->id);
	}
}

/* Down for the network a radio left, then up for the one it joined. */
static void association_hooks(const ncfg_reconcile_t *loop, const association_t *before,
    size_t before_count)
{
	static const ncfg_hook_phase_t down[3] = { NCFG_HOOK_PHASE_PRE_DOWN,
		NCFG_HOOK_PHASE_DOWN, NCFG_HOOK_PHASE_POST_DOWN };
	static const ncfg_hook_phase_t up[3] = { NCFG_HOOK_PHASE_PRE_UP, NCFG_HOOK_PHASE_UP,
		NCFG_HOOK_PHASE_POST_UP };
	association_t after[ASSOCIATIONS_MAX];
	size_t        after_count = associations_of(loop->state->observed, after);
	size_t        at;
	size_t        other;

	if (after_count == NO_PREVIOUS) {
		return;
	}
	/* Every radio before: left a network it is no longer on, or vanished. */
	for (at = 0; at < before_count; at++) {
		const char *now = "";

		for (other = 0; other < after_count; other++) {
			if (strcmp(after[other].link, before[at].link) == 0) {
				now = after[other].network;
				break;
			}
		}
		if (before[at].network[0] && strcmp(before[at].network, now) != 0) {
			char reason[NCFG_DRIFT_SUMMARY_MAX];

			(void)snprintf(reason, sizeof(reason), "left %s", before[at].network);
			run_network_phases(loop, before[at].link,
			    network_named(loop->state->desired, before[at].network), down, reason);
		}
	}
	/* Every radio after: joined a network it was not on. */
	for (at = 0; at < after_count; at++) {
		const char *was = "";

		for (other = 0; other < before_count; other++) {
			if (strcmp(before[other].link, after[at].link) == 0) {
				was = before[other].network;
				break;
			}
		}
		if (after[at].network[0] && strcmp(after[at].network, was) != 0) {
			char reason[NCFG_DRIFT_SUMMARY_MAX];

			(void)snprintf(reason, sizeof(reason), "joined %s", after[at].network);
			run_network_phases(loop, after[at].link,
			    network_named(loop->state->desired, after[at].network), up, reason);
		}
	}
}

/* ------------------------------------------------------------------------ *
 * Looking at the machine
 * ------------------------------------------------------------------------ */

/* Re-read the kernel, and put on it the two things an observation cannot
 * carry by itself: the probe verdicts, which come from running the operator's
 * programs, and which card each SIM source turned out to hold. */
static void reobserve(ncfg_reconcile_t *loop, ncfg_reconcile_report_t *report)
{
	char          message[NCFG_ERROR_MAX];
	int           moved = 0;
	association_t before[ASSOCIATIONS_MAX];
	size_t        before_count = associations_of(loop->state->observed, before);

	message[0] = '\0';
	if (!ncfg_daemon_state_reobserve(loop->state, &moved, message, sizeof(message))) {
		ncfg_log_emitf("netlink", NCFG_LOG_WARNING,
		    "the machine could not be re-read (%s); the previous observation stands",
		    message);
		return;
	}
	/* Only where there was an observation to compare with: a daemon starting
	 * on a radio already on a network has seen no change, and firing then
	 * would run the hooks on every start -- the roam hook's rule. */
	if (before_count != NO_PREVIOUS) {
		association_hooks(loop, before, before_count);
	}
	message[0] = '\0';
	/* After the kernel and before anything reads it: the planner asks the
	 * observation whether a link is reaching anything, and one without the
	 * verdicts stamped on would answer "nobody asked" for a link a probe has
	 * just declared down. */
	if (!ncfg_probes_apply(loop->probes, loop->state->observed, message, sizeof(message))) {
		ncfg_log_emitf("probe", NCFG_LOG_NOTE, "a probe verdict was not recorded: %s",
		    message);
	}
	/*
	 * **And the answers computed from the verdicts, now that there are
	 * verdicts.** `observe.h` asks for this in as many words -- "the daemon
	 * calls `ncfg_observe_derive` a second time once the probe verdicts are
	 * stamped on, which is why running it twice has to cost nothing" -- and
	 * nothing called it.
	 *
	 * The first derive ran inside the observation, before any probe had been
	 * asked, so every link was `reachable: <absent>` and a linkset chose on
	 * metric alone. The planner did not: it reads the same observation *after*
	 * this point and moved the default route to the member that answers. So
	 * the machine was right and the record of it named the other member, with
	 * no `ineligible` reason on the one that had lost. Everything derived from
	 * a verdict is in this position -- the connectivity rung too, which is why
	 * `derive` is idempotent by design.
	 */
	message[0] = '\0';
	if (loop->state->observed &&
	    !ncfg_observe_derive(loop->state->observed, loop->state->desired, message,
	    sizeof(message))) {
		ncfg_log_emitf("probe", NCFG_LOG_NOTE,
		    "the answers computed from the probe verdicts were not refreshed: %s",
		    message);
	}
	say_what_is_broken(loop);
	message[0] = '\0';
	if (loop->state->observed &&
	    !ncfg_sims_observe(loop->sims, loop->state->desired, loop->state->observed->reports,
	    loop->state->observed->report_count, message, sizeof(message))) {
		ncfg_log_emitf("modem", NCFG_LOG_NOTE, "a reported SIM card was not recorded: %s",
		    message);
	}
	/* Published here rather than in `ncfg_daemon_state_reobserve`, because
	 * this is where this pass's observation is finished. */
	ncfg_daemon_state_publish(loop->state);
	if (moved) {
		report->links_moved = 1;
		/* **A link appearing or going away is an event even when netcfgd does
		 * nothing about it**, which is exactly the unmanaged device: deleting
		 * one produced no drift, no reconcile and no event, and a client with
		 * no other trigger went on serving a device whose link was gone. */
		announce_summary(&loop->world, "the links the kernel reports have changed");
	}
}

/*
 * Everything a pass does when something moved.
 *
 * The order is the subject of this file's header comment, and it is this
 * function.
 */
static void look(ncfg_reconcile_t *loop, int config_is_new, const ncfg_proto_request_t *requests,
    size_t request_count, ncfg_reconcile_report_t *report)
{
	ncfg_drifts_t         *drifts;
	ncfg_plan_t           *plan;
	ncfg_plan_options_t    options;
	ncfg_confirm_window_t  window;
	const char            *wanted[CYCLES_MAX];
	char                   message[NCFG_ERROR_MAX];
	size_t                 pending;
	size_t                 at;

	report->looked = 1;
	reobserve(loop, report);
	/* The stations seen before, read back from fuzznet's records (10.674)
	 * and stamped on before anything plans, so an allow list's prefix
	 * expands against them. Bounded per pass; the last whole reading
	 * stands between. */
	if (loop->seen) {
		size_t       known = 0;
		char *const *stations;

		ncfg_seen_read(loop->seen, now_of(&loop->world));
		stations = ncfg_seen_stations(loop->seen, &known);
		(void)ncfg_daemon_state_heard_seen(loop->state, stations, known);
	}

	if (!loop->state->desired || !loop->state->observed) {
		/* Nothing to compare the machine against. The observation above is
		 * still worth having: it is what the daemon answers `status` from. */
		return;
	}
	/*
	 * **The cycles go into the plan rather than being done to it.** 0152's
	 * option half: a modem the daemon advanced needs its link taken down and
	 * brought back so the `pre_up` hook acts on the new selection, and doing
	 * that by handing an executor a `link.down` of this module's own making
	 * would go round the `managed` choke point 0035 exists to be. So the
	 * planner is told, and it decides -- including declining an unmanaged
	 * device, which is the whole point.
	 */
	/* A zone's clients follow their leases (10.934): live membership, so
	 * kept current here each pass rather than planned. */
	if (loop->state->desired && loop->state->desired->zone_count) {
		char why[NCFG_ERROR_MAX];

		(void)ncfg_firewall_zone_clients_sync(loop->state->desired, loop->state->observed,
		    loop->state->paths.run, why, sizeof(why));
	}
	memset(&options, 0, sizeof(options));
	for (pending = 0; pending < ncfg_sims_pending_count(loop->sims) &&
	    pending < (size_t)CYCLES_MAX; pending++) {
		wanted[pending] = ncfg_sims_pending_at(loop->sims, pending);
	}
	options.cycle = wanted;
	options.cycle_count = pending;
	options.cut_sessions = loop->state->together.stage == NCFG_TOGETHER_GOING ||
	    loop->state->together.stage == NCFG_TOGETHER_IN_FORCE;
	message[0] = '\0';
	plan = ncfg_plan_build(loop->state->desired, loop->state->observed, &options, message,
	    sizeof(message));
	if (!plan) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR, "this machine could not be planned for: %s",
		    message);
		return;
	}
	/*
	 * **One plan where the Rust builds two.** `detect_drift` builds its own
	 * and `reconcile_drift` builds another a few lines later, from the same
	 * document and the same observation -- and nothing between them touches
	 * either, so the second can only ever be the first again. The hooks and
	 * the contention stop below change the *machine*; neither re-observes, so
	 * what a plan is computed from is unchanged.
	 */
	drifts = calloc(1u, sizeof(*drifts));
	if (!drifts) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR, "not enough memory to report drift");
		ncfg_plan_free(plan);
		return;
	}
	ncfg_reconcile_drift(plan, loop->state->desired, drifts);
	report->drift_count = drifts->count;
	{
		uint64_t now[NCFG_DRIFT_MAX];
		size_t   seen;

		for (at = 0; at < drifts->count; at++) {
			ncfg_proto_event_t event;
			int                before = 0;

			now[at] = drift_fingerprint(&drifts->at[at]);
			for (seen = 0; seen < loop->drift_announced_count && !before; seen++) {
				before = loop->drift_announced[seen] == now[at];
			}
			if (before) {
				continue;
			}
			ncfg_drift_event(&drifts->at[at], &event);
			ncfg_daemon_announce(&loop->world, &event);
		}
		memcpy(loop->drift_announced, now, drifts->count * sizeof(now[0]));
		loop->drift_announced_count = drifts->count;
	}
	loop->drift_standing = 0;
	loop->drift_standing_first[0] = '\0';
	for (at = 0; at < drifts->count; at++) {
		if (!drifts->at[at].acting && loop->drift_standing++ == 0u) {
			(void)snprintf(loop->drift_standing_first, sizeof(loop->drift_standing_first),
			    "%s: %s", drifts->at[at].interface ? drifts->at[at].interface : "?",
			    drifts->at[at].summary);
		}
	}
	loop->drift_looked = 1;
	if (drifts->total > drifts->count) {
		ncfg_log_emitf("apply", NCFG_LOG_NOTE,
		    "%zu of %zu drifting things are reported; the rest are the same fight",
		    drifts->count, drifts->total);
	}

	/* What was seen, written down before anything acts on it (10.666). A
	 * daemon with no node and no socket writes nothing and says so once. */
	if (loop->seen && loop->state->observed) {
		(void)ncfg_seen_record(loop->seen, loop->state->observed, now_of(&loop->world));
	}

	/* Before the reconcile, so a script sees the machine as it drifted. */
	drift_hooks(loop, drifts);
	/* After the drift hooks and before the reconcile, for the same reason. */
	portal_checks(loop);
	free(drifts);

	/* Before the reconcile, and not inside it. */
	if (loop->world.release_contended) {
		message[0] = '\0';
		if (!loop->world.release_contended(loop->world.context, loop->state, message,
		    sizeof(message))) {
			ncfg_log_emitf("contention", NCFG_LOG_ERROR,
			    "a contended radio could not be given back: %s", message);
		}
	}

	if (loop->holding) {
		/* Observing is not holding. */
		ncfg_plan_free(plan);
		return;
	}
	if (ncfg_reconcile_defers(ncfg_confirm_read_window(loop->state->paths.run, &window),
	    requests, request_count)) {
		ncfg_plan_free(plan);
		return;
	}
	/* **A change asked for through this daemon is new here although it was read
	 * already**: the request re-reads the configuration before it answers, so
	 * the pass after it found nothing changed, took the change for drift and
	 * gave it no window -- every save from the window, `confirm` set or not
	 * (0343). One put off by an open window is as new once that closes. */
	reconcile_drift(loop, plan, config_is_new || loop->state->guard_pending, report);
	ncfg_plan_free(plan);
}

/* ------------------------------------------------------------------------ *
 * Starting, and one pass
 * ------------------------------------------------------------------------ */

int ncfg_reconcile_establish_last_good(const ncfg_daemon_state_t *state, char *err,
    size_t err_size)
{
	ncfg_document_t *found;
	ncfg_document_t *empty;
	char             message[NCFG_ERROR_MAX];
	int              wrote;

	if (!state) {
		ncfg_error_set(err, err_size, "there is no state to record a last-good for");
		return 0;
	}
	message[0] = '\0';
	found = ncfg_confirm_read_last_good(state->paths.run, message, sizeof(message));
	if (found) {
		ncfg_document_free(found);
		return 1;
	}
	empty = ncfg_document_new(err, err_size);
	if (!empty) {
		return 0;
	}
	wrote = ncfg_confirm_write_last_good(state->paths.run, empty, err, err_size);
	ncfg_document_free(empty);
	if (wrote) {
		ncfg_log_emitf("confirm", NCFG_LOG_NOTE,
		    "no previous configuration recorded, so a revert would undo everything "
		    "netcfgd does from here. `ncfg apply --confirm-within N` works from the "
		    "first apply.");
	}
	return wrote;
}

int ncfg_reconcile_converge(ncfg_reconcile_t *loop, ncfg_reconcile_report_t *report, char *err,
    size_t err_size)
{
	ncfg_reconcile_report_t ignored;
	ncfg_plan_t            *plan;
	ncfg_journal_t          journal;
	ncfg_executor_t         executor;
	char                    message[NCFG_ERROR_MAX];
	char                    summary[NCFG_DRIFT_SUMMARY_MAX];
	size_t                  at;
	int                     moved = 0;

	if (!loop || !loop->state) {
		ncfg_error_set(err, err_size, "there is no loop to converge");
		return 0;
	}
	if (!report) {
		memset(&ignored, 0, sizeof(ignored));
		report = &ignored;
	}
	if (!loop->state->desired) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR,
		    "there is no compiled configuration, so nothing was applied");
		return 1;
	}
	/*
	 * **Read the machine before planning against it**, which every other pass
	 * does and this one did not. `ncfg_reconcile_start` reaches here before
	 * anything has observed, so `state->observed` was NULL on the startup
	 * apply -- and the planner walked it. A daemon started without
	 * `--no-apply-on-start` crashed on its first converge; with the flag it
	 * never came here, which is why the scripts that pass it were the ones
	 * that worked (doc/journal.md 10.296).
	 *
	 * `reobserve` logs its own failure and leaves the previous observation
	 * standing, so this is the same call the ordinary pass makes and needs no
	 * status of its own.
	 */
	reobserve(loop, report);
	if (!loop->state->observed) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR,
		    "this machine has not been observed, so nothing was applied; the next pass "
		    "reads it again");
		return 1;
	}
	message[0] = '\0';
	if (!ncfg_daemon_open_executor(&loop->world, &executor, message, sizeof(message))) {
		ncfg_log_emitf("apply", NCFG_LOG_ERROR, "cannot start an apply: %s", message);
		return 1;
	}
	message[0] = '\0';
	plan = ncfg_plan_build(loop->state->desired, loop->state->observed, NULL, message,
	    sizeof(message));
	if (!plan) {
		ncfg_daemon_close_executor(&loop->world, &executor);
		ncfg_error_set(err, err_size, "the startup apply could not be planned: %s",
		    message);
		return 0;
	}
	ncfg_journal_init(&journal);
	message[0] = '\0';
	/* Best-effort, for the drift pass's reason above (10.796). */
	(void)ncfg_apply_as(plan, &executor, NCFG_APPLY_BEST_EFFORT, 1, &journal, message,
	    sizeof(message));
	ncfg_daemon_record_what_ran(loop->state, "apply", plan, &journal);
	ncfg_daemon_close_executor(&loop->world, &executor);

	if (ncfg_journal_failure(&journal)) {
		const ncfg_record_t *failure = ncfg_journal_failure(&journal);

		ncfg_log_emitf("apply", NCFG_LOG_ERROR, "%s failed: %s", failure->op,
		    failure->error ? failure->error : "no detail");
	} else if (ncfg_journal_unmet(&journal) > 0) {
		/* The same catching-up as above: an unmet action is a failure the
		 * plan outlived, and `journal_failure` does not answer for it. */
		ncfg_log_emitf("apply", NCFG_LOG_WARNING,
		    "%zu action(s) unmet; the rest of this apply went through",
		    ncfg_journal_unmet(&journal));
	}
	for (at = 0; at < plan->refusal_count; at++) {
		ncfg_log_emitf("apply", NCFG_LOG_WARNING, "refused %s on %s -- %s depends on it",
		    plan->refusals[at].op, plan->refusals[at].interface,
		    plan->refusals[at].guard);
	}
	(void)ncfg_daemon_state_reobserve(loop->state, &moved, message, sizeof(message));

	/*
	 * This configuration is now the one in effect, so it is what a future
	 * window falls back to. Without recording it, the first
	 * `apply --confirm-within` after a boot is refused for having nothing to
	 * revert to -- which is safe, and useless.
	 */
	if (ncfg_journal_succeeded(&journal)) {
		message[0] = '\0';
		if (!ncfg_confirm_stood(loop->state->paths.run, loop->state->desired, message,
		    sizeof(message))) {
			ncfg_log_emitf("confirm", NCFG_LOG_WARNING,
			    "this configuration could not be recorded as the one to fall back "
			    "to: %s",
			    message);
		}
		ncfg_history_stood(loop->state, loop->state->desired);
	} else if (!ncfg_standing_exists(loop->state->paths.run)) {
		/* A machine on which one action always fails never has an apply that
		 * went in whole, and would have nothing for a start whose
		 * configuration does not compile. Most of it is better than none. */
		message[0] = '\0';
		if (!ncfg_standing_write(loop->state->paths.run, loop->state->desired, message,
		        sizeof(message))) {
			ncfg_log_emitf("config", NCFG_LOG_WARNING,
			    "this configuration could not be kept for a start whose own does not "
			    "compile: %s", message);
		}
	}
	report->reconciled = 1;
	report->actions_done = ncfg_journal_done(&journal);
	(void)snprintf(summary, sizeof(summary), "applied %zu actions",
	    ncfg_journal_done(&journal));
	announce_summary(&loop->world, summary);

	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
	return 1;
}

int ncfg_reconcile_start(ncfg_reconcile_t *loop, int apply_on_start, int reverted, char *err,
    size_t err_size)
{
	if (!loop) {
		ncfg_error_set(err, err_size, "there is no loop to start");
		return 0;
	}
	/*
	 * **Before the hold is decided, because publishing is not acting.** The
	 * file says which source netcfgd wants; the `pre_up` hook that acts on it
	 * runs inside an apply, which the hold is what defers. A daemon told not
	 * to apply on start that also declined to say what it wants would leave
	 * `/run` disagreeing with its own document for as long as the hold lasts.
	 */
	publish_sims(loop);
	/* A latch, not a startup skip: once the loop reconciles on its own,
	 * `--no-apply-on-start` has to keep meaning something, or it delays
	 * acting by one tick and no more. */
	loop->holding = apply_on_start ? 0 : 1;
	if (!apply_on_start || reverted) {
		/* A machine that has just been put back is not one to apply over. */
		return 1;
	}
	return ncfg_reconcile_converge(loop, NULL, err, err_size);
}

/*
 * Whether the machine slept since the last pass, and what that needs (10.810).
 *
 * CLOCK_BOOTTIME counts a suspend and CLOCK_MONOTONIC does not, so the gap
 * between them grows by exactly the time asleep -- the confirm window's own
 * measure (10.665). A DHCP client's timers run on the second, so a lease that
 * ran out asleep is held until the client's clock catches up: on a wired link
 * the lid run measured 103 s of an address the server had taken back. Two
 * seconds of growth is a sleep; less is a clock's rounding.
 */
static void after_sleep(ncfg_reconcile_t *loop)
{
	uint64_t asleep = ncfg_confirm_asleep();

	if (loop->has_asleep_seen && asleep >= loop->asleep_seen + 2u) {
		uint64_t slept = asleep - loop->asleep_seen;

		ncfg_log_emitf("power", NCFG_LOG_NOTE,
		    "the machine slept %llus; the DHCP clients are asked to renew, since their "
		    "leases ran on a clock that stood still", (unsigned long long)slept);
		if (loop->world.slept) {
			loop->world.slept(loop->world.context, loop->state, slept);
		}
	}
	loop->asleep_seen = asleep;
	loop->has_asleep_seen = 1;
}

int ncfg_reconcile_pass(ncfg_reconcile_t *loop, const ncfg_reconcile_wake_t *wake,
    const ncfg_reconcile_roam_t *roams, size_t roam_count,
    const ncfg_proto_request_t *requests, size_t request_count,
    ncfg_reconcile_report_t *report, char *err, size_t err_size)
{
	ncfg_reconcile_report_t ignored;
	ncfg_reconcile_wake_t   quiet;
	char                    message[NCFG_ERROR_MAX];
	int                     config_is_new = 0;
	int                     probes_changed = 0;
	int                     together;

	if (!loop || !loop->state) {
		ncfg_error_set(err, err_size, "there is no loop to run a pass of");
		return 0;
	}
	if (!report) {
		memset(&ignored, 0, sizeof(ignored));
		report = &ignored;
	}
	memset(report, 0, sizeof(*report));
	if (!wake) {
		memset(&quiet, 0, sizeof(quiet));
		wake = &quiet;
	}

	if (ncfg_reconcile_should_resolve_window(wake->confirm_expired, wake->ticked)) {
		resolve_window(loop, report);
	}
	/* Before anything re-observes, so a `roam` script sees the machine as the
	 * move left it. Nothing here re-plans: a station moving within its own
	 * network changes no desired state, which is why it is a hook and not
	 * drift. */
	roam_hooks(loop, roams, roam_count);

	together = ncfg_together_due(loop->state);
	if (wake->config_changed || together) {
		report->reloaded = 1;
		config_is_new = reload(loop);
		report->config_is_new = config_is_new;
	}
	after_sleep(loop);

	message[0] = '\0';
	if (loop->probes && !ncfg_probes_run_due(loop->probes, loop->state->desired,
	    loop->state->observed, &probes_changed, message, sizeof(message))) {
		ncfg_log_emitf("probe", NCFG_LOG_ERROR, "the due probes could not be run: %s",
		    message);
	}
	report->probes_changed = probes_changed;
	advance_failed_sims(loop, probes_changed);
	/* On the tick only, and before anything re-observes: moving a peer
	 * changes nothing the planner compares, so it plans nothing either way. */
	if (wake->ticked && loop->wg_endpoints) {
		(void)ncfg_wg_endpoints_refresh(loop->wg_endpoints, loop->state->desired);
	}

	if (together || ncfg_reconcile_looks(wake, probes_changed)) {
		look(loop, config_is_new, requests, request_count, report);
		/* After it, on what it saw: an address the machine was just given is
		 * what a tunnel over IPv6 may have been waiting to send from. */
		if (loop->wg_endpoints) {
			(void)ncfg_tunnel_ends_refresh(loop->wg_endpoints, loop->state->desired,
			    loop->state->observed, loop->state->paths.run);
		}
	}
	ncfg_together_went(loop->state, report->armed);

	if (loop->holding && ncfg_reconcile_releases_hold(requests, request_count)) {
		loop->holding = 0;
		report->released_hold = 1;
	}
	return 1;
}

/*
 * Start the supplicant one radio now wants, before the activation answers.
 *
 * **Written is not running, and that gap was reported as "the buttons don't
 * work properly".** netcfgd applies nothing on a configuration change by
 * itself -- `on_drift` defaults to `report` -- so `ncfg wifi activate` used to
 * leave a correct drop-in that nothing had run, and the operator got "cannot
 * reach the supplicant" from the very next scan. What the synchronous step
 * buys is a truthful answer: told the radio is netcfgd's, a client can scan at
 * once.
 *
 * **Restricted twice, and the second restriction is a failure paid for.** To
 * the interface that was asked about, and to *starting a supplicant*. It was
 * the whole interface plan for a day in the Rust, and addressing is in that
 * plan: activating a radio ran `dhcpcd`, which cannot get a lease on a link
 * that has not associated with anything, so handing netcfgd a radio was
 * refused because DHCP had not finished on it. Filtering on `backend.start`
 * alone is not enough either -- it covers the DHCP client too.
 *
 * The rest is not skipped, only deferred: the reconcile loop applies it on the
 * next pass, where a client that will not settle is a report rather than a
 * refusal.
 *
 * **The dependencies are dropped rather than carried.** An action kept out of
 * a larger plan would name ids that are not in this one, and an apply walking
 * those would skip on an edge to nowhere. What is being asked for here is
 * exactly "start the supplicant now", and a supplicant start's prerequisites
 * are the link's, which the loop reconciles.
 */
/* Which of a full plan's actions on the interface one of the two requests
 * below keeps. */
typedef int (*keep_fn)(const ncfg_action_t *action);

static int keep_supplicant_start(const ncfg_action_t *action)
{
	return action->op.kind == NCFG_OP_BACKEND_START &&
	    action->op.u.backend.kind == NCFG_BACKEND_SUPPLICANT;
}

static int keep_everything(const ncfg_action_t *action)
{
	(void)action;
	return 1;
}

/*
 * The part of the plan on one interface that `keep` keeps, applied now: the
 * shared core of the two requests, each of which says above why it keeps
 * what it does. `what` begins every sentence ("the radio was taken on, and the
 * supplicant was not started"), and `journal_as` is what the record of it says
 * ran.
 */
static int apply_on_interface(ncfg_reconcile_t *loop, const char *interface, keep_fn keep,
    const char *what, const char *journal_as, char *err, size_t err_size)
{
	ncfg_plan_t   *full;
	ncfg_plan_t   *wanted;
	ncfg_journal_t journal;
	ncfg_executor_t executor;
	char           message[NCFG_ERROR_MAX];
	size_t         at;
	int            moved = 0;
	int            code = 1;

	if (!loop || !loop->state || !interface) {
		ncfg_error_set(err, err_size, "%s: there is no loop to apply from", what);
		return 0;
	}
	if (!loop->state->desired || !loop->state->observed) {
		ncfg_error_set(err, err_size, "%s: this daemon has no %s to plan from yet", what,
		    loop->state->desired ? "observation of the machine" : "compiled "
		    "configuration");
		return 0;
	}
	message[0] = '\0';
	full = ncfg_plan_build(loop->state->desired, loop->state->observed, NULL, message,
	    sizeof(message));
	if (!full) {
		ncfg_error_set(err, err_size, "%s: %s", what, message);
		return 0;
	}
	wanted = ncfg_plan_new(err, err_size);
	if (!wanted) {
		ncfg_plan_free(full);
		return 0;
	}
	for (at = 0; at < full->action_count; at++) {
		const ncfg_action_t *action = &full->actions[at];
		const char          *on = ncfg_op_interface(&action->op);

		if (!keep(action) || !on || strcmp(on, interface) != 0) {
			continue;
		}
		(void)ncfg_plan_add(wanted, &action->op, &action->reason, NULL, 0u,
		    action->has_inverse ? &action->inverse : NULL);
	}
	ncfg_plan_free(full);
	if (wanted->action_count == 0u) {
		/* **Nothing to do is success**: the state asked for may already
		 * hold, and a switch must not complain about being already on. */
		ncfg_plan_free(wanted);
		return 1;
	}
	message[0] = '\0';
	if (!ncfg_daemon_open_executor(&loop->world, &executor, message, sizeof(message))) {
		ncfg_error_set(err, err_size, "%s: %s", what, message);
		ncfg_plan_free(wanted);
		return 0;
	}
	ncfg_journal_init(&journal);
	message[0] = '\0';
	(void)ncfg_apply_as(wanted, &executor, NCFG_APPLY_BEST_EFFORT, 1, &journal, message,
	    sizeof(message));
	ncfg_daemon_record_what_ran(loop->state, journal_as, wanted, &journal);
	ncfg_daemon_close_executor(&loop->world, &executor);
	(void)ncfg_daemon_state_reobserve(loop->state, &moved, message, sizeof(message));
	ncfg_daemon_state_publish(loop->state);

	if (ncfg_journal_failure(&journal)) {
		const ncfg_record_t *failure = ncfg_journal_failure(&journal);

		/* The executor's own sentence, because it names the action and the
		 * reason -- including the one an operator most needs for a radio,
		 * which is that another manager is still holding it. */
		ncfg_error_set(err, err_size, "%s: %s: %s", what, failure->op,
		    failure->error ? failure->error : "no reason was recorded");
		code = 0;
	}
	ncfg_journal_free(&journal);
	ncfg_plan_free(wanted);
	return code;
}

int ncfg_daemon_start_supplicant_request(ncfg_reconcile_t *loop, const char *interface,
    char *err, size_t err_size)
{
	return apply_on_interface(loop, interface, keep_supplicant_start,
	    "the radio was taken on, and the supplicant was not started", "activate", err,
	    err_size);
}

/*
 * A tunnel's whole interface, now, after a `switch` moved it (0329).
 *
 * **The whole of it, where a radio gets only its supplicant**, and the
 * difference is what the interface holds. A radio's plan has a DHCP client in
 * it that cannot lease before association, which is the failure that narrowed
 * the request above. A tunnel's has its link, its addresses, the routes over
 * it and, for OpenVPN, the daemon -- and a switch that applied less would
 * report a VPN off while it carried traffic, or on while nothing was routed
 * over it. The dependencies are dropped as they are above, for the same
 * reason; the plan's own order is kept.
 */
int ncfg_daemon_apply_interface_request(ncfg_reconcile_t *loop, const char *interface,
    char *err, size_t err_size)
{
	return apply_on_interface(loop, interface, keep_everything,
	    "the switch was written, and applying it failed", "switch", err, err_size);
}
