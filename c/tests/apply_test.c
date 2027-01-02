/*
 * apply_test.c -- the executor, driven entirely through a recorder.
 *
 * WHAT NONE OF THIS TOUCHES
 *   No netlink socket is opened, no link is created, no address or route is
 *   moved, and `ip`, `nft` and `ethtool` are not run. `ncfg_kernel_new` -- the
 *   only thing in the module that does any of that -- is never called here.
 *   Every check drives a double through `ncfg_executor_t`, which is what the
 *   seam is for: the machine this runs on is somebody's workstation and the
 *   real netcfgd is configuring its network while this test runs.
 *
 *   Four checks at the end do fork a process, and they run a `#!/bin/sh`
 *   script the test wrote into a directory it made. Each is bounded by the
 *   runner's own timeout, and the one that times out on purpose uses a sleep
 *   of five seconds rather than the Rust's three hundred -- so a regression in
 *   the group kill leaves something that dies on its own while still
 *   reproducing the defect.
 *
 * WHY THE ASSERTIONS ARE ON SEQUENCES
 *   Ordering is the property nearly all of this is about, and a set cannot
 *   tell any of the three ordering rules apart from its opposite: "addr.add
 *   and route.add both happened" is equally true of the plan that works and
 *   the plan that gets `ENETUNREACH`. So the recorder keeps what it was asked
 *   for **in order**, and the checks compare a joined string -- which also
 *   prints readably when it is wrong.
 *
 * WHERE THE FIXTURES COME FROM
 *   The ordering checks build a real plan with `ncfg_plan_build` and apply it,
 *   rather than hand-assembling the action list. A hand-built list would prove
 *   that the loop preserves whatever order it was given, which is true and
 *   uninteresting; running the planner's own output proves the pair of them
 *   together produce the order the kernel needs. The revert checks do build by
 *   hand, because their subject is which records are eligible and that is
 *   easiest to state as four records with four different outcomes -- which is
 *   how the Rust states it too.
 */
#include "ncfg/log.h"
#include "ncfg/apply.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/dns.h"
#include "ncfg/document.h"
#include "ncfg/hooks.h"
#include "ncfg/observed.h"
#include "ncfg/plan.h"
#include "ncfg/state.h"
#include "ncfg/value.h"

#include "tempdir.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* The model's own structs hold `char *`, and a test's values are literals.
 * `-Wwrite-strings` makes a literal `const char[]`, so the cast is what lets a
 * fixture be written as data. Nothing here is ever modified or freed. */
#define LIT(text) ((char *)(uintptr_t)(text))

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* ------------------------------------------------------------------------ *
 * The recording double
 *
 * The whole point of the seam. It answers every op, keeps what it was asked
 * for in order, and can be told to fail at a chosen step -- which is how the
 * stop-and-skip behaviour is checked without a kernel that can refuse
 * anything.
 * ------------------------------------------------------------------------ */

#define RECORDER_MAX 64
#define DESCRIPTION_MAX 160

typedef struct {
	char   seen[RECORDER_MAX][DESCRIPTION_MAX];
	size_t count;
	/* The step to fail at, counting from zero, or -1 for never. */
	long   fail_at;
	/* What that failure says. */
	const char *failure;
	/* Set if it was asked for more than `RECORDER_MAX` ops, so a silently
	 * truncated sequence cannot pass for a short one. */
	int    overflowed;
} recorder_t;

/*
 * One op as a line.
 *
 * The name alone is not enough for the checks that matter: five hook.run
 * actions in a teardown are five identical words unless the phase is in the
 * line, and an ordering check on identical words proves nothing.
 */
static void describe(const ncfg_op_t *op, char *out, size_t out_size)
{
	const char *name = ncfg_op_name(op);

	switch ((ncfg_op_kind_t)op->kind) {
	case NCFG_OP_HOOK_RUN:
		(void)snprintf(out, out_size, "hook.run(%s)",
		    ncfg_hook_phase_name((int)op->u.hook.phase));
		return;
	case NCFG_OP_ADDR_ADD:
		(void)snprintf(out, out_size, "addr.add %s %s", op->u.addr_add.iface,
		    op->u.addr_add.addr);
		return;
	case NCFG_OP_ADDR_DEL:
		(void)snprintf(out, out_size, "addr.del %s %s", op->u.addr_del.iface,
		    op->u.addr_del.addr);
		return;
	case NCFG_OP_ROUTE_ADD:
	case NCFG_OP_ROUTE_DEL:
		(void)snprintf(out, out_size, "%s %s %s", name, op->u.route.iface,
		    op->u.route.route && op->u.route.route->destination ?
		    op->u.route.route->destination : "?");
		return;
	case NCFG_OP_LINK_SET_MTU:
		(void)snprintf(out, out_size, "link.set_mtu %s %lld", op->u.set_mtu.name,
		    (long long)op->u.set_mtu.mtu);
		return;
	default:
		break;
	}
	{
		const char *interface = ncfg_op_interface(op);

		(void)snprintf(out, out_size, "%s%s%s", name, interface ? " " : "",
		    interface ? interface : "");
	}
}

static int recorder_execute(void *state, const ncfg_op_t *op, char *err, size_t err_size)
{
	recorder_t *recorder = state;

	if (recorder->count >= RECORDER_MAX) {
		recorder->overflowed = 1;
		ncfg_error_set(err, err_size, "the recorder has no room left");
		return 0;
	}
	describe(op, recorder->seen[recorder->count], DESCRIPTION_MAX);
	if (recorder->fail_at >= 0 && (size_t)recorder->fail_at == recorder->count) {
		recorder->count++;
		ncfg_error_set(err, err_size, "%s",
		    recorder->failure ? recorder->failure : "the double was told to fail here");
		return 0;
	}
	recorder->count++;
	return 1;
}

static void recorder_init(recorder_t *recorder, ncfg_executor_t *executor)
{
	memset(recorder, 0, sizeof(*recorder));
	recorder->fail_at = -1;
	executor->state = recorder;
	executor->execute = recorder_execute;
	executor->ready = NULL;
}

/* What it saw, joined, so a mismatch prints as one line. */
static void joined(const recorder_t *recorder, char *out, size_t out_size)
{
	size_t at = 0;
	size_t i;

	out[0] = '\0';
	for (i = 0; i < recorder->count; i++) {
		int wrote = snprintf(out + at, out_size - at, "%s%s", at ? "," : "",
		    recorder->seen[i]);

		if (wrote < 0 || (size_t)wrote >= out_size - at) {
			return;
		}
		at += (size_t)wrote;
	}
}

/* Assert the whole sequence, printing both sides when they differ. */
static void sequence_is(const recorder_t *recorder, const char *wanted, const char *what)
{
	char got[2048];

	joined(recorder, got, sizeof(got));
	if (strcmp(got, wanted) != 0 || recorder->overflowed) {
		printf("  wanted: %s\n", wanted);
		printf("  got:    %s\n", got);
	}
	check(!recorder->overflowed && strcmp(got, wanted) == 0, what);
}

/* ------------------------------------------------------------------------ *
 * Fixtures: a document, an observation and the plan between them
 * ------------------------------------------------------------------------ */

static ncfg_document_t *document_of(const char *body)
{
	char             text[8192];
	char             message[NCFG_ERROR_MAX];
	ncfg_document_t *document;

	(void)snprintf(text, sizeof(text),
	    "{\"schema_version\":{\"major\":1,\"minor\":1},\"generated_by\":\"apply_test\","
	    "\"globals\":{},\"networks\":[],%s}", body);
	message[0] = '\0';
	document = ncfg_document_read(text, strlen(text), message, sizeof(message));
	if (!document) {
		printf("  fixture document did not read: %s\n", message);
	}
	return document;
}

static ncfg_observed_t *observed_of(const char *body)
{
	char             text[8192];
	char             message[NCFG_ERROR_MAX];
	ncfg_observed_t *observed;

	(void)snprintf(text, sizeof(text), "{%s}", body);
	message[0] = '\0';
	observed = ncfg_observed_read(text, strlen(text), message, sizeof(message));
	if (!observed) {
		printf("  fixture observation did not read: %s\n", message);
	}
	return observed;
}

#define LINK(name) \
	"{\"name\":\"" name "\",\"index\":2,\"mtu\":1500,\"up\":false,\"carrier\":true," \
	"\"ownership\":\"unknown\"}"
#define LINK_UP(name) \
	"{\"name\":\"" name "\",\"index\":2,\"mtu\":1500,\"up\":true,\"carrier\":true," \
	"\"ownership\":\"unknown\"}"

static ncfg_plan_t *plan_of(const char *body, const char *observation,
    const ncfg_plan_options_t *options, ncfg_document_t **document_out,
    ncfg_observed_t **observed_out)
{
	char             message[NCFG_ERROR_MAX];
	ncfg_document_t *document = document_of(body);
	ncfg_observed_t *observed = observed_of(observation);
	ncfg_plan_t     *plan;

	*document_out = document;
	*observed_out = observed;
	if (!document || !observed) {
		return NULL;
	}
	message[0] = '\0';
	plan = ncfg_plan_build(document, observed, options, message, sizeof(message));
	if (!plan) {
		printf("  could not build the plan: %s\n", message);
	}
	return plan;
}

static void release(ncfg_plan_t *plan, ncfg_document_t *document, ncfg_observed_t *observed)
{
	ncfg_plan_free(plan);
	ncfg_document_free(document);
	ncfg_observed_free(observed);
}

/* ------------------------------------------------------------------------ *
 * The ordering rules
 * ------------------------------------------------------------------------ */

/*
 * The executor carries a plan out in plan order, and that is the point.
 *
 * Rule 3 says an address may go on a link that is down, so `addr.add` does not
 * wait for `link.up`; the kernel rejects a route on a down link, so `route.add`
 * does. An executor that grouped by interface or sorted by op kind would take
 * both back, and neither would be visible in a check on the *set* of ops.
 */
/*
 * Run `body` with stderr pointed at a file, and hand back what it wrote.
 *
 * `log_test.c`'s arrangement, because the thing under test writes to stderr and
 * a check about logging has to read what came out rather than trust that a
 * call was made.
 */
static int said_while(void (*body)(void), char *out, size_t out_size)
{
	char   path[] = "/tmp/ncfg-apply-log-XXXXXX";
	int    fd = mkstemp(path);
	int    saved = dup(STDERR_FILENO);
	FILE  *read_back;
	size_t got = 0u;

	out[0] = '\0';
	if (fd < 0 || saved < 0) {
		return 0;
	}
	fflush(stderr);
	(void)dup2(fd, STDERR_FILENO);
	body();
	fflush(stderr);
	(void)dup2(saved, STDERR_FILENO);
	(void)close(saved);
	(void)close(fd);
	read_back = fopen(path, "r");
	if (read_back) {
		got = fread(out, 1, out_size - 1u, read_back);
		(void)fclose(read_back);
	}
	out[got] = '\0';
	(void)unlink(path);
	return 1;
}

/* The body for the case below, so `said_while` can take it. */
static void apply_a_small_plan(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_executor_t  executor;
	recorder_t       recorder;
	ncfg_journal_t   journal;
	char             message[NCFG_ERROR_MAX];
	ncfg_plan_t     *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"},\"mtu\":9000}],"
	    "\"interfaces\":[{\"name\":\"eth0\"}]",
	    "\"links\":[" LINK("eth0") "]", NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/* The failing body for the case below, the same shape as
 * `a_failure_stops_the_plan_and_the_rest_is_recorded_as_skipped`: the link is
 * already up when the address is refused, so there is both a change made and a
 * change skipped for the log to be right about. */
static void apply_a_plan_that_fails(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_executor_t  executor;
	recorder_t       recorder;
	ncfg_journal_t   journal;
	char             message[NCFG_ERROR_MAX];
	ncfg_plan_t     *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"},\"mtu\":9000}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"192.168.1.10/24\"}],"
	    "\"routes\":[{\"destination\":\"default\",\"via\":\"192.168.1.1\"}]}]",
	    "\"links\":[" LINK("eth0") "]", NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	recorder.fail_at = 2;
	recorder.failure = "Cannot assign requested address";
	ncfg_journal_init(&journal);
	message[0] = '\0';
	(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/*
 * What netcfgd changed is on the log, under the interface it changed.
 *
 * **The gap this closes, measured.** Over six hours on the holder's machine
 * `journalctl -u netcfgd` held 68 lines from wpa_supplicant, 49 from dhcpcd and
 * 14 from netcfgd, and not one of the 14 said what the daemon had done;
 * `plan/` and `apply/` carried 17 log calls across 48 files while the loop
 * around them carried 73.
 *
 * The level is raised deliberately and put back. `main` holds the whole suite
 * at `WARNING` so that sixty applied actions do not drown the check lines --
 * which means a case asserting about the log has to turn it up, and a case
 * that forgot would be reading an empty file.
 */
static void what_was_applied_is_on_the_log(void)
{
	char            said[4096];
	ncfg_severity_t was = ncfg_log_accepted();

	ncfg_log_accept(NCFG_LOG_INFO);
	check(said_while(apply_a_small_plan, said, sizeof(said)),
	    "a plan is applied with stderr captured");
	ncfg_log_accept(was);
	if (!NCFG_LOG_ENTRIES) {
		printf("%-70s %s\n", "what was applied, on the log", "skipped: logging is compiled out");
		return;
	}

	check(strstr(said, "[apply/eth0]") != NULL,
	    "the line is filed under the interface, which is what selects one link");
	check(strstr(said, "link.set_mtu") != NULL,
	    "and names the op that ran");
	check(strstr(said, "mtu: 9000 (was 1500)") != NULL,
	    "and why it ran, which is the half a bare op name leaves out");
	check(strstr(said, "eth0  mtu") == NULL,
	    "and says the interface once, the subsystem path already carrying it");
}

/*
 * An action that failed says so, and says the rest is skipped.
 *
 * Separate from the case above because the two levels are the point: a change
 * is `INFO` and a failure is `ERROR`, so an operator filtering for trouble gets
 * the failure without the running commentary.
 */
static void a_failure_is_on_the_log_as_one(void)
{
	char            said[4096];
	ncfg_severity_t was = ncfg_log_accepted();

	/* An earlier case failed the same action in the same words, and a repeat
	 * is said more quietly (10.982). */
	ncfg_apply_failures_forget();
	ncfg_log_accept(NCFG_LOG_ERROR);
	check(said_while(apply_a_plan_that_fails, said, sizeof(said)),
	    "a plan with a failing action is applied with stderr captured");
	ncfg_log_accept(was);
	if (!NCFG_LOG_ENTRIES) {
		printf("%-70s %s\n", "a failure, on the log", "skipped: logging is compiled out");
		return;
	}

	check(strstr(said, "failed:") != NULL,
	    "the failure is on the log at `error`, where the changes are not");
	check(strstr(said, "skipped") != NULL,
	    "and says the rest of the plan did not run, which one line cannot imply");
	check(strstr(said, "link.set_mtu  mtu") == NULL,
	    "and no applied-action line came with it at this level");
}

static void a_plan_is_carried_out_in_the_order_it_was_planned(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_executor_t  executor;
	recorder_t       recorder;
	ncfg_journal_t   journal;
	char             message[NCFG_ERROR_MAX];
	ncfg_plan_t     *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"},\"mtu\":9000}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"192.168.1.10/24\"}],"
	    "\"routes\":[{\"destination\":\"default\",\"via\":\"192.168.1.1\"}]}]",
	    "\"links\":[" LINK("eth0") "]", NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	check(plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message)),
	    "a plan the planner built is applied");
	sequence_is(&recorder,
	    "link.set_mtu eth0 9000,link.up eth0,addr.add eth0 192.168.1.10/24,"
	    "route.add eth0 default",
	    "and every action reaches the executor in plan order");
	check(ncfg_journal_succeeded(&journal) && ncfg_journal_done(&journal) == 4u &&
	    ncfg_journal_skipped(&journal) == 0u,
	    "the journal says four done, none skipped");
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/*
 * Addresses go in before the routes that need them.
 *
 * The rule this file exists to protect at execution time: a route installed
 * before the address that makes its next hop reachable is `ENETUNREACH`, and
 * the interface comes up with no default route and no error anybody reads. Two
 * of each, so that a check on positions cannot pass by accident on a plan of
 * length two.
 */
static void addresses_go_in_before_the_routes_that_need_them(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_executor_t  executor;
	recorder_t       recorder;
	ncfg_journal_t   journal;
	char             message[NCFG_ERROR_MAX];
	ncfg_plan_t     *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"192.168.1.10/24\"},"
	    "{\"source\":\"static\",\"address\":\"10.9.0.2/24\"}],"
	    "\"routes\":[{\"destination\":\"default\",\"via\":\"192.168.1.1\"},"
	    "{\"destination\":\"172.16.0.0/16\",\"via\":\"10.9.0.1\"}]}]",
	    "\"links\":[" LINK_UP("eth0") "]", NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	if (plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message))) {
		sequence_is(&recorder,
		    "addr.add eth0 192.168.1.10/24,addr.add eth0 10.9.0.2/24,"
		    "route.add eth0 default,route.add eth0 172.16.0.0/16",
		    "both addresses are added before either route is");
	} else {
		check(0, "both addresses are added before either route is");
	}
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/*
 * Rule 6: the hook phases bracket a bring-up.
 *
 * `pre_up` before `link.up`, `up` while the link is live and carries nothing,
 * `post_up` after the last addressing action. Decision 0063 is what the shape
 * cost: both up hooks used to be emitted unconditionally, so a converged
 * interface ran them on every apply -- against the promise that an
 * already-correct state runs zero hooks -- and a *disabled* interface produced
 * a plan that went `pre_up`, `link.down`, `post_down`, `post_up`.
 */
static void the_hook_phases_bracket_a_bring_up(void)
{
	static const char *const body =
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"10.0.0.1/24\"}],"
	    "\"hooks\":[{\"phase\":\"pre_up\",\"path\":\"/run/pre\",\"sha256\":\"00\"},"
	    "{\"phase\":\"up\",\"path\":\"/run/mid\",\"sha256\":\"22\"},"
	    "{\"phase\":\"post_up\",\"path\":\"/run/post\",\"sha256\":\"11\"}]}]";
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_executor_t  executor;
	recorder_t       recorder;
	ncfg_journal_t   journal;
	char             message[NCFG_ERROR_MAX];
	ncfg_plan_t     *plan = plan_of(body, "\"links\":[" LINK("eth0") "]", NULL, &document,
	    &observed);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	if (plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message))) {
		sequence_is(&recorder,
		    "hook.run(pre_up),link.up eth0,hook.run(up),addr.add eth0 10.0.0.1/24,"
		    "hook.run(post_up)",
		    "the hook phases bracket a bring-up (0063)");
	} else {
		check(0, "the hook phases bracket a bring-up (0063)");
	}
	ncfg_journal_free(&journal);
	release(plan, document, observed);

	/* And a converged interface runs none of them: the executor is asked to do
	 * nothing at all, which is the normal case rather than the edge case. */
	plan = plan_of(body,
	    "\"links\":[" LINK_UP("eth0") "],"
	    "\"addresses\":[{\"interface\":\"eth0\",\"address\":\"10.0.0.1/24\","
	    "\"proto\":110,\"ownership\":\"ours\",\"origin\":\"static\"}]",
	    NULL, &document, &observed);
	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	check(plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message)) &&
	    recorder.count == 0u && ncfg_journal_succeeded(&journal),
	    "an already-correct interface runs zero hooks and zero ops (0063)");
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/*
 * The withdrawal sits between `pre_down` and `down`.
 *
 * `pre_down` runs while the interface still works -- unmounting a share,
 * telling a peer -- then the addresses netcfgd installed come off, and only
 * then does `down` fire, with the link still up and nothing on it. That middle
 * step is what makes the two phases different moments rather than the same
 * one, and it is a fix in its own right: `link.down` flushes IPv6 and **leaves
 * IPv4 behind**, measured on a real kernel, so a disabled interface kept a
 * stale address that netcfgd still recorded as its own.
 */
static void the_withdrawal_sits_between_pre_down_and_down(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_executor_t  executor;
	recorder_t       recorder;
	ncfg_journal_t   journal;
	char             message[NCFG_ERROR_MAX];
	ncfg_plan_t     *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"eth0\",\"enabled\":false,"
	    "\"hooks\":[{\"phase\":\"pre_down\",\"path\":\"/run/pre\",\"sha256\":\"00\"},"
	    "{\"phase\":\"down\",\"path\":\"/run/mid\",\"sha256\":\"22\"},"
	    "{\"phase\":\"post_down\",\"path\":\"/run/post\",\"sha256\":\"11\"}]}]",
	    "\"links\":[" LINK_UP("eth0") "],"
	    "\"addresses\":[{\"interface\":\"eth0\",\"address\":\"10.0.0.1/24\","
	    "\"ownership\":\"ours\"}]",
	    NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	if (plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message))) {
		sequence_is(&recorder,
		    "hook.run(pre_down),addr.del eth0 10.0.0.1/24,hook.run(down),"
		    "link.down eth0,hook.run(post_down)",
		    "the withdrawal sits between pre_down and down");
	} else {
		check(0, "the withdrawal sits between pre_down and down");
	}
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/*
 * The confirm window is armed before anything it covers.
 *
 * Rule 8. An arm that ran after the change would cover nothing that had
 * already happened, which is the whole safety net gone in the case it exists
 * for -- a change that severs the session that made it.
 */
static void the_confirm_window_is_armed_before_anything_it_covers(void)
{
	ncfg_plan_options_t options;
	ncfg_document_t    *document;
	ncfg_observed_t    *observed;
	ncfg_executor_t     executor;
	recorder_t          recorder;
	ncfg_journal_t      journal;
	char                message[NCFG_ERROR_MAX];
	ncfg_plan_t        *plan;

	memset(&options, 0, sizeof(options));
	options.confirm_window.has = 1;
	options.confirm_window.value = 90;
	options.revert_to = "abc";
	plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"10.0.0.1/24\"}]}]",
	    "\"links\":[" LINK_UP("eth0") "]", &options, &document, &observed);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	if (plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message))) {
		sequence_is(&recorder, "commit.arm,addr.add eth0 10.0.0.1/24",
		    "commit.arm reaches the executor before the change it covers");
	} else {
		check(0, "commit.arm reaches the executor before the change it covers");
	}
	/* And it is a marker rather than work: the executor is expected to accept
	 * it and do nothing, not to fail the very plan it is bracketing. */
	message[0] = '\0';
	check(plan && plan->action_count > 0u &&
	    ncfg_apply_supported(&plan->actions[0].op, message, sizeof(message)),
	    "and the commit family is accepted rather than refused");
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * Failure
 * ------------------------------------------------------------------------ */

/*
 * Execution stops at the first failure, and what did not run is written down.
 *
 * Section 4. "What did not run" is the question an operator asks next, and a
 * journal that dropped those actions instead of recording them as skipped
 * could not answer it -- so this asserts the count as well as the outcome.
 */
static void a_failure_stops_the_plan_and_the_rest_is_recorded_as_skipped(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_executor_t      executor;
	recorder_t           recorder;
	ncfg_journal_t       journal;
	const ncfg_record_t *failure;
	char                 message[NCFG_ERROR_MAX];
	ncfg_plan_t         *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"},\"mtu\":9000}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"192.168.1.10/24\"}],"
	    "\"routes\":[{\"destination\":\"default\",\"via\":\"192.168.1.1\"}]}]",
	    "\"links\":[" LINK("eth0") "]", NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	/* The link comes up and then the address is refused, which is the shape a
	 * real failure has: the first half of the plan is already on the machine. */
	recorder.fail_at = 2;
	recorder.failure = "Cannot assign requested address";
	ncfg_journal_init(&journal);
	message[0] = '\0';
	check(plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message)),
	    "a plan whose third action fails still produces a journal");
	sequence_is(&recorder,
	    "link.set_mtu eth0 9000,link.up eth0,addr.add eth0 192.168.1.10/24",
	    "and nothing after the failure is ever asked for");

	failure = ncfg_journal_failure(&journal);
	check(!ncfg_journal_succeeded(&journal), "the journal does not claim success");
	check(ncfg_journal_done(&journal) == 2u, "two actions are recorded as done");
	check(ncfg_journal_skipped(&journal) == 1u,
	    "and the action that never ran is skipped rather than dropped");
	check(failure && failure->op && strcmp(failure->op, "addr.add") == 0,
	    "the failure names the op that failed");
	check(failure && failure->error &&
	    strcmp(failure->error, "Cannot assign requested address") == 0,
	    "and carries the executor's own sentence");
	check(failure && failure->interface && strcmp(failure->interface, "eth0") == 0 &&
	    failure->reason.field && strcmp(failure->reason.field, "addressing[0]") == 0,
	    "and says which interface and which field the action was about");
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/*
 * An executor that fails without saying why still produces a readable line.
 *
 * `"outcome":"failed"` beside `"error":null` is a journal entry that reads as a
 * failure nobody described, and the reader has no way to tell it from a bug in
 * the journal. So the absence is named instead.
 */
static void a_silent_failure_is_still_described(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_executor_t      executor;
	recorder_t           recorder;
	ncfg_journal_t       journal;
	const ncfg_record_t *failure;
	char                 message[NCFG_ERROR_MAX];
	ncfg_plan_t         *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"10.0.0.1/24\"}]}]",
	    "\"links\":[" LINK_UP("eth0") "]", NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	recorder.fail_at = 0;
	recorder.failure = "";
	ncfg_journal_init(&journal);
	message[0] = '\0';
	(void)(plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message)));
	failure = ncfg_journal_failure(&journal);
	check(failure && failure->error && failure->error[0] != '\0',
	    "a failure with no message is still given one");
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/*
 * A plan that did not finish being built is not applied at all.
 *
 * Half a plan that looks whole is the one that gets applied: it describes less
 * than the machine needs and there is nothing on its face to say so.
 */
static void an_unfinished_plan_is_refused_rather_than_half_applied(void)
{
	ncfg_executor_t executor;
	recorder_t      recorder;
	ncfg_journal_t  journal;
	char            message[NCFG_ERROR_MAX];
	ncfg_plan_t    *plan = ncfg_plan_new(message, sizeof(message));

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	if (plan) {
		ncfg_op_t     op;
		ncfg_reason_t reason;

		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_LINK_UP;
		op.u.named.name = "eth0";
		memset(&reason, 0, sizeof(reason));
		reason.field = "enabled";
		reason.desired = "true";
		reason.observed = "false";
		(void)ncfg_plan_add(plan, &op, &reason, NULL, 0, NULL);
		/* The sticky failure, reached the way a real one is: from inside. */
		plan->failed = 1;
		message[0] = '\0';
		check(!ncfg_apply(plan, &executor, &journal, message, sizeof(message)) &&
		    recorder.count == 0u,
		    "a plan that ran out of memory is refused, not partly applied");
	} else {
		check(0, "a plan that ran out of memory is refused, not partly applied");
	}
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

/* ------------------------------------------------------------------------ *
 * Putting it back
 * ------------------------------------------------------------------------ */

/* An `link.set_mtu` on `e0` carrying `mtu`, which is the Rust's fixture. */
static void mtu_op(ncfg_op_t *op, int64_t mtu)
{
	memset(op, 0, sizeof(*op));
	op->kind = NCFG_OP_LINK_SET_MTU;
	op->u.set_mtu.name = "e0";
	op->u.set_mtu.mtu = mtu;
}

/* A plan of `count` MTU changes, each declaring the value it replaced as its
 * inverse. `inverses[i]` of 0 means the action declares none. */
static ncfg_plan_t *mtu_plan(const int64_t *inverses, size_t count)
{
	char          message[NCFG_ERROR_MAX];
	ncfg_plan_t  *plan = ncfg_plan_new(message, sizeof(message));
	ncfg_reason_t reason;
	size_t        i;

	if (!plan) {
		return NULL;
	}
	memset(&reason, 0, sizeof(reason));
	reason.interface = "e0";
	reason.field = "mtu";
	reason.desired = "1400";
	reason.observed = "1500";
	for (i = 0; i < count; i++) {
		ncfg_op_t op;
		ncfg_op_t inverse;

		mtu_op(&op, 1400);
		mtu_op(&inverse, inverses[i]);
		(void)ncfg_plan_add(plan, &op, &reason, NULL, 0, inverses[i] ? &inverse : NULL);
	}
	return plan;
}

/* Journal the plan with the outcome each action is to be given. */
static void journal_of(ncfg_journal_t *journal, const ncfg_plan_t *plan, const int *outcomes)
{
	size_t i;

	ncfg_journal_init(journal);
	for (i = 0; i < plan->action_count; i++) {
		ncfg_record_t record;

		memset(&record, 0, sizeof(record));
		record.id = plan->actions[i].id;
		record.op = ncfg_op_name(&plan->actions[i].op);
		record.interface = ncfg_op_interface(&plan->actions[i].op);
		record.reason = plan->actions[i].reason;
		record.outcome = outcomes[i];
		ncfg_journal_push(journal, &record);
	}
}

/*
 * Only what reached the kernel, and only what declared an inverse.
 *
 * The three rejections are the point rather than the acceptance. An action that
 * failed or never ran has nothing to undo, and replaying its inverse would be
 * netcfgd taking back a change it never made -- on a machine that is already in
 * the state a revert exists to rescue.
 */
/*
 * **The standing of an optional action, 0293.** A `qdisc.set` the kernel
 * cannot carry out leaves the rest of the plan running, where a `link.set_mtu`
 * that fails stops it -- so these two tests are the same plan twice with the
 * first action swapped, which is the only way to show that the continuing is
 * the op's property and not the loop having stopped failing.
 */
static void qdisc_op(ncfg_op_t *op)
{
	memset(op, 0, sizeof(*op));
	op->kind = NCFG_OP_QDISC_SET;
	op->u.qdisc.iface = "e0";
	op->u.qdisc.kind = "cake";
	op->u.qdisc.ingress = 0;
}

/* A two-action plan: `first`, then an MTU change that must or must not run. */
static ncfg_plan_t *two_actions(const ncfg_op_t *first)
{
	char          message[NCFG_ERROR_MAX];
	ncfg_plan_t  *plan = ncfg_plan_new(message, sizeof(message));
	ncfg_reason_t reason;
	ncfg_op_t     second;

	if (!plan) {
		return NULL;
	}
	memset(&reason, 0, sizeof(reason));
	reason.interface = "e0";
	reason.field = "qdisc";
	(void)ncfg_plan_add(plan, first, &reason, NULL, 0, NULL);
	mtu_op(&second, 1400);
	reason.field = "mtu";
	(void)ncfg_plan_add(plan, &second, &reason, NULL, 0, NULL);
	return plan;
}

/* ------------------------------------------------------------------------ *
 * The two modes (0286 at host scale, 10.796)
 * ------------------------------------------------------------------------ */

/* Not ready for an MTU of 1400, which stands for "its secret is not stored". */
static int ready_unless_1400(void *state, const ncfg_op_t *op, char *err, size_t err_size)
{
	(void)state;
	if (op->kind == NCFG_OP_LINK_SET_MTU && op->u.set_mtu.mtu == 1400) {
		ncfg_error_set(err, err_size, "secret `ap` was not found");
		return 0;
	}
	return 1;
}

/* A, then B which depends on A, then C which depends on nothing. */
static ncfg_plan_t *chained_plan(void)
{
	char          message[NCFG_ERROR_MAX];
	ncfg_plan_t  *plan = ncfg_plan_new(message, sizeof(message));
	ncfg_reason_t reason;
	ncfg_op_t     op;
	uint32_t      a;

	if (!plan) {
		return NULL;
	}
	memset(&reason, 0, sizeof(reason));
	reason.interface = "e0";
	reason.field = "mtu";
	mtu_op(&op, 1400);
	a = ncfg_plan_add(plan, &op, &reason, NULL, 0, NULL);
	mtu_op(&op, 1401);
	(void)ncfg_plan_add(plan, &op, &reason, &a, 1, NULL);
	mtu_op(&op, 1402);
	(void)ncfg_plan_add(plan, &op, &reason, NULL, 0, NULL);
	return plan;
}

static void an_atomic_plan_with_a_prerequisite_missing_does_not_start(void)
{
	ncfg_plan_t    *plan = chained_plan();
	recorder_t      recorder;
	ncfg_executor_t executor;
	ncfg_journal_t  journal;
	char            err[NCFG_ERROR_MAX];

	memset(&executor, 0, sizeof(executor));
	recorder_init(&recorder, &executor);
	executor.ready = ready_unless_1400;
	err[0] = '\0';
	(void)ncfg_apply_as(plan, &executor, NCFG_APPLY_ATOMIC, 0, &journal, err, sizeof(err));
	check(recorder.count == 0, "an atomic plan with a prerequisite missing starts nothing");
	check(journal.record_count == 3 && journal.records[0].outcome == NCFG_OUTCOME_FAILED &&
	    journal.records[0].error && strstr(journal.records[0].error, "not found") != NULL,
	    "  and names what was missing, on the action that wanted it");
	check(journal.record_count == 3 && journal.records[1].outcome == NCFG_OUTCOME_SKIPPED &&
	    journal.records[2].outcome == NCFG_OUTCOME_SKIPPED,
	    "  and records every other action as skipped, the independent one included");
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

static void a_best_effort_plan_skips_what_waits_and_runs_the_rest(void)
{
	ncfg_plan_t    *plan = chained_plan();
	recorder_t      recorder;
	ncfg_executor_t executor;
	ncfg_journal_t  journal;
	char            err[NCFG_ERROR_MAX];

	memset(&executor, 0, sizeof(executor));
	recorder_init(&recorder, &executor);
	executor.ready = ready_unless_1400;
	err[0] = '\0';
	(void)ncfg_apply_as(plan, &executor, NCFG_APPLY_BEST_EFFORT, 0, &journal, err,
	    sizeof(err));
	sequence_is(&recorder, "link.set_mtu e0 1402",
	    "best-effort runs the action that waits on nothing missing, and only that");
	check(journal.record_count == 3 && journal.records[0].outcome == NCFG_OUTCOME_UNMET,
	    "  the one missing its prerequisite is unmet, not run");
	check(journal.record_count == 3 && journal.records[1].outcome == NCFG_OUTCOME_SKIPPED &&
	    journal.records[1].error && strstr(journal.records[1].error, "waits on action 0"),
	    "  what depends on it is skipped, saying which it waits on");
	check(journal.record_count == 3 && journal.records[2].outcome == NCFG_OUTCOME_DONE,
	    "  and the independent action is done");
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);

	/* The same for a failure while running rather than a prerequisite. */
	plan = chained_plan();
	memset(&executor, 0, sizeof(executor));
	recorder_init(&recorder, &executor);
	recorder.fail_at = 0;
	(void)ncfg_apply_as(plan, &executor, NCFG_APPLY_BEST_EFFORT, 0, &journal, err,
	    sizeof(err));
	sequence_is(&recorder, "link.set_mtu e0 1400,link.set_mtu e0 1402",
	    "a failure while running takes its dependants with it and nothing else");
	check(journal.record_count == 3 && journal.records[0].outcome == NCFG_OUTCOME_UNMET &&
	    journal.records[1].outcome == NCFG_OUTCOME_SKIPPED &&
	    journal.records[2].outcome == NCFG_OUTCOME_DONE,
	    "  unmet, skipped, done");
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

/* 1401 waits on 1400; 1400 is ready, 1401 is not, 1402 is independent. */
static int ready_unless_1401(void *state, const ncfg_op_t *op, char *err, size_t err_size)
{
	(void)state;
	if (op->kind == NCFG_OP_LINK_SET_MTU && op->u.set_mtu.mtu == 1401) {
		ncfg_error_set(err, err_size, "the passphrase is not stored");
		return 0;
	}
	return 1;
}

static void apply_room_maker_narrated(void)
{
	ncfg_plan_t    *plan = chained_plan();
	recorder_t      recorder;
	ncfg_executor_t executor;
	ncfg_journal_t  journal;
	char            err[NCFG_ERROR_MAX];

	memset(&executor, 0, sizeof(executor));
	recorder_init(&recorder, &executor);
	executor.ready = ready_unless_1401;
	(void)ncfg_apply_as(plan, &executor, NCFG_APPLY_BEST_EFFORT, 1, &journal, err,
	    sizeof(err));
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

static void the_skip_that_makes_no_room_is_on_the_log(void)
{
	char            said[4096];
	ncfg_severity_t was = ncfg_log_accepted();

	/* And the skip is said, at `warning`: a daemon pass that leaves a
	 * supplicant alone for an access point with no passphrase is something
	 * an operator reading the log needs to find. */
	ncfg_log_accept(NCFG_LOG_WARNING);
	check(said_while(apply_room_maker_narrated, said, sizeof(said)) &&
	    (!NCFG_LOG_ENTRIES ||
	        strstr(said, "is not done: everything that waits on it cannot run") != NULL),
	    NCFG_LOG_ENTRIES ? "a best-effort skip of what makes room for the unready is on the log"
	                     : "a best-effort skip runs (its log line is compiled out)");
	ncfg_log_accept(was);
}

static void a_best_effort_plan_does_not_make_room_for_what_cannot_come(void)
{
	ncfg_plan_t    *plan = chained_plan();
	recorder_t      recorder;
	ncfg_executor_t executor;
	ncfg_journal_t  journal;
	char            err[NCFG_ERROR_MAX];

	memset(&executor, 0, sizeof(executor));
	recorder_init(&recorder, &executor);
	executor.ready = ready_unless_1401;
	err[0] = '\0';
	(void)ncfg_apply_as(plan, &executor, NCFG_APPLY_BEST_EFFORT, 0, &journal, err,
	    sizeof(err));
	sequence_is(&recorder, "link.set_mtu e0 1402",
	    "best-effort does not run what exists only for an action that cannot run (10.783)");
	check(journal.record_count == 3 && journal.records[0].outcome == NCFG_OUTCOME_SKIPPED &&
	    journal.records[0].error && strstr(journal.records[0].error, "cannot run"),
	    "  it is skipped, saying everything waiting on it cannot run");
	check(journal.record_count == 3 && journal.records[1].outcome == NCFG_OUTCOME_UNMET,
	    "  the action missing its prerequisite is unmet");
	check(journal.record_count == 3 && journal.records[2].outcome == NCFG_OUTCOME_DONE,
	    "  and the independent action, nothing depending on it, is done");
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

static void an_optional_failure_leaves_the_rest_of_the_plan_running(void)
{
	ncfg_executor_t executor;
	recorder_t      recorder;
	ncfg_journal_t  journal;
	ncfg_op_t       optional;
	char            message[NCFG_ERROR_MAX];
	ncfg_plan_t    *plan;

	qdisc_op(&optional);
	plan = two_actions(&optional);
	recorder_init(&recorder, &executor);
	recorder.fail_at = 0;
	recorder.failure = "this kernel has no such scheduler";
	ncfg_journal_init(&journal);
	message[0] = '\0';
	check(plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message)),
	    "a plan whose optional first action fails still produces a journal");
	/*
	 * **The point of the whole change**: the second action was asked for. The
	 * measured cost of the old behaviour was an interface losing its address
	 * because ingress shaping could not be set up (0292).
	 */
	sequence_is(&recorder, "qdisc.set e0,link.set_mtu e0 1400",
	    "and the action after it is still asked for");
	check(ncfg_journal_unmet(&journal) == 1u, "the failure is recorded as unmet");
	check(ncfg_journal_done(&journal) == 1u, "the action that followed is done");
	check(ncfg_journal_skipped(&journal) == 0u, "and nothing is skipped");
	check(!ncfg_journal_succeeded(&journal),
	    "the journal does not claim success: unmet is a failure the plan outlived");
	check(ncfg_journal_failure(&journal) == NULL,
	    "and `journal_failure` answers for what STOPPED the plan, which is nothing");
	check(journal.records[0].error &&
	    strcmp(journal.records[0].error, "this kernel has no such scheduler") == 0,
	    "the executor's own sentence is kept, since that is what names the remedy");
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

static void a_required_failure_still_stops_the_plan(void)
{
	ncfg_executor_t executor;
	recorder_t      recorder;
	ncfg_journal_t  journal;
	ncfg_op_t       required;
	char            message[NCFG_ERROR_MAX];
	ncfg_plan_t    *plan;

	/* The same plan with a required op first -- the control without which the
	 * test above shows only that the loop no longer stops at all. */
	mtu_op(&required, 9000);
	plan = two_actions(&required);
	recorder_init(&recorder, &executor);
	recorder.fail_at = 0;
	recorder.failure = "Invalid argument";
	ncfg_journal_init(&journal);
	message[0] = '\0';
	check(plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message)),
	    "a plan whose required first action fails produces a journal too");
	sequence_is(&recorder, "link.set_mtu e0 9000",
	    "  and nothing after it is asked for, as before");
	check(ncfg_journal_unmet(&journal) == 0u, "nothing is unmet");
	check(ncfg_journal_skipped(&journal) == 1u, "the action behind it is skipped");
	check(ncfg_journal_failure(&journal) != NULL, "and the failure is the stopping kind");
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

static void which_ops_may_be_left_unmet(void)
{
	ncfg_op_t             op;
	ncfg_interface_kind_t ifb;
	ncfg_interface_kind_t dummy;

	memset(&ifb, 0, sizeof(ifb));
	ifb.kind = NCFG_KIND_IFB;
	memset(&dummy, 0, sizeof(dummy));
	dummy.kind = NCFG_KIND_DUMMY;

	qdisc_op(&op);
	check(ncfg_apply_optional(&op) == 1, "a qdisc is optional: traffic flows unshaped");
	op.kind = NCFG_OP_INGRESS_REDIRECT;
	check(ncfg_apply_optional(&op) == 1, "  so is the ingress redirect behind it");
	op.kind = NCFG_OP_NFTABLES_REPLACE;
	check(ncfg_apply_optional(&op) == 1,
	    "  and NAT, which the host's own traffic does not need");
	op.kind = NCFG_OP_LINK_SET_OFFLOADS;
	check(ncfg_apply_optional(&op) == 1, "  and offload tuning, which is how fast");

	mtu_op(&op, 1400);
	check(ncfg_apply_optional(&op) == 0, "an MTU is not: it is the interface itself");
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_ADDR_ADD;
	check(ncfg_apply_optional(&op) == 0,
	    "nor an address, which is what an operator reaches netcfgd over (0288)");
	op.kind = NCFG_OP_ROUTE_ADD;
	check(ncfg_apply_optional(&op) == 0, "nor a route");
	op.kind = NCFG_OP_RULE_ADD;
	check(ncfg_apply_optional(&op) == 0,
	    "nor a policy rule, which may be what carries the management path");

	/*
	 * **The `ifb` device, which is the case 0292 measured.** The create
	 * carries its kind and the rest carry a name, so both are read -- and
	 * classifying only the create would move the stop along by one action
	 * rather than removing it.
	 */
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_CREATE;
	op.u.link_create.name = "ifb-wan0";
	op.u.link_create.kind = &ifb;
	check(ncfg_apply_optional(&op) == 1, "creating an ifb is optional: it carries shaping");
	op.u.link_create.kind = &dummy;
	op.u.link_create.name = "wan0";
	check(ncfg_apply_optional(&op) == 0, "creating anything else is not");
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_UP;
	op.u.named.name = "ifb-wan0";
	check(ncfg_apply_optional(&op) == 1, "bringing an ifb up is optional as well");
	op.u.named.name = "wan0";
	check(ncfg_apply_optional(&op) == 0, "  and bringing a real interface up is not");
	check(ncfg_apply_optional(NULL) == 0, "and nothing at all is required, not optional");

	check(ncfg_outcome_name(NCFG_OUTCOME_UNMET) &&
	    strcmp(ncfg_outcome_name(NCFG_OUTCOME_UNMET), "unmet") == 0,
	    "the word the journal and `plan.last.json` carry is `unmet`");
}

static void only_done_actions_with_an_inverse_are_undone(void)
{
	static const int64_t inverses[] = { 1500, 1200, 1100, 0 };
	static const int     outcomes[] = { NCFG_OUTCOME_DONE, NCFG_OUTCOME_FAILED,
		NCFG_OUTCOME_SKIPPED, NCFG_OUTCOME_DONE };
	ncfg_plan_t    *plan = mtu_plan(inverses, 4u);
	ncfg_executor_t executor;
	recorder_t      recorder;
	ncfg_journal_t  journal;

	recorder_init(&recorder, &executor);
	if (plan) {
		journal_of(&journal, plan, outcomes);
		check(ncfg_apply_revert(plan, &journal, &executor) == 1u,
		    "exactly one action is undone: 1 failed, 2 never ran, 3 declares no inverse");
		sequence_is(&recorder, "link.set_mtu e0 1500", "and it is the one that ran");
		check(ncfg_journal_reverted(&journal) == 1u &&
		    journal.records[0].outcome == NCFG_OUTCOME_REVERTED,
		    "the journal records which action was put back");
		ncfg_journal_free(&journal);
	} else {
		check(0, "exactly one action is undone: 1 failed, 2 never ran, 3 declares no inverse");
		check(0, "and it is the one that ran");
		check(0, "the journal records which action was put back");
	}
	ncfg_plan_free(plan);
}

/*
 * The inverses run newest first.
 *
 * Asserted separately from the filtering above, because a revert that happened
 * to undo in plan order would pass every check on *which* records are eligible
 * and still be wrong: an address added after a link was brought up has to come
 * off before the link goes down, or the removal is aimed at something that is
 * no longer there.
 */
static void the_inverses_run_newest_first(void)
{
	static const int64_t inverses[] = { 1500, 1400, 1300 };
	static const int     outcomes[] = { NCFG_OUTCOME_DONE, NCFG_OUTCOME_DONE,
		NCFG_OUTCOME_DONE };
	ncfg_plan_t    *plan = mtu_plan(inverses, 3u);
	ncfg_executor_t executor;
	recorder_t      recorder;
	ncfg_journal_t  journal;

	recorder_init(&recorder, &executor);
	if (plan) {
		journal_of(&journal, plan, outcomes);
		check(ncfg_apply_revert(plan, &journal, &executor) == 3u, "all three are undone");
		sequence_is(&recorder,
		    "link.set_mtu e0 1300,link.set_mtu e0 1400,link.set_mtu e0 1500",
		    "and the inverses run in the reverse of the order they were applied");
		ncfg_journal_free(&journal);
	} else {
		check(0, "all three are undone");
		check(0, "and the inverses run in the reverse of the order they were applied");
	}
	ncfg_plan_free(plan);
}

/*
 * An inverse that fails does not stop the revert.
 *
 * The remaining ones are for other actions and are still worth running.
 * Stopping here would leave a machine that is neither the new configuration nor
 * the old one, which is the one outcome a revert exists to prevent -- and the
 * record of what did not come back is the journal entry that stays `done`.
 */
static void an_inverse_that_fails_does_not_stop_the_revert(void)
{
	static const int64_t inverses[] = { 1500, 1400, 1300 };
	static const int     outcomes[] = { NCFG_OUTCOME_DONE, NCFG_OUTCOME_DONE,
		NCFG_OUTCOME_DONE };
	ncfg_plan_t    *plan = mtu_plan(inverses, 3u);
	ncfg_executor_t executor;
	recorder_t      recorder;
	ncfg_journal_t  journal;

	recorder_init(&recorder, &executor);
	/* The first inverse asked for -- action 2's, since this runs backwards. */
	recorder.fail_at = 0;
	recorder.failure = "No such device";
	if (plan) {
		journal_of(&journal, plan, outcomes);
		check(ncfg_apply_revert(plan, &journal, &executor) == 2u,
		    "the two inverses after a failed one still run");
		sequence_is(&recorder,
		    "link.set_mtu e0 1300,link.set_mtu e0 1400,link.set_mtu e0 1500",
		    "and every inverse was attempted");
		check(ncfg_journal_done(&journal) == 1u &&
		    journal.records[2].outcome == NCFG_OUTCOME_DONE,
		    "the one that could not be put back still reads as done, which it is");
		ncfg_journal_free(&journal);
	} else {
		check(0, "the two inverses after a failed one still run");
		check(0, "and every inverse was attempted");
		check(0, "the one that could not be put back still reads as done, which it is");
	}
	ncfg_plan_free(plan);
}

/*
 * A hook is not undone, and a second revert undoes nothing twice.
 *
 * netcfgd cannot know what a script did, so `hook.run` declares no inverse and
 * the plan carries a warning saying commit-confirm will not revert it. That
 * warning was true before the revert existed and stays true.
 */
static void a_hook_is_not_undone_and_a_revert_is_not_repeated(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_executor_t  executor;
	recorder_t       recorder;
	ncfg_journal_t   journal;
	char             message[NCFG_ERROR_MAX];
	ncfg_plan_t     *plan = plan_of(
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"10.0.0.1/24\"}],"
	    "\"hooks\":[{\"phase\":\"pre_up\",\"path\":\"/run/pre\",\"sha256\":\"00\"}]}]",
	    "\"links\":[" LINK("eth0") "]", NULL, &document, &observed);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	if (plan && ncfg_apply(plan, &executor, &journal, message, sizeof(message))) {
		size_t undone;

		recorder_init(&recorder, &executor);
		undone = ncfg_apply_revert(plan, &journal, &executor);
		check(undone == 2u, "the link and the address are put back");
		sequence_is(&recorder, "addr.del eth0 10.0.0.1/24,link.down eth0",
		    "and the hook is not, because nothing knows what it did");
		recorder_init(&recorder, &executor);
		check(ncfg_apply_revert(plan, &journal, &executor) == 0u && recorder.count == 0u,
		    "a second revert finds nothing left to put back");
	} else {
		check(0, "the link and the address are put back");
		check(0, "and the hook is not, because nothing knows what it did");
		check(0, "a second revert finds nothing left to put back");
	}
	ncfg_journal_free(&journal);
	release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * What this build executes, and what it refuses
 * ------------------------------------------------------------------------ */

/*
 * Nothing is silently ignored.
 *
 * Every op in the taxonomy is either something this build carries out or
 * something it refuses **with a sentence naming it**. The direction that must
 * not happen is the third one: an op that reaches the executor, matches
 * nothing, and is reported as done. That is a converged machine nobody touched.
 */
static void every_op_is_either_executed_or_refused_by_name(void)
{
	/*
	 * **The list names what is refused, and it used to name what was carried
	 * out.** It was inverted when the two executor halves landed and the
	 * fifteen became forty-five: a list of what works grows with every wave
	 * and has to be edited by whoever adds an op, which is the edit most
	 * easily forgotten. A list of what does not works the other way -- it
	 * shrinks, and the day it empties this check becomes "everything is
	 * carried out", which is the end state the port is for.
	 *
	 * Only the reload is refused for a zero-initialised op now. Kind 0 is the
	 * DHCP client, which `src/backend/dhcp/` carries -- so its start and its
	 * stop have left this list, and what is left is the one a DHCP client
	 * genuinely does not have: a reload is the client's own business, and
	 * inventing one that stopped and started would hide that difference
	 * behind a word. `link.create` answers differently depending on what is
	 * being created and is checked on its own below.
	 */
	static const ncfg_op_kind_t refused[] = { NCFG_OP_BACKEND_RELOAD };
	int    every_refusal_names_its_op = 1;
	int    every_op_answered = 1;
	size_t walked = 0;
	size_t kind;

	/*
	 * **Bounded by the names rather than by `NCFG_OP_COMMIT_REVERT`**, with
	 * the count held to that enumerator after the walk. This asserts that
	 * every op is either carried out or refused with its own name in the
	 * sentence, so a bound naming the last enumerator is the one shape that
	 * can make it silently cover less: the forty-ninth op would be answered
	 * by nobody and asked about by nothing. `ncfg_op_name` returns the empty
	 * string past the end of its switch, which is where the walk stops.
	 *
	 * The same constant then becomes the witness it could not be as a bound
	 * -- it cannot grow with the enum, so an op appended without being
	 * answered fails the count. `--supported` had the other half of this
	 * arrangement and nothing to catch it (doc/journal.md 10.480).
	 */
	for (kind = 0;; kind++) {
		ncfg_op_t   op;
		char        message[NCFG_ERROR_MAX];
		const char *name;
		int         wanted = 1;
		int         answered;
		size_t      i;

		memset(&op, 0, sizeof(op));
		op.kind = (int)kind;
		name = ncfg_op_name(&op);
		if (name[0] == '\0') {
			break;
		}
		walked++;
		for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
			if ((size_t)refused[i] == kind) {
				wanted = 0;
			}
		}
		/* `link.create` is the one whose answer depends on what is being
		 * created, so it is checked on its own below. */
		if (kind == (size_t)NCFG_OP_LINK_CREATE) {
			continue;
		}
		message[0] = '\0';
		answered = ncfg_apply_supported(&op, message, sizeof(message));
		if (answered != wanted) {
			printf("  %s: expected %s, got %s\n", name, wanted ? "executed" : "refused",
			    answered ? "executed" : "refused");
			every_op_answered = 0;
		}
		if (!answered && (message[0] == '\0' || !strstr(message, name))) {
			printf("  %s is refused with `%s`, which does not name it\n", name, message);
			every_refusal_names_its_op = 0;
		}
	}
	check(every_op_answered, "every op is answered, and the answers are the expected ones");
	check(every_refusal_names_its_op, "and every refusal names the op it is about");
	check(walked == (size_t)NCFG_OP_UNIFI_DELETE + 1u,
	    "  and the walk covered every op the enum has, not the ones it used to");
}

/*
 * Which kinds this build can bring into being, one row per kind.
 *
 * **The four that used to be refused for wanting a number are made now.** A
 * VLAN's ethertype, a bond's mode, a macvlan's mode and a tunnel's kind word
 * are the model's numbering, and `ops.h`'s rule was never that they cannot be
 * sent -- it is that `src/apply/` may not keep a second copy. `document.h`
 * publishes all four, so `ncfg_kernel_newlink_of` reads them and the refusals
 * are gone with the rule intact.
 *
 * **What this table is for is that a kind cannot change sides unasked.** It
 * has caught that once already, on the row below that says so.
 */
static void a_link_whose_kind_needs_the_models_numbering_is_refused(void)
{
	static const struct {
		int         kind;
		int         creatable;
		const char *what;
	} kinds[] = {
		{ NCFG_KIND_BRIDGE, 1, "a bridge" },
		{ NCFG_KIND_DUMMY, 1, "a dummy" },
		{ NCFG_KIND_VETH, 1, "a veth" },
		{ NCFG_KIND_VRF, 1, "a vrf" },
		{ NCFG_KIND_VXLAN, 1, "a vxlan" },
		{ NCFG_KIND_IFB, 1, "an ifb" },
		{ NCFG_KIND_WIREGUARD, 1, "a wireguard link" },
		/*
		 * **The one kind that is not a netlink message, and the one row this
		 * table did not have.** A tun is made through `/dev/net/tun`, so for
		 * one wave this list answered no while `tun.h` carried the call that
		 * makes one and nothing invoked it. Nothing here noticed either way,
		 * which is the half worth fixing: the table's whole job is that a
		 * kind cannot change sides unasked.
		 */
		{ NCFG_KIND_TUN, 1, "a tun" },
		/*
		 * **The four the model's numbering used to hold back.** Each is a
		 * netlink message like any other now; what made them wait was that
		 * `document.h` published no conversion, and it publishes all four.
		 * A bond is the one whose two routes differ -- creation always
		 * carries its mode, a bond being made having no members yet, while
		 * `link.set_bond` carries one only when the planner says it may.
		 */
		{ NCFG_KIND_VLAN, 1, "a vlan" },
		{ NCFG_KIND_BOND, 1, "a bond" },
		{ NCFG_KIND_MACVLAN, 1, "a macvlan" },
		{ NCFG_KIND_TUNNEL, 1, "a tunnel" },
		{ NCFG_KIND_PHYSICAL, 0, "a physical device" },
		{ NCFG_KIND_PPPOE, 0, "a pppoe session" },
		{ NCFG_KIND_OPENVPN, 0, "an openvpn tunnel" },
		{ NCFG_KIND_OPENCONNECT, 0, "a workplace's VPN" }
	};
	int    every_kind_answered = 1;
	int    every_refusal_explains = 1;
	size_t i;

	for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		ncfg_interface_kind_t kind;
		ncfg_op_t             op;
		char                  message[NCFG_ERROR_MAX];
		int                   answered;

		memset(&kind, 0, sizeof(kind));
		kind.kind = kinds[i].kind;
		kind.veth.peer = LIT("peer0");
		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_LINK_CREATE;
		op.u.link_create.name = "x0";
		op.u.link_create.kind = &kind;
		message[0] = '\0';
		answered = ncfg_apply_supported(&op, message, sizeof(message));
		if (answered != kinds[i].creatable) {
			printf("  %s: expected %s, got %s (%s)\n", kinds[i].what,
			    kinds[i].creatable ? "creatable" : "refused",
			    answered ? "creatable" : "refused", message);
			every_kind_answered = 0;
		}
		if (!answered && !strstr(message, "x0")) {
			printf("  %s is refused without naming the link: %s\n", kinds[i].what,
			    message);
			every_refusal_explains = 0;
		}
	}
	check(every_kind_answered, "the kinds that need no numbering are made, the rest refused");
	check(every_refusal_explains, "and a refused creation names the link it was for");

	{
		/* A creation carrying no kind at all is a refusal rather than a
		 * segmentation fault: this is reached from a plan, and a plan is data
		 * that arrives over a socket. */
		ncfg_op_t op;
		char      message[NCFG_ERROR_MAX];

		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_LINK_CREATE;
		op.u.link_create.name = "x0";
		message[0] = '\0';
		check(!ncfg_apply_supported(&op, message, sizeof(message)) && message[0] != '\0',
		    "and a creation with no kind at all is refused with a sentence");
	}
}

/*
 * A refused op fails its action rather than being passed over.
 *
 * Driven through the double, which stands in for the kernel executor's own
 * first question -- the point being that a plan carrying something this build
 * cannot do stops, and the journal says which op and why.
 */
static void an_op_this_build_cannot_do_fails_its_action(void)
{
	ncfg_executor_t      executor;
	recorder_t           recorder;
	ncfg_journal_t       journal;
	const ncfg_record_t *failure;
	char                 message[NCFG_ERROR_MAX];
	ncfg_plan_t         *plan = ncfg_plan_new(message, sizeof(message));

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	if (plan) {
		ncfg_op_t     op;
		ncfg_reason_t reason;

		/*
		 * **`wg.set_peers` stood here, then the DHCP client, then the
		 * supplicant's launcher, then a PPPoE session -- and all four are
		 * carried out now.** The comment above this check said that when the
		 * last of them landed it would have nowhere left to move to, and that
		 * the port would then be finished; this is that, and the check stays
		 * rather than being deleted, with its subject changed to the refusal
		 * that is *not* a missing port.
		 *
		 * **Then DHCPv6 stood here, and that was the fifth.** This comment
		 * said a plain `backend.start` for it was "refused in both
		 * implementations and for the same reason", so the subject was
		 * permanent. It was not refused in both: the Rust intercepts that kind
		 * one match arm before the refusal and starts a client with the
		 * request its context carries, and this port had copied the arm that
		 * is never reached (doc/journal.md 10.290). The sentence that made a gap
		 * look like a fixed point was in a test's own comment, which is where
		 * nobody re-reads it.
		 *
		 * So the subject is a refusal that is about the **kind** rather than
		 * about a missing port: WireGuard is a kernel device and not a daemon
		 * -- `link.create` makes it and `wg.set_device` configures it -- so
		 * there is nothing to start, in either implementation, ever. That is
		 * permanent in a way "not ported yet" never was, and it is the last
		 * time this check's subject should need moving.
		 */
		memset(&reason, 0, sizeof(reason));
		reason.interface = "wg0";
		reason.field = "backend.wireguard";
		reason.desired = "running";
		reason.observed = "<absent>";
		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_BACKEND_START;
		op.u.backend.kind = (int)NCFG_BACKEND_WIREGUARD;
		op.u.backend.iface = "wg0";
		(void)ncfg_plan_add(plan, &op, &reason, NULL, 0, NULL);

		/* The double refuses exactly what `ncfg_apply_supported` refuses,
		 * which is what the kernel executor asks before it does anything. */
		recorder.fail_at = 0;
		recorder.failure = NULL;
		message[0] = '\0';
		(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));
		failure = ncfg_journal_failure(&journal);
		check(failure && failure->op && strcmp(failure->op, "backend.start") == 0,
		    "an op this build cannot carry out fails its action rather than passing");
		message[0] = '\0';
		check(!ncfg_apply_supported(&op, message, sizeof(message)) &&
		    strstr(message, "backend.start") && strstr(message, "kernel device"),
		    "and the refusal says what is missing, not just that it is missing");
	} else {
		check(0, "an op this build cannot carry out fails its action rather than passing");
		check(0, "and the refusal says what is missing, not just that it is missing");
	}
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

/* ------------------------------------------------------------------------ *
 * The journal as a file
 * ------------------------------------------------------------------------ */

/*
 * What `/run/netcfgd/plan.last.json` holds, byte for byte.
 *
 * Written out in full rather than parsed and inspected: this file is read by
 * `ncfg status`, by the TUI and by whatever an operator pipes into `jq`, so a
 * member renamed or an absent one written as `null` where the Rust omits it is
 * a change to an interface rather than to an implementation detail.
 */
static void the_journal_is_written_as_the_file_carries_it(void)
{
	static const char *const wanted =
	    "{\"records\":["
	    "{\"id\":0,\"op\":\"link.up\",\"interface\":\"eth0\","
	    "\"reason\":{\"interface\":\"eth0\",\"field\":\"enabled\",\"desired\":\"true\","
	    "\"observed\":\"false\"},\"outcome\":\"done\"},"
	    "{\"id\":1,\"op\":\"addr.add\",\"interface\":\"eth0\","
	    "\"reason\":{\"field\":\"addressing[0]\",\"desired\":\"10.0.0.1/24\","
	    "\"observed\":\"<absent>\"},\"outcome\":\"failed\","
	    "\"error\":\"Cannot assign requested address\"},"
	    "{\"id\":2,\"op\":\"commit.arm\","
	    "\"reason\":{\"field\":\"confirm\",\"desired\":\"90\",\"observed\":\"<absent>\"},"
	    "\"outcome\":\"skipped\"}"
	    "]}";
	ncfg_journal_t journal;
	ncfg_record_t  record;
	ncfg_buf_t     buf;
	char           message[NCFG_ERROR_MAX];
	char          *text;
	size_t         length = 0;

	ncfg_journal_init(&journal);
	memset(&record, 0, sizeof(record));
	record.id = 0;
	record.op = "link.up";
	record.interface = "eth0";
	record.reason.interface = "eth0";
	record.reason.field = "enabled";
	record.reason.desired = "true";
	record.reason.observed = "false";
	record.outcome = NCFG_OUTCOME_DONE;
	ncfg_journal_push(&journal, &record);

	memset(&record, 0, sizeof(record));
	record.id = 1;
	record.op = "addr.add";
	record.interface = "eth0";
	/* No `reason.interface`, which is the member the Rust omits when absent --
	 * checked here because the record's own `interface` is present, so a writer
	 * that confused the two would still produce plausible JSON. */
	record.reason.field = "addressing[0]";
	record.reason.desired = "10.0.0.1/24";
	record.reason.observed = "<absent>";
	record.outcome = NCFG_OUTCOME_FAILED;
	record.error = "Cannot assign requested address";
	ncfg_journal_push(&journal, &record);

	memset(&record, 0, sizeof(record));
	record.id = 2;
	record.op = "commit.arm";
	/* An op that names no interface omits the member rather than writing
	 * `null`, exactly as the Rust's `skip_serializing_if` does. */
	record.reason.field = "confirm";
	record.reason.desired = "90";
	record.reason.observed = "<absent>";
	record.outcome = NCFG_OUTCOME_SKIPPED;
	ncfg_journal_push(&journal, &record);

	ncfg_buf_init(&buf, 0);
	message[0] = '\0';
	if (ncfg_journal_write(&journal, &buf, message, sizeof(message))) {
		text = ncfg_buf_take(&buf, &length);
		if (text && strcmp(text, wanted) != 0) {
			printf("  wanted: %s\n", wanted);
			printf("  got:    %s\n", text);
		}
		check(text && strcmp(text, wanted) == 0, "the journal is written as the file holds it");
		free(text);
	} else {
		printf("  could not write the journal: %s\n", message);
		check(0, "the journal is written as the file holds it");
	}
	ncfg_buf_free(&buf);
	ncfg_journal_free(&journal);

	check(ncfg_outcome_name(NCFG_OUTCOME_REVERTED) &&
	    strcmp(ncfg_outcome_name(NCFG_OUTCOME_REVERTED), "reverted") == 0 &&
	    ncfg_outcome_name(99) == NULL,
	    "an outcome outside the set has no word, rather than a plausible one");
}

/* ------------------------------------------------------------------------ *
 * Hooks
 * ------------------------------------------------------------------------ */

/*
 * A failure means different things in different phases.
 *
 * Section 5.2: a non-zero exit from a `pre_*` hook aborts the transition, and
 * `post_*` and event hook failures are logged and roll nothing back. Treating a
 * `post_up` failure as fatal would stop a plan after the interface is already
 * configured, leaving the rest of the machine unconfigured because a logging
 * script exited 1.
 */
static void a_failure_vetoes_only_in_the_phases_that_can_veto(void)
{
	static const struct {
		ncfg_hook_phase_t phase;
		int               vetoes;
	} phases[] = {
		{ NCFG_HOOK_PHASE_PRE_UP, 1 },
		{ NCFG_HOOK_PHASE_UP, 1 },
		{ NCFG_HOOK_PHASE_POST_UP, 0 },
		{ NCFG_HOOK_PHASE_PRE_DOWN, 1 },
		{ NCFG_HOOK_PHASE_DOWN, 1 },
		{ NCFG_HOOK_PHASE_POST_DOWN, 0 },
		{ NCFG_HOOK_PHASE_CARRIER, 0 },
		{ NCFG_HOOK_PHASE_LEASE, 0 },
		{ NCFG_HOOK_PHASE_ROAM, 0 },
		{ NCFG_HOOK_PHASE_PORTAL, 0 },
		{ NCFG_HOOK_PHASE_DRIFT, 0 }
	};
	int    correct = 1;
	size_t i;

	for (i = 0; i < sizeof(phases) / sizeof(phases[0]); i++) {
		if (ncfg_hook_is_veto_phase((int)phases[i].phase) != phases[i].vetoes) {
			printf("  %s answers the wrong way\n",
			    ncfg_hook_phase_name((int)phases[i].phase));
			correct = 0;
		}
	}
	check(correct, "a failure vetoes in the four phases inside a transition and no others");
}

/* Write a hook script and fill in the reference that names it. */
static int write_hook(const char *dir, const char *body, ncfg_hook_ref_t *out, char *path,
    size_t path_size)
{
	char    script[1024];
	FILE   *file;
	size_t  length;

	(void)snprintf(path, path_size, "%s/hook.sh", dir);
	length = (size_t)snprintf(script, sizeof(script), "#!/bin/sh\n%s\n", body);
	file = fopen(path, "wb");
	if (!file) {
		return 0;
	}
	if (fwrite(script, 1u, length, file) != length) {
		fclose(file);
		return 0;
	}
	fclose(file);
	if (chmod(path, S_IRWXU) != 0) {
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->path = path;
	out->sha256 = malloc(NCFG_SHA256_HEX_SIZE);
	if (!out->sha256) {
		return 0;
	}
	ncfg_sha256_hex(script, length, out->sha256);
	return 1;
}

/*
 * A hook that has changed since the configuration was compiled does not run.
 *
 * Section 2.2's content hash, made a control rather than a report: a hook file
 * swapped after the configuration was compiled does not get to run as root on
 * the strength of the old approval. Nothing is forked on this path -- the
 * refusal happens before the spawn, which is the whole point.
 */
static void a_changed_hook_does_not_run(const char *dir)
{
	ncfg_hook_ref_t hook;
	ncfg_hook_env_t env;
	char            path[320];
	char            message[NCFG_ERROR_MAX];
	char            marker[320];

	(void)snprintf(marker, sizeof(marker), "%s/ran", dir);
	if (!write_hook(dir, "exit 0", &hook, path, sizeof(path))) {
		check(0, "a hook whose content has changed is not run");
		check(0, "and a hook this build has no hash for is not run either");
		return;
	}
	hook.phase = NCFG_HOOK_PHASE_PRE_UP;
	/* The file on disk is not what the document was compiled against. */
	hook.sha256[0] = hook.sha256[0] == 'a' ? 'b' : 'a';
	memset(&env, 0, sizeof(env));
	env.iface = "eth0";
	message[0] = '\0';
	check(ncfg_hook_run(&hook, &env, message, sizeof(message)) == NCFG_HOOK_VETOED &&
	    strstr(message, "has changed") && access(marker, F_OK) != 0,
	    "a hook whose content has changed is not run");

	hook.sha256[0] = '\0';
	message[0] = '\0';
	check(ncfg_hook_run(&hook, &env, message, sizeof(message)) == NCFG_HOOK_VETOED &&
	    strstr(message, "no content hash"),
	    "and a hook this build has no hash for is not run either");
	free(hook.sha256);
}

/* The first line of a file the hook wrote, NUL-terminated, or NULL. */
static char *first_line_of(const char *path)
{
	FILE  *file = fopen(path, "rb");
	char  *text;
	size_t got;

	if (!file) {
		return NULL;
	}
	text = calloc(1u, 512u);
	if (!text) {
		(void)fclose(file);
		return NULL;
	}
	got = fread(text, 1u, 511u, file);
	text[got] = '\0';
	(void)fclose(file);
	return text;
}

/*
 * The phase's own variable reaches the hook.
 *
 * **Section 5.2 fixes `NCFG_ACTION`, `NCFG_BSSID` and `NCFG_URL` the way it
 * fixes `NCFG_ADDR`**, so a hook written against one is the same contract. The
 * reconcile runner took them as an argument and dropped them for several
 * waves, because `ncfg_hook_env_t` had four fixed members and nowhere to put a
 * name it did not know -- so a `roam` hook read `$NCFG_BSSID` and got nothing,
 * and nothing said so (doc/journal.md 10.291).
 *
 * Driven through a real script, because that is the only thing that can say
 * what a child's environment held.
 */
static void the_phase_s_own_variable_reaches_the_hook(const char *dir)
{
	ncfg_hook_ref_t hook;
	ncfg_hook_env_t env;
	char            path[600];
	char            marker[600];
	char            body[1024];
	char           *said;

	(void)snprintf(marker, sizeof(marker), "%s/bssid", dir);
	(void)snprintf(body, sizeof(body),
	    "printf '%%s|%%s\\n' \"${NCFG_BSSID-unset}\" \"${NCFG_IFACE-unset}\" > %s", marker);
	if (!write_hook(dir, body, &hook, path, sizeof(path))) {
		check(0, "a hook that records the phase's own variable");
		return;
	}
	hook.phase = NCFG_HOOK_PHASE_ROAM;
	memset(&env, 0, sizeof(env));
	env.iface = "wlan0";
	env.variable = "NCFG_BSSID";
	env.value = "aa:bb:cc:dd:ee:ff";
	(void)unlink(marker);
	check(ncfg_hook_run(&hook, &env, path, sizeof(path)) == NCFG_HOOK_OK,
	    "a roam hook runs");
	said = first_line_of(marker);
	check(said && strncmp(said, "aa:bb:cc:dd:ee:ff|wlan0", 23u) == 0,
	    "  and is told which access point, beside the names it always gets");
	free(said);

	/*
	 * **Absent sets nothing**, which is the rule the four fixed members
	 * follow and the reason a script may test `[ -n "$NCFG_BSSID" ]`. Both
	 * halves are needed: a name with no value would set an empty variable,
	 * which is the one answer the rule forbids.
	 */
	env.variable = "NCFG_BSSID";
	env.value = NULL;
	(void)unlink(marker);
	(void)ncfg_hook_run(&hook, &env, path, sizeof(path));
	said = first_line_of(marker);
	check(said && strncmp(said, "unset|", 6u) == 0,
	    "  and a name with no value sets nothing rather than an empty string");
	free(said);
	free(hook.sha256);

	/*
	 * **The filter on the phase's own name is not asserted here, and that is
	 * a recorded limit rather than an omission.** `is_ours` drops an
	 * inherited `NCFG_BSSID` so the daemon's own environment cannot shadow
	 * what the phase is saying, and three ways of checking it were tried and
	 * all three passed with the filter deleted:
	 *
	 *   * reading `$NCFG_BSSID` -- with both entries present the shell
	 *     resolves to the later one, which is netcfgd's, so the value is
	 *     right either way;
	 *   * counting with `env` -- a POSIX shell imports its environment into
	 *     variables on startup and keeps one per name, so the duplicate is
	 *     gone before `env` runs;
	 *   * counting off `/proc/self/environ` -- which did not see netcfgd's
	 *     entry at all from inside the script, so it separates nothing.
	 *
	 * A hook is a shell script, and a shell collapses duplicates before
	 * anything in it can look. Where the filter does change an answer is a
	 * hook that is **not** a shell script: `getenv` returns the first match
	 * and the inherited entry is first. Nothing in this suite execs one, so
	 * the property is real, argued where the code is, and unobserved.
	 */
}

/*
 * A hook that finishes inside its bound succeeds, and is told what it needs.
 *
 * The control for the timeout below: without it, a bound that killed
 * everything would look exactly like a bound that worked. It also checks the
 * environment, because section 5.2 fixes those names as a contract -- a hook
 * written against them keeps working, and one that stopped being told its
 * interface would fail in a way no test of the outcome could see.
 */
static void a_prompt_hook_succeeds_and_is_told_its_phase(const char *dir)
{
	ncfg_hook_ref_t hook;
	ncfg_hook_env_t env;
	char            path[320];
	char            message[NCFG_ERROR_MAX];
	char            marker[320];
	char            body[512];
	FILE           *file;
	char            said[256];

	(void)snprintf(marker, sizeof(marker), "%s/said", dir);
	(void)snprintf(body, sizeof(body),
	    "printf '%%s %%s %%s' \"$NCFG_IFACE\" \"$NCFG_PHASE\" \"$NCFG_ADDR\" > %s", marker);
	if (!write_hook(dir, body, &hook, path, sizeof(path))) {
		check(0, "a hook that finishes inside its bound succeeds");
		check(0, "and is told its interface, its phase and the address in play");
		return;
	}
	hook.phase = NCFG_HOOK_PHASE_LEASE;
	memset(&env, 0, sizeof(env));
	env.iface = "eth0";
	env.addr = "10.0.0.5/24";
	message[0] = '\0';
	check(ncfg_hook_run(&hook, &env, message, sizeof(message)) == NCFG_HOOK_OK,
	    "a hook that finishes inside its bound succeeds");

	said[0] = '\0';
	file = fopen(marker, "rb");
	if (file) {
		size_t got = fread(said, 1u, sizeof(said) - 1u, file);

		said[got] = '\0';
		fclose(file);
	}
	if (strcmp(said, "eth0 lease 10.0.0.5/24") != 0) {
		printf("  the hook was told: `%s`\n", said);
	}
	check(strcmp(said, "eth0 lease 10.0.0.5/24") == 0,
	    "and is told its interface, its phase and the address in play");
	free(hook.sha256);
	(void)remove(marker);
}

/*
 * What the hook started dies with it.
 *
 * This is the defect the first version of the timeout had, found by looking for
 * orphans after a suite that reported success: a hook is a script, a background
 * `sleep` inside it is a *grandchild*, and killing the shell left the sleep
 * running and reparented to init. The daemon stopped waiting; the work it was
 * waiting for carried on.
 *
 * The child records its own child's pid and this asserts that pid is gone
 * afterwards -- read from `/proc`, because `kill -0` calls a zombie alive and a
 * reaped-by-init grandchild is exactly where that lies.
 *
 * **Five seconds rather than the Rust's three hundred.** The bound under test
 * is one second, so five is well outside it and reproduces the defect exactly;
 * what it also does is make a regression in the group kill leave something that
 * goes away on its own rather than a process this suite orphaned for five
 * minutes on somebody's workstation.
 */
static void a_hooks_own_children_are_killed_with_it(const char *dir)
{
	ncfg_hook_ref_t hook;
	ncfg_hook_env_t env;
	char            path[320];
	char            message[NCFG_ERROR_MAX];
	char            pidfile[320];
	char            body[512];
	char            proc[64];
	FILE           *file;
	long            pid = 0;
	int             alive = 1;
	int             look;

	(void)snprintf(pidfile, sizeof(pidfile), "%s/child.pid", dir);
	(void)snprintf(body, sizeof(body), "sleep 5 &\necho $! > %s\nwait", pidfile);
	if (!write_hook(dir, body, &hook, path, sizeof(path))) {
		check(0, "a hook that outstays its bound is killed, and the phase decides");
		check(0, "and what the hook started dies with it");
		return;
	}
	/* `post_up`, so the outcome is `Noted`: the same bound in a veto phase is
	 * the same mechanism, and the phase split is checked on its own above. */
	hook.phase = NCFG_HOOK_PHASE_POST_UP;
	memset(&env, 0, sizeof(env));
	env.iface = "eth0";
	message[0] = '\0';
	check(ncfg_hook_run_within(&hook, &env, 1u, message, sizeof(message)) == NCFG_HOOK_NOTED &&
	    strstr(message, "did not finish within 1s"),
	    "a hook that outstays its bound is killed, and the phase decides");

	file = fopen(pidfile, "rb");
	if (file) {
		if (fscanf(file, "%ld", &pid) != 1) {
			pid = 0;
		}
		fclose(file);
	}
	/* The group signal is delivered before `ncfg_hook_run` returns, but the
	 * kernel reaping is not instantaneous. Poll briefly rather than assert
	 * once, and bound the polling. */
	(void)snprintf(proc, sizeof(proc), "/proc/%ld/cmdline", pid);
	for (look = 0; pid > 0 && look < 200; look++) {
		struct timespec tick;
		FILE           *entry = fopen(proc, "rb");
		char            line[64];
		size_t          got = 0;

		if (entry) {
			got = fread(line, 1u, sizeof(line), entry);
			fclose(entry);
		}
		if (!entry || got == 0) {
			alive = 0;
			break;
		}
		tick.tv_sec = 0;
		tick.tv_nsec = 10L * 1000000L;
		(void)nanosleep(&tick, NULL);
	}
	if (alive) {
		printf("  the hook's child %ld outlived the hook\n", pid);
	}
	check(pid > 0 && !alive, "and what the hook started dies with it");
	free(hook.sha256);
	(void)remove(pidfile);
}

/* The four checks above share one directory, made and removed by name. */
static void the_hook_runner(void)
{
	char dir[256];
	char script[320];

	if (!tempdir_make("apply-hook", dir, sizeof(dir))) {
		check(0, "a directory for the hook checks");
		return;
	}
	a_changed_hook_does_not_run(dir);
	the_phase_s_own_variable_reaches_the_hook(dir);
	a_prompt_hook_succeeds_and_is_told_its_phase(dir);
	a_hooks_own_children_are_killed_with_it(dir);
	/*
	 * By name, never by pattern: this directory holds only what these checks
	 * wrote, and each of those is named here.
	 *
	 * **`bssid` was not, and `rmdir`'s answer was thrown away**, so the
	 * directory survived every run -- 111 of them by the time anybody looked,
	 * each holding that one marker, while the suite reported that everything
	 * passed. `tempdir_gone` returns whether the directory went, and this
	 * asserts on it: `rmdir` refuses a directory with anything left in it, so
	 * the check says "these checks removed everything they made" rather than
	 * "these checks called rmdir".
	 */
	(void)snprintf(script, sizeof(script), "%s/hook.sh", dir);
	(void)remove(script);
	(void)snprintf(script, sizeof(script), "%s/bssid", dir);
	(void)remove(script);
	check(tempdir_gone(dir), "and the hook checks leave nothing behind");
}

/* ------------------------------------------------------------------------ *
 * The seam itself
 * ------------------------------------------------------------------------ */

/* Every entry point survives being handed nothing, because a library that
 * segmentation faults on a NULL is a daemon that dies holding CAP_NET_ADMIN. */
static void nothing_here_falls_over_on_an_empty_argument(void)
{
	ncfg_journal_t  journal;
	ncfg_executor_t executor;
	recorder_t      recorder;
	ncfg_buf_t      buf;
	char            message[NCFG_ERROR_MAX];

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	ncfg_journal_free(&journal);
	ncfg_journal_free(&journal);
	ncfg_journal_init(&journal);
	ncfg_journal_push(&journal, NULL);
	ncfg_buf_init(&buf, 0);
	message[0] = '\0';
	check(!ncfg_apply(NULL, &executor, &journal, message, sizeof(message)) &&
	    !ncfg_apply_supported(NULL, message, sizeof(message)) &&
	    ncfg_apply_revert(NULL, &journal, &executor) == 0u &&
	    !ncfg_journal_write(NULL, &buf, message, sizeof(message)) &&
	    ncfg_journal_succeeded(&journal) && ncfg_journal_done(&journal) == 0u,
	    "every entry point answers rather than falling over on nothing");
	ncfg_buf_free(&buf);
	ncfg_journal_free(&journal);
	ncfg_kernel_free(NULL);
}


/* ------------------------------------------------------------------------ *
 * What an apply did, folded into the ownership record
 * ------------------------------------------------------------------------ */

/*
 * WHY THIS IS THE SECTION THE DAEMON'S GUARD TURNED ON
 *   `owned.json` is not a log. Every entry in it is netcfgd's answer to "may I
 *   take this away?", and that answer is what `ncfg_ownership_may_remove`
 *   gates every teardown on. Until this landed the answer was no, for ever,
 *   about every object an apply installed -- and about a link the kernel mark
 *   could not rescue either.
 *
 *   None of it needs a kernel: the fold is a function of the plan and the
 *   journal, so the recorder produces the journal and a directory this test
 *   made holds the file.
 */

/* One op, built on the stack, with no inverse. */
static void put(ncfg_plan_t *plan, const ncfg_op_t *op)
{
	ncfg_reason_t reason;

	memset(&reason, 0, sizeof(reason));
	reason.field = "fixture";
	(void)ncfg_plan_add(plan, op, &reason, NULL, 0, NULL);
}

static void addr_op(ncfg_op_t *op, int kind, const char *iface, const char *addr)
{
	memset(op, 0, sizeof(*op));
	op->kind = kind;
	if (kind == NCFG_OP_ADDR_ADD) {
		op->u.addr_add.iface = iface;
		op->u.addr_add.addr = addr;
	} else {
		op->u.addr_del.iface = iface;
		op->u.addr_del.addr = addr;
	}
}

/* The record as it is on disk, read back through the module that writes it. */
static int read_back(const char *run_dir, ncfg_owned_state_t *out)
{
	char message[NCFG_ERROR_MAX];

	message[0] = '\0';
	memset(out, 0, sizeof(*out));
	return ncfg_owned_read(run_dir, out, message, sizeof(message));
}

static int has_string(char *const *list, size_t count, const char *wanted)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (list[at] && strcmp(list[at], wanted) == 0) {
			return 1;
		}
	}
	return 0;
}

static const ncfg_owned_object_t *object_named(const ncfg_owned_object_t *list, size_t count,
    const char *interface, const char *key)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (list[at].interface && list[at].key &&
		    strcmp(list[at].interface, interface) == 0 && strcmp(list[at].key, key) == 0) {
			return &list[at];
		}
	}
	return NULL;
}

/*
 * Only what reached the machine is claimed.
 *
 * The three outcomes are the subject rather than the one: an action that failed
 * or never ran changed nothing, and a record claiming it would have netcfgd
 * withdraw an address it never installed. So the recorder is told to fail in
 * the middle of a plan of four, and the file afterwards holds exactly the two
 * that ran.
 */
static void only_what_ran_is_claimed(char *run_dir)
{
	ncfg_plan_t       *plan;
	ncfg_executor_t    executor;
	recorder_t         recorder;
	ncfg_journal_t     journal;
	ncfg_owned_state_t owned;
	ncfg_op_t          op;
	ncfg_route_t       route;
	char               message[NCFG_ERROR_MAX];

	message[0] = '\0';
	plan = ncfg_plan_new(message, sizeof(message));
	if (!plan) {
		check(0, "only the actions that ran are claimed in owned.json");
		return;
	}
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_CREATE;
	op.u.link_create.name = "br0";
	put(plan, &op);
	addr_op(&op, NCFG_OP_ADDR_ADD, "br0", "10.0.0.1/24");
	put(plan, &op);
	/* The third fails, so this and the fourth change nothing. */
	addr_op(&op, NCFG_OP_ADDR_ADD, "br0", "10.0.0.2/24");
	put(plan, &op);
	memset(&route, 0, sizeof(route));
	route.destination = LIT("default");
	route.via = LIT("10.0.0.254");
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_ROUTE_ADD;
	op.u.route.iface = "br0";
	op.u.route.route = &route;
	put(plan, &op);

	recorder_init(&recorder, &executor);
	recorder.fail_at = 2;
	recorder.failure = "the double was told to fail here";
	ncfg_journal_init(&journal);
	message[0] = '\0';
	(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));

	message[0] = '\0';
	check(ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, NULL, message, sizeof(message)),
	    "what an apply did is folded into owned.json");
	if (read_back(run_dir, &owned)) {
		check(has_string(owned.created_links, owned.created_link_count, "br0"),
		    "  the link it created is netcfgd's, so netcfgd may take it down again");
		check(object_named(owned.addresses, owned.address_count, "br0",
		    "10.0.0.1/24") != NULL,
		    "  and the address that went on before the failure is claimed");
		check(object_named(owned.addresses, owned.address_count, "br0",
		    "10.0.0.2/24") == NULL,
		    "  the one whose action failed is not claimed");
		check(owned.route_count == 0u,
		    "  and neither is the route that never ran at all");
		{
			const ncfg_owned_object_t *one = object_named(owned.addresses,
			    owned.address_count, "br0", "10.0.0.1/24");

			check(one && one->origin == (int)NCFG_ORIGIN_STATIC,
			    "  an address netcfgd installs is `static`, which every teardown "
			    "gates on");
		}
		ncfg_owned_free(&owned);
	} else {
		check(0, "  the link it created is netcfgd's, so netcfgd may take it down again");
		check(0, "  and the address that went on before the failure is claimed");
		check(0, "  the one whose action failed is not claimed");
		check(0, "  and neither is the route that never ran at all");
		check(0, "  an address netcfgd installs is `static`, which every teardown "
		    "gates on");
	}
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

/*
 * A revert takes the claims back.
 *
 * `ncfg_apply_revert` marks every record whose inverse ran, and the same fold
 * run again folds the **inverse** for those -- so an address a window installed
 * stops being netcfgd's the moment it is withdrawn. Without it the file would
 * go on claiming every object a window that closed unconfirmed has given back,
 * and netcfgd would believe it owns an address that is not there.
 *
 * Driven on the record written by the check above, which is what makes it a
 * removal rather than an empty file that happens to look right. And the second
 * fold re-folds the first check's records, which is the idempotence the
 * arrangement depends on: it is asserted rather than assumed, by checking that
 * what the revert did not touch is still there afterwards.
 */
static void a_revert_takes_the_claims_back(char *run_dir)
{
	ncfg_plan_t       *plan;
	ncfg_executor_t    executor;
	recorder_t         recorder;
	ncfg_journal_t     journal;
	ncfg_owned_state_t owned;
	ncfg_op_t          op;
	ncfg_op_t          inverse;
	ncfg_reason_t      reason;
	char               message[NCFG_ERROR_MAX];

	message[0] = '\0';
	plan = ncfg_plan_new(message, sizeof(message));
	if (!plan) {
		check(0, "a revert takes back what the apply claimed");
		return;
	}
	memset(&reason, 0, sizeof(reason));
	reason.field = "fixture";
	addr_op(&op, NCFG_OP_ADDR_ADD, "br0", "10.0.0.9/24");
	addr_op(&inverse, NCFG_OP_ADDR_DEL, "br0", "10.0.0.9/24");
	(void)ncfg_plan_add(plan, &op, &reason, NULL, 0, &inverse);

	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));
	message[0] = '\0';
	(void)ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, NULL, message, sizeof(message));
	if (read_back(run_dir, &owned)) {
		check(object_named(owned.addresses, owned.address_count, "br0",
		    "10.0.0.9/24") != NULL,
		    "an address a window installed is claimed while the window is open");
		ncfg_owned_free(&owned);
	} else {
		check(0, "an address a window installed is claimed while the window is open");
	}

	check(ncfg_apply_revert(plan, &journal, &executor) == 1u, "  the window closes unconfirmed");
	message[0] = '\0';
	(void)ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, NULL, message, sizeof(message));
	if (read_back(run_dir, &owned)) {
		check(object_named(owned.addresses, owned.address_count, "br0",
		    "10.0.0.9/24") == NULL,
		    "  and the claim leaves with the address the revert withdrew");
		/* And nothing else moved: the earlier check's records are untouched,
		 * which is what a fold that only ever adds could not promise. */
		check(has_string(owned.created_links, owned.created_link_count, "br0"),
		    "  while what the revert did not touch is still netcfgd's");
		ncfg_owned_free(&owned);
	} else {
		check(0, "  and the claim leaves with the address the revert withdrew");
		check(0, "  while what the revert did not touch is still netcfgd's");
	}
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

/*
 * The rules that are not "add a name to a list".
 *
 * Each of these is a rule the Rust wrote down once and this port had to spell
 * again, and each is the kind that is wrong in a direction nobody notices:
 *
 *   * switching a sysctl **off** drops the record rather than storing false --
 *     the question is "is this ours to undo", and once undone the answer is no;
 *   * `accept_ra`'s off is the value `1`, the kernel's own default (0073), not
 *     false -- so a write of 1 must drop the record and a write of 2 must keep
 *     it;
 *   * a deleted link stops being netcfgd's, because a record outliving its
 *     device is a claim on whatever next takes that name;
 *   * an event hook remembers what it was told, once per interface and phase,
 *     and only for the two phases that carry a value.
 *
 * Driven against `ncfg_owned_absorb` directly, because what is being checked is
 * one rule per op and a plan would only add noise between the two.
 */
static void the_folding_rules(void)
{
	ncfg_owned_state_t owned;
	ncfg_op_t          op;

	memset(&owned, 0, sizeof(owned));

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_SYSCTL_SET_FORWARDING;
	op.u.forwarding.iface = "eth0";
	op.u.forwarding.enabled = 1;
	(void)ncfg_owned_absorb(&owned, &op);
	check(has_string(owned.forwarding, owned.forwarding_count, "eth0"),
	    "an interface netcfgd switched forwarding on for is recorded");
	op.u.forwarding.enabled = 0;
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.forwarding_count == 0u,
	    "  and switching it back off drops the record rather than storing false");

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_SYSCTL_SET_ACCEPT_RA;
	op.u.accept_ra.iface = "eth0";
	op.u.accept_ra.value = 2;
	(void)ncfg_owned_absorb(&owned, &op);
	check(has_string(owned.accept_ra, owned.accept_ra_count, "eth0"),
	    "accept_ra is recorded where netcfgd set it to 2");
	op.u.accept_ra.value = 1;
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.accept_ra_count == 0u,
	    "  and handing the interface back is the value 1, not false (0073)");

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_QDISC_SET;
	op.u.qdisc.iface = "eth0";
	(void)ncfg_owned_absorb(&owned, &op);
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_QDISC_RESET;
	op.u.iface.iface = "eth0";
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.qdisc_count == 0u, "a qdisc set and then reset leaves no claim behind");

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_CREATE;
	op.u.link_create.name = "br0";
	(void)ncfg_owned_absorb(&owned, &op);
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.created_link_count == 1u,
	    "a link created twice is recorded once, so folding a journal again is safe");
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_DELETE;
	op.u.named.name = "br0";
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.created_link_count == 0u,
	    "  and deleting it takes the record away, so the name is nobody's claim");

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_HOOK_RUN;
	op.u.hook.iface = "eth0";
	op.u.hook.phase = (int)NCFG_HOOK_PHASE_LEASE;
	op.u.hook.path = "/run/lease";
	op.u.hook.value = "10.0.0.5/24";
	(void)ncfg_owned_absorb(&owned, &op);
	op.u.hook.value = "10.0.0.6/24";
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.hook_state_count == 1u && owned.hook_state[0].value &&
	    strcmp(owned.hook_state[0].value, "10.0.0.6/24") == 0,
	    "a hook remembers what it was told last, one record per interface and phase");
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_HOOK_RUN;
	op.u.hook.iface = "eth0";
	op.u.hook.phase = (int)NCFG_HOOK_PHASE_PRE_UP;
	op.u.hook.path = "/run/pre";
	check(ncfg_owned_absorb(&owned, &op) && owned.hook_state_count == 1u,
	    "  and a lifecycle phase carries no value, so it remembers nothing");
	/*
	 * **With a value on it, which the planner never puts there.** Checked
	 * anyway, because the phase test and the value test are two rules and a
	 * fixture that only ever exercises the second cannot tell them apart: the
	 * record's own type says `lease` and `carrier` are the two phases that
	 * have a value, and the two things that read it compare nothing else. A
	 * row for a third phase would be one nobody ever looks at and one nothing
	 * ever takes out.
	 */
	op.u.hook.value = "up";
	check(ncfg_owned_absorb(&owned, &op) && owned.hook_state_count == 1u,
	    "  and a value on a phase that has none is not remembered either");

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_BACKEND_START;
	op.u.backend.kind = (int)NCFG_BACKEND_DHCP4;
	op.u.backend.iface = "eth0";
	(void)ncfg_owned_absorb(&owned, &op);
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.backend_restart_count == 1u && owned.backend_restarts[0].count == 2,
	    "a backend started twice without staying up is counted twice (0079)");
	/*
	 * **The tally and the list are two answers to two questions**, and the
	 * second is the one the whole observation hangs off: `observed.backends`
	 * is filled from this record and from nowhere else, so a start that
	 * counted a restart and recorded no backend left six observation passes
	 * with an empty list to walk (doc/journal.md 10.214).
	 */
	check(owned.backend_count == 1u && owned.backends[0].kind == (int)NCFG_BACKEND_DHCP4 &&
	    owned.backends[0].interface && strcmp(owned.backends[0].interface, "eth0") == 0,
	    "  and the backend itself is in the record, once for two starts");
	check(owned.backend_count == 1u && owned.backends[0].running,
	    "  as running, which is netcfgd's memory of having started it (0078)");
	check(owned.backend_count == 1u && !owned.backends[0].answering.has,
	    "  and answering absent, because nothing asked it anything");
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_BACKEND_START;
	op.u.backend.kind = (int)NCFG_BACKEND_DHCP6;
	op.u.backend.iface = "eth0";
	check(ncfg_owned_absorb(&owned, &op) && owned.backend_count == 2u,
	    "  a second kind on one interface is a second backend, not the same one");
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_BACKEND_STOP;
	op.u.backend.kind = (int)NCFG_BACKEND_DHCP4;
	op.u.backend.iface = "eth0";
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.backend_restart_count == 1u &&
	    owned.backend_restarts[0].kind == (int)NCFG_BACKEND_DHCP6,
	    "  and a deliberate stop clears that count, the document having stopped asking");
	check(owned.backend_count == 1u && owned.backends[0].kind == (int)NCFG_BACKEND_DHCP6,
	    "  and takes that backend out, leaving the other kind alone");
	/*
	 * **The absence is the claim.** A record that outlived the daemon it
	 * describes would have netcfgd believe it may stop whatever next answers
	 * on that interface -- `link.delete`'s rule, one layer up.
	 */
	(void)ncfg_owned_absorb(&owned, &op);
	check(owned.backend_count == 1u,
	    "  and stopping one that is already gone is nothing, so a journal folds twice");

	/*
	 * `dns.apply` records nothing, and that is decided rather than missed.
	 * The executor delivers every scope its context carries whatever this op
	 * names, so the op is not the effect -- `apply.h` has the argument, and
	 * this pins the behaviour so that a wave which closes it has to come here.
	 */
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_DNS_APPLY;
	op.u.dns.scope = "globals";
	check(ncfg_owned_absorb(&owned, &op) && owned.dns_count == 0u,
	    "a dns.apply folds nothing, being the one op that is not its own effect");

	ncfg_owned_free(&owned);
}

/* A plan that changed nothing does not rewrite the file. */
/* A document whose `globals` block has a DNS policy of its own, which
 * `planfix_document`'s does not -- half the point here is that the host scope
 * and an interface's are two entries rather than one. */
static ncfg_document_t *dns_document(void)
{
	char             text[4096];
	char             message[NCFG_ERROR_MAX];
	ncfg_document_t *document;

	(void)snprintf(text, sizeof(text),
	    "{\"schema_version\":{\"major\":1,\"minor\":1},\"generated_by\":\"apply_test\","
	    "\"globals\":{\"dns\":{\"mode\":\"resolved\","
	    "\"servers\":[{\"addr\":\"9.9.9.9\"}]}},"
	    "\"devices\":[{\"name\":\"eth0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"eth0\","
	    "\"addressing\":[{\"source\":\"static\",\"address\":\"10.0.0.2/24\"}],"
	    "\"dns\":{\"mode\":\"resolved\","
	    "\"servers\":[{\"addr\":\"10.0.0.53\",\"port\":5353,\"sni\":\"dns.lan\"}],"
	    "\"search\":[\"lan.example\"],"
	    "\"domains\":[{\"suffix\":\"lan.example\",\"exclusive\":true}],"
	    "\"dnssec\":\"yes\",\"transport\":\"tls\"}}],"
	    "\"networks\":[]}");
	message[0] = '\0';
	document = ncfg_document_read(text, strlen(text), message, sizeof(message));
	if (!document) {
		printf("  fixture document did not read: %s\n", message);
	}
	return document;
}

static const ncfg_applied_dns_t *applied_named(const ncfg_owned_state_t *owned, const char *scope)
{
	size_t at;

	for (at = 0; at < owned->dns_count; at++) {
		if (owned->dns[at].scope && strcmp(owned->dns[at].scope, scope) == 0) {
			return &owned->dns[at];
		}
	}
	return NULL;
}

static int plans_a_delivery(const ncfg_plan_t *plan)
{
	size_t at;

	for (at = 0; at < plan->action_count; at++) {
		if (plan->actions[at].op.kind == NCFG_OP_DNS_APPLY) {
			return 1;
		}
	}
	return 0;
}

/*
 * What a delivery is written down as, and what that is for.
 *
 * **The second plan is the subject, not the file.** `observed.dns` is filled
 * from this record and from nowhere else, so while nothing wrote it the
 * planner compared every scope it wanted against an empty list and emitted a
 * `dns.apply` on every pass for ever -- plan idempotence failing with the
 * machine already changed. So the last two checks plan twice against the same
 * document: once with the record this fold wrote and once with nothing, and
 * they have to disagree.
 *
 * The scope list is the executor's, not the op's: one `dns.apply` names
 * `globals` and both scopes are recorded, because a delivery writes the
 * resolver file whole.
 */
static void what_a_delivery_is_recorded_as(char *run_dir)
{
	static const int done[] = { NCFG_OUTCOME_DONE };
	static const int failed[] = { NCFG_OUTCOME_FAILED };
	ncfg_document_t        *document = dns_document();
	ncfg_dns_scopes_t      *scopes;
	const ncfg_dns_scope_t *items;
	size_t                  count = 0;
	ncfg_plan_t            *plan;
	ncfg_journal_t          journal;
	ncfg_owned_state_t      owned;
	ncfg_op_t               op;
	char                    message[NCFG_ERROR_MAX];

	if (!document) {
		check(0, "what a delivery is recorded as");
		return;
	}
	message[0] = '\0';
	scopes = ncfg_dns_scopes_of(document, NULL, message, sizeof(message));
	items = ncfg_dns_scopes_items(scopes, &count);
	check(count == 2u, "the fixture has a host scope and an interface's");
	message[0] = '\0';
	plan = ncfg_plan_new(message, sizeof(message));
	if (!plan || !scopes) {
		check(0, "a plan carrying one delivery");
		ncfg_dns_scopes_free(scopes);
		ncfg_document_free(document);
		ncfg_plan_free(plan);
		return;
	}
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_DNS_APPLY;
	op.u.dns.scope = "globals";
	op.u.dns.policy = items[0].policy;
	put(plan, &op);

	journal_of(&journal, plan, done);
	message[0] = '\0';
	check(ncfg_apply_record(run_dir, plan, &journal, items, count, NULL, message, sizeof(message)),
	    "what a delivery delivered is folded into owned.json");
	if (read_back(run_dir, &owned)) {
		const ncfg_applied_dns_t *eth0 = applied_named(&owned, "eth0");

		check(owned.dns_count == 2u && applied_named(&owned, "globals") != NULL &&
		        eth0 != NULL,
		    "  both scopes are recorded, not the one the op named");
		check(eth0 && eth0->policy.server_count == 1u && eth0->policy.servers[0].addr &&
		        strcmp(eth0->policy.servers[0].addr, "10.0.0.53") == 0,
		    "  with the servers that were delivered");
		/* The four a hand-written copy is likeliest to drop, and every one of
		 * them is a field the planner compares: a policy that read back
		 * without them would be called different on every pass. */
		check(eth0 && eth0->policy.server_count == 1u &&
		        eth0->policy.servers[0].port.has &&
		        eth0->policy.servers[0].port.value == 5353 &&
		        eth0->policy.servers[0].sni &&
		        strcmp(eth0->policy.servers[0].sni, "dns.lan") == 0,
		    "  a server's port and SNI survive the round trip");
		check(eth0 && eth0->policy.dnssec.has &&
		        eth0->policy.dnssec.value == (int64_t)NCFG_DNSSEC_YES &&
		        eth0->policy.transport.has &&
		        eth0->policy.transport.value == (int64_t)NCFG_DNS_TRANSPORT_TLS,
		    "  and so do dnssec and transport");
		check(eth0 && eth0->policy.search_count == 1u && eth0->policy.domain_count == 1u &&
		        eth0->policy.domains[0].exclusive,
		    "  and the search list and the routing domains");
		{
			ncfg_observed_t *blank = observed_of("\"links\":[]");
			ncfg_observed_t *knowing = observed_of("\"links\":[]");
			ncfg_plan_t     *again;
			ncfg_plan_t     *ignorant;

			/* Moved rather than copied, which is what `observe/current.c`
			 * does with this member for the same reason: the record owns the
			 * policies and the observation is about to. */
			if (knowing) {
				knowing->dns = owned.dns;
				knowing->dns_count = owned.dns_count;
				owned.dns = NULL;
				owned.dns_count = 0;
			}
			message[0] = '\0';
			again = knowing ? ncfg_plan_build(document, knowing, NULL, message,
			    sizeof(message)) : NULL;
			ignorant = blank ? ncfg_plan_build(document, blank, NULL, message,
			    sizeof(message)) : NULL;
			check(again && !plans_a_delivery(again),
			    "  and a second plan against it asks for no delivery at all");
			check(ignorant && plans_a_delivery(ignorant),
			    "  which the same plan against an empty record does ask for");
			ncfg_plan_free(again);
			ncfg_plan_free(ignorant);
			ncfg_observed_free(knowing);
			ncfg_observed_free(blank);
		}
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	/*
	 * A caller with no list leaves the record alone rather than emptying it.
	 * Emptying would be the failure this whole path exists to close, arrived
	 * at from the other side: the next plan would ask for a delivery again.
	 */
	journal_of(&journal, plan, done);
	message[0] = '\0';
	(void)ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, NULL, message, sizeof(message));
	if (read_back(run_dir, &owned)) {
		check(owned.dns_count == 2u,
		    "a fold with no scope list leaves the delivered scopes alone");
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	/* And an action that did not reach the machine delivered nothing, so the
	 * record still says what the last delivery said. */
	journal_of(&journal, plan, failed);
	message[0] = '\0';
	(void)ncfg_apply_record(run_dir, plan, &journal, items, 1u, NULL, message, sizeof(message));
	if (read_back(run_dir, &owned)) {
		check(owned.dns_count == 2u,
		    "and a delivery that failed records nothing, not even a shorter list");
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	ncfg_plan_free(plan);
	ncfg_dns_scopes_free(scopes);
	ncfg_document_free(document);
}

static void an_empty_journal_writes_nothing(char *run_dir)
{
	ncfg_plan_t   *plan;
	ncfg_journal_t journal;
	char           message[NCFG_ERROR_MAX];
	char           path[600];
	struct stat    before;
	struct stat    after;

	message[0] = '\0';
	plan = ncfg_plan_new(message, sizeof(message));
	ncfg_journal_init(&journal);
	(void)snprintf(path, sizeof(path), "%s/owned.json", run_dir);
	if (!plan || stat(path, &before) != 0) {
		check(0, "a plan with nothing in it does not rewrite the record");
		ncfg_plan_free(plan);
		return;
	}
	message[0] = '\0';
	check(ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, NULL, message, sizeof(message)) &&
	    stat(path, &after) == 0 && before.st_ino == after.st_ino,
	    "a plan with nothing in it does not rewrite the record");
	ncfg_journal_free(&journal);
	ncfg_plan_free(plan);
}

/*
 * 0079's third clear: a backend the observation found running.
 *
 * **The rule that is not something an apply did**, and the one the port carried
 * without for two waves. Its two neighbours come out of the journal -- a start
 * counts, a stop clears -- and this one comes out of the observation, so there
 * is no fixture for it that does not hand `ncfg_apply_record` one.
 *
 * What it is worth: without it five starts a month apart are counted the same
 * as five in a second, and the sixth is refused on a machine where nothing has
 * gone wrong since. The cap bites and never lifts.
 *
 * **It is safe only because the liveness pass runs first**, which is why
 * `apply.h` held it back. Where `running` was netcfgd's memory of having
 * started something, clearing on it would have cleared every count on every
 * pass and 0079 would have stopped nothing at all.
 */
static void a_backend_seen_running_clears_its_count(char *run_dir)
{
	ncfg_plan_t       *plan;
	ncfg_executor_t    executor;
	recorder_t         recorder;
	ncfg_journal_t     journal;
	ncfg_owned_state_t owned;
	ncfg_observed_t   *running;
	ncfg_observed_t   *dead;
	ncfg_op_t          op;
	char               message[NCFG_ERROR_MAX];
	char               path[600];
	struct stat        before;
	struct stat        after;

	message[0] = '\0';
	plan = ncfg_plan_new(message, sizeof(message));
	running = observed_of("\"backends\":[{\"kind\":\"open_vpn\",\"interface\":\"vpn0\","
	    "\"running\":true}]");
	dead = observed_of("\"backends\":[{\"kind\":\"open_vpn\",\"interface\":\"vpn0\","
	    "\"running\":false}]");
	if (!plan || !running || !dead) {
		check(0, "a backend seen running clears the count that would cap it");
		ncfg_plan_free(plan);
		ncfg_observed_free(running);
		ncfg_observed_free(dead);
		return;
	}

	/* Two starts that did not lead to a live process, which is the state 0079
	 * counts. */
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_BACKEND_START;
	op.u.backend.kind = (int)NCFG_BACKEND_OPENVPN;
	op.u.backend.iface = "vpn0";
	put(plan, &op);
	put(plan, &op);
	recorder_init(&recorder, &executor);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));
	message[0] = '\0';
	check(ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, NULL, message,
	        sizeof(message)),
	    "two starts of a tunnel that will not stay up are recorded");
	if (read_back(run_dir, &owned)) {
		check(owned.backend_restart_count == 1u && owned.backend_restarts[0].count == 2,
		    "  as a count of two, which three more would cap (0079)");
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	/*
	 * A pass on which nothing ran at all, which is every tick of a converged
	 * machine -- and the point: the clear has to fire there or it never fires
	 * for a backend that came up and stayed up.
	 */
	ncfg_journal_init(&journal);
	message[0] = '\0';
	check(ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, running, message,
	        sizeof(message)),
	    "a pass that ran nothing still asks what the observation saw");
	if (read_back(run_dir, &owned)) {
		check(owned.backend_restart_count == 0u,
		    "  and a tunnel found running clears the count, so the cap lifts");
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	/*
	 * **The other half, and it is the one that decides whether 0079 works at
	 * all.** A backend the observation did not find is not a reason to forget
	 * what it did: clearing on anything but `running` is how "never started
	 * again" becomes "started for ever".
	 */
	ncfg_journal_init(&journal);
	put(plan, &op);
	recorder_init(&recorder, &executor);
	message[0] = '\0';
	(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));
	message[0] = '\0';
	(void)ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, dead, message,
	    sizeof(message));
	if (read_back(run_dir, &owned)) {
		check(owned.backend_restart_count == 1u && owned.backend_restarts[0].count == 3,
		    "  a backend the observation says is down keeps its count, and grows it");
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	/*
	 * **The clear goes before the count**, which is the Rust's order and
	 * matters on exactly this pass: one that both saw the tunnel up and
	 * started it again has to leave a count of one, not nought and not four.
	 */
	ncfg_journal_init(&journal);
	recorder_init(&recorder, &executor);
	message[0] = '\0';
	(void)ncfg_apply(plan, &executor, &journal, message, sizeof(message));
	message[0] = '\0';
	(void)ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, running, message,
	    sizeof(message));
	if (read_back(run_dir, &owned)) {
		check(owned.backend_restart_count == 1u && owned.backend_restarts[0].count == 3,
		    "  and a pass that both saw it up and started it again counts the starts "
		    "alone");
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	/*
	 * And the write is still skipped where nothing moved. The read cannot be:
	 * whether a count is there to clear is not knowable without it, and the
	 * lock is the one moment the file and the answer exist together.
	 */
	(void)snprintf(path, sizeof(path), "%s/owned.json", run_dir);
	ncfg_journal_init(&journal);
	message[0] = '\0';
	if (stat(path, &before) == 0) {
		check(ncfg_apply_record(run_dir, plan, &journal, NULL, 0u, dead, message,
		        sizeof(message)) &&
		    stat(path, &after) == 0 && before.st_ino == after.st_ino,
		    "an empty pass whose observation clears nothing does not rewrite the "
		    "record");
	} else {
		check(0, "an empty pass whose observation clears nothing does not rewrite the "
		    "record");
	}
	/*
	 * **And the count is still there, which is the half the inode cannot
	 * say.** A clear that fired for a backend the observation found *down*
	 * would leave this at nought -- and the neighbouring check above would go
	 * red for it too, by rewriting the file, so without this one the sentence
	 * that names the property would stay green while another caught the fault.
	 */
	if (read_back(run_dir, &owned)) {
		check(owned.backend_restart_count == 1u && owned.backend_restarts[0].count == 3,
		    "  the count a down backend kept is still what it was");
		ncfg_owned_free(&owned);
	}
	ncfg_journal_free(&journal);

	ncfg_observed_free(running);
	ncfg_observed_free(dead);
	ncfg_plan_free(plan);
}

/*
 * The journal reaches `<run_dir>/plan.last.json`, and holds what the renderer
 * rendered.
 *
 * **This is the file that answers "where did it stop".** An apply halts at the
 * first failure and marks everything after it skipped; a reconcile has no
 * terminal to print that to, so without this the answer exists nowhere. The
 * bytes themselves are the neighbouring check's subject -- what is asserted
 * here is that they arrive, whole, at the path every reader is pointed at.
 */
static void the_journal_reaches_the_run_directory(const char *run_dir)
{
	char           path[600];
	char           message[NCFG_ERROR_MAX];
	ncfg_journal_t journal;
	ncfg_record_t  record;
	ncfg_buf_t     rendered;
	char          *rendered_text = NULL;
	char          *on_disk;
	size_t         length = 0;
	FILE          *file;
	struct stat    first;
	struct stat    second;

	(void)snprintf(path, sizeof(path), "%s/plan.last.json", run_dir);

	ncfg_journal_init(&journal);
	memset(&record, 0, sizeof(record));
	record.id = 0;
	record.op = "link.up";
	record.interface = "eth0";
	record.outcome = NCFG_OUTCOME_DONE;
	ncfg_journal_push(&journal, &record);
	memset(&record, 0, sizeof(record));
	record.id = 1;
	record.op = "addr.add";
	record.interface = "eth0";
	record.outcome = NCFG_OUTCOME_FAILED;
	record.error = "Cannot assign requested address";
	ncfg_journal_push(&journal, &record);
	memset(&record, 0, sizeof(record));
	record.id = 2;
	record.op = "route.add";
	record.interface = "eth0";
	record.outcome = NCFG_OUTCOME_SKIPPED;
	ncfg_journal_push(&journal, &record);

	ncfg_buf_init(&rendered, 0);
	message[0] = '\0';
	if (ncfg_journal_write(&journal, &rendered, message, sizeof(message))) {
		rendered_text = ncfg_buf_take(&rendered, &length);
	}
	ncfg_buf_free(&rendered);

	message[0] = '\0';
	check(ncfg_apply_write_journal(run_dir, &journal, message, sizeof(message)),
	    "the journal of an apply is written to the run directory");
	on_disk = NULL;
	file = fopen(path, "rb");
	if (file) {
		char   bytes[4096];
		size_t got = fread(bytes, 1u, sizeof(bytes) - 1u, file);

		bytes[got] = '\0';
		on_disk = strdup(bytes);
		(void)fclose(file);
	}
	check(on_disk != NULL, "  at plan.last.json, where every reader is pointed");
	check(on_disk && rendered_text && strcmp(on_disk, rendered_text) == 0,
	    "  holding exactly what the renderer rendered, and no more");
	/* The action that failed, by name, is the whole reason the file exists:
	 * an operator finding a half-configured machine reads this rather than
	 * guessing from the log. */
	check(on_disk && strstr(on_disk, "\"outcome\":\"failed\"") != NULL &&
	    strstr(on_disk, "addr.add") != NULL,
	    "  including which action stopped it, which is what the file is for");
	check(on_disk && strstr(on_disk, "\"outcome\":\"skipped\"") != NULL,
	    "  and what never ran behind it");

	/*
	 * An empty journal is written, where the *fold* beside it deliberately
	 * does not write at all. Not an inconsistency: the record is a claim that
	 * accumulates and must not be rewritten by a pass that did nothing, while
	 * this file answers a question about the last apply -- and "it did
	 * nothing" is that answer rather than the absence of one. A stale journal
	 * left behind would be read as the last apply's, which is the failure.
	 */
	ncfg_journal_free(&journal);
	ncfg_journal_init(&journal);
	check(stat(path, &first) == 0, "  the file is there to be replaced");
	message[0] = '\0';
	check(ncfg_apply_write_journal(run_dir, &journal, message, sizeof(message)) &&
	    stat(path, &second) == 0 && first.st_ino != second.st_ino,
	    "an apply that did nothing replaces it rather than leaving the last one behind");
	free(on_disk);
	on_disk = NULL;
	file = fopen(path, "rb");
	if (file) {
		char   bytes[256];
		size_t got = fread(bytes, 1u, sizeof(bytes) - 1u, file);

		bytes[got] = '\0';
		on_disk = strdup(bytes);
		(void)fclose(file);
	}
	check(on_disk && strcmp(on_disk, "{\"records\":[]}") == 0,
	    "  and what it then holds says so rather than being empty or half a file");
	free(on_disk);

	/*
	 * And it is written under `owned.lock`, which is the fold's lock and is
	 * the one thing here the file's own contents cannot show. Asserted in a
	 * directory nothing has locked yet, so the lock file's existence is this
	 * call's doing and not a leftover: `ncfg_lock_take` creates it, and
	 * nothing else in this test has been near it.
	 *
	 * What the lock buys is ordering between this file and `owned.json` --
	 * they are two halves of one statement about one apply, and two processes
	 * write both.
	 */
	(void)snprintf(path, sizeof(path), "%s/locked", run_dir);
	if (mkdir(path, 0700) == 0) {
		char lock[700];

		message[0] = '\0';
		check(ncfg_apply_write_journal(path, &journal, message, sizeof(message)),
		    "a journal is written into a directory nothing has locked");
		(void)snprintf(lock, sizeof(lock), "%s/owned.lock", path);
		check(stat(lock, &first) == 0,
		    "  and owned.lock is there, so the write went under the fold's own lock");
		(void)unlink(lock);
		(void)snprintf(lock, sizeof(lock), "%s/plan.last.json", path);
		(void)unlink(lock);
		(void)rmdir(path);
	} else {
		check(0, "a directory nothing has locked could be made");
		check(0, "  and owned.lock is there, so the write went under the fold's own lock");
	}
	(void)snprintf(path, sizeof(path), "%s/plan.last.json", run_dir);

	/* The refusals, which are the shape every call in this header has. */
	message[0] = '\0';
	check(!ncfg_apply_write_journal(NULL, &journal, message, sizeof(message)) &&
	    message[0] != '\0', "a write with no run directory is refused with a sentence");
	check(!ncfg_apply_write_journal("", &journal, NULL, 0),
	    "and so is one with an empty one, which would write into the working directory");
	check(!ncfg_apply_write_journal(run_dir, NULL, NULL, 0),
	    "and one with no journal at all");
	/*
	 * A run directory that cannot be made is a failure that is *reported*
	 * rather than a file quietly not written. `state.h` calls the run
	 * directory derived and disposable, which is why every caller logs this
	 * and carries on -- but a caller can only do that if it is told.
	 *
	 * The unwritable path is inside this test's own directory, under a file
	 * rather than a directory, so `mkdir` answers `ENOTDIR`. **A path outside
	 * it would be made rather than refused**: `ncfg_lock_take` creates the
	 * directory it is asked for, which is `ncfg_owned_update`'s behaviour too
	 * -- so a check that handed this an absent absolute path would prove
	 * nothing and would create that path on whoever ran the suite. Found by
	 * writing it the wrong way round first.
	 */
	(void)snprintf(path, sizeof(path), "%s/owned.json/run", run_dir);
	message[0] = '\0';
	check(!ncfg_apply_write_journal(path, &journal, message, sizeof(message)) &&
	    message[0] != '\0',
	    "and a run directory that cannot be made fails loudly rather than silently");

	/*
	 * And the other half of that, which is a different branch entirely: the
	 * lock is taken, the directory is fine, and the **publish** is what fails.
	 * A directory in the file's place is the cheapest way to produce it -- the
	 * rename lands on a directory and cannot -- and it is inside this test's
	 * own tree.
	 *
	 * Worth its own case because the two failures are far apart in the call:
	 * a sabotage that made the write's result be ignored left every other
	 * check here green, this one being the only thing between it and an apply
	 * reporting a journal it did not write.
	 */
	(void)snprintf(path, sizeof(path), "%s/blocked", run_dir);
	if (mkdir(path, 0700) == 0) {
		char occupied[700];

		(void)snprintf(occupied, sizeof(occupied), "%s/plan.last.json", path);
		if (mkdir(occupied, 0700) == 0) {
			message[0] = '\0';
			check(!ncfg_apply_write_journal(path, &journal, message,
			    sizeof(message)) && message[0] != '\0',
			    "a publish that could not happen is reported, not reported as done");
			(void)rmdir(occupied);
		} else {
			check(0, "a directory could be put in the journal's place");
		}
		(void)snprintf(occupied, sizeof(occupied), "%s/owned.lock", path);
		(void)unlink(occupied);
		(void)rmdir(path);
	} else {
		check(0, "a directory could be put in the journal's place");
	}
	(void)snprintf(path, sizeof(path), "%s/plan.last.json", run_dir);
	ncfg_journal_free(&journal);
	free(rendered_text);
}

static void what_an_apply_did_is_recorded(void)
{
	char run_dir[512];

	if (!tempdir_make("apply-owned", run_dir, sizeof(run_dir))) {
		check(0, "a directory for the ownership record");
		return;
	}
	only_what_ran_is_claimed(run_dir);
	a_revert_takes_the_claims_back(run_dir);
	an_empty_journal_writes_nothing(run_dir);
	a_backend_seen_running_clears_its_count(run_dir);
	the_journal_reaches_the_run_directory(run_dir);
	what_a_delivery_is_recorded_as(run_dir);
	the_folding_rules();

	/* Named, never swept: this directory is one this test made, and the two
	 * files in it are the two it wrote. */
	{
		char path[600];

		(void)snprintf(path, sizeof(path), "%s/owned.json", run_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/owned.lock", run_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/plan.last.json", run_dir);
		(void)unlink(path);
		(void)rmdir(run_dir);
	}
}

/* 10.982: one failure said at ERROR, its repeats quieter for ten minutes. */
static void repeated_failure_cases(void)
{
	ncfg_apply_failures_forget();
	check(!ncfg_apply_failure_repeated("wg.set_peers", "wg0", "no name", 1000),
	    "a failure is said the first time");
	check(ncfg_apply_failure_repeated("wg.set_peers", "wg0", "no name", 1005),
	    "and the same one five seconds later is a repeat");
	check(!ncfg_apply_failure_repeated("wg.set_peers", "wg1", "no name", 1005),
	    "the same words about another interface are not");
	check(!ncfg_apply_failure_repeated("wg.set_peers", "wg0", "another reason", 1005),
	    "nor other words about the same one");
	check(ncfg_apply_failure_repeated("wg.set_peers", "wg0", "no name", 1599),
	    "a repeat until ten minutes have passed");
	check(!ncfg_apply_failure_repeated("wg.set_peers", "wg0", "no name", 1600),
	    "and said again at ten minutes");
	check(ncfg_apply_failure_repeated("wg.set_peers", "wg0", "no name", 1601),
	    "counting the ten minutes from then");
	ncfg_apply_failures_forget();
}

int main(void)
{
	repeated_failure_cases();
	/* The suite at `WARNING`: applying now logs every action at `INFO`, and
	 * sixty of them between the check lines is noise nobody reads. The two
	 * cases that are ABOUT the log turn it up and put it back. */
	ncfg_log_accept(NCFG_LOG_WARNING);

	a_plan_is_carried_out_in_the_order_it_was_planned();
	addresses_go_in_before_the_routes_that_need_them();
	the_hook_phases_bracket_a_bring_up();
	the_withdrawal_sits_between_pre_down_and_down();
	the_confirm_window_is_armed_before_anything_it_covers();

	a_failure_stops_the_plan_and_the_rest_is_recorded_as_skipped();
	a_silent_failure_is_still_described();
	an_unfinished_plan_is_refused_rather_than_half_applied();

	what_was_applied_is_on_the_log();
	a_failure_is_on_the_log_as_one();

	only_done_actions_with_an_inverse_are_undone();
	an_optional_failure_leaves_the_rest_of_the_plan_running();
	an_atomic_plan_with_a_prerequisite_missing_does_not_start();
	a_best_effort_plan_skips_what_waits_and_runs_the_rest();
	a_best_effort_plan_does_not_make_room_for_what_cannot_come();
	the_skip_that_makes_no_room_is_on_the_log();
	a_required_failure_still_stops_the_plan();
	which_ops_may_be_left_unmet();
	the_inverses_run_newest_first();
	an_inverse_that_fails_does_not_stop_the_revert();
	a_hook_is_not_undone_and_a_revert_is_not_repeated();

	every_op_is_either_executed_or_refused_by_name();
	a_link_whose_kind_needs_the_models_numbering_is_refused();
	an_op_this_build_cannot_do_fails_its_action();

	the_journal_is_written_as_the_file_carries_it();

	what_an_apply_did_is_recorded();

	a_failure_vetoes_only_in_the_phases_that_can_veto();
	the_hook_runner();

	nothing_here_falls_over_on_an_empty_argument();

	printf("\n%d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
