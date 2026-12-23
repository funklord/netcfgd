/*
 * daemon_node.c -- what the daemon answers an operator of its estate, over
 * fuzznet's remote hop (decision 0311, doc/journal.md 10.685).
 *
 * THE FLEET'S SIMPLE CASE
 *   Every node of one estate does what an authenticated operator of that
 *   estate asks, and each node decides in detail what that is (the holder,
 *   2026-11-03). fuzznet authenticates the operator -- a request reaches this
 *   only from a member of the estate, or from a contact, which is said -- and
 *   this node's `remote` block decides what it may do: the same booleans per
 *   tier (0128) that judged a caller arriving through the agent before.
 *
 * THE VOCABULARY IS THE LOCAL ONE
 *   A request is a line, as on the local socket, so a verb means one thing
 *   wherever it is asked. `get status [FROM]` answers
 *   `ok TOTAL FROM COUNT DIGEST`, a newline, and COUNT bytes of the
 *   observation's JSON from offset FROM: paged, because a remote reply has a
 *   cap this side does not choose, and the status of a busy router is tens of
 *   kilobytes. A caller asks again from FROM + COUNT until it has TOTAL.
 *
 *   DIGEST is of the whole status the page was cut from, so pages of two
 *   statuses are never joined: `client/ncfg_fuzznet.h` says why, and joins
 *   them.
 *
 * Kept apart from `daemon_main.c` so a test can ask it without a node.
 */
#include "main_internal.h"
#include "loop_internal.h"

#include "ncfg/base.h"

#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include "ncfg/buf.h"
#include "ncfg/cli.h"
#include "ncfg/daemon.h"
#include "ncfg/log.h"
#include "ncfg/node.h"
#include "ncfg/observed.h"
#include "ncfg/proto.h"
#include "ncfg_fuzznet.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* How often fuzznet is asked how it is. */
#define STORE_LOOK_SECONDS 10u
/* A problem nobody has fixed is said again, so it does not scroll away. */
#define STORE_SAY_AGAIN_SECONDS 3600u

void ncfg_main_node_problem(const char *run_dir, const char *why)
{
	char  path[1100];
	char  next[1120];
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s/node-problem", run_dir);
	if (!why) {
		(void)unlink(path);
		return;
	}
	(void)snprintf(next, sizeof(next), "%s.new", path);
	file = fopen(next, "w");
	if (!file) {
		return;
	}
	(void)fprintf(file, "why=%s\n", why);
	if (fclose(file) != 0 || rename(next, path) != 0) {
		(void)unlink(next);
	}
}

int ncfg_main_store_trouble(const char *node, char *why, size_t why_size)
{
	const char   *from = strstr(node, " pressure ");
	char          pressure[16];
	char          store[8];
	unsigned long held = 0;
	unsigned long dropped = 0;

	if (!from || sscanf(from, " pressure %15s store %7s held %lu dropped %lu", pressure, store,
	        &held, &dropped) != 4) {
		(void)snprintf(why, why_size, "it does not say how it is");
		return 1;
	}
	if (strcmp(store, "disk") == 0 && strcmp(pressure, "calm") == 0) {
		return 0;
	}
	(void)snprintf(why, why_size, "its store is on %s at pressure %s, %lu row(s) held that a "
	    "stop would lose and %lu dropped", store, pressure, held, dropped);
	return 1;
}

const char *ncfg_main_store_look(ncfg_main_store_watch_t *watch, const char *run_dir,
    uint64_t now)
{
	char node[512];
	char why[256];
	int  trouble;
	size_t got;

	if (watch->looked && now - watch->looked < STORE_LOOK_SECONDS) {
		return NULL;
	}
	watch->looked = now;
	got = ncfg_node_local("get node", node, sizeof(node) - 1u);
	node[got] = '\0';
	trouble = ncfg_main_store_trouble(node, why, sizeof(why));
	if (!trouble) {
		if (watch->said) {
			ncfg_log_emitf("node", NCFG_LOG_NOTE, "fuzznet is on its disk again, and calm");
			ncfg_main_node_problem(run_dir, NULL);
			watch->said = 0;
			return "net-store-ok";
		}
		return NULL;
	}
	if (watch->said && now - watch->said < STORE_SAY_AGAIN_SECONDS) {
		return NULL;
	}
	ncfg_log_emitf("node", NCFG_LOG_ERROR, "fuzznet is in trouble: %s", why);
	ncfg_main_node_problem(run_dir, why);
	watch->said = now;
	return "net-store-bad";
}

/* Whether a setting's answer, `ok WHO VALUE` with the space inside it escaped,
 * holds an address and port that start with ADDRESS. */
static int holds_address(const char *answer, const char *address)
{
	const char  *value = strncmp(answer, "ok ", 3) == 0 ? strchr(answer + 3, ' ') : NULL;
	const size_t length = strlen(address);

	return value && strncmp(value + 1, address, length) == 0 &&
	    (value[1 + length] == '%' || value[1 + length] == '\n' || value[1 + length] == '\0');
}

int ncfg_main_address_due(const char *published, const char *ours, const char *here)
{
	char        wrote[64] = "";
	const char *value;

	if (!here[0] || strncmp(published, "ok ", 3) != 0 || holds_address(published, here)) {
		return 0;
	}
	if (strncmp(published, "ok absent", 9) == 0) {
		return 1;
	}
	value = strncmp(ours, "ok ", 3) == 0 ? strchr(ours + 3, ' ') : NULL;
	if (value) {
		(void)snprintf(wrote, sizeof(wrote), "%.*s", (int)strcspn(value + 1, " \n"), value + 1);
	}
	return wrote[0] && holds_address(published, wrote);
}

/* **By the reading that is good at any time**: this is asked in a procedure, which may run
 * while the node's round waits on another host. Asked as a request then, it had no answer,
 * and a host did not say where it would move to. */
int ncfg_main_address_published(char *out, size_t out_size)
{
	char   said[256];
	char   ours[256];
	size_t length;

	if (!ncfg_node_setting("net/address", said, sizeof(said))) {
		return 0;
	}
	length = strcspn(said, " ");
	if (length == 0u || length >= out_size) {
		return 0;
	}
	memcpy(out, said, length);
	out[length] = '\0';
	/* Set by hand -- a router's outside address -- it is nobody's to move but theirs. */
	return ncfg_node_setting("netcfgd/address", ours, sizeof(ours)) &&
	    strcspn(ours, " ") == length && strncmp(ours, out, length) == 0;
}

/* Where the machine moved to, not said yet. */
static char moved_to[64];

static int publish(const char *here)
{
	char   line[160];
	char   said[512];
	size_t got;

	(void)snprintf(line, sizeof(line), "set setting host netcfgd/address %s", here);
	(void)ncfg_node_local(line, said, sizeof(said));
	(void)snprintf(line, sizeof(line), "set setting host net/address %s %u", here, NCFG_FUZZNET_PORT);
	got = ncfg_node_local(line, said, sizeof(said) - 1u);
	said[got] = '\0';
	return strncmp(said, "ok", 2) == 0;
}

void ncfg_main_address_moved(const char *address)
{
	if (publish(address)) {
		ncfg_log_emitf("node", NCFG_LOG_NOTE, "the estate finds this machine at %s", address);
		moved_to[0] = '\0';
	} else {
		/* In the middle of a round nothing is written; the next tick does it. */
		(void)snprintf(moved_to, sizeof(moved_to), "%s", address);
	}
}

void ncfg_main_address_look(ncfg_main_address_watch_t *watch, const ncfg_together_t *together,
    uint64_t now)
{
	char   here[64] = "";
	char   published[512];
	char   ours[512];
	int    settled;
	size_t got;

	/* **Not said before the change stands** (0349): undone, the hosts are where they were
	 * and the estate would look for each where it was for a minute. */
	if (together && (together->stage == NCFG_TOGETHER_GOING || together->stage == NCFG_TOGETHER_IN_FORCE)) {
		watch->seen[0] = '\0';
		return;
	}

	if (moved_to[0]) {
		char again[sizeof(moved_to)];

		memcpy(again, moved_to, sizeof(again));
		ncfg_main_address_moved(again);
	}
	if (watch->looked && now - watch->looked < STORE_LOOK_SECONDS) {
		return;
	}
	watch->looked = now ? now : 1u;
	if (!ncfg_node_outward_address(here, sizeof(here))) {
		return;
	}
	settled = strcmp(watch->seen, here) == 0;
	(void)snprintf(watch->seen, sizeof(watch->seen), "%s", here);
	if (!settled) {
		return;
	}
	got = ncfg_node_local("get setting host net/address", published, sizeof(published) - 1u);
	published[got] = '\0';
	got = ncfg_node_local("get setting host netcfgd/address", ours, sizeof(ours) - 1u);
	ours[got] = '\0';
	if (!ncfg_main_address_due(published, ours, here)) {
		return;
	}
	if (publish(here)) {
		ncfg_log_emitf("node", NCFG_LOG_NOTE, "the estate finds this machine at %s", here);
	}
}

/* The line, NUL-ended, into `out`: 0 where it does not fit or holds a NUL. */
static int line_of(const char *request, size_t length, char *out, size_t out_size)
{
	if (length >= out_size || memchr(request, '\0', length) != NULL) {
		return 0;
	}
	memcpy(out, request, length);
	out[length] = '\0';
	while (length && (out[length - 1u] == '\n' || out[length - 1u] == '\r')) {
		out[--length] = '\0';
	}
	return 1;
}

static size_t say(char *reply, size_t cap, const char *word, const char *sentence)
{
	int wrote = snprintf(reply, cap, "%s %s\n", word, sentence);

	return wrote > 0 && (size_t)wrote < cap ? (size_t)wrote : 0u;
}

/*
 * The status being read, rendered once and kept while its pages are asked for.
 *
 * A page is under 900 bytes, what one reply line or datagram carries, so a
 * machine with twenty links is forty of them, and each rendered and digested the
 * whole answer again: 60 ms of the daemon for one `ncfg status`, 1.7 s at 400
 * links, paid too by a router a phone asks (project.md 10.1051). **And it keeps
 * a read whole**: where the machine moved between two pages their digests
 * differed and the reader began again, which a long status of a busy machine
 * could do for ever.
 *
 * The first page renders, always, so what is read is never older than the
 * reading of it. Freed with the last page, and a reader that went away in the
 * middle leaves one answer until the next. Every caller is judged before this is
 * looked at, and one that may read the status reads the same one. On the node's
 * loop alone, as every procedure is.
 */
#define STATUS_KEPT_SECONDS 10

static struct {
	ncfg_buf_t text;
	uint64_t   digest;
	time_t     used;
	int        there;
} kept_status;

static void drop_kept_status(void)
{
	if (kept_status.there) {
		ncfg_buf_free(&kept_status.text);
		memset(&kept_status, 0, sizeof(kept_status));
	}
}

/* The status to cut a page from at `from`, in `kept_status`: 1, or 0 with why. */
static int keep_status(const ncfg_observed_t *observed, size_t from, char *err, size_t err_size)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	if (kept_status.there && from > 0u &&
	    now.tv_sec - kept_status.used <= STATUS_KEPT_SECONDS) {
		kept_status.used = now.tv_sec;
		return 1;
	}
	drop_kept_status();
	ncfg_buf_init(&kept_status.text, NCFG_PROTO_MAX_LINE);
	kept_status.there = 1;
	if (!observed || !ncfg_daemon_status_encode(observed, &kept_status.text, err, err_size)) {
		drop_kept_status();
		return 0;
	}
	kept_status.digest = ncfg_status_page_digest(kept_status.text.data, kept_status.text.length);
	kept_status.used = now.tv_sec;
	return 1;
}

/*
 * The status, one page of it, for a caller already identified: `local` the
 * peer of a caller on this machine, judged by the control tiers as the socket
 * judges one; NULL for an operator of the estate, judged by the `remote`
 * block. `args` is the offset, or nothing. Where `escaped_cap` is not 0 the
 * page is also no longer than that once escaped, which is how fuzznet hands a
 * procedure's answer to a local client.
 */
size_t ncfg_main_node_status(const ncfg_main_policy_t *policy, const ncfg_observed_t *observed,
    const ncfg_peer_t *local, const char *args, size_t length, char *reply, size_t cap,
    size_t escaped_cap)
{
	ncfg_proto_request_t asked;
	ncfg_authz_roots_t   roots = ncfg_authz_roots_default();
	ncfg_status_page_t   page;
	char                 line[64];
	char                 err[NCFG_ERROR_MAX];
	const char          *rest = line;
	unsigned long        from = 0;
	size_t               wrote;
	int                  reached;
	int                  allowed;

	if (!policy || !reply || cap == 0u) {
		return 0u;
	}
	if (!line_of(args ? args : "", args ? length : 0u, line, sizeof(line))) {
		return say(reply, cap, "malformed", "`status` takes an offset, or nothing");
	}
	while (*rest == ' ') {
		rest++;
	}
	if (*rest) {
		char *end = NULL;

		if (*rest < '0' || *rest > '9') {
			return say(reply, cap, "malformed", "`status` takes an offset, or nothing");
		}
		from = strtoul(rest, &end, 10);
		if (!end || *end != '\0') {
			return say(reply, cap, "malformed", "`status` takes an offset, or nothing");
		}
	}
	memset(&asked, 0, sizeof(asked));
	asked.kind = NCFG_PROTO_REQ_STATUS;
	err[0] = '\0';
	allowed = local ? ncfg_authz_permitted(&roots, &policy->control, &policy->remote,
	                      NCFG_ARRIVED_LOCAL, local, &asked, err, sizeof(err))
	                : ncfg_authz_check(&roots, &policy->control, &policy->remote,
	                      NCFG_ARRIVED_REMOTE, NULL, &asked, err, sizeof(err));
	if (!allowed) {
		return say(reply, cap, "denied", err);
	}
	if (!observed || !keep_status(observed, (size_t)from, err, sizeof(err))) {
		return say(reply, cap, "error", err[0] ? err : "there is no observation to answer with");
	}
	wrote = ncfg_main_page_of(kept_status.text.data, kept_status.text.length, kept_status.digest,
	    (size_t)from, reply, cap, escaped_cap);
	/* The last page, or one past it: nobody asks for more of this one. */
	reached = wrote > 0u && ncfg_status_page_read(reply, wrote, &page) &&
	    page.from + page.count >= page.total;
	if (reached) {
		drop_kept_status();
	}
	return wrote;
}

size_t ncfg_main_node_events(const ncfg_main_policy_t *policy,
    const ncfg_main_subscribers_t *subscribers, const ncfg_peer_t *local, const char *args,
    size_t length, char *reply, size_t cap, size_t escaped_cap)
{
	ncfg_proto_request_t asked;
	ncfg_authz_roots_t   roots = ncfg_authz_roots_default();
	ncfg_buf_t           lines;
	char                 line[64];
	char                 err[NCFG_ERROR_MAX];
	long                 since = -1;
	unsigned long        from = 0;
	size_t               wrote;

	if (!policy || !reply || cap == 0u) {
		return 0u;
	}
	/* SINCE FROM, or `-` for only where to ask from. */
	if (!line_of(args ? args : "", args ? length : 0u, line, sizeof(line)) ||
	    (line[0] != '-' && sscanf(line, "%ld %lu", &since, &from) != 2)) {
		return say(reply, cap, "malformed", "`eventlog` takes SINCE FROM, or `-`");
	}
	/* What may read the status may read what it says happened. */
	memset(&asked, 0, sizeof(asked));
	asked.kind = NCFG_PROTO_REQ_STATUS;
	err[0] = '\0';
	if (!(local ? ncfg_authz_permitted(&roots, &policy->control, &policy->remote,
	                  NCFG_ARRIVED_LOCAL, local, &asked, err, sizeof(err))
	            : ncfg_authz_check(&roots, &policy->control, &policy->remote,
	                  NCFG_ARRIVED_REMOTE, NULL, &asked, err, sizeof(err)))) {
		return say(reply, cap, "denied", err);
	}
	ncfg_buf_init(&lines, NCFG_PROTO_MAX_LINE);
	if (!ncfg_main_subscribers_since(subscribers, since, &lines)) {
		ncfg_buf_free(&lines);
		return say(reply, cap, "error", "the events would not fit an answer");
	}
	wrote = ncfg_main_page_of(lines.data, lines.length,
	    ncfg_status_page_digest(lines.data, lines.length), (size_t)from, reply, cap, escaped_cap);
	ncfg_buf_free(&lines);
	return wrote;
}

/* A tag word as fuzznet's hostup takes one (its sec 1815): a-z, 0-9, `_` and
 * `-`, at most `max` of them. */
static int tag_word(const char *word, size_t max)
{
	size_t at;

	if (!word || !word[0]) {
		return 0;
	}
	for (at = 0; word[at]; at++) {
		const char c = word[at];

		if (at >= max || !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
		        c == '-')) {
			return 0;
		}
	}
	return 1;
}

/* A word of fuzznet's hostup line: letters, digits, `.`, `_` and `-`, at most
 * `max` of them, so it can neither end the line nor start another word. */
static int hostup_word(const char *word, size_t max)
{
	size_t at;

	if (!word || !word[0]) {
		return 0;
	}
	for (at = 0; word[at]; at++) {
		const char c = word[at];

		if (at >= max || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
			return 0;
		}
	}
	return 1;
}

/*
 * **A visitor's call** (10.1047): somebody fuzznet let in from outside the
 * estate, in a procedure `ncfg_node_welcomed` names. They have neither a key
 * nor a peer, so they stand under a key of their own, made from who they are
 * -- which keeps their staged requests and kept answers apart from anybody
 * else's -- and are judged by the lower of `remote { visitors }` and what the
 * host's owner granted them, never by the `remote` block that opens this
 * machine to its estate. **A host of the estate's that its rules let less than
 * manage** comes the same way and is judged by that block, lowered to the rule.
 */
size_t ncfg_main_node_visit(ncfg_main_ask_t *ask, const ncfg_main_policy_t *policy,
    const ncfg_observed_t *observed, const char *name, const char *args, size_t length,
    char *answer, size_t cap, size_t escaped_cap)
{
	ncfg_node_visit_t    visit;
	ncfg_remote_policy_t judged;
	struct timespec      now;
	size_t               said;
	uint64_t             now_ms;
	int                  tier;

	if (!ncfg_node_visiting(&visit)) {
		return 0u;
	}
	tier = visit.member ? ncfg_authz_member_policy(&policy->remote, visit.granted, &judged)
	                    : ncfg_authz_visitor_policy(&policy->remote, visit.granted, &judged);
	if (tier == NCFG_VISITORS_NONE) {
		int wrote;

		if (visit.member) {
			ncfg_log_emitf("visit", NCFG_LOG_NOTE, "%.128s, of the estate, held to its "
			    "rules, called %s; refused: %s", visit.principal, name,
			    visit.granted == NCFG_VISITORS_NONE
			        ? "the rules let them nothing here"
			        : "this machine opens nothing to its estate (`remote`)");
			return say(answer, cap, "denied", "this machine's `remote` opens nothing to the "
			    "estate, or the estate's rules let you nothing here");
		}
		ncfg_log_emitf("visit", NCFG_LOG_NOTE, "%.128s, visiting, called %s; refused: %s",
		    visit.principal, name,
		    visit.granted == NCFG_VISITORS_NONE
		        ? "the host's owner granted them nothing here"
		        : "this machine takes no visitors (`remote { visitors }`)");
		wrote = snprintf(answer, cap, "denied netcfgd on this machine takes no visitors: "
		    "its `remote { visitors }` says how far one may go, and says none\n");
		return wrote > 0 && (size_t)wrote < cap ? (size_t)wrote : 0u;
	}
	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	now_ms = (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
	ncfg_main_ask_visiting(&judged, visit.principal, visit.member);
	if (strcmp(name, NCFG_NODE_PROCEDURE_STATUS) == 0) {
		/* The status as an operator's is judged, by the `remote` policy, here
		 * the visitor's: the rest of the policy is the machine's own. */
		ncfg_main_policy_t visited = *policy;

		visited.remote = judged;
		said = ncfg_main_node_status(&visited, observed, NULL, args, length, answer, cap,
		    escaped_cap);
	} else if (strcmp(name, NCFG_NODE_PROCEDURE_ASK_PART) == 0) {
		said = ncfg_main_ask_part(ask, visit.key, NULL, args, length, answer, cap, now_ms);
	} else if (strcmp(name, NCFG_NODE_PROCEDURE_ASK) == 0) {
		said = ncfg_main_ask(ask, visit.key, NULL, args, length, answer, cap, escaped_cap,
		    now_ms);
	} else if (strcmp(name, NCFG_NODE_PROCEDURE_ASK_VIEW) == 0) {
		said = ncfg_main_ask_view(ask, visit.key, NULL, args, length, answer, cap,
		    escaped_cap, now_ms);
	} else {
		said = 0u; /* not welcomed: fuzznet refuses it before here */
	}
	ncfg_main_ask_visiting(NULL, NULL, 0);
	return said;
}

/*
 * **A visitor is refused here, whatever they ask** (project.md 10.1022).
 * fuzznet runs a visitor's line as the node's own user, which this daemon is,
 * with no peer credentials of their own: judged as they arrive, a person the
 * node's owner let in to look would have root's tier -- and `get status PATH`
 * would write a root-owned file wherever they named. Nothing netcfgd answers
 * locally is for somebody who is not of this machine or its estate.
 *
 * Since fuzznet eb50d230 a visitor reaches only the procedures netcfgd
 * welcomes (10.1047), with neither key nor peer, and is judged there by
 * `remote { visitors }`; everywhere else fuzznet refuses them first. This
 * stays as the second lock on every path that was not welcomed.
 */
size_t ncfg_main_visitor_refused(char *reply, size_t cap)
{
	const char *visitor = ncfg_node_visitor();

	if (!visitor) {
		return 0u;
	}
	ncfg_log_emitf("node", NCFG_LOG_NOTE,
	    "%.64s, a visitor logged in from elsewhere, asked netcfgd; refused, as a visitor "
	    "runs as this node's own user and netcfgd would take them for root", visitor);
	return say(reply, cap, "denied",
	    "a visitor is not one of this machine's users nor of its estate, and netcfgd answers "
	    "neither its socket's verbs nor its procedures for one");
}

static size_t hostup_answer(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap));

/*
 * The answer ends at its last word, as diskcfgd's `hostup` answers: fuzznet's
 * reply and our own refusals both end in a line end, and a reader comparing
 * "ok" read "ok\n" as a refusal of a hold that was made (diskcfgd's note,
 * 2026-12-23). One request, the same bytes from either node.
 */
size_t ncfg_main_node_hostup(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	size_t n = hostup_answer(policy, local, args, length, reply, cap, ask);

	while (n > 0u && (reply[n - 1u] == '\n' || reply[n - 1u] == '\r')) {
		reply[--n] = '\0';
	}
	return n;
}

static size_t hostup_answer(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	ncfg_proto_request_t asked;
	ncfg_authz_roots_t   roots = ncfg_authz_roots_default();
	char                 line[200];
	char                 words[4][72];
	char                 request[256];
	char                 err[NCFG_ERROR_MAX];
	char                 who[48];
	struct passwd        entry;
	struct passwd       *found = NULL;
	char                 buffer[1024];
	int                  count;
	int                  writes;
	int                  switched;
	int                  self;
	size_t               n;

	if (!policy || !reply || cap == 0u || !ask) {
		return 0u;
	}
	if (!local) {
		return say(reply, cap, "denied",
		    "`hostup` is for a user of this machine; another host holds through its own node");
	}
	if (!line_of(args ? args : "", args ? length : 0u, line, sizeof(line))) {
		return say(reply, cap, "malformed", "a hostup request is one short line");
	}
	memset(words, 0, sizeof(words));
	count = sscanf(line, "%71s %71s %71s %71s", words[0], words[1], words[2], words[3]);
	if (count < 1) {
		return say(reply, cap, "malformed", "hostup takes hold, release, on, off, get or list");
	}
	switched = strcmp(words[0], "on") == 0 || strcmp(words[0], "off") == 0;
	writes = switched || strcmp(words[0], "hold") == 0 || strcmp(words[0], "release") == 0;
	if (!writes && strcmp(words[0], "get") != 0 && strcmp(words[0], "list") != 0) {
		return say(reply, cap, "malformed", "hostup takes hold, release, on, off, get or list");
	}
	if (switched && count != 2) {
		return say(reply, cap, "malformed", "`on TARGET` and `off TARGET` take nothing more");
	}
	if (strcmp(words[0], "list") != 0 && (count < 2 || !hostup_word(words[1], 64u))) {
		return say(reply, cap, "malformed",
		    "a machine is `self`, a host's name or the start of its key");
	}
	self = strcmp(words[1], "self") == 0;
	/* Reading is `view`; holding and turning on are `laptop`, which takes a
	 * radio or a tunnel up too; turning off is `admin`, as raidcfgd has it,
	 * since a machine nothing holds may still be somebody's at its keyboard.
	 * Another machine wants the grant's `estate` besides. */
	memset(&asked, 0, sizeof(asked));
	asked.kind = strcmp(words[0], "off") == 0 ? NCFG_PROTO_REQ_RELOAD
	           : writes                       ? NCFG_PROTO_REQ_RADIO_SET
	                                          : NCFG_PROTO_REQ_STATUS;
	err[0] = '\0';
	if (!ncfg_authz_permitted(&roots, &policy->control, &policy->remote, NCFG_ARRIVED_LOCAL,
	        local, &asked, err, sizeof(err))) {
		return say(reply, cap, "denied", err);
	}
	if (writes && !self && !ncfg_authz_estate(&roots, &policy->control, local)) {
		return say(reply, cap, "denied",
		    "holding, or turning on or off, another machine reaches the estate, and this user's grant does not: "
		    "an administrator gives it with `ncfg control user NAME TIER estate`");
	}
	/* **The start of a key, as `--at` takes one** (4 digits up): fuzznet's
	 * hostup reads a key's first 16 and refuses fewer, so a shorter start is
	 * made whole here, among the estate's hosts, and one two hosts share is
	 * refused rather than chosen between -- a hold may wake a machine. */
	if (!self && strcmp(words[0], "list") != 0) {
		const size_t typed = strlen(words[1]);

		if (typed >= 4u && typed < 16u && strspn(words[1], "0123456789abcdef") == typed) {
			char whole[72];
			char why[NCFG_ERROR_MAX];

			if (!ncfg_main_host_by_prefix(words[1], whole, sizeof(whole), why, sizeof(why),
			        ask)) {
				ncfg_log_emitf("node", NCFG_LOG_INFO, "hostup for `%s` refused: %s", words[1],
				    why);
				return say(reply, cap, "error", why);
			}
			ncfg_log_emitf("node", NCFG_LOG_DEBUG, "hostup's `%s` is the host %.16s", words[1],
			    whole);
			(void)snprintf(words[1], sizeof(words[1]), "%s", whole);
		}
	}
	/* Whose hold it is, by name, so a list says who wants the machine: the
	 * tag is `WHO_WHY`, and `WHO` the user's name in the tag's alphabet --
	 * lower case, anything else a `-` -- **and the uid after it**, as
	 * diskcfgd writes it. The name alone made `a.b` and `a_b`, `Root` and
	 * `root`, one owner, so either could let another's hold go and the
	 * machine switch off under their work: diskcfgd's independent review
	 * found it on 2026-12-14, and this copy kept it (10.1097). */
	if (getpwuid_r(local->uid, &entry, buffer, sizeof(buffer), &found) == 0 && found &&
	    found->pw_name && found->pw_name[0]) {
		size_t at;

		for (at = 0; found->pw_name[at] && at + 1u < 33u; at++) {
			const char c = found->pw_name[at];

			who[at] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a')
			        : ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) ? c : '-';
		}
		(void)snprintf(who + at, sizeof(who) - at, "-%lu", (unsigned long)local->uid);
	} else {
		(void)snprintf(who, sizeof(who), "uid-%lu", (unsigned long)local->uid);
	}
	if (switched) {
		/* fuzznet's switch (its sec 1827): on wakes TARGET once and keeps it on,
		 * no hold; off hands it back to its holds, off now if nothing holds it. */
		(void)snprintf(request, sizeof(request), "set hostup %s %s", words[1], words[0]);
	} else if (strcmp(words[0], "hold") == 0) {
		char         *end = NULL;
		unsigned long seconds = strtoul(words[2], &end, 10);

		if (count < 3 || !end || *end || seconds == 0ul || seconds > 604800ul) {
			return say(reply, cap, "malformed", "a hold lasts 1 to 604800 seconds");
		}
		if (count == 4 && !tag_word(words[3], 40u)) {
			return say(reply, cap, "malformed", "why is one word: a-z, 0-9, `_` and `-`");
		}
		(void)snprintf(request, sizeof(request), "add hostup %s %s_%s %lu", words[1], who,
		    count == 4 ? words[3] : "ncfg", seconds);
	} else if (strcmp(words[0], "release") == 0) {
		if (count > 3 || (count == 3 && !tag_word(words[2], 40u))) {
			return say(reply, cap, "malformed", "why is one word: a-z, 0-9, `_` and `-`");
		}
		(void)snprintf(request, sizeof(request), "remove hostup %s %s_%s", words[1], who,
		    count == 3 ? words[2] : "ncfg");
	} else if (strcmp(words[0], "get") == 0) {
		(void)snprintf(request, sizeof(request), "get hostup %s", words[1]);
	} else {
		unsigned long from = 0;

		if (count > 1 && sscanf(words[1], "%lu", &from) != 1) {
			return say(reply, cap, "malformed", "`list` takes FROM, or nothing");
		}
		(void)snprintf(request, sizeof(request), "list hostup %lu", from);
	}
	n = ask(request, reply, cap);
	if (n == 0u) {
		return say(reply, cap, "busy", "fuzznet is waiting on a peer; ask again");
	}
	/* A list says whose machine and by whom by name too, where the estate
	 * knows one: a key's sixteen digits are what fuzznet keeps, not what a
	 * person reads. */
	if (strncmp(request, "list hostup", 11) == 0) {
		n = ncfg_main_hostup_named(reply, cap, n, ask);
	}
	return n;
}

size_t ncfg_main_list_fit(char *reply, size_t length, size_t cap, size_t escaped_cap, int counted)
{
	unsigned long from;
	unsigned long shown;
	unsigned long rows = 0;
	char          head[96];
	size_t        begin;
	size_t        end;
	size_t        used;
	int           more = 0;
	int           wrote;
	int           at = 0;

	if (escaped_cap == 0u || length == 0u || length >= cap ||
	    ncfg_main_escaped_length(reply, length) < escaped_cap) {
		return length;
	}
	reply[length] = '\0';
	if ((counted ? sscanf(reply, "ok %lu %lu %d%n", &from, &shown, &more, &at) != 3
	             : sscanf(reply, "ok %lu %lu%n", &from, &shown, &at) != 2) || reply[at] != ' ') {
		return length;
	}
	begin = (size_t)at;
	while (length > begin && (reply[length - 1u] == '\n' || reply[length - 1u] == '\r')) {
		reply[--length] = '\0';
	}
	/* The head with as many rows as there were, which is the longest it gets. */
	wrote = snprintf(head, sizeof(head), counted ? "ok %lu %lu 1" : "ok %lu %lu", from, shown);
	used = ncfg_main_escaped_length(head, (size_t)wrote);
	end = begin;
	while (reply[end] == ' ') {
		const size_t row = 1u + strcspn(reply + end + 1u, " ");
		const size_t cost = ncfg_main_escaped_length(reply + end, row);

		if (used + cost >= escaped_cap) {
			if (rows > 0u) {
				break;
			}
			/* Byte by byte, and never in the middle of a `%XX`. */
			{
				size_t take = 0;

				while (take < row) {
					const size_t one = reply[end + take] == '%' ? 3u : 1u;
					const size_t each = ncfg_main_escaped_length(reply + end + take, one);

					if (take + one > row || used + each >= escaped_cap) {
						break;
					}
					used += each;
					take += one;
				}
				memmove(reply + end + take, reply + end + row, length - end - row + 1u);
				length -= row - take;
				end += take;
				rows = 1u;
			}
			break;
		}
		used += cost;
		end += row;
		rows++;
	}
	if (counted) {
		wrote = snprintf(head, sizeof(head), "ok %lu %lu %d", from, rows,
		    more || reply[end] == ' ' ? 1 : 0);
	}
	/* No longer than the head it replaces, whose SHOWN was the larger. */
	memmove(reply + wrote, reply + begin, end - begin);
	memcpy(reply, head, (size_t)wrote);
	length = (size_t)wrote + end - begin;
	reply[length] = '\0';
	return length;
}

size_t ncfg_main_node_alarms(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	ncfg_proto_request_t asked;
	ncfg_authz_roots_t   roots = ncfg_authz_roots_default();
	char                 line[200];
	char                 words[3][72];
	char                 request[200];
	char                 err[NCFG_ERROR_MAX];
	unsigned long        from = 0;
	int                  count;
	int                  seen;
	size_t               n;

	if (!policy || !reply || cap == 0u || !ask) {
		return 0u;
	}
	if (!local) {
		return say(reply, cap, "denied",
		    "`alarms` is for a user of this machine; another host reads its own list");
	}
	if (!line_of(args ? args : "", args ? length : 0u, line, sizeof(line))) {
		return say(reply, cap, "malformed", "an alarms request is one short line");
	}
	memset(words, 0, sizeof(words));
	count = sscanf(line, "%71s %71s %71s", words[0], words[1], words[2]);
	seen = count >= 1 && strcmp(words[0], "seen") == 0;
	if (count < 1 || (!seen && strcmp(words[0], "list") != 0) ||
	    (seen && (count != 3 || strlen(words[1]) != 16u ||
	                 strspn(words[1], "0123456789abcdef") != 16u || !hostup_word(words[2], 64u))) ||
	    (!seen && count > 2) ||
	    (!seen && count == 2 && (strspn(words[1], "0123456789") != strlen(words[1]) ||
	                                sscanf(words[1], "%lu", &from) != 1))) {
		return say(reply, cap, "malformed",
		    "alarms takes `list [FROM]`, or `seen HOST SUBJECT` with HOST 16 hex digits");
	}
	/* Reading the estate's alarms is `view`, as its status is; marking one
	 * seen changes the record every host keeps, so it is `laptop`. */
	memset(&asked, 0, sizeof(asked));
	asked.kind = seen ? NCFG_PROTO_REQ_RADIO_SET : NCFG_PROTO_REQ_STATUS;
	err[0] = '\0';
	if (!ncfg_authz_permitted(&roots, &policy->control, &policy->remote, NCFG_ARRIVED_LOCAL,
	        local, &asked, err, sizeof(err))) {
		return say(reply, cap, "denied", err);
	}
	if (seen) {
		(void)snprintf(request, sizeof(request), "set alarm %s %s seen", words[1], words[2]);
	} else {
		(void)snprintf(request, sizeof(request), "list alarm %lu", from);
	}
	n = ask(request, reply, cap);
	if (n == 0u) {
		return say(reply, cap, "busy", "fuzznet is waiting on a peer; ask again");
	}
	return n;
}

/* A user name as a grant takes one: a lower-case letter or `_` first, then
 * those, digits, `.` and `-`, at most 32 -- what `useradd` makes, and no word
 * that could end the helper's line or start another. */
static int user_word(const char *word)
{
	size_t at;

	if (!word || !((word[0] >= 'a' && word[0] <= 'z') || word[0] == '_')) {
		return 0;
	}
	for (at = 0; word[at]; at++) {
		const char c = word[at];

		if (at >= 32u || !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
		        c == '.' || c == '-')) {
			return 0;
		}
	}
	return 1;
}

size_t ncfg_main_node_grant(const ncfg_main_policy_t *policy, const uint8_t *key,
    const char *config_dir, const char *factory_dir, const char *args, size_t length,
    char *reply, size_t cap)
{
	ncfg_proto_request_t asked;
	ncfg_authz_roots_t   roots = ncfg_authz_roots_default();
	ncfg_cli_options_t   options;
	char                 line[200];
	char                 words[4][48];
	char                 command[160];
	char                 path[1024];
	char                 err[NCFG_ERROR_MAX];
	char                 who[NCFG_NODE_KEY_HEX];
	const char          *claimed;
	int                  count;

	if (!policy || !reply || cap == 0u) {
		return 0u;
	}
	if (!key) {
		return say(reply, cap, "denied",
		    "a grant on this machine is written here by root: `ncfg control user`");
	}
	if (!line_of(args ? args : "", args ? length : 0u, line, sizeof(line))) {
		return say(reply, cap, "malformed", "a grant is one short line");
	}
	memset(words, 0, sizeof(words));
	count = sscanf(line, "%47s %47s %47s %47s", words[0], words[1], words[2], words[3]);
	if (count < 2 || count > 3 || !user_word(words[0]) ||
	    (count == 3 && strcmp(words[2], "estate") != 0)) {
		return say(reply, cap, "malformed",
		    "a grant is USER TIER [estate], or USER default; TIER none, view, laptop or admin");
	}
	/* What `ncfg control user` may do as root here, an operator of the estate
	 * may do from there -- the holder's "set from anywhere" (0347) -- and only
	 * one this machine's `remote` block lets change everything: `admin`. */
	memset(&asked, 0, sizeof(asked));
	asked.kind = NCFG_PROTO_REQ_RELOAD;
	err[0] = '\0';
	if (!ncfg_authz_permitted(&roots, &policy->control, &policy->remote, NCFG_ARRIVED_REMOTE,
	        NULL, &asked, err, sizeof(err))) {
		return say(reply, cap, "denied", err);
	}
	(void)snprintf(command, sizeof(command), "user %s %s%s", words[0], words[1],
	    count == 3 ? " estate" : "");
	memset(&options, 0, sizeof(options));
	options.config_dir = config_dir;
	options.factory_dir = factory_dir;
	err[0] = '\0';
	ncfg_node_key_hex(key, who);
	claimed = ncfg_node_claimed_user();
	if (!ncfg_cli_control_command(command, &options, path, sizeof(path), err, sizeof(err))) {
		ncfg_log_emitf("control", NCFG_LOG_WARNING, "host %.16s, for user %s, could not set "
		    "the grant %s: %s", who, claimed ? claimed : "unnamed", command + 5, err);
		return say(reply, cap, "refused", err);
	}
	ncfg_log_emitf("control", NCFG_LOG_NOTE, "host %.16s, for user %s, set the grant %s in %s",
	    who, claimed ? claimed : "unnamed", command + 5, path);
	return say(reply, cap, "ok", path);
}

/*
 * The estate's hosts, for a client of this machine (0314): fuzznet's `list peer
 * FROM`, asked as the node's own user and handed on as it stands, judged as a read
 * of the status is. Not for another host, which has its own list. `ask` is
 * fuzznet's in-process request, `ncfg_node_local`.
 */
size_t ncfg_main_node_hosts(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	ncfg_proto_request_t asked;
	ncfg_authz_roots_t   roots = ncfg_authz_roots_default();
	char                 line[64];
	char                 request[80];
	char                 err[NCFG_ERROR_MAX];
	unsigned long        from = 0;
	size_t               n;

	if (!policy || !reply || cap == 0u || !ask) {
		return 0u;
	}
	if (!local) {
		return say(reply, cap, "denied", "`hosts` is for a client of this machine");
	}
	if (!line_of(args ? args : "", args ? length : 0u, line, sizeof(line)) ||
	    sscanf(line, "%lu", &from) != 1) {
		return say(reply, cap, "malformed", "`hosts` takes FROM");
	}
	memset(&asked, 0, sizeof(asked));
	asked.kind = NCFG_PROTO_REQ_STATUS;
	err[0] = '\0';
	if (!ncfg_authz_permitted(&roots, &policy->control, &policy->remote, NCFG_ARRIVED_LOCAL,
	        local, &asked, err, sizeof(err))) {
		return say(reply, cap, "denied", err);
	}
	(void)snprintf(request, sizeof(request), "list peer %lu", from);
	n = ask(request, reply, cap);
	if (n == 0u) {
		return say(reply, cap, "busy", "fuzznet is waiting on a peer; ask again");
	}
	while (n && (reply[n - 1u] == '\n' || reply[n - 1u] == '\r')) {
		n--;
	}
	return n;
}

size_t ncfg_main_node_remote(const ncfg_main_policy_t *policy, const ncfg_observed_t *observed,
    int contact, const char *request, size_t length, char *reply, size_t cap)
{
	static const char verb[] = "get status";
	char              line[128];

	if (!policy || !request || !reply || cap == 0u) {
		return 0u;
	}
	if (!line_of(request, length, line, sizeof(line)) ||
	    strncmp(line, verb, sizeof(verb) - 1u) != 0 ||
	    (line[sizeof(verb) - 1u] != '\0' && line[sizeof(verb) - 1u] != ' ')) {
		return 0u; /* not one of netcfgd's: fuzznet answers `unsupported` */
	}
	/*
	 * **A contact is not an operator.** fuzznet hands a contact's request on
	 * and says so; the fleet's simple case is the estate's operators, and a
	 * contact is somebody this estate shares with, not somebody it is run by.
	 */
	if (contact) {
		return say(reply, cap, "denied",
		    "a contact is not an operator of this estate, so this node answers it nothing");
	}
	return ncfg_main_node_status(policy, observed, NULL, line + sizeof(verb) - 1u,
	    strlen(line + sizeof(verb) - 1u), reply, cap, 0u);
}

int ncfg_main_node_permit(const ncfg_principal_t *observe, char *out, size_t size)
{
	const char *at;
	int         wrote;

	if (!observe || !out || size == 0u) {
		return -1;
	}
	out[0] = '\0';
	if (observe->kind == NCFG_PRINCIPAL_ROOT) {
		return 0; /* the node's own user, whom fuzznet serves without a grant */
	}
	/* Every local user may call (fuzznet sec 883), and netcfgd's tiers judge
	 * what they asked behind the procedure. */
	if (observe->kind == NCFG_PRINCIPAL_ANY) {
		(void)snprintf(out, size, "any=x");
		return 1;
	}
	if (observe->kind != NCFG_PRINCIPAL_USER && observe->kind != NCFG_PRINCIPAL_GROUP) {
		return -1;
	}
	if (!observe->name || !observe->name[0]) {
		return -1;
	}
	/* fuzznet's grant takes a name of these bytes only (its `permit.c`), and a
	 * grant it cannot parse would refuse the whole setting. */
	for (at = observe->name; *at; at++) {
		char c = *at;

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		        c == '-' || c == '_' || c == '.')) {
			return -1;
		}
	}
	wrote = snprintf(out, size, "local:%s%s=x",
	    observe->kind == NCFG_PRINCIPAL_GROUP ? "@" : "", observe->name);
	if (wrote <= 0 || (size_t)wrote >= size || (size_t)(at - observe->name) >= 64u) {
		out[0] = '\0';
		return -1;
	}
	return 1;
}

int ncfg_main_node_permit_login(const ncfg_principal_t *root, char *out, size_t size)
{
	size_t length;

	/* A name a grant cannot carry, or everybody, whom fuzznet lets call a
	 * procedure and use none of its own verbs: nobody then, not the grant an
	 * earlier configuration left. */
	if (ncfg_main_node_permit(root, out, size) != 1 || strcmp(out, "any=x") == 0) {
		if (out && size) {
			out[0] = '\0';
		}
		return 0;
	}
	length = strlen(out);
	if (length < 2u || strcmp(out + length - 2u, "=x") != 0 || length + 2u > size) {
		out[0] = '\0';
		return 0;
	}
	(void)snprintf(out + length - 1u, size - (length - 1u), "rw");
	return 1;
}

int ncfg_main_node_permit_any_of(const ncfg_principal_t *const *tiers, size_t count, char *out,
    size_t size)
{
	size_t used = 0;
	size_t at;

	if (!tiers || !out || size == 0u) {
		return -1;
	}
	out[0] = '\0';
	for (at = 0; at < count; at++) {
		char   grant[96];
		size_t length;
		int    want = ncfg_main_node_permit(tiers[at], grant, sizeof(grant));
		char  *seen;

		if (want < 0) {
			out[0] = '\0';
			return -1;
		}
		if (want == 0) {
			continue;
		}
		/* Anybody covers everybody else named. */
		if (strcmp(grant, "any=x") == 0) {
			(void)snprintf(out, size, "any=x");
			return 1;
		}
		length = strlen(grant);
		/* A whole grant already here, not one that merely starts the same. */
		for (seen = out; (seen = strstr(seen, grant)) != NULL; seen += length) {
			if ((seen == out || seen[-1] == ' ') && (seen[length] == ' ' || !seen[length])) {
				break;
			}
		}
		if (seen) {
			continue;
		}
		if (used + length + 2u > size) {
			out[0] = '\0';
			return -1;
		}
		used += (size_t)snprintf(out + used, size - used, "%s%s", used ? " " : "", grant);
	}
	return used ? 1 : 0;
}
