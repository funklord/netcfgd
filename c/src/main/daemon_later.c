/*
 * daemon_later.c -- a call that asks the node, answered after the call has
 * ended, where this daemon follows another program's node (project.md 10.1209).
 *
 * `hostup`, `alarms` and `hosts` answer from the node's own records. Where this
 * process is the node's face that is a question in-process. Where it follows
 * one, it is a question to the face over its socket -- and the face, having
 * handed the call on, waits for this daemon's answer and serves nobody until it
 * has it or 3 s have gone. Each waited for the other, and every one of these
 * calls failed on a machine where diskcfgd, say, had the node first.
 *
 * So the call is taken, answered `later` at once, and done in the tick, where the
 * face may be asked. The caller asks the same again and is given the answer
 * (`root_ask`, client/ncfg_fuzznet.c).
 *
 * AN ANSWER IS GIVEN ONCE, and to the same user with the same groups: a hold, a
 * release and the same hold again are three acts, and the third is not answered
 * with what the first was told.
 *
 * AN ACT NOBODY WAITS FOR IS NOT DONE: a call not come to within
 * `NCFG_MAIN_LATER_KEPT_MS` is dropped, its caller having given up.
 *
 * Kept apart from `daemon_main.c` so a test can drive it without a node.
 */
#include "main_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ncfg/log.h"

static int same_caller(const ncfg_peer_t *a, const ncfg_peer_t *b)
{
	return a->uid == b->uid && a->gid == b->gid && a->groups_known == b->groups_known &&
	    a->group_count == b->group_count && a->group_count <= NCFG_PEER_GROUPS_MAX &&
	    memcmp(a->groups, b->groups, a->group_count * sizeof(a->groups[0])) == 0;
}

static void let_go(ncfg_main_later_call_t *call)
{
	free(call->answer);
	memset(call, 0, sizeof(*call));
}

static size_t say(char *answer, size_t cap, const char *words)
{
	const int wrote = snprintf(answer, cap, "%s", words);

	return wrote > 0 && (size_t)wrote < cap ? (size_t)wrote : 0u;
}

/* Called too late for anybody to be waiting. One being done is never let go. */
static void expire(ncfg_main_later_t *later, uint64_t now_ms)
{
	size_t at;

	for (at = 0; at < NCFG_MAIN_LATER_MAX; at++) {
		ncfg_main_later_call_t *call = &later->calls[at];

		if ((call->stage != NCFG_MAIN_LATER_WAITS && call->stage != NCFG_MAIN_LATER_DONE) ||
		    now_ms - call->since < NCFG_MAIN_LATER_KEPT_MS) {
			continue;
		}
		ncfg_log_emitf("node", NCFG_LOG_INFO, "a call of `%s` by uid %lu %s, and is let go", call->name,
		    (unsigned long)call->peer.uid, call->stage == NCFG_MAIN_LATER_WAITS
		        ? "was not come to while its caller waited: it was not done"
		        : "was done, and its answer not asked for");
		let_go(call);
	}
}

size_t ncfg_main_later_ask(ncfg_main_later_t *later, const char *name, const ncfg_peer_t *peer,
    const char *args, size_t length, char *answer, size_t cap, size_t escaped_cap, uint64_t now_ms)
{
	ncfg_main_later_call_t *unused = NULL;
	size_t                  at;

	if (!later || !name || !peer || !answer || cap == 0u) {
		return 0u;
	}
	if (!args) {
		length = 0u;
	}
	if (length > sizeof(later->calls[0].args) || strlen(name) >= sizeof(later->calls[0].name)) {
		return say(answer, cap, "malformed a request here is one short line\n");
	}
	expire(later, now_ms);
	for (at = 0; at < NCFG_MAIN_LATER_MAX; at++) {
		ncfg_main_later_call_t *call = &later->calls[at];

		if (call->stage == NCFG_MAIN_LATER_FREE) {
			unused = unused ? unused : call;
			continue;
		}
		if (strcmp(call->name, name) != 0 || call->length != length ||
		    (length > 0u && memcmp(call->args, args, length) != 0) || call->cap != cap ||
		    call->escaped_cap != escaped_cap || !same_caller(&call->peer, peer)) {
			continue;
		}
		if (call->stage == NCFG_MAIN_LATER_DONE) {
			const size_t said = call->answer_length;

			/* No longer than `cap`, which is the one it was made for. */
			if (said > 0u) {
				memcpy(answer, call->answer, said);
			}
			let_go(call);
			return said;
		}
		return say(answer, cap, NCFG_MAIN_LATER_WORDS);
	}
	if (!unused) {
		ncfg_log_emitf("node", NCFG_LOG_WARNING, "a call of `%s` by uid %lu is refused as busy: %u "
		    "others wait for the node this daemon follows", name, (unsigned long)peer->uid,
		    (unsigned)NCFG_MAIN_LATER_MAX);
		return say(answer, cap, "busy other calls wait for the node this daemon follows; ask again\n");
	}
	unused->stage = NCFG_MAIN_LATER_WAITS;
	(void)snprintf(unused->name, sizeof(unused->name), "%s", name);
	if (length > 0u) {
		memcpy(unused->args, args, length);
	}
	unused->length = length;
	unused->peer = *peer;
	unused->cap = cap;
	unused->escaped_cap = escaped_cap;
	unused->since = now_ms;
	ncfg_log_emitf("node", NCFG_LOG_DEBUG, "a call of `%s` by uid %lu waits for the tick: the node "
	    "it asks is another program's, which waits for this answer", name, (unsigned long)peer->uid);
	return say(answer, cap, NCFG_MAIN_LATER_WORDS);
}

void ncfg_main_later_run(ncfg_main_later_t *later, ncfg_main_later_do_t act, void *context,
    uint64_t now_ms)
{
	size_t at;

	if (!later || !act) {
		return;
	}
	expire(later, now_ms);
	/* **While one is done the face may hand on another** (fuzznet sec 1837), which
	 * comes to `ncfg_main_later_ask` from inside `act`: it finds this one RUNS, and
	 * takes a free place, seen to here or in the next tick. */
	for (at = 0; at < NCFG_MAIN_LATER_MAX; at++) {
		ncfg_main_later_call_t *call = &later->calls[at];

		if (call->stage != NCFG_MAIN_LATER_WAITS) {
			continue;
		}
		call->stage = NCFG_MAIN_LATER_RUNS;
		call->answer = malloc(call->cap);
		if (call->answer) {
			call->answer_length = act(context, call->name, &call->peer, call->args, call->length,
			    call->answer, call->cap, call->escaped_cap);
		} else {
			ncfg_log_emitf("node", NCFG_LOG_ERROR, "a call of `%s` by uid %lu was not done: no memory "
			    "for an answer of %zu bytes", call->name, (unsigned long)call->peer.uid, call->cap);
		}
		call->stage = NCFG_MAIN_LATER_DONE;
		call->since = now_ms;
	}
}

void ncfg_main_later_end(ncfg_main_later_t *later)
{
	size_t at;

	for (at = 0; later && at < NCFG_MAIN_LATER_MAX; at++) {
		let_go(&later->calls[at]);
	}
}
