/*
 * daemon_slow.c -- `explain` of `slow`: why is the internet slow (project.md 10.1195)?
 *
 * slow.h looks and judges. This keeps the look between the two requests that begin and
 * end it, so that the loop waits for nothing.
 */
#include "loop_internal.h"

#include "ncfg/daemon.h"
#include "ncfg/data_use.h"
#include "ncfg/log.h"
#include "ncfg/slow.h"

#include <string.h>
#include <time.h>

/* One daemon, whose requests are answered one at a time. */
static ncfg_slow_look_t kept;

static void let_go(void)
{
	ncfg_slow_let_go(&kept);
	memset(&kept, 0, sizeof(kept));
}

void ncfg_main_slow_let_go(uint64_t now_ms)
{
	if (kept.begun_ms && now_ms - kept.begun_ms > NCFG_SLOW_KEPT_MS) {
		ncfg_log_emitf("slow", NCFG_LOG_DEBUG, "nobody came back for the look at %s", kept.interface);
		let_go();
	}
}

int ncfg_main_answer_slow(const ncfg_daemon_state_t *state, uint64_t now_ms, ncfg_buf_t *out,
    char *err, size_t err_size)
{
	ncfg_slow_look_t    wanted;
	ncfg_explanation_t *explanation;
	char                used[256] = "";
	int                 wrote;

	if (!state->observed) {
		ncfg_error_set(err, err_size, "netcfgd has not looked at this machine yet");
		return 0;
	}
	/* The way out may have moved since the look began: then it was of the wrong one. */
	if (!ncfg_slow_of(state->observed, &wanted) ||
	    (kept.begun_ms && strcmp(wanted.interface, kept.interface) != 0)) {
		let_go();
	}
	if (wanted.interface[0] && !kept.begun_ms) {
		kept = wanted;
		ncfg_slow_begin(&kept, now_ms ? now_ms : 1u);
	} else if (kept.begun_ms && now_ms - kept.begun_ms >= NCFG_SLOW_LEAST_MS) {
		ncfg_slow_end(&kept, now_ms);
		(void)ncfg_data_use_says(state->paths.run, state->desired, kept.interface, (int64_t)time(NULL),
		    used, sizeof(used));
	}
	explanation = ncfg_slow_explain(state->observed, state->desired, &kept, used, err, err_size);
	if (kept.over_ms) {
		let_go();
	}
	if (!explanation) {
		return 0;
	}
	wrote = ncfg_daemon_explanation_encode(explanation, out, err, err_size);
	ncfg_explanation_free(explanation);
	return wrote;
}
