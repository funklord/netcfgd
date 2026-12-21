/*
 * together.c -- a change held here until an instant every host shares (`together.h`,
 * doc/decision/0349).
 *
 * The files lie in `<run>/together`, each by its drop-in's name, and one to be taken
 * away as `NAME.absent`, which is how `<run>/undo` has it. From the instant on it is an
 * ordinary change under a window: `guard.c` keeps what stood before and puts it back,
 * `confirm.c` is the window. What is here is the holding, and the judging before it.
 */
#include "ncfg/daemon.h"

#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/log.h"
#include "ncfg/plan.h"
#include "ncfg/together.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ABSENT ".absent"
#define FILES_MAX 64u

/* What is held, read back: the names and texts `changes` points into. */
typedef struct {
	ncfg_config_change_t changes[FILES_MAX];
	char                *names[FILES_MAX];
	char                *texts[FILES_MAX];
	size_t               count;
} held_t;

const char *ncfg_together_word(ncfg_together_stage_t stage)
{
	static const char *const words[] = { "none", "held", "ready", "armed", "going", "in-force",
		"stands", "undone", "failed" };

	return (size_t)stage < sizeof(words) / sizeof(words[0]) ? words[stage] : "none";
}

int64_t ncfg_together_now(void)
{
	struct timespec now = { 0, 0 };

	/* The clock that counts sleep: a host that slept through the instant has missed it. */
	(void)clock_gettime(CLOCK_BOOTTIME, &now);
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void folder(const ncfg_daemon_state_t *state, char *out, size_t out_size)
{
	(void)snprintf(out, out_size, "%s/together", state->paths.run);
}

/* The files go, and the directory with them. */
static void clear(const ncfg_daemon_state_t *state)
{
	char           dir[1100], path[1400];
	DIR           *held;
	struct dirent *entry;

	folder(state, dir, sizeof(dir));
	held = opendir(dir);
	if (!held) {
		return;
	}
	while ((entry = readdir(held)) != NULL) {
		if (entry->d_name[0] != '.') {
			(void)snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
			(void)unlink(path);
		}
	}
	(void)closedir(held);
	(void)rmdir(dir);
}

static void over(ncfg_daemon_state_t *state, ncfg_together_stage_t stage, const char *why)
{
	clear(state);
	state->together.stage = stage;
	(void)snprintf(state->together.why, sizeof(state->together.why), "%s", why ? why : "");
}

/* What time has done to it since anybody looked. */
static void settle(ncfg_daemon_state_t *state)
{
	ncfg_together_t      *now = &state->together;
	ncfg_confirm_window_t window;

	if ((now->stage == NCFG_TOGETHER_HELD_ || now->stage == NCFG_TOGETHER_READY) &&
	    ncfg_together_now() > now->forgotten) {
		ncfg_log_emitf("together", NCFG_LOG_NOTE, "the change `%s` was held for ten minutes with no "
		    "word of when, and is let go: nothing was applied", now->id);
		over(state, NCFG_TOGETHER_FAILED, "it was let go after ten minutes with no word of when");
	}
	if (now->stage == NCFG_TOGETHER_IN_FORCE && !ncfg_confirm_read_window(state->paths.run, &window)) {
		over(state, state->guard_undone ? NCFG_TOGETHER_UNDONE : NCFG_TOGETHER_STANDS,
		    state->guard_undone ? "nobody said that it stands, or it was reverted" : NULL);
	}
}

static int busy(const ncfg_together_t *now)
{
	return now->stage >= NCFG_TOGETHER_HELD_ && now->stage <= NCFG_TOGETHER_IN_FORCE;
}

static int usable(const char *id)
{
	const size_t length = id ? strlen(id) : 0u;

	return length > 0u && length < NCFG_TOGETHER_ID_MAX &&
	    strspn(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") == length;
}

/* Whether ID is the change held here. */
static int mine(ncfg_daemon_state_t *state, const char *id, char *err, size_t err_size)
{
	settle(state);
	if (state->together.stage == NCFG_TOGETHER_NONE || !id || strcmp(id, state->together.id) != 0) {
		ncfg_error_set(err, err_size, "no change of that name is held here: netcfgd started over "
		    "since, or it was let go");
		return 0;
	}
	return 1;
}

int ncfg_together_hold(ncfg_daemon_state_t *state, const char *id, const char *name,
    const char *text, char *err, size_t err_size)
{
	ncfg_together_t *now = &state->together;
	char             path[1400];

	settle(state);
	if (!usable(id)) {
		ncfg_error_set(err, err_size, "a change for many hosts is named by 1 to 32 letters, digits "
		    "and hyphens");
		return 0;
	}
	if (busy(now) && strcmp(now->id, id) != 0) {
		ncfg_error_set(err, err_size, "this host holds another change, `%s`, which is %s", now->id,
		    ncfg_together_word(now->stage));
		return 0;
	}
	if (busy(now) && now->stage > NCFG_TOGETHER_READY) {
		ncfg_error_set(err, err_size, "this change is %s here, so nothing can be added to it",
		    ncfg_together_word(now->stage));
		return 0;
	}
	if (!ncfg_config_name_usable(name, "a name here", err, err_size)) {
		return 0;
	}
	/* `undo` and this directory both say "taken away" by a name's end. */
	if (strlen(name) >= sizeof(ABSENT) && strcmp(name + strlen(name) - (sizeof(ABSENT) - 1u), ABSENT) == 0) {
		ncfg_error_set(err, err_size, "a drop-in here cannot be called `%s`", name);
		return 0;
	}
	if (!busy(now)) {
		clear(state);
		memset(now, 0, sizeof(*now));
		(void)snprintf(now->id, sizeof(now->id), "%s", id);
	}
	folder(state, path, sizeof(path));
	(void)mkdir(path, 0700);
	(void)snprintf(path, sizeof(path), "%s/together/%s%s", state->paths.run, name, text ? ABSENT : "");
	(void)unlink(path); /* what was said of it before */
	(void)snprintf(path, sizeof(path), "%s/together/%s%s", state->paths.run, name, text ? "" : ABSENT);
	if (!ncfg_config_write_atomically(path, text ? text : "", text ? strlen(text) : 0u, 0600, NULL, err,
	        err_size)) {
		return 0;
	}
	now->stage = NCFG_TOGETHER_HELD_;
	now->forgotten = ncfg_together_now() + NCFG_TOGETHER_HELD * 1000;
	return 1;
}

static void held_free(held_t *held)
{
	size_t at;

	for (at = 0; at < held->count; at++) {
		free(held->names[at]);
		free(held->texts[at]);
	}
	held->count = 0;
}

static char *text_of_file(const char *path)
{
	FILE  *file = fopen(path, "re");
	char  *text = NULL;
	size_t room = 0;

	if (file && getdelim(&text, &room, '\0', file) < 0) {
		free(text);
		text = feof(file) ? strdup("") : NULL;
	}
	if (file) {
		(void)fclose(file);
	}
	return text;
}

static int held_read(const ncfg_daemon_state_t *state, held_t *held, char *err, size_t err_size)
{
	char           dir[1100], path[1400];
	DIR           *open;
	struct dirent *entry;
	int            ok = 1;

	memset(held, 0, sizeof(*held));
	folder(state, dir, sizeof(dir));
	open = opendir(dir);
	while (open && ok && (entry = readdir(open)) != NULL) {
		const size_t length = strlen(entry->d_name);
		const size_t mark = sizeof(ABSENT) - 1u;
		const int    none = length > mark && strcmp(entry->d_name + length - mark, ABSENT) == 0;

		if (entry->d_name[0] == '.') {
			continue;
		}
		if (held->count == FILES_MAX) {
			ncfg_error_set(err, err_size, "more than %u files are held for one change", FILES_MAX);
			ok = 0;
			break;
		}
		(void)snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
		held->names[held->count] = strndup(entry->d_name, none ? length - mark : length);
		held->texts[held->count] = none ? NULL : text_of_file(path);
		ok = held->names[held->count] && (none || held->texts[held->count]);
		held->changes[held->count].name = held->names[held->count];
		held->changes[held->count].text = held->texts[held->count];
		held->count++;
		if (!ok) {
			ncfg_error_set(err, err_size, "what is held of `%s` could not be read back", entry->d_name);
		}
	}
	if (open) {
		(void)closedir(open);
	}
	if (ok && held->count == 0u) {
		ncfg_error_set(err, err_size, "nothing is held for this change here");
		ok = 0;
	}
	if (!ok) {
		held_free(held);
	}
	return ok;
}

/* Whether CIDR is ADDRESS with a prefix length. */
static int is_at(const char *cidr, const char *address)
{
	const size_t length = strlen(address);

	return cidr && strncmp(cidr, address, length) == 0 && (cidr[length] == '/' || cidr[length] == '\0');
}

/*
 * Where this host will be found, if not where it is. Every host may move at once, and
 * then nobody can tell whoever asked where the others went: so it is read out of what is
 * held, and said while they are heard.
 */
static void where_to(ncfg_daemon_state_t *state, const ncfg_document_t *would, const char *known_at)
{
	ncfg_together_t *now = &state->together;
	const char      *interface = NULL;
	const char      *to = NULL;
	size_t           at;
	size_t           one;

	now->moves_to[0] = '\0';
	if (!known_at || !known_at[0] || strchr(known_at, ':')) {
		return;
	}
	for (at = 0; at < state->observed->address_count && !interface; at++) {
		if (is_at(state->observed->addresses[at].address, known_at)) {
			interface = state->observed->addresses[at].interface;
		}
	}
	for (at = 0; interface && at < would->interface_count; at++) {
		const ncfg_interface_t *wanted = &would->interfaces[at];

		if (strcmp(wanted->name, interface) != 0) {
			continue;
		}
		for (one = 0; one < wanted->addressing_count; one++) {
			const ncfg_address_source_t *source = &wanted->addressing[one];
			const char                  *address = source->static_address.address;

			if (source->kind != NCFG_ADDRESS_SOURCE_STATIC || !address || strchr(address, ':')) {
				continue;
			}
			if (is_at(address, known_at)) {
				return;
			}
			to = to ? to : address;
		}
	}
	if (to) {
		(void)snprintf(now->moves_to, sizeof(now->moves_to), "%.*s", (int)strcspn(to, "/"), to);
	}
}

int ncfg_together_check(ncfg_daemon_state_t *state, const char *id, const char *known_at, char *err,
    size_t err_size)
{
	held_t           held;
	ncfg_document_t *would;
	ncfg_document_t *back;
	ncfg_plan_t     *plan;
	ncfg_plan_t     *now_is;
	ncfg_plan_options_t options;
	char             why[NCFG_ERROR_MAX];

	if (!mine(state, id, err, err_size)) {
		return 0;
	}
	if (state->together.stage == NCFG_TOGETHER_READY || state->together.stage == NCFG_TOGETHER_ARMED) {
		return 1;
	}
	if (state->together.stage != NCFG_TOGETHER_HELD_) {
		ncfg_error_set(err, err_size, "this change is %s here", ncfg_together_word(state->together.stage));
		return 0;
	}
	if (!held_read(state, &held, err, err_size)) {
		return 0;
	}
	would = ncfg_config_try(state->paths.config, state->paths.factory, held.changes, held.count, err,
	    err_size);
	held_free(&held);
	if (!would) {
		return 0;
	}
	if (!ncfg_plan_lets_the_estate_in(would)) {
		ncfg_document_free(would);
		ncfg_error_set(err, err_size, "its firewall would shut the estate out, so nobody could say that "
		    "the change stands");
		return 0;
	}
	/* Nothing to go back to is nothing to be undone to, and a window that is open is
	 * somebody else's change. */
	back = ncfg_confirm_may_arm(state, err, err_size);
	if (!back || !state->observed) {
		if (back) {
			ncfg_error_set(err, err_size, "this host has not managed to observe itself yet");
		}
		ncfg_document_free(back);
		ncfg_document_free(would);
		return 0;
	}
	ncfg_document_free(back);
	memset(&options, 0, sizeof(options));
	options.cut_sessions = 1;
	plan = ncfg_plan_build(would, state->observed, &options, err, err_size);
	/* What this host refuses already is not this change's doing. */
	now_is = state->desired ? ncfg_plan_build(state->desired, state->observed, &options, why, sizeof(why))
	                        : NULL;
	if (plan && plan->refusal_count > (now_is ? now_is->refusal_count : 0u)) {
		const ncfg_refusal_t *refusal = &plan->refusals[plan->refusal_count - 1u];

		ncfg_error_set(err, err_size, "%s would not do %s: %s", refusal->interface ? refusal->interface
		    : "this host", refusal->op ? refusal->op : "all of it", refusal->guard ? refusal->guard : "refused");
		ncfg_plan_free(plan);
		plan = NULL;
	}
	ncfg_plan_free(now_is);
	if (plan) {
		state->together.actions = plan->action_count;
		state->together.stage = NCFG_TOGETHER_READY;
		where_to(state, would, known_at);
	}
	ncfg_plan_free(plan);
	ncfg_document_free(would);
	return plan != NULL;
}

void (*ncfg_together_wake)(unsigned milliseconds);

int ncfg_together_arm(ncfg_daemon_state_t *state, const char *id, int64_t wait_ms, uint32_t within,
    char *err, size_t err_size)
{
	if (!mine(state, id, err, err_size)) {
		return 0;
	}
	if (state->together.stage != NCFG_TOGETHER_READY && state->together.stage != NCFG_TOGETHER_ARMED) {
		ncfg_error_set(err, err_size, "this change is %s here, and only one that is ready can wait for "
		    "an instant", ncfg_together_word(state->together.stage));
		return 0;
	}
	if (wait_ms < 0 || wait_ms > (int64_t)NCFG_TOGETHER_WAIT_MAX * 1000 || within < 10u ||
	    within > (uint32_t)NCFG_TOGETHER_WAIT_MAX) {
		ncfg_error_set(err, err_size, "a change waits at most an hour, and is undone within 10 seconds "
		    "to an hour unless it is told to stand");
		return 0;
	}
	state->together.due = ncfg_together_now() + wait_ms;
	state->together.within = within;
	state->together.stage = NCFG_TOGETHER_ARMED;
	/* On time, and not after a round of the node's that waits on other hosts: one held
	 * 5.8 s once (10.1083). */
	if (ncfg_together_wake) {
		ncfg_together_wake((unsigned)wait_ms);
	}
	ncfg_log_emitf("together", NCFG_LOG_NOTE, "the change `%s` goes in here in %lld ms, with every host "
	    "that has it, and is undone after %u s unless it is told to stand", id, (long long)wait_ms,
	    (unsigned)within);
	return 1;
}

int ncfg_together_drop(ncfg_daemon_state_t *state, const char *id, char *err, size_t err_size)
{
	if (!mine(state, id, err, err_size)) {
		return 0;
	}
	if (state->together.stage == NCFG_TOGETHER_GOING || state->together.stage == NCFG_TOGETHER_IN_FORCE) {
		ncfg_error_set(err, err_size, "the change is in force here: `revert` undoes it");
		return 0;
	}
	if (busy(&state->together)) {
		ncfg_log_emitf("together", NCFG_LOG_NOTE, "the change `%s` is let go: nothing was applied", id);
		over(state, NCFG_TOGETHER_FAILED, "it was called off before its instant");
	}
	return 1;
}

int ncfg_together_look(ncfg_daemon_state_t *state, const char *id, char *err, size_t err_size)
{
	return mine(state, id, err, err_size);
}

/* Each file where it belongs. The first that cannot be written stops it, and what was
 * written before it is taken back. */
static int put_in_place(ncfg_daemon_state_t *state, const held_t *held, char *err, size_t err_size)
{
	ncfg_guard_look_t before;
	size_t            at;
	int               ok = 1;

	ncfg_guard_look(state, &before);
	for (at = 0; ok && at < held->count; at++) {
		char *path = ncfg_config_drop_in_path(state->paths.config, held->names[at], err, err_size);

		if (!path) {
			ok = 0;
		} else if (held->texts[at]) {
			char dir[1200];

			(void)snprintf(dir, sizeof(dir), "%s/conf.d", state->paths.config);
			(void)mkdir(dir, 0755);
			ok = ncfg_config_write_atomically(path, held->texts[at], strlen(held->texts[at]), 0644, NULL,
			    err, err_size);
		} else if (unlink(path) != 0 && errno != ENOENT) {
			ncfg_error_set(err, err_size, "%s could not be taken away: %s", path, strerror(errno));
			ok = 0;
		}
		free(path);
	}
	if (!ok) {
		ncfg_guard_take_back(state, &before);
		return 0;
	}
	ncfg_guard_changed(state, &before, 0);
	return 1;
}

int ncfg_together_due(ncfg_daemon_state_t *state)
{
	ncfg_together_t *now = &state->together;
	char             err[NCFG_ERROR_MAX] = "";
	held_t           held;
	int64_t          late;

	settle(state);
	if (now->stage != NCFG_TOGETHER_ARMED || (late = ncfg_together_now() - now->due) < 0) {
		return 0;
	}
	if (late > NCFG_TOGETHER_LATE || late > (int64_t)now->within * 500) {
		(void)snprintf(err, sizeof(err), "this host came to it %lld ms late, having slept or been busy, "
		    "so it was not applied: the others have moved on", (long long)late);
	} else if (held_read(state, &held, err, sizeof(err))) {
		if (put_in_place(state, &held, err, sizeof(err))) {
			held_free(&held);
			state->guard_window = now->within;
			now->stage = NCFG_TOGETHER_GOING;
			now->why[0] = '\0';
			ncfg_log_emitf("together", NCFG_LOG_NOTE, "the change `%s` goes in now, %lld ms after its "
			    "instant", now->id, (long long)late);
			return 1;
		}
		held_free(&held);
	}
	ncfg_log_emitf("together", NCFG_LOG_ERROR, "the change `%s` was not applied: %s", now->id, err);
	over(state, NCFG_TOGETHER_FAILED, err);
	return 0;
}

void ncfg_together_unmet(ncfg_daemon_state_t *state, const char *why)
{
	if (state->together.stage == NCFG_TOGETHER_GOING) {
		(void)snprintf(state->together.why, sizeof(state->together.why), "%s", why);
	}
}

void ncfg_together_went(ncfg_daemon_state_t *state, int armed)
{
	char why[sizeof(state->together.why)];

	if (state->together.stage != NCFG_TOGETHER_GOING) {
		return;
	}
	if (!armed) {
		/* With no window nothing undoes it but this: the files go back, and the next
		 * pass makes the machine what it was. */
		ncfg_guard_undo(state);
		(void)snprintf(why, sizeof(why), "%s", state->together.why[0] ? state->together.why
		    : "no window could be opened over it, so it was put back at once");
		over(state, NCFG_TOGETHER_UNDONE, why);
		return;
	}
	state->together.stage = NCFG_TOGETHER_IN_FORCE;
}
