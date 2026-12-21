/*
 * together.h -- a change that goes in on many hosts at one instant, this host's part
 * of it (doc/decision/0349).
 *
 * WHAT IT IS FOR
 *   A renumbering, a key both ends must have, a VLAN moved along a path: put on some
 *   hosts and not yet on others, these do not degrade, they cut a network in two
 *   (0285). So the files are handed to every host first and applied to nothing; each
 *   says whether it could; and then each is told how long to wait.
 *
 * WHY A WAIT AND NOT A TIME OF DAY
 *   Whoever asks measures how long a question takes to come back, and tells each host
 *   a number of milliseconds that ends at the same moment for all. The error is at
 *   most that round trip, a few milliseconds on a network, and no host's clock has
 *   to be right -- 0285 had each refuse where its clock was not known to be.
 *
 * WHAT HOLDS WHERE SOMETHING GOES WRONG
 *   **This host undoes the change by itself** unless it is told that it stands, as
 *   with any window (0343): whoever asks says so only when every host has it in force.
 *   A host too late, having slept or been busy, does not apply: after the others have
 *   put it back it would be the one that differs. What is held is gone with the daemon, and by
 *   itself after ten minutes.
 */
#ifndef NCFG_TOGETHER_H
#define NCFG_TOGETHER_H

#include <stddef.h>
#include <stdint.h>

#define NCFG_TOGETHER_ID_MAX 33u
/* How late an instant may be met and still be met, in milliseconds: half the time to be
 * told in, and this at most. The node's loop carries netcfgd's tick, and a round of
 * fuzznet's asking hosts that are gone holds it 3 s for each; at 2000 a host 5.8 s
 * late refused what the others had made and could still have confirmed. */
#define NCFG_TOGETHER_LATE 10000
/* The longest wait there is, and how long files are held with no word, in seconds. */
#define NCFG_TOGETHER_WAIT_MAX 3600
#define NCFG_TOGETHER_HELD 600

typedef enum {
	NCFG_TOGETHER_NONE,     /* nothing is held here */
	NCFG_TOGETHER_HELD_,    /* files are held; whether they would work is not known */
	NCFG_TOGETHER_READY,    /* they compile, and this host could carry them out */
	NCFG_TOGETHER_ARMED,    /* waiting for the instant */
	NCFG_TOGETHER_GOING,    /* written, and the pass that applies them not over */
	NCFG_TOGETHER_IN_FORCE, /* applied; undone unless told to stand */
	NCFG_TOGETHER_STANDS,
	NCFG_TOGETHER_UNDONE,   /* `why` says by what */
	NCFG_TOGETHER_FAILED    /* never applied: too late, or it could not be written */
} ncfg_together_stage_t;

typedef struct {
	char                  id[NCFG_TOGETHER_ID_MAX];
	ncfg_together_stage_t stage;
	int64_t               due;      /* CLOCK_BOOTTIME, milliseconds */
	int64_t               forgotten; /* the same, when what is held is let go */
	uint32_t              within;   /* seconds to be told in */
	size_t                actions;  /* what the plan would do, when it was looked at */
	char                  why[256];
	/* Where the estate will find this host: empty where it stays, or where the new
	 * address is not written in the configuration, as from DHCP. */
	char                  moves_to[64];
} ncfg_together_t;

/* `held`, `ready`, `armed`, ... as the answer says it. */
const char *ncfg_together_word(ncfg_together_stage_t stage);

/* Milliseconds since this machine was started, slept ones too. */
int64_t ncfg_together_now(void);

struct ncfg_daemon_state;

/*
 * Each answers 1, or 0 with a sentence and nothing changed. ID is whoever asks's name
 * for the change, 1 to 32 letters, digits and hyphens: another's, while one is held and
 * not forgotten, is refused.
 *
 * `hold` takes one drop-in by its name, its TEXT, or NULL for one to be taken away.
 * `check` compiles the configuration with them and plans it; KNOWN_AT is the address the
 * estate finds this host by, NULL where it has none. `arm` waits WAIT_MS from
 * now, again where it was armed already, so a better measure replaces a worse one.
 */
int ncfg_together_hold(struct ncfg_daemon_state *state, const char *id, const char *name,
    const char *text, char *err, size_t err_size);
int ncfg_together_check(struct ncfg_daemon_state *state, const char *id, const char *known_at,
    char *err, size_t err_size);
/* Asked for a pass at the instant, in milliseconds, where something serving the loop can
 * give one: fuzznet's `fzn_daemon_due`, which the node installs. NULL is no such thing,
 * and the change is met at the next pass, NCFG_TOGETHER_LATE late at most. */
extern void (*ncfg_together_wake)(unsigned milliseconds);

int ncfg_together_arm(struct ncfg_daemon_state *state, const char *id, int64_t wait_ms,
    uint32_t within, char *err, size_t err_size);
/* Let go of what is held; refused once it is in force, which `revert` ends. */
int ncfg_together_drop(struct ncfg_daemon_state *state, const char *id, char *err, size_t err_size);
/* Where it is now, and whether ID is the one: another's is nobody's business here. */
int ncfg_together_look(struct ncfg_daemon_state *state, const char *id, char *err, size_t err_size);

/*
 * The loop's three. At the start of a pass, whether the instant has come: the files are
 * written then, and a window asked for over them. What of it did not go in, where
 * something did not, which `why` then says. And after the pass, whether a window was
 * ARMED over it; with none it is put back.
 */
int ncfg_together_due(struct ncfg_daemon_state *state);
void ncfg_together_unmet(struct ncfg_daemon_state *state, const char *why);
void ncfg_together_went(struct ncfg_daemon_state *state, int armed);

#endif /* NCFG_TOGETHER_H */
