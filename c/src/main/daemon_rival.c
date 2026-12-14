/*
 * daemon_rival.c -- keeping the network daemons netcfgd replaced from coming
 * back (project.md 10.1033).
 *
 * Selecting netcfgd stops, disables and masks the others, and that holds only
 * until something undoes it: an upgrade's maintainer scripts, an operator, or
 * a package written next year doing something nobody here has read. apt's hook
 * and dpkg's triggers run `netcfgd_select.sh reassert` after each package
 * operation; this is the line behind them, which knows nothing of packages.
 * Every minute the system daemon runs the same `reassert`, which asks the init
 * system and /proc what a rival can do now and stands it down again if it can
 * do anything -- start at boot, run, or be started by the next upgrade.
 *
 * **In the background, never inline.** The reconcile loop is single threaded
 * and answers `status`; a script that stops a service can take seconds, so it
 * is started on one look and collected on a later one, and killed with what it
 * started past two minutes.
 *
 * **Only the system daemon, as root, in the default run directory**, which is
 * the one whose machine this is: every test daemon runs elsewhere, and must
 * never stand down the network of the machine running the tests.
 * `NCFG_REASSERT` names another program, for a test to put a stub there.
 *
 * Its exit says what happened: 0 nothing had come back, 3 something had and
 * was stood down again -- the `netcfgd.rival` alarm, kept for an hour after so
 * that a person looking at the estate sees that a package fought netcfgd, not
 * only that it lost -- and 4 netcfgd is not the selected daemon here.
 *
 * **What that answer changes elsewhere.** contention.c gives an interface up
 * to another manager that claims it, which is right where netcfgd is merely
 * installed beside one. Where `reassert` has said netcfgd is the selected
 * daemon, a claim by a manager it replaced is that manager come back: the
 * interface is not given up, and `reassert` runs at once. A rival that ran
 * may have taken an address with it -- ifupdown's dhclient, NAKed for the
 * lease netcfgd holds, deconfigures the interface -- so after anything is
 * stood down the DHCP clients are asked to rebind, as after a sleep.
 */
#include "main_internal.h"

#include "ncfg/daemon.h"
#include "ncfg/log.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define RIVAL_PROGRAM  "/usr/sbin/netcfgd_select.sh"
#define RIVAL_EVERY    60u
#define RIVAL_DEADLINE 120u
#define RIVAL_KEPT     3600u

/* What the last run said: -1 not known yet, 1 netcfgd is the selected
 * daemon, 0 it is not. And whether a run was asked for before its minute. */
static int owns = -1;
static int kicked;
/* Whether this daemon runs the check at all: only the system one does. */
static int checking;

int ncfg_main_rival_owns(void)
{
	return checking ? owns : 0;
}

void ncfg_main_rival_kick(void)
{
	kicked = 1;
}

const char *ncfg_main_rival_program(const char *run_dir)
{
	const char *named = getenv("NCFG_REASSERT");

	if (named && named[0]) {
		checking = 1;
		return named;
	}
	if (geteuid() != 0 || !run_dir || strcmp(run_dir, NCFG_RUN_DIR_DEFAULT) != 0 ||
	    access(RIVAL_PROGRAM, X_OK) != 0) {
		return NULL;
	}
	checking = 1;
	return RIVAL_PROGRAM;
}

static void start(ncfg_main_rival_t *rival, const char *program, uint64_t now)
{
	int   out[2];
	pid_t child;

	if (pipe(out) != 0) {
		return;
	}
	(void)fcntl(out[0], F_SETFD, FD_CLOEXEC);
	(void)fcntl(out[0], F_SETFL, O_NONBLOCK);
	child = fork();
	if (child < 0) {
		close(out[0]);
		close(out[1]);
		return;
	}
	if (child == 0) {
		char *argv[3];
		int   null = open("/dev/null", O_RDONLY);

		/* Its own group, so the deadline's kill reaches what it started. */
		(void)setpgid(0, 0);
		if (null >= 0) {
			(void)dup2(null, 0);
		}
		(void)dup2(out[1], 1);
		(void)dup2(out[1], 2);
		argv[0] = (char *)(uintptr_t)(const void *)program;
		argv[1] = (char *)(uintptr_t)(const void *)"reassert";
		argv[2] = NULL;
		(void)execv(program, argv);
		_exit(127);
	}
	(void)setpgid(child, child);
	close(out[1]);
	rival->child = child;
	rival->out = out[0];
	rival->started = now;
	rival->used = 0;
	rival->output[0] = '\0';
}

/* What it has said so far, kept to the buffer; the rest is read and dropped
 * so a talkative child never blocks on a full pipe. */
static void drain(ncfg_main_rival_t *rival)
{
	char    scratch[256];
	ssize_t got;

	for (;;) {
		const size_t room = sizeof(rival->output) - 1u - rival->used;

		got = room > 0u ? read(rival->out, rival->output + rival->used, room)
		                : read(rival->out, scratch, sizeof(scratch));
		if (got <= 0) {
			break;
		}
		if (room > 0u) {
			rival->used += (size_t)got;
			rival->output[rival->used] = '\0';
		}
	}
}

/* Each line it said, into the log; the first "came back" into the alarm. */
static void read_out(ncfg_main_rival_t *rival, uint64_t now)
{
	char *line = rival->output;
	char *first = NULL;

	while (line && *line) {
		char *end = strchr(line, '\n');

		if (end) {
			*end = '\0';
		}
		if (*line) {
			ncfg_log_emitf("rival", NCFG_LOG_WARNING, "%.200s", line);
		}
		if (!first && strstr(line, "came back: ")) {
			first = strstr(line, "came back: ") + strlen("came back: ");
		}
		line = end ? end + 1 : NULL;
	}
	(void)snprintf(rival->found, sizeof(rival->found), "%.100s", first ? first : "");
	rival->stood_down_at = now;
}

int ncfg_main_rival_look(ncfg_main_rival_t *rival, const char *program, uint64_t now)
{
	int status = 0;
	int stood = 0;

	if (!program) {
		return 0;
	}
	if (rival->child > 0) {
		pid_t ended;

		drain(rival);
		ended = waitpid(rival->child, &status, WNOHANG);
		if (ended == 0) {
			if (now >= rival->started + RIVAL_DEADLINE) {
				ncfg_log_emitf("rival", NCFG_LOG_WARNING,
				    "%s reassert ran past %us and was ended", program, RIVAL_DEADLINE);
				(void)kill(-rival->child, SIGKILL);
				(void)waitpid(rival->child, NULL, 0);
				close(rival->out);
				rival->child = 0;
			}
			return 0;
		}
		close(rival->out);
		rival->child = 0;
		if (ended > 0) {
			owns = WIFEXITED(status) && WEXITSTATUS(status) == 4 ? 0
			     : WIFEXITED(status) && (WEXITSTATUS(status) == 0 || WEXITSTATUS(status) == 3)
			         ? 1 : owns;
			if (WIFEXITED(status) && WEXITSTATUS(status) == 3) {
				read_out(rival, now);
				stood = 1;
			} else if (!WIFEXITED(status) ||
			    (WEXITSTATUS(status) != 0 && WEXITSTATUS(status) != 4)) {
				ncfg_log_emitf("rival", NCFG_LOG_WARNING,
				    "%s reassert failed (%d): %.160s", program,
				    WIFEXITED(status) ? WEXITSTATUS(status) : -1, rival->output);
			}
		}
		rival->next = now + RIVAL_EVERY;
		/* The first of a streak only: one that cannot be cleared costs the
		 * alarm, not a rebind every minute. */
		{
			const int first = stood && !rival->streak;

			rival->streak = stood;
			return first;
		}
	}
	if (kicked) {
		kicked = 0;
		start(rival, program, now);
		rival->next = now + RIVAL_EVERY;
		return 0;
	}
	/* Not in the first minute: a switch to netcfgd starts the daemon and is
	 * still finishing its own work then. */
	if (rival->next == 0u) {
		rival->next = now + RIVAL_EVERY;
		return 0;
	}
	if (now >= rival->next) {
		start(rival, program, now);
		rival->next = now + RIVAL_EVERY;
	}
	return 0;
}

void ncfg_main_rival_want(const ncfg_main_rival_t *rival, uint64_t now, char *want, size_t cap)
{
	want[0] = '\0';
	if (rival->stood_down_at != 0u && now >= rival->stood_down_at &&
	    now - rival->stood_down_at < RIVAL_KEPT) {
		(void)snprintf(want, cap,
		    "warning a network daemon netcfgd replaced came back and was stood down again: %.85s",
		    rival->found[0] ? rival->found : "the log names it");
	}
}
