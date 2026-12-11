/*
 * guard_test.c -- a change asked for through the daemon, until it stands
 * (doc/decision/0343): what it replaced is kept and put back, and the host
 * that asked closes its window by being heard twice.
 */
#include "ncfg/base.h"
#include "ncfg/daemon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	failures += condition ? 0 : 1;
}

static char base[] = "/tmp/netcfgd-c-guard-XXXXXX";

static void put(const char *name, const char *text)
{
	char  path[300];
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s/etc/conf.d/%s.conf", base, name);
	if (!text) {
		(void)unlink(path);
		return;
	}
	file = fopen(path, "w");
	if (file) {
		(void)fputs(text, file);
		(void)fclose(file);
	}
}

static int holds(const char *name, const char *text)
{
	char  path[300], got[200] = "";
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s/etc/conf.d/%s.conf", base, name);
	file = fopen(path, "r");
	if (!file) {
		return text == NULL;
	}
	got[fread(got, 1, sizeof(got) - 1u, file)] = '\0';
	(void)fclose(file);
	return text && strcmp(got, text) == 0;
}

static int undo_is_there(void)
{
	char path[300];

	(void)snprintf(path, sizeof(path), "%s/run/undo", base);
	return access(path, F_OK) == 0;
}

int main(void)
{
	ncfg_daemon_state_t state;
	ncfg_guard_look_t   before;
	char                dir[300], config[300], run[300];

	if (!mkdtemp(base)) {
		return 1;
	}
	(void)snprintf(config, sizeof(config), "%s/etc", base);
	(void)snprintf(run, sizeof(run), "%s/run", base);
	(void)mkdir(config, 0700);
	(void)mkdir(run, 0700);
	(void)snprintf(dir, sizeof(dir), "%s/etc/conf.d", base);
	(void)mkdir(dir, 0700);
	memset(&state, 0, sizeof(state));
	state.paths.config = config;
	state.paths.run = run;

	put("interface-eth0", "old\n");
	put("gone", "was here\n");
	ncfg_guard_look(&state, &before);
	put("gone", "an older client's\n");
	ncfg_guard_changed(&state, &before, 1);
	check(state.guard_pending && !state.guard_remote,
	    "a client that never said it reports back is not waited for");
	ncfg_guard_undo(&state);
	check(ncfg_guard_reached(&state, 0, 1) == NCFG_REACHED_UNDONE,
	    "one is told when its change is put back before it could ask");
	ncfg_guard_look(&state, &before);
	put("interface-eth0", "new\n");
	put("fresh", "added\n");
	put("gone", NULL);
	ncfg_guard_changed(&state, &before, 1);
	check(state.guard_pending && state.guard_remote && undo_is_there(),
	    "a change from another host is pending, and what it replaced is kept");
	ncfg_guard_look(&state, &before);
	put("interface-eth0", "newer\n");
	ncfg_guard_changed(&state, &before, 1);
	ncfg_guard_undo(&state);
	check(holds("interface-eth0", "old\n"),
	    "undone, a file edited twice holds what it held before the first");
	check(holds("fresh", NULL) && holds("gone", "was here\n"),
	    "  one that was added is gone, and one taken away is back");
	check(!undo_is_there() && !state.guard_pending, "  and nothing waits any more");

	ncfg_guard_look(&state, &before);
	put("interface-eth0", "kept\n");
	ncfg_guard_changed(&state, &before, 1);
	check(ncfg_guard_reached(&state, 0, 1) == NCFG_REACHED_NOT_YET,
	    "heard before it is in effect, the host is told to ask again");
	ncfg_guard_armed(&state, 1);
	check(ncfg_guard_reached(&state, 1, 2) == NCFG_REACHED_ONCE,
	    "heard once after it, the answer has still to be seen to arrive");
	check(ncfg_guard_reached(&state, 1, 2) == NCFG_REACHED_ONCE,
	    "  which the same call told again does not show");
	check(ncfg_guard_reached(&state, 1, 3) == NCFG_REACHED_KEEP, "  and the next one does");
	ncfg_guard_stands(&state);
	check(holds("interface-eth0", "kept\n") && !undo_is_there(), "kept, the file stays");
	check(ncfg_guard_reached(&state, 0, 4) == NCFG_REACHED_NOTHING,
	    "and with no window there is nothing to keep");

	ncfg_guard_armed(&state, 0);
	check(ncfg_guard_reached(&state, 1, 5) == NCFG_REACHED_A_PERSONS,
	    "a window `confirm` set is a person's, and being heard does not close it");
	ncfg_guard_stands(&state);

	ncfg_guard_look(&state, &before);
	put("interface-eth0", "refused\n");
	put("firewall", "shut\n");
	ncfg_guard_take_back(&state, &before);
	check(holds("interface-eth0", "kept\n") && holds("firewall", NULL) && !state.guard_pending,
	    "a refused one is taken back at once and leaves nothing waiting");

	put("interface-eth0", NULL);
	put("gone", NULL);
	check(rmdir(dir) == 0 && rmdir(config) == 0 && rmdir(run) == 0 && rmdir(base) == 0,
	    "and nothing else was left behind");
	printf("%s\n", failures ? "guard_test: FAILED" : "guard_test: all passed");
	return failures ? 1 : 0;
}
