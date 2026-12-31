/*
 * alarms_test.c -- netcfgd's alarms in the estate's list (`src/main/
 * daemon_alarms.c`, project.md 10.1024), asked without a node: what each look
 * wants raised, and the lines it says to fuzznet for it.
 *
 * What has to hold: a condition is raised once and not again while it stands
 * unchanged; a moved sentence is raised again; a condition gone is cleared,
 * and only one that was raised -- but at the first look every one wanted
 * clear is cleared, for what an earlier run left; a drift before the first
 * pass is neither raised nor cleared; a refusal is asked again; and no
 * sentence is longer than fuzznet takes.
 */
#include "../src/main/main_internal.h"

#include "ncfg/daemon.h"

#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static char     said[16][320];
static uint64_t now_s = 100000u;
static int  said_count;
static int  refusing;

static size_t fake(const char *line, char *reply, size_t cap)
{
	if (said_count < 16) {
		(void)snprintf(said[said_count++], sizeof(said[0]), "%s", line);
	}
	return (size_t)snprintf(reply, cap, "%s", refusing ? "denied no" : "ok");
}

static int heard(const char *start)
{
	int at;

	for (at = 0; at < said_count; at++) {
		if (strncmp(said[at], start, strlen(start)) == 0) {
			return 1;
		}
	}
	return 0;
}

static void look(ncfg_main_alarms_t *alarms, const ncfg_daemon_state_t *state,
    const ncfg_reconcile_t *loop, int window)
{
	char want[NCFG_MAIN_ALARM_COUNT][NCFG_MAIN_ALARM_TEXT];
	int  known[NCFG_MAIN_ALARM_COUNT];

	said_count = 0;
	ncfg_main_alarms_want(state, loop, window, now_s, want, known);
	ncfg_main_alarms_say(alarms, want, known, fake);
}

/*
 * The rival check (10.1033) against a stub for `netcfgd_select.sh reassert`:
 * started on one look, collected on a later one, never waited for inline; an
 * exit of 3 raises `netcfgd.rival` with what came back, for an hour; an exit
 * of 0 raises nothing; one past its deadline is ended.
 */
static void rival_runs(void)
{
	char              dir[] = "/tmp/netcfgd-rival-XXXXXX";
	char              path[64];
	char              want[NCFG_MAIN_ALARM_TEXT];
	ncfg_main_rival_t rival;
	uint64_t          at = 1000u;
	FILE             *stub;
	int               tries;

	if (!mkdtemp(dir)) {
		check(0, "a scratch directory");
		return;
	}
	(void)snprintf(path, sizeof(path), "%s/reassert", dir);
	stub = fopen(path, "w");
	if (stub) {
		fputs("#!/bin/sh\n[ \"$1\" = reassert ] || exit 9\n"
		      "echo 'netcfgd_select.sh: came back: connman is in an OpenRC runlevel'\n"
		      "echo 'netcfgd_select.sh: stood down again; netcfgd runs the network'\nexit 3\n",
		    stub);
		fclose(stub);
	}
	(void)chmod(path, 0755);
	memset(&rival, 0, sizeof(rival));
	ncfg_main_rival_look(&rival, NULL, at);
	check(rival.child == 0, "no program, as for any daemon but the system one: nothing runs");
	check(ncfg_main_rival_owns() == 0, "  and an interface claimed is yielded, as it always was");
	check(ncfg_main_rival_program("/tmp/elsewhere") == NULL || getenv("NCFG_REASSERT"),
	    "a daemon in another run directory has no program");
	(void)setenv("NCFG_REASSERT", path, 1);
	check(ncfg_main_rival_program("/tmp/elsewhere") != NULL, "  unless a test names one");
	check(ncfg_main_rival_owns() == -1, "  and then whether netcfgd owns the network is not known yet");
	ncfg_main_rival_look(&rival, path, at);
	check(rival.child == 0, "not in the daemon's first minute");
	at += 60u;
	ncfg_main_rival_look(&rival, path, at);
	check(rival.child > 0, "  and after it, started in the background");
	{
		int rebind = 0;

		for (tries = 0; tries < 50 && rival.child > 0; tries++) {
			usleep(100000);
			rebind |= ncfg_main_rival_look(&rival, path, ++at);
		}
		check(rebind, "  and the look that collects a stand-down asks the clients to rebind");
	}
	check(rival.child == 0, "  and a later look collects it");
	check(rival.streak == 1, "  which stood something down");
	ncfg_main_rival_want(&rival, at, want, sizeof(want));
	check(strncmp(want, "warning ", 8) == 0 &&
	          strstr(want, "connman is in an OpenRC runlevel") != NULL,
	    "something stood down again is netcfgd.rival, naming what came back");
	ncfg_main_rival_want(&rival, at + 3599u, want, sizeof(want));
	check(want[0] != '\0', "  kept for the hour");
	ncfg_main_rival_want(&rival, at + 3600u, want, sizeof(want));
	check(want[0] == '\0', "  and gone after it");
	ncfg_main_rival_look(&rival, path, at + 1u);
	check(rival.child == 0, "it is not run again within the minute");
	check(ncfg_main_rival_owns() == 1, "an exit of 3 says netcfgd is the selected daemon");
	ncfg_main_rival_kick();
	ncfg_main_rival_look(&rival, path, at + 2u);
	check(rival.child > 0, "  and a claim seen on an interface runs it at once");
	{
		int rebind = 0;

		for (tries = 0; tries < 50 && rival.child > 0; tries++) {
			usleep(100000);
			rebind |= ncfg_main_rival_look(&rival, path, at + 3u);
		}
		check(rival.child == 0 && !rebind,
		    "  and a second stand-down in a row does not rebind the clients again");
	}

	stub = fopen(path, "w");
	if (stub) {
		fputs("#!/bin/sh\nexit 4\n", stub);
		fclose(stub);
	}
	memset(&rival, 0, sizeof(rival));
	ncfg_main_rival_kick();
	ncfg_main_rival_look(&rival, path, at);
	for (tries = 0; tries < 50 && rival.child > 0; tries++) {
		usleep(100000);
		(void)ncfg_main_rival_look(&rival, path, ++at);
	}
	check(ncfg_main_rival_owns() == 0, "an exit of 4 says it is not, and interfaces are yielded as before");

	stub = fopen(path, "w");
	if (stub) {
		fputs("#!/bin/sh\nexit 0\n", stub);
		fclose(stub);
	}
	memset(&rival, 0, sizeof(rival));
	ncfg_main_rival_look(&rival, path, at);
	at += 60u;
	ncfg_main_rival_look(&rival, path, at);
	for (tries = 0; tries < 50 && rival.child > 0; tries++) {
		usleep(100000);
		ncfg_main_rival_look(&rival, path, ++at);
	}
	ncfg_main_rival_want(&rival, at, want, sizeof(want));
	check(rival.child == 0 && want[0] == '\0', "nothing come back is no alarm");

	stub = fopen(path, "w");
	if (stub) {
		fputs("#!/bin/sh\nsleep 30\n", stub);
		fclose(stub);
	}
	memset(&rival, 0, sizeof(rival));
	ncfg_main_rival_look(&rival, path, at);
	at += 60u;
	ncfg_main_rival_look(&rival, path, at);
	ncfg_main_rival_look(&rival, path, at + 1u);
	check(rival.child > 0, "one still running is left to run");
	ncfg_main_rival_look(&rival, path, at + 121u);
	check(rival.child == 0, "  and ended past its deadline, with what it started");
	(void)unlink(path);
	check(rmdir(dir) == 0, "and the stub's directory is left empty");
}

int main(void)
{
	static char         long_text[600];
	ncfg_daemon_state_t state;
	ncfg_reconcile_t    loop;
	ncfg_main_alarms_t  alarms;
	char                want[NCFG_MAIN_ALARM_COUNT][NCFG_MAIN_ALARM_TEXT];
	int                 known[NCFG_MAIN_ALARM_COUNT];
	int                 kind;
	int                 longest = 1;

	memset(&state, 0, sizeof(state));
	memset(&loop, 0, sizeof(loop));
	memset(&alarms, 0, sizeof(alarms));

	rival_runs();
	look(&alarms, &state, &loop, 0);
	check(said_count == 7 && heard("remove alarm netcfgd.config") &&
	          heard("remove alarm netcfgd.confirm") && heard("remove alarm netcfgd.probe") &&
	          heard("remove alarm netcfgd.resolv") && heard("remove alarm netcfgd.rival") &&
	          heard("remove alarm netcfgd.estate") && heard("remove alarm netcfgd.data"),
	    "the first look clears what an earlier run may have left");
	check(!heard("remove alarm netcfgd.drift"), "  but not a drift before the first pass");
	look(&alarms, &state, &loop, 0);
	check(said_count == 0, "a look with nothing moved says nothing");

	state.diagnostics = (char *)"conf.d/x.conf:3: `devise` is not a block\nand more";
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 &&
	          heard("add alarm netcfgd.config error the configuration does not compile") &&
	          strstr(said[0], "`devise` is not a block") && !strstr(said[0], "more"),
	    "a configuration that does not compile raises netcfgd.config, its first line");
	look(&alarms, &state, &loop, 0);
	check(said_count == 0, "  once, and not again while it stands");
	state.diagnostics = (char *)"conf.d/x.conf:4: something else";
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("add alarm netcfgd.config error "), "  and again when it moves");
	state.diagnostics = NULL;
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("remove alarm netcfgd.config"), "  and cleared when it compiles");

	loop.drift_looked = 1;
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("remove alarm netcfgd.drift"),
	    "the first pass's look at drift clears what an earlier run left");
	loop.drift_standing = 2;
	(void)snprintf(loop.drift_standing_first, sizeof(loop.drift_standing_first),
	    "br0: link.add: br0 is <absent>");
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("add alarm netcfgd.drift warning 2 thing(s)") &&
	          strstr(said[0], "br0: link.add"),
	    "a drift no pass will put back raises netcfgd.drift");
	loop.drift_standing = 0;
	look(&alarms, &state, &loop, 1);
	check(said_count == 2 && heard("remove alarm netcfgd.drift") &&
	          heard("add alarm netcfgd.confirm warning "),
	    "a drift gone clears it, and an open window raises netcfgd.confirm");

	refusing = 1;
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("remove alarm netcfgd.confirm"), "a refused clear");
	refusing = 0;
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("remove alarm netcfgd.confirm"), "  is asked again");

	/* An uplink its probe says carries nothing (0119): and one nobody
	 * probes, `reachable` absent, is no fault. */
	{
		static ncfg_observed_link_t links[2];
		static ncfg_observed_t      observed;

		memset(links, 0, sizeof(links));
		memset(&observed, 0, sizeof(observed));
		links[0].name = (char *)"eth0";
		links[1].name = (char *)"wan0";
		links[1].reachable.has = 1;
		links[1].reachable.value = 0;
		links[1].probe_detail = (char *)"ping: 192.0.2.1 unreachable";
		observed.links = links;
		observed.link_count = 2;
		state.observed = &observed;
		look(&alarms, &state, &loop, 0);
		check(said_count == 1 && heard("add alarm netcfgd.probe warning 1 uplink(s) carry nothing") &&
		          strstr(said[0], "wan0: ping: 192.0.2.1"),
		    "an uplink its probe says is dead raises netcfgd.probe, the probe's own words");
		links[1].reachable.value = 1;
		look(&alarms, &state, &loop, 0);
		check(said_count == 1 && heard("remove alarm netcfgd.probe"), "  and alive, it is cleared");
		state.observed = NULL;
	}

	/* A resolv.conf fight netcfgd could not stop (10.1030): two minutes. */
	loop.resolv_fought_at = now_s - 30u;
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("add alarm netcfgd.resolv warning another program"),
	    "a resolv.conf fight netcfgd could not stop raises netcfgd.resolv");
	now_s += 200u;
	look(&alarms, &state, &loop, 0);
	check(said_count == 1 && heard("remove alarm netcfgd.resolv"),
	    "  and two minutes on with no fight seen, it is cleared");
	loop.resolv_fought_at = 0u;

	memset(long_text, 'x', sizeof(long_text) - 1u);
	state.diagnostics = long_text;
	loop.drift_standing = 1;
	(void)snprintf(loop.drift_standing_first, sizeof(loop.drift_standing_first), "%.150s",
	    long_text);
	ncfg_main_alarms_want(&state, &loop, 1, now_s, want, known);
	for (kind = 0; kind < NCFG_MAIN_ALARM_COUNT; kind++) {
		const char *sentence_at = strchr(want[kind], ' ');

		if (!want[kind][0]) {
			continue; /* not wanted: no observation here */
		}
		longest = longest && sentence_at && strlen(sentence_at + 1) >= 1u &&
		    strlen(sentence_at + 1) <= NCFG_MAIN_ALARM_SENTENCE;
	}
	check(longest, "no sentence is longer than fuzznet's 160 characters");
	state.diagnostics = (char *)"caf\xc3\xa9 is not a word";
	ncfg_main_alarms_want(&state, &loop, 0, now_s, want, known);
	check(strstr(want[NCFG_MAIN_ALARM_CONFIG], "caf?? is not") != NULL,
	    "  and none carries a byte outside ASCII");

	if (failures) {
		printf("alarms_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("alarms_test: all checks passed\n");
	return 0;
}
