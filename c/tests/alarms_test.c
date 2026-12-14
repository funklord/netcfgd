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

	look(&alarms, &state, &loop, 0);
	check(said_count == 4 && heard("remove alarm netcfgd.config") &&
	          heard("remove alarm netcfgd.confirm") && heard("remove alarm netcfgd.probe") &&
	          heard("remove alarm netcfgd.resolv"),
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
