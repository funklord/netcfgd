/*
 * daemon_alarms.c -- what is wrong on this machine, said to the estate until it
 * is not (project.md 10.1024).
 *
 * fuzznet keeps alarms for the estate (its sec 1817): a condition, raised while
 * a check finds it and cleared by that check the first look it does not, never
 * by hand. The holder wanted every subsystem's standing faults there, and a
 * person looking at the estate should not have to open each machine to learn
 * that one of them is running a configuration it cannot read. So the node's
 * tick looks, every ten seconds, at three conditions netcfgd already knows:
 *
 *   netcfgd.config   error    the configuration does not compile; the last
 *                             that did is what stands
 *   netcfgd.drift    warning  the machine differs from its configuration, and
 *                             no pass is going to put it back (`report`, a
 *                             refusal)
 *   netcfgd.confirm  warning  a change is applied and waits to be confirmed;
 *                             it is put back if it is not
 *   netcfgd.probe    warning  an uplink's probe says it carries nothing (0119);
 *                             a link nobody probes is never this
 *   netcfgd.resolv   warning  another program keeps taking /etc/resolv.conf
 *                             back and netcfgd could not stop it, within the
 *                             last two minutes (10.1030)
 *   netcfgd.rival    warning  a network daemon netcfgd replaced came back and
 *                             was stood down again, within the hour (10.1033)
 *   netcfgd.estate   warning  the estate's file has a version this host cannot
 *                             take, and it keeps the last it took (0350)
 *   netcfgd.data     warning  an uplink has carried 80 or 90 per cent of its
 *                             month's `data_limit`, and an error at all of it
 *                             (10.1190)
 *
 * Only a change is said: raised, its sentence moved, or cleared. A drift is
 * not cleared before the first pass has looked, or a restart would write a
 * clear and a raise for every drift that stood across it.
 */
#include "main_internal.h"

#include "ncfg/daemon.h"
#include "ncfg/log.h"

#include <stdio.h>
#include <string.h>

static const char *const subject[NCFG_MAIN_ALARM_COUNT] = {
	[NCFG_MAIN_ALARM_CONFIG] = "netcfgd.config",
	[NCFG_MAIN_ALARM_DRIFT] = "netcfgd.drift",
	[NCFG_MAIN_ALARM_CONFIRM] = "netcfgd.confirm",
	[NCFG_MAIN_ALARM_PROBE] = "netcfgd.probe",
	[NCFG_MAIN_ALARM_RESOLV] = "netcfgd.resolv",
	[NCFG_MAIN_ALARM_RIVAL] = "netcfgd.rival",
	[NCFG_MAIN_ALARM_ESTATE] = "netcfgd.estate",
	[NCFG_MAIN_ALARM_DATA] = "netcfgd.data",
};

/* A sentence for one line of fuzznet's: its first line, in ASCII -- a byte
 * outside it a `?`, so a cut cannot end inside a character -- and short. */
static void sentence(char *out, size_t cap, const char *text)
{
	size_t at;
	size_t put = 0;

	for (at = 0; text && text[at] && text[at] != '\n' && put + 1u < cap; at++) {
		const unsigned char c = (unsigned char)text[at];

		out[put++] = c < 0x20u || c == 0x7fu ? ' ' : c > 0x7fu ? '?' : (char)c;
	}
	out[put] = '\0';
}

void ncfg_main_alarms_want(const ncfg_daemon_state_t *state, const ncfg_reconcile_t *loop,
    int window_open, uint64_t now, char (*want)[NCFG_MAIN_ALARM_TEXT], int *known)
{
	char line[NCFG_MAIN_ALARM_TEXT];
	int  kind;

	for (kind = 0; kind < NCFG_MAIN_ALARM_COUNT; kind++) {
		want[kind][0] = '\0';
		known[kind] = 1;
	}
	if (state && state->diagnostics) {
		sentence(line, 120u, state->diagnostics);
		(void)snprintf(want[NCFG_MAIN_ALARM_CONFIG], NCFG_MAIN_ALARM_TEXT,
		    "error the configuration does not compile, so the last that did stands: %.120s", line);
	}
	known[NCFG_MAIN_ALARM_DRIFT] = loop && loop->drift_looked;
	if (loop && loop->drift_looked && loop->drift_standing > 0u) {
		sentence(line, 110u, loop->drift_standing_first);
		(void)snprintf(want[NCFG_MAIN_ALARM_DRIFT], NCFG_MAIN_ALARM_TEXT,
		    "warning %zu thing(s) differ from the configuration and no pass will put them back; "
		    "`ncfg plan` lists them: %.80s", loop->drift_standing, line);
	}
	if (state && state->observed) {
		const ncfg_observed_t *observed = state->observed;
		size_t                 dead = 0;
		size_t                 at;
		const char            *first = NULL;
		const char            *why = NULL;

		for (at = 0; at < observed->link_count; at++) {
			const ncfg_observed_link_t *link = &observed->links[at];

			if (link->reachable.has && !link->reachable.value && dead++ == 0u) {
				first = link->name;
				why = link->probe_detail;
			}
		}
		if (dead > 0u) {
			sentence(line, 80u, why ? why : "");
			(void)snprintf(want[NCFG_MAIN_ALARM_PROBE], NCFG_MAIN_ALARM_TEXT,
			    "warning %zu uplink(s) carry nothing, by their probe: %.32s%s%.80s", dead,
			    first ? first : "?", line[0] ? ": " : "", line);
		}
	}
	if (loop && loop->resolv_fought_at != 0u && now >= loop->resolv_fought_at &&
	    now - loop->resolv_fought_at < 120u) {
		(void)snprintf(want[NCFG_MAIN_ALARM_RESOLV], NCFG_MAIN_ALARM_TEXT,
		    "warning another program keeps taking /etc/resolv.conf back and netcfgd could "
		    "not stop it, so names may not resolve as configured; the log names it");
	}
	if (window_open) {
		(void)snprintf(want[NCFG_MAIN_ALARM_CONFIRM], NCFG_MAIN_ALARM_TEXT,
		    "warning a change is applied and waits to be confirmed; `ncfg confirm`, or it is put "
		    "back");
	}
	/* fuzznet takes a sentence of 1 to 160 characters, after the level. */
	for (kind = 0; kind < NCFG_MAIN_ALARM_COUNT; kind++) {
		char *sentence_at = strchr(want[kind], ' ');

		if (sentence_at && strlen(sentence_at + 1) > NCFG_MAIN_ALARM_SENTENCE) {
			sentence_at[1u + NCFG_MAIN_ALARM_SENTENCE] = '\0';
		}
	}
}

void ncfg_main_alarms_say(ncfg_main_alarms_t *alarms, char (*want)[NCFG_MAIN_ALARM_TEXT],
    const int *known, size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	char request[NCFG_MAIN_ALARM_TEXT + 64];
	char said[256];
	int  kind;

	for (kind = 0; kind < NCFG_MAIN_ALARM_COUNT; kind++) {
		const int first = !alarms->looked[kind];

		if (!known[kind]) {
			continue;
		}
		if (want[kind][0]) {
			if (!first && strcmp(alarms->said[kind], want[kind]) == 0) {
				continue;
			}
			(void)snprintf(request, sizeof(request), "add alarm %s %s", subject[kind],
			    want[kind]);
		} else {
			/* Nothing to clear but what was raised -- and, at the first look,
			 * what an earlier run may have left. */
			if (!first && !alarms->said[kind][0]) {
				continue;
			}
			(void)snprintf(request, sizeof(request), "remove alarm %s", subject[kind]);
		}
		said[0] = '\0';
		/* Kept as wanted only once fuzznet took it, so a refusal is asked
		 * again at the next look rather than believed. */
		if (ask(request, said, sizeof(said)) > 0u && strncmp(said, "ok", 2) == 0) {
			(void)snprintf(alarms->said[kind], sizeof(alarms->said[kind]), "%s", want[kind]);
			alarms->looked[kind] = 1;
		} else if (strncmp(alarms->refused[kind], said, 120u) != 0) {
			/* Said once a refusal, not each look it stands. */
			(void)snprintf(alarms->refused[kind], sizeof(alarms->refused[kind]), "%.120s", said);
			ncfg_log_emitf("alarm", NCFG_LOG_WARNING, "fuzznet did not take `%.40s`: %.120s",
			    request, said[0] ? said : "no answer");
		}
	}
}
