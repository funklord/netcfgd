/*
 * hostup_text.c -- fuzznet's answers about holds, as a person reads them
 * (project.md 10.1022).
 *
 * `ncfg holds` printed fuzznet's own line -- `ok 0 2 0 3d83...,30a4...,
 * netcfgd_nfs,1797313832,900,0,1797314732 ...` -- which says everything and
 * which nobody reads. The answers are fuzznet's (its sec 1815):
 *
 *     get hostup T   ok held UNTIL COUNT HEARD | ok idle NEXT HEARD
 *     list hostup    ok FROM SHOWN MORE TARGET,HOLDER,TAG,FROM,FOR,EVERY,UNTIL ...
 *
 * with times in seconds since the epoch, `-` for none. A row may carry the two
 * hosts' names after its seven fields, `,TARGET_NAME,HOLDER_NAME`, each one
 * word in the local escape -- a byte up to a space, a `%`, a comma or DEL as
 * `%` and two hex digits, UTF-8 as it stands, `\xc3\x85sas%20telefon` -- and
 * `-` for a host not named (fuzznet sec 2094, project.md 10.1142).
 */
#include "ncfg/cli.h"
#include "ncfg/json_write.h"

#include "ncfg_fuzznet.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* A moment as the clock on the wall says it: the time today, the date and
 * time on another day. */
static void moment(unsigned long long at, time_t now, char *out, size_t cap)
{
	const time_t when = (time_t)at;
	struct tm    then;
	struct tm    today;

	if (!localtime_r(&when, &then) || !localtime_r(&now, &today)) {
		(void)snprintf(out, cap, "%llu", at);
		return;
	}
	if (then.tm_year == today.tm_year && then.tm_yday == today.tm_yday) {
		(void)strftime(out, cap, "%H:%M", &then);
	} else {
		(void)strftime(out, cap, "%Y-%m-%d %H:%M", &then);
	}
}

/* How long ago a host was heard, from fuzznet's seconds or `-`. */
static void heard_text(const char *heard, char *out, size_t cap)
{
	char              *end = NULL;
	unsigned long long seconds;

	if (!heard || strcmp(heard, "-") == 0) {
		(void)snprintf(out, cap, "never heard");
		return;
	}
	seconds = strtoull(heard, &end, 10);
	if (!end || *end) {
		(void)snprintf(out, cap, "heard %s", heard);
	} else if (seconds < 120u) {
		(void)snprintf(out, cap, "heard %llu s ago", seconds);
	} else if (seconds < 7200u) {
		(void)snprintf(out, cap, "heard %llu min ago", seconds / 60u);
	} else {
		(void)snprintf(out, cap, "heard %llu h ago", seconds / 3600u);
	}
}

int ncfg_cli_hostup_get_text(const char *who, const char *answer, time_t now, char *out,
    size_t cap)
{
	char               state[16];
	char               first[32];
	char               second[32];
	char               third[32];
	char               when[40];
	char               heard[40];
	int                words;
	unsigned long long at;

	words = sscanf(answer, "ok %15s %31s %31s %31s", state, first, second, third);
	if (words >= 4 && strcmp(state, "held") == 0) {
		unsigned long count = strtoul(second, NULL, 10);

		at = strtoull(first, NULL, 10);
		moment(at, now, when, sizeof(when));
		heard_text(third, heard, sizeof(heard));
		(void)snprintf(out, cap, "%s: held until %s, by %lu hold%s; %s\n", who, when, count,
		    count == 1u ? "" : "s", heard);
		return 1;
	}
	if (words >= 3 && strcmp(state, "idle") == 0) {
		heard_text(second, heard, sizeof(heard));
		if (strcmp(first, "-") == 0) {
			(void)snprintf(out, cap, "%s: nothing holds it; %s\n", who, heard);
		} else {
			moment(strtoull(first, NULL, 10), now, when, sizeof(when));
			(void)snprintf(out, cap, "%s: nothing holds it until a hold starts at %s; %s\n",
			    who, when, heard);
		}
		return 1;
	}
	return 0;
}

/* A listed name's bytes at most, unescaped: fuzznet's FZN_HOSTUP_USER_NAME_MAX,
 * a key's 64 hex digits; and escaped, three bytes for each, its
 * FZN_HOSTUP_USER_NAME_SHOWN_MAX. `host/name` itself holds 32. */
#define NAME_MAX_BYTES 64
#define NAME_SHOWN_MAX 192

/* One escaped name of a row into `out`, NUL-ended: empty for `-`, and for one
 * that does not unescape, fit or draw -- a host from before's, a broken one's --
 * which is then shown by its key. */
static void name_of(const char *escaped, char *out, size_t cap)
{
	char bytes[NAME_MAX_BYTES];
	long n;

	out[0] = '\0';
	if (strcmp(escaped, "-") == 0) {
		return;
	}
	n = ncfg_fuzznet_unescape(escaped, strlen(escaped), bytes, sizeof(bytes));
	if (n <= 0 || (size_t)n >= cap || !ncfg_fuzznet_name_ok(bytes, (size_t)n)) {
		return;
	}
	memcpy(out, bytes, (size_t)n);
	out[n] = '\0';
}

/* A row's two names, where fuzznet added them past its seven fields, each
 * unescaped: `-`, absent or unreadable are all "none", left empty. */
static void row_names(const char *row, char *target, char *holder, size_t cap)
{
	const char *at = row;
	int         commas = 0;
	char        one[NAME_SHOWN_MAX + 1] = "";
	char        two[NAME_SHOWN_MAX + 1] = "";

	target[0] = holder[0] = '\0';
	while (*at && *at != ' ' && *at != '\n' && commas < 7) {
		commas += *at++ == ',';
	}
	if (commas < 7 || sscanf(at, "%192[^, \n],%192[^, \n]", one, two) != 2) {
		return;
	}
	name_of(one, target, cap);
	name_of(two, holder, cap);
}

int ncfg_cli_hostup_list_text(const char *answer, time_t now, char *out, size_t cap,
    unsigned long *next)
{
	unsigned long from = 0;
	unsigned long shown = 0;
	int           more = 0;
	const char   *row;
	size_t        used = 0;
	int           skip;

	out[0] = '\0';
	*next = 0;
	if (sscanf(answer, "ok %lu %lu %d", &from, &shown, &more) != 3) {
		return 0;
	}
	/* Past `ok`, FROM, SHOWN and MORE. */
	row = answer;
	for (skip = 0; skip < 4 && row; skip++) {
		row = strchr(row, ' ');
		row = row ? row + 1 : NULL;
	}
	while (row && *row && *row != '\n') {
		char               target[32];
		char               holder[32];
		char               tag[96];
		unsigned long long start = 0;
		unsigned long long lasts = 0;
		unsigned long long every = 0;
		unsigned long long until = 0;
		char               when[40];
		char               begun[40];
		const char        *space = strchr(row, ' ');
		int                wrote;

		if (sscanf(row, "%31[^,],%31[^,],%95[^,],%llu,%llu,%llu,%llu", target, holder, tag,
		        &start, &lasts, &every, &until) == 7) {
			char        machine_name[NAME_MAX_BYTES + 1];
			char        holder_name[NAME_MAX_BYTES + 1];
			const char *machine_shown;
			const char *holder_shown;

			/* Each name whole, as it draws: cut to the key's room it could
			 * end inside a character. */
			row_names(row, machine_name, holder_name, sizeof(machine_name));
			machine_shown = machine_name[0] ? machine_name : target;
			holder_shown = holder_name[0] ? holder_name : holder;
			moment(until, now, when, sizeof(when));
			if (start > (unsigned long long)now) {
				moment(start, now, begun, sizeof(begun));
				wrote = snprintf(out + used, cap - used,
				    "%s  held by %s as %s from %s until %s%s\n", machine_shown, holder_shown,
				    tag, begun, when, every ? ", again each period" : "");
			} else {
				wrote = snprintf(out + used, cap - used, "%s  held by %s as %s until %s%s\n",
				    machine_shown, holder_shown, tag, when, every ? ", again each period" : "");
			}
			if (wrote < 0 || (size_t)wrote >= cap - used) {
				break;
			}
			used += (size_t)wrote;
		}
		row = space ? space + 1 : NULL;
	}
	*next = more ? from + shown : 0;
	return 1;
}

int ncfg_cli_hostup_list_json(const char *answer, ncfg_json_writer_t *writer,
    unsigned long *next)
{
	unsigned long from = 0;
	unsigned long shown = 0;
	int           more = 0;
	const char   *row = answer;
	int           skip;

	*next = 0;
	if (sscanf(answer, "ok %lu %lu %d", &from, &shown, &more) != 3) {
		return 0;
	}
	for (skip = 0; skip < 4 && row; skip++) {
		row = strchr(row, ' ');
		row = row ? row + 1 : NULL;
	}
	while (row && *row && *row != '\n') {
		char               target[32];
		char               holder[32];
		char               tag[96];
		unsigned long long start = 0;
		unsigned long long lasts = 0;
		unsigned long long every = 0;
		unsigned long long until = 0;
		const char        *space = strchr(row, ' ');

		if (sscanf(row, "%31[^,],%31[^,],%95[^,],%llu,%llu,%llu,%llu", target, holder, tag,
		        &start, &lasts, &every, &until) == 7) {
			char machine_name[NAME_MAX_BYTES + 1];
			char holder_name[NAME_MAX_BYTES + 1];

			row_names(row, machine_name, holder_name, sizeof(machine_name));
			ncfg_json_write_object_begin(writer);
			ncfg_json_write_member_string(writer, "machine", target);
			if (machine_name[0]) {
				ncfg_json_write_member_string(writer, "machine_name", machine_name);
			}
			ncfg_json_write_member_string(writer, "holder", holder);
			if (holder_name[0]) {
				ncfg_json_write_member_string(writer, "holder_name", holder_name);
			}
			ncfg_json_write_member_string(writer, "tag", tag);
			ncfg_json_write_key(writer, "from");
			ncfg_json_write_uint(writer, start);
			ncfg_json_write_key(writer, "for");
			ncfg_json_write_uint(writer, lasts);
			ncfg_json_write_key(writer, "every");
			ncfg_json_write_uint(writer, every);
			ncfg_json_write_key(writer, "until");
			ncfg_json_write_uint(writer, until);
			ncfg_json_write_object_end(writer);
		}
		row = space ? space + 1 : NULL;
	}
	*next = more ? from + shown : 0;
	return 1;
}
