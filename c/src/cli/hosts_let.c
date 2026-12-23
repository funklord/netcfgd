/*
 * hosts_let.c -- `ncfg hosts let`: what a host of the estate may do on the others.
 *
 *     ncfg hosts let                                   what is said of whom
 *     ncfg hosts let HOST none|view|laptop|admin       say it of HOST's machine
 *     ncfg hosts let HOST default                      say nothing of it any more
 *
 * One of fuzznet's rules (`node/rule.h` there, its secs 1871 and 1899), in netcfgd's
 * words for the tiers, so that a machine with no fuzznet program but netcfgd can hold a
 * host to less than the whole estate, as one that only watches. fuzznet keeps the rule,
 * carries it to every host and refuses by it; netcfgd reads the level in the call
 * (`ncfg_node_visit_t`) and lowers `remote` to it. **The rule is a machine's and not a
 * host's**, as whoever is on that machine can use any host there; and it is about all
 * that fuzznet offers, not netcfgd alone.
 *
 * **Held to less is a ban and its exception** (fuzznet sec 1935, a9f9aa3b): an estate's
 * rules start from everything allowed, so a rule that gives `look` gives nothing more and
 * holds nobody to it. So `none` is `nothing everything all MACHINE`, and `view` and
 * `laptop` the same with `still look` or `still use` beside it, which give over the ban
 * that much; under a start of `deny` they read the same. `admin` gives `manage`.
 */
#include "subcommand_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOSTS_MAX   4096u
#define RULES_MAX   256u
#define MACHINE_LEN 16u
#define ASK_MS      5000

typedef struct {
	char id[9];
	char level[16]; /* `still-look` the longest */
	char what[80];
	char where[160];
	char who[256];
} rule_t;

/* netcfgd's tiers and what fuzznet calls the same. */
static const struct {
	const char *tier, *level, *says;
	int         banned; /* written as `nothing`, with `still LEVEL` beside it but for none */
} levels[] = {
	{ "none", "nothing", "may do nothing on the estate's other machines", 1 },
	{ "view", "look", "may look at the estate's other machines, and change nothing there", 1 },
	{ "laptop", "use", "may do what a laptop's user would on the estate's other machines", 1 },
	{ "admin", "manage", "may do everything on the estate's other machines", 0 },
};
#define LEVELS (sizeof(levels) / sizeof(levels[0]))

static const char *tier_of(const char *level)
{
	size_t at;

	/* `still-look` is the exception to a ban, and the tier is what it lets. */
	if (strncmp(level, "still-", 6u) == 0) {
		level += 6;
	}
	for (at = 0; at < LEVELS; at++) {
		if (strcmp(levels[at].level, level) == 0) {
			return levels[at].tier;
		}
	}
	return level;
}

/* LINE to the host that keeps the rules: its answer after `ok `, or 0 with why. */
static int asked(const char *line, char *reply, size_t cap, char *err, size_t err_size)
{
	char socket[1100];
	int  silent = 0;

	err[0] = '\0';
	if (!ncfg_fuzznet_at_socket(socket, sizeof(socket)) ||
	    !ncfg_fuzznet_ask(socket, line, reply, cap, ASK_MS, &silent, err, err_size)) {
		if (!err[0]) {
			ncfg_error_set(err, err_size, "this user's host did not answer");
		}
		return 0;
	}
	if (strncmp(reply, "ok ", 3u) != 0) {
		ncfg_error_set(err, err_size, "%s", reply);
		return 0;
	}
	memmove(reply, reply + 3, strlen(reply + 3) + 1u);
	return 1;
}

/* The machine the host of KEY says it is on: 1, or 0 where it has not said yet. */
static int machine_of(const char *key, char out[MACHINE_LEN + 1u])
{
	char        line[NCFG_FUZZNET_REQUEST_MAX];
	char        reply[1024];
	char        err[NCFG_ERROR_MAX];
	const char *last;

	(void)snprintf(line, sizeof(line), "get setting host=%.64s host/machine", key);
	if (!asked(line, reply, sizeof(reply), err, sizeof(err))) {
		return 0;
	}
	last = strrchr(reply, ' ');
	last = last ? last + 1 : reply;
	if (strlen(last) != MACHINE_LEN || strspn(last, "0123456789abcdef") != MACHINE_LEN) {
		return 0;
	}
	memcpy(out, last, MACHINE_LEN + 1u);
	return 1;
}

/* The next field of a rule's five, ended by STOP or, for the last, the text's end. */
static int field(const char **at, char stop, char *out, size_t cap)
{
	const char  *end = stop ? strchr(*at, stop) : *at + strlen(*at);
	const size_t length = end ? (size_t)(end - *at) : cap;

	if (length >= cap) {
		return 0;
	}
	memcpy(out, *at, length);
	out[length] = '\0';
	*at = end + (stop ? 1 : 0);
	return 1;
}

/* Every rule of the estate's, from fuzznet's `list rule`, ten an answer. */
static int rules_read(rule_t *rules, size_t cap, size_t *count, char *err, size_t err_size)
{
	char     reply[8192];
	char     line[64];
	unsigned from = 0;
	unsigned first;
	unsigned shown;
	int      more = 1;

	*count = 0;
	while (more) {
		char *rest = NULL;
		char *word;
		int   used = 0;

		(void)snprintf(line, sizeof(line), "list rule %u", from);
		if (!asked(line, reply, sizeof(reply), err, err_size)) {
			return 0;
		}
		if (sscanf(reply, "%u %u %d%n", &first, &shown, &more, &used) != 3) {
			ncfg_error_set(err, err_size, "the estate's rules came back as nothing known here");
			return 0;
		}
		for (word = strtok_r(reply + used, " ", &rest); word; word = strtok_r(NULL, " ", &rest)) {
			const char *at = word;
			char        until[24];
			char        who[256];
			long        length;
			rule_t     *rule = &rules[*count];

			if (*count == cap) {
				ncfg_error_set(err, err_size, "the estate has over %zu rules, more than are read "
				    "here", cap);
				return 0;
			}
			if (!field(&at, ',', rule->id, sizeof(rule->id)) ||
			    !field(&at, ',', rule->level, sizeof(rule->level)) ||
			    !field(&at, ',', rule->what, sizeof(rule->what)) ||
			    !field(&at, ',', rule->where, sizeof(rule->where)) ||
			    !field(&at, ',', until, sizeof(until)) || !field(&at, '\0', who, sizeof(who)) ||
			    (length = ncfg_fuzznet_unescape(who, strlen(who), rule->who,
			         sizeof(rule->who) - 1u)) < 0) {
				ncfg_error_set(err, err_size, "one of the estate's rules came back as nothing "
				    "known here: %.100s", word);
				return 0;
			}
			rule->who[length] = '\0';
			(*count)++;
		}
		/* A page that does not move on would be asked for ever. */
		if (more && shown == 0u) {
			break;
		}
		from += shown;
	}
	return 1;
}

/* The hosts on MACHINE by the estate's names for them, or the machine's own digits. */
static void called(const char *machine, char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t count, char *out,
    size_t cap)
{
	size_t at;
	size_t used = 0;

	out[0] = '\0';
	for (at = 0; at < count; at++) {
		char on[MACHINE_LEN + 1u];
		char name[256];
		int  wrote;

		if (!machine_of(keys[at], on) || strcmp(on, machine) != 0) {
			continue;
		}
		if (!ncfg_cli_estate_host_name(keys[at], name, sizeof(name)) || !name[0]) {
			(void)snprintf(name, sizeof(name), "%.16s", keys[at]);
		}
		if (used && strstr(out, name)) {
			continue; /* a machine's hosts, root's and a person's, often go by one name */
		}
		wrote = snprintf(out + used, cap - used, "%s%s", used ? ", " : "", name);
		if (wrote < 0 || (size_t)wrote >= cap - used) {
			return;
		}
		used += (size_t)wrote;
	}
	if (!used) {
		(void)snprintf(out, cap, "machine %s", machine);
	}
}

static int list(const ncfg_cli_options_t *options, const rule_t *rules, size_t count,
    char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t hosts, char *err, size_t err_size)
{
	ncfg_buf_t         buf;
	ncfg_json_writer_t writer;
	size_t             at;
	int                ok = 1;

	ncfg_buf_init(&buf, 0);
	ncfg_json_write_init(&writer, &buf);
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < count; at++) {
		const rule_t *rule = &rules[at];
		char          who[1024];
		size_t        other;

		/* A ban with its exception beside it is one thing said: the exception's tier. */
		if (strcmp(rule->level, "nothing") == 0) {
			for (other = 0; other < count; other++) {
				if (strncmp(rules[other].level, "still-", 6u) == 0 && strcmp(rules[other].who, rule->who) == 0 &&
				    strcmp(rules[other].what, rule->what) == 0 && strcmp(rules[other].where, rule->where) == 0) {
					break;
				}
			}
			if (other < count) {
				continue;
			}
		}
		if (strcmp(rule->who, "machine:all") == 0) {
			(void)snprintf(who, sizeof(who), "every host");
		} else if (strncmp(rule->who, "machine:", 8u) == 0) {
			called(rule->who + 8, keys, hosts, who, sizeof(who));
		} else {
			(void)snprintf(who, sizeof(who), "%s", rule->who);
		}
		if (options->json) {
			ncfg_json_write_object_begin(&writer);
			ncfg_json_write_member_string(&writer, "who", who);
			ncfg_json_write_member_string(&writer, "principal", rule->who);
			ncfg_json_write_member_string(&writer, "tier", tier_of(rule->level));
			ncfg_json_write_member_string(&writer, "what", rule->what);
			ncfg_json_write_member_string(&writer, "where", rule->where);
			ncfg_json_write_object_end(&writer);
			continue;
		}
		ncfg_out_writef("%-24s %s%s%s%s%s\n", who, tier_of(rule->level),
		    strcmp(rule->what, "everything") != 0 ? ", of " : "",
		    strcmp(rule->what, "everything") != 0 ? rule->what : "",
		    strcmp(rule->where, "all") != 0 ? ", on machine " : "",
		    strcmp(rule->where, "all") != 0 ? rule->where : "");
	}
	ncfg_json_write_array_end(&writer);
	if (options->json) {
		ok = ncfg_cli_say_json(&writer, "the estate's rules", err, err_size);
	} else if (count == 0u) {
		ncfg_out_writef("no host is held to less than another: each may do what a machine's `remote` opens\n");
	}
	ncfg_buf_free(&buf);
	return ok;
}

int ncfg_cli_hosts_let(const ncfg_cli_options_t *options, const char **rest, size_t count, char *err,
    size_t err_size)
{
	static char   keys[HOSTS_MAX][NCFG_FUZZNET_KEY_TEXT];
	static rule_t rules[RULES_MAX];
	char          host[NCFG_FUZZNET_KEY_TEXT];
	char          name[256];
	char          who[8u + MACHINE_LEN + 1u] = "machine:";
	char          own[MACHINE_LEN + 1u];
	char          line[NCFG_FUZZNET_REQUEST_MAX];
	char          reply[1024];
	size_t        hosts = 0;
	size_t        said = 0;
	size_t        at;
	size_t        level;
	int           forget;

	if (count == 0u) {
		return ncfg_cli_estate_hosts(options, keys, HOSTS_MAX, &hosts, err, err_size) &&
		    rules_read(rules, RULES_MAX, &said, err, err_size) &&
		    list(options, rules, said, keys, hosts, err, err_size);
	}
	forget = count == 2u && strcmp(rest[1], "default") == 0;
	for (level = 0; count == 2u && level < LEVELS && strcmp(rest[1], levels[level].tier) != 0; level++) {
	}
	if (count != 2u || (level == LEVELS && !forget)) {
		ncfg_error_set(err, err_size, "`ncfg hosts let HOST none|view|laptop|admin|default`, and "
		    "`ncfg hosts let` lists what is said");
		return 0;
	}
	if (!ncfg_cli_reach(options, rest[0], host, sizeof(host), err, err_size)) {
		return 0;
	}
	if (!machine_of(host, who + 8)) {
		ncfg_error_set(err, err_size, "%s has not told the estate which machine it is on, which a "
		    "host does within a few minutes of joining; until then nothing can be said of it", rest[0]);
		return 0;
	}
	/* **Not the machine this is asked from**: what it takes away it could not give back. */
	if (!asked("get identity", reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (level < LEVELS - 1u && machine_of(reply, own) && strcmp(own, who + 8) == 0) {
		ncfg_error_set(err, err_size, "%s is this machine, which would no longer manage the others "
		    "nor be able to take that back: ask from another", rest[0]);
		return 0;
	}
	if (!rules_read(rules, RULES_MAX, &said, err, err_size)) {
		return 0;
	}
	/* The new one before the old are taken, so that it is never without one. */
	if (!forget) {
		(void)snprintf(line, sizeof(line), "add rule %s everything all %s",
		    levels[level].banned ? "nothing" : levels[level].level, who);
		if (!asked(line, reply, sizeof(reply), err, err_size)) {
			return 0;
		}
		if (levels[level].banned && level > 0u) {
			(void)snprintf(line, sizeof(line), "add rule still %s everything all %s", levels[level].level, who);
			if (!asked(line, reply, sizeof(reply), err, err_size)) {
				return 0;
			}
		}
	}
	for (at = 0; at < said; at++) {
		if (strcmp(rules[at].who, who) != 0 || strcmp(rules[at].what, "everything") != 0 ||
		    strcmp(rules[at].where, "all") != 0) {
			continue;
		}
		(void)snprintf(line, sizeof(line), "remove rule %.8s", rules[at].id);
		if (!asked(line, reply, sizeof(reply), err, err_size)) {
			char why[NCFG_ERROR_MAX];

			(void)snprintf(why, sizeof(why), "%s", err);
			ncfg_error_set(err, err_size, "what was said of %.64s before still holds beside it: %.300s",
			    rest[0], why);
			return 0;
		}
	}
	if (!ncfg_cli_estate_host_name(host, name, sizeof(name)) || !name[0]) {
		(void)snprintf(name, sizeof(name), "%.16s", host);
	}
	if (options->json) {
		ncfg_buf_t         buf;
		ncfg_json_writer_t writer;
		int                ok;

		ncfg_buf_init(&buf, 0);
		ncfg_json_write_init(&writer, &buf);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "host", host);
		if (!forget) {
			ncfg_json_write_member_string(&writer, "tier", levels[level].tier);
		}
		ncfg_json_write_object_end(&writer);
		ok = ncfg_cli_say_json(&writer, "what was said", err, err_size);
		ncfg_buf_free(&buf);
		return ok;
	}
	if (forget) {
		ncfg_out_writef("nothing is said of %s any more: it may do what each machine's `remote` opens\n", name);
		return 1;
	}
	ncfg_out_writef("%s's machine %s", name, levels[level].says);
	ncfg_out_writef("%s\n", level > 0u && level < LEVELS - 1u ? ", unless another rule gives it more" : "");
	return 1;
}
