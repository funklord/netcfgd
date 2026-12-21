/*
 * together.c -- `ncfg together DIR`: one change on many hosts at the same moment
 * (doc/decision/0349).
 *
 * THE FOUR THINGS IT DOES, IN THIS ORDER
 *   1. Hands every host its files and asks whether it could carry them out. One that
 *      could not ends it here, with nothing applied anywhere.
 *   2. Tells each how long to wait, so that all the waits end together. How long a
 *      question takes to come back is measured for it, host by host; an answer that was
 *      slow is measured again, as what it was told may be as late as that.
 *   3. Asks each, from that moment on, whether it has the change in force.
 *   4. Says that it stands, once every one of them has it.
 *
 * WHAT HAPPENS WHERE THIS PROGRAM DOES NOT COME BACK
 *   Nothing that needs it. A host told to wait goes on alone, and puts the change back
 *   alone where nobody says that it stands. So being stopped, or cut off by the change
 *   itself, ends with every host as it was.
 */
#include "subcommand_internal.h"

#include "cli_internal.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/config.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/together.h"
#include "ncfg_fuzznet.h"

#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define HOSTS_MAX 64u
/* Seconds from being asked to the instant, and from the instant to being undone. */
#define IN_SECONDS 10
/* Until it is undone: a host may come to the instant NCFG_TOGETHER_LATE late, and is then
 * to be found where it moved to. Three hosts moved at once stood 3 to 20 s after it in twenty
 * runs (fuzznet 922cc9ee, which reads `net/via` at once and asks the new network); it was
 * 180 while a moved host was found at the next round, a minute off. */
#define WITHIN_SECONDS 90
/* An answer later than this leaves too much unknown about when the host heard. */
#define CLOSE_ENOUGH_MS 250
#define ABSENT ".absent"
/* How often a host that does not answer is told that the change is off. */
#define CALL_OFF_TURNS 4u

typedef struct {
	char    name[256];
	char    key[160]; /* empty for this machine */
	int     holds;    /* something of it is there, to be let go of */
	int     waits;    /* it was told when */
	int64_t round;    /* how long its answer took when it was told, ms */
	int64_t actions;
	char    was_at[64];   /* where the estate finds it, and where it will be, if not there */
	char    moves_to[64];
	int     pointed;      /* this user's node was told where to look for it */
	char    state[16];
	char    why[NCFG_ERROR_MAX];
} host_t;

typedef struct {
	const ncfg_cli_options_t *options;
	const char               *dir;
	char                      socket[NCFG_CLI_PATH_MAX];
	char                      id[17];
	host_t                   *hosts;
	size_t                    count;
} change_t;

static volatile sig_atomic_t told_to_stop;

static void stop(int signal_number)
{
	(void)signal_number;
	told_to_stop = 1;
}

static int64_t now_ms(void)
{
	struct timespec now = { 0, 0 };

	(void)clock_gettime(CLOCK_BOOTTIME, &now);
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void pause_ms(int64_t milliseconds)
{
	struct timespec wait = { (time_t)(milliseconds / 1000), (long)(milliseconds % 1000) * 1000000L };

	if (milliseconds > 0) {
		(void)nanosleep(&wait, NULL);
	}
}

/* One step of it at one host; what it answered is in the host's row. */
static int ask(const change_t *change, host_t *host, const char *step, const char *name,
    const char *text, const int64_t *wait, int64_t within)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t answer;
	int                  ok;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_TOGETHER;
	request.u.together.id = ncfg_proto_str(change->id);
	request.u.together.step = ncfg_proto_str(step);
	if (name) {
		request.u.together.name = ncfg_proto_str(name);
	}
	if (text) {
		request.u.together.text = ncfg_proto_str(text);
	}
	if (wait) {
		request.u.together.wait.present = 1;
		request.u.together.wait.value = *wait;
		request.u.together.within.present = 1;
		request.u.together.within.value = within;
	}
	host->why[0] = '\0';
	ncfg_cli_ask_through(host->key[0] ? host->key : NULL);
	ok = ncfg_cli_ask(change->socket, &request, &answer, host->why, sizeof(host->why));
	if (ok && answer.kind == NCFG_PROTO_MESSAGE_RESPONSE &&
	    answer.u.response.kind == NCFG_PROTO_RESP_TOGETHER) {
		const ncfg_proto_response_t *said = &answer.u.response;

		(void)snprintf(host->state, sizeof(host->state), "%.*s", (int)said->u.together.state.length,
		    said->u.together.state.bytes);
		host->actions = said->u.together.actions.present ? said->u.together.actions.value : 0;
		(void)snprintf(host->moves_to, sizeof(host->moves_to), "%.*s",
		    (int)said->u.together.moves_to.length,
		    said->u.together.moves_to.bytes ? said->u.together.moves_to.bytes : "");
		if (said->u.together.why.bytes) {
			(void)snprintf(host->why, sizeof(host->why), "%.*s", (int)said->u.together.why.length,
			    said->u.together.why.bytes);
		}
	} else if (ok) {
		if (answer.kind == NCFG_PROTO_MESSAGE_RESPONSE && answer.u.response.kind == NCFG_PROTO_RESP_ERROR) {
			(void)snprintf(host->why, sizeof(host->why), "%.*s",
			    (int)answer.u.response.u.error.message.length, answer.u.response.u.error.message.bytes);
		} else {
			(void)snprintf(host->why, sizeof(host->why), "it answered something else than was asked");
		}
		ncfg_proto_message_free(&answer);
		return 0;
	}
	if (ok) {
		ncfg_proto_message_free(&answer);
	}
	return ok;
}

/* LINE asked of this user's node; its answer in REPLY. Through root's node there is no
 * setting of one's own to make or read, and a host that moved is found as it is found. */
static int node(const char *line, char *reply, size_t reply_size)
{
	char socket[1100], why[256];
	int  silent = 0;

	return !ncfg_fuzznet_at_is_root() && ncfg_fuzznet_at_socket(socket, sizeof(socket)) &&
	    ncfg_fuzznet_ask(socket, line, reply, reply_size, 8000, &silent, why, sizeof(why)) &&
	    strncmp(reply, "ok", 2) == 0;
}

/* Where the estate, as this user's node knows it, finds the host. */
static void known_at(const host_t *host, char *out, size_t out_size)
{
	char        line[128], reply[512];
	const char *value;
	size_t      length;

	out[0] = '\0';
	(void)snprintf(line, sizeof(line), "get setting host=%.64s net/address", host->key);
	if (host->key[0] && node(line, reply, sizeof(reply)) && (value = strchr(reply + 3, ' ')) != NULL) {
		length = strcspn(value + 1, "% \r\n");
		if (length < out_size) {
			memcpy(out, value + 1, length);
			out[length] = '\0';
		}
	}
}

/*
 * Have this user's node look for a host at ADDRESS, or where it finds it, for NULL. It
 * goes on asking where it heard it last, for as long as the change waits and longer;
 * `net/via/` comes before that (fuzznet sec 1891), from its next round on.
 */
static void point(host_t *host, const char *address)
{
	char line[256], reply[256];

	if (!host->key[0] || (address ? !address[0] : !host->pointed)) {
		return;
	}
	if (address) {
		(void)snprintf(line, sizeof(line), "set setting host net/via/%.32s %s %u", host->key, address,
		    NCFG_FUZZNET_PORT);
	} else {
		(void)snprintf(line, sizeof(line), "remove setting host net/via/%.32s", host->key);
	}
	if (node(line, reply, sizeof(reply))) {
		host->pointed = address != NULL;
	}
}

static char *read_all(const char *path, char *err, size_t err_size)
{
	FILE  *file = fopen(path, "re");
	char  *text = malloc((size_t)NCFG_CONFIG_FILE_MAX + 1u);
	size_t length = 0;

	if (file && text) {
		length = fread(text, 1, (size_t)NCFG_CONFIG_FILE_MAX + 1u, file);
	}
	if (!file || !text || ferror(file) || length > (size_t)NCFG_CONFIG_FILE_MAX ||
	    memchr(text, '\0', length)) {
		ncfg_error_set(err, err_size, "%s is not a configuration file that can be read%s%s", path,
		    file ? "" : ": ", file ? "" : strerror(errno));
		free(text);
		text = NULL;
	} else {
		text[length] = '\0';
	}
	if (file) {
		(void)fclose(file);
	}
	return text;
}

/* The host's files, each handed over. */
static int hand_over(const change_t *change, host_t *host)
{
	char           path[NCFG_CLI_PATH_MAX];
	struct dirent *entry;
	DIR           *files;
	size_t         count = 0;
	int            ok = 1;

	(void)snprintf(path, sizeof(path), "%s/%s", change->dir, host->name);
	files = opendir(path);
	while (files && ok && !told_to_stop && (entry = readdir(files)) != NULL) {
		const size_t length = strlen(entry->d_name);
		const char  *end = strrchr(entry->d_name, '.');
		const int    absent = end && strcmp(end, ABSENT) == 0;
		char         name[256];
		char        *text = NULL;

		if (entry->d_name[0] == '.' || entry->d_name[length - 1u] == '~') {
			continue;
		}
		if (!absent && (!end || strcmp(end, ".conf") != 0)) {
			ncfg_error_set(host->why, sizeof(host->why), "%.200s/%.200s is neither NAME.conf nor "
			    "NAME.absent", path, entry->d_name);
			ok = 0;
			break;
		}
		(void)snprintf(name, sizeof(name), "%.*s", (int)(end - entry->d_name), entry->d_name);
		if (!absent) {
			char whole[NCFG_CLI_PATH_MAX + 260u];

			(void)snprintf(whole, sizeof(whole), "%s/%s", path, entry->d_name);
			text = read_all(whole, host->why, sizeof(host->why));
		}
		ok = (absent || text) && ask(change, host, "hold", name, text, NULL, 0);
		host->holds |= ok;
		free(text);
		count++;
	}
	if (files) {
		(void)closedir(files);
	}
	if (ok && count == 0u) {
		ncfg_error_set(host->why, sizeof(host->why), "%.300s holds no NAME.conf", path);
		ok = 0;
	}
	return ok && !told_to_stop;
}

static void say(const change_t *change, const host_t *host, const char *what)
{
	if (!change->options->json) {
		ncfg_out_writef("  %-20s %s%s%s\n", host->name, what, host->why[0] ? ": " : "", host->why);
		(void)fflush(stdout);
	}
}

/* Before the instant: nothing was applied, and nothing will be. **Asked again of a host
 * that does not answer**: one that missed it held the change for ten minutes more, and
 * refused every other one, with nobody told. */
static void call_off(change_t *change)
{
	size_t   left = 0;
	size_t   at;
	unsigned turn;

	for (turn = 0; turn < CALL_OFF_TURNS; turn++) {
		left = 0;
		for (at = 0; at < change->count; at++) {
			host_t *host = &change->hosts[at];
			char    why[NCFG_ERROR_MAX];

			if (!host->holds) {
				continue;
			}
			(void)snprintf(why, sizeof(why), "%s", host->why);
			if (ask(change, host, "drop", NULL, NULL, NULL, 0) ||
			    strstr(host->why, "no change of that name")) {
				host->holds = 0;
			} else {
				left++;
			}
			(void)snprintf(host->why, sizeof(host->why), "%s", why);
		}
		if (left == 0u) {
			return;
		}
		pause_ms(500);
	}
	for (at = 0; at < change->count; at++) {
		if (change->hosts[at].holds) {
			/* One that was told when goes ahead by itself, and by itself puts it back. */
			(void)fprintf(stderr, change->hosts[at].waits
			    ? "ncfg: %s could not be told that it is off: it will make the change and undo it again\n"
			    : "ncfg: %s could not be told that it is off: it takes no other change like this one for "
			      "ten minutes\n", change->hosts[at].name);
		}
	}
}

/* Tell one host how long to wait for INSTANT, until it is known closely when it heard. */
static int tell_when(change_t *change, host_t *host, int64_t instant, int64_t within)
{
	unsigned turn;

	for (turn = 0; turn < 8u && !told_to_stop; turn++) {
		const int64_t asked = now_ms();
		/* Half of what the last one took is on its way there. */
		const int64_t wait = instant - asked - host->round / 2;

		if (wait < 500) {
			ncfg_error_set(host->why, sizeof(host->why), "there was no time left to tell it: ask for "
			    "longer with --in");
			return 0;
		}
		if (!ask(change, host, "arm", NULL, NULL, &wait, within)) {
			return 0;
		}
		host->waits = 1;
		host->round = now_ms() - asked;
		if (host->round <= CLOSE_ENOUGH_MS) {
			return 1;
		}
	}
	ncfg_error_set(host->why, sizeof(host->why), "its answers take %lld ms, so nobody can say when it "
	    "would make the change", (long long)host->round);
	return 0;
}

/* From the instant on: 1 where every host has it in force, 0 with the first reason not. */
static int all_in_force(change_t *change, int64_t until)
{
	size_t waiting = change->count;
	size_t at;

	for (at = 0; at < change->count; at++) {
		change->hosts[at].state[0] = '\0';
	}
	while (waiting > 0u && !told_to_stop) {
		for (at = 0; at < change->count && !told_to_stop; at++) {
			host_t *host = &change->hosts[at];

			if (strcmp(host->state, "in-force") == 0) {
				continue;
			}
			if (ask(change, host, "state", NULL, NULL, NULL, 0)) {
				if (strcmp(host->state, "in-force") == 0 && !host->why[0]) {
					waiting--;
					say(change, host, "has it in force");
				} else if (strcmp(host->state, "armed") != 0 && strcmp(host->state, "going") != 0) {
					say(change, host, strcmp(host->state, "in-force") == 0
					    ? "could not do all of it" : "did not make the change");
					return 0;
				}
			}
			if (now_ms() > until) {
				say(change, host, "did not say that it has it");
				return 0;
			}
		}
		pause_ms(waiting ? 200 : 0);
	}
	return waiting == 0u;
}

static int all_stand(change_t *change, int64_t until)
{
	size_t left = change->count;
	size_t at;

	while (left > 0u) {
		for (at = 0; at < change->count; at++) {
			host_t *host = &change->hosts[at];

			if (strcmp(host->state, "stands") == 0) {
				continue;
			}
			if (ask(change, host, "stand", NULL, NULL, NULL, 0) && strcmp(host->state, "stands") == 0) {
				left--;
			} else if (now_ms() > until) {
				return 0;
			}
		}
		pause_ms(left ? 200 : 0);
	}
	return 1;
}

static void undo(change_t *change, int64_t within)
{
	size_t at;

	for (at = 0; at < change->count; at++) {
		host_t *host = &change->hosts[at];

		if (!ask(change, host, "undo", NULL, NULL, NULL, 0)) {
			(void)snprintf(host->why, sizeof(host->why), "it could not be asked to, and does it by itself "
			    "within %lld s", (long long)within);
			say(change, host, "puts it back");
		} else if (strcmp(host->state, "undone") == 0) {
			host->why[0] = '\0';
			say(change, host, "has put it back");
		}
	}
}

/*
 * Until each host that was pointed at is found without it: where the change stands, once
 * this user's node has been told the new address and can tell the others; and where it was
 * put back, once the host is heard again where it was. Said, as it can be a minute or two, and
 * ended by whoever does not want to wait: the hosts find each other then as they do.
 */
static void let_go(change_t *change, int stands, int64_t within)
{
	const int64_t until = now_ms() + (within + 60) * 1000;
	size_t        left = 0;
	size_t        at;

	told_to_stop = 0;
	for (at = 0; at < change->count; at++) {
		if (!stands && change->hosts[at].pointed) {
			point(&change->hosts[at], change->hosts[at].was_at);
		}
		left += change->hosts[at].pointed ? 1u : 0u;
	}
	if (left > 0u && !change->options->json) {
		ncfg_out_writef("waiting until the hosts are found where they %s\n", stands ? "are now" : "were");
		(void)fflush(stdout);
	}
	while (left > 0u && !told_to_stop && now_ms() < until) {
		for (at = 0; at < change->count && !told_to_stop; at++) {
			host_t *host = &change->hosts[at];
			char    said[64], state[sizeof(host->state)], why[sizeof(host->why)];
			int     found;

			if (!host->pointed) {
				continue;
			}
			if (stands) {
				known_at(host, said, sizeof(said));
				found = strcmp(said, host->moves_to) == 0;
			} else {
				(void)snprintf(state, sizeof(state), "%s", host->state);
				(void)snprintf(why, sizeof(why), "%s", host->why);
				found = ask(change, host, "state", NULL, NULL, NULL, 0) && strcmp(host->state, "undone") == 0;
				if (!found) {
					(void)snprintf(host->state, sizeof(host->state), "%s", state);
					(void)snprintf(host->why, sizeof(host->why), "%s", why);
				}
			}
			if (found) {
				point(host, NULL);
				left--;
			}
		}
		pause_ms(left ? 1000 : 0);
	}
	for (at = 0; at < change->count; at++) {
		point(&change->hosts[at], NULL);
	}
}

static int by_name(const void *one, const void *other)
{
	return strcmp(((const host_t *)one)->name, ((const host_t *)other)->name);
}

/* DIR's directories are the hosts. This one is `here`, or its own name. */
static int hosts_of(change_t *change, char *err, size_t err_size)
{
	char           own[256] = "";
	struct dirent *entry;
	DIR           *dir = opendir(change->dir);
	size_t         at;

	if (!dir) {
		ncfg_error_set(err, err_size, "%s: %s", change->dir, strerror(errno));
		return 0;
	}
	(void)gethostname(own, sizeof(own) - 1u);
	own[strcspn(own, ".")] = '\0';
	while ((entry = readdir(dir)) != NULL) {
		char        path[NCFG_CLI_PATH_MAX];
		struct stat about;

		(void)snprintf(path, sizeof(path), "%s/%s", change->dir, entry->d_name);
		if (entry->d_name[0] == '.' || stat(path, &about) != 0 || !S_ISDIR(about.st_mode)) {
			continue;
		}
		if (change->count == HOSTS_MAX) {
			ncfg_error_set(err, err_size, "%s holds more than %u hosts", change->dir, HOSTS_MAX);
			(void)closedir(dir);
			return 0;
		}
		(void)snprintf(change->hosts[change->count++].name, sizeof(change->hosts[0].name), "%s",
		    entry->d_name);
	}
	(void)closedir(dir);
	if (change->count == 0u) {
		ncfg_error_set(err, err_size, "%s holds no directory named for a host", change->dir);
		return 0;
	}
	qsort(change->hosts, change->count, sizeof(*change->hosts), by_name);
	for (at = 0; at < change->count; at++) {
		host_t *host = &change->hosts[at];
		size_t  before;

		if (strcmp(host->name, "here") != 0 && strcasecmp(host->name, own) != 0 &&
		    !ncfg_cli_reach(change->options, host->name, host->key, sizeof(host->key), err, err_size)) {
			return 0;
		}
		for (before = 0; before < at; before++) {
			if (strcmp(change->hosts[before].key, host->key) == 0) {
				ncfg_error_set(err, err_size, "`%s` and `%s` are one host", change->hosts[before].name,
				    host->name);
				return 0;
			}
		}
	}
	return 1;
}

static void print_json(const change_t *change, int stands)
{
	ncfg_buf_t         text;
	ncfg_json_writer_t writer;
	size_t             at;

	ncfg_buf_init(&text, 0);
	ncfg_json_write_init(&writer, &text);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_bool(&writer, "stands", stands);
	ncfg_json_write_key(&writer, "hosts");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < change->count; at++) {
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "host", change->hosts[at].name);
		ncfg_json_write_member_string(&writer, "state", change->hosts[at].state);
		ncfg_json_write_member_int(&writer, "actions", change->hosts[at].actions);
		if (change->hosts[at].why[0]) {
			ncfg_json_write_member_string(&writer, "why", change->hosts[at].why);
		}
		ncfg_json_write_object_end(&writer);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_object_end(&writer);
	if (ncfg_json_write_done(&writer)) {
		ncfg_out_writef("%s\n", ncfg_buf_text(&text));
	}
	ncfg_buf_free(&text);
}

/* Everything up to the instant; 0 with nothing applied anywhere. */
static int prepare(change_t *change, int64_t *instant, int64_t within)
{
	const int64_t seconds = change->options->in.has ? change->options->in.value : IN_SECONDS;
	char          said[64];
	int64_t       apart = 0;
	int           able = 1;
	size_t        at;

	for (at = 0; at < change->count && !told_to_stop; at++) {
		host_t  *host = &change->hosts[at];
		unsigned turn;
		int      handed = hand_over(change, host);

		/* A host this user's node has not heard for a while is said to be gone, and
		 * looked for because it was asked of: so it is asked again before it is. */
		for (turn = 0; !handed && strstr(host->why, "did not answer") && turn < 4u && !told_to_stop;
		     turn++) {
			pause_ms(3000);
			handed = hand_over(change, host);
		}
		if (handed && ask(change, host, "check", NULL, NULL, NULL, 0)) {
			(void)snprintf(said, sizeof(said), "could do it: %lld action%s", (long long)host->actions,
			    host->actions == 1 ? "" : "s");
			say(change, host, said);
		} else {
			able = 0; /* and the others are asked too, so that all is said at once */
			say(change, host, "could not");
		}
	}
	for (at = 0; able && at < change->count && !told_to_stop; at++) {
		const int64_t asked = now_ms();

		able = ask(change, &change->hosts[at], "state", NULL, NULL, NULL, 0);
		change->hosts[at].round = now_ms() - asked;
	}
	*instant = now_ms() + seconds * 1000;
	for (at = 0; able && at < change->count && !told_to_stop; at++) {
		able = tell_when(change, &change->hosts[at], *instant, within);
		if (!able) {
			say(change, &change->hosts[at], "could not be told when");
		} else if (change->hosts[at].round > apart) {
			apart = change->hosts[at].round;
		}
	}
	if (!able || told_to_stop || now_ms() >= *instant) {
		call_off(change);
		return 0;
	}
	if (!change->options->json) {
		ncfg_out_writef("all %zu make the change in %lld s, within %lld ms of each other\n", change->count,
		    (long long)(*instant - now_ms() + 500) / 1000, (long long)apart + 1);
		/* 0285's preferred route, said while there is time to take it. */
		for (at = 0; at < change->count && change->hosts[at].moves_to[0]; at++) {
		}
		if (at == change->count) {
			ncfg_out_writef("every one of them moves to a new address: with the old and the new both in its "
			                "`config` first,\nand the old taken away once all have both, nothing would be cut "
			                "(Ctrl-C calls this off)\n");
		}
		(void)fflush(stdout);
	}
	return 1;
}

int ncfg_cli_together(const ncfg_cli_options_t *options, const char **positional, size_t count)
{
	const int64_t    within = options->confirm.has ? options->confirm.value : WITHIN_SECONDS;
	struct sigaction stops;
	change_t         change;
	unsigned char    drawn[8];
	char             err[NCFG_ERROR_MAX] = "";
	int64_t          instant = 0;
	size_t           at;
	int              made = 0;
	int              stands = 0;

	memset(&change, 0, sizeof(change));
	change.options = options;
	if (count != 1u || within < 20 || within > NCFG_TOGETHER_WAIT_MAX) {
		(void)fprintf(stderr, "ncfg: %s\n", count != 1u
		    ? "`ncfg together` takes one directory, holding one for each host with the NAME.conf it gets"
		    : "--confirm-within is from 20 seconds to an hour here: every host has to be heard in it");
		return NCFG_CLI_EXIT_FAILED;
	}
	change.dir = positional[0];
	change.hosts = calloc(HOSTS_MAX, sizeof(*change.hosts));
	if (!change.hosts || getrandom(drawn, sizeof(drawn), 0) != (ssize_t)sizeof(drawn) ||
	    !ncfg_cli_daemon_socket(options, change.socket, sizeof(change.socket)) ||
	    !hosts_of(&change, err, sizeof(err))) {
		(void)fprintf(stderr, "ncfg: %s\n", err[0] ? err : "the change could not be begun");
		free(change.hosts);
		return NCFG_CLI_EXIT_FAILED;
	}
	for (at = 0; at < sizeof(drawn); at++) {
		(void)snprintf(change.id + 2u * at, 3, "%02x", drawn[at]);
	}
	memset(&stops, 0, sizeof(stops));
	stops.sa_handler = stop;
	(void)sigaction(SIGINT, &stops, NULL);
	(void)sigaction(SIGTERM, &stops, NULL);

	if (prepare(&change, &instant, within)) {
		const int64_t until = instant + within * 1000;

		while (!told_to_stop && now_ms() < instant) {
			pause_ms(instant - now_ms());
		}
		if (told_to_stop && now_ms() < instant) {
			call_off(&change);
		} else {
			made = 1;
			pause_ms(instant + 300 - now_ms());
			for (at = 0; at < change.count; at++) {
				if (change.hosts[at].moves_to[0]) {
					known_at(&change.hosts[at], change.hosts[at].was_at, sizeof(change.hosts[at].was_at));
					point(&change.hosts[at], change.hosts[at].moves_to);
				}
			}
			if (!all_in_force(&change, until - 10000)) {
				undo(&change, within);
			} else if (!(stands = all_stand(&change, until))) {
				/* The one end that is not all or none, and so the one to say loudest. */
				for (at = 0; at < change.count; at++) {
					say(&change, &change.hosts[at], strcmp(change.hosts[at].state, "stands") == 0
					    ? "keeps it" : "was not heard to keep it, and may have put it back");
				}
			}
			if (!options->json) {
				ncfg_out_writef("%s\n", stands ? "it stands on every host" : "it does not stand");
				(void)fflush(stdout);
			}
			let_go(&change, stands, within);
		}
	}
	if (options->json) {
		print_json(&change, stands);
	} else if (!made) {
		ncfg_out_writef("nothing was changed on any host\n");
	}
	free(change.hosts);
	return stands ? NCFG_CLI_EXIT_OK : NCFG_CLI_EXIT_FAILED;
}
