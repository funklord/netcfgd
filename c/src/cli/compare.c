/*
 * compare.c -- `ncfg config compare [HOST...]`: whether the hosts of an estate
 * say the same where the estate's settings are concerned (project.md 10.1085).
 *
 * A network, an access point, a zone, the resolvers: scope.c says which keys
 * are the estate's, written once and meant to be the same on every host. They
 * reach the hosts as a drop-in put on each (`ncfg config put --at`), and
 * nothing said whether they had all stayed alike: a host off when one was put,
 * or edited by hand since, went on with its own. This is the looking half of
 * keeping them alike (0285's network loop, observe before repair): each host's
 * files are asked of its own daemon, read here as it reads them, and what
 * differs is said, key by key, host by host.
 */
#include "subcommand_internal.h"

#include "cli_internal.h"
#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/log.h"
#include "ncfg/sha256.h"
#include "ncfg_fuzznet.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define HOSTS_MAX 256u

typedef struct {
	char   name[64];
	char   key[NCFG_FUZZNET_KEY_TEXT + 64];
	char   why[NCFG_ERROR_MAX];
	int    read;
	/* A member of the estate with no netcfgd: a phone, a host of another program's. */
	int    other;
	/* The first twelve digits of the SHA-256 of the estate's file it took (0350), empty for
	 * none. */
	char   estate[13];
	/* "KEY\tVALUE" each, sorted. */
	char **lines;
	size_t count;
	size_t capacity;
} host_t;

static int by_text(const void *one, const void *other)
{
	return strcmp(*(char *const *)one, *(char *const *)other);
}

static int by_name(const void *one, const void *other)
{
	const host_t *a = one;
	const host_t *b = other;
	const int     named = strcasecmp(a->name, b->name);

	return named ? named : strcmp(a->key, b->key);
}

static int keep(void *ctx, const char *key, const char *value)
{
	host_t *host = ctx;
	size_t  size;
	char   *line;

	if (host->count == host->capacity) {
		const size_t more = host->capacity ? host->capacity * 2u : 64u;
		char       **grown = realloc(host->lines, more * sizeof(*grown));

		if (!grown) {
			return 0;
		}
		host->lines = grown;
		host->capacity = more;
	}
	size = strlen(key) + 1u + strlen(value) + 1u;
	line = malloc(size);
	if (!line) {
		return 0;
	}
	(void)snprintf(line, size, "%s\t%s", key, value);
	host->lines[host->count++] = line;
	return 1;
}

/* The value HOST has for KEY, or NULL where it has none. */
static const char *value_of(const host_t *host, const char *key)
{
	const size_t length = strlen(key);
	size_t       low = 0u;
	size_t       high = host->count;

	while (low < high) {
		const size_t middle = low + (high - low) / 2u;
		const int    order = strncmp(host->lines[middle], key, length);

		if (order == 0 && host->lines[middle][length] == '\t') {
			return host->lines[middle] + length + 1u;
		}
		if (order < 0 || (order == 0 && host->lines[middle][length] < '\t')) {
			low = middle + 1u;
		} else {
			high = middle;
		}
	}
	return NULL;
}

/* A key said more than once -- an item a block holds several of -- as one line, its values
 * in their sorted order joined by ` | `, so a host is one value to a key and two hosts holding
 * the same items in another order read the same. */
static void join_repeated(host_t *host)
{
	size_t kept = 0u;
	size_t at;

	for (at = 0; at < host->count; at++) {
		char        *line = host->lines[at];
		const char  *tab = strchr(line, '\t');
		const size_t length = tab ? (size_t)(tab - line) + 1u : 0u;

		if (kept > 0u && length > 0u && strncmp(host->lines[kept - 1u], line, length) == 0) {
			char  *previous = host->lines[kept - 1u];
			size_t size = strlen(previous) + 3u + strlen(line + length) + 1u;
			char  *joined = malloc(size);

			if (joined) {
				(void)snprintf(joined, size, "%s | %s", previous, line + length);
				free(previous);
				host->lines[kept - 1u] = joined;
			}
			free(line);
			continue;
		}
		host->lines[kept++] = line;
	}
	host->count = kept;
}

/* Its files asked of its daemon, through its node, and read. */
static void read_host(const char *socket, host_t *host)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t answer;
	ncfg_config_text_t  *files = NULL;
	size_t               at;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_LIST;
	ncfg_cli_ask_through(host->key[0] ? host->key : NULL);
	if (!ncfg_cli_ask(socket, &request, &answer, host->why, sizeof(host->why))) {
		ncfg_cli_ask_through(NULL);
		/* fuzznet's word for a node that offers no `ask`: no netcfgd runs there. */
		host->other = strstr(host->why, "no procedure ask") != NULL;
		return;
	}
	ncfg_cli_ask_through(NULL);
	if (answer.kind != NCFG_PROTO_MESSAGE_RESPONSE ||
	    answer.u.response.kind != NCFG_PROTO_RESP_CONFIGS) {
		(void)ncfg_cli_describe_answer(&answer.u.response, host->why, sizeof(host->why));
		ncfg_proto_message_free(&answer);
		return;
	}
	files = calloc(answer.u.response.u.configs.count + 1u, sizeof(*files));
	if (!files) {
		(void)snprintf(host->why, sizeof(host->why), "out of memory");
		ncfg_proto_message_free(&answer);
		return;
	}
	for (at = 0; at < answer.u.response.u.configs.count; at++) {
		const ncfg_proto_config_file_t *file = &answer.u.response.u.configs.items[at];

		/* The name is the request's bytes and may not end in a NUL, so the
		 * path the daemon reads it from stands in for it, as it does in a
		 * diagnostic of its own. */
		files[at].name = "a file of its configuration";
		files[at].text = file->text.bytes;
		files[at].length = file->text.length;
		if (file->name.length == strlen(NCFG_ESTATE_DROP_IN) &&
		    strncmp(file->name.bytes, NCFG_ESTATE_DROP_IN, file->name.length) == 0) {
			char sum[65];

			ncfg_sha256_hex(file->text.bytes ? file->text.bytes : "", file->text.length, sum);
			(void)snprintf(host->estate, sizeof(host->estate), "%.12s", sum);
		}
	}
	host->read = ncfg_config_estate_keys(files, answer.u.response.u.configs.count, keep, host,
	    host->why, sizeof(host->why));
	if (host->read) {
		qsort(host->lines, host->count, sizeof(*host->lines), by_text);
		join_repeated(host);
	}
	free(files);
	ncfg_proto_message_free(&answer);
}

/* Each key some host has, once, sorted: the union of their lines' keys. */
static char **every_key(const host_t *hosts, size_t count, size_t *keys_out)
{
	char **keys = NULL;
	size_t total = 0u;
	size_t kept = 0u;
	size_t at;

	for (at = 0; at < count; at++) {
		total += hosts[at].count;
	}
	keys = calloc(total + 1u, sizeof(*keys));
	if (!keys) {
		return NULL;
	}
	for (at = 0; at < count; at++) {
		size_t line;

		for (line = 0; line < hosts[at].count; line++) {
			const char *tab = strchr(hosts[at].lines[line], '\t');

			keys[kept] = strndup(hosts[at].lines[line],
			    tab ? (size_t)(tab - hosts[at].lines[line]) : strlen(hosts[at].lines[line]));
			if (!keys[kept]) {
				break;
			}
			kept++;
		}
	}
	qsort(keys, kept, sizeof(*keys), by_text);
	total = 0u;
	for (at = 0; at < kept; at++) {
		if (total > 0u && strcmp(keys[total - 1u], keys[at]) == 0) {
			free(keys[at]);
			continue;
		}
		keys[total++] = keys[at];
	}
	*keys_out = total;
	return keys;
}

/* KEY said where the hosts that were read do not agree on it: each value once, with who has
 * it. 1 where they differ. */
static int say_key(const char *key, const host_t *hosts, size_t count)
{
	const char *first = NULL;
	int         differ = 0;
	int         first_seen = 0;
	size_t      at;

	for (at = 0; at < count; at++) {
		const char *value;

		if (!hosts[at].read) {
			continue;
		}
		value = value_of(&hosts[at], key);
		if (!first_seen) {
			first = value;
			first_seen = 1;
		} else if ((first == NULL) != (value == NULL) || (first && strcmp(first, value) != 0)) {
			differ = 1;
		}
	}
	if (!differ) {
		return 0;
	}
	ncfg_out_writef("%s\n", key);
	for (at = 0; at < count; at++) {
		const char *value;
		size_t      other;
		int         said_before = 0;

		if (!hosts[at].read) {
			continue;
		}
		value = value_of(&hosts[at], key);
		for (other = 0; other < at && !said_before; other++) {
			const char *theirs = hosts[other].read ? value_of(&hosts[other], key) : "";

			said_before = hosts[other].read &&
			    ((value == NULL && theirs == NULL) || (value && theirs && strcmp(value, theirs) == 0));
		}
		if (said_before) {
			continue;
		}
		ncfg_out_writef("    %s", hosts[at].name);
		for (other = at + 1u; other < count; other++) {
			const char *theirs = hosts[other].read ? value_of(&hosts[other], key) : "";

			if (hosts[other].read &&
			    ((value == NULL && theirs == NULL) || (value && theirs && strcmp(value, theirs) == 0))) {
				ncfg_out_writef(", %s", hosts[other].name);
			}
		}
		ncfg_out_writef(": %s\n", value ? value : "(not set)");
	}
	return 1;
}

int ncfg_cli_config_compare(const ncfg_cli_options_t *options, const char **names, size_t count,
    char *err, size_t err_size)
{
	static char (*members)[NCFG_FUZZNET_KEY_TEXT];
	host_t     *hosts = NULL;
	char        socket[NCFG_CLI_PATH_MAX];
	char      **keys = NULL;
	size_t      hosts_count = 0u;
	size_t      keys_count = 0u;
	size_t      read = 0u;
	size_t      differing = 0u;
	size_t      others = 0u;
	size_t      at;
	int         ok = 0;

	if (options->at) {
		ncfg_error_set(err, err_size, "`ncfg config compare` names the hosts it compares itself: "
		    "`ncfg config compare nas backup`, or every host of the estate with none named");
		return 0;
	}
	if (count > HOSTS_MAX) {
		ncfg_error_set(err, err_size, "at most %u hosts are compared at once", HOSTS_MAX);
		return 0;
	}
	hosts = calloc(HOSTS_MAX, sizeof(*hosts));
	if (!hosts || !ncfg_cli_daemon_socket(options, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "the comparison could not be begun");
		goto done;
	}
	if (count == 0u) {
		size_t found = 0u;

		if (!members) {
			members = calloc(HOSTS_MAX, sizeof(*members));
		}
		if (!members ||
		    !ncfg_cli_estate_hosts(options, members, HOSTS_MAX, &found, err, err_size)) {
			goto done;
		}
		for (at = 0; at < found; at++) {
			char        name[64];
			const char *named = ncfg_cli_estate_host_name(members[at], name, sizeof(name))
			                        ? name
			                        : NULL;

			(void)snprintf(hosts[at].key, sizeof(hosts[at].key), "%s", members[at]);
			(void)snprintf(hosts[at].name, sizeof(hosts[at].name), "%.*s",
			    named ? 63 : 12, named ? named : members[at]);
		}
		hosts_count = found;
		/* By name, so the same estate says the same thing each time. */
		qsort(hosts, hosts_count, sizeof(*hosts), by_name);
	} else {
		for (at = 0; at < count; at++) {
			size_t before;

			(void)snprintf(hosts[at].name, sizeof(hosts[at].name), "%s", names[at]);
			if (!ncfg_cli_reach(options, names[at], hosts[at].key, sizeof(hosts[at].key), err,
			        err_size)) {
				goto done;
			}
			for (before = 0; before < at; before++) {
				if (strcmp(hosts[before].key, hosts[at].key) == 0) {
					ncfg_error_set(err, err_size, "`%s` and `%s` are one host", names[before],
					    names[at]);
					goto done;
				}
			}
		}
		hosts_count = count;
	}
	if (hosts_count < 2u) {
		ncfg_error_set(err, err_size, "there is nothing to compare with fewer than two hosts");
		goto done;
	}
	for (at = 0; at < hosts_count; at++) {
		read_host(socket, &hosts[at]);
		if (hosts[at].read) {
			read++;
		} else if (hosts[at].other) {
			others++;
		} else {
			ncfg_log_emitf("compare", NCFG_LOG_VERBOSE, "%s (%.16s) was not compared: %s",
			    hosts[at].name, hosts[at].key, hosts[at].why);
		}
	}
	keys = every_key(hosts, hosts_count, &keys_count);
	if (!keys && keys_count) {
		ncfg_error_set(err, err_size, "out of memory");
		goto done;
	}
	for (at = 0; read >= 2u && at < keys_count; at++) {
		differing += (size_t)say_key(keys[at], hosts, hosts_count);
	}
	/* Which version of the estate's file each took (0350), where they did not all take the
	 * same: the one that refused a version shows the last it took. */
	{
		size_t first = 0;

		while (first < hosts_count && !hosts[first].read) {
			first++;
		}
		for (at = first + 1u; at < hosts_count; at++) {
			if (hosts[at].read && strcmp(hosts[at].estate, hosts[first].estate) != 0) {
				break;
			}
		}
	}
	if (read >= 2u && at < hosts_count) {
		size_t one;

		ncfg_out_writef("the estate's file\n");
		for (at = 0; at < hosts_count; at++) {
			size_t other;
			int    said_before = 0;

			for (other = 0; other < at && !said_before; other++) {
				said_before = hosts[other].read && strcmp(hosts[other].estate, hosts[at].estate) == 0;
			}
			if (!hosts[at].read || said_before) {
				continue;
			}
			ncfg_out_writef("    %s", hosts[at].name);
			for (one = at + 1u; one < hosts_count; one++) {
				if (hosts[one].read && strcmp(hosts[one].estate, hosts[at].estate) == 0) {
					ncfg_out_writef(", %s", hosts[one].name);
				}
			}
			ncfg_out_writef(": %s\n", hosts[at].estate[0] ? hosts[at].estate : "(none taken)");
		}
	}
	for (at = 0; at < hosts_count; at++) {
		if (!hosts[at].read && !hosts[at].other) {
			ncfg_out_writef("%s was not compared: %s\n", hosts[at].name, hosts[at].why);
		}
	}
	if (others > 0u) {
		ncfg_out_writef("%zu member(s) of the estate run no netcfgd, and are left out\n", others);
	}
	if (read < 2u) {
		ncfg_error_set(err, err_size, "fewer than two hosts could be read, so nothing was compared");
	} else if (differing > 0u) {
		ncfg_error_set(err, err_size, "%zu of the estate's %zu settings differ between the %zu "
		    "hosts read", differing, keys_count, read);
	} else if (read + others < hosts_count) {
		ncfg_error_set(err, err_size, "the %zu hosts read say the same in the estate's %zu "
		    "settings; %zu could not be read", read, keys_count, hosts_count - read - others);
	} else {
		ncfg_out_writef("the %zu hosts say the same in the estate's %zu settings\n", read,
		    keys_count);
		ok = 1;
	}
done:
	for (at = 0; at < keys_count && keys; at++) {
		free(keys[at]);
	}
	free(keys);
	for (at = 0; hosts && at < HOSTS_MAX; at++) {
		size_t line;

		for (line = 0; line < hosts[at].count; line++) {
			free(hosts[at].lines[line]);
		}
		free(hosts[at].lines);
	}
	free(hosts);
	return ok;
}

/*
 * `ncfg config publish FILE` (0350): FILE becomes the estate's file, which fuzznet
 * carries to every host as its named file and each host takes where it compiles with
 * its own (`ncfg_config_estate_take`). Refused here first where it says anything a
 * host keeps for itself, or does not compile alone, so a mistake is told to the one
 * who made it rather than to every host's log. Published through this machine's own
 * node, which fuzznet asks whether it may (`named-publishers`); so as root.
 */
static int nothing_said(void *ctx, const char *key, const char *value)
{
	(void)ctx;
	(void)key;
	(void)value;
	return 1;
}

int ncfg_cli_config_publish(const ncfg_cli_options_t *options, const char **rest, size_t count,
    char *err, size_t err_size)
{
	ncfg_config_text_t one;
	char               run_dir[NCFG_CLI_TEXT_MAX];
	char               socket[NCFG_CLI_PATH_MAX];
	char               whole[NCFG_CLI_PATH_MAX];
	char               line[NCFG_FUZZNET_REQUEST_MAX];
	char               reply[1024];
	char               why[NCFG_ERROR_MAX];
	char              *text;
	FILE              *file;
	size_t             length;
	int                silent = 0;

	if (count != 1u || options->at) {
		ncfg_error_set(err, err_size, "`ncfg config publish FILE`, on a host of the estate: "
		    "FILE is what every host is to share, and goes to all of them");
		return 0;
	}
	if (!realpath(rest[0], whole) || !(file = fopen(whole, "r"))) {
		ncfg_error_set(err, err_size, "%s: %s", rest[0], strerror(errno));
		return 0;
	}
	text = malloc(256u * 1024u + 1u);
	length = text ? fread(text, 1u, 256u * 1024u + 1u, file) : 0u;
	(void)fclose(file);
	if (!text || length > 256u * 1024u) {
		ncfg_error_set(err, err_size, "%s is past 256 KiB, which a host does not read", rest[0]);
		free(text);
		return 0;
	}
	why[0] = '\0';
	if (!ncfg_config_estate_only(text, length, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "%s: %s", rest[0], why);
		free(text);
		return 0;
	}
	one.name = whole;
	one.text = text;
	one.length = length;
	if (!ncfg_config_estate_keys(&one, 1u, nothing_said, NULL, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "%s: %s", rest[0], why);
		free(text);
		return 0;
	}
	free(text);
	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (!ncfg_fuzznet_daemon_socket(run_dir, socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "this machine's netcfgd serves no node to publish through");
		return 0;
	}
	if ((size_t)snprintf(line, sizeof(line), "add named %s %s", NCFG_ESTATE_NAMED, whole) >=
	        sizeof(line) || strchr(whole, ' ')) {
		ncfg_error_set(err, err_size, "%s: give it at a path with no space, of under %u bytes",
		    rest[0], NCFG_FUZZNET_REQUEST_MAX - 32u);
		return 0;
	}
	if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 15000, &silent, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "this machine's node %s: %s",
		    silent ? "did not answer" : "could not be asked", why);
		return 0;
	}
	if (strncmp(reply, "ok ", 3) != 0) {
		ncfg_error_set(err, err_size, "fuzznet did not publish it: %s",
		    strncmp(reply, "denied", 6) == 0 ? reply + 6 + strspn(reply + 6, " ") : reply);
		return 0;
	}
	ncfg_log_emitf("estate", NCFG_LOG_VERBOSE, "the estate's file published from %s: %.80s", whole,
	    reply + 3);
	ncfg_out_writef("published %.12s; each host takes it within a minute or two, or says why "
	    "not, and keeps what it had (`ncfg config compare`)\n", reply + 3);
	return 1;
}
