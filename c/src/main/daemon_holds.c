/*
 * daemon_holds.c -- an NFS share in use holds its server up (project.md
 * 10.1041).
 *
 * fuzznet's hostup switches a machine off when nothing holds it and it has
 * been idle (its sec 1815), and switching off a server under a client's hard
 * mount hangs the client. So netcfgd writes the holds an NFS share needs,
 * through the same node its users hold through (10.1022):
 *
 * - **A client holds its server** for as long as it has the share mounted --
 *   exact, from its own mount table, and a stored hold, so a server that is
 *   off is woken for it. The server is found by its address: every netcfgd
 *   publishes its machine's addresses as `netcfgd/addresses`, and the client
 *   reads them of each host `list sibling` names.
 * - **A server holds itself** while a client is connected, for one that is no
 *   member of the estate: tag `netcfgd_nfs-server`.
 *
 * **A hold that renews, never one that is only taken away**: each is written
 * for HOLD_SECONDS and written again every RENEW_SECONDS while it is wanted,
 * so a daemon that dies leaves nothing that outlives it by more than a hold.
 * What is no longer wanted is released at once.
 *
 * What wants a hold is what the observation says uses each link (`in_use`,
 * `observe/in_use.c`) -- one reading, the planner's and this.
 */
#include "main_internal.h"

#include "ncfg/log.h"
#include "ncfg/observe.h"
#include "ncfg/observed.h"
#include "ncfg_fuzznet.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LOOK_SECONDS 60u
#define HOLD_SECONDS 900u
#define RENEW_SECONDS 300u
/* How long an address found, or not found, among the hosts is believed. */
#define KNOWN_SECONDS 600u
#define SERVER_TAG "netcfgd_nfs-server"
#define CLIENT_TAG "netcfgd_nfs"
#define SIBLING_PAGES 8u

/* Whether `text` is an address an estate could reach this machine by: not a
 * loopback, not link-local. */
static int global_address(const char *text)
{
	char    plain[64];
	uint8_t bytes[16];

	(void)snprintf(plain, sizeof(plain), "%.*s", (int)strcspn(text, "/"), text);
	if (strchr(plain, ':')) {
		return inet_pton(AF_INET6, plain, bytes) == 1 &&
		    !(bytes[0] == 0xfe && (bytes[1] & 0xc0u) == 0x80u) &&
		    memcmp(bytes, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\1", 16) != 0;
	}
	return inet_pton(AF_INET, plain, bytes) == 1 && bytes[0] != 127u &&
	    !(bytes[0] == 169u && bytes[1] == 254u);
}

/* Whether `name` is up with a carrier. An address on a link that is down
 * reaches nothing -- and a down `docker0` has 172.17.0.1, which every machine
 * running docker has, so publishing it would name the wrong server. */
static int carried(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; name && at < observed->link_count; at++) {
		if (observed->links[at].name && strcmp(observed->links[at].name, name) == 0) {
			return observed->links[at].up && observed->links[at].carrier;
		}
	}
	return 0;
}

int ncfg_main_holds_addresses(const ncfg_observed_t *observed, char *out, size_t cap)
{
	size_t at;
	size_t used = 0;

	out[0] = '\0';
	for (at = 0; observed && at < observed->address_count; at++) {
		const char *text = observed->addresses[at].address;
		size_t      length;
		char        plain[64];

		if (!text || !global_address(text) || !carried(observed, observed->addresses[at].interface)) {
			continue;
		}
		(void)snprintf(plain, sizeof(plain), "%.*s", (int)strcspn(text, "/"), text);
		length = strlen(plain);
		if (used + length + 2u > cap) {
			break;
		}
		used += (size_t)snprintf(out + used, cap - used, "%s%s", used ? " " : "", plain);
	}
	return out[0] != '\0';
}

/* The value of a setting's `ok WHERE VALUE` answer, percent-escapes undone:
 * 1 with it in `out`. */
static int setting_value(const char *said, char *out, size_t cap)
{
	const char *value;
	size_t      at = 0;

	if (strncmp(said, "ok ", 3) != 0 || strncmp(said, "ok absent", 9) == 0) {
		return 0;
	}
	value = strchr(said + 3, ' ');
	if (!value) {
		return 0;
	}
	for (value++; *value && *value != '\n' && at + 1u < cap; value++) {
		unsigned code;

		if (value[0] == '%' && sscanf(value + 1, "%2x", &code) == 1) {
			out[at++] = (char)code;
			value += 2;
		} else {
			out[at++] = *value;
		}
	}
	out[at] = '\0';
	return at > 0u;
}

/* Whether a space-separated list holds `address`. */
static int lists(const char *list, const char *address)
{
	const size_t length = strlen(address);
	const char  *at = list;

	while ((at = strstr(at, address)) != NULL) {
		if ((at == list || at[-1] == ' ') && (at[length] == ' ' || at[length] == '\0')) {
			return 1;
		}
		at += length;
	}
	return 0;
}

/* Which host of the estate publishes `address`: 1 with its key in `key`, 0 where none
 * does, and -1 where the node did not answer, which says nothing of either. */
static int host_of(const char *address, char *key, size_t key_cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	unsigned long from = 0;
	unsigned      page;

	for (page = 0; page < SIBLING_PAGES; page++) {
		char          line[64];
		char          said[8192];
		unsigned long total = 0;
		unsigned long first = 0;
		size_t        n;
		char         *row;
		char         *save = NULL;
		unsigned long rows = 0;

		(void)snprintf(line, sizeof(line), "list sibling %lu", from);
		n = ask(line, said, sizeof(said) - 1u);
		said[n] = '\0';
		if (n == 0u) {
			return -1;
		}
		if (sscanf(said, "ok %lu %lu", &total, &first) != 2) {
			ncfg_log_emitf("holds", NCFG_LOG_DEBUG,
			    "could not list the estate's hosts to find %s: %.*s", address,
			    (int)strcspn(said, "\n"), said);
			return 0;
		}
		row = strtok_r(said, " \n", &save);
		for (; row; row = strtok_r(NULL, " \n", &save)) {
			char asked[160];
			char answer[1024];
			char value[512];
			size_t length = strcspn(row, ",");

			if (length != 64u || row[length] != ',') {
				continue; /* `ok`, TOTAL and FROM */
			}
			rows++;
			(void)snprintf(asked, sizeof(asked), "get setting host=%.64s netcfgd/addresses", row);
			n = ask(asked, answer, sizeof(answer) - 1u);
			answer[n] = '\0';
			if (n == 0u) {
				return -1;
			}
			if (setting_value(answer, value, sizeof(value)) && lists(value, address)) {
				(void)snprintf(key, key_cap, "%.64s", row);
				return 1;
			}
		}
		from = first + rows;
		if (rows == 0u || from >= total) {
			break;
		}
	}
	return 0;
}

/*
 * The host serving `address`, from what was found before while it is new. `*silent` is set
 * where the node did not answer: what was known then stands, as taking silence for "no
 * machine of this estate" let go of a server while its share was mounted, free to sleep.
 */
static const char *server_of(ncfg_main_holds_t *holds, const char *address, uint64_t now,
    int *silent, size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	char   key[sizeof(holds->known[0].key)];
	size_t at;
	size_t oldest = 0;
	int    found;

	for (at = 0; at < holds->known_count; at++) {
		if (strcmp(holds->known[at].address, address) == 0 &&
		    now - holds->known[at].at < KNOWN_SECONDS) {
			return holds->known[at].key[0] ? holds->known[at].key : NULL;
		}
	}
	for (at = 0; at < holds->known_count; at++) {
		if (strcmp(holds->known[at].address, address) == 0) {
			break;
		}
		if (holds->known[at].at < holds->known[oldest].at) {
			oldest = at;
		}
	}
	found = host_of(address, key, sizeof(key), ask);
	if (found < 0) {
		*silent = 1;
		ncfg_log_emitf("holds", NCFG_LOG_DEBUG, "the node did not answer which machine the NFS "
		    "server %s is; asked again at the next look", address);
		return at < holds->known_count && holds->known[at].key[0] ? holds->known[at].key : NULL;
	}
	if (at == holds->known_count) {
		at = holds->known_count < NCFG_MAIN_HOLDS_MAX ? holds->known_count++ : oldest;
	}
	(void)snprintf(holds->known[at].address, sizeof(holds->known[at].address), "%s", address);
	holds->known[at].at = now;
	(void)snprintf(holds->known[at].key, sizeof(holds->known[at].key), "%s", found ? key : "");
	if (!found) {
		ncfg_log_emitf("holds", NCFG_LOG_INFO,
		    "the NFS server %s is no machine of this estate (no host publishes it), so "
		    "nothing holds it up for this machine's mount", address);
		return NULL;
	}
	ncfg_log_emitf("holds", NCFG_LOG_DEBUG, "the NFS server %s is the estate's host %.16s",
	    address, holds->known[at].key);
	return holds->known[at].key;
}

/* One hold written or let go, saying so. */
static int hostup(const char *verb, const char *target, const char *tag, const char *why,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	char   line[200];
	char   said[256];
	size_t n;

	if (strcmp(verb, "add") == 0) {
		(void)snprintf(line, sizeof(line), "add hostup %s %s %u", target, tag, HOLD_SECONDS);
	} else {
		(void)snprintf(line, sizeof(line), "remove hostup %s %s", target, tag);
	}
	n = ask(line, said, sizeof(said) - 1u);
	said[n] = '\0';
	if (strncmp(said, "ok", 2) != 0) {
		ncfg_log_emitf("holds", NCFG_LOG_WARNING, "could not %s the hold on %.16s for %s: %.*s",
		    strcmp(verb, "add") == 0 ? "write" : "let go of", target, why,
		    n ? (int)strcspn(said, "\n") : 9, n ? said : "no answer");
		return 0;
	}
	return 1;
}

void ncfg_main_holds_look(ncfg_main_holds_t *holds, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, uint64_t now,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	/* `global { in_use { nfs = false } }` (10.1042) holds nothing up: what
	 * was held is let go below, as for a share no longer mounted. */
	const int counts = ncfg_in_use_counts(desired, "nfs");
	char   addresses[NCFG_MAIN_HOLDS_ADDRESSES];
	char   wanted[NCFG_MAIN_HOLDS_MAX][64];
	size_t wanted_count = 0;
	size_t clients = 0;
	const char *client[NCFG_MAIN_HOLDS_MAX * 4u];
	size_t      clients_named = 0;
	int         silent = 0;
	size_t at;

	if (!observed || !ask || (holds->looked && now - holds->looked < LOOK_SECONDS)) {
		return;
	}
	holds->looked = now ? now : 1u;

	/* This machine's addresses, for a client to find it by. */
	if (ncfg_main_holds_addresses(observed, addresses, sizeof(addresses)) &&
	    strcmp(addresses, holds->addresses) != 0) {
		char   line[NCFG_MAIN_HOLDS_ADDRESSES + 64u];
		char   said[256];
		size_t n;

		(void)snprintf(line, sizeof(line), "set setting host netcfgd/addresses %s", addresses);
		n = ask(line, said, sizeof(said) - 1u);
		said[n] = '\0';
		if (strncmp(said, "ok", 2) == 0) {
			(void)snprintf(holds->addresses, sizeof(holds->addresses), "%s", addresses);
			ncfg_log_emitf("holds", NCFG_LOG_INFO,
			    "the estate is told this machine's addresses, %s, for an NFS client to "
			    "find it by", addresses);
		} else {
			ncfg_log_emitf("holds", NCFG_LOG_WARNING,
			    "could not tell the estate this machine's addresses: %.*s",
			    n ? (int)strcspn(said, "\n") : 9, n ? said : "no answer");
		}
	}

	/* What the links are used by: clients served, shares mounted. */
	for (at = 0; at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];
		size_t                      one;

		for (one = 0; one < link->in_use_count; one++) {
			const char *use = link->in_use[one];
			size_t      known;

			if (!counts) {
				continue;
			}
			if (strncmp(use, "nfs server for ", 15) == 0) {
				/* Once each: one client is on the bridge and on its ports. */
				size_t seen;

				for (seen = 0; seen < clients_named; seen++) {
					if (strcmp(client[seen], use) == 0) {
						break;
					}
				}
				if (seen == clients_named) {
					clients++;
					if (clients_named < NCFG_MAIN_HOLDS_MAX * 4u) {
						client[clients_named++] = use;
					}
				}
				continue;
			}
			if (strncmp(use, "nfs mount from ", 15) != 0) {
				continue;
			}
			for (known = 0; known < wanted_count; known++) {
				if (strcmp(wanted[known], use + 15) == 0) {
					break;
				}
			}
			if (known == wanted_count && wanted_count < NCFG_MAIN_HOLDS_MAX) {
				(void)snprintf(wanted[wanted_count++], sizeof(wanted[0]), "%s", use + 15);
			}
		}
	}

	holds->served_clients = clients;
	/* The server holds itself while a client is connected. */
	if (clients && (!holds->serving || now - holds->served >= RENEW_SECONDS)) {
		if (hostup("add", "self", SERVER_TAG, "NFS clients", ask)) {
			if (!holds->serving) {
				ncfg_log_emitf("holds", NCFG_LOG_INFO,
				    "NFS clients are connected (%zu), so this machine holds itself up "
				    "(`%s`, renewed while they are)", clients, SERVER_TAG);
			}
			holds->serving = 1;
			holds->served = now;
		}
	} else if (!clients && holds->serving) {
		if (hostup("remove", "self", SERVER_TAG, "NFS clients", ask)) {
			ncfg_log_emitf("holds", NCFG_LOG_INFO,
			    "no NFS client is connected now, so this machine lets go of its own hold");
			holds->serving = 0;
		}
	}

	/* Each server a share is mounted from is held while it is mounted. */
	for (at = 0; at < wanted_count; at++) {
		const char *key = server_of(holds, wanted[at], now, &silent, ask);
		size_t      held;

		if (!key) {
			continue;
		}
		for (held = 0; held < holds->held_count; held++) {
			if (strcmp(holds->held[held].key, key) == 0) {
				break;
			}
		}
		if (held < holds->held_count && now - holds->held[held].renewed < RENEW_SECONDS) {
			holds->held[held].seen = now;
			continue;
		}
		if (held == holds->held_count && holds->held_count == NCFG_MAIN_HOLDS_MAX) {
			continue;
		}
		if (!hostup("add", key, CLIENT_TAG, wanted[at], ask)) {
			continue;
		}
		if (held == holds->held_count) {
			holds->held_count++;
			(void)snprintf(holds->held[held].key, sizeof(holds->held[held].key), "%s", key);
			(void)snprintf(holds->held[held].address, sizeof(holds->held[held].address), "%s",
			    wanted[at]);
			ncfg_log_emitf("holds", NCFG_LOG_INFO,
			    "an NFS share is mounted from %s, so its machine %.16s is held up (`%s`, "
			    "renewed while it is mounted)", wanted[at], key, CLIENT_TAG);
		}
		holds->held[held].renewed = now;
		holds->held[held].seen = now;
	}
	/* Not in a look the node was silent in: which are wanted is then not known. */
	for (at = 0; at < holds->held_count && !silent;) {
		if (holds->held[at].seen == now) {
			at++;
			continue;
		}
		if (!hostup("remove", holds->held[at].key, CLIENT_TAG, holds->held[at].address, ask)) {
			at++;
			continue;
		}
		ncfg_log_emitf("holds", NCFG_LOG_INFO,
		    "no NFS share is mounted from %s now, so its machine %.16s is let go",
		    holds->held[at].address, holds->held[at].key);
		holds->held[at] = holds->held[--holds->held_count];
	}
}

/*
 * This machine's name in the estate (project.md 10.1041): fuzznet finds a host
 * by name -- `ncfg hold dl180g6-03 60`, `ncfg holds dl180g6-01` -- only through
 * its `host/name` setting, which nothing set on these machines, so every name
 * was "no such host". A hold by name must work on a machine that is off, which
 * asking each host its status cannot, so the name is the stored setting.
 *
 * **The setting is a person's to choose**, so it is written only where nobody
 * has, and what netcfgd wrote is kept beside it as `netcfgd/name`: a name it
 * wrote follows the hostname, a name somebody else set is left as it is.
 */
void ncfg_main_name_look(ncfg_main_name_t *name, const ncfg_observed_t *observed, uint64_t now,
    size_t (*ask)(const char *line, char *said, size_t said_cap))
{
	char   want[64];
	char   said[512];
	char   held[256] = "";
	char   ours[256] = "";
	char   escaped[64u * 3u + 1u];
	char   line[256];
	size_t n;
	int    has_held;

	if (!observed || !observed->hostname || !observed->hostname[0] || !ask ||
	    (name->looked && now - name->looked < LOOK_SECONDS)) {
		return;
	}
	name->looked = now ? now : 1u;
	(void)snprintf(want, sizeof(want), "%.*s", (int)strcspn(observed->hostname, ". \t\n"),
	    observed->hostname);
	if (!want[0] || strcmp(want, name->said) == 0) {
		return;
	}
	/* **What fuzznet would refuse is not offered** (its sec 2087): 1 to 32
	 * bytes of UTF-8 that draws. A hostname is ASCII by every convention but
	 * the kernel's, which takes any bytes. */
	if (strlen(want) > 32u || !ncfg_fuzznet_name_ok(want, strlen(want)) ||
	    !ncfg_fuzznet_escape(want, escaped, sizeof(escaped))) {
		char shown[sizeof(want) * 3u];

		(void)snprintf(name->said, sizeof(name->said), "%s", want);
		(void)ncfg_fuzznet_shown(want, strlen(want), shown, sizeof(shown));
		ncfg_log_emitf("holds", NCFG_LOG_INFO,
		    "this host's hostname %s is no name fuzznet carries (%zu bytes, at most 32, of "
		    "text that draws), so it is not written as `host/name`; set one with "
		    "`fuzznet config-set host/name NAME`", shown, strlen(want));
		return;
	}
	n = ask("get setting host host/name", said, sizeof(said) - 1u);
	said[n] = '\0';
	if (strncmp(said, "ok", 2) != 0) {
		ncfg_log_emitf("holds", NCFG_LOG_DEBUG, "could not read this host's `host/name`: %.*s",
		    n ? (int)strcspn(said, "\n") : 9, n ? said : "no answer");
		return;
	}
	has_held = setting_value(said, held, sizeof(held));
	n = ask("get setting host netcfgd/name", said, sizeof(said) - 1u);
	said[n] = '\0';
	(void)setting_value(said, ours, sizeof(ours));
	if (has_held && strcmp(held, want) == 0) {
		(void)snprintf(name->said, sizeof(name->said), "%s", want);
		return;
	}
	if (has_held && strcmp(held, ours) != 0) {
		ncfg_log_emitf("holds", NCFG_LOG_INFO,
		    "this host's `host/name` is %s, set by somebody else, and is left as it is; "
		    "the estate finds it by that name, not %s", held, want);
		(void)snprintf(name->said, sizeof(name->said), "%s", want);
		return;
	}
	(void)snprintf(line, sizeof(line), "set setting host netcfgd/name %s", escaped);
	n = ask(line, said, sizeof(said) - 1u);
	said[n] = '\0';
	if (strncmp(said, "ok", 2) == 0) {
		(void)snprintf(line, sizeof(line), "set setting host host/name %s", escaped);
		n = ask(line, said, sizeof(said) - 1u);
		said[n] = '\0';
	}
	if (strncmp(said, "ok", 2) != 0) {
		ncfg_log_emitf("holds", NCFG_LOG_WARNING,
		    "could not name this host %s in the estate: %.*s", want,
		    n ? (int)strcspn(said, "\n") : 9, n ? said : "no answer");
		return;
	}
	(void)snprintf(name->said, sizeof(name->said), "%s", want);
	ncfg_log_emitf("holds", NCFG_LOG_INFO,
	    "this host is %s in the estate (`host/name`%s), so it is held and switched by that name",
	    want, has_held ? ", which netcfgd had written before" : "");
}

/*
 * The estate's operators who changed this machine lately, where the estate
 * reaches each, written to NCFG_OBSERVE_IN_USE_ESTATE in the run directory
 * for the observation to put on a link (10.1042). `list sibling`'s rows say
 * both: `KEY,WHERE,PAIRED,HEARD,NAME`. An operator is one for
 * OPERATOR_SECONDS after their last change; the file is replaced only when
 * what it says moves, and removed when nobody is left.
 */
#define OPERATOR_SECONDS 600u
#define OPERATORS_LOOK_SECONDS 30u

int ncfg_main_operators_text(ncfg_main_ask_t *ask, uint64_t now, char *out, size_t cap,
    size_t (*fuzznet)(const char *line, char *said, size_t said_cap))
{
	char   listed[8192];
	size_t used = 0;
	size_t n;
	size_t at;
	int    any = 0;

	out[0] = '\0';
	for (at = 0; at < ask->operator_count; at++) {
		any |= now - ask->operators[at].at < OPERATOR_SECONDS;
	}
	if (!any) {
		return 1;
	}
	n = fuzznet("list sibling 0", listed, sizeof(listed) - 1u);
	listed[n] = '\0';
	if (strncmp(listed, "ok ", 3) != 0) {
		return 0;
	}
	for (at = 0; at < ask->operator_count; at++) {
		char        hex[65];
		const char *row;
		size_t      digit;

		if (now - ask->operators[at].at >= OPERATOR_SECONDS) {
			continue;
		}
		for (digit = 0; digit < 32u; digit++) {
			(void)snprintf(hex + digit * 2u, 3u, "%02x", ask->operators[at].key[digit]);
		}
		row = strstr(listed, hex);
		if (row && (row[64] == ',')) {
			char where[80] = "";
			char word[200] = "";
			char name[72] = "";
			long length = -1;

			if (sscanf(row + 65, "%79[^,],%*[^,],%*[^,],%199[^ \n]", where, word) >= 1 &&
			    where[0] && strcmp(where, "-") != 0) {
				int wrote;

				/* The name is an escaped word, UTF-8 that draws since fuzznet's sec
				 * 2087 -- `%c3%85sa%20Berg` or the bytes past ASCII as they are -- and one that is not
				 * a name is the key's start. */
				if (strcmp(word, "-") != 0) {
					length = ncfg_fuzznet_unescape(word, strlen(word), name, sizeof(name) - 1u);
				}
				if (length <= 0 || !ncfg_fuzznet_name_ok(name, (size_t)length)) {
					length = snprintf(name, sizeof(name), "%.*s", strcmp(word, "-") == 0
					    ? 64 : 16, hex);
				}
				name[length] = '\0';
				wrote = snprintf(out + used, cap - used, "%s %s\n", where, name);
				if (wrote < 0 || (size_t)wrote >= cap - used) {
					break;
				}
				used += (size_t)wrote;
			}
		}
	}
	return 1;
}

void ncfg_main_operators_look(ncfg_main_operators_t *watch, ncfg_main_ask_t *ask,
    const char *run_dir, uint64_t now,
    size_t (*fuzznet)(const char *line, char *said, size_t said_cap))
{
	char path[4096];
	char text[2048];

	if (!run_dir || !run_dir[0] || !ask || !fuzznet ||
	    (watch->looked && now - watch->looked < OPERATORS_LOOK_SECONDS)) {
		return;
	}
	watch->looked = now ? now : 1u;
	if (!ncfg_main_operators_text(ask, now, text, sizeof(text), fuzznet) ||
	    strcmp(text, watch->said) == 0) {
		return;
	}
	(void)snprintf(path, sizeof(path), "%s/%s", run_dir, NCFG_OBSERVE_IN_USE_ESTATE);
	if (!text[0]) {
		if (unlink(path) != 0) {
			ncfg_log_emitf("holds", NCFG_LOG_DEBUG, "could not remove %s, the estate's "
			    "operators no longer acting here", path);
		}
		ncfg_log_emitf("holds", NCFG_LOG_INFO,
		    "no operator of the estate has changed this machine for %u min: their links "
		    "are no longer guarded for them", OPERATOR_SECONDS / 60u);
	} else {
		char  partial[4200];
		FILE *file;

		(void)snprintf(partial, sizeof(partial), "%s.new", path);
		file = fopen(partial, "we");
		if (!file || fputs(text, file) < 0 || fclose(file) != 0 || rename(partial, path) != 0) {
			ncfg_log_emitf("holds", NCFG_LOG_WARNING,
			    "could not write %s, so an operator of the estate acting here is not "
			    "known to the planner", path);
			if (file) {
				(void)unlink(partial);
			}
			return;
		}
		ncfg_log_emitf("holds", NCFG_LOG_INFO,
		    "an operator of the estate is changing this machine (%.*s): the link they "
		    "reach it by is guarded for %u min after their last change",
		    (int)strcspn(text, "\n"), text, OPERATOR_SECONDS / 60u);
	}
	(void)snprintf(watch->said, sizeof(watch->said), "%s", text);
}
