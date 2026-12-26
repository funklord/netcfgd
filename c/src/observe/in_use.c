/*
 * in_use.c -- what is using each link now: NFS, an ssh session, an operator
 * of the estate (project.md 10.1041, 10.1042).
 *
 * The holder, 2026-12-15: an NFS server's links, and the client's, must not
 * be cut by netcfgd while the share is in use. So a link carrying NFS says
 * so in the observation -- `in_use`, one line per use -- and the planner
 * guards it as it guards an `interface { guard = ... }`, waived for one apply
 * by `--allow-disruption`.
 *
 * **Read when the question is asked, never stored**: nothing is set when a
 * client comes and taken away when it goes, so nothing is left behind by a
 * daemon that died. Two sources, one per side:
 *
 * - **The server** has no list of its NFSv3 clients -- `rmtab` was measured
 *   wrong both ways on the holder's NAS, and `/proc/fs/nfsd/clients` is
 *   NFSv4's alone -- so it is the socket table: an established TCP
 *   connection to local port 2049 is a client using the share now. The link
 *   is the one holding the local address. A client closes an idle NFSv3
 *   connection after a few minutes, so this is "used lately", which is when
 *   cutting a link hurts.
 * - **The client** knows exactly what it has mounted: an `nfs` or `nfs4`
 *   line of the mount table, whose `addr=` is the server's address. The link
 *   is the one the routing table reaches that address by.
 *
 * **Mounts are counted only in the network namespace of process 1.** A
 * daemon in a namespace of its own -- every live test here -- still sees the
 * host's mount table, and would guard its own links for the host's mounts.
 *
 * Two more since (10.1042, the holder's "lock the controlling ssh and
 * netcfgd session's links"): **an ssh session**, an established connection
 * to local port 22 (`ssh from ADDRESS`); and **an operator of the estate**
 * who changed this machine lately, from the file the daemon keeps in its run
 * directory (`estate operator NAME from ADDRESS`), on the link that reaches
 * them. Every line opens with its kind's word, which `global { in_use }`
 * counts or not; the observation says them all, the document decides.
 *
 * A link's use reaches the links it rides on too: a bridge's or a bond's
 * members, which are the links an apply would take down to cut it.
 */
#include "ncfg/observe.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/observed.h"

#include <arpa/inet.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IN_USE_PATH (NCFG_OBSERVE_ROOT_MAX + 32u)
/* What one link says it is used by, at most; the rest is counted. */
#define IN_USE_SHOWN 8u
#define NFS_PORT 2049u
#define SSH_PORT 22u
#define TCP_ESTABLISHED 1u

typedef struct {
	int     family;
	uint8_t bytes[16];
} address_t;

/* An address as text, for a line a person reads. */
static void address_text(const address_t *address, char *out, size_t cap)
{
	if (!inet_ntop(address->family, address->bytes, out, (socklen_t)cap)) {
		(void)snprintf(out, cap, "?");
	}
}

/* `text` up to a `/`, as an address: 1 with it in `out`. */
static int address_of(const char *text, address_t *out)
{
	char plain[64];

	(void)snprintf(plain, sizeof(plain), "%.*s", (int)strcspn(text, "/"), text);
	memset(out, 0, sizeof(*out));
	out->family = strchr(plain, ':') ? AF_INET6 : AF_INET;
	return inet_pton(out->family, plain, out->bytes) == 1;
}

/* Whether `address` lies in `cidr`'s prefix: 1, with the prefix's length in
 * `length`. `default` is every address of its family, length 0. */
static int covers(const char *cidr, int family_of_default, const address_t *address,
    unsigned *length)
{
	address_t   prefix;
	const char *slash;
	unsigned    bits;
	unsigned    whole;

	if (strcmp(cidr, "default") == 0) {
		*length = 0;
		return family_of_default == 0 || family_of_default == address->family;
	}
	if (!address_of(cidr, &prefix) || prefix.family != address->family) {
		return 0;
	}
	slash = strchr(cidr, '/');
	bits = slash ? (unsigned)strtoul(slash + 1, NULL, 10) : (address->family == AF_INET ? 32u : 128u);
	if (bits > (address->family == AF_INET ? 32u : 128u)) {
		return 0;
	}
	whole = bits / 8u;
	if (memcmp(prefix.bytes, address->bytes, whole) != 0) {
		return 0;
	}
	if (bits % 8u) {
		const uint8_t mask = (uint8_t)(0xffu << (8u - bits % 8u));

		if ((prefix.bytes[whole] & mask) != (address->bytes[whole] & mask)) {
			return 0;
		}
	}
	*length = bits;
	return 1;
}

static ncfg_observed_link_t *link_named(ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; name && at < observed->link_count; at++) {
		if (observed->links[at].name && strcmp(observed->links[at].name, name) == 0) {
			return &observed->links[at];
		}
	}
	return NULL;
}

/* The link holding `address` as one of its own. */
static ncfg_observed_link_t *link_holding(ncfg_observed_t *observed, const address_t *address)
{
	size_t at;

	for (at = 0; at < observed->address_count; at++) {
		address_t held;

		if (observed->addresses[at].address &&
		    address_of(observed->addresses[at].address, &held) &&
		    held.family == address->family && memcmp(held.bytes, address->bytes, 16) == 0) {
			return link_named(observed, observed->addresses[at].interface);
		}
	}
	return NULL;
}

/* The link the main table reaches `address` by: the longest prefix, then the
 * lowest metric. Where no route says, the link whose own prefix holds it. */
static ncfg_observed_link_t *link_reaching(ncfg_observed_t *observed, const address_t *address)
{
	const char *best = NULL;
	unsigned    best_length = 0;
	int64_t     best_metric = 0;
	size_t      at;

	for (at = 0; at < observed->route_count; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];
		unsigned                     length;
		int64_t                      metric = route->metric.has ? route->metric.value : 0;

		if (!route->destination || !route->interface ||
		    (route->table.has && route->table.value != 254) ||
		    !covers(route->destination,
		        route->family.has ? (route->family.value == NCFG_RULE_FAMILY_INET6 ? AF_INET6
		                                                                           : AF_INET)
		                          : 0,
		        address, &length)) {
			continue;
		}
		if (!best || length > best_length || (length == best_length && metric < best_metric)) {
			best = route->interface;
			best_length = length;
			best_metric = metric;
		}
	}
	if (best) {
		return link_named(observed, best);
	}
	for (at = 0; at < observed->address_count; at++) {
		unsigned length;

		if (observed->addresses[at].address &&
		    covers(observed->addresses[at].address, 0, address, &length) && length > 0) {
			return link_named(observed, observed->addresses[at].interface);
		}
	}
	return NULL;
}

/* One use on `link`, once; past IN_USE_SHOWN the last line counts the rest. */
static int say_use(ncfg_observed_link_t *link, const char *use)
{
	char **grown;
	size_t at;

	for (at = 0; at < link->in_use_count; at++) {
		if (strcmp(link->in_use[at], use) == 0) {
			return 1;
		}
	}
	if (link->in_use_count == IN_USE_SHOWN) {
		char         more[48];
		unsigned long counted = 1;
		char         *last = link->in_use[IN_USE_SHOWN - 1u];

		if (strncmp(last, "and ", 4) == 0) {
			counted = strtoul(last + 4, NULL, 10) + 1u;
		} else {
			counted = 2; /* the one shown last and this one */
		}
		(void)snprintf(more, sizeof(more), "and %lu more", counted);
		free(last);
		link->in_use[IN_USE_SHOWN - 1u] = strdup(more);
		return link->in_use[IN_USE_SHOWN - 1u] != NULL;
	}
	grown = realloc(link->in_use, (link->in_use_count + 1u) * sizeof(*grown));
	if (!grown) {
		return 0;
	}
	link->in_use = grown;
	link->in_use[link->in_use_count] = strdup(use);
	if (!link->in_use[link->in_use_count]) {
		return 0;
	}
	link->in_use_count++;
	return 1;
}

/* `use` on `link`, and on every link enslaved to it: cutting a bridge's port
 * or a bond's member cuts what rides on them. */
static int use_link(ncfg_observed_t *observed, ncfg_observed_link_t *link, const char *use)
{
	size_t at;

	if (!say_use(link, use)) {
		return 0;
	}
	for (at = 0; at < observed->link_count; at++) {
		ncfg_observed_link_t *member = &observed->links[at];

		if (member != link && member->master && link->name &&
		    strcmp(member->master, link->name) == 0 && !say_use(member, use)) {
			return 0;
		}
	}
	return 1;
}

/* An address out of `/proc/net/tcp`'s `HEX:PORT`: the kernel prints each
 * 32-bit word of the address as the host holds it. */
static int socket_address(const char *field, int family, address_t *address, unsigned *port)
{
	const size_t digits = family == AF_INET ? 8u : 32u;
	size_t       word;

	if (strlen(field) < digits + 5u || field[digits] != ':') {
		return 0;
	}
	memset(address, 0, sizeof(*address));
	address->family = family;
	for (word = 0; word < digits / 8u; word++) {
		char     part[9];
		uint32_t value;

		memcpy(part, field + word * 8u, 8u);
		part[8] = '\0';
		if (strspn(part, "0123456789ABCDEFabcdef") != 8u) {
			return 0;
		}
		value = (uint32_t)strtoul(part, NULL, 16);
		memcpy(address->bytes + word * 4u, &value, 4u);
	}
	*port = (unsigned)strtoul(field + digits + 1u, NULL, 16);
	return 1;
}

/* Every established connection to local port 2049 -- an NFS client -- or 22
 * -- a session to this machine's sshd -- in a `/proc/net/tcp` or `tcp6` text:
 * the other end's address, on the link holding the local one. */
static int serving(ncfg_observed_t *observed, const char *text, int family)
{
	const char *line = text;

	while (line && *line) {
		char        local[64];
		char        remote[64];
		unsigned    state = 0;
		address_t   here;
		address_t   there;
		unsigned    port;
		unsigned    their_port;
		const char *next = strchr(line, '\n');

		if (sscanf(line, " %*[0-9]: %63s %63s %x", local, remote, &state) == 3 &&
		    state == TCP_ESTABLISHED && socket_address(local, family, &here, &port) &&
		    (port == NFS_PORT || port == SSH_PORT) &&
		    socket_address(remote, family, &there, &their_port)) {
			ncfg_observed_link_t *link = link_holding(observed, &here);
			char                  client[INET6_ADDRSTRLEN];
			char                  use[96];

			address_text(&there, client, sizeof(client));
			(void)snprintf(use, sizeof(use), port == NFS_PORT ? "nfs server for %s" : "ssh from %s",
			    client);
			if (!link) {
				ncfg_log_emitf("observe", NCFG_LOG_DEBUG,
				    "a connection from %s to local port %u is to an address no link holds; "
				    "nothing guarded", client, port);
			} else if (!use_link(observed, link, use)) {
				return 0;
			}
		}
		line = next ? next + 1 : NULL;
	}
	return 1;
}

/* Every `nfs` and `nfs4` line of a mount table: the server's `addr=`, on the
 * link that reaches it. */
static int mounted(ncfg_observed_t *observed, const char *text)
{
	const char *line = text;

	while (line && *line) {
		char        source[512];
		char        target[512];
		char        type[32];
		char        options[2048];
		const char *next = strchr(line, '\n');

		if (sscanf(line, "%511s %511s %31s %2047s", source, target, type, options) == 4 &&
		    (strcmp(type, "nfs") == 0 || strcmp(type, "nfs4") == 0)) {
			char *option = options;

			while (option && *option) {
				char *comma = strchr(option, ',');

				if (comma) {
					*comma = '\0';
				}
				if (strncmp(option, "addr=", 5) == 0) {
					address_t             server;
					ncfg_observed_link_t *link;
					char                  use[96];

					if (!address_of(option + 5, &server)) {
						break;
					}
					link = link_reaching(observed, &server);
					(void)snprintf(use, sizeof(use), "nfs mount from %s", option + 5);
					if (!link) {
						ncfg_log_emitf("observe", NCFG_LOG_DEBUG,
						    "the NFS mount %s from %s reaches no link this machine has; "
						    "nothing guarded for it", target, option + 5);
					} else if (!use_link(observed, link, use)) {
						return 0;
					}
					break;
				}
				option = comma ? comma + 1 : NULL;
			}
		}
		line = next ? next + 1 : NULL;
	}
	return 1;
}

/* The estate's operators acting here lately, as the daemon writes them into
 * its run directory: one `ADDRESS NAME` a line, ADDRESS where the estate
 * reaches that operator (an IP, its port after a `:` left off), NAME the rest
 * of the line -- UTF-8, and a space in it since fuzznet's sec 2087
 * (project.md 10.1138). */
static int operated(ncfg_observed_t *observed, const char *text)
{
	const char *line = text;

	while (line && *line) {
		char        where[80];
		char        name[72];
		const char *next = strchr(line, '\n');

		if (sscanf(line, "%79s %71[^\n]", where, name) == 2) {
			address_t             operator_at;
			ncfg_observed_link_t *link;
			char                  use[192];
			char                 *colon = strrchr(where, ':');

			/* `10.0.0.3:48090`, `[fd00::3]:48090` or a bare address. */
			if (where[0] == '[') {
				char *close = strchr(where, ']');

				if (close) {
					*close = '\0';
				}
				memmove(where, where + 1, strlen(where));
			} else if (colon && strchr(where, ':') == colon) {
				*colon = '\0';
			}
			if (address_of(where, &operator_at) &&
			    (link = link_reaching(observed, &operator_at)) != NULL) {
				(void)snprintf(use, sizeof(use), "estate operator %s from %s", name, where);
				if (!use_link(observed, link, use)) {
					return 0;
				}
			}
		}
		line = next ? next + 1 : NULL;
	}
	return 1;
}

int ncfg_observe_in_use_from(ncfg_observed_t *observed, const char *tcp, const char *tcp6,
    const char *mounts, char *err, size_t err_size)
{
	return ncfg_observe_in_use_with(observed, tcp, tcp6, mounts, NULL, err, err_size);
}

int ncfg_observe_in_use_with(ncfg_observed_t *observed, const char *tcp, const char *tcp6,
    const char *mounts, const char *operators, char *err, size_t err_size)
{
	size_t at;

	for (at = 0; at < observed->link_count; at++) {
		ncfg_observed_link_t *link = &observed->links[at];
		size_t                one;

		for (one = 0; one < link->in_use_count; one++) {
			free(link->in_use[one]);
		}
		free(link->in_use);
		link->in_use = NULL;
		link->in_use_count = 0;
	}
	if ((tcp && !serving(observed, tcp, AF_INET)) ||
	    (tcp6 && !serving(observed, tcp6, AF_INET6)) ||
	    (mounts && !mounted(observed, mounts)) ||
	    (operators && !operated(observed, operators))) {
		ncfg_error_set(err, err_size, "out of memory while saying what uses each link");
		return 0;
	}
	return 1;
}

/* A file's whole text, or NULL. */
static char *text_of(const char *path)
{
	FILE  *file = fopen(path, "re");
	char  *text = NULL;
	size_t room = 0;

	if (!file) {
		return NULL;
	}
	if (getdelim(&text, &room, '\0', file) < 0) {
		free(text);
		text = NULL;
	}
	(void)fclose(file);
	return text;
}

/* Whether this process shares process 1's network namespace. Unreadable --
 * an unprivileged namespace cannot read process 1's -- is no. */
static int in_first_namespace(const char *proc)
{
	char path[IN_USE_PATH];
	char mine[64];
	char first[64];
	ssize_t n;
	ssize_t m;

	(void)snprintf(path, sizeof(path), "%s/self/ns/net", proc);
	n = readlink(path, mine, sizeof(mine) - 1u);
	(void)snprintf(path, sizeof(path), "%s/1/ns/net", proc);
	m = readlink(path, first, sizeof(first) - 1u);
	if (n <= 0 || m <= 0) {
		return 0;
	}
	mine[n] = '\0';
	first[m] = '\0';
	return strcmp(mine, first) == 0;
}

int ncfg_observe_in_use(ncfg_observed_t *observed, const ncfg_observe_roots_t *roots,
    const char *run_dir, char *err, size_t err_size)
{
	char  path[IN_USE_PATH + PATH_MAX];
	char *tcp;
	char *tcp6;
	char *mounts = NULL;
	char *operators = NULL;
	int   done;

	if (!roots->proc[0]) {
		return 1;
	}
	(void)snprintf(path, sizeof(path), "%s/net/tcp", roots->proc);
	tcp = text_of(path);
	(void)snprintf(path, sizeof(path), "%s/net/tcp6", roots->proc);
	tcp6 = text_of(path);
	if (in_first_namespace(roots->proc)) {
		(void)snprintf(path, sizeof(path), "%s/self/mounts", roots->proc);
		mounts = text_of(path);
	}
	if (run_dir && run_dir[0]) {
		(void)snprintf(path, sizeof(path), "%s/%s", run_dir, NCFG_OBSERVE_IN_USE_ESTATE);
		operators = text_of(path);
	}
	done = ncfg_observe_in_use_with(observed, tcp, tcp6, mounts, operators, err, err_size);
	free(tcp);
	free(tcp6);
	free(mounts);
	free(operators);
	return done;
}
