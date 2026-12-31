/*
 * wg_endpoint.c -- a peer's host name looked up again when the peer goes
 * quiet (10.979).
 *
 * A peer's endpoint may be a host name, and the name is looked up once: when
 * the peer is configured. A home server on an address its provider moves, or
 * a VPN provider that renumbers, then leaves the tunnel sending to where the
 * peer used to be until something reconfigures it -- and nothing does, because
 * the planner leaves the endpoint out of its comparison on purpose (the kernel
 * moves it whenever the peer roams; see plan/wireguard.c). This is the other
 * half of that decision: the endpoint is not desired state, it is where to
 * look first, and where to look is asked again when the peer stops answering.
 *
 * WHEN A PEER IS ASKED ABOUT
 *   A peer is quiet when its last handshake is more than `QUIET_SECONDS` old,
 *   or there has never been one. WireGuard renews a session every two
 *   minutes while traffic flows, so a peer that is talking handshakes well
 *   inside that, and one that is not has been gone for at least one renewal.
 *   It is the figure `reresolve-dns.sh` in wireguard-tools uses, and for the
 *   same reason. A peer that is answering is never looked up: wherever it is,
 *   the kernel already knows, and a lookup could only move it somewhere worse.
 *
 *   Each peer is looked at no more often than every `RETRY_MILLISECONDS`, so
 *   a tunnel whose far end is simply off costs one lookup in thirty seconds,
 *   not one a tick.
 *
 * THE LOOP NEVER WAITS FOR AN ANSWER
 *   The lookup is the one call here that can wait on the network, and the
 *   nameserver it asks may be behind the very tunnel that went quiet. glibc
 *   asks the nameservers in turn, five seconds each and twice over, so a dead
 *   first one -- a tunnel's own, which 10.974 puts first -- costs ten seconds
 *   before the one that works is asked at all. A deadline short enough for the
 *   loop to wait out would kill exactly that lookup, and one long enough would
 *   stop the daemon answering anybody meanwhile. So it is neither: a child is
 *   started on one tick and its answer collected on a later one.
 *
 * WHAT THIS SPAWNS, AND WHAT STOPS IT
 *   At most one child per peer, never a second while the first is pending. It
 *   calls `getaddrinfo`, writes one answer down a pipe and exits; it forks
 *   nothing, so there is no group to signal. A child is reaped when its answer
 *   is collected, when it has had `LOOKUP_MILLISECONDS`, when its peer leaves
 *   the document, and when the daemon frees this -- each by `SIGKILL` and
 *   `waitpid` on its own pid, which nothing else in netcfgd reaps.
 *
 * WHAT IS SENT
 *   Only the endpoint, with `WGPEER_F_UPDATE_ONLY` (wg.h): never the port, the
 *   mark, a key or the allowed IPs, which are the planner's.
 */
#include "kernel_internal.h"

#include "ncfg/apply.h"
#include "ncfg/base.h"
#include "ncfg/genl_socket.h"
#include "ncfg/log.h"
#include "ncfg/wire.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* How old a last handshake is before its peer counts as quiet. */
#define QUIET_SECONDS 135

/* How long one peer is left alone after it was looked at. */
#define RETRY_MILLISECONDS 30000

/* How long a lookup has before its child is killed: glibc's two rounds of
 * five seconds against two nameservers, and some. Under the retry, so a
 * lookup is over before its peer is due again. */
#define LOOKUP_MILLISECONDS 25000

/* How soon a name that has not answered is asked again for an apply: soon
 * enough that a laptop joining a network has its VPN within seconds. */
#define NAME_RETRY_MILLISECONDS 10000

/* How long the call that starts a name's lookup waits for it: a nameserver that
 * works answers in milliseconds, and an apply that failed only for want of
 * them would leave `ncfg apply` to be run twice. A dead one costs this once a
 * lookup, never a tick. */
#define NAME_FIRST_WAIT_MILLISECONDS 2000

/* How old an answer about a host is before it is asked for again (10.1180): a peer
 * says when it goes quiet and is asked about then, a tunnel's far end does not. */
#define HOST_RETRY_MILLISECONDS 300000

/* How long a name no apply has asked for is kept. */
#define NAME_FORGET_MILLISECONDS 600000

/* What the child writes back: under `PIPE_BUF`, so it arrives whole or not at
 * all. The sentence is the resolver's, and carries no secret. */
typedef struct {
	int            ok;
	ncfg_wire_ip_t address;
	uint16_t       port;
	char           why[256];
} answer_t;

/* One lookup in a child: none pending where `child` is 0. */
typedef struct {
	pid_t   child;
	int     reading; /* its pipe, or -1 */
	int64_t started; /* monotonic milliseconds */
} lookup_t;

/* A quiet peer's record, for the refresher. */
typedef struct {
	char         *iface;
	unsigned char key[NCFG_WG_KEY_LEN];
	int64_t       looked; /* monotonic milliseconds */
	int           seen;   /* in this pass's document */
	lookup_t      lookup;
} attempt_t;

/* A name the daemon's apply asked for, and what it last answered. */
typedef struct {
	char          *text;
	int            family; /* 0: an endpoint, a port with it and either family */
	lookup_t       lookup;
	int            has;
	ncfg_wire_ip_t address;
	uint16_t       port;
	int64_t        answered; /* monotonic milliseconds */
	int64_t        tried;
	int64_t        used;
	char           why[NCFG_ERROR_MAX];
} name_t;

struct ncfg_wg_endpoints {
	attempt_t *attempts;
	size_t     count;
	name_t    *names;
	size_t     name_count;
};

int ncfg_wg_endpoint_quiet(int64_t last_handshake, int64_t now)
{
	return last_handshake <= 0 || now - last_handshake > QUIET_SECONDS;
}

int ncfg_wg_endpoint_due(int64_t looked, int64_t now_ms)
{
	return looked == 0 || now_ms - looked >= RETRY_MILLISECONDS;
}

static int64_t monotonic_milliseconds(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return 0;
	}
	return (int64_t)now.tv_sec * 1000 + (int64_t)(now.tv_nsec / 1000000);
}

/* A pending lookup ended: killed if it is still running, reaped either way. */
static void end_lookup(lookup_t *lookup)
{
	int status = 0;

	if (lookup->child > 0) {
		(void)kill(lookup->child, SIGKILL);
		while (waitpid(lookup->child, &status, 0) < 0 && errno == EINTR) {
			continue;
		}
	}
	if (lookup->reading >= 0) {
		close(lookup->reading);
	}
	lookup->child = 0;
	lookup->reading = -1;
}

ncfg_wg_endpoints_t *ncfg_wg_endpoints_new(void)
{
	return calloc(1u, sizeof(ncfg_wg_endpoints_t));
}

void ncfg_wg_endpoints_free(ncfg_wg_endpoints_t *endpoints)
{
	size_t at;

	if (!endpoints) {
		return;
	}
	for (at = 0; at < endpoints->count; at++) {
		end_lookup(&endpoints->attempts[at].lookup);
		free(endpoints->attempts[at].iface);
	}
	for (at = 0; at < endpoints->name_count; at++) {
		end_lookup(&endpoints->names[at].lookup);
		free(endpoints->names[at].text);
	}
	free(endpoints->attempts);
	free(endpoints->names);
	free(endpoints);
}

/* This peer's record, made where there is none; NULL only out of memory. */
static attempt_t *attempt_for(ncfg_wg_endpoints_t *endpoints, const char *iface,
    const unsigned char *key)
{
	attempt_t *grown;
	size_t     at;

	for (at = 0; at < endpoints->count; at++) {
		if (strcmp(endpoints->attempts[at].iface, iface) == 0
		    && memcmp(endpoints->attempts[at].key, key, NCFG_WG_KEY_LEN) == 0) {
			return &endpoints->attempts[at];
		}
	}
	grown = realloc(endpoints->attempts, (endpoints->count + 1u) * sizeof(*grown));
	if (!grown) {
		return NULL;
	}
	endpoints->attempts = grown;
	memset(&grown[endpoints->count], 0, sizeof(*grown));
	grown[endpoints->count].lookup.reading = -1;
	grown[endpoints->count].iface = strdup(iface);
	if (!grown[endpoints->count].iface) {
		return NULL;
	}
	memcpy(grown[endpoints->count].key, key, NCFG_WG_KEY_LEN);
	return &grown[endpoints->count++];
}

/* Records for peers the document no longer has, dropped with any lookup they
 * had pending: the list is bounded by the document rather than by everything
 * it ever said. */
static void forget_unseen(ncfg_wg_endpoints_t *endpoints)
{
	size_t kept = 0;
	size_t at;

	for (at = 0; at < endpoints->count; at++) {
		if (endpoints->attempts[at].seen) {
			endpoints->attempts[at].seen = 0;
			endpoints->attempts[kept++] = endpoints->attempts[at];
		} else {
			end_lookup(&endpoints->attempts[at].lookup);
			free(endpoints->attempts[at].iface);
		}
	}
	endpoints->count = kept;
}

/* A child looking `text` up, its answer to come down `lookup->reading`. */
static int start_lookup(lookup_t *lookup, const char *text, int family, int64_t now_ms,
    char *err, size_t err_size)
{
	answer_t answer;
	pid_t    child;
	int      fds[2];

	/* `pipe` and then the flag, as backend_run.c does: `pipe2` wants
	 * `_GNU_SOURCE`, and the tree builds with `_DEFAULT_SOURCE`. Nothing forks
	 * between the two, the daemon being one thread. */
	if (pipe(fds) != 0) {
		ncfg_error_set(err, err_size, "no pipe for a lookup: %s", strerror(errno));
		return 0;
	}
	(void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
	(void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
	child = fork();
	if (child < 0) {
		ncfg_error_set(err, err_size, "no process for a lookup: %s", strerror(errno));
		close(fds[0]);
		close(fds[1]);
		return 0;
	}
	if (child == 0) {
		close(fds[0]);
		memset(&answer, 0, sizeof(answer));
		answer.ok = family ? ncfg_kernel_host(text, family, &answer.address, answer.why,
		    sizeof(answer.why)) :
		    ncfg_kernel_endpoint(text, &answer.address, &answer.port, answer.why,
		        sizeof(answer.why));
		(void)!write(fds[1], &answer, sizeof(answer));
		_exit(0);
	}
	close(fds[1]);
	lookup->child = child;
	lookup->reading = fds[0];
	lookup->started = now_ms;
	return 1;
}

typedef enum { PENDING, ANSWERED, FAILED } collected_t;

/*
 * A pending lookup's answer, without waiting for it. ANSWERED and FAILED end
 * the lookup; PENDING leaves it running, unless it has had its time, which is
 * FAILED with a sentence saying so.
 */
static collected_t collect(lookup_t *lookup, const char *text, int64_t now_ms,
    ncfg_wire_ip_t *address, uint16_t *port, char *err, size_t err_size)
{
	struct pollfd ready;
	answer_t      answer;
	ssize_t       got = -1;

	ready.fd = lookup->reading;
	ready.events = POLLIN;
	ready.revents = 0;
	if (poll(&ready, 1, 0) <= 0) {
		if (now_ms - lookup->started < LOOKUP_MILLISECONDS) {
			return PENDING;
		}
		end_lookup(lookup);
		ncfg_error_set(err, err_size, "`%s` was not answered within %d seconds", text,
		    LOOKUP_MILLISECONDS / 1000);
		return FAILED;
	}
	do {
		got = read(lookup->reading, &answer, sizeof(answer));
	} while (got < 0 && errno == EINTR);
	end_lookup(lookup);
	if (got != (ssize_t)sizeof(answer)) {
		ncfg_error_set(err, err_size, "the lookup of `%s` ended without an answer", text);
		return FAILED;
	}
	if (!answer.ok) {
		answer.why[sizeof(answer.why) - 1u] = '\0';
		ncfg_error_set(err, err_size, "%s", answer.why);
		return FAILED;
	}
	*address = answer.address;
	*port = answer.port;
	return ANSWERED;
}

/* ------------------------------------------------------------------------ *
 * Names the daemon's apply asks for (10.981)
 * ------------------------------------------------------------------------ */

/* This name's record, made where there is none; NULL only out of memory. */
static name_t *name_for(ncfg_wg_endpoints_t *endpoints, const char *text, int family)
{
	name_t *grown;
	size_t  at;

	for (at = 0; at < endpoints->name_count; at++) {
		if (endpoints->names[at].family == family && strcmp(endpoints->names[at].text, text) == 0) {
			return &endpoints->names[at];
		}
	}
	grown = realloc(endpoints->names, (endpoints->name_count + 1u) * sizeof(*grown));
	if (!grown) {
		return NULL;
	}
	endpoints->names = grown;
	memset(&grown[endpoints->name_count], 0, sizeof(*grown));
	grown[endpoints->name_count].lookup.reading = -1;
	grown[endpoints->name_count].family = family;
	grown[endpoints->name_count].text = strdup(text);
	if (!grown[endpoints->name_count].text) {
		return NULL;
	}
	return &grown[endpoints->name_count++];
}

/* An answer kept for the next apply that asks, whoever looked it up. */
static void remember(ncfg_wg_endpoints_t *endpoints, const char *text, int family,
    const ncfg_wire_ip_t *address, uint16_t port, int64_t now_ms)
{
	name_t *name = name_for(endpoints, text, family);

	if (!name) {
		return;
	}
	name->has = 1;
	name->address = *address;
	name->port = port;
	name->answered = now_ms;
	name->why[0] = '\0';
}

/* Names no apply has asked for in `NAME_FORGET_MILLISECONDS`, dropped with any
 * lookup they had pending: the list is bounded by what the document names. */
static void forget_unused_names(ncfg_wg_endpoints_t *endpoints, int64_t now_ms)
{
	size_t kept = 0;
	size_t at;

	for (at = 0; at < endpoints->name_count; at++) {
		name_t *name = &endpoints->names[at];

		if (now_ms - name->used < NAME_FORGET_MILLISECONDS) {
			endpoints->names[kept++] = *name;
		} else {
			end_lookup(&name->lookup);
			free(name->text);
		}
	}
	endpoints->name_count = kept;
}

/* A name's address, as `kernel_internal.h` has it for both callers below. `wait`
 * is whether a name never answered is worth its first two seconds. */
static int resolve(ncfg_wg_endpoints_t *endpoints, const char *text, int family, int wait,
    ncfg_wire_ip_t *address, uint16_t *port, char *err, size_t err_size)
{
	const int64_t old = family ? HOST_RETRY_MILLISECONDS : RETRY_MILLISECONDS;
	const char   *whose = family ? "tunnel" : "peer";
	int64_t now_ms = monotonic_milliseconds();
	name_t *name;
	char    why[NCFG_ERROR_MAX];

	name = name_for(endpoints, text, family);
	if (!name) {
		ncfg_error_set(err, err_size, "out of memory keeping track of `%s`", text);
		return 0;
	}
	name->used = now_ms;
	if (name->lookup.child > 0) {
		ncfg_wire_ip_t found;
		uint16_t       found_port = 0;

		switch (collect(&name->lookup, text, now_ms, &found, &found_port, why,
		    sizeof(why))) {
		case PENDING:
			break;
		case ANSWERED:
			remember(endpoints, text, family, &found, found_port, now_ms);
			break;
		case FAILED:
			(void)snprintf(name->why, sizeof(name->why), "%s", why);
			break;
		}
	}
	/* What was answered last, and asked again behind it once it is old; a
	 * peer configured from it is put right by the refresher if it is wrong. */
	if (name->has) {
		if (name->lookup.child == 0 && now_ms - name->answered >= old
		    && now_ms - name->tried >= NAME_RETRY_MILLISECONDS) {
			name->tried = now_ms;
			(void)start_lookup(&name->lookup, text, family, now_ms, why, sizeof(why));
		}
		*address = name->address;
		*port = name->port;
		return 1;
	}
	if (name->lookup.child == 0 && (name->tried == 0
	    || now_ms - name->tried >= NAME_RETRY_MILLISECONDS)) {
		struct pollfd ready;
		ncfg_wire_ip_t found;
		uint16_t       found_port = 0;

		name->tried = now_ms;
		if (!start_lookup(&name->lookup, text, family, now_ms, why, sizeof(why))) {
			ncfg_error_set(err, err_size, "cannot look `%s` up: %s", text, why);
			return 0;
		}
		ready.fd = name->lookup.reading;
		ready.events = POLLIN;
		ready.revents = 0;
		while (poll(&ready, 1, wait ? NAME_FIRST_WAIT_MILLISECONDS : 0) < 0 && errno == EINTR) {
			continue;
		}
		switch (collect(&name->lookup, text, now_ms, &found, &found_port, why,
		    sizeof(why))) {
		case PENDING:
			break;
		case ANSWERED:
			remember(endpoints, text, family, &found, found_port, now_ms);
			*address = found;
			*port = found_port;
			return 1;
		case FAILED:
			(void)snprintf(name->why, sizeof(name->why), "%s", why);
			break;
		}
	}
	if (name->why[0]) {
		/* The resolver's sentence names the endpoint already. */
		ncfg_error_set(err, err_size,
		    "%s; it is asked again, and the %s is configured once it answers",
		    name->why, whose);
	} else {
		ncfg_error_set(err, err_size,
		    "`%s` is being looked up, and the %s is configured once it answers", text, whose);
	}
	return 0;
}

int ncfg_wg_endpoints_resolve(ncfg_wg_endpoints_t *endpoints, const char *text,
    ncfg_wire_ip_t *address, uint16_t *port, char *err, size_t err_size)
{
	if (!endpoints || !text) {
		return ncfg_kernel_endpoint(text, address, port, err, err_size);
	}
	/* A literal costs nothing and waits for nothing. */
	if (ncfg_wg_endpoint_parse(text, address, port, NULL, 0)) {
		return 1;
	}
	return resolve(endpoints, text, 0, 1, address, port, err, err_size);
}

int ncfg_wg_endpoints_host(ncfg_wg_endpoints_t *endpoints, const char *name, int family,
    int wait, ncfg_wire_ip_t *address, char *err, size_t err_size)
{
	uint16_t port = 0;

	return endpoints ? resolve(endpoints, name, family, wait, address, &port, err, err_size) :
	    ncfg_kernel_host(name, family, address, err, err_size);
}

/* What the kernel holds for one device, or 0 with nothing to say about it. */
static int device_state(ncfg_netlink_t *socket, const ncfg_genl_family_t *family,
    const char *iface, ncfg_wg_state_t *state, char *err, size_t err_size)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	ncfg_buf_t           body;
	uint16_t             kind = 0;
	uint16_t             flags = 0;
	size_t               at;
	int                  ok;

	memset(state, 0, sizeof(*state));
	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	ok = ncfg_wg_get_device_request(&message, family, 0, iface, err, err_size)
	    && ncfg_wire_request_parts(&message, "generic netlink", &kind, &flags, &body, err,
	        err_size)
	    && ncfg_netlink_request(socket, kind, flags, &body, NULL, &reply, err, err_size);
	for (at = 0; ok && at < reply.count; at++) {
		ok = ncfg_wg_state_merge(state, reply.items[at].bytes, reply.items[at].length, err,
		    err_size);
	}
	ncfg_netlink_reply_free(&reply);
	ncfg_buf_free(&message);
	ncfg_buf_free(&body);
	if (!ok) {
		ncfg_wg_state_free(state);
	}
	return ok;
}

static const ncfg_wg_peer_state_t *kernel_peer(const ncfg_wg_state_t *state,
    const unsigned char *key)
{
	size_t at;

	for (at = 0; at < state->peer_count; at++) {
		if (memcmp(state->peers[at].public_key, key, NCFG_WG_KEY_LEN) == 0) {
			return &state->peers[at];
		}
	}
	return NULL;
}

static int same_endpoint(const ncfg_wg_peer_state_t *peer, const ncfg_wire_ip_t *address,
    uint16_t port)
{
	size_t length = address->family == AF_INET ? 4u : 16u;

	return peer->has_endpoint && peer->endpoint_port == port
	    && peer->endpoint.family == address->family
	    && memcmp(peer->endpoint.bytes, address->bytes, length) == 0;
}

static int move_peer(ncfg_netlink_t *socket, const ncfg_genl_family_t *family,
    const char *iface, const unsigned char *key, const ncfg_wire_ip_t *address,
    uint16_t port, char *err, size_t err_size)
{
	ncfg_wg_messages_t   messages;
	ncfg_netlink_reply_t reply;
	uint32_t             seq = ncfg_netlink_take_seq(socket);
	int                  ok;

	memset(&reply, 0, sizeof(reply));
	ok = ncfg_wg_set_endpoint_build(&messages, family, seq, iface, key, address, port, err,
	    err_size)
	    && ncfg_netlink_send_batch(socket, messages.message[0].bytes,
	        messages.message[0].length, seq, &reply, err, err_size);
	ncfg_netlink_reply_free(&reply);
	ncfg_wg_messages_free(&messages);
	return ok;
}

/* One device's kernel state, read once a pass and only when something needs
 * it. A device that is not there leaves `read` negative, so that its other
 * peers do not ask again in the same pass. */
typedef struct {
	ncfg_netlink_t           *socket;
	const ncfg_genl_family_t *family;
	const ncfg_device_t      *device;
	ncfg_wg_state_t           state;
	int                       read;
} device_t;

static const ncfg_wg_peer_state_t *held_by_kernel(device_t *device, const unsigned char *key)
{
	char why[NCFG_ERROR_MAX];

	if (device->read == 0) {
		device->read = device_state(device->socket, device->family, device->device->name,
		    &device->state, why, sizeof(why)) ? 1 : -1;
	}
	return device->read > 0 ? kernel_peer(&device->state, key) : NULL;
}

/* An answer acted on: the peer moved if it is still quiet and somewhere else.
 * 1 where it was moved. */
static int act(device_t *device, const ncfg_wg_peer_t *peer, const ncfg_wire_ip_t *address,
    uint16_t port)
{
	const ncfg_wg_peer_state_t *held = held_by_kernel(device, peer->public_key);
	const char                 *iface = device->device->name;
	const char                 *label = peer->name ? peer->name : "?";
	char                        was[NCFG_WG_ENDPOINT_TEXT_MAX];
	char                        now[NCFG_WG_ENDPOINT_TEXT_MAX];
	char                        why[NCFG_ERROR_MAX];

	/* Asked again: the peer may have handshaken while the name was looked up,
	 * and then it is where it is. */
	if (!held || !ncfg_wg_endpoint_quiet(held->last_handshake, (int64_t)time(NULL))
	    || same_endpoint(held, address, port)) {
		return 0;
	}
	if (!ncfg_wg_endpoint_text(address, port, now, sizeof(now), NULL, 0)) {
		(void)snprintf(now, sizeof(now), "?");
	}
	if (!held->has_endpoint || !ncfg_wg_endpoint_text(&held->endpoint, held->endpoint_port,
	    was, sizeof(was), NULL, 0)) {
		(void)snprintf(was, sizeof(was), "nowhere");
	}
	if (!move_peer(device->socket, device->family, iface, peer->public_key, address, port,
	    why, sizeof(why))) {
		ncfg_log_emitf("wireguard", NCFG_LOG_WARNING,
		    "%s: peer `%s` is quiet and `%s` now answers %s, but it could not be moved "
		    "there: %s", iface, label, peer->endpoint, now, why);
		return 0;
	}
	ncfg_log_emitf("wireguard", NCFG_LOG_NOTE,
	    "%s: peer `%s` was quiet at %s, and `%s` now answers %s: it is sent there", iface,
	    label, was, peer->endpoint, now);
	return 1;
}

/* One peer named by a host: an answer collected, or a lookup started. */
static size_t refresh_peer(ncfg_wg_endpoints_t *endpoints, device_t *device,
    const ncfg_wg_peer_t *peer, int64_t now_ms)
{
	const ncfg_wg_peer_state_t *held;
	attempt_t                  *attempt;
	ncfg_wire_ip_t              address;
	uint16_t                    port = 0;
	char                        why[NCFG_ERROR_MAX];

	attempt = attempt_for(endpoints, device->device->name, peer->public_key);
	if (!attempt) {
		ncfg_log_emitf("wireguard", NCFG_LOG_ERROR, "%s: out of memory keeping track of `%s`",
		    device->device->name, peer->endpoint);
		return 0;
	}
	attempt->seen = 1;
	if (attempt->lookup.child > 0) {
		switch (collect(&attempt->lookup, peer->endpoint, now_ms, &address, &port, why,
		    sizeof(why))) {
		case PENDING:
			return 0;
		case FAILED:
			ncfg_log_emitf("wireguard", NCFG_LOG_VERBOSE,
			    "%s: peer `%s` is quiet and `%s` could not be looked up again: %s",
			    device->device->name, peer->name ? peer->name : "?", peer->endpoint,
			    why);
			return 0;
		case ANSWERED:
			remember(endpoints, peer->endpoint, 0, &address, port, now_ms);
			return (size_t)act(device, peer, &address, port);
		}
		return 0;
	}
	if (!ncfg_wg_endpoint_due(attempt->looked, now_ms)) {
		return 0;
	}
	attempt->looked = now_ms;
	held = held_by_kernel(device, peer->public_key);
	if (!held || !ncfg_wg_endpoint_quiet(held->last_handshake, (int64_t)time(NULL))) {
		return 0;
	}
	if (!start_lookup(&attempt->lookup, peer->endpoint, 0, now_ms, why, sizeof(why))) {
		ncfg_log_emitf("wireguard", NCFG_LOG_WARNING,
		    "%s: peer `%s` is quiet, and `%s` could not be looked up again: %s",
		    device->device->name, peer->name ? peer->name : "?", peer->endpoint, why);
	}
	return 0;
}

/*
 * Whether the tunnel is switched off: `enabled = false`, or a `switch` (0329),
 * the rule plan/session.c reads. A VPN somebody turned off is not looked up
 * every thirty seconds, which would tell their nameserver it is still there.
 */
int ncfg_kernel_held_down(const ncfg_document_t *desired, const char *name)
{
	size_t at;

	for (at = 0; at < desired->interface_count; at++) {
		if (strcmp(desired->interfaces[at].name, name) == 0) {
			return !desired->interfaces[at].enabled;
		}
	}
	return 0;
}

/* Whether a peer is named by a host rather than an address. */
static int names_a_host(const ncfg_wg_peer_t *peer)
{
	ncfg_wire_ip_t address;
	uint16_t       port;

	return peer->endpoint && !ncfg_wg_endpoint_parse(peer->endpoint, &address, &port, NULL,
	    0);
}

static int device_names_a_host(const ncfg_device_t *device)
{
	size_t at;

	for (at = 0; at < device->kind.wireguard.peer_count; at++) {
		if (names_a_host(&device->kind.wireguard.peers[at])) {
			return 1;
		}
	}
	return 0;
}

size_t ncfg_wg_endpoints_refresh(ncfg_wg_endpoints_t *endpoints, const ncfg_document_t *desired)
{
	ncfg_netlink_t     socket;
	ncfg_genl_family_t family;
	char               why[NCFG_ERROR_MAX];
	int                open = 0;
	int64_t            now_ms = monotonic_milliseconds();
	size_t             moved = 0;
	size_t             at;

	if (!endpoints || !desired) {
		return 0;
	}
	for (at = 0; at < desired->device_count; at++) {
		const ncfg_device_t *device = &desired->devices[at];
		device_t             one;
		size_t               peer;

		if (!device->managed || device->kind.kind != (int)NCFG_KIND_WIREGUARD
		    || ncfg_kernel_held_down(desired, device->name) || !device_names_a_host(device)) {
			continue;
		}
		if (!open) {
			if (!ncfg_genl_family_open(NCFG_WG_FAMILY, &socket, &family, why,
			    sizeof(why))) {
				/* No WireGuard in this kernel, so no device to move a
				 * peer of; the planner says so where it matters. Every
				 * record is kept, and every pending lookup with it. */
				return 0;
			}
			open = 1;
		}
		memset(&one, 0, sizeof(one));
		one.socket = &socket;
		one.family = &family;
		one.device = device;
		for (peer = 0; peer < device->kind.wireguard.peer_count; peer++) {
			if (names_a_host(&device->kind.wireguard.peers[peer])) {
				moved += refresh_peer(endpoints, &one,
				    &device->kind.wireguard.peers[peer], now_ms);
			}
		}
		if (one.read > 0) {
			ncfg_wg_state_free(&one.state);
		}
	}
	if (open) {
		ncfg_genl_family_free(&family);
		ncfg_netlink_close(&socket);
	}
	forget_unseen(endpoints);
	forget_unused_names(endpoints, now_ms);
	return moved;
}
