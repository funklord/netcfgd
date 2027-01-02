/*
 * node.c -- the store, the claim and the identity, in the order fuzznetd takes
 * them (its `node/daemon.c`): the claim before anything is booted, because a
 * follower writes nothing, then the store, then the identity asked of the
 * store part by part -- and then, unlike fuzznetd, the claim given back,
 * for the reason `ncfg/node.h` gives.
 *
 * Everything fuzznet is behind this file. The rest of the daemon sees
 * `ncfg/node.h`, which names no fuzznet type, so the include paths and the
 * feature flags fuzznet's headers need are this directory's alone.
 */
#include "ncfg/together.h"
#include "ncfg/node.h"

#include "ncfg/base.h"
#include "ncfg/document.h"
#include "ncfg/secrets.h"

#include "chain/service.h"
#include "chain/sign_monocypher.h"
#include "claim/claim_file.h"
#include "cli/cli.h"
#include "node/daemon.h"
#include "node/hostup_user.h"
#include "local/rpc.h"
#include "local/vocabulary.h"
#include "node/identity.h"
#include "node/types.h"
#include "wire/cmd.h"
#include "persist/persist_file.h"
#include "qr/qr.h"
#include "session/agree_monocypher.h"
#include "session/hash_monocypher.h"
#include "session/random_system.h"
#include "state/scope.h"
#include "trust/trust.h"

#include "ncfg/scope.h"

#include "ncfg_fuzznet.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>

_Static_assert(NCFG_FUZZNET_SERVICE == FZN_SERVICE_NODE, "netcfgd's service is fuzznet's number");
_Static_assert(NCFG_FUZZNET_PRODUCT == FZN_PRODUCT_HOST, "netcfgd's product is the host's, fuzznet's number");
#include <unistd.h>

/*
 * **netcfgd's scope copy held to fuzznet's, in the daemon's own build** (0308,
 * doc/journal.md 10.669). The language's table keeps `ncfg_scope_t` so that the
 * compiler -- and everything that includes `ncfg/scope.h` -- needs no fuzznet
 * header; this module is the one place both are visible in the program that
 * ships, so it is where the build refuses a drift. `bridge/record_encode.c`
 * holds the same assertion for the bridge.
 */
_Static_assert((int)NCFG_SCOPE_HOST_PRIVATE == (int)FZN_SCOPE_HOST_PRIVATE &&
        (int)NCFG_SCOPE_HOST == (int)FZN_SCOPE_HOST &&
        (int)NCFG_SCOPE_GROUP == (int)FZN_SCOPE_GROUP &&
        (int)NCFG_SCOPE_ESTATE == (int)FZN_SCOPE_ESTATE,
    "netcfgd's scope copy has drifted from fuzznet's state/scope.h");

/* netcfgd's remote SUBCMDs as fuzznet lists them under FZN_CMD_EXTENSION
 * (its sec 1085), checked where both are visible, as the scope table's are. */
_Static_assert(NCFG_NODE_TYPE_REQUEST == FZN_TYPES_NETCFGD_REQUEST &&
        NCFG_NODE_TYPE_ANSWER == FZN_TYPES_NETCFGD_ANSWER,
    "netcfgd's remote SUBCMDs differ from those fuzznet's node/types.h lists");

/* Everything the identity points into, in one allocation that outlives it:
 * `identity.agree_secret` is a pointer to `agree_secret`, and the signer the
 * seat arms is `signer`. */
struct ncfg_node {
	char                   dir[NCFG_NODE_DIR_MAX];
	/* `<run>/node` once published, so closing takes it away: a file naming a
	 * face that has gone would be a claim nothing holds. */
	char                   published[NCFG_NODE_DIR_MAX + 16u];
	ncfg_node_found_t      found;
	int                    created;
	fzn_persist_file_t     store_file;
	const fzn_persist_ops_t *store;
	fzn_hash_ops_t         hash;
	fzn_random_ops_t       rng;
	fzn_sign_monocypher_t  signer;
	fzn_sign_ops_t         sign;
	fzn_sign_seat_t        seat;
	fzn_agree_ops_t        agree;
	fzn_agree_secret_t     agree_secret;
	fzn_trust_t            trust;
	fzn_node_identity_t    identity;
};

/* fuzznet's default for this user, with the password database standing in
 * for an unset `$HOME`, which is how a service is usually started. */
static int default_dir(char out[NCFG_NODE_DIR_MAX], char *err, size_t err_size)
{
	struct passwd *account;
	int            wrote;

	if (fzn_cli_default_dir(out, NCFG_NODE_DIR_MAX) == FZN_CLI_OK) {
		return 1;
	}
	account = getpwuid(geteuid());
	if (!account || !account->pw_dir || account->pw_dir[0] != '/') {
		ncfg_error_set(err, err_size,
		    "no fuzznet store: $XDG_DATA_HOME and $HOME are unset, and this account has "
		    "no home directory to keep one in; name one with --fuzznet-dir");
		return 0;
	}
	wrote = snprintf(out, NCFG_NODE_DIR_MAX, "%s/.local/share/%s", account->pw_dir,
	    FZN_CLI_DEFAULT_DIR_NAME);
	if (wrote < 0 || (size_t)wrote >= NCFG_NODE_DIR_MAX) {
		ncfg_error_set(err, err_size, "the default fuzznet store's path is too long");
		return 0;
	}
	return 1;
}

int ncfg_node_where(const char *named, int default_run_dir, char out[NCFG_NODE_DIR_MAX],
    int *made, char *err, size_t err_size)
{
	out[0] = '\0';
	*made = 0;
	if (named) {
		if (!named[0]) {
			return 0;
		}
		if (strlen(named) >= NCFG_NODE_DIR_MAX) {
			ncfg_error_set(err, err_size, "the fuzznet store's path is too long");
			return 0;
		}
		(void)snprintf(out, NCFG_NODE_DIR_MAX, "%s", named);
		return 1;
	}
	if (!default_run_dir) {
		return 0;
	}
	if (!default_dir(out, err, err_size)) {
		return 0;
	}
	*made = 1;
	return 1;
}

/* `mkdir -p`, each new directory 0700: a store holds a signing seed. */
static int make_dirs(const char *dir, char *err, size_t err_size)
{
	char   path[NCFG_NODE_DIR_MAX];
	size_t at;

	(void)snprintf(path, sizeof(path), "%s", dir);
	for (at = 1u; path[at] != '\0'; at++) {
		if (path[at] != '/') {
			continue;
		}
		path[at] = '\0';
		if (mkdir(path, 0700) != 0 && errno != EEXIST) {
			ncfg_error_set(err, err_size, "cannot make %s: %s", path, strerror(errno));
			return 0;
		}
		path[at] = '/';
	}
	if (mkdir(path, 0700) != 0 && errno != EEXIST) {
		ncfg_error_set(err, err_size, "cannot make %s: %s", path, strerror(errno));
		return 0;
	}
	return 1;
}

static uint64_t wall_clock(void)
{
	time_t now = time(NULL);

	return now < 0 ? 0u : (uint64_t)now;
}

static void wipe(ncfg_node_t *node)
{
	fzn_agree_secret_wipe(&node->agree_secret);
	explicit_bzero(node, sizeof(*node));
	free(node);
}

ncfg_node_t *ncfg_node_open(const char *dir, int make_dir, char *err, size_t err_size)
{
	fzn_claim_file_t          claim_file;
	fzn_claim_ops_t           claim_ops;
	fzn_claim_t               claim;
	ncfg_node_t              *node;
	fzn_node_identity_env_t   env;
	fzn_node_identity_found_t found;
	fzn_node_identity_err_t   booted;
	fzn_claim_err_t           claimed;
	char                      claim_path[NCFG_NODE_DIR_MAX + 8u];
	struct stat               seen;

	if (!dir || !dir[0] || strlen(dir) >= NCFG_NODE_DIR_MAX) {
		ncfg_error_set(err, err_size, "a fuzznet store was opened with no usable path");
		return NULL;
	}
	if (stat(dir, &seen) != 0) {
		if (errno != ENOENT || !make_dir) {
			ncfg_error_set(err, err_size,
			    "the fuzznet store %s is not there, and a store that is named is never "
			    "made: a mistyped path would otherwise become a second node", dir);
			return NULL;
		}
		if (!make_dirs(dir, err, err_size)) {
			return NULL;
		}
	} else if (!S_ISDIR(seen.st_mode)) {
		ncfg_error_set(err, err_size, "the fuzznet store %s is not a directory", dir);
		return NULL;
	}

	node = calloc(1u, sizeof(*node));
	if (!node) {
		ncfg_error_set(err, err_size, "out of memory opening the fuzznet store");
		return NULL;
	}
	(void)snprintf(node->dir, sizeof(node->dir), "%s", dir);
	claim_file.fd = -1;

	/* THE CLAIM FIRST, fuzznet sec 666: the face writes, and only the face --
	 * held for this function and no longer. */
	(void)snprintf(claim_path, sizeof(claim_path), "%s/claim", dir);
	if (fzn_claim_file_open(&claim_file, claim_path, &claim_ops) != FZN_CLAIM_OK ||
	    fzn_claim_init(&claim, &claim_ops) != FZN_CLAIM_OK) {
		ncfg_error_set(err, err_size, "the claim at %s would not open: %s", claim_path,
		    strerror(errno));
		(void)fzn_claim_file_close(&claim_file);
		wipe(node);
		return NULL;
	}
	claimed = fzn_claim_take(&claim);
	if (claimed == FZN_CLAIM_OK) {
		node->found = NCFG_NODE_ALONE;
	} else if (claimed == FZN_CLAIM_ERR_HELD) {
		node->found = NCFG_NODE_BESIDE_FACE;
	} else {
		ncfg_error_set(err, err_size, "the claim at %s cannot be decided: %s", claim_path,
		    fzn_claim_err_str(claimed));
		(void)fzn_claim_file_close(&claim_file);
		wipe(node);
		return NULL;
	}

	node->store = fzn_persist_file_init(&node->store_file, node->dir);
	if (!node->store) {
		ncfg_error_set(err, err_size, "the fuzznet store %s would not open", dir);
		(void)fzn_claim_file_close(&claim_file);
		wipe(node);
		return NULL;
	}
	fzn_hash_monocypher_init(&node->hash);
	fzn_random_system_init(&node->rng);
	fzn_sign_monocypher_init(&node->sign, &node->signer);
	fzn_sign_monocypher_seat_init(&node->seat, &node->signer);
	fzn_agree_monocypher_init(&node->agree);

	memset(&env, 0, sizeof(env));
	env.store = node->store;
	env.rng = &node->rng;
	env.seat = &node->seat;
	env.sign = &node->sign;
	env.hash = &node->hash;
	env.agree = &node->agree;
	env.log = NULL;
	/* Asked of the store part by part, because "could not read" is not
	 * "absent", and generating over the first destroys a node. */
	found.seed = fzn_persist_file_holds(&node->store_file, FZN_PERSIST_OWN_IDENTITY, NULL);
	found.prekey = fzn_persist_file_holds(&node->store_file, FZN_PERSIST_OWN_PREKEY, NULL);
	found.trust = fzn_persist_file_holds(&node->store_file, FZN_PERSIST_TRUST, NULL);

	if (node->found == NCFG_NODE_BESIDE_FACE) {
		/* A follower makes nothing: an identity is the face's to create. */
		if (found.seed != FZN_PERSIST_OK || found.prekey != FZN_PERSIST_OK ||
		    found.trust != FZN_PERSIST_OK) {
			ncfg_error_set(err, err_size,
			    "another process holds the fuzznet store %s and it holds no complete "
			    "identity yet; this daemon follows it and makes none", dir);
			(void)fzn_claim_file_close(&claim_file);
			wipe(node);
			return NULL;
		}
		booted = fzn_node_identity_load(&env, wall_clock(), &node->agree_secret,
		    &node->trust, &node->identity);
	} else {
		booted = fzn_node_identity_boot(&env, &found, wall_clock(), &node->agree_secret,
		    &node->trust, &node->identity, &node->created);
	}
	/* Given back now, booted or not: a fuzznetd following it takes it within
	 * a second and becomes the face. */
	(void)fzn_claim_file_close(&claim_file);
	if (booted != FZN_NODE_IDENTITY_OK) {
		if (booted == FZN_NODE_IDENTITY_PARTIAL) {
			ncfg_error_set(err, err_size,
			    "the fuzznet store %s holds part of an identity (seed %s, prekey %s, "
			    "anchor %s), which is refused rather than repaired", dir,
			    found.seed == FZN_PERSIST_OK ? "present" : "absent",
			    found.prekey == FZN_PERSIST_OK ? "present" : "absent",
			    found.trust == FZN_PERSIST_OK ? "present" : "absent");
		} else {
			ncfg_error_set(err, err_size, "no identity from the fuzznet store %s: %s", dir,
			    fzn_node_identity_err_str(booted));
		}
		wipe(node);
		return NULL;
	}
	return node;
}

const uint8_t *ncfg_node_key(const ncfg_node_t *node)
{
	return node->identity.pubkey;
}

ncfg_node_found_t ncfg_node_found(const ncfg_node_t *node)
{
	return node->found;
}

int ncfg_node_served_elsewhere(const ncfg_node_t *node)
{
	fzn_claim_file_t claim_file;
	fzn_claim_ops_t  claim_ops;
	fzn_claim_t      claim;
	char             claim_path[NCFG_NODE_DIR_MAX + 8];
	int              held;

	claim_file.fd = -1;
	(void)snprintf(claim_path, sizeof(claim_path), "%s/claim", node->dir);
	/* Taken, where it is free, until the close just below, as the open does. */
	held = fzn_claim_file_open(&claim_file, claim_path, &claim_ops) == FZN_CLAIM_OK &&
	    fzn_claim_init(&claim, &claim_ops) == FZN_CLAIM_OK &&
	    fzn_claim_take(&claim) == FZN_CLAIM_ERR_HELD;
	(void)fzn_claim_file_close(&claim_file);
	return held;
}

const char *ncfg_node_dir(const ncfg_node_t *node)
{
	return node->dir;
}

int ncfg_node_created(const ncfg_node_t *node)
{
	return node->created;
}

void ncfg_node_key_hex(const uint8_t key[NCFG_NODE_KEY_LEN], char out[NCFG_NODE_KEY_HEX])
{
	static const char hex[] = "0123456789abcdef";
	size_t            at;

	for (at = 0u; at < NCFG_NODE_KEY_LEN; at++) {
		out[at * 2u] = hex[key[at] >> 4];
		out[at * 2u + 1u] = hex[key[at] & 0x0fu];
	}
	out[NCFG_NODE_KEY_LEN * 2u] = '\0';
}

int ncfg_node_publish(ncfg_node_t *node, const char *run_dir, char *err, size_t err_size)
{
	char  path[NCFG_NODE_DIR_MAX + 16u];
	char  next[NCFG_NODE_DIR_MAX + 24u];
	char  key[NCFG_NODE_KEY_HEX];
	FILE *file;
	int   ok;

	(void)snprintf(path, sizeof(path), "%s/node", run_dir);
	(void)snprintf(next, sizeof(next), "%s.new", path);
	file = fopen(next, "w");
	if (!file) {
		ncfg_error_set(err, err_size, "cannot write %s: %s", next, strerror(errno));
		return 0;
	}
	ncfg_node_key_hex(ncfg_node_key(node), key);
	ok = fprintf(file, "key=%s\nstore=%s\n", key, node->dir) > 0;
	ok = fclose(file) == 0 && ok;
	if (!ok || rename(next, path) != 0) {
		ncfg_error_set(err, err_size, "cannot write %s: %s", path, strerror(errno));
		(void)unlink(next);
		return 0;
	}
	(void)snprintf(node->published, sizeof(node->published), "%s", path);
	return 1;
}

void ncfg_node_close(ncfg_node_t *node)
{
	if (!node) {
		return;
	}
	if (node->published[0]) {
		(void)unlink(node->published);
	}
	wipe(node);
}

/* ------------------------------------------------------------------------ *
 * Serving the store, inside fuzznet's loop (doc/journal.md 10.676)
 * ------------------------------------------------------------------------ */

/*
 * The loop being served. **One serve per process**, as `fzn_daemon_main` is:
 * it keeps its state in statics, so a second would be a second node in one
 * address space. `stopped` says the end was asked for, rather than fuzznet's
 * loop ending by itself.
 */
static const ncfg_node_loop_t *serving;
static int                     stopped;
/* The store served, this process's own socket in it as given, and whether another held the
 * store when it was opened, for where no socket was. */
static char                    served_dir[NCFG_NODE_DIR_MAX];
static char                    served_socket[NCFG_NODE_DIR_MAX + 32u];
static int                     served_beside;

static size_t serve_fds(void *ctx, int *out, size_t cap)
{
	(void)ctx;
	return serving->fds(serving->context, out, cap);
}

static void serve_ready(void *ctx, int fd)
{
	(void)ctx;
	serving->ready(serving->context, fd);
}

/* fuzznet's caller as netcfgd's, which is what the tiers judge. */
static void peer_of(const fzn_peer_t *from, ncfg_peer_t *peer)
{
	memset(peer, 0, sizeof(*peer));
	peer->pid = (pid_t)from->pid;
	peer->uid = (uid_t)from->uid;
	peer->gid = (gid_t)from->primary_gid;
	peer->groups_known = from->groups_known;
	if (from->groups_known) {
		size_t at;

		peer->group_total = from->group_count;
		for (at = 0; at < from->group_count && at < NCFG_PEER_GROUPS_MAX; at++) {
			peer->groups[at] = (gid_t)from->groups[at];
		}
		peer->group_count = at;
	}
}

/* A request fuzznet declined, with its caller, as netcfgd's own types: the
 * peer as `ncfg_peer_t`, which is what the tiers judge, and the line as text.
 * A remote origin is not answered here: 0128 decides what a remote caller may
 * do, and that is not this hook. */
static size_t serve_local_from(void *ctx, fzn_origin_t origin, const fzn_peer_t *from,
    const fzn_request_t *request, char *reply, size_t cap)
{
	ncfg_peer_t peer;
	char        line[1024];
	size_t      length;

	(void)ctx;
	if (!serving->local || !from || !request || origin == FZN_ORIGIN_REMOTE) {
		return 0u;
	}
	peer_of(from, &peer);
	length = request->verb_len + (request->arg_len ? 1u + request->arg_len : 0u);
	if (length >= sizeof(line)) {
		return 0u;
	}
	memcpy(line, request->verb, request->verb_len);
	if (request->arg_len) {
		line[request->verb_len] = ' ';
		memcpy(line + request->verb_len + 1u, request->arg, request->arg_len);
	}
	line[length] = '\0';
	return serving->local(serving->context, &peer, line, reply, cap);
}

/* A remote request of netcfgd's, its CMD and SUBCMD taken off and the
 * answer's put on: FZN_CMD_EXTENSION, `NCFG_NODE_TYPE_ANSWER`. Any other type is not
 * this daemon's, and fuzznet answers it `unsupported`. */
static size_t serve_remote(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], int contact,
    const uint8_t *request, size_t request_len, uint8_t *reply, size_t cap)
{
	size_t n;

	(void)ctx;
	if (!serving->remote || !request || request_len < 2u || cap < 3u ||
	    request[0] != FZN_CMD_EXTENSION || request[1] != NCFG_NODE_TYPE_REQUEST) {
		return 0u;
	}
	n = serving->remote(serving->context, sender, contact, (const char *)request + 2,
	    request_len - 2u, (char *)reply + 2, cap - 2u);
	if (n == 0u) {
		return 0u;
	}
	reply[0] = FZN_CMD_EXTENSION;
	reply[1] = NCFG_NODE_TYPE_ANSWER;
	return n + 2u;
}

/*
 * How long an answer may be and still reach its caller whole (fuzznet secs 863,
 * 2082), `*cap` cut to it. Where the caller reads bytes -- a binary caller on
 * this machine, or another host that asked wide -- fuzznet says how many, a page
 * is that long, and a 7 KB status is one call where it was eight (project.md
 * 10.1137); 0 is returned, for no escaped bound. Else the answer is escaped onto
 * one reply line, a text caller's or a host's from before, and that bound is
 * returned: fuzznet's FZN_DAEMON_CALL_ESCAPED_MAX, which this computed as
 * FZN_REPLY_MAX - 5 until fuzznet named it.
 */
static size_t answer_room(const char *procedure, size_t *cap)
{
	const size_t room = fzn_daemon_call_room();

	if (room) {
		if (room < *cap) {
			*cap = room;
		}
		ncfg_log_emitf("node", NCFG_LOG_DEBUG, "`%s` is read whole: %zu bytes of room",
		    procedure, *cap);
		return 0u;
	}
	ncfg_log_emitf("node", NCFG_LOG_DEBUG, "`%s` is escaped onto a line: %u bytes once escaped",
	    procedure, (unsigned)FZN_DAEMON_CALL_ESCAPED_MAX);
	return FZN_DAEMON_CALL_ESCAPED_MAX;
}

/* A call of `status` (fuzznet's sec 853): the arguments as text, the caller
 * as netcfgd's. fuzznet calls it only for an estate member or for a local
 * caller this node's permits let call. */
static size_t serve_status(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from && !ncfg_node_visiting(NULL))) {
		return 0u;
	}
	if (!caller && from) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_STATUS, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_STATUS, caller,
	    caller || !from ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `eventlog` (10.731): the same shape, its own name. */
static size_t serve_eventlog(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from)) {
		return 0u;
	}
	if (!caller) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_EVENTLOG, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_EVENTLOG, caller,
	    caller ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `hosts` (0314): the same shape, its own name. */
static size_t serve_hosts(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from)) {
		return 0u;
	}
	if (!caller) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_HOSTS, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_HOSTS, caller,
	    caller ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `ask` (0312): the same shape, its own name. */
static size_t serve_ask(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from && !ncfg_node_visiting(NULL))) {
		return 0u;
	}
	if (!caller && from) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_ASK, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_ASK, caller,
	    caller || !from ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `askview` (10.1023): `ask` for reads alone. */
static size_t serve_ask_view(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from && !ncfg_node_visiting(NULL))) {
		return 0u;
	}
	if (!caller && from) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_ASK_VIEW, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_ASK_VIEW, caller,
	    caller || !from ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `askpart` (10.695): a piece of a long request. Its answer is a
 * short line, so no escaped bound beyond the plain one. */
static size_t serve_ask_part(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from && !ncfg_node_visiting(NULL))) {
		return 0u;
	}
	if (!caller && from) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_ASK_PART, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_ASK_PART, caller,
	    caller || !from ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `do` (10.708), the shape `ask`'s calls take. */
static size_t serve_do(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from)) {
		return 0u;
	}
	if (!caller) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_DO, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_DO, caller,
	    caller ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `alarms` (10.1026): the same shape, its own name. */
static size_t serve_alarms(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from)) {
		return 0u;
	}
	if (!caller) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_ALARMS, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_ALARMS, caller,
	    caller ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `grant` (10.1025): the same shape, its own name. */
static size_t serve_grant(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from)) {
		return 0u;
	}
	if (!caller) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_GRANT, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_GRANT, caller,
	    caller ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

/* A call of `hostup` (10.1022): the same shape, its own name. */
static size_t serve_hostup(void *ctx, const uint8_t *caller, const fzn_peer_t *from,
    const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	ncfg_peer_t peer;
	size_t      escaped;

	(void)ctx;
	if (!serving || !serving->call || (!caller && !from)) {
		return 0u;
	}
	if (!caller) {
		peer_of(from, &peer);
	}
	escaped = answer_room(NCFG_NODE_PROCEDURE_HOSTUP, &cap);
	return serving->call(serving->context, NCFG_NODE_PROCEDURE_HOSTUP, caller,
	    caller ? NULL : &peer, (const char *)args, args_len, (char *)answer, cap,
	    escaped);
}

static const fzn_daemon_procedure_t procedures[] = {
	{ NCFG_NODE_PROCEDURE_STATUS, serve_status, NULL },
	{ NCFG_NODE_PROCEDURE_ASK, serve_ask, NULL },
	{ NCFG_NODE_PROCEDURE_ASK_VIEW, serve_ask_view, NULL },
	{ NCFG_NODE_PROCEDURE_ASK_PART, serve_ask_part, NULL },
	{ NCFG_NODE_PROCEDURE_DO, serve_do, NULL },
	{ NCFG_NODE_PROCEDURE_EVENTLOG, serve_eventlog, NULL },
	{ NCFG_NODE_PROCEDURE_HOSTS, serve_hosts, NULL },
	{ NCFG_NODE_PROCEDURE_HOSTUP, serve_hostup, NULL },
	{ NCFG_NODE_PROCEDURE_GRANT, serve_grant, NULL },
	{ NCFG_NODE_PROCEDURE_ALARMS, serve_alarms, NULL },
};

static void serve_tick(void *ctx, uint64_t now)
{
	(void)ctx;
	(void)now;
	/* fuzznet's stop (its sec 835): after this pass, its socket closed and
	 * removed, `face` removed, the claim released, and `fzn_daemon_main`
	 * returns -- so the daemon's own shutdown runs after it, as after its
	 * own loop. */
	if (!stopped && serving->tick(serving->context)) {
		stopped = 1;
		fzn_daemon_stop();
	}
}

size_t ncfg_node_publish_event(const char *subject)
{
	return fzn_daemon_publish(subject, NULL);
}

void ncfg_node_refuse_huge_pages(char *const *argv)
{
	fzn_daemon_refuse_huge_pages(argv);
}

/* fuzznet's levels to netcfgd's, one step quieter: a call this program makes
 * is said in its own words where it matters, so the client's line about it is
 * the mechanism under that -- a refusal or a call unanswered at verbose, the
 * rest at debug. */
static void client_said(void *context, fzn_entry_level_t level, const char *subsystem,
    const char *text)
{
	(void)context;
	ncfg_log_emitf("fuzznet", level <= FZN_ENTRY_NOTE ? NCFG_LOG_VERBOSE : NCFG_LOG_DEBUG,
	    "[%s] %s", subsystem ? subsystem : "rpc", text ? text : "");
}

void ncfg_node_client_log(void)
{
	fzn_rpc_log_to(client_said, NULL);
}

int ncfg_node_qr(const char *text, uint8_t *out, size_t cap, size_t *size)
{
	return fzn_qr_encode(text, strlen(text), FZN_QR_LEVEL_L, out, cap, size) == FZN_QR_OK;
}

/* The address this machine reaches the world from: connecting a datagram socket
 * sends nothing, and the kernel's route lookup picks the source. */
int ncfg_node_outward_address(char *out, size_t size)
{
	struct sockaddr_in to;
	struct sockaddr_in from;
	socklen_t          length = sizeof(from);
	int                fd = socket(AF_INET, SOCK_DGRAM, 0);
	int                ok;

	if (fd < 0) {
		return 0;
	}
	memset(&to, 0, sizeof(to));
	to.sin_family = AF_INET;
	to.sin_port = htons(9);
	to.sin_addr.s_addr = htonl(0xc0000201u); /* 192.0.2.1, documentation's */
	ok = connect(fd, (struct sockaddr *)&to, sizeof(to)) == 0 &&
	    getsockname(fd, (struct sockaddr *)&from, &length) == 0 &&
	    inet_ntop(AF_INET, &from.sin_addr, out, (socklen_t)size) != NULL;
	close(fd);
	return ok;
}

const char *ncfg_node_claimed_user(void)
{
	return fzn_daemon_call_claimed_user();
}

/* fuzznet's visitor (its sec 1835); a test stands one in through
 * `ncfg_node_visitor_source`. */
static const char *visitor_from_fuzznet(void)
{
	return fzn_daemon_visitor();
}

const char *(*ncfg_node_visitor_source)(void) = visitor_from_fuzznet;

const char *ncfg_node_visitor(void)
{
	return ncfg_node_visitor_source ? ncfg_node_visitor_source() : NULL;
}

/* What fuzznet says of a visitor in a welcomed procedure (its sec 1840), as
 * netcfgd's tiers: everything, changes, a look, or nothing. */
static int visiting_from_fuzznet(ncfg_node_visit_t *visit)
{
	const fzn_daemon_visiting_t *visiting = fzn_daemon_visiting();

	if (!visiting || !visiting->principal) {
		return 0;
	}
	visit->principal = visiting->principal;
	if (visiting->member) {
		visit->member = 1;
		visit->granted = visiting->level >= 3   ? NCFG_VISITORS_ADMIN
		                 : visiting->level == 2 ? NCFG_VISITORS_LAPTOP
		                 : visiting->level == 1 ? NCFG_VISITORS_VIEW
		                                        : NCFG_VISITORS_NONE;
		return 1;
	}
	visit->granted = visiting->admin        ? NCFG_VISITORS_ADMIN
	                 : visiting->may_change ? NCFG_VISITORS_LAPTOP
	                 : visiting->may_read   ? NCFG_VISITORS_VIEW
	                                        : NCFG_VISITORS_NONE;
	return 1;
}

int (*ncfg_node_visiting_source)(ncfg_node_visit_t *visit) = visiting_from_fuzznet;

int ncfg_node_visiting(ncfg_node_visit_t *visit)
{
	static const char domain[] = "netcfgd visitor ";
	ncfg_node_visit_t ignored;
	uint8_t           seed[sizeof(domain) + 256u];
	size_t            said;

	if (!visit) {
		visit = &ignored;
	}
	memset(visit, 0, sizeof(*visit));
	if (!ncfg_node_visiting_source || !ncfg_node_visiting_source(visit) || !visit->principal) {
		return 0;
	}
	/* **Refused, not cut**: two principals cut to the same 256 bytes would
	 * stand under one key and share each other's kept answers. */
	said = strlen(visit->principal);
	if (said > 256u) {
		ncfg_log_emitf("visit", NCFG_LOG_WARNING, "a visitor's principal of %zu bytes is "
		    "past the 256 netcfgd keys one by; not answered", said);
		return 0;
	}
	memcpy(seed, domain, sizeof(domain) - 1u);
	memcpy(seed + sizeof(domain) - 1u, visit->principal, said);
	{
		fzn_hash_ops_t hash;

		fzn_hash_monocypher_init(&hash);
		/* Nonzero is success, fuzznet's way round (session/commitment.h). */
		if (!hash.hash(hash.ctx, visit->key, sizeof(visit->key), seed,
		        sizeof(domain) - 1u + said)) {
			ncfg_log_emitf("visit", NCFG_LOG_ERROR, "no key could be made for %.128s, "
			    "visiting; not answered", visit->principal);
			return 0;
		}
	}
	return 1;
}

/* `status` is here because it is the first thing a visitor asks (fuzznet's
 * live test, 2026-12-15), judged at view as the rest are. `do` is not: it is
 * the estate's propagation (fuzznet sec 872), and a visitor is none of the
 * estate. Nor `eventlog`, `hosts`, `hostup`, `grant` or `alarms`, which judge
 * an estate key or a local user. */
const char *const ncfg_node_welcomed[] = { NCFG_NODE_PROCEDURE_STATUS, NCFG_NODE_PROCEDURE_ASK,
	NCFG_NODE_PROCEDURE_ASK_VIEW, NCFG_NODE_PROCEDURE_ASK_PART, NULL };

size_t ncfg_node_local(const char *line, char *reply, size_t cap)
{
	return fzn_daemon_local(line, reply, cap);
}

/* The kinds are fuzznet's, by number. */
_Static_assert((int)NCFG_NODE_HOSTUP_READ == (int)FZN_HOSTUP_USER_READ, "hostup's read kind");
_Static_assert((int)NCFG_NODE_HOSTUP_HOLD == (int)FZN_HOSTUP_USER_HOLD, "hostup's hold kind");
_Static_assert((int)NCFG_NODE_HOSTUP_OFF == (int)FZN_HOSTUP_USER_OFF, "hostup's off kind");

typedef struct {
	ncfg_node_hostup_may_t may;
	void                  *context;
	size_t (*ask)(const char *line, char *said, size_t said_cap);
} hostup_bridge_t;

static const char *hostup_may(void *context, fzn_hostup_user_kind_t kind, int other_machine)
{
	const hostup_bridge_t *bridge = context;

	return bridge->may(bridge->context, (ncfg_node_hostup_kind_t)kind, other_machine);
}

static size_t hostup_ask(void *context, const char *line, char *said, size_t cap)
{
	const hostup_bridge_t *bridge = context;

	return bridge->ask(line, said, cap);
}

size_t ncfg_node_hostup_user(const char *line, size_t length, uid_t uid, ncfg_node_hostup_may_t may,
    void *may_context, size_t (*ask)(const char *line, char *said, size_t said_cap), char *reply, size_t cap)
{
	hostup_bridge_t bridge;

	bridge.may = may;
	bridge.context = may_context;
	bridge.ask = ask;
	return fzn_hostup_user(line, length, uid, hostup_may, &bridge, hostup_ask, &bridge, reply, cap);
}

int ncfg_node_setting_derived(const char *key, const char *value, const char **why)
{
	return fzn_daemon_setting_derived(key, value, why);
}

/* The `estate` secret provider's reader, while this process serves (10.709).
 * In a follower it asks the face, so it can hold the loop up to 5 s (fuzznet
 * sec 882); an apply is what asks, and that is already the loop's. */
static int estate_read(const char *key, char *value, size_t cap, size_t *length)
{
	return fzn_daemon_setting_here((const uint8_t *)key, strlen(key), (uint8_t *)value, cap,
	    length);
}

int ncfg_node_setting(const char *key, char *value, size_t cap)
{
	size_t length = 0;

	if (cap == 0u || fzn_daemon_setting_here((const uint8_t *)key, strlen(key), (uint8_t *)value,
	        cap - 1u, &length) != 1 || length >= cap || memchr(value, '\0', length)) {
		return 0;
	}
	value[length] = '\0';
	return 1;
}

/* By the store's `face`, which names the socket of whoever is it: by the file and not the
 * spelling, as fuzznet tells its own (its sec 1741). What was found at the opening decides
 * only where that cannot be read, since both may have been started at once. */
int ncfg_node_follows(void)
{
	char        path[sizeof(served_dir) + 8u];
	char        face[1100];
	struct stat theirs;
	struct stat ours;
	FILE       *file;
	size_t      length;

	if (!serving) {
		return 0;
	}
	(void)snprintf(path, sizeof(path), "%s/face", served_dir);
	file = served_socket[0] ? fopen(path, "r") : NULL;
	if (!file) {
		return served_beside;
	}
	length = fread(face, 1u, sizeof(face) - 1u, file);
	(void)fclose(file);
	face[length] = '\0';
	face[strcspn(face, "\r\n")] = '\0';
	if (stat(face, &theirs) != 0 || stat(served_socket, &ours) != 0) {
		return served_beside;
	}
	return theirs.st_dev != ours.st_dev || theirs.st_ino != ours.st_ino;
}

ncfg_node_serve_t ncfg_node_serve(ncfg_node_t *node, const char *const *extra,
    size_t extra_count, char *const *restart_argv, const ncfg_node_loop_t *loop, char *err,
    size_t err_size)
{
	static fzn_daemon_ext_t ext;
	static char             dir_arg[NCFG_NODE_DIR_MAX + 16u];
	static char            *argv[3u + 32u + 1u];
	int                     argc = 0;
	int                     code;
	size_t                  at;

	if (serving || extra_count > 32u) {
		ncfg_error_set(err, err_size, serving ? "this process is already serving a node"
		    : "more than 32 fuzznet options");
		return NCFG_NODE_SERVE_ENDED;
	}
	/* Face or follower, whichever the claim makes this process: since
	 * fuzznet's 7d85b54 (its sec 838) a follower runs the extension too, so a
	 * daemon started beside a running fuzznetd still watches the network,
	 * and becomes the face, by restarting itself, when that one goes. */
	(void)snprintf(dir_arg, sizeof(dir_arg), "--fuzznet-dir=%s", node->dir);
	argv[argc++] = (char *)"netcfgd";
	argv[argc++] = dir_arg;
	(void)snprintf(served_dir, sizeof(served_dir), "%s", node->dir);
	served_beside = node->found == NCFG_NODE_BESIDE_FACE;
	served_socket[0] = '\0';
	for (at = 0; at < extra_count; at++) {
		static const char socket_is[] = "--socket=";

		if (strncmp(extra[at], socket_is, sizeof(socket_is) - 1u) == 0) {
			(void)snprintf(served_socket, sizeof(served_socket), "%s",
			    extra[at] + sizeof(socket_is) - 1u);
		}
		argv[argc++] = (char *)extra[at];
	}
	argv[argc] = NULL;

	memset(&ext, 0, sizeof(ext));
	ext.fds = serve_fds;
	ext.ready = serve_ready;
	ext.tick = serve_tick;
	ext.local_from = serve_local_from;
	ext.remote = serve_remote;
	ext.procedures = procedures;
	ext.n_procedures = sizeof(procedures) / sizeof(procedures[0]);
	/* A join's restart, or a follower's on taking the claim, executes the
	 * daemon's own command line rather than the fuzznet options above. */
	ext.restart_argv = restart_argv;
	serving = loop;
	stopped = 0;
	if (loop->begin) {
		loop->begin(loop->context);
	}
	ncfg_secret_estate_install(estate_read);
	ncfg_together_wake = fzn_daemon_due;
	/* Whether anybody visits at all is the host's `visit/` settings, off as
	 * fuzznet comes, and how far netcfgd lets one go is `remote { visitors }`,
	 * none unwritten (10.1047): naming the procedures lets neither happen. */
	fzn_daemon_welcome_visitors(ncfg_node_welcomed, 0);
	code = fzn_daemon_main(argc, argv, &ext);
	ncfg_secret_estate_install(NULL);
	serving = NULL;
	if (loop->end) {
		loop->end(loop->context);
	}
	if (stopped) {
		return NCFG_NODE_SERVE_STOPPED;
	}
	ncfg_error_set(err, err_size, "fuzznet's loop ended with status %d", code);
	return NCFG_NODE_SERVE_ENDED;
}
