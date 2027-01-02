/*
 * node.h -- netcfgd as a fuzznet node: its identity, from a fuzznet store.
 *
 * WHY THE DAEMON IS A NODE AT ALL
 *   0308: fuzznet is linked into netcfgd, and all peer networking and IPC is
 *   fuzznet's. A node is an identity -- an Ed25519 key, the agree secret
 *   behind its sessions, and the anchor it trusts -- kept in a store, and
 *   everything later (records, remote access, the local socket of 0309)
 *   speaks as it. This module is the first of those: the store opened, the
 *   claim taken, the identity loaded or made.
 *
 * ONE STORE, ONE IDENTITY, ONE WRITER (fuzznet sec 827)
 *   The holder wants fuzznetd and netcfgd able to run at once on one machine,
 *   "delegating and lock-writing the same files". fuzznet's answer is the
 *   claim it already has: the first process to take a store's `claim` is its
 *   FACE and alone writes; any other is a FOLLOWER, which reads the store and
 *   forwards writes to the face over the socket the face names in `face`. So
 *   two processes sharing files are one node.
 *
 * NETCFGD HOLDS THE CLAIM ONLY WHILE IT BOOTS
 *   A face serves the store -- its socket, the rounds that carry records to
 *   the estate -- and that loop is fuzznetd's; netcfgd does not run it yet.
 *   Holding the claim for good would make a fuzznetd started afterwards a
 *   follower forwarding every client to a face that never answers, which is
 *   fuzznetd broken by netcfgd starting first. So the claim is taken to load
 *   or make the identity, which only a face may make, and released at once:
 *   a fuzznetd following retries it every second and becomes the face. When
 *   netcfgd runs the node loop itself it will keep the claim it takes.
 *
 * WHERE THE STORE IS
 *   fuzznet's own default for the user running it (`fzn_cli_default_dir`,
 *   `$XDG_DATA_HOME/fuzznet` or `~/.local/share/fuzznet`), so a fuzznetd and
 *   a netcfgd started as root on a router meet in one store without either
 *   being told. A service is often started with neither variable set; the
 *   account's home from the password database stands in for `$HOME` then,
 *   which is where a fuzznetd run from that account's shell looks.
 *   `ncfg_node_where` decides it; doc/journal.md 10.669 has the reasons.
 *
 * WHAT A FAILURE COSTS
 *   Nothing on the network. A node that cannot open is logged and the daemon
 *   runs without one: networking may never wait on the peer layer.
 */
#ifndef NCFG_NODE_H
#define NCFG_NODE_H

#include "ncfg/daemon.h"

#include <stddef.h>
#include <sys/types.h>
#include <stdint.h>

/* An Ed25519 public key. */
#define NCFG_NODE_KEY_LEN 32u
/* A store's path, and the key as hex with its terminator. */
#define NCFG_NODE_DIR_MAX 1024u
#define NCFG_NODE_KEY_HEX (NCFG_NODE_KEY_LEN * 2u + 1u)

/* Where a daemon's store is named from: `--fuzznet-dir`, then this. */
#define NCFG_FUZZNET_DIR_ENV "NCFG_FUZZNET_DIR"

/* What netcfgd found when it opened the store -- a moment, not a standing
 * role, since the claim is not kept. */
typedef enum {
	/* No process held the claim: netcfgd took it, booted, released it. */
	NCFG_NODE_ALONE,
	/* Another process is the face; the identity was loaded from its store. */
	NCFG_NODE_BESIDE_FACE
} ncfg_node_found_t;

typedef struct ncfg_node ncfg_node_t;

/*
 * Which store a daemon keeps, into `out`: 1 with a path, 0 for none.
 *
 * `named` is `--fuzznet-dir` or the environment's, and is used as given; an
 * empty one asks for no node at all. With none named, fuzznet's default --
 * but **only for a daemon on the default run directory**, the one that is
 * the machine's network manager. A daemon on another run directory is a test
 * or a second instance, and the default would hand it the operator's own
 * identity, or the claim on a running fuzznetd's store; it gets no node
 * unless one is named. `*made` says whether the path is the default, which
 * is the one this module may create.
 */
int ncfg_node_where(const char *named, int default_run_dir, char out[NCFG_NODE_DIR_MAX],
    int *made, char *err, size_t err_size);

/*
 * Open the store at `dir` and load its identity -- or, with the claim free and
 * the store holding none, take the claim, make one, and release it. `make_dir`
 * creates `dir` (0700, and its parents) when it is absent; a named directory
 * is never made, so a mistyped one is refused rather than becoming a second
 * node. The claim is not held when this returns.
 *
 * NULL with a sentence in `err`. A store holding some parts of an identity and
 * not others is refused by name and left alone, which is fuzznet's rule: the
 * repair is the operator's, made with the files in front of them.
 */
ncfg_node_t *ncfg_node_open(const char *dir, int make_dir, char *err, size_t err_size);

const uint8_t     *ncfg_node_key(const ncfg_node_t *node);
ncfg_node_found_t  ncfg_node_found(const ncfg_node_t *node);
/* Whether another process is the store's face now, which it may have become since
 * the open: 1 or 0, and 0 where the claim cannot be looked at. */
int                ncfg_node_served_elsewhere(const ncfg_node_t *node);
const char        *ncfg_node_dir(const ncfg_node_t *node);
/* Whether this open made the identity, which is the event an operator most
 * needs to be able to find afterwards. */
int              ncfg_node_created(const ncfg_node_t *node);

/* The key as lowercase hex, into `out`. */
void ncfg_node_key_hex(const uint8_t key[NCFG_NODE_KEY_LEN], char out[NCFG_NODE_KEY_HEX]);

/* What `<run>/node` holds: `key` and `store`, one `name=value` a line, for
 * `ncfg status` and for anybody with `cat`. No role: which process serves the
 * store can change after netcfgd opens it. Closing the node removes it. */
int ncfg_node_publish(ncfg_node_t *node, const char *run_dir, char *err, size_t err_size);

void ncfg_node_close(ncfg_node_t *node);

/*
 * SERVING THE STORE: netcfgd as its face, inside fuzznet's loop (project.md
 * 10.676, the holder's "in-loop"). One loop owns the process's descriptors
 * (fuzznet sec 831), so the daemon's own is not run: `loop` is asked for its
 * descriptors each pass of the node's, told which are readable, and ticked
 * after the pass. `tick` answers nonzero once the daemon is stopping;
 * fuzznet's loop then ends after that pass, and `ncfg_node_serve` returns.
 */
typedef struct {
	void   *context;
	/* Called once this process is to be the face, just before fuzznet's loop
	 * starts, and `end` once that loop has ended by itself. Either may be NULL. */
	void   (*begin)(void *context);
	void   (*end)(void *context);
	size_t (*fds)(void *context, int *out, size_t cap);
	void   (*ready)(void *context, int fd);
	int    (*tick)(void *context);
	/*
	 * A local request fuzznet's own handlers declined (0309): `line` the
	 * request as sent, verb and argument; `peer` the caller as the socket
	 * read it (fuzznet's `local_from`, its sec 849), whom netcfgd's tiers
	 * judge. The reply's length, ending in a newline, at most `cap`; 0 for one
	 * this daemon does not answer either. NULL answers none.
	 */
	size_t (*local)(void *context, const ncfg_peer_t *peer, const char *line, char *reply,
	    size_t cap);
	/*
	 * A request of netcfgd's own remote type from a host of the estate
	 * (decision 0311): `key` the sender, `contact` nonzero where it is a
	 * contact rather than a member, `body` the request after its two type
	 * bytes. The answer's length, at most `cap`, written after the answer's
	 * own type bytes, which the node module adds; 0 for none. NULL answers
	 * none.
	 */
	size_t (*remote)(void *context, const uint8_t key[NCFG_NODE_KEY_LEN], int contact,
	    const char *body, size_t length, char *reply, size_t cap);
	/*
	 * A call of one of netcfgd's procedures (fuzznet's `call NAME`, its sec
	 * 853), each named in `NCFG_NODE_PROCEDURES`: `key` the calling host, an
	 * estate member's, or NULL for a caller on this machine, whose
	 * credentials are `peer` -- with no group list where a face forwarded
	 * the call, having judged the caller already. The answer's length, at
	 * most `cap` and at most `escaped_cap` once escaped -- fuzznet hands it
	 * to a local client escaped, in one reply line (its `FZN_REPLY_MAX`) --
	 * or 0 for one that failed. NULL answers none.
	 */
	size_t (*call)(void *context, const char *name, const uint8_t *key,
	    const ncfg_peer_t *peer, const char *args, size_t length, char *answer, size_t cap,
	    size_t escaped_cap);
} ncfg_node_loop_t;

/*
 * The procedures netcfgd offers its estate and its machine through fuzznet:
 * `status [FROM]`, the status a page at a time, as the remote type's
 * `get status [FROM]` answers it (10.688).
 */
#define NCFG_NODE_PROCEDURE_STATUS "status"
/* And `ask FROM REQUEST`: any request the control socket reads, answered as
 * the socket answers it (0312, 10.693). */
#define NCFG_NODE_PROCEDURE_ASK "ask"
/* And `askview FROM REQUEST`: `ask` for reads alone -- a request whose tier is
 * above `view` is refused whoever calls. fuzznet admits a call at another host
 * by the procedure's name (its sec 1824), so this is the name a node grants to
 * a user whose grant reaches the estate for reading, and `ask` only to one
 * whose grant is `admin` (10.1023). */
#define NCFG_NODE_PROCEDURE_ASK_VIEW "askview"
/* And `askpart`, a piece of a request too long for one line (10.695). */
#define NCFG_NODE_PROCEDURE_ASK_PART "askpart"
/* And `do`, a request carried out, for propagation to many hosts (10.708). */
#define NCFG_NODE_PROCEDURE_DO "do"
/* The events behind what fuzznet's held stream says the kind of (10.731). */
#define NCFG_NODE_PROCEDURE_EVENTLOG "eventlog"
/* The estate's hosts, for a client of this machine, who holds no key and may not
 * ask fuzznet's `list peer`, its `peer` being no grantable subject (0314). */
#define NCFG_NODE_PROCEDURE_HOSTS "hosts"

/* And `hostup VERB ...`: fuzznet's holds on a machine, for a local user who is
 * no member and so has none of fuzznet's own verbs (10.1022). */
#define NCFG_NODE_PROCEDURE_HOSTUP "hostup"

/* And `grant USER TIER [estate]`: a user's grant on this machine, set by an
 * operator of the estate (0347, project.md 10.1025). */
#define NCFG_NODE_PROCEDURE_GRANT "grant"

/* And `alarms list [FROM]` or `alarms seen HOST SUBJECT`: the estate's alarms
 * for a user of this machine (project.md 10.1026). */
#define NCFG_NODE_PROCEDURE_ALARMS "alarms"

/*
 * Where the estate's named files land (fuzznet sec 1821, project.md 10.1027): a
 * host list's or a block list's `file` here, `NCFG_NAMED_DIR NAME`, is the
 * estate's file NAME, and this host subscribes to it -- `named/NAME` set to
 * that path -- for as long as a list names it. NAME a-z, 0-9, `.`, `_`, `-`,
 * at most NCFG_NAMED_NAME_MAX.
 */
#define NCFG_NAMED_DIR      "/var/lib/netcfgd/named/"
#define NCFG_NAMED_NAME_MAX 40u

/*
 * netcfgd's SUBCMDs under fuzznet's FZN_CMD_EXTENSION (its `wire/cmd.h` and
 * `node/types.h`, sec 1085): a request, and the answer to one. A line in each, the same vocabulary
 * as the local socket's (10.685).
 */
#define NCFG_NODE_TYPE_REQUEST 128u
#define NCFG_NODE_TYPE_ANSWER  129u

/* How a serve ended. */
typedef enum {
	/* `tick` asked to stop and the node's loop was left. */
	NCFG_NODE_SERVE_STOPPED,
	/* fuzznet's loop returned on its own -- refused to start, or an identity
	 * reset -- and the caller carries on with its own loop. */
	NCFG_NODE_SERVE_ENDED
} ncfg_node_serve_t;

/* `extra` are fuzznet's own node options, passed as given (`--fuzznet-arg`),
 * after `--fuzznet-dir` naming this node's store; `restart_argv`, NULL-ended,
 * is what a restart after a join executes -- the daemon's own command line.
 * `err` says why where the answer is not STOPPED. */
ncfg_node_serve_t ncfg_node_serve(ncfg_node_t *node, const char *const *extra,
    size_t extra_count, char *const *restart_argv, const ncfg_node_loop_t *loop, char *err,
    size_t err_size);

/* `text` as a QR code's modules in `out`, `*size` squared of them, row-major with
 * no quiet zone: fuzznet's encoder at its lowest level, since a card is long and a
 * screen is clean. 0 where it does not fit. */
int ncfg_node_qr(const char *text, uint8_t *out, size_t cap, size_t *size);

/* The address this machine reaches the world from, or 0 with no route out. */
int ncfg_node_outward_address(char *out, size_t size);

/* A line asked of this node in-process, as its own user (fuzznet's
 * `fzn_daemon_local`): the reply's length with its newline, or 0 where the node
 * is not serving. Only from the loop's `tick`. */
size_t ncfg_node_local(const char *line, char *reply, size_t cap);

/*
 * HOSTUP FOR THIS MACHINE'S USERS, fuzznet's (its sec 1944; project.md 10.1097, 10.1101):
 * `hold|release|on|off|get|list ...` from the user UID, answered by fuzznet's one procedure
 * over ASK, this node's verbs -- netcfgd carries no copy of the words, the tag, the key's
 * start made whole or the list's names. **Who may is netcfgd's**: MAY with the kind and
 * whether the machine is another, NULL for yes or its refusal's sentence. The answer's
 * length, without a line end.
 */
typedef enum {
	NCFG_NODE_HOSTUP_READ = 0, /* get, list */
	NCFG_NODE_HOSTUP_HOLD = 1, /* hold, release, on */
	NCFG_NODE_HOSTUP_OFF = 2   /* off */
} ncfg_node_hostup_kind_t;
typedef const char *(*ncfg_node_hostup_may_t)(void *context, ncfg_node_hostup_kind_t kind, int other_machine);
size_t ncfg_node_hostup_user(const char *line, size_t length, uid_t uid, ncfg_node_hostup_may_t may,
    void *may_context, size_t (*ask)(const char *line, char *said, size_t said_cap), char *reply, size_t cap);

/* A host setting netcfgd derives (fuzznet's `fzn_daemon_setting_derived`, its sec 1944):
 * KEY set to VALUE where unset or still what netcfgd last wrote, left where somebody set it
 * since; VALUE empty takes it back on the same terms (fuzznet 671f24d7). 1 written, 0 left
 * (WHY says why), -1 not asked. */
int ncfg_node_setting_derived(const char *key, const char *value, const char **why);

/* The value in force here for a setting, NUL-ended: 1, or 0 for none, one that does not
 * fit, or no node serving. **From anywhere in the loop**, where `ncfg_node_local` is
 * answered nothing while a round of the node's waits on another host, as in a procedure
 * that host's own call started. */
int ncfg_node_setting(const char *key, char *value, size_t cap);

/* 1 where the node served is another program's, which this process follows: a question to it
 * is then one to the other process, and from a procedure is answered by nobody, since that
 * process waits for the procedure (10.1209). */
int ncfg_node_follows(void);

/* The user a call forwarded by another host says it was made for (fuzznet's
 * `fzn_daemon_call_claimed_user`, its sec 1824), while that call is being
 * answered: a claim by an estate member, to log, never proof. NULL for none. */
const char *ncfg_node_claimed_user(void);
/* Who is asking, where it is a visitor -- somebody logged in here from a
 * machine not of this estate, as `login:alice` (fuzznet sec 1835) -- and NULL
 * otherwise, as while no fuzznet that has visits is linked. fuzznet runs a
 * visitor's line as the node's own user, which this daemon is, so a caller it
 * hands over is not to be judged by who it says it is (10.1022). */
const char *ncfg_node_visitor(void);
/* Where `ncfg_node_visitor` asks: fuzznet, unless a test stands in. */
extern const char *(*ncfg_node_visitor_source)(void);

/*
 * A visitor in a procedure that takes them (10.1047): who, and the tier the
 * host's owner granted them in fuzznet's `visit/` settings -- `visit/admin`
 * the top, a permit with `w` laptop, with `r` view -- as an `ncfg_visitors_t`.
 * 1 while one is being answered, 0 otherwise.
 *
 * **Or a host of this estate's that its rules let less than manage** (`member`,
 * fuzznet's secs 1899 and 1912), which calls the same way: `granted` is the
 * rule's level, look as view and use as laptop. It is no visitor, and is judged
 * by what `remote` opens to the estate.
 */
typedef struct {
	const char *principal;
	int         granted;
	int         member;
	/* A key of their own, BLAKE2b of who they are: what keeps their staged
	 * requests and kept answers apart from everybody else's. */
	uint8_t     key[32];
} ncfg_node_visit_t;
int ncfg_node_visiting(ncfg_node_visit_t *visit);
/* Where `ncfg_node_visiting` asks: fuzznet, unless a test stands in. */
extern int (*ncfg_node_visiting_source)(ncfg_node_visit_t *visit);
/* The procedures a visitor reaches at all (10.1047), ended by NULL: the ones
 * judged by the request's tier, which `ncfg_main_ask` and its kin do. */
extern const char *const ncfg_node_welcomed[];

/*
 * No transparent huge pages for this process, as the first thing it does:
 * fuzznet's `fzn_daemon_refuse_huge_pages` (its sec 862), which refuses them
 * and, where one was faulted before `main` -- in the loop's large bss --
 * runs the program again once, since a page already faulted stays resident.
 * Only a program's own `main` may call it: the re-exec reruns `main` and
 * keeps descriptors without CLOEXEC.
 */
void ncfg_node_refuse_huge_pages(char *const *argv);

/*
 * fuzznet's typed client says what it did into this program's log, under
 * `fuzznet`, a step quieter than it rates it (`NCFG_LOG=verbose` shows a
 * refusal). Its one setting every handle made after it takes (fuzznet sec
 * 2090), so a program's `main` calls it before any thread asks: `ncfg` and
 * the daemon, whose node and pool call the client.
 */
void ncfg_node_client_log(void);

/*
 * Tell fuzznet's node that `subject` changed here (`fzn_daemon_publish`, its
 * sec 843), for its local `get events` subscribers and for another host
 * reading `events` (its sec 866). `subject` is lower-case letters and hyphens,
 * at most 16. From the loop's `tick` only, which is fuzznet's rule; anywhere
 * else it is refused and nothing is published. The subscribers it reached.
 */
size_t ncfg_node_publish_event(const char *subject);

/*
 * This user's host, `ncfg host` (`user_host.c`): fuzznet's node with netcfgd's
 * numbers, on the user's own store and socket unless `argv` says otherwise.
 * `skip` words after `argv[0]` are not fuzznet's: 1 for `node`. Does not return
 * while it serves; the process's exit status.
 */
int ncfg_host_user_main(int argc, char **argv, int skip);

#endif /* NCFG_NODE_H */
