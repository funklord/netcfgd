/*
 * main_internal.h -- the three programs one image is, and what each leaves with.
 *
 * WHY A `main` IS NOT A LIBRARY, SAID OUT LOUD
 *   0263's third convention is that a library never exits, never asserts and
 *   never prints. Everything under `c/src/` obeys it and `libncfg.a` is built
 *   out of files that do -- which is only possible because *something* else
 *   decides what the process leaves with. That something is here. These four
 *   files are the one place in the port that calls `exit`, returns an exit
 *   status, and turns a sentence a module handed back into a line on a
 *   terminal; the asymmetry is deliberate and it is the whole reason
 *   `src/main/` is kept out of the archive (see `c/Makefile`'s SRCS).
 *
 *   The rule that survives is the other half of it: nothing here computes an
 *   answer. Each entry point parses a command line, calls into the library and
 *   renders what came back. A decision taken in this directory is a decision
 *   no test can reach, because a test cannot have two `main`s.
 *
 * WHY ONE IMAGE AND THREE NAMES
 *   `netcfgd` and `ncfg` share the model, the compiler, the planner, the
 *   executor and the netlink layer, which is nearly everything either of them
 *   is. Built as two binaries the Rust measured 775 KB duplicated between
 *   them against a 2.89 MB install, and merging them is most of what took the
 *   install to 1.75 MB (0024). So they are one file with two names, the way
 *   busybox does it: the binary is `netcfgd` and `ncfg` is a symlink to it.
 *
 *   The third name is never installed and is never a symlink. netcfgd execs
 *   its own image with `netcfgd-probe` in `argv[0]` to fetch a captive-portal
 *   check in a process that has given up every capability first, so the only
 *   way to arrive there is to be netcfgd -- and a hand-renamed copy resolves a
 *   URL and prints a status line with no privileges, which is what `curl`
 *   does. Decision 0162, and `portal.h` names the constant.
 *
 * WHERE THIS DIVERGES FROM THE RUST
 *   Each is in 0263's list with its reasoning; they are named here because
 *   this is the file a reader arrives at.
 *
 *     * `argv[0]` is made legible before it is printed back.
 *     * The name is the text after the last `/`, so a trailing slash resolves
 *       to no name at all rather than to the directory above it.
 *     * The version and the copyright are `cli.h`'s constants, read rather
 *       than restated.
 *     * `netcfgd` starts here and the assembly is `static`, so that no test in
 *       this tree can reach it.
 */
#ifndef NCFG_MAIN_INTERNAL_H
#define NCFG_MAIN_INTERNAL_H

#include "ncfg/daemon.h"
#include "ncfg/document.h"
#include "ncfg/observed.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* ------------------------------------------------------------------------ *
 * What a program leaves with
 * ------------------------------------------------------------------------ */

/*
 * The daemon's two, and the one the dispatcher owns.
 *
 * `ncfg`'s are `NCFG_CLI_EXIT_*` and are five; these are not those. The daemon
 * has never had more than "it ran" and "it would not start", because there is
 * no script reading a daemon's exit status for the shape of a refusal -- and
 * `NCFG_MAIN_EXIT_MISCALLED` is not the daemon's at all: it is the image
 * saying it does not know which of the three programs it was meant to be.
 */
#define NCFG_MAIN_EXIT_OK        0
#define NCFG_MAIN_EXIT_FAILED    1
#define NCFG_MAIN_EXIT_MISCALLED 2

/* ------------------------------------------------------------------------ *
 * Which program this is
 * ------------------------------------------------------------------------ */

/* The two names that are installed. The third is `portal.h`'s
 * `NCFG_PORTAL_HELPER_NAME`, which is not installed and is named where the
 * module that execs it can see the same constant. */
#define NCFG_MAIN_DAEMON_NAME "netcfgd"
#define NCFG_MAIN_CLIENT_NAME "ncfg"

/* The fourth, 0326's: a program of its own that runs `netcfgd` as a child. */
#define NCFG_MAIN_RESCUE_NAME "netrescue"

/* How much of `argv[0]` is repeated back when it is neither name. A path
 * somebody chose, not a document: enough for `/usr/local/libexec/netcfgdd` to
 * arrive whole, and a refusal that names a ceiling rather than a wall of
 * somebody else's bytes. */
#define NCFG_MAIN_NAME_KEEP 96
#define NCFG_MAIN_NAME_MAX  (NCFG_MAIN_NAME_KEEP + 4)

typedef enum {
	/* Neither name. A build tree or a rename, and never a guess: guessing
	 * wrong starts a daemon for somebody who wanted a client. */
	NCFG_MAIN_PROGRAM_NONE = 0,
	NCFG_MAIN_PROGRAM_CLIENT,
	NCFG_MAIN_PROGRAM_DAEMON,
	NCFG_MAIN_PROGRAM_PROBE,
	NCFG_MAIN_PROGRAM_RESCUE,
	/* netcfgd's own station on one radio (10.1091): started by the daemon as itself under
	 * `NCFG_STATION_PROGRAM_NAME`, and installed under no name of its own. */
	NCFG_MAIN_PROGRAM_STATION,
	/* What carries mDNS between networks (10.1176), started so as well. */
	NCFG_MAIN_PROGRAM_MDNS,
	/* And a provider's television to the LANs (10.1178). */
	NCFG_MAIN_PROGRAM_IPTV,
	/* And the uplink's /64 to them (10.1179). */
	NCFG_MAIN_PROGRAM_IPV6_RELAY,
	NCFG_MAIN_PROGRAM_CLAT,
	/* What holds a workplace's VPN (10.1215). */
	NCFG_MAIN_PROGRAM_OPENCONNECT
} ncfg_main_program_t;

/*
 * `argv[0]` reduced to the text after its last `/`.
 *
 * A symlink invoked through `PATH` arrives as `ncfg`, one invoked by absolute
 * path as `/usr/bin/ncfg`, and one run from a build tree as `./c/ncfg`. NULL
 * and the empty string both answer the empty string, and so does a path ending
 * in `/` -- Rust's `file_name` answers the component above it there, which is
 * a directory being read as a program name, and answering nothing sends that
 * case to the arm that refuses rather than to one that acts.
 *
 * Points into `path`, which is `argv` and outlives everything here.
 */
const char *ncfg_main_basename(const char *path);

/* Which of the three a name asks for. Anything else is `NONE`. */
ncfg_main_program_t ncfg_main_program_for(const char *argv0);

/*
 * As much of a name as is safe to print back, into `out`.
 *
 * **`argv[0]` is chosen by whoever ran this**, and the refusal below repeats
 * it to a terminal. The Rust prints it raw; in C the same string is a fixed
 * array away from a byte that moves a cursor, clears a screen or sets a title,
 * and the one thing this program knows at that moment is that the name is
 * wrong. So: printable ASCII kept, everything else a dot,
 * `NCFG_MAIN_NAME_KEEP` characters and then an ellipsis. `out` is
 * `NCFG_MAIN_NAME_MAX` bytes and is always NUL-terminated.
 */
void ncfg_main_legible_name(const char *name, char *out, size_t out_size);

/*
 * Neither name: say what the two are, and leave.
 *
 * It says them rather than picking one, which is the Rust's arrangement and
 * the reason for it: this is a build tree or a rename, not an install, and a
 * wrong guess starts a network configuration daemon for somebody who typed a
 * client's name.
 */
int ncfg_main_miscalled(const char *called_as);

/* ------------------------------------------------------------------------ *
 * The programs
 * ------------------------------------------------------------------------ */

/*
 * `netcfgd`, from `argv`.
 *
 * Parses the command line, answers `--help` and `--version`, and then starts:
 * the state, the observation seam, the descriptors, the control socket, the
 * request dispatcher and the reconcile loop, in that order, until a signal
 * stops it. The assembly itself is `static` in `daemon_main.c` and has no
 * external name, which is what keeps it out of reach of a test -- see the
 * note above `ncfg_main_netcfgd_parse`.
 */
int ncfg_main_netcfgd(int argc, char **argv);

/*
 * The same, stopping before anything would be started.
 *
 * `main_test.c` calls this rather than the entry point above, and the reason
 * is a hazard rather than a preference: the tests run this program in their
 * own process, and the entry point now **starts a network configuration
 * daemon** -- it binds a control socket, takes the apply lock and begins
 * reconciling. Calling it from a test would do that inside `make check`, on
 * whoever's machine ran it.
 *
 * Two things keep that from happening and neither is a comment. The assembly
 * is `static`, so no test can name it; and the entry point is the only way to
 * reach it, so `main_test.c` reads its own source and refuses to contain a
 * call to that one symbol.
 *
 * `options_t` is this directory's own type, which is why this is here and not
 * in a public header: nothing outside `src/main/` has any business parsing
 * the daemon's command line.
 */
/*
 * What `netcfgd`'s command line parsed into.
 *
 * Here rather than in `daemon_main.c` because `main_test.c` holds one to drive
 * the parse without running the program -- see `ncfg_main_netcfgd_parse`.
 * Nothing here is owned: every string points into `argv`, which outlives the
 * parse, which is `options.c`'s rule for `ncfg` and holds for the same reason.
 */
typedef struct ncfg_main_options {
	const char *config_dir;
	const char *factory_dir;
	const char *run_dir;
	const char *socket;
	/* `--fuzznet-dir`; NULL leaves it to the environment and `ncfg/node.h`. */
	const char *fuzznet_dir;
	/* `--fuzznet-serve`, retired by 0311 and recorded only so that it is
	 * accepted; and `--fuzznet-arg`, fuzznet's own node options passed to its
	 * loop as given. */
	int         fuzznet_serve;
	const char *fuzznet_args[32];
	size_t      fuzznet_arg_count;
	/* The daemon's own command line, NULL-ended, for a restart fuzznet
	 * makes after a join (10.676). */
	char *const *argv;
	int         apply_on_start;
	int         poll_config;
	/*
	 * `--try-the-c-daemon`, which is accepted and retired.
	 *
	 * It used to be the only thing that let this build's reconcile loop run;
	 * the loop runs by default now (0265), so the flag changes nothing. It is
	 * still parsed, so that a unit file or a script carrying it starts rather
	 * than failing on an unknown option, and the entry point says once that it
	 * did nothing. Kept as a field rather than dropped on the floor because
	 * that sentence needs to know it was given.
	 */
	int         try_the_c_daemon;
} options_t;

int ncfg_main_netcfgd_parse(int argc, char **argv, struct ncfg_main_options *options, int *done,
    int *code);

/*
 * How long a path this program keeps.
 *
 * Four of them are directories somebody named on a command line or in the
 * environment, and one is a socket beside the run directory. Generous rather
 * than `PATH_MAX`, which is not a real bound on Linux and would put five
 * kilobytes on a stack for no reason.
 */
#define NCFG_MAIN_PATH_MAX 512

/*
 * Where this daemon reads, writes and listens, resolved once.
 *
 * **Once, at startup, rather than per use**, which is
 * `ncfg_observe_source_machine`'s rule applied to the rest of the program: a
 * daemon that re-read `$NCFG_CONFIG_DIR` on every reload would answer
 * differently depending on what had happened to the environment since it
 * started, and nothing would say so.
 */
typedef struct {
	char factory[NCFG_MAIN_PATH_MAX];
	char config[NCFG_MAIN_PATH_MAX];
	char run[NCFG_MAIN_PATH_MAX];
	char socket[NCFG_MAIN_PATH_MAX];
	/* Beside the socket, and bound only where the configuration opens remote
	 * access. See `ncfg_main_remote_is_open`. */
	char remote_socket[NCFG_MAIN_PATH_MAX];
	/* Where the `file` provider looks, which is `secrets.h`'s default spelled
	 * against this daemon's own configuration directory rather than against
	 * `/etc`. A daemon pointed at a scratch tree must not read the machine's
	 * real credentials. */
	char secrets[NCFG_MAIN_PATH_MAX];
	/* Where a stored certificate is materialised for a supplicant to open.
	 * `NULL` there means the resolver refuses rather than choosing, so this is
	 * resolved here or nothing 802.1X works. */
	char certs[NCFG_MAIN_PATH_MAX];
	/*
	 * Where the four sysctls and the hostname are, and where the supplicant's
	 * control sockets are.
	 *
	 * Here rather than left to `ncfg_service_machine` for that header's stated
	 * reason: nothing in `ncfg_service_t` has a default, because the machine
	 * this is built on has a live network and a default would make the
	 * difference between a test and an outage a variable somebody remembered
	 * to set. Resolved through the module that owns each file --
	 * `ncfg_observe_roots_default` reads the sysctls this daemon writes, and
	 * `ncfg_supplicant_ctrl_dir` owns the sockets -- so the pair that has to
	 * agree is one answer rather than two spellings, and both honour the same
	 * environment override a test points at a directory it made.
	 */
	char proc[NCFG_MAIN_PATH_MAX];
	char supplicant[NCFG_MAIN_PATH_MAX];
	/*
	 * And the resolver file, which is the same arrangement again and the one
	 * that was missing.
	 *
	 * `dns.h` deliberately defaults nothing: a delivery handed no file fails
	 * rather than reaching for `/etc`. That leaves the choice to the program,
	 * and the program made it by writing the constant out at three call sites
	 * -- so `NCFG_RESOLV_CONF`, which exists so that a test is kept off the
	 * file deciding whether this machine can resolve a name, was honoured
	 * nowhere. The observation compares this file and the executor writes it,
	 * and a daemon that compared one file and wrote another is exactly what
	 * the paragraph above is arranged to make impossible.
	 */
	char resolv[NCFG_MAIN_PATH_MAX];
	/* And the two forwarding resolvers' drop-ins, through the same call and
	 * for the same reason. Three files, one rule. */
	char dnsmasq[NCFG_MAIN_PATH_MAX];
	char unbound[NCFG_MAIN_PATH_MAX];
} ncfg_main_where_t;

/*
 * Resolve the four directories and the two socket paths from a command line.
 *
 * The explicit value, then the environment, then the default -- which is
 * `config.h`'s and `state.h`'s own order, called rather than restated. The
 * socket defaults to `netcfgd.sock` under the run directory, which is the one
 * place that name is written down here.
 *
 * 0 with a sentence where something did not fit, naming which. Truncating
 * would put a daemon's socket or its configuration somewhere nobody asked for,
 * which is worse than refusing to start.
 */
int ncfg_main_netcfgd_where(const struct ncfg_main_options *options, ncfg_main_where_t *out,
    char *err, size_t err_size);

/*
 * The control policy the sockets are bound under, owned by this program.
 *
 * **A copy and not a borrow**, and the reason is a lifetime the server cannot
 * see: `ncfg_daemon_serve_t` borrows the policies and they must outlive the
 * server, while `state->desired` is *replaced* by every reload. Pointing the
 * socket at the document's own block would leave it reading freed memory the
 * first time somebody wrote in the configuration directory.
 *
 * So a reload is followed by a new copy rather than by the document: what is
 * asked over fuzznet by `ncfg_main_policy_follow` (project.md 10.972), the
 * sockets by `ncfg_main_policy_serve`, which hands each server its copy before
 * freeing the one before (10.1147). A request from a socket is judged again by
 * the configuration in force before it is answered, so that a right taken away
 * is gone at once.
 */
typedef struct {
	ncfg_control_t       control;
	ncfg_remote_policy_t remote;
} ncfg_main_policy_t;

/*
 * Take a copy of a document's control policy, or the default where there is
 * none.
 *
 * The default is every tier root, which is what a machine with no compiled
 * configuration must get: a daemon that could not read its own policy and
 * opened the socket to everybody would be the worst possible reading of an
 * unreadable file.
 */
/*
 * fuzznet is the control protocol and must not fail (0316), and keeping it up is
 * fuzznet's job. Seeing that it is in trouble and saying so is this: an error in
 * the log, said again hourly, and `<run>/node-problem`, which `ncfg status` shows
 * and which is there only while the problem is.
 */
typedef struct {
	uint64_t looked;
	uint64_t said;
	uint64_t silent; /* since when it has not answered; 0 where it did */
} ncfg_main_store_watch_t;

int  ncfg_main_only_one_here(const char *run_dir, char *err, size_t err_size);
void ncfg_main_node_problem(const char *run_dir, const char *why);
/* Whether `get node`'s answer says trouble, and if so what. */
int  ncfg_main_store_trouble(const char *node, char *why, size_t why_size);
/* From the tick. The fuzznet subject to publish where something was said, for an
 * operator on another host, or NULL. */
const char *ncfg_main_store_look(ncfg_main_store_watch_t *watch, const char *run_dir,
    uint64_t now);

/*
 * Where the estate finds this machine, kept to where it is (project.md 10.968).
 *
 * Hosts of an estate learn each other's address from one record, and only `ncfg
 * pair` wrote it, so a machine that had joined with `ncfg pair join` was reached
 * by the estate's root and by nobody else; and a machine whose lease moved stayed
 * at the old one. What was set by hand -- a router's outside address -- is not
 * this daemon's to move, so what it wrote is kept beside it as `netcfgd/address`.
 */
typedef struct {
	uint64_t looked;
	char     seen[64]; /* at the last look: one moment's address is not told */
} ncfg_main_address_watch_t;

/* Whether HERE is to be published, from the node's answers about `net/address`
 * and `netcfgd/address`. */
int  ncfg_main_address_due(const char *published, const char *ours, const char *here);
void ncfg_main_address_look(ncfg_main_address_watch_t *watch, const ncfg_together_t *together,
    uint64_t now);
/* The address published, into `out`: 0 where there is none, or no node, or it was set
 * by hand. */
int  ncfg_main_address_published(char *out, size_t out_size);
/* Tell the estate where this machine is now, the change that moved it standing (0349). */
void ncfg_main_address_moved(const char *address);

/*
 * A request an operator of this node's estate sent over fuzznet's remote hop
 * (decision 0311, `daemon_node.c`): `request` the line, `contact` whether
 * fuzznet says the sender is a contact rather than a member. The answer's
 * length, at most `cap`; 0 for a verb this daemon does not answer.
 */
size_t ncfg_main_node_remote(const ncfg_main_policy_t *policy, const ncfg_observed_t *observed,
    int contact, const char *request, size_t length, char *reply, size_t cap);
/* One page of `whole` from `from` into `reply`: the header and as many bytes as
 * fit `cap`, and fit `escaped_cap` once escaped where that is not 0. 0 where not
 * even the header would. */
size_t ncfg_main_page_of(const char *whole, size_t total, uint64_t digest, size_t from,
    char *reply, size_t cap, size_t escaped_cap);
/* The status procedure's page (`rrpc status [FROM]`, fuzznet sec 853):
 * `local` the caller's peer on this machine, or NULL for an operator of the
 * estate. `escaped_cap`, where not 0, bounds the page as fuzznet escapes it. */
size_t ncfg_main_node_status(const ncfg_main_policy_t *policy, const ncfg_observed_t *observed,
    const ncfg_peer_t *local, const char *args, size_t length, char *reply, size_t cap,
    size_t escaped_cap);
/*
 * fuzznet's grant for the `status` procedure (its sec 852, 10.688) from the
 * `view` tier: 1 with `KIND:NAME=x` in `out`; 0 where the tier is root's,
 * the node's own user, who needs none; -1 where no grant can say it -- `any`,
 * or a name fuzznet's grants cannot carry.
 */
size_t ncfg_main_node_hosts(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap));

/*
 * fuzznet's hostup for a local user of this machine (10.1022): `hold TARGET
 * SECONDS [WHY]`, `release TARGET [WHY]`, `on TARGET`, `off TARGET`, `get
 * TARGET`, `list [FROM]`. A hold is written as this node's, tagged with the
 * caller's user name, and judged by netcfgd's grant: reading is `view`,
 * holding or turning on this machine (`self`) is `laptop`, turning it off
 * `admin`, and another machine wants the grant's `estate` besides (0347). Not
 * for another host, which holds through its own node.
 */
/*
 * A grant set from another host (0347's "from anywhere", project.md 10.1025):
 * `USER TIER [estate]` or `USER default`, from an operator of the estate whom
 * this machine's `remote` block gives `admin`, written exactly as the root
 * helper's `user` verb writes it. A caller on this machine is refused: root
 * writes a grant here with `ncfg control user`.
 */
size_t ncfg_main_node_grant(const ncfg_main_policy_t *policy, const uint8_t *key,
    const char *config_dir, const char *factory_dir, const char *args, size_t length,
    char *reply, size_t cap);

/*
 * The estate's alarms for a user of this machine (project.md 10.1026), who may
 * not ask fuzznet's `list alarm`, it being the node's own user's: `list
 * [FROM]` at `view`, `seen HOST SUBJECT` at `laptop`.
 */
/*
 * A call that asks the node, taken where this daemon follows another program's node,
 * done in the tick and answered when it is asked again (`daemon_later.c`, 10.1209).
 */
#define NCFG_MAIN_LATER_MAX 8u
#define NCFG_MAIN_LATER_KEPT_MS 10000u
/* The first word is what `root_ask` looks for (client/ncfg_fuzznet.c). */
#define NCFG_MAIN_LATER_WORDS "later this is asked of the node this daemon follows; ask again for the answer\n"

typedef enum {
	NCFG_MAIN_LATER_FREE = 0,
	NCFG_MAIN_LATER_WAITS,
	NCFG_MAIN_LATER_RUNS,
	NCFG_MAIN_LATER_DONE
} ncfg_main_later_stage_t;

typedef struct {
	ncfg_main_later_stage_t stage;
	char                    name[24];
	char                    args[512];
	size_t                  length;
	ncfg_peer_t             peer;
	size_t                  cap;
	size_t                  escaped_cap;
	uint64_t                since; /* ms; when it was asked, and once done, when it was done */
	char                   *answer;
	size_t                  answer_length;
} ncfg_main_later_call_t;

typedef struct {
	ncfg_main_later_call_t calls[NCFG_MAIN_LATER_MAX];
} ncfg_main_later_t;

typedef size_t (*ncfg_main_later_do_t)(void *context, const char *name, const ncfg_peer_t *peer,
    const char *args, size_t length, char *answer, size_t cap, size_t escaped_cap);

/* The answer where the same call by the same user has been done, which is then forgotten;
 * else `later`, the call being kept; `busy` where too many are. */
size_t ncfg_main_later_ask(ncfg_main_later_t *later, const char *name, const ncfg_peer_t *peer,
    const char *args, size_t length, char *answer, size_t cap, size_t escaped_cap, uint64_t now_ms);
/* Each waiting call done by `act`, from the tick. */
void ncfg_main_later_run(ncfg_main_later_t *later, ncfg_main_later_do_t act, void *context,
    uint64_t now_ms);
void ncfg_main_later_end(ncfg_main_later_t *later);

/* How long `text` is once fuzznet has escaped it. */
size_t ncfg_main_escaped_length(const char *text, size_t length);
/* **One of fuzznet's lists, handed on in a procedure's answer**: cut to the whole rows that
 * fit `escaped_cap` once escaped again, and the asker takes the rest by its next page.
 * `counted` for `ok FROM SHOWN MORE ROW...`, whose head is made to say so; not for `list
 * peer`'s `ok TOTAL FROM ROW...`, whose rows the asker counts. A row too long by itself loses the end
 * of its last field. Anything else is left as it is. The answer's length. */
size_t ncfg_main_list_fit(char *reply, size_t length, size_t cap, size_t escaped_cap, int counted);
size_t ncfg_main_node_alarms(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap));

size_t ncfg_main_node_hostup(const ncfg_main_policy_t *policy, const ncfg_peer_t *local,
    const char *args, size_t length, char *reply, size_t cap,
    size_t (*ask)(const char *line, char *said, size_t said_cap));

/* Where the caller is a fuzznet visitor (`ncfg_node_visitor`), the refusal's
 * length in `reply`, logged; 0 for anybody else. First in every answer the
 * node hands this daemon (10.1022). */
size_t ncfg_main_visitor_refused(char *reply, size_t cap);

/*
 * netcfgd's alarms in the estate's list (fuzznet sec 1817, project.md 10.1024):
 * a condition raised while a look finds it, cleared by the look that does not.
 * `want` is each one's `LEVEL SENTENCE`, empty for none, and `known` 0 where
 * nothing has looked yet (a drift before the first pass), which neither raises
 * nor clears. `say` tells fuzznet what moved since it last took something.
 */
enum {
	NCFG_MAIN_ALARM_CONFIG,
	NCFG_MAIN_ALARM_DRIFT,
	NCFG_MAIN_ALARM_CONFIRM,
	NCFG_MAIN_ALARM_PROBE,
	NCFG_MAIN_ALARM_RESOLV,
	NCFG_MAIN_ALARM_RIVAL,
	NCFG_MAIN_ALARM_ESTATE,
	NCFG_MAIN_ALARM_DATA,
	NCFG_MAIN_ALARM_COUNT
};
#define NCFG_MAIN_ALARM_SENTENCE 160u
#define NCFG_MAIN_ALARM_TEXT     (NCFG_MAIN_ALARM_SENTENCE + 64u)

typedef struct {
	char said[NCFG_MAIN_ALARM_COUNT][NCFG_MAIN_ALARM_TEXT];
	int  looked[NCFG_MAIN_ALARM_COUNT];
	char refused[NCFG_MAIN_ALARM_COUNT][128];
	uint64_t last;
} ncfg_main_alarms_t;

void ncfg_main_alarms_want(const ncfg_daemon_state_t *state, const ncfg_reconcile_t *loop,
    int window_open, uint64_t now, char (*want)[NCFG_MAIN_ALARM_TEXT], int *known);
void ncfg_main_alarms_say(ncfg_main_alarms_t *alarms, char (*want)[NCFG_MAIN_ALARM_TEXT],
    const int *known, size_t (*ask)(const char *line, char *said, size_t said_cap));

/* The network daemons netcfgd replaced, kept from coming back (10.1033):
 * `netcfgd_select.sh reassert` run in the background every minute. */
typedef struct {
	pid_t    child;
	int      out;
	uint64_t started;
	uint64_t next;
	uint64_t stood_down_at;
	int      streak;
	size_t   used;
	char     output[1024];
	char     found[112];
} ncfg_main_rival_t;

const char *ncfg_main_rival_program(const char *run_dir);
/* 1 where a run that ended this look stood something down and the run
 * before it did not: the DHCP clients are rebound once per streak. */
int         ncfg_main_rival_look(ncfg_main_rival_t *rival, const char *program, uint64_t now);
/* What the last run said of netcfgd: 1 the selected daemon, 0 not (always
 * 0 in a daemon that does not check), -1 not known yet. And a run asked for
 * now, by a claim seen on an interface. */
int         ncfg_main_rival_owns(void);
void        ncfg_main_rival_kick(void);
void        ncfg_main_rival_want(const ncfg_main_rival_t *rival, uint64_t now, char *want,
    size_t cap);

int ncfg_main_node_permit(const ncfg_principal_t *observe, char *out, size_t size);

/*
 * fuzznet's grant for the estate's logins (10.954) from the `root` tier: 1
 * with `local:NAME=rw` in `out`, to list and change them; 0 where nobody but
 * the node's own user may -- root's, `any`, which fuzznet lets call a
 * procedure and use none of its verbs, or a name a grant cannot carry. Never
 * -1, "leave it alone", as the others say: a grant an earlier configuration
 * gave is taken back rather than kept.
 */
int ncfg_main_node_permit_login(const ncfg_principal_t *root, char *out, size_t size);

/*
 * One of fuzznet's host settings put as netcfgd's configuration has it, over `ask`
 * (`ncfg_node_local`): set to `grant` where `want` is 1 and it differs, taken away where
 * 0, left alone where -1. 1 where that is settled, the node's refusal included, which is
 * logged; 0 where the node did not answer, so that nothing is known and it is to be asked
 * again.
 */
int ncfg_main_node_setting(size_t (*ask)(const char *line, char *said, size_t said_cap),
    const char *setting, int want, const char *grant);

/* Who could log in at the last look, for `ncfg_main_logins_look`. */
typedef struct {
	uint64_t                         looked; /* seconds; 0 before the first */
	struct ncfg_login               *logins;
	size_t                           login_count;
	struct ncfg_login_certificate   *prints;
	size_t                           print_count;
	uint64_t                         proving; /* when `mschap` was last seen to; seconds */
	uint64_t                         counted; /* and when the authorities were */
	int                              deserted; /* what was said of them last */
} ncfg_main_logins_t;

/*
 * An NFS share in use holds its server up (project.md 10.1041,
 * `daemon_holds.c`): a client holds the machine it mounts from, a server
 * holds itself while a client is connected, each through fuzznet's hostup and
 * renewed while wanted; and this machine's addresses are published as
 * `netcfgd/addresses` for a client to find it by.
 */
#define NCFG_MAIN_HOLDS_MAX 8u
#define NCFG_MAIN_HOLDS_ADDRESSES 512u
typedef struct {
	uint64_t looked;
	char     addresses[NCFG_MAIN_HOLDS_ADDRESSES]; /* as last published */
	int      serving;                              /* this machine's own hold */
	uint64_t served;
	size_t   served_clients; /* at the last look, each once */
	struct {
		char     key[72];
		char     address[64];
		uint64_t renewed;
		uint64_t seen;
	} held[NCFG_MAIN_HOLDS_MAX];
	size_t held_count;
	/* Which host publishes an address, "" for none, and when that was found. */
	struct {
		char     address[64];
		char     key[72];
		uint64_t at;
	} known[NCFG_MAIN_HOLDS_MAX];
	size_t known_count;
} ncfg_main_holds_t;

/* At most every minute, `now` any steady clock's; asks fuzznet through `ask`,
 * in-process from the tick. */
void ncfg_main_holds_look(ncfg_main_holds_t *holds, const ncfg_document_t *desired,
    const ncfg_observed_t *observed, uint64_t now,
    size_t (*ask)(const char *line, char *said, size_t said_cap));
/* This machine's name in the estate, its hostname as fuzznet's `host/name`,
 * where nobody else has set one; what netcfgd wrote is kept as `netcfgd/name`.
 * At most every minute. */
typedef struct {
	uint64_t looked;
	char     said[64]; /* the name that stands, once it does */
} ncfg_main_name_t;
void ncfg_main_name_look(ncfg_main_name_t *name, const ncfg_observed_t *observed, uint64_t now,
    size_t (*ask)(const char *line, char *said, size_t said_cap));
/* This machine's addresses an estate could reach it by, space-separated: 1
 * where there is one. */
int ncfg_main_holds_addresses(const ncfg_observed_t *observed, char *out, size_t cap);

/*
 * Put off the stations of `desired`'s `login` access points whose person, or
 * whose certificate, may no longer log in (10.958). At most every few seconds,
 * `now` being any steady clock's; asks fuzznet in-process, so from the tick.
 */
void ncfg_main_logins_look(ncfg_main_logins_t *logins, const char *run_dir,
    const ncfg_document_t *desired, uint64_t now);

/* Whether a station on for `connected` seconds is to be put off: what it
 * logged in by is not listed now, and either was at the last look or has not
 * been for so long that this host would have heard. */
int ncfg_main_login_gone(int listed, int was_listed, ncfg_optint_t connected);

/*
 * The same, for a procedure anybody holding one of `tiers` may reach, as `ask`
 * is: netcfgd's own gate judges each request behind it, so fuzznet's grant only
 * has to let the caller in. 1 with the grants, space-separated and each once;
 * 0 where every tier is root's; -1 where one cannot be granted. `any=x` alone
 * where a tier is open to any user.
 */
int ncfg_main_node_permit_any_of(const ncfg_principal_t *const *tiers, size_t count, char *out,
    size_t size);

/*
 * `ask`, the control vocabulary as one fuzznet procedure (0312, 10.693,
 * `daemon_ask.c`): what it answers with, whom it judges by, and the answers
 * it keeps for the callers paging through them.
 */
#define NCFG_MAIN_ASK_SLOTS 8u

typedef struct {
	char    *answer;  /* NULL for an empty slot */
	size_t   length;
	uint64_t digest;  /* of `answer`, what each page names */
	uint64_t asked;   /* of the request line, so another request is another answer */
	uint64_t until;   /* when it stops being kept, in the loop's milliseconds */
	int      remote;  /* `key` names the caller, else `uid` */
	uint8_t  key[32];
	unsigned long uid;
} ncfg_main_ask_slot_t;

/* A request too long for one fuzznet line, arriving in pieces (10.695). */
typedef struct {
	char    *bytes;   /* NULL for an empty slot */
	size_t   total;
	size_t   have;
	uint64_t digest;  /* of the whole request, which `ask FROM @DIGEST` names */
	uint64_t until;
	int      remote;
	uint8_t  key[32];
	unsigned long uid;
} ncfg_main_ask_part_t;

/* The longest request staged in pieces: a configuration drop-in's worth. */
#define NCFG_MAIN_ASK_PART_MAX (256u * 1024u)

/*
 * A request that waits on something else, run on a thread of its own while
 * fuzznet's loop goes on (10.738). A procedure has to answer at once, so `ask` says
 * NCFG_MAIN_ASK_WORKING and the caller asks again; a wifi scan held the whole node
 * deaf for up to ten seconds before this. One at a time: a second such request is
 * done in place. Only its own caller is given the answer.
 */
#define NCFG_MAIN_ASK_WORKING "netcfgd is working on that; ask again"

typedef struct {
	atomic_int     state; /* 0 nothing, 1 running, 2 done */
	pthread_t      thread;
	uint64_t       asked;
	uint64_t       until;
	int            remote;
	uint8_t        key[32];
	unsigned long  uid;
	int          (*work)(void *context, ncfg_buf_t *out, char *err, size_t err_size);
	void          *context;
	void         (*free_context)(void *context);
	ncfg_buf_t     out;
	int            result;
	char           err[NCFG_ERROR_MAX];
} ncfg_main_ask_job_t;

/* Where `ncfg_main_answer_after_the_loop` hands the waiting, on this thread. */
void                 ncfg_main_ask_capture(ncfg_main_ask_job_t *job);
ncfg_main_ask_job_t *ncfg_main_ask_capturing(void);

#define NCFG_MAIN_OPERATORS_MAX 8u
typedef struct {
	/* The socket's dispatcher and its desk: `ncfg_main_answer`. NULL answers
	 * nothing but `hello`, which is this module's. */
	ncfg_daemon_answer_fn       answer;
	void                       *context;
	/* What a daemon in fuzznet's loop has to take in before it answers: NULL for
	 * none. `node_freshen` says why. */
	void (*freshen)(void *context);
	void                       *freshen_context;
	ncfg_main_ask_job_t         job;
	const ncfg_control_t       *control;
	const ncfg_remote_policy_t *remote;
	ncfg_authz_roots_t          roots;
	ncfg_main_ask_slot_t        slots[NCFG_MAIN_ASK_SLOTS];
	ncfg_main_ask_part_t        parts[NCFG_MAIN_ASK_SLOTS];
	/* The estate's operators who changed something here, and when, on the
	 * monotonic clock in seconds (10.1042): what keeps their link from
	 * being cut while they work. */
	struct {
		uint8_t  key[32];
		uint64_t at;
	} operators[NCFG_MAIN_OPERATORS_MAX];
	size_t                      operator_count;
} ncfg_main_ask_t;

/* A visitor's call is answered by this policy, and logged as `principal`, until
 * it is called again with NULL (10.1047). The calling thread's alone. */
void ncfg_main_ask_visiting(const ncfg_remote_policy_t *policy, const char *principal, int member);
/* A visitor's call of a welcomed procedure, judged by `remote { visitors }` and
 * their grant from fuzznet (10.1047); 0 where nobody is visiting. */
size_t ncfg_main_node_visit(ncfg_main_ask_t *ask, const ncfg_main_policy_t *policy,
    const ncfg_observed_t *observed, const char *name, const char *args, size_t length,
    char *answer, size_t cap, size_t escaped_cap);

/* The estate's operators acting here lately, into the run directory's
 * NCFG_OBSERVE_IN_USE_ESTATE for the observation (10.1042): at most every 30
 * s, the file moved only when what it says does. `..._text` is what it says,
 * `ADDRESS NAME` a line: 1, or 0 where fuzznet did not list its hosts. */
typedef struct {
	uint64_t looked;
	char     said[2048];
} ncfg_main_operators_t;
int  ncfg_main_operators_text(ncfg_main_ask_t *ask, uint64_t now, char *out, size_t cap,
    size_t (*fuzznet)(const char *line, char *said, size_t said_cap));
void ncfg_main_operators_look(ncfg_main_operators_t *watch, ncfg_main_ask_t *ask,
    const char *run_dir, uint64_t now,
    size_t (*fuzznet)(const char *line, char *said, size_t said_cap));

/*
 * One page of the answer to `rrpc ask FROM REQUEST`, `args` being `FROM
 * REQUEST`: `key` the calling host's, an operator of the estate, or NULL for
 * a caller on this machine whose credentials are `peer`. A page fits `cap`,
 * and `escaped_cap` once escaped where that is not 0. Its length; a refusal
 * is a page too, the socket's error line.
 */
size_t ncfg_main_ask(ncfg_main_ask_t *ask, const uint8_t *key, const ncfg_peer_t *peer,
    const char *args, size_t length, char *reply, size_t cap, size_t escaped_cap,
    uint64_t now_ms);

/*
 * The same for `rrpc askview FROM REQUEST` (10.1023): a request above `view`
 * is refused before anything else judges it, whoever the caller -- reads
 * alone, so a node may grant it at other hosts to a user who may only read.
 * A request staged by `askpart` is refused too: reads are short.
 */
size_t ncfg_main_ask_view(ncfg_main_ask_t *ask, const uint8_t *key, const ncfg_peer_t *peer,
    const char *args, size_t length, char *reply, size_t cap, size_t escaped_cap,
    uint64_t now_ms);

/*
 * One piece of a long request, `rrpc askpart TOTAL OFFSET DIGEST PIECE`
 * (10.695): pieces in order from 0, kept for this caller until the request
 * is whole and run, or a minute has passed. `ok HAVE TOTAL`, a newline, into
 * `reply`; a refusal is `error` and a sentence. `ask FROM @DIGEST` then runs
 * the whole one.
 */
size_t ncfg_main_ask_part(ncfg_main_ask_t *ask, const uint8_t *key, const ncfg_peer_t *peer,
    const char *args, size_t length, char *reply, size_t cap, uint64_t now_ms);

/*
 * `do REQUEST` or `do @DIGEST` (10.708): the request carried out, answered
 * `ok` (3 bytes) only where the daemon did so and 0 where it refused or
 * failed, for fuzznet's propagation, which reports each host by that alone.
 */
size_t ncfg_main_do(ncfg_main_ask_t *ask, const uint8_t *key, const ncfg_peer_t *peer,
    const char *args, size_t length, char *reply, size_t cap, uint64_t now_ms);

/* Every answer it keeps, and every request part-way in, let go. */
void ncfg_main_ask_free(ncfg_main_ask_t *ask);

int ncfg_main_policy_copy(const ncfg_document_t *document, ncfg_main_policy_t *out, char *err,
    size_t err_size);

/* The one free for it. Freeing one never filled in is nothing. */
void ncfg_main_policy_free(ncfg_main_policy_t *policy);

/* Make POLICY what DOCUMENT has, 1 where it was another. One that says nothing,
 * as where none compiles, leaves it. On the loop's thread alone. */
int ncfg_main_policy_follow(ncfg_main_policy_t *policy, const ncfg_document_t *document);

/*
 * The sockets' policy made what DOCUMENT has (10.1147), as the node's follows
 * it: a fresh copy handed to LOCAL and REMOTE, either of which may be NULL,
 * and the one before freed once neither reads it. 1 where it moved; one that
 * says nothing, as where none compiles, leaves it. SERVED is a `calloc`'d
 * copy, owned by the caller and freed by `ncfg_main_policy_free` and `free`.
 * On the loop's thread alone.
 */
int ncfg_main_policy_serve(ncfg_main_policy_t **served, const ncfg_document_t *document,
    ncfg_daemon_server_t *local, ncfg_daemon_server_t *remote);

/* Whether a remote policy opens anything at all. A remote socket is bound only
 * where it does, because a listening socket that reaches the network is the
 * one thing about this daemon an operator should never find by accident. */
int ncfg_main_remote_is_open(const ncfg_remote_policy_t *remote);

/* Whether anybody is to reach this machine over the network by fuzznet, which is
 * what its port is served for: its estate, by a tier above, or a visitor alone,
 * whom the remote socket is not for (10.1049). */
int ncfg_main_port_is_wanted(const ncfg_remote_policy_t *remote);

/* The usage text, so that a test can walk it against the arms that dispatch
 * it -- `run.c` and `cli_test.c` do the same thing for `ncfg`, and for the
 * same reason: `reload` drifted for a milestone because nothing compared the
 * two lists. */
const char *ncfg_main_netcfgd_usage(void);

/*
 * The completeness ledger, on stdout, as JSON lines.
 *
 * `doc/c-transition.md` section 5 asks for this and forbids it being a
 * checklist, so every row is produced by asking the code that decides --
 * `ncfg_apply_supported` about each op and each kind it is a function of, and
 * `ncfg_proto_request_name` about each request. `tool/ledger_gate.py` diffs it
 * against the frozen witnesses in `doc/schema/`.
 *
 * Published so `main_test` can check the walk is exhaustive rather than a
 * subset: the whole value of this is that it cannot drift from what the build
 * does, and a loop that stopped one short would be a ledger that lied by
 * omission while every line in it was true.
 */
void ncfg_main_netcfgd_supported(void);

/*
 * `netcfgd-probe`, from `argv`.
 *
 * The one entry point here that is finished, because `ncfg_portal_helper` is:
 * that call is the body, it answers the exit status and the single line to
 * print, and this prints and leaves. 0263 puts the division exactly there --
 * it is the only difference between this and the Rust's `helper_main`.
 */
int ncfg_main_probe(int argc, char **argv);

/*
 * `netrescue`, from `argv`: the ladder of 0326, in `rescue_main.c`. Runs until
 * a signal or `--for` stops it, and stops the daemon it started on the way out.
 */
int ncfg_main_rescue(int argc, char **argv);

#endif /* NCFG_MAIN_INTERNAL_H */

