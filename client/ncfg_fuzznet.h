/*
 * ncfg_fuzznet.h -- netcfgd's daemon over fuzznet's local socket: one line
 * asked, its %XX escape, the store's face, and the daemon's status a page at
 * a time put back together (doc/journal.md 10.664, 10.688, 10.689).
 *
 * WHY IT IS IN client/
 *   0311 puts everything internal on fuzznet's protocols, and three programs
 *   read the daemon's status: `ncfg`, the GUI and the NM shim. The last two
 *   link this library and not libncfg, so the one copy lives here and `c/`
 *   compiles it in as it does `ncfg_json.c` -- a bounded conversation kept
 *   twice is two places for a wait to go unbounded. Plain C and libc only,
 *   for the reason `ncfg_client.h` gives.
 *
 * THE CONVERSATION
 *   One connection per line: the line and a newline, and one line back.
 *   **Bounded at both ends**: the send and the reply each wait at most
 *   `wait_ms`, because neither the daemon's pass nor a person's window may
 *   stall on a fuzznet that is wedged, and a line longer than the reply
 *   buffer is no answer. The escape is fuzznet's (its sec 668): a byte up to
 *   a space, a `%`, a comma or DEL as `%` and two hex digits, lower case,
 *   read back in either case.
 *
 * THE PAGE
 *   `ok TOTAL FROM COUNT DIGEST`, a newline, and COUNT bytes of the status's
 *   JSON from offset FROM: paged, because fuzznet's replies have caps this
 *   side does not choose -- a remote answer's, and one local reply line once
 *   escaped -- and a busy router's status is tens of kilobytes.
 *
 *   **DIGEST is of the whole status the page was cut from** (FNV-1a, 64
 *   bits, sixteen lower-case hex digits). Each page is cut from the status as
 *   it is when that page is asked, and a router's status moves between two
 *   asks: pages of two statuses joined blindly make JSON that fails to parse
 *   at best and, at the same length, one that parses as a status that never
 *   existed. It says which status, and protects nothing -- the transport is
 *   fuzznet's, authenticated already.
 */
#ifndef NCFG_FUZZNET_H
#define NCFG_FUZZNET_H

#include <stddef.h>
#include <stdint.h>

/*
 * The pair netcfgd's nodes run under (fuzznet's `chain/service.h`): a host's
 * netcfgd and a phone's fuzznetd must agree on it to be one estate. Restated
 * here because this file is libc only; `src/node/node.c` holds it to theirs.
 *
 * **The product is the host's, not netcfgd's own** (project.md 10.926, the
 * holder's word 2026-11-24): `FZN_PRODUCT_HOST`, 6, the one every daemon a
 * unix user runs passes -- raidcfgd too -- so they share one estate and one
 * pairing, and what netcfgd shows of a device is chosen by the services it
 * carries. It was `FZN_PRODUCT_NETCFGD`, 3; a device paired under 3 pairs
 * again.
 */
#define NCFG_FUZZNET_SERVICE 1u
#define NCFG_FUZZNET_PRODUCT 6u

/* The port a node serves its remote hop on, where one is served at all. */
#define NCFG_FUZZNET_PORT 48090u

/*
 * Ask `line` (with or without its newline) of the socket at `path`. 1 with
 * the reply in `reply`, its newline taken off; 0 with a sentence in `why`,
 * and `*silent` set where nobody answered -- no socket, nothing listening, no
 * reply within the wait -- rather than an answer that did not fit.
 */
int ncfg_fuzznet_ask(const char *path, const char *line, char *reply, size_t reply_size,
    int wait_ms, int *silent, char *why, size_t why_size);

/*
 * The longest line fuzznet's local socket reads, its newline included: its
 * `FZN_REQUEST_MAX` (`local/vocabulary.h`). Far less than a reply's 1024,
 * which is the number 10.694 first sized requests by -- measured when a 600-
 * byte piece came back `malformed a request is at most 512 bytes`.
 */
#define NCFG_FUZZNET_REQUEST_MAX 512u

/* `text` escaped into `out`, NUL-ended: 0 where it does not fit. */
int ncfg_fuzznet_escape(const char *text, char *out, size_t out_size);

/*
 * `length` bytes of escaped `text` back into `out`, at most `out_size`: the
 * bytes' count, or -1 for a malformed escape or an output that does not fit.
 * Not NUL-ended, since an answer's bytes may hold a NUL.
 */
long ncfg_fuzznet_unescape(const char *text, size_t length, char *out, size_t out_size);

/*
 * The socket of the process serving the store at `store`, as the store's
 * `face` file names it -- one line, an absolute path, as fuzznetd writes it
 * -- into `out`. 0 where there is no face, or it cannot be read.
 */
int ncfg_fuzznet_face(const char *store, char *out, size_t out_size);

/*
 * Where to ask the daemon whose run directory is `run_dir`, into `out`: the
 * store's face where `<run_dir>/node` names a store this caller can read,
 * since the face names whatever socket fuzznet was given; else
 * `<run_dir>/fuzznet.sock`, where a daemon puts it unless told otherwise
 * (10.683), and the one a caller who cannot read root's store can reach.
 */
int ncfg_fuzznet_daemon_socket(const char *run_dir, char *out, size_t out_size);

/*
 * The run directory a control socket's path says it is in, into `out`: 1 only
 * for one named `<run>/netcfgd.sock`, as a daemon names its own. A socket
 * elsewhere, a test's in /tmp, says nothing, and treating its directory as a
 * run directory would ask a stranger's fuzznet (10.690).
 */
int ncfg_fuzznet_run_dir_of(const char *socket_path, char *out, size_t out_size);

/*
 * A control request asked of the daemon on this machine over fuzznet, `call
 * ask` on its node's socket (0309, 10.712), the answer as its socket would
 * have written it. 1 with `*out` malloc'd.
 *
 * **0 with `*nothing_ran` set is the only failure a caller may retry on the
 * control socket**: no node, nobody listening, or fuzznet itself refusing the
 * call, so the daemon cannot have seen the request. Clear means it may have,
 * and sending an `apply` a second time would arm a second window. That failure
 * is the caller's to report.
 */
int ncfg_fuzznet_ask_here(const char *run_dir, const char *request, char **out, size_t *length,
    int *nothing_ran, char *err, size_t err_size);

/* A whole status this large is refused rather than gathered. */
#define NCFG_STATUS_PAGE_TOTAL_MAX (64u * 1024u * 1024u)

typedef struct {
	size_t      total;
	size_t      from;
	size_t      count;
	uint64_t    digest;
	const char *bytes; /* the COUNT bytes, inside the page read */
} ncfg_status_page_t;

/* FNV-1a, 64 bits, of `length` bytes. */
uint64_t ncfg_status_page_digest(const char *bytes, size_t length);

/* `page`, `length` bytes, read as a page: 1 with its fields, 0 where it is
 * not one -- a refusal (`denied ...`), a header out of shape, or COUNT that
 * is not the bytes after it. */
int ncfg_status_page_read(const char *page, size_t length, ncfg_status_page_t *out);

/* One page from `from`, its bytes into `page` (at most `cap`) and their
 * count into `*length`: 1, or 0 with a sentence where none came. */
typedef int (*ncfg_status_page_ask_fn)(void *context, size_t from, char *page, size_t cap,
    size_t *length, char *err, size_t err_size);

/*
 * Every page, asked through `ask`, joined: 1 with the whole status in
 * `*out` (malloc'd, NUL-ended, the caller's to free) and its length, its
 * digest having matched every page's. A page of another status starts the
 * gathering again, at most four times, since a status that moves faster than
 * it can be read is not going to be read whole. 0 with a sentence otherwise.
 */
int ncfg_status_pages_join(ncfg_status_page_ask_fn ask, void *context, char **out,
    size_t *length, char *err, size_t err_size);

/*
 * The daemon's status over fuzznet: the `status` procedure (`rrpc status
 * FROM`, fuzznet's sec 853) on `ncfg_fuzznet_daemon_socket(run_dir)`, every
 * page joined, as `ncfg_status_pages_join` says. 1 with the JSON in `*out`.
 */
int ncfg_fuzznet_status(const char *run_dir, char **out, size_t *length, char *err,
    size_t err_size);

/*
 * This machine's daemon's events, held (0309, 10.729): `get events` on the
 * fuzznet socket in `run_dir`, fuzznet's sec 899. The descriptor, blocking, past
 * its `ok events`; -1 with a sentence. Read by whoever `local/events` lets,
 * which follows the `view` tier, and `any` has no such grant.
 */
int ncfg_fuzznet_events_hold(const char *run_dir, char *why, size_t why_size);
/*
 * This user's own host's events, held (10.1046): `get events` on
 * `ncfg_fuzznet_user_socket`, where this user is the node's own and so hears
 * fuzznet's own subjects as well -- `event estate -` when the journal applies
 * an estate object, a member joining among them. The descriptor, blocking,
 * past its `ok events`; -1 with a sentence.
 */
int ncfg_fuzznet_user_events_hold(char *why, size_t why_size);

/*
 * For a caller fuzznet will not hold, with no control socket to turn to, as under
 * `view = "any"`, which has no read to grant: the same stream's shape, a line
 * every two seconds that says only to look, read through `eventlog` as a held
 * line is. What the tier lets call, so no permit stands in the way. The descriptor,
 * or -1 with a sentence.
 */
int ncfg_fuzznet_events_tick(const char *run_dir, char *why, size_t why_size);

/*
 * What a held stream's lines mean (10.731). A line says only an event's kind, so
 * hearing one asks the `eventlog` procedure for what happened since the cursor, and
 * those are the event lines the control socket would have sent, whole. Where that
 * read fails, the kind alone is made into one, so a reader still hears something.
 */
typedef struct {
	char   run_dir[256];
	long   cursor; /* -1 until known */
	char  *pending;
	size_t length;
	size_t at;
} ncfg_fuzznet_events_t;

/* Where this stream starts: from now. */
void ncfg_fuzznet_events_begin(ncfg_fuzznet_events_t *events, const char *run_dir);
/* A line read from the stream. */
void ncfg_fuzznet_events_heard(ncfg_fuzznet_events_t *events, const char *line);
/* The next event's line, without its newline, valid until the next call: 1, or 0
 * for none waiting. */
int ncfg_fuzznet_events_take(ncfg_fuzznet_events_t *events, const char **line, size_t *length);
void ncfg_fuzznet_events_end(ncfg_fuzznet_events_t *events);

/*
 * This user's own fuzznetd, where it serves when given no `--socket` and a
 * client looks when told nowhere (fuzznet's sec 663): `$XDG_RUNTIME_DIR/
 * fuzznet/fuzznetd.sock`, or `/tmp/fuzznet-UID/fuzznetd.sock` where that
 * variable is unset or not absolute. Into `out`; 0 where it does not fit.
 */
int ncfg_fuzznet_user_socket(char *out, size_t out_size);

/*
 * Where a call at another host goes (10.1023): this user's own host, or -- once
 * `ncfg_fuzznet_at_through_root` has said so for this process -- the root
 * daemon's node in `run_dir`, for a user who is no host and whose grant there
 * says `estate`. Through root a read goes by `askview`, a change by `ask`, which
 * root's node grants only to an admin's grant. 0 where the path does not fit, or
 * `answering` asks for a node answering there now and none does, which leaves
 * calls going through this user's own.
 */
int ncfg_fuzznet_at_through_root(const char *run_dir, int answering);
/* A user's grant on HOST by its `grant` procedure (10.1025): ARGS `USER TIER
 * [estate]` or `USER default`; `out` that host's answer, `ok PATH` or a
 * refusal, which is still 1: the call went through. */
int ncfg_fuzznet_grant_at(const char *socket, const char *host, const char *args, char *out,
    size_t cap, char *err, size_t err_size);
int ncfg_fuzznet_at_is_root(void);
/*
 * A host this user's own host is the way to, whatever else goes through root's
 * node: a machine being visited, or a member of an estate of their own (10.1049).
 * A window has both kinds in one list, where a command has one host and chooses
 * once. Kept for this process; a host past the room for them goes as the rest do.
 */
void ncfg_fuzznet_at_by_own(const char *host);
/* `ncfg_fuzznet_at_socket`, for HOST. */
int ncfg_fuzznet_at_socket_for(const char *host, char *out, size_t out_size);
int ncfg_fuzznet_at_socket(char *out, size_t out_size);

/* The file beside that socket whose shared lock is a client's hold on the daemon
 * (0314). Into `out`; 0 where it does not fit. */
int ncfg_fuzznet_user_lock(char *out, size_t out_size);

/* Whether this person has a store, which only joining makes: 1 where they are a
 * host of their own (0314). */
int ncfg_fuzznet_user_joined(void);

/*
 * Whether this user's host daemon answers (0314), which is the role of a client
 * reaching another host; one that stays on this machine needs none. `start` says
 * how far to go: LOOK asks and does nothing else; USE holds it for this process's
 * life, starting it for a person who has joined; MAKE does that for one who has
 * not, which is `ncfg join` alone, as only joining makes a person a host. It stops
 * when the last holder has gone. A phone's is the app's, so there only LOOK is
 * done. 1 with a daemon answering, 0 with a sentence in `why`.
 */
#define NCFG_FUZZNET_HOST_LOOK 0
#define NCFG_FUZZNET_HOST_USE  1
#define NCFG_FUZZNET_HOST_MAKE 2
int ncfg_fuzznet_user_host(int start, char *why, size_t why_size);

/*
 * **A procedure of another host called in binary** (fuzznet secs 1901, 2082;
 * project.md 10.1137): `procedure` at `host`, a key in hex, through the node at
 * `socket`, with `args`; the answer, as wide as both hosts let -- 64 KiB, so a
 * status is one call where a text line held about 1 KB of it -- into `out`.
 * 1 answered; 0 failed, said in `why`; -1 for "ask in text instead": the node
 * takes no binary call, the host is one this user is logged in at, or it knows
 * no such procedure (whose text answer the caller reads as before).
 *
 * Defined in `ncfg_fuzznet_call.c`, which needs fuzznet's typed client, so only
 * a program that links that has it: `netcfgd`, whose `ncfg` it is, and the
 * window (`gui/fuzznet_tree.pri`). Declared weak, so a program without it --
 * the TDE module, the NetworkManager adapter -- asks in text as before.
 * Callable from several threads at once: each call is a handle of its own,
 * which fuzznet's typed client is safe across (its sec 2090).
 */
int ncfg_fuzznet_call_at(const char *socket, const char *host, const char *procedure,
    const char *args, size_t args_len, char *out, size_t cap, size_t *length, char *why,
    size_t why_size) __attribute__((weak));

/*
 * Another node's status, asked as an operator of its estate (0311, 10.691):
 * through the fuzznetd at `socket` -- this user's own, the third of
 * fuzznet's three models -- `rrpc status at HOST FROM`, `host` the node's
 * key in hex, every page joined as `ncfg_status_pages_join` says. That node
 * answers by its own `remote` block. 1 with the JSON in `*out`.
 */
int ncfg_fuzznet_status_at(const char *socket, const char *host, char **out, size_t *length,
    char *err, size_t err_size);

/*
 * Any control-socket request of another node (0312, 10.694): `request` the
 * socket's own JSON line, without its newline, carried as `rrpc ask at HOST
 * FROM REQUEST` through the fuzznetd at `socket`, every page joined. 1 with
 * the node's answer line in `*out`, as its socket would have written it.
 *
 * **A request longer than one fuzznet line is sent in pieces** (10.695):
 * `rrpc askpart at HOST TOTAL OFFSET DIGEST PIECE` in order from 0, each
 * answered `ok HAVE TOTAL`, and then `ask` names it as `@DIGEST`. That node
 * keeps the pieces for this caller only until it is whole and run, and
 * refuses one past 256 KiB.
 */
int ncfg_fuzznet_ask_at(const char *socket, const char *host, const char *request, char **out,
    size_t *length, char *err, size_t err_size);

/*
 * The same, with whether `socket` is root's node said by the caller rather than
 * read from this process's record of it (10.1110). That record is written by
 * whoever looks at the estate, so a caller on another thread takes the route on
 * the thread that keeps it -- `ncfg_fuzznet_route_for` -- and asks with it.
 */
int ncfg_fuzznet_ask_routed(const char *socket, const char *host, int via_root,
    const char *request, char **out, size_t *length, char *err, size_t err_size);
/* Which socket reaches HOST and whether it is root's node, as `ncfg_fuzznet_ask_at`
 * would decide them now: into `out`; 0 where the path does not fit. */
int ncfg_fuzznet_route_for(const char *host, char *out, size_t out_size, int *via_root);

/* Whether a sentence one of these gave is this machine's daemon refusing this
 * user, which is an answer and no reason to say that none runs. */
int ncfg_fuzznet_says_may_not(const char *why);

/* Whether a request line writes that host's configuration, so that it waits to
 * hear from this one again (doc/decision/0343). */
int ncfg_fuzznet_request_writes(const char *request);

/*
 * Before such a request: tell HOST that this client will say it is reached, so
 * that it waits for that. One told nothing keeps the change as it always did --
 * an older client's good changes would otherwise be undone a minute later with
 * nobody told -- and a host from before this says it does not know it.
 */
typedef enum {
	NCFG_SETTLES_UNREACHED, /* with a sentence; nothing was written */
	NCFG_SETTLES_NOT,
	NCFG_SETTLES
} ncfg_settles_t;

ncfg_settles_t ncfg_fuzznet_settles_at(const char *socket, const char *host, char *err,
    size_t err_size);

/* The request line that says so, before and after: each with a number of its
 * own, higher than the last. */
void ncfg_fuzznet_reached_line(char *out, size_t out_size);

/*
 * After such a request was answered: say to HOST that it is still reached, until
 * it takes the change as standing. A host that is not heard puts back what it
 * had by itself within the minute.
 *
 * `waiting`, where given, is called between tries, with how many seconds have
 * gone, and once at the end with NCFG_SETTLE_OVER: a window keeps itself
 * drawn in it.
 */
#define NCFG_SETTLE_OVER (~0u)

typedef enum {
	NCFG_SETTLED_LOST,   /* not reached since; `err` says it is being undone */
	NCFG_SETTLED_KEPT,   /* the change stands */
	NCFG_SETTLED_PERSONS /* `confirm` is set there: `ncfg confirm --at` keeps it */
} ncfg_settled_t;

ncfg_settled_t ncfg_fuzznet_settle_at(const char *socket, const char *host,
    void (*waiting)(void *context, unsigned seconds), void *context, char *err, size_t err_size);

/* An event's subject as fuzznet carries it: lower-case letters and hyphens,
 * at most 16, and its NUL. */
#define NCFG_FUZZNET_SUBJECT_TEXT 17u

/*
 * Another node's events since `from` (10.703): fuzznet's own procedure,
 * `rrpc events at HOST FROM` (its sec 866), whose answer is `NEXT FIRST
 * [SUBJECT NAME]...`, escaped inside the call's own `ok`, from the last 256
 * that node published. The subjects into
 * `subjects`, at most `cap`, their number in `*count`; `*next`, where to ask
 * from next time; `*first`, the oldest it still holds. **A FIRST above
 * `from` means some were missed, and a NEXT below it that the node
 * restarted**: either way the caller re-reads the node's status rather than
 * trusting what it had. 1, or 0 with a sentence.
 */
int ncfg_fuzznet_events_at(const char *socket, const char *host, size_t from, size_t *next,
    size_t *first, char (*subjects)[NCFG_FUZZNET_SUBJECT_TEXT], size_t cap, size_t *count,
    char *err, size_t err_size);

/*
 * The `NEXT FIRST [SUBJECT NAME]...` that `events` answers, already
 * unescaped, read on its own (10.705) so a fuzzer can reach it: it is another
 * host's text. As `ncfg_fuzznet_events_at` returns it.
 */
int ncfg_fuzznet_events_read(const char *text, size_t length, size_t *next, size_t *first,
    char (*subjects)[NCFG_FUZZNET_SUBJECT_TEXT], size_t cap, size_t *count, char *err,
    size_t err_size);

/*
 * Whether `target` names many hosts rather than one (10.708): `estate`, or
 * `group=NAME` with NAME of 1..32 of a-z 0-9 `._-`, as fuzznet names a group.
 */
int ncfg_fuzznet_target_is_many(const char *target);

/*
 * A request carried out on many hosts (10.708): fuzznet's propagation, `call
 * do at TARGET REQUEST` (its sec 872), a request longer than a line staged
 * with `askpart` at the same target first. Its answer, `ok TOTAL ANSWERED`
 * and a `KEY16:STATUS` for each host -- ok, unknown, denied, failed or
 * silent, and `+N` for rows that did not fit -- into `rows`. 1, or 0 with a
 * sentence. **This host is not among them**: fuzznet does not call its own.
 */
int ncfg_fuzznet_do_many(const char *socket, const char *target, const char *request,
    char *rows, size_t rows_size, char *err, size_t err_size);

/* A host's key in hex, and its NUL. */
#define NCFG_FUZZNET_KEY_TEXT 65u

/*
 * The members of this user's estate, as the fuzznetd at `socket` knows them
 * (`list peer [FROM]`, every page): the keys `ncfg_fuzznet_status_at` takes,
 * into `keys`, at most `cap`, their number in `*count`. A contact -- a peer
 * paired for a share, marked `,contact` -- is no member and is left out;
 * the node itself is not its own peer. 1, or 0 with a sentence, including
 * for more members than `cap` rather than a list cut short.
 */
int ncfg_fuzznet_members(const char *socket, char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t cap,
    size_t *count, char *err, size_t err_size);

/*
 * What the estate says the host of `key` is called: its own `host/name`
 * setting, as the fuzznetd at `socket` holds it, which answers for a host that
 * is off as well and asks nobody over the network. 1 with the name in `out`,
 * UTF-8, NUL-ended; 0 where it has none, or one that is no name by
 * `ncfg_fuzznet_name_ok`, or where that daemon does not let this user read
 * settings. A name past ASCII -- "\xc3\x85sas telefon" -- is one since fuzznet's sec
 * 2087 (project.md 10.1138); until then only letters, digits, `.`, `_` and
 * `-` were taken, and any other name showed the key.
 */
int ncfg_fuzznet_host_name(const char *socket, const char *key, char *out, size_t out_size);

/*
 * Whether `length` bytes are a name fuzznet carries in a setting (its sec
 * 2087, `fzn_setting_value_ok`'s rule, which is `wire/drawable.h`'s): UTF-8
 * with no overlong form or surrogate, no control -- C0, DEL or C1 -- and
 * nothing that draws nothing or turns the direction of writing, outside an
 * emoji's joiner and a flag's tags. Empty is no name.
 */
int ncfg_fuzznet_name_ok(const char *bytes, size_t length);

/*
 * `length` bytes of somebody else's text as a terminal may be handed them,
 * into `out`, NUL-ended, as much as fits whole: each character that draws as
 * it came, UTF-8 included, and each byte of one that does not -- no text, a
 * control, or what hides -- as `%XX`. Its length.
 */
size_t ncfg_fuzznet_shown(const char *bytes, size_t length, char *out, size_t out_size);

/* The same of a root netcfgd's estate, for a client of that machine, through its
 * `hosts` procedure in `run_dir` (0314). */
/*
 * fuzznet's hostup through this machine's netcfgd (project.md 10.1022): ARGS is
 * `hold TARGET SECONDS [WHY]`, `release TARGET [WHY]`, `get TARGET` or
 * `list [FROM]`, judged by the caller's grant there; `out` the answer, one
 * line or several, as netcfgd gave it -- `ok ...`, or `denied ...` and the
 * like, which is still 1: the call itself went through.
 */
int ncfg_fuzznet_root_hostup(const char *run_dir, const char *args, char *out, size_t cap,
    char *err, size_t err_size);
/*
 * How long a call of root's `hosts`, `hostup` or `alarms` is asked again while it answers
 * `busy`, in milliseconds: 0, once, until this is called. **Root's node answers so whenever
 * its round is waiting on another host**, which with one host of the estate switched off
 * was every other time. For a command, which a person waits for, and not for a window's
 * own thread, which looks again by itself.
 */
void ncfg_fuzznet_root_patience(int milliseconds);
/*
 * `told` is called once an answer has been waited for `after_ms`, and the wait goes on: an
 * apply may take minutes, and so may a node that reads its store after a boot, while the
 * command stood there saying nothing. Nobody is told until this is called. For a command,
 * whose whole work is the one wait, and not for a window, which says so in its own way.
 */
void ncfg_fuzznet_on_wait(int after_ms, void (*told)(void));
/* The same for any of root's procedures: `rrpc PROCEDURE ARGS` on the node in
 * `run_dir`, its answer unescaped into `out`. */
int ncfg_fuzznet_root_call(const char *run_dir, const char *procedure, const char *args,
    char *out, size_t cap, char *err, size_t err_size);
/* The machines this user's own host is logged in at as a visitor (fuzznet sec
 * 1835, `list visit`), by key, only those whose visit is `in`: where `--at`
 * may go outside the estate. 1, or 0 with a sentence. */
int ncfg_fuzznet_visits(const char *socket, char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t cap,
    size_t *count, char *err, size_t err_size);
int ncfg_fuzznet_root_members(const char *run_dir, char (*keys)[NCFG_FUZZNET_KEY_TEXT],
    size_t cap, size_t *count, char *err, size_t err_size);

/* ------------------------------------------------------------------------ *
 * The estate's logins (project.md 10.954): who may log in to its networks,
 * kept and decided by fuzznet (its sec 1737) for the audience `network`.
 * Each call is asked of the daemon's node at `socket`
 * (`ncfg_fuzznet_daemon_socket`), which answers its own user and whoever
 * holds netcfgd's `root` tier; 1, or 0 with a sentence in `err`. `socket`
 * NULL asks by what `ncfg_login_in_process` was given.
 * ------------------------------------------------------------------------ */

/* A secret's copy, wiped where the compiler may not drop it. Not
 * `explicit_bzero`, which Android's libc does not have: one in the client
 * library kept the phone's window from building for three weeks. */
void ncfg_fuzznet_wipe(void *bytes, size_t size);

/* For the daemon, which is the node: a request on its own socket, from inside
 * the loop that serves it, would wait for itself. `ask` answers as
 * `fzn_daemon_local` does, the reply's length or 0. */
void ncfg_login_in_process(size_t (*ask)(const char *line, char *reply, size_t cap));

/* fuzznet's FZN_AUTH_PRINCIPAL_MAX, _ATTRIBUTES_MAX and _PASSWORD_MAX. */
#define NCFG_LOGIN_PRINCIPAL_MAX  113u
#define NCFG_LOGIN_ATTRIBUTES_MAX 160u
#define NCFG_LOGIN_PASSWORD_MAX   128u

typedef struct ncfg_login {
	char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u]; /* `login:alice` */
	char attributes[NCFG_LOGIN_ATTRIBUTES_MAX + 1u]; /* `vlan=10`, or empty */
} ncfg_login_t;

/* What a station giving a name and a password would be told. */
typedef struct {
	int  admit;
	char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char source[17]; /* `kept`, `chain` or `outside` */
	/* Admitted, its attributes; refused, why. */
	char words[NCFG_LOGIN_ATTRIBUTES_MAX + 1u];
	/* Admitted by a challenge, what proves the answer was checked by somebody
	 * who knows the password: 32 hex digits, else "". */
	char proof[33];
} ncfg_login_verdict_t;

/* `name` as fuzznet's principal: `login:NAME`, unless it names its source
 * itself (`fuzznet:KEYHEX`). 0 for an empty one or one too long. */
int ncfg_login_principal(const char *name, char *out, size_t out_size);

/* `vlan=N`, N from 1 to 4094, the one attribute netcfgd gives a meaning: 1
 * with N, or 0 for attributes holding none. */
int ncfg_login_vlan(const char *attributes, long *vlan);

/* `attributes` with their VLAN made `vlan`, or taken out for 0, every other
 * one kept: they are another consumer's, and not netcfgd's to drop. */
int ncfg_login_with_vlan(const char *attributes, long vlan, char *out, size_t out_size);

/* Every login, every page, malloc'd into `*out` (NULL for none). */
int ncfg_login_list(const char *socket, ncfg_login_t **out, size_t *count, char *err,
    size_t err_size);
/*
 * Let a login here be proved by MSCHAPv2 (10.962), which is all PEAP has, on an
 * estate that has said nothing of it: 1 where it was let now, 0 where the estate
 * had said, -1 where it could not be. fuzznet keeps what that takes only for
 * somebody with a login where it is taken, and makes it as the password is set.
 */
int ncfg_login_let_prove(const char *socket, char *err, size_t err_size);
/* Adding one lets it be proved first, where it may. */
int ncfg_login_set(const char *socket, const char *principal, const char *attributes, char *err,
    size_t err_size);
int ncfg_login_password(const char *socket, const char *principal, const char *password,
    char *err, size_t err_size);
/* The login here. fuzznet takes their password and certificates with their
 * last one, so that somebody given the name later starts with neither, and
 * keeps both while they may still log in to something else. */
int ncfg_login_remove(const char *socket, const char *principal, char *err, size_t err_size);
/*
 * 0 only where nothing was decided; a refusal is a verdict. **fuzznet may say
 * it is busy**, which is neither: a host that decides keeps what it spends on
 * one asking host to a share. It is asked again when it says. 9 s in all, for
 * that and for hosts that do not answer, inside the 10 s FreeRADIUS gives a
 * program.
 */
int ncfg_login_decide(const char *socket, const char *principal, const char *password,
    ncfg_login_verdict_t *verdict, char *err, size_t err_size);

/* A device's certificate, by its SHA-256: whose it is, and which device. */
#define NCFG_LOGIN_PRINT_TEXT 65u
#define NCFG_LOGIN_LABEL_MAX  48u

typedef struct ncfg_login_certificate {
	char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char print[NCFG_LOGIN_PRINT_TEXT];
	char label[NCFG_LOGIN_LABEL_MAX + 1u]; /* `alice's phone`, or empty */
} ncfg_login_certificate_t;

/*
 * The first certificate in `pem`, as the bytes it is, which `pem` may be
 * already: what fuzznet knows one by is their SHA-256, the caller's to take.
 * Its length, or 0 for a file holding none or one past `cap`. **Nothing in it is read**: who signed it and until
 * when it is good are for whoever ends the TLS (0016).
 */
size_t ncfg_login_certificate_der(const char *pem, size_t length, unsigned char *out, size_t cap);

int ncfg_login_certificate_set(const char *socket, const char *principal, const char *print,
    const char *label, char *err, size_t err_size);
int ncfg_login_certificate_remove(const char *socket, const char *print, char *err,
    size_t err_size);
int ncfg_login_certificate_list(const char *socket, ncfg_login_certificate_t **out,
    size_t *count, char *err, size_t err_size);
/* As `ncfg_login_decide`, for a certificate whose holder has proved it. */
int ncfg_login_decide_certificate(const char *socket, const char *print,
    ncfg_login_verdict_t *verdict, char *err, size_t err_size);

/*
 * As `ncfg_login_decide`, for a password not given but proved: `answer`, 48 hex
 * digits, is what MSCHAPv2 makes of it and of `challenge`, 16 (10.962).
 */
int ncfg_login_decide_challenge(const char *socket, const char *principal, const char *challenge,
    const char *answer, ncfg_login_verdict_t *verdict, char *err, size_t err_size);

/*
 * Who may say whether a password is right: the only hosts that hold what that
 * takes (fuzznet's sec 1752), so an access point that is none of them asks one,
 * and with none of them answering nobody gets in by a password (10.963).
 */
typedef struct ncfg_login_authority {
	char host[65];
	/* `here` for this host, `answers`, `waiting` for one not sent every password
	 * yet, `away` for one that did not answer lately, or `unmet` for one this
	 * host never reached. */
	char how[16];
} ncfg_login_authority_t;

/* Every one, malloc'd into `*out` (NULL for none). `*counted` is how many the
 * estate has, which may be more than a reply lists. */
int ncfg_login_authorities(const char *socket, ncfg_login_authority_t **out, size_t *count,
    size_t *counted, char *err, size_t err_size);
/* Whether one of them can be asked now. */
int ncfg_login_authority_at_hand(const ncfg_login_authority_t *authorities, size_t count);
/* Make `host`, a key, one of them: an estate's root may, on its own node. */
int ncfg_login_authority_add(const char *socket, const char *host, char *err, size_t err_size);

/*
 * This user logged in at a machine that is none of theirs (fuzznet secs 1835,
 * 1845, 1857; project.md 10.1049), asked of their own host: a visit lives there
 * and ends with it. The owner's end is `ncfg visitor`.
 */
#define NCFG_VISIT_MAX 256u

typedef enum {
	NCFG_VISIT_OVER, /* not there, or left */
	NCFG_VISIT_ASKING,
	NCFG_VISIT_IN,
	NCFG_VISIT_REFUSED,
	NCFG_VISIT_BUSY,
	NCFG_VISIT_SILENT,
} ncfg_visit_state_t;

/* A machine that let this user in before. */
typedef struct {
	char host[NCFG_FUZZNET_KEY_TEXT];
	char principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char where[80];
	char name[65]; /* what this user calls it, or "" */
} ncfg_visited_t;

/* Whether ROW came in by this user's own key, which goes in again unasked. */
int ncfg_visited_by_key(const ncfg_visited_t *row);

/* Begin a visit by CODE, or by the key of a machine known from before, as
 * PRINCIPAL with PASSWORD, or both NULL by this user's own key. Begun is not in:
 * `ncfg_visit_state` says how it goes, within seconds. */
int ncfg_visit_begin(const char *socket, const char *code, const char *principal,
    const char *password, char host[NCFG_FUZZNET_KEY_TEXT], char *err, size_t err_size);
int ncfg_visit_state(const char *socket, const char *host, ncfg_visit_state_t *state, char *err,
    size_t err_size);
/* Why one that is not in is not, for a person; "" for one that is or may be. */
const char *ncfg_visit_why(ncfg_visit_state_t state);
int ncfg_visit_leave(const char *socket, const char *host, char *err, size_t err_size);
int ncfg_visited_list(const char *socket, ncfg_visited_t *rows, size_t cap, size_t *count,
    char *err, size_t err_size);
int ncfg_visited_name(const char *socket, const char *host, const char *name, char *err,
    size_t err_size);
int ncfg_visited_forget(const char *socket, const char *host, char *err, size_t err_size);

/*
 * Which of ROWS `text` means: the name this user gave one, or the start of a key
 * of four digits or more. 1 with `*at` set, 0 for none, -1 where two are meant.
 */
int ncfg_visited_find(const ncfg_visited_t *rows, size_t count, const char *text, size_t *at);

#endif /* NCFG_FUZZNET_H */
