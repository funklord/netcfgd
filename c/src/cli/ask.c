/*
 * ask.c -- one request, one answer, and the monitor stream.
 *
 * ONLY WHERE THE DAEMON IS GENUINELY REQUIRED
 *   Design section 4.4 makes daemon-optional a property rather than a
 *   fallback: `ncfg plan` and `ncfg status` are meant to work without one. What
 *   is here is the set that cannot -- the wireless verbs, which reach the
 *   supplicant through netcfgd so that the `laptop` tier gets them without being
 *   able to change configuration (0013); the modem report; and a confirm window,
 *   which has to outlive the process that opened it.
 *
 * WHY THE TRANSPORT IS HERE AND NOT `ncfg_client_request`
 *   `client/` already talks to this daemon, is not duplicated and is not
 *   modified. What it hands back is the *GUI's* model of an answer, and
 *   `ncfg`'s output needs the protocol's: a radio's `blocked` sentence, the
 *   networks a supplicant has stopped trying, a station list and the policy it
 *   is read under. None of those are in the GUI's shapes -- so rendering the
 *   CLI from them would mean a second reader of this format inventing the
 *   missing halves, which is precisely how one access point's name came to be
 *   spelled three ways (0263). `proto.h` is the one reader, and this file is
 *   the socket under it.
 *
 * WHY THIS DOES NOT TOUCH SIGPIPE
 *   `send` with `MSG_NOSIGNAL`, per call, the same answer `client/` reached
 *   from the other side: a dead reader on **stdout** is this program's own
 *   business and ends it at 141 (0261), but a dead peer on a **socket** is a
 *   diagnostic somebody needs -- `ncfg` prints "cannot send to netcfgd" rather
 *   than dying. Changing a process-wide disposition on behalf of a program
 *   that did not ask is what neither half does.
 */
#include "cli_internal.h"

#include "ncfg_fuzznet.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/log.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

const char *ncfg_cli_socket_path(const char *run_dir, char *out, size_t out_size)
{
	int wrote = snprintf(out, out_size, "%s/netcfgd.sock", run_dir ? run_dir : "");

	if (wrote < 0 || (size_t)wrote >= out_size) {
		return NULL;
	}
	return out;
}

/*
 * Connect, and say what went wrong in a way that points at the right file.
 *
 * One place, because there were four: three said only "cannot reach the
 * daemon" and the fourth added a sentence about it having to be running. A
 * diagnostic written four times is a diagnostic that is right in one of them,
 * and this one was wrong in all four for the case that matters.
 *
 * **`EACCES` is not "it is not running".** The socket's mode follows
 * `global { control { ... } }` and every tier defaults to root, so a client run
 * by a desktop user meets exactly this on a default install -- and being told
 * to check whether the daemon is running sends them to the journal for
 * something that is in a config file (0118).
 */
static int connect_to(const char *path, int *absent, char *err, size_t err_size)
{
	struct sockaddr_un address;
	int                fd;

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	if (!path || strlen(path) >= sizeof(address.sun_path)) {
		/* A truncated unix socket address is not an error the kernel
		 * reports -- it would connect to a shorter path that may well
		 * exist -- so the length is checked here or it is not checked. */
		ncfg_error_set(err, err_size, "the socket path is too long to connect to: %s",
		    path ? path : "");
		return -1;
	}
	memcpy(address.sun_path, path, strlen(path));

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		ncfg_error_set(err, err_size, "cannot open a socket: %s", strerror(errno));
		return -1;
	}
	if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) < 0) {
		int why = errno;

		close(fd);
		/* No socket, or nothing listening on the one a daemon left: there is
		 * no daemon, which a caller that can do the work itself may want to
		 * know apart from a daemon that would not let it in. */
		if (absent && (why == ENOENT || why == ECONNREFUSED)) {
			*absent = 1;
		}
		if (why == EACCES || why == EPERM) {
			ncfg_error_set(err, err_size,
			    "not allowed to talk to netcfgd at %s: %s\n"
			    "the socket's mode follows `global { control { ... } }`, and every "
			    "tier defaults to root -- so this is a permission policy rather "
			    "than a daemon that is not running",
			    path, strerror(why));
		} else {
			ncfg_error_set(err, err_size,
			    "cannot reach the daemon at %s: %s\n"
			    "this command is answered by netcfgd, so the daemon has to be "
			    "running",
			    path, strerror(why));
		}
		return -1;
	}
	return fd;
}

/* Every byte, or a failure. `MSG_NOSIGNAL` for the reason in the header. */
static int send_all(int fd, const char *bytes, size_t length)
{
	size_t sent = 0;

	while (sent < length) {
		ssize_t wrote = send(fd, bytes + sent, length - sent, MSG_NOSIGNAL);

		if (wrote < 0) {
			if (errno == EINTR) {
				continue;
			}
			return 0;
		}
		if (wrote == 0) {
			return 0;
		}
		sent += (size_t)wrote;
	}
	return 1;
}

/*
 * One whole line off the socket, into the framer.
 *
 * Returns 1 with the line, 0 with a sentence. An end of stream with nothing
 * pending is not a failure of the transport but it *is* a failure of this
 * conversation -- the daemon closed without answering -- so it is reported as
 * one, with the words that say which happened.
 */
static int read_line(int fd, ncfg_proto_framer_t *framer, const char **line_out,
    size_t *length_out, char *err, size_t err_size)
{
	for (;;) {
		char    bytes[4096];
		ssize_t got;

		switch (ncfg_proto_framer_next(framer, line_out, length_out, err, err_size)) {
		case NCFG_PROTO_LINE:
			return 1;
		case NCFG_PROTO_LINE_FAILED:
			return 0;
		case NCFG_PROTO_LINE_INCOMPLETE:
		default:
			break;
		}
		got = recv(fd, bytes, sizeof(bytes), 0);
		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			ncfg_error_set(err, err_size, "cannot read the answer: %s",
			    strerror(errno));
			return 0;
		}
		if (got == 0) {
			if (!ncfg_proto_framer_finish(framer, err, err_size)) {
				return 0;
			}
			ncfg_error_set(err, err_size,
			    "the daemon closed the connection without answering");
			return 0;
		}
		if (!ncfg_proto_framer_add(framer, bytes, (size_t)got, err, err_size)) {
			return 0;
		}
	}
}

/*
 * Say what the daemon said, where a failed send means it had already spoken.
 *
 * **A refusal arrives before the request goes out**, and a client that reported
 * the write error would lose it. The daemon's connection cap answers on accept
 * -- "too many connections, 64 are open" -- and then closes, so the write lands
 * on a closed socket and fails with `EPIPE` while the sentence explaining why
 * is already sitting in this process's own receive buffer, unread. Measured:
 * with the cap reached, `ncfg reload` said `cannot send: Broken pipe`, which
 * sends the reader looking for a crashed daemon. Decision 0183.
 *
 * The write error is kept where nothing was said, because then it is the whole
 * story.
 */
static void what_it_said_instead(int fd, int why, char *err, size_t err_size)
{
	ncfg_proto_framer_t  framer;
	const char          *line = NULL;
	size_t               length = 0;
	char                 ignored[NCFG_ERROR_MAX];
	ncfg_proto_message_t message;

	ncfg_error_set(err, err_size, "cannot send: %s", strerror(why));
	ncfg_proto_framer_init(&framer);
	if (read_line(fd, &framer, &line, &length, ignored, sizeof(ignored)) &&
	    ncfg_proto_response_read(line, length, &message, ignored, sizeof(ignored))) {
		if (message.kind == NCFG_PROTO_MESSAGE_RESPONSE &&
		    message.u.response.kind == NCFG_PROTO_RESP_ERROR) {
			char said[NCFG_ERROR_MAX];

			ncfg_error_set(err, err_size, "%s",
			    ncfg_cli_text(message.u.response.u.error.message, said, sizeof(said)));
		}
		ncfg_proto_message_free(&message);
	}
	ncfg_proto_framer_free(&framer);
}

static int ask_noting(const char *socket_path, const ncfg_proto_request_t *request,
    ncfg_proto_message_t *out, int *absent, char *err, size_t err_size);

/* Another node of the estate, by its key, or NULL for this machine's daemon. */
static const char *through_host;

void ncfg_cli_ask_through(const char *host)
{
	through_host = host;
}

int ncfg_cli_print_propagated(const char *rows)
{
	unsigned long total = 0;
	unsigned long answered = 0;
	unsigned long carried = 0;
	unsigned long elsewhere = 0;
	const char   *at;
	char         *end;
	int           more = 0;

	if (!rows || strncmp(rows, "ok ", 3) != 0) {
		return 0;
	}
	total = strtoul(rows + 3, &end, 10);
	at = end;
	answered = strtoul(at, &end, 10);
	at = end;
	while (*at == ' ') {
		const char *row = ++at;
		const char *stop = strchr(row, ' ');
		size_t      length = stop ? (size_t)(stop - row) : strlen(row);
		const char *colon = memchr(row, ':', length);

		if (row[0] == '+') {
			more = 1;
			ncfg_out_writef("and %.*s more, not listed\n", (int)(length - 1u), row + 1);
		} else if (colon) {
			ncfg_out_writef("%.*s  %.*s\n", (int)(colon - row), row,
			    (int)(length - (size_t)(colon - row) - 1u), colon + 1);
			if ((size_t)(colon - row) + 3u == length && memcmp(colon + 1, "ok", 2) == 0) {
				carried++;
			} else if ((size_t)(colon - row) + 8u == length &&
			    memcmp(colon + 1, "unknown", 7) == 0) {
				elsewhere++; /* a host with no netcfgd: the caller's own fuzznetd, say */
			}
		}
		at = row + length;
	}
	ncfg_out_writef("%lu of %lu netcfgd node(s) carried it out (%lu of %lu host(s) answered, "
	                "%lu serving no netcfgd)\n", carried, total - elsewhere, answered, total,
	    elsewhere);
	return total > elsewhere && carried == total - elsewhere && !more;
}

int ncfg_cli_asking_elsewhere(void)
{
	return through_host != NULL;
}

const char *ncfg_cli_asking_host(void)
{
	return through_host;
}

static void say_waiting(void *context, unsigned seconds)
{
	(void)context;
	if (seconds == 5u) {
		(void)fprintf(stderr, "ncfg: waiting to reach it again after the change\n");
	}
}

/*
 * Many hosts, each waiting to hear from this one (0343): said to all of them a
 * few times over, since one that has not applied it yet, or is heard for the
 * first time, asks to be told again. One that is never reached undoes it by
 * itself, which its row cannot show.
 */
static int every_row_ok(const char *rows)
{
	const char *colon;

	for (colon = strchr(rows, ':'); colon; colon = strchr(colon + 1, ':')) {
		const size_t length = strcspn(colon + 1, " \n");

		if (!(length == 2u && strncmp(colon + 1, "ok", 2u) == 0) &&
		    !(length == 7u && strncmp(colon + 1, "unknown", 7u) == 0)) {
			return 0;
		}
	}
	return 1;
}

static int settle_many(const char *socket)
{
	const struct timespec pause = { 1, 0 };
	char                  rows[2048];
	char                  line[64];
	char                  err[NCFG_ERROR_MAX];
	unsigned              times;

	rows[0] = '\0';
	for (times = 1; times <= 12u; times++) {
		(void)nanosleep(&pause, NULL);
		ncfg_fuzznet_reached_line(line, sizeof(line));
		if (ncfg_fuzznet_do_many(socket, through_host, line, rows, sizeof(rows), err,
		        sizeof(err)) && every_row_ok(rows)) {
			return 1;
		}
	}
	(void)fprintf(stderr, "ncfg: not every host said that the change stands; one that did not "
	    "hear from this machine puts back what it had within a minute: %.200s\n", rows);
	return 0;
}

/* A request may carry a credential on its way to the store. */
static void request_free(ncfg_buf_t *line)
{
	if (line->data) {
		explicit_bzero(line->data, line->capacity);
	}
	ncfg_buf_free(line);
}

/*
 * The request asked of another node (0312, 10.694): its socket's own line, as
 * `rrpc ask at HOST`, through this user's host, and the answer read as
 * that node's socket would have written it. Nothing about the transport shows
 * past this function, so every verb asking the daemon asks that node instead.
 */
static int ask_elsewhere(const ncfg_proto_request_t *request, ncfg_proto_message_t *out,
    char *err, size_t err_size)
{
	ncfg_buf_t line;
	char       socket[1100];
	char      *answer = NULL;
	size_t     length = 0;
	int        read_it;
	int        writes;
	int        settles = 0;

	if (!ncfg_fuzznet_at_socket(socket, sizeof(socket))) {
		ncfg_error_set(err, err_size, "this user's host socket path does not fit");
		return 0;
	}
	ncfg_buf_init(&line, NCFG_PROTO_MAX_LINE);
	if (!ncfg_proto_request_write(request, &line, err, err_size)) {
		request_free(&line);
		return 0;
	}
	while (line.length && line.data[line.length - 1u] == '\n') {
		line.data[--line.length] = '\0';
	}
	/*
	 * **Many hosts** (10.708): fuzznet's propagation, which reports each host
	 * as ok, failed and the rest and carries no answer. There is no single
	 * response to hand the verb back -- `apply` expects a journal, `reload`
	 * an `ok` -- and a made-up `ok` would let `reload` print "reloaded" over
	 * two hosts that failed. So the table is the whole output, and the
	 * program ends here: 0 where every host carried the request out.
	 */
	if (ncfg_fuzznet_target_is_many(through_host)) {
		char rows[2048];
		int  every;
		int  stands;

		if (ncfg_fuzznet_request_writes(ncfg_buf_text(&line))) {
			char first[64];

			ncfg_fuzznet_reached_line(first, sizeof(first));
			(void)ncfg_fuzznet_do_many(socket, through_host, first, rows, sizeof(rows), err,
			    err_size);
		}
		read_it = ncfg_fuzznet_do_many(socket, through_host, ncfg_buf_text(&line), rows,
		    sizeof(rows), err, err_size);
		stands = !read_it || !ncfg_fuzznet_request_writes(ncfg_buf_text(&line)) ||
		    settle_many(socket);
		request_free(&line);
		if (!read_it) {
			return 0;
		}
		every = ncfg_cli_print_propagated(rows);
		(void)fflush(stdout);
		exit(every && stands ? NCFG_CLI_EXIT_OK : NCFG_CLI_EXIT_FAILED);
	}
	writes = ncfg_fuzznet_request_writes(ncfg_buf_text(&line));
	if (writes) {
		const ncfg_settles_t how = ncfg_fuzznet_settles_at(socket, through_host, err, err_size);

		if (how == NCFG_SETTLES_UNREACHED) {
			request_free(&line);
			return 0;
		}
		settles = how == NCFG_SETTLES;
	}
	read_it = ncfg_fuzznet_ask_at(socket, through_host, ncfg_buf_text(&line), &answer, &length,
	    err, err_size);
	request_free(&line);
	if (!read_it) {
		return 0;
	}
	read_it = ncfg_proto_response_read(answer, length, out, err, err_size);
	free(answer);
	if (read_it && settles && out->kind == NCFG_PROTO_MESSAGE_RESPONSE &&
	    out->u.response.kind == NCFG_PROTO_RESP_OK) {
		switch (ncfg_fuzznet_settle_at(socket, through_host, say_waiting, NULL, err, err_size)) {
		case NCFG_SETTLED_KEPT:
			break;
		case NCFG_SETTLED_PERSONS:
			/* A window the request itself asked for is told by who asked. */
			if (!(request->kind == NCFG_PROTO_REQ_CONFIG_PUT && request->u.put.confirm.present) &&
			    !(request->kind == NCFG_PROTO_REQ_CONFIG_RESTORE &&
			        request->u.restore.confirm.present)) {
				(void)fprintf(stderr, "ncfg: that host has `confirm` set, so it undoes this unless "
				    "`ncfg confirm --at` keeps it\n");
			}
			break;
		case NCFG_SETTLED_LOST:
		default:
			ncfg_proto_message_free(out);
			return 0;
		}
	}
	return read_it;
}

/*
 * Whether a daemon holds `run_dir`'s instance lock (ncfg_main_only_one_here):
 * one is running there, whether or not it answers yet.
 *
 * **Read from /proc/locks rather than by trying the lock.** A shared lock
 * taken to find out, however briefly, is one a daemon starting at that moment
 * meets with its non-blocking exclusive one -- and it refuses to start,
 * "another netcfgd is running". So this looks and touches nothing: a FLOCK
 * WRITE lock on the lock file's device and inode. Anything unreadable is "no",
 * which is the answer ncfg gave before it asked.
 */
static int daemon_holds_lock(const char *run_dir)
{
	char        path[NCFG_CLI_TEXT_MAX + 16u];
	char        line[256];
	char        want[64];
	struct stat lock;
	FILE       *locks;
	int         held = 0;

	if (snprintf(path, sizeof(path), "%s/netcfgd.lock", run_dir) >= (int)sizeof(path) ||
	    stat(path, &lock) != 0) {
		return 0;
	}
	(void)snprintf(want, sizeof(want), "%02x:%02x:%llu", major(lock.st_dev), minor(lock.st_dev),
	    (unsigned long long)lock.st_ino);
	locks = fopen("/proc/locks", "re");
	if (!locks) {
		return 0;
	}
	while (!held && fgets(line, sizeof(line), locks)) {
		char kind[16], advice[16], mode[16], where[64];

		if (sscanf(line, "%*s %15s %15s %15s %*s %63s", kind, advice, mode, where) == 4 &&
		    strcmp(kind, "FLOCK") == 0 && strcmp(mode, "WRITE") == 0 &&
		    strcmp(where, want) == 0) {
			held = 1;
		}
	}
	(void)fclose(locks);
	return held;
}

/*
 * **A daemon that is starting is waited for, not reported missing.** On a
 * machine a router's size the daemon answers a few seconds after it starts,
 * while its node opens (project.md 10.872), and `ncfg` asked in that window
 * said it could not reach a daemon at the control socket -- which a daemon
 * with a node never binds -- and that the daemon "has to be running", while it
 * was. A button script or a hotplug hook run at boot is in exactly that window.
 *
 * So where nothing answered and nothing ran, but the run directory's lock is
 * held, wait up to ten seconds for the fuzznet face or the control socket to
 * appear, and ask again. Only then: anything that may have run is never asked
 * twice, and a run directory nobody holds fails at once, as before. Only for
 * a request that would otherwise fail; one that can do the work itself falls
 * back at once, as it always did (ncfg_cli_ask_if_there).
 */
static int ask_waiting(const char *socket_path, const ncfg_proto_request_t *request,
    ncfg_proto_message_t *out, int *absent, char *err, size_t err_size)
{
	char run_dir[NCFG_CLI_TEXT_MAX];
	char face[NCFG_CLI_TEXT_MAX + 16u];
	int  missing = 0;
	int  asked;
	int  looked;

	asked = ask_noting(socket_path, request, out, &missing, err, err_size);
	if (asked || !missing || through_host ||
	    !ncfg_fuzznet_run_dir_of(socket_path, run_dir, sizeof(run_dir)) ||
	    !daemon_holds_lock(run_dir)) {
		if (absent) {
			*absent = missing;
		}
		return asked;
	}
	(void)snprintf(face, sizeof(face), "%s/fuzznet.sock", run_dir);
	for (looked = 0; looked < 100; looked++) {
		const struct timespec tenth = { 0, 100000000L };

		if (access(face, F_OK) == 0 || access(socket_path, F_OK) == 0) {
			break;
		}
		(void)nanosleep(&tenth, NULL);
	}
	missing = 0;
	asked = ask_noting(socket_path, request, out, &missing, err, err_size);
	if (!asked && missing) {
		size_t used = strlen(err);

		(void)snprintf(err + used, err_size - used,
		    "\nnetcfgd is running on %s -- it holds netcfgd.lock -- but opened "
		    "neither its fuzznet face nor its control socket within ten seconds",
		    run_dir);
	}
	if (absent) {
		*absent = missing;
	}
	return asked;
}

int ncfg_cli_ask(const char *socket_path, const ncfg_proto_request_t *request,
    ncfg_proto_message_t *out, char *err, size_t err_size)
{
	return ask_waiting(socket_path, request, out, NULL, err, err_size);
}

int ncfg_cli_ask_if_there(const char *socket_path, const ncfg_proto_request_t *request,
    ncfg_proto_message_t *out, int *absent, char *err, size_t err_size)
{
	/* **Waited for only by a caller that cannot do the work itself**, which
	 * says so by passing no `absent`. One that passes it falls back at once
	 * where no daemon answers, so nothing fails for want of one -- and a
	 * daemon whose fuzznet face is not in its run directory (a `--socket`
	 * named elsewhere) is never found here at all, so a wait would cost every
	 * such `ncfg status` ten seconds and then fall back anyway, measured in
	 * c/tests/node_ram_host.sh. */
	if (!absent) {
		return ask_waiting(socket_path, request, out, NULL, err, err_size);
	}
	*absent = 0;
	return ask_noting(socket_path, request, out, absent, err, err_size);
}

static int ask_noting(const char *socket_path, const ncfg_proto_request_t *request,
    ncfg_proto_message_t *out, int *absent, char *err, size_t err_size)
{
	ncfg_proto_framer_t framer;
	ncfg_buf_t          line;
	const char         *answer = NULL;
	size_t              length = 0;
	char                run_dir[NCFG_CLI_TEXT_MAX];
	char                refused[NCFG_ERROR_MAX] = "";
	int                 fd;
	int                 read_it;

	if (through_host) {
		return ask_elsewhere(request, out, err, err_size);
	}
	ncfg_buf_init(&line, NCFG_PROTO_MAX_LINE);
	if (!ncfg_proto_request_write(request, &line, err, err_size)) {
		request_free(&line);
		return 0;
	}
	/*
	 * **This machine's daemon over fuzznet** (0309, 10.712), and the control
	 * socket only where the request cannot have run: a failure that may have
	 * stops here, since the socket would run it a second time.
	 */
	if (ncfg_fuzznet_run_dir_of(socket_path, run_dir, sizeof(run_dir))) {
		char  *reply = NULL;
		size_t reply_length = 0;
		int    nothing_ran = 0;
		size_t whole = line.length;
		char   why[NCFG_ERROR_MAX];

		while (whole && line.data[whole - 1u] == '\n') {
			line.data[--whole] = '\0';
		}
		if (ncfg_fuzznet_ask_here(run_dir, ncfg_buf_text(&line), &reply, &reply_length,
		        &nothing_ran, why, sizeof(why))) {
			request_free(&line);
			read_it = ncfg_proto_response_read(reply, reply_length, out, err, err_size);
			free(reply);
			return read_it;
		}
		if (!nothing_ran) {
			request_free(&line);
			ncfg_error_set(err, err_size, "%s", why);
			return 0;
		}
		line.data[whole] = '\n';
		if (ncfg_fuzznet_says_may_not(why)) {
			(void)snprintf(refused, sizeof(refused), "%s", why);
		}
	}
	fd = connect_to(socket_path, absent, err, err_size);
	if (fd < 0) {
		request_free(&line);
		/* It runs and refused, so what was missing is a right and no socket. */
		if (refused[0] != '\0') {
			if (absent) {
				*absent = 0;
			}
			ncfg_error_set(err, err_size, "%s", refused);
		}
		return 0;
	}
	if (!send_all(fd, ncfg_buf_text(&line), line.length)) {
		what_it_said_instead(fd, errno, err, err_size);
		request_free(&line);
		close(fd);
		return 0;
	}
	request_free(&line);

	ncfg_proto_framer_init(&framer);
	read_it = read_line(fd, &framer, &answer, &length, err, err_size) &&
	    ncfg_proto_response_read(answer, length, out, err, err_size);
	ncfg_proto_framer_free(&framer);
	close(fd);
	return read_it;
}

/*
 * One line per event on a monitor stream.
 *
 * The five sentences themselves are `ncfg_cli_event_text`'s, not a second copy
 * of them -- the TUI needs the same text in a buffer and two lists of one
 * thing have drifted in this tree before.
 *
 * **What is not shared is the passthrough, and that is deliberate.** An event
 * this build does not recognise is printed whole rather than refused, so that
 * a newer daemon does not make an older `ncfg monitor` useless for the events
 * it does understand -- and "whole" means up to `NCFG_PROTO_MAX_LINE`, which
 * is a megabyte. `ncfg_cli_event_text` composes into a caller's buffer, so
 * routing that case through it would have quietly cut the line to whatever the
 * buffer was: the one arm whose entire purpose is not to lose anything would
 * have been the one that lost the most. So the recognised kinds go through the
 * shared renderer and the raw line is still streamed.
 *
 * The buffer holds the longest bounded sentence: `drift` is three
 * `NCFG_CLI_TEXT_MAX` fields and a dozen characters of frame.
 */
void ncfg_cli_print_event(const ncfg_proto_event_t *event, const char *raw, size_t raw_length)
{
	char text[4u * NCFG_CLI_TEXT_MAX];

	if (!event || event->kind >= NCFG_PROTO_EVENT_COUNT) {
		ncfg_out_writef("%.*s\n", (int)raw_length, raw ? raw : "");
		return;
	}
	ncfg_out_writef("%s\n", ncfg_cli_event_text(event, raw, raw_length, text, sizeof(text)));
}

/* One event's line, as `ncfg monitor` shows it. */
static void stream_print(const char *answer, size_t length, int json)
{
	ncfg_proto_message_t message;
	char                 err[NCFG_ERROR_MAX];

	if (json) {
		/*
		 * The line as it arrived, decoded by nobody. See `cli_internal.h`: a
		 * monitor is the one verb whose argument for existing is that it does
		 * not swallow what it cannot name, and a rendering from
		 * `ncfg_proto_event_t` would drop every member this build has never
		 * heard of. It is not even parsed first -- a line that will not decode
		 * is a line a newer daemon sent.
		 */
		ncfg_cli_print_event(NULL, answer, length);
		return;
	}
	if (ncfg_proto_response_read(answer, length, &message, err, sizeof(err))) {
		if (message.kind == NCFG_PROTO_MESSAGE_EVENT) {
			ncfg_cli_print_event(&message.u.event, answer, length);
		} else if (message.kind == NCFG_PROTO_MESSAGE_RESPONSE &&
		    message.u.response.kind == NCFG_PROTO_RESP_EVENT) {
			ncfg_cli_print_event(&message.u.response.u.event, answer, length);
		} else {
			ncfg_cli_print_event(NULL, answer, length);
		}
		ncfg_proto_message_free(&message);
	} else {
		/* A line this build cannot decode is still shown. A monitor that refused
		 * to parse an event a newer daemon sent would be useless for the ones it
		 * does understand. */
		ncfg_cli_print_event(NULL, answer, length);
	}
}

int ncfg_cli_stream(const char *socket_path, int json, char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_framer_t  framer;
	ncfg_buf_t           line;
	ncfg_fuzznet_events_t events;
	char                 run_dir[NCFG_CLI_TEXT_MAX];
	char                 why[NCFG_ERROR_MAX];
	int                  fd;
	int                  held = 0;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_MONITOR;

	ncfg_buf_init(&line, NCFG_PROTO_MAX_LINE);
	if (!ncfg_proto_request_write(&request, &line, err, err_size)) {
		ncfg_buf_free(&line);
		return 0;
	}
	/* Fuzznet's stream first (0309, 10.732), and the control socket for a caller
	 * it will not hold. */
	fd = -1;
	why[0] = '\0';
	run_dir[0] = '\0';
	if (ncfg_fuzznet_run_dir_of(socket_path, run_dir, sizeof(run_dir))) {
		fd = ncfg_fuzznet_events_hold(run_dir, why, sizeof(why));
	} else {
		run_dir[0] = '\0';
	}
	if (fd >= 0) {
		held = 1;
		ncfg_fuzznet_events_begin(&events, run_dir);
	} else {
		fd = connect_to(socket_path, NULL, err, err_size);
		if (fd < 0 && run_dir[0]) {
			char tick_why[NCFG_ERROR_MAX];

			fd = ncfg_fuzznet_events_tick(run_dir, tick_why, sizeof(tick_why));
			if (fd >= 0) {
				held = 1;
				ncfg_fuzznet_events_begin(&events, run_dir);
			}
		}
		if (fd < 0) {
			if (strstr(why, "would not hold")) {
				ncfg_error_set(err, err_size, "%s", why);
			}
			ncfg_buf_free(&line);
			return 0;
		}
	}
	if (!held && !send_all(fd, ncfg_buf_text(&line), line.length)) {
		what_it_said_instead(fd, errno, err, err_size);
		ncfg_buf_free(&line);
		close(fd);
		return 0;
	}
	ncfg_buf_free(&line);

	ncfg_proto_framer_init(&framer);
	for (;;) {
		const char          *answer = NULL;
		size_t               length = 0;

		if (!read_line(fd, &framer, &answer, &length, err, err_size)) {
			/*
			 * The daemon stopping is how a monitor ends, and the reader
			 * distinguishes that from a broken stream by its sentence. Both
			 * arrive here as a failure, so the ordinary end is recognised and
			 * reported as success -- a client that called a closed connection
			 * an error would tell an operator the daemon had failed when it
			 * had merely gone away (section 10, item 4).
			 */
			int ended = strstr(err, "without answering") != NULL;

			ncfg_proto_framer_free(&framer);
			close(fd);
			if (held) {
				ncfg_fuzznet_events_end(&events);
			}
			if (ended) {
				err[0] = '\0';
				return 1;
			}
			return 0;
		}
		if (held) {
			char        copy[256];
			const char *taken = NULL;
			size_t      taken_length = 0;

			(void)snprintf(copy, sizeof(copy), "%.*s", (int)length, answer);
			ncfg_fuzznet_events_heard(&events, copy);
			while (ncfg_fuzznet_events_take(&events, &taken, &taken_length)) {
				stream_print(taken, taken_length, json);
			}
			continue;
		}
		stream_print(answer, length, json);
	}
}
