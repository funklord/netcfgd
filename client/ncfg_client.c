/*
 * ncfg_client.c -- the connection described in ncfg_client.h.
 */
#include "ncfg_client.h"
#include "ncfg_fuzznet.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* The daemon's compiled-in default, and the one `ncfg` resolves to. Kept as a
 * literal rather than read from anywhere: it is part of the installed layout,
 * and a client that guessed differently would silently talk to nothing. */
#define NCFG_DEFAULT_RUN_DIR "/run/netcfgd"
#define NCFG_SOCKET_NAME     "netcfgd.sock"

/* A response is a line, and a status on a busy router is the largest of them:
 * every link, address, route and backend. A megabyte is far past that and is
 * still a bound -- without one, a peer that never sends a newline is a client
 * that grows until it is killed. */
#define NCFG_LINE_MAX (1024u * 1024u)

struct ncfg_client {
	int    fd;
	char   path[108]; /* sun_path is 108 on Linux, so a longer one cannot be
	           * connected to anyway and is refused when it is set */
	char  *buffer;    /* what has been read and not yet consumed */
	size_t length;
	size_t capacity;
	/* Set when the socket, rather than the daemon, is what failed. See
	 * `ncfg_client_broken`. */
	int    broken;
	/* When the status may next be asked over fuzznet, after it failed: a
	 * fuzznet that holds its socket and never answers would otherwise cost
	 * every refresh its whole wait. */
	time_t fuzznet_after;
	/* Another node of the estate, by its key, where this client asks that
	 * node rather than a socket (10.698); "" for a socket. `fd` is -1 then. */
	char   at[65];
	/* Called while that node is waited for after a change (0343). */
	void (*waiting)(void *context, unsigned seconds);
	void  *waiting_context;
	int    busy; /* in a request that is waiting, where `waiting` may ask again */
	/* The way to `at`, fixed when it was opened for another thread (10.1110);
	 * "" where each request looks it up in this process's shared record. */
	char   route[1100];
	int    route_via_root;
	/* While a run of reads holds one status (`ncfg_client_hold_status`): the
	 * status they share once read, and how many asks it answered. */
	int              holding_status;
	ncfg_json_doc_t *held_status;
	unsigned         held_answers;
	ncfg_json_doc_t *held_show; /* the document, held the same way */
};

unsigned ncfg_client_hold_status(ncfg_client_t *client, int hold)
{
	unsigned answered;

	if (!client) {
		return 0;
	}
	answered = client->held_answers;
	ncfg_json_free(client->held_status);
	client->held_status = NULL;
	ncfg_json_free(client->held_show);
	client->held_show = NULL;
	client->held_answers = 0;
	client->holding_status = hold != 0;
	return answered;
}

void ncfg_client_set_route(ncfg_client_t *client, const char *socket, int via_root)
{
	if (client && client->at[0]) {
		(void)snprintf(client->route, sizeof(client->route), "%s", socket ? socket : "");
		client->route_via_root = socket && *socket && via_root;
	}
}

void ncfg_client_set_waiting(ncfg_client_t *client,
    void (*waiting)(void *context, unsigned seconds), void *context)
{
	if (client) {
		client->waiting = waiting;
		client->waiting_context = context;
	}
}

static void set_error(char *err, size_t err_size, const char *format, ...)
{
	va_list args;

	if (!err || !err_size) {
		return;
	}
	va_start(args, format);
	vsnprintf(err, err_size, format, args);
	va_end(args);
}

const char *ncfg_client_default_socket(void)
{
	static char path[sizeof(((struct ncfg_client *)0)->path)];
	const char *run_dir = getenv("NCFG_RUN_DIR");

	if (!run_dir || !*run_dir) {
		run_dir = NCFG_DEFAULT_RUN_DIR;
	}
	int written = snprintf(path, sizeof(path), "%s/%s", run_dir, NCFG_SOCKET_NAME);
	if (written < 0 || (size_t)written >= sizeof(path)) {
		/* A run directory long enough to overflow sun_path cannot be
		 * connected to by anybody, so returning the default is more
		 * useful than returning a truncation that would fail obscurely. */
		snprintf(path, sizeof(path), "%s/%s", NCFG_DEFAULT_RUN_DIR, NCFG_SOCKET_NAME);
	}
	return path;
}

/*
 * A connected descriptor, or -1 with `err` said properly.
 *
 * Separate from ncfg_client_open because a monitor connects to the same daemon
 * for the same reasons and must fail with the same sentence -- two copies of
 * this would be two diagnostics for one problem, and the second one would be
 * the one that never got the path put into it.
 */
static int connect_socket(const char *socket_path, char *err, size_t err_size)
{
	struct sockaddr_un address;

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	if (strlen(socket_path) >= sizeof(address.sun_path)) {
		set_error(err, err_size, "the socket path is longer than a unix socket allows: %s",
		      socket_path);
		return -1;
	}
	strcpy(address.sun_path, socket_path);

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		set_error(err, err_size, "cannot make a socket: %s", strerror(errno));
		return -1;
	}
	if (connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
		int failed = errno;

		/* The path is in the message on purpose. "Connection refused"
		 * alone sends the reader looking for a network problem, when the
		 * answer is nearly always that netcfgd is not running or that
		 * this client is looking in the wrong run directory.
		 *
		 * EACCES is the one that is *not* that, and asking "is the daemon
		 * running?" for it is actively wrong: the daemon is running and
		 * refusing, and the reader is sent to systemctl and the journal
		 * for a problem that is in a config file. The socket's mode
		 * follows `global { control { ... } }`, every tier of which
		 * defaults to root, so this is what a desktop client meets on a
		 * default install (0118). Section 2.1 already makes the daemon
		 * complain about the same mismatch from its side and calls it a
		 * lie that costs an afternoon to diagnose; this is that afternoon
		 * from the client's side.
		 */
		if (failed == EACCES || failed == EPERM) {
			set_error(err, err_size,
			      "not allowed to talk to netcfgd at %s: %s. The socket's mode "
			      "follows `global { control { ... } }`, and every tier "
			      "defaults to root -- so this is a permission policy rather "
			      "than a daemon that is not running",
			      socket_path, strerror(failed));
		} else {
			/* **It asked the reader a question it can answer itself.**
			 * "Is the daemon running?" is the right question and the
			 * wrong sentence: the answer is no -- nothing else produces
			 * ENOENT on a socket path netcfgd creates at startup -- and
			 * the reader is left to work out what to type. Reported by
			 * an operator who had just installed the package: "netcfgd-gui
			 * says it is not running as usual ... I always have to mess
			 * around to start it when NM is running."
			 *
			 * Both remedies, because there are two states and this
			 * cannot tell them apart without asking an init system it
			 * is not allowed to depend on. A machine where netcfgd is
			 * merely unstarted wants the first; one where another daemon
			 * still holds the interfaces wants the second, which stops
			 * that daemon before starting this one. Naming only the
			 * first sends somebody to `systemctl start` on a machine
			 * NetworkManager owns, which is exactly the messing around.
			 *
			 * No guess at which. A stale `/run/NetworkManager` outlives
			 * the daemon that made it, so a directory is a proxy that
			 * would name the wrong cause with the authority of a
			 * diagnosis.
			 *
			 * Where systemd does not run, the second is the whole
			 * answer: it starts netcfgd by whatever runs the services
			 * there, and a `systemctl` line is one nobody can type
			 * (project.md 10.966). */
			if (access("/run/systemd/system", F_OK) == 0) {
				set_error(err, err_size,
				      "cannot reach netcfgd at %s: %s -- netcfgd is not running. "
				      "Start it with `sudo systemctl enable --now netcfgd`, or "
				      "with `sudo netcfgd_select.sh netcfgd` if another network "
				      "daemon still has this machine (that stops and masks it "
				      "first)",
				      socket_path, strerror(failed));
			} else {
				set_error(err, err_size,
				      "cannot reach netcfgd at %s: %s -- netcfgd is not running. "
				      "Start it with `sudo netcfgd_select.sh netcfgd`, which also "
				      "stops any other network daemon that has this machine",
				      socket_path, strerror(failed));
			}
		}
		close(fd);
		return -1;
	}
	return fd;
}

/* Whether the daemon named by `socket_path` answers on its fuzznet socket, in the
 * same run directory. Any reply will do: a refusal is still somebody there. */
static int fuzznet_serves(const char *socket_path)
{
	char run_dir[sizeof(((ncfg_client_t *)0)->path)];
	char socket[1100];
	char reply[256];
	char why[256];
	int  silent = 0;

	return ncfg_fuzznet_run_dir_of(socket_path, run_dir, sizeof(run_dir)) &&
	    ncfg_fuzznet_daemon_socket(run_dir, socket, sizeof(socket)) &&
	    ncfg_fuzznet_ask(socket, "status", reply, sizeof(reply), 2000, &silent, why,
	        sizeof(why));
}

ncfg_client_t *ncfg_client_open(const char *socket_path, char *err, size_t err_size)
{
	if (err && err_size) {
		err[0] = '\0';
	}
	if (!socket_path || !*socket_path) {
		socket_path = ncfg_client_default_socket();
	}

	/* **The control socket is not needed to open** (0309): a daemon that answers
	 * on its fuzznet socket is reached there, and the fallback below it simply
	 * is not there. Asked only after the connect failed, so the sentence that
	 * names the remedy is still the one a stopped daemon gets. */
	int fd = connect_socket(socket_path, err, err_size);
	if (fd < 0 && !fuzznet_serves(socket_path)) {
		return NULL;
	}
	if (fd < 0 && err && err_size) {
		err[0] = '\0';
	}

	ncfg_client_t *client = calloc(1, sizeof(*client));
	if (!client) {
		set_error(err, err_size, "out of memory");
		if (fd >= 0) {
			close(fd);
		}
		return NULL;
	}
	client->fd = fd;
	snprintf(client->path, sizeof(client->path), "%s", socket_path);
	return client;
}

ncfg_client_t *ncfg_client_open_at(const char *host, char *err, size_t err_size)
{
	size_t at;

	if (err && err_size) {
		err[0] = '\0';
	}
	for (at = 0; host && host[at]; at++) {
		if (!((host[at] >= '0' && host[at] <= '9') || (host[at] >= 'a' && host[at] <= 'f'))) {
			break;
		}
	}
	if (!host || at != 64u || host[at] != '\0') {
		set_error(err, err_size, "a node is its key, 64 lower-case hex digits");
		return NULL;
	}
	ncfg_client_t *client = calloc(1, sizeof(*client));
	if (!client) {
		set_error(err, err_size, "out of memory");
		return NULL;
	}
	client->fd = -1;
	memcpy(client->at, host, 65u);
	return client;
}

const char *ncfg_client_node(const ncfg_client_t *client)
{
	return client && client->at[0] ? client->at : NULL;
}

void ncfg_client_close(ncfg_client_t *client)
{
	if (!client) {
		return;
	}
	if (client->fd >= 0) {
		close(client->fd);
	}
	ncfg_json_free(client->held_status);
	ncfg_json_free(client->held_show);
	free(client->buffer);
	free(client);
}

const char *ncfg_client_socket_path(const ncfg_client_t *client)
{
	return client ? client->path : "";
}

/* Everything, or a failure. `write` on a socket may write part of a buffer. */
/*
 * `send` with MSG_NOSIGNAL, not `write`.
 *
 * **A plain write to a socket whose peer has gone raises SIGPIPE, whose default
 * disposition is to kill the process.** So `systemctl restart netcfgd` did not
 * give a client an error to report -- it killed it outright, measured at exit
 * status 141, which is 128 + SIGPIPE. The tray and the GUI hold one connection
 * for the life of the window, and neither Qt nor this library installs a
 * handler, so the window simply vanished with no dialog and nothing in a log.
 *
 * The error path this library already wanted is a few lines down --
 * `set_error(..., "cannot send to netcfgd: %s", strerror(errno))` -- and it was
 * unreachable for EPIPE, because the process was dead before `write` returned.
 * MSG_NOSIGNAL makes the send fail with EPIPE instead of signalling, which is
 * what lets that message be printed.
 *
 * Per-call rather than `signal(SIGPIPE, SIG_IGN)` in an initialiser: this is a
 * library, and changing a process-wide disposition on behalf of a program that
 * did not ask is not ours to do. A host application that wants SIGPIPE for its
 * own pipes keeps it.
 */
static int write_all(int fd, const char *data, size_t length)
{
	while (length) {
		ssize_t wrote = send(fd, data, length, MSG_NOSIGNAL);
		if (wrote < 0) {
			if (errno == EINTR) {
				continue;
			}
			return 0;
		}
		data += (size_t)wrote;
		length -= (size_t)wrote;
	}
	return 1;
}

/*
 * One line from the connection, without its newline.
 *
 * The buffer holds whatever arrived past the end of the line, because a daemon
 * that answered two requests quickly may have put both in one read -- and
 * throwing the second away would lose an answer somebody is waiting for.
 */
static char *read_line(ncfg_client_t *client, size_t *length_out, char *err, size_t err_size)
{
	for (;;) {
		/* Guarded on the length rather than trusting memchr with a null
		 * buffer and zero bytes: that is undefined behaviour even though
		 * every implementation returns NULL, and UBSan says so on the
		 * first read of every fresh connection -- which is how this was
		 * found, in the first headless run of the GUI against a real
		 * daemon. */
		char *newline = client->length ? memchr(client->buffer, '\n', client->length)
		                   : NULL;
		if (newline) {
			size_t line_length = (size_t)(newline - client->buffer);
			char *line = malloc(line_length + 1u);
			if (!line) {
				set_error(err, err_size, "out of memory");
				return NULL;
			}
			memcpy(line, client->buffer, line_length);
			line[line_length] = '\0';

			size_t consumed = line_length + 1u;
			memmove(client->buffer, client->buffer + consumed,
			    client->length - consumed);
			client->length -= consumed;
			*length_out = line_length;
			return line;
		}

		if (client->length >= NCFG_LINE_MAX) {
			set_error(err, err_size,
			      "netcfgd sent more than %u bytes with no end of line",
			      NCFG_LINE_MAX);
			/* Whatever is on this socket is not this protocol, and the
			 * bytes already read cannot be put back. A caller that kept
			 * using it would read the tail of one message as the head
			 * of the next. */
			client->broken = 1;
			return NULL;
		}
		if (client->length == client->capacity) {
			size_t next = client->capacity ? client->capacity * 2u : 8192u;
			char *grown = realloc(client->buffer, next);
			if (!grown) {
				set_error(err, err_size, "out of memory");
				return NULL;
			}
			client->buffer = grown;
			client->capacity = next;
		}
		ssize_t got = read(client->fd, client->buffer + client->length,
		           client->capacity - client->length);
		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			set_error(err, err_size, "cannot read from netcfgd: %s", strerror(errno));
			client->broken = 1;
			return NULL;
		}
		if (got == 0) {
			set_error(err, err_size,
			      "netcfgd closed the connection without answering");
			client->broken = 1;
			return NULL;
		}
		client->length += (size_t)got;
	}
}

static ncfg_json_doc_t *request_once(ncfg_client_t *client, const char *request,
                     char *err, size_t err_size)
{
	if (err && err_size) {
		err[0] = '\0';
	}
	if (!client || !request) {
		set_error(err, err_size, "no client");
		return NULL;
	}
	if (strchr(request, '\n')) {
		/* The same refusal netcfgd-proto's codec.rs makes on its side: a
		 * message containing a newline would frame as two. Refusing here
		 * means a bug in a caller is a message rather than a daemon
		 * reading half a request as a whole one. */
		set_error(err, err_size, "a request may not contain a newline");
		return NULL;
	}

	/* **Another node** (10.698): the request asked through this user's
	 * fuzznetd, `rrpc ask at HOST`, and its answer read as that node's socket
	 * would have written it -- a refusal still arrives as a document. Only a
	 * transport that failed makes the client broken, the cue to reopen. */
	if (client->at[0]) {
		char   socket[1100];
		char  *answer = NULL;
		size_t answer_length = 0;
		int    settles = 0;

		int via_root = 0;

		if (client->route[0]) {
			(void)snprintf(socket, sizeof(socket), "%s", client->route);
			via_root = client->route_via_root;
		} else if (!ncfg_fuzznet_route_for(client->at, socket, sizeof(socket), &via_root)) {
			set_error(err, err_size, "this user's host socket path does not fit");
			client->broken = 1;
			return NULL;
		}
		/* Said before it is written, so that the host waits to hear from a
		 * client that will tell it, and from no other (0343). */
		if (ncfg_fuzznet_request_writes(request)) {
			const ncfg_settles_t how = ncfg_fuzznet_settles_at(socket, client->at, err, err_size);

			if (how == NCFG_SETTLES_UNREACHED) {
				client->broken = 1;
				return NULL;
			}
			settles = how == NCFG_SETTLES;
		}
		if (!ncfg_fuzznet_ask_routed(socket, client->at, via_root, request, &answer,
		        &answer_length, err, err_size)) {
			client->broken = 1;
			return NULL;
		}
		char parse_failed[NCFG_ERROR_MAX];
		ncfg_json_doc_t *answered = ncfg_json_parse(answer, answer_length, parse_failed,
		                            sizeof(parse_failed));
		free(answer);
		if (!answered) {
			set_error(err, err_size, "that node sent something this cannot read: %s",
			    parse_failed);
		}
		/* Written there, and not yet known to have left a way back here. */
		if (answered && settles &&
		    ncfg_json_string_equals(answered, ncfg_json_member(answered,
		        ncfg_json_root(answered), "response"), "ok") &&
		    ncfg_fuzznet_settle_at(socket, client->at, client->waiting,
		        client->waiting_context, err, err_size) == NCFG_SETTLED_LOST) {
			ncfg_json_free(answered);
			client->broken = 1;
			return NULL;
		}
		return answered;
	}

	/* **This machine's daemon over fuzznet** (0309, 10.712), and the control
	 * socket only where the request cannot have run: see
	 * `ncfg_fuzznet_ask_here`. A failure that may have run stops here, since
	 * the socket would run it again. */
	time_t now = time(NULL);
	char   run_dir[sizeof(client->path)];
	if ((client->fd < 0 || now >= client->fuzznet_after) &&
	    ncfg_fuzznet_run_dir_of(client->path, run_dir, sizeof(run_dir))) {
		char  *answer = NULL;
		size_t answer_length = 0;
		int    nothing_ran = 0;
		char   why[NCFG_ERROR_MAX];

		if (ncfg_fuzznet_ask_here(run_dir, request, &answer, &answer_length, &nothing_ran, why,
		        sizeof(why))) {
			char parse_failed[NCFG_ERROR_MAX];
			ncfg_json_doc_t *answered = ncfg_json_parse(answer, answer_length, parse_failed,
			                            sizeof(parse_failed));

			free(answer);
			if (!answered) {
				set_error(err, err_size, "netcfgd sent something this cannot read: %s",
				    parse_failed);
			}
			return answered;
		}
		if (!nothing_ran || client->fd < 0) {
			set_error(err, err_size, "%s", why);
			client->broken = 1;
			return NULL;
		}
		client->fuzznet_after = now + 60;
	}

	size_t length = strlen(request);
	if (!write_all(client->fd, request, length) || !write_all(client->fd, "\n", 1)) {
		set_error(err, err_size, "cannot send to netcfgd: %s", strerror(errno));
		client->broken = 1;
		return NULL;
	}

	size_t line_length = 0;
	char *line = read_line(client, &line_length, err, err_size);
	if (!line) {
		return NULL;
	}

	char parse_error[NCFG_ERROR_MAX];
	ncfg_json_doc_t *doc = ncfg_json_parse(line, line_length, parse_error,
	                       sizeof(parse_error));
	free(line);
	if (!doc) {
		set_error(err, err_size, "netcfgd sent something this cannot read: %s",
		      parse_error);
		return NULL;
	}
	return doc;
}

/*
 * **One at a time.** A window keeps itself drawn while another host is waited
 * for, so its own timers run in there and ask; answered, a failure in one marked
 * this client broken, and the window then closed it under the request still
 * using it. Refused without a mark, the next tick asks again (0343).
 */
ncfg_json_doc_t *ncfg_client_request(ncfg_client_t *client, const char *request, char *err,
    size_t err_size)
{
	ncfg_json_doc_t *answer;

	if (client && client->busy) {
		set_error(err, err_size, "waiting for that host after a change");
		return NULL;
	}
	if (client) {
		client->busy = 1;
	}
	/* A change ends what is held: it was read before the change. */
	if (client && (client->held_status || client->held_show) &&
	    ncfg_fuzznet_request_writes(request)) {
		ncfg_json_free(client->held_status);
		client->held_status = NULL;
		ncfg_json_free(client->held_show);
		client->held_show = NULL;
	}
	/* The document as the status (`ncfg_client_status`): a pane's read takes
	 * its reservations, access points and firewall from one. */
	const int shows = client && client->holding_status &&
	    strcmp(request, "{\"request\":\"show\"}") == 0;

	if (shows && client->held_show) {
		answer = ncfg_json_keep(client->held_show);
	} else {
		answer = request_once(client, request, err, err_size);
		if (shows && answer) {
			client->held_show = ncfg_json_keep(answer);
		}
	}
	if (client) {
		client->busy = 0;
	}
	return answer;
}

int ncfg_client_broken(const ncfg_client_t *client)
{
	/* No client is not a broken one: a caller that never opened has nothing
	 * to reopen, and answering "broken" would send it round a reconnect loop
	 * it did not ask for. */
	return client ? client->broken : 0;
}

ncfg_json_doc_t *ncfg_client_hello(ncfg_client_t *client, char *err, size_t err_size)
{
	return ncfg_client_request(client, "{\"request\":\"hello\"}", err, err_size);
}

/*
 * **Over fuzznet first** (0311, doc/journal.md 10.689): the `status` procedure on
 * the fuzznet socket of the daemon whose control socket this is -- the run
 * directory is the same -- judged by its tiers and fuzznet's permit; the
 * control socket where fuzznet does not answer this caller. The document is
 * the same either way, `{"response":"status",...}`, so no caller can tell.
 */
static ncfg_json_doc_t *status_read(ncfg_client_t *client, char *err, size_t err_size);

/*
 * **One status for a run of reads, where one is held** (project.md 10.1122): a
 * pane's read asks for its links, the inventory and the link sets, each read
 * from the status, and across the estate each status is its pages, a call of
 * the host apiece -- 8 of them for a status of 7 KB -- one after another. On a
 * phone's Wi-Fi a call took half a second while the radio dozed, so the links
 * pane's first read asked 24 and took 6 to 12 s. Held, the first status read
 * answers the rest, which is also one status rather than three moments of it.
 */
ncfg_json_doc_t *ncfg_client_status(ncfg_client_t *client, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc;

	if (client && client->holding_status && client->held_status) {
		client->held_answers++;
		return ncfg_json_keep(client->held_status);
	}
	doc = status_read(client, err, err_size);
	if (doc && client && client->holding_status) {
		client->held_status = ncfg_json_keep(doc);
		client->held_answers = 1;
	}
	return doc;
}

static ncfg_json_doc_t *status_read(ncfg_client_t *client, char *err, size_t err_size)
{
	char        run_dir[sizeof(client->path)];
	char        ignored[NCFG_ERROR_MAX];
	char       *json = NULL;
	size_t      length = 0;
	time_t      now = time(NULL);

	/* Only a socket named as a daemon names its own, `<run>/netcfgd.sock`,
	 * says its directory is a run directory: one somewhere else -- a test's
	 * in /tmp -- would send this asking /tmp for a stranger's fuzznet. */
	if (client && !client->at[0] && now >= client->fuzznet_after &&
	    ncfg_fuzznet_run_dir_of(client->path, run_dir, sizeof(run_dir))) {
		ncfg_json_doc_t *doc = NULL;

		if (ncfg_fuzznet_status(run_dir, &json, &length, ignored, sizeof(ignored))) {
			doc = ncfg_json_parse(json, length, ignored, sizeof(ignored));
		}
		free(json);
		if (doc) {
			return doc;
		}
		client->fuzznet_after = now + 60;
	}
	return ncfg_client_request(client, "{\"request\":\"status\"}", err, err_size);
}

ncfg_json_doc_t *ncfg_client_plan(ncfg_client_t *client, char *err, size_t err_size)
{
	return ncfg_client_request(client, "{\"request\":\"plan\"}", err, err_size);
}

const char *ncfg_client_error_message(const ncfg_json_doc_t *doc, size_t *length_out)
{
	uint32_t root = ncfg_json_root(doc);

	if (length_out) {
		*length_out = 0;
	}
	if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, root, "response"), "error")) {
		return NULL;
	}
	return ncfg_json_string(doc, ncfg_json_member(doc, root, "message"), length_out);
}

/* ------------------------------------------------------------------ models
 *
 * One parsed response, turned into the flat structs in the header.
 *
 * Two rules hold everywhere below, and everything else follows from them.
 *
 * A string in a model is a heap copy and is never NULL. An absent member, a
 * null and a number all become "". A model whose strings could be NULL would
 * put a null check in front of every label in every frontend, and the one
 * somebody forgot would be a crash in a screen nobody was looking at. The
 * reader keeps absent and null apart for good reasons (ncfg_json.h says which),
 * but nothing a screen does with a name differs between them, so the
 * distinction is spent here rather than passed on.
 *
 * A conversion that fails frees what it built and leaves the caller's struct
 * zeroed. Handing back a half-built list would mean the free walked an array
 * nobody finished filling, and "sometimes it is safe to free the out parameter"
 * is not a rule a caller can follow.
 */

static char *dup_text(const char *text, size_t length)
{
	char *copy = malloc(length + 1u);

	if (!copy) {
		return NULL;
	}
	if (length) {
		memcpy(copy, text, length);
	}
	copy[length] = '\0';
	return copy;
}

static char *dup_string(const char *text)
{
	return dup_text(text, strlen(text));
}

/*
 * One member as a C string, whether it is there or not.
 *
 * `name` may be NULL, for a list whose shape has no such field at all -- the
 * three note lists share one conversion and differ in exactly that way. NULL
 * comes back only for a failed allocation, which is why every caller checks it
 * and none of them checks for absence.
 */
/*
 * Is this key there at all?
 *
 * **`ncfg_json_member` answers `NCFG_JSON_NONE` for a key that is not there,
 * and that value is `0xffffffff` -- which is true.** So `if (member(...))`
 * reads as "the key is present" and means "always", and the places where
 * presence is itself the answer were all wrong in the same direction: the
 * interface editor's list of keys it cannot express named every key on the
 * list for every interface, so saving was refused on every block that existed.
 * Nothing caught it, because both tests that exercise that dialog open it on
 * an interface the document does not describe -- which returns before the
 * check.
 */
static int has_member(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	return ncfg_json_member(doc, object, name) != NCFG_JSON_NONE;
}

/*
 * A numeric member, as the text a column shows.
 *
 * **Because `member_text` on a number returns the empty string**, which is
 * indistinguishable from a key that is not there -- and for a rule's `table`
 * that blank cell reads as "the main one", which is the single thing it never
 * means. The rules list had shown an empty table column for every rule since
 * it was written, and nothing could see it: the reader was the wrong one, not
 * the value.
 *
 * An absent key stays the empty string, which for a table is honest: an action
 * that stops at the rule consults none.
 */
static char *member_number_text(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	char buffer[24];
	int written;

	if (!has_member(doc, object, name)) {
		return dup_text("", 0);
	}
	written = snprintf(buffer, sizeof(buffer), "%lld",
	    (long long)ncfg_json_int(doc, ncfg_json_member(doc, object, name), 0));
	if (written < 0 || (size_t)written >= sizeof(buffer)) {
		return dup_text("", 0);
	}
	return dup_text(buffer, (size_t)written);
}

static char *member_text(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	size_t length = 0;
	const char *text = NULL;

	if (name) {
		text = ncfg_json_string(doc, ncfg_json_member(doc, object, name), &length);
	}
	if (!text) {
		length = 0;
	}
	return dup_text(text ? text : "", length);
}

/*
 * Safe on a zeroed struct, and leaves one.
 *
 * Both halves are load-bearing: a conversion that ran out of memory calls this
 * on a list it half filled, a caller that never made a request calls it on a
 * struct it only declared, and a caller that frees twice gets nothing. A free
 * that needed to know which case it was in would be a rule somebody forgets on
 * an error path, which is the path nobody tests.
 */
void ncfg_links_free(ncfg_links_t *links)
{
	if (!links) {
		return;
	}
	for (size_t i = 0; i < links->count; i++) {
		free(links->items[i].name);
		free(links->items[i].kind);
		free(links->items[i].mac);
		free(links->items[i].vendor);
		free(links->items[i].model);
		free(links->items[i].driver);
		free(links->items[i].in_use);
		free(links->items[i].duplex);
		free(links->items[i].addresses);
		free(links->items[i].default_via);
		free(links->items[i].network);
		free(links->items[i].category);
		free(links->items[i].master);
		free(links->items[i].parent);
		free(links->items[i].public_key);
		free(links->items[i].delegated);
		free(links->items[i].held_off);
		free(links->items[i].held_off_at);
		for (size_t at = 0; at < links->items[i].route_count; at++) {
			free(links->items[i].routes[at].destination);
			free(links->items[i].routes[at].via);
			free(links->items[i].routes[at].src);
		}
		free(links->items[i].routes);
	}
	free(links->items);
	memset(links, 0, sizeof(*links));
}

static void notes_free(ncfg_note_t *notes, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		free(notes[i].message);
		free(notes[i].interface);
		free(notes[i].detail);
		free(notes[i].remedy);
		free(notes[i].consent);
		free(notes[i].field);
		free(notes[i].desired);
		free(notes[i].observed);
	}
	free(notes);
}

void ncfg_client_plan_free(ncfg_plan_t *plan)
{
	if (!plan) {
		return;
	}
	for (size_t i = 0; i < plan->action_count; i++) {
		free(plan->actions[i].op);
		free(plan->actions[i].interface);
		free(plan->actions[i].field);
		free(plan->actions[i].desired);
		free(plan->actions[i].observed);
	}
	free(plan->actions);
	notes_free(plan->warnings, plan->warning_count);
	notes_free(plan->refusals, plan->refusal_count);
	notes_free(plan->stranded, plan->stranded_count);
	memset(plan, 0, sizeof(*plan));
}

void ncfg_client_journal_free(ncfg_journal_t *journal)
{
	if (!journal) {
		return;
	}
	for (size_t i = 0; i < journal->count; i++) {
		free(journal->items[i].op);
		free(journal->items[i].interface);
		free(journal->items[i].outcome);
		free(journal->items[i].detail);
	}
	free(journal->items);
	memset(journal, 0, sizeof(*journal));
}

void ncfg_event_free(ncfg_event_t *event)
{
	if (!event) {
		return;
	}
	free(event->kind);
	free(event->interface);
	free(event->summary);
	free(event->raw);
	memset(event, 0, sizeof(*event));
}

/*
 * The addresses `status` reports for one interface, joined with ", ".
 *
 * The observation is one flat list keyed by interface rather than a field of
 * each link, so somebody has to do this join. Here rather than in a screen,
 * because otherwise both frontends do it and they disagree about the separator
 * -- which is the shape of mistake this whole layer exists to stop.
 *
 * Quadratic in links times addresses, deliberately. The largest host anyone has
 * pointed this at is a few dozen of each, so it is a few hundred comparisons
 * against a socket round trip, and a hash table here would be more code than
 * the rest of the conversion put together.
 */
/* The prefixes `delegations` lists for one interface, comma-joined. */
static char *join_delegated(const ncfg_json_doc_t *doc, uint32_t delegations, const char *name)
{
	char  *joined = dup_text("", 0);
	size_t length = 0;

	if (!joined) {
		return NULL;
	}
	uint32_t count = ncfg_json_count(doc, delegations);
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, delegations, i);

		if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "interface"), name)) {
			continue;
		}
		uint32_t prefixes = ncfg_json_member(doc, entry, "prefixes");
		uint32_t many = ncfg_json_count(doc, prefixes);
		for (uint32_t at = 0; at < many; at++) {
			size_t      prefix_length = 0;
			const char *prefix = ncfg_json_string(doc, ncfg_json_at(doc, prefixes, at),
			                                      &prefix_length);
			if (!prefix || !prefix_length) {
				continue;
			}
			char *grown = realloc(joined, length + (length ? 2u : 0u) + prefix_length + 1u);
			if (!grown) {
				free(joined);
				return NULL;
			}
			joined = grown;
			if (length) {
				memcpy(joined + length, ", ", 2u);
				length += 2u;
			}
			memcpy(joined + length, prefix, prefix_length);
			length += prefix_length;
			joined[length] = '\0';
		}
	}
	return joined;
}

/* A link's `in_use` lines (10.1041), joined with "; "; "" for none. */
static char *join_in_use(const ncfg_json_doc_t *doc, uint32_t uses)
{
	char  *joined = dup_text("", 0);
	size_t length = 0;

	if (!joined) {
		return NULL;
	}
	uint32_t count = ncfg_json_count(doc, uses);
	for (uint32_t i = 0; i < count; i++) {
		size_t      use_length = 0;
		const char *use = ncfg_json_string(doc, ncfg_json_at(doc, uses, i), &use_length);

		if (!use || !use_length) {
			continue;
		}
		char *grown = realloc(joined, length + (length ? 2u : 0u) + use_length + 1u);
		if (!grown) {
			free(joined);
			return NULL;
		}
		joined = grown;
		if (length) {
			memcpy(joined + length, "; ", 2u);
			length += 2u;
		}
		memcpy(joined + length, use, use_length);
		length += use_length;
		joined[length] = '\0';
	}
	return joined;
}

static char *join_addresses(const ncfg_json_doc_t *doc, uint32_t addresses, const char *name)
{
	char *joined = dup_text("", 0);
	size_t length = 0;

	if (!joined) {
		return NULL;
	}
	uint32_t count = ncfg_json_count(doc, addresses);
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, addresses, i);
		size_t address_length = 0;
		const char *address;

		uint32_t owner = ncfg_json_member(doc, entry, "interface");
		if (!ncfg_json_string_equals(doc, owner, name)) {
			continue;
		}
		address = ncfg_json_string(doc, ncfg_json_member(doc, entry, "address"),
		               &address_length);
		if (!address || !address_length) {
			continue;
		}
		char *grown = realloc(joined, length + (length ? 2u : 0u) + address_length + 1u);
		if (!grown) {
			free(joined);
			return NULL;
		}
		joined = grown;
		if (length) {
			memcpy(joined + length, ", ", 2u);
			length += 2u;
		}
		memcpy(joined + length, address, address_length);
		length += address_length;
		joined[length] = '\0';
	}
	return joined;
}

/*
 * An array of strings, joined with ", ". "" for an absent or empty array.
 *
 * The same answer as `join_addresses` and for the same reason -- a caller that
 * assembles a list itself is one that can assemble it differently from the
 * next caller -- with no filtering to do, because the array is already only
 * what was asked for.
 */
static char *join_strings(const ncfg_json_doc_t *doc, uint32_t array);
static char *routing_domains(const ncfg_json_doc_t *doc, uint32_t array);

/* A rule's address list as written: `KEY_written` where the rule named a
 * host list (10.1005), `KEY` otherwise. */
static char *join_written(const ncfg_json_doc_t *doc, uint32_t entry, const char *key,
    const char *written)
{
	uint32_t found = ncfg_json_member(doc, entry, written);

	if (ncfg_json_count(doc, found) > 0u) {
		return join_strings(doc, found);
	}
	return join_strings(doc, ncfg_json_member(doc, entry, key));
}

/* `globals.control.users` as "NAME TIER[ estate]" joined with ", " (0347). */
static char *grants_text(const ncfg_json_doc_t *doc, uint32_t array)
{
	char *joined = dup_text("", 0);
	size_t length = 0;

	if (!joined) {
		return NULL;
	}
	uint32_t count = ncfg_json_count(doc, array);
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, array, i);
		char *user = member_text(doc, entry, "user");
		char *tier = member_text(doc, entry, "tier");
		int estate = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "estate"), 0);
		size_t more;
		char *grown;

		if (!user || !tier || !user[0]) {
			free(user);
			free(tier);
			continue;
		}
		more = (length ? 2u : 0u) + strlen(user) + 1u + strlen(tier) + (estate ? 7u : 0u);
		grown = realloc(joined, length + more + 1u);
		if (!grown) {
			free(user);
			free(tier);
			free(joined);
			return NULL;
		}
		joined = grown;
		length += (size_t)snprintf(joined + length, more + 1u, "%s%s %s%s", length ? ", " : "",
		    user, tier, estate ? " estate" : "");
		free(user);
		free(tier);
	}
	return joined;
}

static char *join_strings(const ncfg_json_doc_t *doc, uint32_t array)
{
	char *joined = dup_text("", 0);
	size_t length = 0;

	if (!joined) {
		return NULL;
	}
	uint32_t count = ncfg_json_count(doc, array);
	for (uint32_t i = 0; i < count; i++) {
		size_t text_length = 0;
		const char *text = ncfg_json_string(doc, ncfg_json_at(doc, array, i), &text_length);

		if (!text || !text_length) {
			continue;
		}
		char *grown = realloc(joined, length + (length ? 2u : 0u) + text_length + 1u);
		if (!grown) {
			free(joined);
			return NULL;
		}
		joined = grown;
		if (length) {
			memcpy(joined + length, ", ", 2u);
			length += 2u;
		}
		memcpy(joined + length, text, text_length);
		length += text_length;
		joined[length] = '\0';
	}
	return joined;
}

static void read_held_off(const ncfg_json_doc_t *doc, uint32_t held_off, ncfg_link_t *item)
{
	const uint32_t count = ncfg_json_count(doc, held_off);
	uint32_t       at;

	for (at = 0; at < count; at++) {
		uint32_t held = ncfg_json_at(doc, held_off, at);

		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, held, "interface"), item->name)) {
			free(item->held_off);
			free(item->held_off_at);
			item->held_off = member_text(doc, held, "why");
			item->held_off_at = member_text(doc, held, "at");
		}
	}
}

/* Whether the lease on `name` came from a phone sharing its connection. */
static int link_seems_metered(const ncfg_json_doc_t *doc, uint32_t reports, const char *name,
    const char *addresses)
{
	const uint32_t count = ncfg_json_count(doc, reports);
	const char    *phone = addresses ? strstr(addresses, "172.20.10.") : NULL;
	uint32_t       at;

	for (at = 0; at < count; at++) {
		uint32_t report = ncfg_json_at(doc, reports, at);

		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, report, "interface"), name) &&
		    ncfg_json_bool(doc, ncfg_json_member(doc, report, "metered"), 0)) {
			return 1;
		}
	}
	/* 172.20.10.0/28 is what every iPhone gives those it shares with; the prefix length is
	 * what tells it from somebody's own network of that number. */
	phone = phone ? phone + strlen("172.20.10.") : NULL;
	return phone && strncmp(phone + strspn(phone, "0123456789"), "/28", 3u) == 0;
}

/*
 * Does a default route leave through `name`, in the main table?
 *
 * Table 254 only. A default route in another table is reached through a policy
 * rule and says nothing about where this machine's ordinary traffic goes, so
 * counting it would tell a tray icon that a host with one rule and no uplink
 * was connected.
 *
 * Ownership is deliberately not consulted. A route netcfgd did not install
 * still carries packets, and an icon that went grey because another daemon put
 * the route there would be reporting on netcfgd rather than on the machine.
 */
static int link_has_default_route(const ncfg_json_doc_t *doc, uint32_t routes, const char *name)
{
	uint32_t count = ncfg_json_count(doc, routes);
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, routes, i);
		uint32_t owner = ncfg_json_member(doc, entry, "interface");
		uint32_t where = ncfg_json_member(doc, entry, "destination");
		if (!ncfg_json_string_equals(doc, owner, name)) {
			continue;
		}
		if (!ncfg_json_string_equals(doc, where, "default")) {
			continue;
		}
		if (ncfg_json_int(doc, ncfg_json_member(doc, entry, "table"), 0) != 254) {
			continue;
		}
		return 1;
	}
	return 0;
}

/*
 * The next hop of this link's default route, or NULL.
 *
 * The same walk and the same three filters as `link_has_default_route` above,
 * answering with the gateway instead of with whether there is one. Kept beside
 * it rather than folded into it, because the flag is asked for by callers that
 * do not want a string and `ncfg_links_free` would then own an allocation the
 * flag's own callers never asked for.
 *
 * A route with no `via` -- an on-link default -- answers NULL, which is
 * correct: there is a default route and no next hop to name.
 */
static char *link_default_via(const ncfg_json_doc_t *doc, uint32_t routes, const char *name)
{
	uint32_t count = ncfg_json_count(doc, routes);
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, routes, i);
		if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "interface"), name)) {
			continue;
		}
		if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "destination"),
		        "default")) {
			continue;
		}
		if (ncfg_json_int(doc, ncfg_json_member(doc, entry, "table"), 0) != 254) {
			continue;
		}
		return member_text(doc, entry, "via");
	}
	return NULL;
}

/*
 * The routes on one link, in the main table and in the observation's order.
 *
 * The same entries `link_default_via` walks, kept this time instead of reduced
 * to one field: a client that can be told a default route exists and nothing
 * about any other route cannot draw a route table. Table 254 for the reason
 * that walker gives, and the default is kept in the list rather than dropped --
 * whoever reports NM's split of it has the gateway field to put it in and can
 * tell which entry it is, where a reader given a list with a hole in it cannot.
 */
static int read_link_routes(const ncfg_json_doc_t *doc, uint32_t routes, const char *name,
                            ncfg_route_t **into, size_t *into_count)
{
	uint32_t count = ncfg_json_count(doc, routes);
	size_t   kept = 0;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, routes, i);
		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "interface"), name) &&
		    ncfg_json_int(doc, ncfg_json_member(doc, entry, "table"), 0) == 254) {
			kept++;
		}
	}
	if (!kept) {
		return 1;
	}
	*into = calloc(kept, sizeof(**into));
	if (!*into) {
		return 0;
	}
	for (uint32_t i = 0; i < count && *into_count < kept; i++) {
		uint32_t entry = ncfg_json_at(doc, routes, i);
		ncfg_route_t *route;

		if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "interface"), name) ||
		    ncfg_json_int(doc, ncfg_json_member(doc, entry, "table"), 0) != 254) {
			continue;
		}
		route = &(*into)[(*into_count)++];
		route->destination = member_text(doc, entry, "destination");
		route->via = member_text(doc, entry, "via");
		/* -1 for absent, which is this field's rule everywhere: the kernel
		 * states no metric on a route it derived from an address. */
		route->metric =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "metric"), -1);
		if (!route->destination || !route->via) {
			return 0;
		}
	}
	return 1;
}

static int convert_links(const ncfg_json_doc_t *doc, ncfg_links_t *out, char *err, size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t links = ncfg_json_member(doc, root, "links");
	uint32_t addresses = ncfg_json_member(doc, root, "addresses");
	uint32_t routes = ncfg_json_member(doc, root, "routes");
	uint32_t delegations = ncfg_json_member(doc, root, "delegations");
	uint32_t count = ncfg_json_count(doc, links);

	if (!count) {
		/* A host with no links is a real answer, and calloc(0, n) is
		 * allowed to return NULL -- which the next line would read as
		 * being out of memory. */
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	/* The count goes up before the strings go in, so that the free on the
	 * way out of a failure sees the whole array rather than the part that
	 * was finished. calloc zeroed the rest, and free(NULL) is nothing. */
	out->count = count;

	const int32_t main_radio = ncfg_radio_main(doc, root);

	for (uint32_t i = 0; i < count; i++) {
		uint32_t link = ncfg_json_at(doc, links, i);
		ncfg_link_t *item = &out->items[i];

		item->name = member_text(doc, link, "name");
		/* An empty kind is what the kernel reports for a real NIC, and
		 * it is kept empty: `eth0` is a naming convention rather than a
		 * fact, and a word invented here would be one this layer had
		 * decided on behalf of every screen. */
		item->kind = member_text(doc, link, "kind");
		item->mac = member_text(doc, link, "mac");
		item->vendor = member_text(doc, link, "vendor");
		item->model = member_text(doc, link, "model");
		item->driver = member_text(doc, link, "driver");
		item->in_use = join_in_use(doc, ncfg_json_member(doc, link, "in_use"));
		item->mtu = (int)ncfg_json_int(doc, ncfg_json_member(doc, link, "mtu"), 0);
		item->up = ncfg_json_bool(doc, ncfg_json_member(doc, link, "up"), 0);
		item->carrier = ncfg_json_bool(doc, ncfg_json_member(doc, link, "carrier"), 0);
		item->speed = (int)ncfg_json_int(doc, ncfg_json_member(doc, link, "speed"), 0);
		item->duplex = member_text(doc, link, "duplex");
		item->addresses = item->name ? join_addresses(doc, addresses, item->name) : NULL;
		item->delegated = item->name ? join_delegated(doc, delegations, item->name) : NULL;
		item->default_route =
		    item->name ? link_has_default_route(doc, routes, item->name) : 0;
		if (item->name) {
			read_held_off(doc, ncfg_json_member(doc, root, "held_off"), item);
		}
		item->seems_metered = item->name &&
		    link_seems_metered(doc, ncfg_json_member(doc, root, "reports"),
		        item->name, item->addresses);
		item->default_via = item->name ? link_default_via(doc, routes, item->name) : NULL;
		if (item->name &&
		    !read_link_routes(doc, routes, item->name, &item->routes, &item->route_count)) {
			set_error(err, err_size, "out of memory");
			return 0;
		}
		// **The daemon's answer where there is one.** netcfgd reads
		// /sys/class/net/<name>/wireless and puts it on the wire; guessing
		// from the name was all a client could do before, and it disagrees
		// with the daemon on any interface whose name does not begin `wl` --
		// a renamed adapter, or a radio a test invented. `gui_wifi.sh` found
		// it that way: netcfgd managed the radio, and the GUI's own interface
		// list was empty, so every wireless button was dead with no
		// explanation. The heuristic stays as the fallback for a daemon older
		// than the field, which is the only case that can still need it.
		const uint32_t wireless = ncfg_json_member(doc, link, "wireless");
		item->wireless = wireless == NCFG_JSON_NONE
		    ? ncfg_link_is_wireless(item->kind, item->name)
		    : ncfg_json_bool(doc, wireless, 0);
		item->main_radio = (int32_t)i == main_radio;
		/* Absent for a wired link and for an unassociated radio, and
		 * member_text gives "" for both -- which is what a screen wants, since
		 * neither has a network to name. */
		item->network = member_text(doc, link, "network");
		{
			const uint32_t rfkill = ncfg_json_member(doc, link, "rfkill");

			/* A wired link and a radio with no switch have none. */
			item->radio_off =
			    (ncfg_json_bool(doc, ncfg_json_member(doc, rfkill, "soft"), 0)
			            ? NCFG_RADIO_OFF_SOFT : 0) |
			    (ncfg_json_bool(doc, ncfg_json_member(doc, rfkill, "hard"), 0)
			            ? NCFG_RADIO_OFF_HARD : 0);
		}
		/* Absent for most kinds; member_text gives "" for an absent member,
		 * which is the answer rather than a missing one. */
		item->master = member_text(doc, link, "master");
		item->parent = member_text(doc, link, "parent");
		item->vlan_id = (int)ncfg_json_int(doc,
		    ncfg_json_member(doc, ncfg_json_member(doc, link, "vlan"), "id"), 0);
		{
			uint32_t tunnel = ncfg_json_member(doc, link, "wireguard");

			item->public_key = member_text(doc, tunnel, "public_key");
			item->listen_port = (int)ncfg_json_int(doc,
			    ncfg_json_member(doc, tunnel, "listen_port"), 0);
		}
		/* "" from a daemon that does not report one, which a caller renders as
		 * an unfiltered row rather than as a fault. */
		item->category = member_text(doc, link, "category");
		if (!item->name || !item->kind || !item->mac || !item->duplex || !item->addresses ||
		    !item->network || !item->category || !item->master || !item->parent ||
		    !item->public_key || !item->delegated) {
			set_error(err, err_size, "out of memory");
			ncfg_links_free(out);
			return 0;
		}
	}
	return 1;
}

/*
 * The name of an op, whichever shape it arrived in.
 *
 * A plan's op is a tagged object -- {"op":"link.create","name":"br0"} -- and a
 * journal's is the bare name. One helper rather than two conversions, because
 * the two lists are the same actions before and after, and a screen that showed
 * one name in the plan and another in the journal would look broken in a way
 * nobody would attribute to this.
 *
 * Which is what it did, until 0083. The tag used to be serde's snake_case of
 * the variant while the journal carried netcfgd's short name, and they were not
 * the same word: `link_create` against `link.create`, and `bridge_vlan_add`
 * against `bridge.vlan.add`, where even replacing the first underscore gives
 * the wrong answer. The tags are now the names, so reading the tag is reading
 * the name and this helper is the whole of it. Nothing here tabulates the
 * forty-seven; that table belongs to netcfgd and a copy of it here would be a
 * copy that drifts.
 *
 * A daemon older than 0083 sends the old tags, and this reports them as it
 * finds them. `link_create` in an op column is wrong and readable; an empty
 * column, which is what insisting on the new spelling would give, is neither.
 */
static char *op_name(const ncfg_json_doc_t *doc, uint32_t op)
{
	size_t length = 0;
	const char *text;

	if (ncfg_json_type(doc, op) == NCFG_JSON_OBJECT) {
		return member_text(doc, op, "op");
	}
	text = ncfg_json_string(doc, op, &length);
	return dup_text(text ? text : "", length);
}

/*
 * The member names one note list uses, since all three read the same.
 *
 * `message` is the headline, `detail` the sentence behind it, and the two
 * remedies stay two: `remedy` is the change that makes the situation not arise,
 * `consent` the flag that proceeds anyway. NULL means this list has no such
 * field, which is how a warning -- two fields where the others have five or six
 * -- goes through the same loop as the rest.
 */
typedef struct {
	const char *message;
	const char *interface;
	const char *detail;
	const char *remedy;
	const char *consent;
} note_names_t;

static int convert_notes(const ncfg_json_doc_t *doc, uint32_t array, const note_names_t *names,
             ncfg_note_t **items_out, size_t *count_out, char *err, size_t err_size)
{
	uint32_t count = ncfg_json_count(doc, array);

	if (!count) {
		return 1;
	}
	*items_out = calloc(count, sizeof(**items_out));
	if (!*items_out) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	*count_out = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, array, i);
		ncfg_note_t *note = &(*items_out)[i];

		/* A refusal carries the same `reason` object an action does, and
		 * NCFG_JSON_NONE reads through as absent -- so the three lists that
		 * have no reason take this path too and come out empty. */
		uint32_t reason = ncfg_json_member(doc, entry, "reason");

		note->message = member_text(doc, entry, names->message);
		note->interface = member_text(doc, entry, names->interface);
		note->detail = member_text(doc, entry, names->detail);
		note->remedy = member_text(doc, entry, names->remedy);
		note->consent = member_text(doc, entry, names->consent);
		note->field = member_text(doc, reason, "field");
		note->desired = member_text(doc, reason, "desired");
		note->observed = member_text(doc, reason, "observed");
		if (!note->message || !note->interface || !note->detail || !note->remedy ||
		    !note->consent || !note->field || !note->desired || !note->observed) {
			set_error(err, err_size, "out of memory");
			return 0;
		}
	}
	return 1;
}

static int convert_actions(const ncfg_json_doc_t *doc, ncfg_plan_t *out, char *err,
               size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t actions = ncfg_json_member(doc, root, "actions");
	uint32_t count = ncfg_json_count(doc, actions);

	if (!count) {
		return 1;
	}
	out->actions = calloc(count, sizeof(*out->actions));
	if (!out->actions) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	out->action_count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t action = ncfg_json_at(doc, actions, i);
		uint32_t reason = ncfg_json_member(doc, action, "reason");
		uint32_t inverse = ncfg_json_member(doc, action, "inverse");
		ncfg_action_t *item = &out->actions[i];

		item->id = (long long)ncfg_json_int(doc, ncfg_json_member(doc, action, "id"), 0);
		item->op = op_name(doc, ncfg_json_member(doc, action, "op"));
		/* Every one of these comes out of `reason` and not out of the op:
		 * the op payload names its subject differently for each of forty
		 * variants (`name`, `iface`, `device`), while the reason carries
		 * the interface the planner attributed the action to -- and
		 * absent there means the action belongs to the host rather than
		 * to a device, which is exactly the header's "" case. */
		item->interface = member_text(doc, reason, "interface");
		item->field = member_text(doc, reason, "field");
		item->desired = member_text(doc, reason, "desired");
		item->observed = member_text(doc, reason, "observed");
		/* Absent and null both mean no inverse. netcfgd omits the field
		 * rather than writing null today, and a client that only knew one
		 * of the two spellings would quietly promise an undo it cannot
		 * do -- which is the one mistake a confirm window must not make. */
		item->reversible = inverse != NCFG_JSON_NONE &&
		           ncfg_json_type(doc, inverse) != NCFG_JSON_NULL;
		if (!item->op || !item->interface || !item->field || !item->desired ||
		    !item->observed) {
			set_error(err, err_size, "out of memory");
			return 0;
		}
	}
	return 1;
}

/*
 * A plan, in the four lists a screen draws.
 *
 * The three note lists are different shapes in the witness and one shape here,
 * and the mapping is a judgement worth writing down:
 *
 *   message     interface   detail        remedy         consent
 *   ---------------------------------------------------------------------
 *   warning   | message   | interface  | --          | --           | --
 *   refusal   | op        | interface  | guard       | --           | override_with
 *   stranded  | credential| interface  | irrevocable | remove_with  | consent_with
 *
 * The headline is the thing being talked about -- the op that was dropped, the
 * credential being left behind -- and the detail is the sentence the guard or
 * the credential carries about it.
 *
 * The two remedies stay separate because they are different answers, and `ncfg`
 * prints the config one first so that the flag does not read as the fix. An
 * earlier draft flattened them and kept `consent_with`, which is the wrong one
 * of the two to lose: it would have shown an operator how to consent to walking
 * away from a private key and not how to stop leaving it behind.
 *
 * A refusal's `reason` goes through convert_notes with the actions' names, so
 * a screen can say what the refused action would have been. Without it a
 * refusal is the one place this client is a black box, and constraint 7 is
 * about exactly that -- being told no is when a reason is most wanted.
 */
static int convert_plan(const ncfg_json_doc_t *doc, ncfg_plan_t *out, char *err, size_t err_size)
{
	static const note_names_t warning_names = { "message", "interface", NULL, NULL, NULL };
	static const note_names_t refusal_names = { "op", "interface", "guard", NULL,
		                    "override_with" };
	static const note_names_t stranded_names = { "credential", "interface", "irrevocable",
		                     "remove_with", "consent_with" };
	uint32_t root = ncfg_json_root(doc);

	if (!convert_actions(doc, out, err, err_size) ||
	    !convert_notes(doc, ncfg_json_member(doc, root, "warnings"), &warning_names,
	           &out->warnings, &out->warning_count, err, err_size) ||
	    !convert_notes(doc, ncfg_json_member(doc, root, "refusals"), &refusal_names,
	           &out->refusals, &out->refusal_count, err, err_size) ||
	    !convert_notes(doc, ncfg_json_member(doc, root, "stranded"), &stranded_names,
	           &out->stranded, &out->stranded_count, err, err_size)) {
		ncfg_client_plan_free(out);
		return 0;
	}
	return 1;
}

static int convert_journal(const ncfg_json_doc_t *doc, ncfg_journal_t *out, char *err,
               size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t records = ncfg_json_member(doc, root, "records");
	uint32_t count = ncfg_json_count(doc, records);

	if (!count) {
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t record = ncfg_json_at(doc, records, i);
		ncfg_record_t *item = &out->items[i];

		item->id = (long long)ncfg_json_int(doc, ncfg_json_member(doc, record, "id"), 0);
		item->op = op_name(doc, ncfg_json_member(doc, record, "op"));
		item->interface = member_text(doc, record, "interface");
		item->outcome = member_text(doc, record, "outcome");
		/* `error` and not a word of this library's own: the daemon's
		 * sentence says what the kernel refused, and "failed" on its own
		 * has never helped anybody. */
		item->detail = member_text(doc, record, "error");
		if (!item->op || !item->interface || !item->outcome || !item->detail) {
			set_error(err, err_size, "out of memory");
			ncfg_client_journal_free(out);
			return 0;
		}
	}
	return 1;
}

/*
 * A refusal from the daemon, copied into `err`.
 *
 * Returns 1 when there was one. The message is counted rather than terminated,
 * so it goes through the formatter with a precision -- a refusal naming a path
 * with a NUL in it is not a thing netcfgd sends, but truncating at one silently
 * would be a message that stopped mid-sentence for no visible reason.
 */
static int took_refusal(const ncfg_json_doc_t *doc, char *err, size_t err_size)
{
	size_t length = 0;
	const char *message = ncfg_client_error_message(doc, &length);

	if (!message) {
		return 0;
	}
	set_error(err, err_size, "%.*s", (int)length, message);
	return 1;
}

int ncfg_client_confirm_default(ncfg_client_t *client, unsigned *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	*out = 0;

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	/* Absent is the ordinary case and not a failure: most machines name no
	 * default, and the caller's own is right for them. */
	uint32_t globals = ncfg_json_member(doc, ncfg_json_root(doc), "globals");
	uint32_t seconds = ncfg_json_member(doc, globals, "confirm_default");
	long long value = ncfg_json_int(doc, seconds, 0);
	if (value > 0 && value <= 86400) {
		*out = (unsigned)value;
	}
	ncfg_json_free(doc);
	return 1;
}

int ncfg_client_tiers(ncfg_client_t *client, ncfg_tiers_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_hello(client, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	/* Absent means a daemon older than this field, and nothing granted is the
	 * wrong answer for that -- it would grey out every button against a daemon
	 * that would have answered. Everything granted is the wrong answer too.
	 * So: absent is reported as success with nothing set, and the caller that
	 * cares says which it wants. The GUI treats "could not tell" as permitted,
	 * because the daemon refusing is a sentence the operator can read and a
	 * disabled button is not. */
	uint32_t tiers = ncfg_json_member(doc, ncfg_json_root(doc), "tiers");
	for (uint32_t i = 0; i < ncfg_json_count(doc, tiers); i++) {
		size_t length = 0;
		const char *name = ncfg_json_string(doc, ncfg_json_at(doc, tiers, i), &length);
		if (!name) {
			continue;
		}
		/* The names of 0327, and the ones a daemon from before it sends. */
		if ((length == 4u && !memcmp(name, "view", 4)) ||
		    (length == 7u && !memcmp(name, "observe", 7))) {
			out->view = 1;
		} else if ((length == 6u && !memcmp(name, "laptop", 6)) ||
		    (length == 4u && !memcmp(name, "wifi", 4))) {
			out->laptop = 1;
		} else if ((length == 4u && !memcmp(name, "root", 4)) ||
		    (length == 5u && !memcmp(name, "admin", 5))) {
			out->root = 1;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

int ncfg_client_links(ncfg_client_t *client, ncfg_links_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_links(doc, out, err, err_size);
	ncfg_json_free(doc);
	return done;
}

/*
 * The rung word the daemon sends, as the enum.
 *
 * An unrecognised word is a daemon newer than this client, which is a real
 * possibility -- the GUI is its own package. It reads as the highest rung this
 * client understands *below* the unknown one rather than as an error, because
 * a new rung will be added above `online` before it is added below `offline`,
 * and refusing to draw an icon is worse than drawing a slightly conservative
 * one. Returns -1 for a missing or non-string value, which the caller reports.
 */
static int rung_of(const ncfg_json_doc_t *doc, uint32_t object)
{
	uint32_t rung = ncfg_json_member(doc, object, "rung");
	if (ncfg_json_type(doc, rung) != NCFG_JSON_STRING) {
		return -1;
	}
	if (ncfg_json_string_equals(doc, rung, "offline")) return ncfg_rung_offline;
	if (ncfg_json_string_equals(doc, rung, "local")) return ncfg_rung_local;
	if (ncfg_json_string_equals(doc, rung, "routed")) return ncfg_rung_routed;
	if (ncfg_json_string_equals(doc, rung, "online")) return ncfg_rung_online;
	return ncfg_rung_routed;
}

static int convert_connectivity(const ncfg_json_doc_t *doc, ncfg_connectivity_t *out, char *err,
                                size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t object = ncfg_json_member(doc, root, "connectivity");
	if (ncfg_json_type(doc, object) != NCFG_JSON_OBJECT) {
		set_error(err, err_size,
		          "this netcfgd does not report connectivity; it is older than this client");
		return 0;
	}
	int rung = rung_of(doc, object);
	if (rung < 0) {
		set_error(err, err_size, "netcfgd reported connectivity with no rung");
		return 0;
	}
	out->rung = (ncfg_rung_t)rung;
	/* Spelled once, here, so no caller gets to decide what connected means
	 * -- which is the whole of what went wrong before 0243. */
	out->connected = rung >= ncfg_rung_routed;

	uint32_t primary = ncfg_json_member(doc, object, "primary");
	if (ncfg_json_type(doc, primary) == NCFG_JSON_OBJECT) {
		out->interface = member_text(doc, primary, "interface");
		out->label = member_text(doc, primary, "label");
		out->wireless = ncfg_json_bool(doc, ncfg_json_member(doc, primary, "wireless"), 0);
		if (!out->interface || !out->label) {
			set_error(err, err_size, "out of memory");
			return 0;
		}
	} else {
		/* Nothing is carrying traffic, so there is no main link to name.
		 * Empty strings rather than NULL, for the reason every other text
		 * field in this header is: a caller that forgets to check gets a
		 * harmless empty string rather than a crash. */
		out->interface = strdup("");
		out->label = strdup("");
		if (!out->interface || !out->label) {
			set_error(err, err_size, "out of memory");
			return 0;
		}
	}
	/* An older daemon says nothing of a portal, which reads as none. */
	uint32_t portal = ncfg_json_member(doc, object, "portal");
	if (ncfg_json_type(doc, portal) == NCFG_JSON_OBJECT) {
		out->portal_interface = member_text(doc, portal, "interface");
		out->portal_url = member_text(doc, portal, "url");
	} else {
		out->portal_interface = strdup("");
		out->portal_url = strdup("");
	}
	/* And one from before 10.1152 nothing of what keeps the machine offline. */
	uint32_t found = ncfg_json_member(doc, object, "diagnosis");
	if (ncfg_json_type(doc, found) == NCFG_JSON_OBJECT) {
		out->step = member_text(doc, found, "step");
		out->what = member_text(doc, found, "what");
		out->advice = member_text(doc, found, "advice");
	} else {
		out->step = strdup("");
		out->what = strdup("");
		out->advice = strdup("");
	}
	if (!out->portal_interface || !out->portal_url || !out->step || !out->what ||
	    !out->advice) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	return 1;
}

void ncfg_connectivity_free(ncfg_connectivity_t *connectivity)
{
	if (!connectivity) {
		return;
	}
	free(connectivity->interface);
	free(connectivity->label);
	free(connectivity->portal_interface);
	free(connectivity->portal_url);
	free(connectivity->step);
	free(connectivity->what);
	free(connectivity->advice);
	memset(connectivity, 0, sizeof(*connectivity));
}

int ncfg_client_connectivity(ncfg_client_t *client, ncfg_connectivity_t *out, char *err,
                             size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_connectivity(doc, out, err, err_size);
	if (!done) {
		ncfg_connectivity_free(out);
	}
	ncfg_json_free(doc);
	return done;
}

/*
 * One linkset out of the observation, members and all.
 *
 * Returns 0 having set `err` on the one thing that can go wrong here, which is
 * memory. A set with no members is not an error to this layer: the compiler
 * refuses one, and a client that crashed on a document it did not expect would
 * be the worse failure.
 */
static int convert_linkset(const ncfg_json_doc_t *doc, uint32_t entry, ncfg_linkset_t *set,
                           char *err, size_t err_size)
{
	set->name = member_text(doc, entry, "name");
	set->active = member_text(doc, entry, "active");
	set->interface = member_text(doc, entry, "interface");
	if (!set->name || !set->active || !set->interface) {
		set_error(err, err_size, "out of memory");
		return 0;
	}

	uint32_t members = ncfg_json_member(doc, entry, "members");
	uint32_t count = ncfg_json_count(doc, members);

	if (!count) {
		return 1;
	}
	set->members = calloc(count, sizeof(*set->members));
	if (!set->members) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	set->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t member = ncfg_json_at(doc, members, i);

		set->members[i].name = member_text(doc, member, "name");
		set->members[i].interface = member_text(doc, member, "interface");
		/* "" for a member that can be used. The daemon writes the field only
		 * when there is a reason, so absent is the good case -- and
		 * `member_text` gives "" for both an absent field and an empty one,
		 * which is what a screen wants. */
		set->members[i].ineligible = member_text(doc, member, "ineligible");
		/* -1 for absent, because 0 is a legal metric and the strongest one. */
		set->members[i].metric =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, member, "metric"), -1);
		if (!set->members[i].name || !set->members[i].interface
		    || !set->members[i].ineligible) {
			set_error(err, err_size, "out of memory");
			return 0;
		}
	}
	return 1;
}

static int convert_linksets(const ncfg_json_doc_t *doc, ncfg_linksets_t *out, char *err,
                            size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t list = ncfg_json_member(doc, root, "linksets");
	uint32_t count = ncfg_json_count(doc, list);

	if (!count) {
		/* No set declared, or a daemon older than this client. The same answer
		 * to a caller either way: there is no group to draw. */
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		if (!convert_linkset(doc, ncfg_json_at(doc, list, i), &out->items[i], err, err_size)) {
			return 0;
		}
	}
	return 1;
}

void ncfg_linksets_free(ncfg_linksets_t *linksets)
{
	if (!linksets) {
		return;
	}
	for (size_t i = 0; i < linksets->count; i++) {
		for (size_t j = 0; j < linksets->items[i].count; j++) {
			free(linksets->items[i].members[j].name);
			free(linksets->items[i].members[j].interface);
			free(linksets->items[i].members[j].ineligible);
		}
		free(linksets->items[i].members);
		free(linksets->items[i].name);
		free(linksets->items[i].active);
		free(linksets->items[i].interface);
	}
	free(linksets->items);
	memset(linksets, 0, sizeof(*linksets));
}

int ncfg_client_linksets(ncfg_client_t *client, ncfg_linksets_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_linksets(doc, out, err, err_size);
	if (!done) {
		ncfg_linksets_free(out);
	}
	ncfg_json_free(doc);
	return done;
}

static int convert_inventory(const ncfg_json_doc_t *doc, ncfg_inventory_t *out, char *err,
                             size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t list = ncfg_json_member(doc, root, "inventory");
	uint32_t count = ncfg_json_count(doc, list);

	if (!count) {
		/* A daemon that reports none is one older than this client, and an
		 * empty list is the honest answer: the caller falls back to the
		 * kernel's links rather than showing nothing. */
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, list, i);
		ncfg_inventory_item_t *item = &out->items[i];

		item->name = member_text(doc, entry, "name");
		item->category = member_text(doc, entry, "category");
		item->presence = member_text(doc, entry, "presence");
		item->configured = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "configured"), 0);
		item->subject = member_text(doc, entry, "subject");
		item->carrier = member_text(doc, entry, "carrier");
		item->sets = join_strings(doc, ncfg_json_member(doc, entry, "sets"));
		/* Absent from a daemon older than this client, which reads as "". */
		item->master = member_text(doc, entry, "master");
		if (!item->name || !item->category || !item->presence || !item->subject
		    || !item->carrier || !item->sets || !item->master) {
			set_error(err, err_size, "out of memory");
			return 0;
		}
	}
	return 1;
}

void ncfg_inventory_free(ncfg_inventory_t *inventory)
{
	if (!inventory) {
		return;
	}
	for (size_t i = 0; i < inventory->count; i++) {
		free(inventory->items[i].name);
		free(inventory->items[i].category);
		free(inventory->items[i].presence);
		free(inventory->items[i].subject);
		free(inventory->items[i].carrier);
		free(inventory->items[i].sets);
		free(inventory->items[i].master);
	}
	free(inventory->items);
	memset(inventory, 0, sizeof(*inventory));
}

int ncfg_client_inventory(ncfg_client_t *client, ncfg_inventory_t *out, char *err,
                          size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_inventory(doc, out, err, err_size);
	if (!done) {
		ncfg_inventory_free(out);
	}
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_plan_of(ncfg_client_t *client, ncfg_plan_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_plan(client, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_plan(doc, out, err, err_size);
	ncfg_json_free(doc);
	return done;
}

void ncfg_scan_free(ncfg_scan_t *scan)
{
	if (!scan) {
		return;
	}
	for (size_t i = 0; i < scan->count; i++) {
		free(scan->items[i].bssid);
		free(scan->items[i].ssid);
		free(scan->items[i].name);
		free(scan->items[i].configured);
		free(scan->items[i].display);
	}
	free(scan->stale);
	scan->stale = NULL;
	free(scan->items);
	free(scan->interface);
	memset(scan, 0, sizeof(*scan));
}

void ncfg_wifi_status_free(ncfg_wifi_status_t *status)
{
	if (!status) {
		return;
	}
	free(status->interface);
	free(status->state);
	free(status->ssid);
	free(status->name);
	free(status->bssid);
	free(status->network);
	free(status->blocked);
	free(status->own_station);
	for (size_t i = 0; i < status->not_trying_count; i++) {
		free(status->not_trying[i].ssid);
		free(status->not_trying[i].name);
		free(status->not_trying[i].flags);
	}
	free(status->not_trying);
	memset(status, 0, sizeof(*status));
}

/*
 * `{"request":"verb","interface":"name"}`, with the name quoted.
 *
 * Returns 0 if it would not fit, which every caller turns into a refusal. A
 * truncated request is not a smaller request; it is a different one, and this
 * one names an interface.
 */
static int wifi_request(char *out, size_t out_size, const char *verb, const char *interface)
{
	int head = snprintf(out, out_size, "{\"request\":\"%s\",\"interface\":", verb);

	if (head < 0 || (size_t)head >= out_size) {
		return 0;
	}
	size_t at = (size_t)head;
	size_t span = ncfg_client_quote(interface, out + at, out_size - at);
	if (!span) {
		return 0;
	}
	at += span;
	if (at + 2 > out_size) {
		return 0;
	}
	out[at++] = '}';
	out[at] = '\0';
	return 1;
}

/*
 * The one string a screen shows for an access point's name.
 *
 * Three cases because the daemon sends three, and the two that are not "a
 * name" are the ones every client was getting wrong: a hidden network drew as
 * a blank cell, and an unprintable SSID drew as a word naming the *condition*,
 * which made two such networks one row. The hex is kept, prefixed so nobody
 * reads it as the name.
 */
/* Whether a name has a control character in it, C0, DEL or C1, which `c/`'s
 * `ncfg_cli_is_plain` asks alike. */
static int has_control(const char *name)
{
	const unsigned char *at = (const unsigned char *)name;

	for (; *at; at++) {
		if (*at < 0x20u || *at == 0x7fu || (at[0] == 0xc2u && at[1] >= 0x80u && at[1] < 0xa0u)) {
			return 1;
		}
	}
	return 0;
}

char *ncfg_access_point_display(int named, const char *name, const char *ssid)
{
	if (!named || (ssid && ssid[0] && has_control(name))) {
		size_t span = strlen("hex:") + strlen(ssid) + 1u;
		char *text = malloc(span);
		if (text) {
			snprintf(text, span, "hex:%s", ssid);
		}
		return text;
	}
	if (!*name) {
		return dup_string("(hidden)");
	}
	return dup_string(name);
}

void ncfg_join_choices_free(ncfg_join_choices_t *choices)
{
	if (!choices) {
		return;
	}
	for (size_t i = 0; i < choices->count; i++) {
		free(choices->items[i].network);
		free(choices->items[i].label);
	}
	free(choices->items);
	choices->items = NULL;
	choices->count = 0;
}

static int join_choice_stronger(const void *a, const void *b)
{
	const ncfg_join_choice_t *left = a;
	const ncfg_join_choice_t *right = b;

	if (left->signal != right->signal) {
		return left->signal > right->signal ? -1 : 1;
	}
	/* Ties by id, so the order does not depend on qsort's. */
	return strcmp(left->network, right->network);
}

int ncfg_join_choices(const ncfg_access_point_t *points, size_t count, const char *current,
                      ncfg_join_choices_t *out)
{
	ncfg_join_choices_t found = { NULL, 0 };
	char              **heard = NULL;

	if (!out) {
		return 0;
	}
	out->items = NULL;
	out->count = 0;
	if (count == 0) {
		return 1;
	}
	found.items = calloc(count, sizeof(*found.items));
	heard = calloc(count, sizeof(*heard));
	if (!found.items || !heard) {
		goto fail;
	}

	for (size_t i = 0; i < count; i++) {
		const ncfg_access_point_t *point = &points[i];
		size_t                     at;

		if (!point->configured || !*point->configured) {
			continue;
		}
		for (at = 0; at < found.count; at++) {
			if (strcmp(found.items[at].network, point->configured) == 0) {
				break;
			}
		}
		if (at < found.count) {
			if (point->signal > found.items[at].signal) {
				found.items[at].signal = point->signal;
			}
			continue;
		}
		found.items[at].network = dup_string(point->configured);
		/* The text name where one was sent; the id otherwise, since
		 * "(hidden)" or a run of hex names nothing the operator saved. */
		heard[at] = dup_string(point->named && point->name && *point->name ? point->name
		                                                                   : point->configured);
		found.count++;
		if (!found.items[at].network || !heard[at]) {
			goto fail;
		}
		found.items[at].signal = point->signal;
		found.items[at].current = current && *current && strcmp(point->configured, current) == 0;
	}

	/* Counted over the names as heard, before any label is written, so that
	 * the second of a pair is compared with what the first was called rather
	 * than with what it is now called. */
	for (size_t i = 0; i < found.count; i++) {
		size_t same = 0;

		for (size_t j = 0; j < found.count; j++) {
			if (strcmp(heard[i], heard[j]) == 0) {
				same++;
			}
		}
		if (same > 1) {
			size_t span = strlen(heard[i]) + strlen("  ()") + strlen(found.items[i].network) + 1u;

			found.items[i].label = malloc(span);
			if (found.items[i].label) {
				snprintf(found.items[i].label, span, "%s  (%s)", heard[i],
				    found.items[i].network);
			}
		} else {
			found.items[i].label = dup_string(heard[i]);
		}
		if (!found.items[i].label) {
			goto fail;
		}
	}

	qsort(found.items, found.count, sizeof(*found.items), join_choice_stronger);
	for (size_t i = 0; i < count; i++) {
		free(heard[i]);
	}
	free(heard);
	*out = found;
	return 1;

fail:
	if (heard) {
		for (size_t i = 0; i < count; i++) {
			free(heard[i]);
		}
		free(heard);
	}
	ncfg_join_choices_free(&found);
	return 0;
}

/* `online` and `routed` are one state for a notice: both can send traffic. */
static int rung_routes(ncfg_rung_t rung)
{
	return rung >= ncfg_rung_routed;
}

static char *notice_printf(const char *format, const char *label)
{
	size_t span = strlen(format) + strlen(label) + 1u;
	char  *text = malloc(span);

	if (text) {
		snprintf(text, span, format, label);
	}
	return text;
}

int ncfg_signal_percent(int dbm)
{
	int level = dbm < 0 ? -dbm : dbm;

	if (level <= 40) {
		return 100;
	}
	if (level >= 100) {
		return 0;
	}
	return 100 - (100 * (level - 40)) / 60;
}

char *ncfg_connectivity_notice(ncfg_rung_t before, const char *before_label, ncfg_rung_t after,
                               const char *after_label)
{
	const char *was = before_label ? before_label : "";
	const char *now = after_label ? after_label : "";

	/* A label may be empty: the daemon names a link only where a default
	 * route runs, and `requires = "address"` reaches `routed` without one
	 * (10.777). Those are said without a name rather than as "to ." */
	if (rung_routes(after) && (!rung_routes(before) || strcmp(was, now) != 0)) {
		return *now ? notice_printf("Connected to %s.", now) : dup_string("Connected.");
	}
	if (after == ncfg_rung_local && rung_routes(before)) {
		return *now ? notice_printf("%s has no default route: connected, and nowhere to "
		                            "send traffic.", now)
		            : dup_string("No default route: connected, and nowhere to send "
		                         "traffic.");
	}
	if (after == ncfg_rung_offline && before != ncfg_rung_offline) {
		return *was ? notice_printf("Disconnected from %s.", was) : dup_string("Disconnected.");
	}
	return NULL;
}

void ncfg_new_choices_free(ncfg_new_choices_t *choices)
{
	if (!choices) {
		return;
	}
	for (size_t i = 0; i < choices->count; i++) {
		free(choices->items[i].ssid);
		free(choices->items[i].label);
	}
	free(choices->items);
	choices->items = NULL;
	choices->count = 0;
}

static int new_choice_stronger(const void *a, const void *b)
{
	const ncfg_new_choice_t *left = a;
	const ncfg_new_choice_t *right = b;

	if (left->signal != right->signal) {
		return left->signal > right->signal ? -1 : 1;
	}
	return strcmp(left->label, right->label);
}

/* Whether any access point in the scan carrying this SSID is one a network
 * names. Asked over the whole scan rather than of the entry in hand: of two
 * access points for one SSID, the stronger may be the one no block matched
 * (a different security, say) while the network is saved all the same. */
static int ssid_is_saved(const ncfg_access_point_t *points, size_t count, const char *ssid)
{
	for (size_t i = 0; i < count; i++) {
		if (points[i].ssid && strcmp(points[i].ssid, ssid) == 0 && points[i].configured &&
		    *points[i].configured) {
			return 1;
		}
	}
	return 0;
}

int ncfg_new_choices(const ncfg_access_point_t *points, size_t count, ncfg_new_choices_t *out)
{
	ncfg_new_choices_t found = { NULL, 0 };

	if (!out) {
		return 0;
	}
	out->items = NULL;
	out->count = 0;
	if (count == 0) {
		return 1;
	}
	found.items = calloc(count, sizeof(*found.items));
	if (!found.items) {
		return 0;
	}

	for (size_t i = 0; i < count; i++) {
		const ncfg_access_point_t *point = &points[i];
		size_t                     at;

		if (!point->ssid || !*point->ssid || !point->named || !point->name ||
		    !*point->name || ssid_is_saved(points, count, point->ssid)) {
			continue;
		}
		for (at = 0; at < found.count; at++) {
			if (strcmp(found.items[at].ssid, point->ssid) == 0) {
				break;
			}
		}
		if (at < found.count) {
			/* The strongest access point's flags as well as its signal:
			 * it is the one the dialog's answer will most likely meet. */
			if (point->signal > found.items[at].signal) {
				found.items[at].signal = point->signal;
				found.items[at].secured = point->secured;
				found.items[at].enterprise = point->enterprise;
				found.items[at].owe = point->owe;
			}
			continue;
		}
		found.items[at].ssid = dup_string(point->ssid);
		found.items[at].label = dup_string(point->name);
		found.count++;
		if (!found.items[at].ssid || !found.items[at].label) {
			ncfg_new_choices_free(&found);
			return 0;
		}
		found.items[at].signal = point->signal;
		found.items[at].secured = point->secured;
		found.items[at].enterprise = point->enterprise;
		found.items[at].owe = point->owe;
	}

	qsort(found.items, found.count, sizeof(*found.items), new_choice_stronger);
	*out = found;
	return 1;
}

/*
 * The document's `addressing`, `routes` and `dns` readers, declared here and
 * defined with the interface view below.
 *
 * Forward declarations rather than moving three functions up: they belong
 * beside the comments explaining what a form can and cannot carry, and the
 * saved-network parse is the second caller rather than the first.
 */
static int read_sources(const ncfg_json_doc_t *doc, uint32_t list,
                        ncfg_address_source_t **into, size_t *into_count);
static int read_routes(const ncfg_json_doc_t *doc, uint32_t list, ncfg_route_t **into,
                       size_t *into_count);
static int read_dns(const ncfg_json_doc_t *doc, uint32_t scope, ncfg_dns_scope_t *dns,
                    char **unmodelled);

void ncfg_saved_networks_free(ncfg_saved_networks_t *networks)
{
	if (!networks) {
		return;
	}
	for (size_t i = 0; i < networks->count; i++) {
		ncfg_saved_network_t *item = &networks->items[i];

		free(item->id);
		free(item->name);
		free(item->ssid);
		free(item->security);
		free(item->proto);
		free(item->credential);
		/* The three lists the same readers filled, freed the way
		 * `ncfg_interface_config_free` frees its own. */
		for (size_t at = 0; at < item->source_count; at++) {
			free(item->sources[at].source);
			free(item->sources[at].address);
			free(item->sources[at].options);
		}
		free(item->sources);
		for (size_t at = 0; at < item->route_count; at++) {
			free(item->routes[at].destination);
			free(item->routes[at].via);
			free(item->routes[at].src);
		}
		free(item->routes);
		free(item->dns.mode);
		free(item->dns.servers);
		free(item->dns.search);
		free(item->dns.domains);
		free(item->dns.server_text);
		free(item->dns.transport);
		free(item->dns.dnssec);
		free(item->dns.host_mode);
		free(item->bssid);
		free(item->credential_reference);
		free(item->eap_method);
		free(item->identity);
		free(item->anonymous_identity);
		free(item->phase2);
		free(item->domain_suffix_match);
		free(item->ca_cert);
		free(item->client_cert);
		free(item->private_key);
		free(item->unmodelled);
	}
	free(networks->items);
	networks->items = NULL;
	networks->count = 0;
}

/* Whether a member says anything: present, and not false, empty or null --
 * the document omits most defaults, and writes some (a `false`) anyway. */
static int member_says(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	uint32_t member = ncfg_json_member(doc, object, name);

	switch (ncfg_json_type(doc, member)) {
	case NCFG_JSON_NULL:
		return 0;
	case NCFG_JSON_BOOL:
		return ncfg_json_bool(doc, member, 0);
	case NCFG_JSON_ARRAY:
		return ncfg_json_count(doc, member) > 0u;
	default:
		return 1;
	}
}

static void note_unmodelled(char **list, const char *key);
/* Defined below, beside the other join this file does: a saved network's
 * BSSIDs and an access point's station list are read before the interface
 * reader that first needed it. */
static char *joined_words(const ncfg_json_doc_t *doc, uint32_t array);

/*
 * A secret reference as the language writes it: `@secret:NAME` for the file
 * store, `@secret:PROVIDER:NAME` for the others -- the renderer's spelling, so
 * what an editor writes back compiles to the reference it read (10.611). ""
 * where the node names nothing.
 */
static char *reference_text(const ncfg_json_doc_t *doc, uint32_t reference)
{
	char  *provider = member_text(doc, reference, "provider");
	char  *name = member_text(doc, reference, "name");
	char  *text = NULL;
	size_t length;

	if (provider && name && *name) {
		const int file = !*provider || strcmp(provider, "file") == 0;

		length = strlen("@secret:") + strlen(provider) + 1 + strlen(name) + 1;
		text = malloc(length);
		if (text) {
			snprintf(text, length, "@secret:%s%s%s", file ? "" : provider, file ? "" : ":",
			    name);
		}
	} else if (provider && name) {
		text = dup_string("");
	}
	free(provider);
	free(name);
	return text;
}

/* A certificate source as the language writes it: its path, or the
 * reference to where netcfgd stores it. "" where it is unset. */
static char *cert_text(const ncfg_json_doc_t *doc, uint32_t source)
{
	uint32_t stored = ncfg_json_member(doc, source, "stored");

	if (ncfg_json_type(doc, stored) == NCFG_JSON_OBJECT) {
		return reference_text(doc, stored);
	}
	return member_text(doc, source, "path");
}

static void network_unmodelled(const ncfg_json_doc_t *doc, uint32_t entry,
                               ncfg_saved_network_t *item)
{
	/* `bssid` and `roam` left this list in 10.612, with routes and DNS;
	 * addressing in 10.615, when the dialog gained the interface's list; and
	 * `hooks` in 10.616, counted here and read through the hook scripts,
	 * which have named a network's since 10.34 -- the list had kept them on
	 * the belief that the GUI could not read them. */
	item->hook_count = ncfg_json_count(doc, ncfg_json_member(doc, entry, "hooks"));

	/* An enterprise network's 802.1X was here until 10.611, when this struct
	 * learned to carry it. */
}

int ncfg_client_saved_networks(ncfg_client_t *client, ncfg_saved_networks_t *out, char *err,
    size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t networks = ncfg_json_member(doc, ncfg_json_root(doc), "networks");
	uint32_t count = ncfg_json_count(doc, networks);
	if (!count) {
		/* A document that configures no wireless network is ordinary --
		 * a wired machine has none -- and calloc(0, n) may return NULL,
		 * which the next line would read as being out of memory. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, networks, i);
		ncfg_saved_network_t *item = &out->items[i];

		item->id = member_text(doc, entry, "id");
		item->ssid = member_text(doc, entry, "ssid");
		/* The document holds the SSID as hex and an id beside it. An id
		 * derived from text is that text, so it doubles as the name --
		 * but only when it is genuinely the SSID rather than a label
		 * somebody chose, which is why the name is left empty and the
		 * hex kept: `ncfg_access_point_display` is the one place that
		 * decides how these are spelled. */
		item->name = member_text(doc, entry, "id");
		uint32_t security = ncfg_json_member(doc, entry, "security");
		item->security = member_text(doc, security, "type");
		/* **The PSK generation, beside the kind.** Absent for every other
		 * kind, and absent for a PSK network that did not pin one. A client
		 * that reads the kind and not this cannot show the difference between
		 * a network that accepts WPA2 and one that refuses it -- and an editor
		 * that then writes the block back drops the refusal. */
		item->proto = member_text(doc, security, "proto");
		/* Whichever of the three a network of this kind refers to. An open or
		 * OWE network names none of them and the field stays empty, which is
		 * the honest answer rather than a dash a screen has to interpret. */
		item->credential = NULL;
		{
			static const char *const keys[] = { "passphrase", "password", "private_key" };
			for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
				uint32_t held = ncfg_json_member(doc, security, keys[k]);
				char *named = member_text(doc, held, "name");
				if (named && *named) {
					item->credential = named;
					break;
				}
				free(named);
			}
			if (!item->credential) {
				item->credential = dup_string("");
			}
		}
		/* The same credential as the language writes it, and an enterprise
		 * network's 802.1X, so an editor can put them back as they were
		 * (10.611). */
		{
			uint32_t held = ncfg_json_member(doc, security, "passphrase");

			if (ncfg_json_type(doc, held) != NCFG_JSON_OBJECT) {
				held = ncfg_json_member(doc, security, "password");
			}
			item->credential_reference = ncfg_json_type(doc, held) == NCFG_JSON_OBJECT
			    ? reference_text(doc, held) : dup_string("");
		}
		item->bssid = joined_words(doc, ncfg_json_member(doc, entry, "bssid"));
		{
			uint32_t roam = ncfg_json_member(doc, entry, "roam");
			item->roam = ncfg_json_type(doc, roam) == NCFG_JSON_OBJECT;
			item->roam_signal = (int)ncfg_json_int(doc, ncfg_json_member(doc, roam, "signal"), -70);
			item->roam_interval =
			    (int)ncfg_json_int(doc, ncfg_json_member(doc, roam, "interval"), 30);
			item->roam_slow_interval =
			    (int)ncfg_json_int(doc, ncfg_json_member(doc, roam, "slow_interval"), 300);
		}
		item->eap_method = member_text(doc, security, "method");
		item->identity = member_text(doc, security, "identity");
		item->anonymous_identity = member_text(doc, security, "anonymous_identity");
		item->phase2 = member_text(doc, security, "phase2");
		item->domain_suffix_match = member_text(doc, security, "domain_suffix_match");
		item->ca_cert = cert_text(doc, ncfg_json_member(doc, security, "ca_cert"));
		item->client_cert = cert_text(doc, ncfg_json_member(doc, security, "client_cert"));
		item->private_key = cert_text(doc, ncfg_json_member(doc, security, "private_key"));
		if (!item->bssid || !item->credential_reference || !item->eap_method || !item->identity ||
		    !item->anonymous_identity || !item->phase2 || !item->domain_suffix_match ||
		    !item->ca_cert || !item->client_cert || !item->private_key) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			ncfg_saved_networks_free(out);
			return 0;
		}
		/* -1 for absent, because 0 is a legal metric and the strongest one.
		 * The document omits the key entirely when a network is unranked. */
		item->metric =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "metric"), -1);
		item->autoconnect =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "autoconnect"), 0);
		item->hidden = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "hidden"), 0);
		item->metered = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "metered"), 0);
		/*
		 * What the network configures, by the same readers the interface view
		 * uses: the keys are the document's and so are their shapes.
		 */
		/* With the unmodelled sink since 10.612, when routes and DNS became
		 * fields: what of them a field cannot hold is named, as on an
		 * interface. */
		if (!read_sources(doc, ncfg_json_member(doc, entry, "addressing"),
		        &item->sources, &item->source_count)
		    || !read_routes(doc, ncfg_json_member(doc, entry, "routes"), &item->routes,
		        &item->route_count)
		    || !read_dns(doc, ncfg_json_member(doc, entry, "dns"), &item->dns,
		        &item->unmodelled)) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			ncfg_saved_networks_free(out);
			return 0;
		}
		/*
		 * **And what the network dialog cannot write back** (10.606). This
		 * said a saved network had no form here and that whatever read it
		 * would compose a whole block or refuse; the GUI's network dialog
		 * did neither -- it composed the block from the fields it has and
		 * saved with `replace`, so a route, a pinned BSSID or a hook was
		 * deleted by pressing Save. Named here as an interface's are, so the
		 * dialog can refuse saying what.
		 */
		network_unmodelled(doc, entry, item);
		if (!item->unmodelled) {
			item->unmodelled = dup_string("");
		}
		if (!item->unmodelled) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			ncfg_saved_networks_free(out);
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_access_points_free(ncfg_access_points_t *points)
{
	if (!points) {
		return;
	}
	for (size_t i = 0; i < points->count; i++) {
		free(points->items[i].id);
		free(points->items[i].name);
		free(points->items[i].ssid);
		free(points->items[i].device);
		free(points->items[i].security);
		free(points->items[i].credential);
		free(points->items[i].proto);
		free(points->items[i].band);
		free(points->items[i].regdom);
		free(points->items[i].acl_policy);
		free(points->items[i].stations);
		free(points->items[i].started_band);
		free(points->items[i].unmodelled);
		free(points->items[i].mobility_domain);
		free(points->items[i].roaming_key);
		free(points->items[i].radius_server);
		free(points->items[i].radius_vlans);
		free(points->items[i].client_ca);
		for (size_t n = 0; n < points->items[i].neighbour_count; n++) {
			free(points->items[i].neighbours[n].bssid);
		}
		free(points->items[i].neighbours);
		for (size_t k = 0; k < points->items[i].key_count; k++) {
			free(points->items[i].keys[k].name);
			free(points->items[i].keys[k].passphrase);
			free(points->items[i].keys[k].zone);
		}
		free(points->items[i].keys);
	}
	free(points->items);
	memset(points, 0, sizeof(*points));
}

/*
 * The station list as an editor should show it: what the block says.
 *
 * **Not `stations` where the block names a host list** (doc/journal.md 10.591).
 * That field is the lists resolved, so a dialog filled from it and saved
 * writes the addresses a list stood for and drops the list -- the access point
 * then stops following it, and nothing says so. Where `lists` is present the
 * answer is each as `@host_list:NAME`, then the addresses written beside
 * them; where it is absent what was written is `stations` and `prefixes`.
 */
static char *editable_stations(const ncfg_json_doc_t *doc, uint32_t acl)
{
	uint32_t lists = ncfg_json_member(doc, acl, "lists");
	uint32_t count = ncfg_json_count(doc, lists);
	char    *written;
	char    *joined;
	size_t   length;

	if (count == 0) {
		/* With no list, what was written is the stations and the prefixes,
		 * which the document keeps apart because hostapd can hold only the
		 * first. */
		char *stations = joined_words(doc, ncfg_json_member(doc, acl, "stations"));
		char *prefixes = joined_words(doc, ncfg_json_member(doc, acl, "prefixes"));

		if (!stations || !prefixes) {
			free(stations);
			free(prefixes);
			return NULL;
		}
		if (!*prefixes) {
			free(prefixes);
			return stations;
		}
		joined = malloc(strlen(stations) + 1u + strlen(prefixes) + 1u);
		if (joined) {
			(void)sprintf(joined, "%s%s%s", stations, *stations ? " " : "", prefixes);
		}
		free(stations);
		free(prefixes);
		return joined;
	}
	written = joined_words(doc, ncfg_json_member(doc, acl, "written"));
	if (!written) {
		return NULL;
	}
	length = strlen(written);
	for (uint32_t i = 0; i < count; i++) {
		size_t      name_length = 0;
		const char *name = ncfg_json_string(doc, ncfg_json_at(doc, lists, i), &name_length);

		if (name && name_length) {
			length += strlen("@host_list: ") + name_length;
		}
	}
	joined = malloc(length + 1u);
	if (!joined) {
		free(written);
		return NULL;
	}
	joined[0] = '\0';
	length = 0;
	for (uint32_t i = 0; i < count; i++) {
		size_t      name_length = 0;
		const char *name = ncfg_json_string(doc, ncfg_json_at(doc, lists, i), &name_length);

		if (!name || !name_length) {
			continue;
		}
		if (length) {
			joined[length++] = ' ';
		}
		memcpy(joined + length, "@host_list:", strlen("@host_list:"));
		length += strlen("@host_list:");
		memcpy(joined + length, name, name_length);
		length += name_length;
	}
	if (*written) {
		if (length) {
			joined[length++] = ' ';
		}
		memcpy(joined + length, written, strlen(written));
		length += strlen(written);
	}
	joined[length] = '\0';
	free(written);
	return joined;
}

/*
 * The secret reference a security block holds, whichever key holds it, as the
 * language spells it -- provider included. This was the name alone, and the
 * access point dialog put `@secret:` in front of it, so a passphrase kept in
 * the keyring, `pass` or a program was rewritten as a file of that name the
 * first time the access point was saved (10.628).
 */
static char *security_credential(const ncfg_json_doc_t *doc, uint32_t security)
{
	/* `certificate` is a `login` access point's (10.954), whose PEM holds
	 * the key FreeRADIUS proves the host with. */
	static const char *const keys[] = { "passphrase", "password", "private_key", "secret",
		"certificate" };

	for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
		char *spelled = reference_text(doc, ncfg_json_member(doc, security, keys[k]));
		if (spelled && *spelled) {
			return spelled;
		}
		free(spelled);
	}
	return dup_string("");
}

/*
 * What hostapd was started with for this access point, where one is running.
 *
 * **Not the same question as what the document asks for**, which is the reason
 * it is joined on at all: a channel can be refused and a band unsupported, and
 * hostapd then chooses. An access point beaconing on channel 6 while the block
 * says 36 is a fact only the observation has.
 */
static void running_state(const ncfg_json_doc_t *status, const char *device,
                          ncfg_access_point_config_t *item)
{
	uint32_t backends = ncfg_json_member(status, ncfg_json_root(status), "backends");

	item->started_channel = -1;
	for (uint32_t i = 0; i < ncfg_json_count(status, backends); i++) {
		uint32_t entry = ncfg_json_at(status, backends, i);
		if (!ncfg_json_string_equals(status, ncfg_json_member(status, entry, "kind"),
		        "access_point")) {
			continue;
		}
		if (!ncfg_json_string_equals(status, ncfg_json_member(status, entry, "interface"),
		        device)) {
			continue;
		}
		item->running = ncfg_json_bool(status, ncfg_json_member(status, entry, "running"), 0);
		item->answering =
		    ncfg_json_bool(status, ncfg_json_member(status, entry, "answering"), 0);
		uint32_t started = ncfg_json_member(status, entry, "started_with");
		if (ncfg_json_type(status, started) == NCFG_JSON_OBJECT) {
			item->started_band = member_text(status, started, "band");
			item->started_channel =
			    (int)ncfg_json_int(status, ncfg_json_member(status, started, "channel"), -1);
		}
		break;
	}
	if (!item->started_band) {
		item->started_band = dup_string("");
	}
}

int ncfg_client_access_points(ncfg_client_t *client, ncfg_access_points_t *out, char *err,
                              size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t points = ncfg_json_member(doc, ncfg_json_root(doc), "access_points");
	uint32_t count = ncfg_json_count(doc, points);
	if (!count) {
		/* A machine that offers none, which is most of them. */
		ncfg_json_free(doc);
		return 1;
	}

	/* The running half. Asked for once rather than per access point: a machine
	 * with three radios still has one observation. */
	ncfg_json_doc_t *status = ncfg_client_status(client, err, err_size);
	if (!status || took_refusal(status, err, err_size)) {
		ncfg_json_free(doc);
		ncfg_json_free(status);
		return 0;
	}

	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		ncfg_json_free(status);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, points, i);
		ncfg_access_point_config_t *item = &out->items[i];

		item->id = member_text(doc, entry, "id");
		item->name = member_text(doc, entry, "id");
		item->ssid = member_text(doc, entry, "ssid");
		item->device = member_text(doc, entry, "device");
		uint32_t security = ncfg_json_member(doc, entry, "security");
		item->security = member_text(doc, security, "type");
		item->credential = security_credential(doc, security);
		item->proto = member_text(doc, security, "proto");
		/* A RADIUS access point's server and VLANs (10.947, 10.950), fields
		 * of the dialog since 10.952. */
		item->radius_server = member_text(doc, security, "server");
		item->client_ca = reference_text(doc, ncfg_json_member(doc, security, "client_ca"));
		if (!item->client_ca) {
			item->client_ca = dup_string("");
		}
		item->radius_port = (int)ncfg_json_int(doc, ncfg_json_member(doc, security, "port"), -1);
		{
			uint32_t list = ncfg_json_member(doc, security, "vlans");
			char     words[1024];
			size_t   used = 0;

			words[0] = '\0';
			for (uint32_t v = 0; v < ncfg_json_count(doc, list); v++) {
				uint32_t one = ncfg_json_at(doc, list, v);
				char    *bridge = member_text(doc, one, "bridge");
				int      wrote = snprintf(words + used, sizeof(words) - used, "%s%lld=%s",
				    used ? " " : "", (long long)ncfg_json_int(doc,
				        ncfg_json_member(doc, one, "id"), 0), bridge ? bridge : "");

				free(bridge);
				if (wrote < 0 || (size_t)wrote >= sizeof(words) - used) {
					/* Too many to hold here: named, so the dialog refuses
					 * rather than saving a shorter list. */
					note_unmodelled(&item->unmodelled, "more RADIUS VLANs than it holds");
					break;
				}
				used += (size_t)wrote;
			}
			item->radius_vlans = dup_string(words);
		}
		item->band = member_text(doc, entry, "band");
		item->regdom = member_text(doc, entry, "regdom");
		/* -1 rather than 0: 0 is not a channel, and a client that drew one
		 * would be inventing a choice netcfgd leaves to hostapd. */
		item->channel = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "channel"), -1);
		item->hidden = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "hidden"), 0);

		uint32_t acl = ncfg_json_member(doc, entry, "access_control");
		item->acl_policy = member_text(doc, acl, "policy");
		item->stations = editable_stations(doc, acl);

		running_state(status, item->device ? item->device : "", item);

		item->width = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "width"), -1);
		item->neighbour_reports =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "neighbour_reports"), 0);
		item->wds = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "wds"), 0);
		item->isolate_stations =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "isolate_stations"), 0);
		item->join_button = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "join_button"), 0);
		uint32_t steering = ncfg_json_member(doc, entry, "steering");
		item->steering = ncfg_json_type(doc, steering) == NCFG_JSON_OBJECT;
		item->steering_signal =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, steering, "signal"), 0);
		item->steering_band = ncfg_json_bool(doc, ncfg_json_member(doc, steering, "band"), 0);

		/* Fast roaming and the neighbour list, fields since 10.612: every
		 * member of an access point has one now, and what is named below is
		 * inside a neighbour -- a signal or band the language's own block has
		 * no key for, which only a generated document would carry. */
		item->fast_roaming = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "fast_roaming"), 0);
		item->mobility_domain = member_text(doc, entry, "mobility_domain");
		{
			uint32_t key = ncfg_json_member(doc, entry, "roaming_key");
			item->roaming_key = ncfg_json_type(doc, key) == NCFG_JSON_OBJECT
			    ? reference_text(doc, key) : dup_string("");
		}
		{
			uint32_t list = ncfg_json_member(doc, entry, "neighbours");
			uint32_t many = ncfg_json_count(doc, list);
			if (many) {
				item->neighbours = calloc(many, sizeof(*item->neighbours));
				if (item->neighbours) {
					item->neighbour_count = many;
				}
			}
			for (uint32_t n = 0; n < item->neighbour_count; n++) {
				uint32_t one = ncfg_json_at(doc, list, n);
				item->neighbours[n].bssid = member_text(doc, one, "bssid");
				item->neighbours[n].channel =
				    (int)ncfg_json_int(doc, ncfg_json_member(doc, one, "channel"), -1);
				if (member_says(doc, one, "signal") || member_says(doc, one, "band")) {
					note_unmodelled(&item->unmodelled, "neighbours (a signal or band)");
				}
			}
		}
		/* Its own keys (10.935): each a name, a reference and a zone. */
		{
			uint32_t list = ncfg_json_member(doc, entry, "keys");
			uint32_t many = ncfg_json_count(doc, list);

			if (many) {
				item->keys = calloc(many, sizeof(*item->keys));
				if (item->keys) {
					item->key_count = many;
				}
			}
			for (uint32_t k = 0; k < item->key_count; k++) {
				uint32_t one = ncfg_json_at(doc, list, k);
				uint32_t secret = ncfg_json_member(doc, one, "passphrase");

				item->keys[k].name = member_text(doc, one, "name");
				item->keys[k].passphrase = ncfg_json_type(doc, secret) == NCFG_JSON_OBJECT
				    ? reference_text(doc, secret) : dup_string("");
				item->keys[k].zone = member_text(doc, one, "zone");
			}
		}
		if (!item->unmodelled) {
			item->unmodelled = dup_string("");
		}

		if (!item->id || !item->name || !item->ssid || !item->device || !item->security
		    || !item->credential || !item->proto || !item->band || !item->regdom
		    || !item->acl_policy
		    || !item->stations || !item->started_band || !item->unmodelled ||
		    !item->mobility_domain || !item->roaming_key || !item->radius_server ||
		    !item->radius_vlans || !item->client_ca ||
		    (ncfg_json_count(doc, ncfg_json_member(doc, entry, "neighbours")) &&
		    !item->neighbours)) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			ncfg_json_free(status);
			return 0;
		}
	}

	ncfg_json_free(doc);
	ncfg_json_free(status);
	return 1;
}

void ncfg_dns_free(ncfg_dns_t *dns)
{
	if (!dns) {
		return;
	}
	free(dns->mode);
	free(dns->unmodelled);
	free(dns->domains);
	free(dns->transport);
	free(dns->dnssec);
	for (size_t i = 0; i < dns->server_count; i++) {
		free(dns->servers[i]);
	}
	free(dns->servers);
	for (size_t i = 0; i < dns->search_count; i++) {
		free(dns->search[i]);
	}
	free(dns->search);
	for (size_t i = 0; i < dns->applied_server_count; i++) {
		free(dns->applied_servers[i]);
	}
	free(dns->applied_servers);
	for (size_t i = 0; i < dns->applied_search_count; i++) {
		free(dns->applied_search[i]);
	}
	free(dns->applied_search);
	dns->mode = NULL;
	dns->unmodelled = NULL;
	dns->domains = NULL;
	dns->transport = NULL;
	dns->dnssec = NULL;
	dns->servers = NULL;
	dns->search = NULL;
	dns->applied_servers = NULL;
	dns->applied_search = NULL;
	dns->server_count = 0;
	dns->search_count = 0;
	dns->managing = 0;
}

/*
 * One array of strings out of a JSON list, or NULL for an empty one.
 *
 * `*count` is set before the strings go in, so a caller freeing after a partial
 * failure walks the whole array rather than the finished part of it -- the same
 * order `convert_links` takes, and for the same reason.
 */
static char **string_list(const ncfg_json_doc_t *doc, uint32_t array, size_t *count)
{
	*count = 0;
	uint32_t total = ncfg_json_count(doc, array);
	if (!total) {
		return NULL;
	}
	char **items = calloc(total, sizeof(*items));
	if (!items) {
		return NULL;
	}
	*count = total;
	for (uint32_t i = 0; i < total; i++) {
		size_t length = 0;
		const char *text = ncfg_json_string(doc, ncfg_json_at(doc, array, i), &length);
		items[i] = text ? dup_text(text, length) : dup_string("");
	}
	return items;
}

/*
 * The same, for a list of objects carrying one named field.
 *
 * A nameserver in the observation is `{"addr": "10.0.0.1"}` rather than a bare
 * string, because it may also carry a port and an SNI name -- so this takes the
 * part a list of addresses needs and leaves the rest where it is. An entry
 * without the field contributes an empty string rather than being skipped: a
 * list whose length is the daemon's is one a caller can index against the
 * daemon's own order.
 */
static char **field_list(const ncfg_json_doc_t *doc, uint32_t array, const char *field,
                         size_t *count)
{
	*count = 0;
	uint32_t total = ncfg_json_count(doc, array);
	if (!total) {
		return NULL;
	}
	char **items = calloc(total, sizeof(*items));
	if (!items) {
		return NULL;
	}
	*count = total;
	for (uint32_t i = 0; i < total; i++) {
		items[i] = member_text(doc, ncfg_json_at(doc, array, i), field);
	}
	return items;
}

/* One DNS server as the language writes it: `address`, `address:port` with an
 * IPv6 address in brackets, then `#name` (0339). NULL for no memory. */
static char *dns_server_text(const ncfg_json_doc_t *doc, uint32_t server)
{
	char     *addr = member_text(doc, server, "addr");
	char     *sni = member_text(doc, server, "sni");
	long long port = (long long)ncfg_json_int(doc, ncfg_json_member(doc, server, "port"), 0);
	size_t    size;
	char     *text = NULL;

	if (addr && sni) {
		int  six = port > 0 && strchr(addr, ':') != NULL;
		char port_text[24] = "";

		if (port > 0) {
			(void)snprintf(port_text, sizeof(port_text), ":%lld", port);
		}
		size = strlen(addr) + strlen(sni) + strlen(port_text) + 4u;
		text = malloc(size);
		if (text) {
			(void)snprintf(text, size, "%s%s%s%s%s%s", six ? "[" : "", addr, six ? "]" : "",
			    port_text, sni[0] ? "#" : "", sni);
		}
	}
	free(addr);
	free(sni);
	return text;
}

int ncfg_client_dns(ncfg_client_t *client, ncfg_dns_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t globals = ncfg_json_member(doc, ncfg_json_root(doc), "globals");
	uint32_t dns = ncfg_json_member(doc, globals, "dns");
	out->mode = member_text(doc, dns, "mode");
	/* **Each server is an object**, `{"addr": ...}` with an optional port and
	 * SNI name. This read them as strings until 2026-11-21, so the DNS tab
	 * listed as many blanks as there were servers. */
	{
		uint32_t servers = ncfg_json_member(doc, dns, "servers");
		uint32_t total = ncfg_json_count(doc, servers);

		out->servers = total ? calloc(total, sizeof(*out->servers)) : NULL;
		for (uint32_t i = 0; out->servers && i < total; i++) {
			out->servers[i] = dns_server_text(doc, ncfg_json_at(doc, servers, i));
			out->server_count++;
		}
	}
	out->search = string_list(doc, ncfg_json_member(doc, dns, "search"), &out->search_count);
	/* The routing domains, as the interface dialog carries an interface's
	 * (10.612): the DNS tab writes them back. */
	out->domains = routing_domains(doc, ncfg_json_member(doc, dns, "domains"));
	out->transport = member_text(doc, dns, "transport");
	out->dnssec = member_text(doc, dns, "dnssec");
	if (ncfg_json_count(doc, ncfg_json_member(doc, dns, "options")) > 0) {
		note_unmodelled(&out->unmodelled, "options");
	}
	if (!out->unmodelled) {
		out->unmodelled = dup_string("");
	}
	ncfg_json_free(doc);

	/* The observed half, from a second request: the document says what was
	 * asked for and the status says what is. A mode that is not `none` with
	 * nothing observed is a configuration that has not taken effect, which
	 * is a different thing to report than either one alone. */
	doc = ncfg_client_request(client, "{\"request\":\"status\"}", err, err_size);
	if (doc) {
		if (!took_refusal(doc, err, err_size)) {
			uint32_t observed = ncfg_json_member(doc, ncfg_json_root(doc), "dns");
			uint32_t scopes = ncfg_json_count(doc, observed);
			out->managing = scopes > 0;
			/*
			 * **The values, not only whether there are any.** This read the
			 * count and threw the rest away, so a client could be told
			 * netcfgd holds resolver state and not what it resolves with --
			 * which is what `IP4Config.Nameservers` had to answer with an
			 * empty list while `resolv.conf` named two servers.
			 *
			 * The globals scope, because that is the machine's answer and
			 * the one a per-connection field has to stand in for. A scope
			 * per link is what 0007 allows and what a per-interface answer
			 * would need; nothing reads that yet.
			 */
			for (uint32_t i = 0; i < scopes; i++) {
				uint32_t scope = ncfg_json_at(doc, observed, i);
				uint32_t policy;

				if (!ncfg_json_string_equals(doc,
				        ncfg_json_member(doc, scope, "scope"), "globals")) {
					continue;
				}
				policy = ncfg_json_member(doc, scope, "policy");
				out->applied_servers = field_list(doc,
				    ncfg_json_member(doc, policy, "servers"), "addr",
				    &out->applied_server_count);
				out->applied_search = string_list(doc,
				    ncfg_json_member(doc, policy, "search"),
				    &out->applied_search_count);
				break;
			}
		}
		ncfg_json_free(doc);
	}
	return 1;
}

void ncfg_profiles_free(ncfg_profiles_t *profiles)
{
	if (!profiles) {
		return;
	}
	for (size_t i = 0; i < profiles->count; i++) {
		free(profiles->items[i].name);
		free(profiles->items[i].about);
	}
	free(profiles->items);
	free(profiles->chosen);
	profiles->items = NULL;
	profiles->count = 0;
	profiles->chosen = NULL;
}

int ncfg_client_profiles(ncfg_client_t *client, ncfg_profiles_t *out, char *err,
                         size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;
	out->chosen = NULL;

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"profile_list\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	/* Absent rather than empty when no profile is chosen, which is the
	 * default state and not an error. `member_text` gives NULL for a missing
	 * or null member, which is exactly the distinction wanted here. */
	out->chosen = member_text(doc, ncfg_json_root(doc), "chosen");

	uint32_t profiles = ncfg_json_member(doc, ncfg_json_root(doc), "profiles");
	uint32_t count = ncfg_json_count(doc, profiles);
	if (!count) {
		/* A machine with no profiles is an ordinary answer -- and
		 * calloc(0, n) may return NULL, which the next line would read as
		 * being out of memory. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, profiles, i);
		out->items[i].name = member_text(doc, entry, "name");
		out->items[i].shipped =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "shipped"), 0);
		out->items[i].about = member_text(doc, entry, "about");
	}
	ncfg_json_free(doc);
	return 1;
}

/* One selector word, appended only when the member is there. Building the
 * phrase this way rather than with a format string per combination is what
 * keeps eight optional selectors from becoming eight nested conditionals. */
static void append_selector(char *out, size_t size, const char *word, char *value)
{
	if (value && value[0]) {
		size_t used = strlen(out);
		if (used < size) {
			(void)snprintf(out + used, size - used, "%s%s %s",
			    used ? " " : "", word, value);
		}
	}
	free(value);
}

void ncfg_rules_free(ncfg_rules_t *rules)
{
	if (!rules) {
		return;
	}
	for (size_t i = 0; i < rules->count; i++) {
		free(rules->items[i].id);
		free(rules->items[i].family);
		free(rules->items[i].selector);
		free(rules->items[i].from);
		free(rules->items[i].to);
		free(rules->items[i].iif);
		free(rules->items[i].oif);
		free(rules->items[i].action);
		free(rules->items[i].table);
	}
	free(rules->items);
	rules->items = NULL;
	rules->count = 0;
}

int ncfg_client_rules(ncfg_client_t *client, ncfg_rules_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t rules = ncfg_json_member(doc, ncfg_json_root(doc), "rules");
	uint32_t count = ncfg_json_count(doc, rules);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, rules, i);
		out->items[i].id = member_text(doc, entry, "id");
		out->items[i].priority =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "priority"), 0);
		out->items[i].family = member_text(doc, entry, "family");
		out->items[i].action = member_text(doc, entry, "action");
		out->items[i].table = member_number_text(doc, entry, "table");

		/* The selectors as themselves, for an editor. */
		out->items[i].from = member_text(doc, entry, "from");
		out->items[i].to = member_text(doc, entry, "to");
		out->items[i].iif = member_text(doc, entry, "iif");
		out->items[i].oif = member_text(doc, entry, "oif");
		/* -1 for absent: 0 is a legal mark and a legal prefix length, and
		 * `suppress_prefixlength = 0` is the commonest use of that key. */
		out->items[i].fwmark =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "fwmark"), -1);
		out->items[i].fwmask =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "fwmask"), -1);
		out->items[i].suppress_prefixlength = (int)ncfg_json_int(
		    doc, ncfg_json_member(doc, entry, "suppress_prefixlength"), -1);
		out->items[i].l3mdev =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "l3mdev"), 0);
		out->items[i].invert =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "invert"), 0);

		char phrase[256];
		phrase[0] = '\0';
		append_selector(phrase, sizeof(phrase), "from", dup_string(out->items[i].from));
		append_selector(phrase, sizeof(phrase), "to", dup_string(out->items[i].to));
		append_selector(phrase, sizeof(phrase), "iif", dup_string(out->items[i].iif));
		append_selector(phrase, sizeof(phrase), "oif", dup_string(out->items[i].oif));
		/* **The two that had no column at all.** A rule matching only a
		 * firewall mark, or only membership of a VRF, showed an empty selector
		 * -- which reads as "matches everything" and is the opposite of what it
		 * does. `fwmark` is written in hex because that is how `ip rule` prints
		 * it and how every firewall names it. */
		if (out->items[i].fwmark >= 0) {
			char mark[32];
			if (out->items[i].fwmask >= 0) {
				(void)snprintf(mark, sizeof(mark), "0x%x/0x%x", out->items[i].fwmark,
				    out->items[i].fwmask);
			} else {
				(void)snprintf(mark, sizeof(mark), "0x%x", out->items[i].fwmark);
			}
			append_selector(phrase, sizeof(phrase), "fwmark", dup_string(mark));
		}
		if (out->items[i].l3mdev) {
			append_selector(phrase, sizeof(phrase), "l3mdev", dup_string("yes"));
		}
		if (out->items[i].invert) {
			append_selector(phrase, sizeof(phrase), "invert", dup_string("yes"));
		}
		out->items[i].selector = dup_string(phrase);
	}
	ncfg_json_free(doc);
	return 1;
}

static void firewall_chain_free(ncfg_firewall_chain_entry_t *chain)
{
	for (size_t i = 0; i < chain->rule_count; i++) {
		ncfg_firewall_entry_t *rule = &chain->rules[i];

		free(rule->name);
		free(rule->action);
		free(rule->protocol);
		free(rule->ports);
		free(rule->from);
		free(rule->to);
		free(rule->interface);
		free(rule->out_interface);
		free(rule->states);
		free(rule->stations);
		free(rule->hours);
		free(rule->days);
		free(rule->icmp_types);
		free(rule->over);
		free(rule->not_from);
		free(rule->not_to);
		free(rule->not_ports);
		free(rule->not_interfaces);
		free(rule->not_out_interfaces);
		free(rule->not_mac);
		free(rule->not_icmp_types);
		free(rule->not_protocols);
		free(rule->source_ports);
		free(rule->not_source_ports);
		free(rule->reject_with);
		free(rule->to_type);
		free(rule->tcp_flags);
		free(rule->not_tcp_flags);
		free(rule->limit);
		free(rule->limit_over);
		free(rule->user);
		free(rule->group);
		free(rule->not_users);
		free(rule->not_groups);
		free(rule->mark);
		free(rule->ct_mark);
		free(rule->set_mark);
		free(rule->set_ct_mark);
		free(rule->set_class);
		free(rule->jump);
	}
	free(chain->rules);
	free(chain->policy);
	for (size_t i = 0; i < chain->slot_count; i++) {
		free(chain->slot_list[i].name);
		free(chain->slot_list[i].action);
		free(chain->slot_list[i].match);
	}
	free(chain->slot_list);
	chain->rules = NULL;
	chain->rule_count = 0;
	chain->policy = NULL;
	chain->slot_list = NULL;
	chain->slot_count = 0;
}

void ncfg_firewall_config_free(ncfg_firewall_config_t *firewall)
{
	if (!firewall) {
		return;
	}
	firewall_chain_free(&firewall->input);
	firewall_chain_free(&firewall->forward);
	firewall_chain_free(&firewall->output);
	firewall_chain_free(&firewall->prerouting);
	firewall_chain_free(&firewall->postrouting);
	firewall->has_prerouting = 0;
	firewall->has_postrouting = 0;
	free(firewall->presets);
	firewall->presets = NULL;
	free(firewall->replaces);
	firewall->replaces = NULL;
	for (size_t i = 0; i < firewall->chain_count; i++) {
		free(firewall->chains[i].name);
		firewall_chain_free(&firewall->chains[i].chain);
	}
	free(firewall->chains);
	firewall->chains = NULL;
	firewall->chain_count = 0;
	firewall->present = 0;
}

/* `text` added to a ", "-joined list in place. 0 for a failed allocation,
 * which leaves the list as it was for the caller to free. */
static int join_one(char **joined, const char *text)
{
	size_t length = strlen(*joined);
	size_t text_length = strlen(text);
	char  *grown = realloc(*joined, length + (length ? 2u : 0u) + text_length + 1u);

	if (!grown) {
		return 0;
	}
	if (length) {
		memcpy(grown + length, ", ", 2u);
		length += 2u;
	}
	memcpy(grown + length, text, text_length + 1u);
	*joined = grown;
	return 1;
}

/* The `mac` key as the operator wrote it, the renderer's order: each list
 * named, then what was written beside the lists -- or `mac` itself where no
 * list is named (10.592). */
static char *firewall_stations(const ncfg_json_doc_t *doc, uint32_t entry)
{
	uint32_t lists = ncfg_json_member(doc, entry, "mac_lists");
	uint32_t written = ncfg_json_count(doc, lists) ? ncfg_json_member(doc, entry, "mac_written")
	                                               : ncfg_json_member(doc, entry, "mac");
	char    *joined = dup_string("");

	for (uint32_t i = 0; joined && i < ncfg_json_count(doc, lists); i++) {
		char        named[256];
		size_t      length = 0;
		const char *list = ncfg_json_string(doc, ncfg_json_at(doc, lists, i), &length);

		(void)snprintf(named, sizeof(named), "@host_list:%.*s", (int)length, list ? list : "");
		if (!join_one(&joined, named)) {
			free(joined);
			joined = NULL;
		}
	}
	if (joined) {
		char *rest = join_strings(doc, written);

		if (!rest || (rest[0] && !join_one(&joined, rest))) {
			free(joined);
			joined = NULL;
		}
		free(rest);
	}
	return joined;
}

static char *firewall_ports(const ncfg_json_doc_t *doc, uint32_t ports)
{
	char *joined = dup_string("");

	for (uint32_t i = 0; joined && i < ncfg_json_count(doc, ports); i++) {
		char number[24];

		(void)snprintf(number, sizeof(number), "%lld",
		    (long long)ncfg_json_int(doc, ncfg_json_at(doc, ports, i), 0));
		if (!join_one(&joined, number)) {
			free(joined);
			joined = NULL;
		}
	}
	return joined;
}

static int read_firewall_chain(const ncfg_json_doc_t *doc, uint32_t object,
    ncfg_firewall_chain_entry_t *chain)
{
	uint32_t rules = ncfg_json_member(doc, object, "rules");
	uint32_t count = ncfg_json_count(doc, rules);
	uint32_t slots = ncfg_json_member(doc, object, "slots");
	uint32_t slot_count = ncfg_json_count(doc, slots);

	chain->policy = member_text(doc, object, "policy");
	if (!chain->policy) {
		return 0;
	}
	/* The slots (0340), each whole: the tab saves the block whole, and a
	 * slot it did not read would be gone after any edit. */
	if (slot_count) {
		chain->slot_list = calloc(slot_count, sizeof(*chain->slot_list));
		if (!chain->slot_list) {
			return 0;
		}
		chain->slot_count = slot_count;
		for (uint32_t i = 0; i < slot_count; i++) {
			uint32_t                    entry = ncfg_json_at(doc, slots, i);
			ncfg_firewall_slot_entry_t *slot = &chain->slot_list[i];

			slot->name = member_text(doc, entry, "name");
			slot->action = member_text(doc, entry, "action");
			slot->match = member_text(doc, entry, "match");
			slot->timeout = (long)ncfg_json_int(doc, ncfg_json_member(doc, entry, "timeout"), 0);
			if (!slot->name || !slot->action || !slot->match) {
				return 0;
			}
		}
	}
	if (!count) {
		return 1;
	}
	chain->rules = calloc(count, sizeof(*chain->rules));
	if (!chain->rules) {
		return 0;
	}
	chain->rule_count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t               entry = ncfg_json_at(doc, rules, i);
		ncfg_firewall_entry_t *rule = &chain->rules[i];

		rule->name = member_text(doc, entry, "name");
		rule->action = member_text(doc, entry, "action");
		rule->protocol = member_text(doc, entry, "protocol");
		rule->ports = firewall_ports(doc, ncfg_json_member(doc, entry, "ports"));
		/* The ranges after the single ports, "LOW-HIGH" each, in the same
		 * space-joined text (0331): a Save that read only the numbers would
		 * delete every range. */
		{
			uint32_t ranges = ncfg_json_member(doc, entry, "port_ranges");

			for (uint32_t r = 0; rule->ports && r < ncfg_json_count(doc, ranges); r++) {
				size_t      length = 0;
				const char *range = ncfg_json_string(doc, ncfg_json_at(doc, ranges, r),
				    &length);
				char        one[24];

				(void)snprintf(one, sizeof(one), "%.*s", (int)length, range ? range : "");
				if (!join_one(&rule->ports, one)) {
					free(rule->ports);
					rule->ports = NULL;
				}
			}
		}
		/* What was written where a host list was named (10.1005), so a Save
		 * keeps the name rather than pinning today's addresses. */
		rule->from = join_written(doc, entry, "from", "from_written");
		rule->to = join_written(doc, entry, "to", "to_written");
		rule->interface = member_text(doc, entry, "interface");
		rule->out_interface = member_text(doc, entry, "out_interface");
		rule->states = join_strings(doc, ncfg_json_member(doc, entry, "states"));
		rule->stations = firewall_stations(doc, entry);
		rule->hours = member_text(doc, entry, "hours");
		rule->days = join_strings(doc, ncfg_json_member(doc, entry, "days"));
		rule->translated = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "translated"), 0);
		rule->over = member_text(doc, entry, "over");
		rule->log = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "log"), 0);
		rule->reset = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "reset"), 0);
		rule->icmp_types = firewall_ports(doc, ncfg_json_member(doc, entry, "icmp_types"));
		if (!rule->icmp_types) {
			return 0;
		}
		rule->not_from = join_written(doc, entry, "not_from", "not_from_written");
		rule->not_to = join_written(doc, entry, "not_to", "not_to_written");
		rule->not_ports = join_strings(doc, ncfg_json_member(doc, entry, "not_ports"));
		rule->not_interfaces = join_strings(doc, ncfg_json_member(doc, entry, "not_interfaces"));
		rule->not_out_interfaces =
		    join_strings(doc, ncfg_json_member(doc, entry, "not_out_interfaces"));
		rule->not_mac = join_strings(doc, ncfg_json_member(doc, entry, "not_mac"));
		rule->not_icmp_types =
		    firewall_ports(doc, ncfg_json_member(doc, entry, "not_icmp_types"));
		rule->not_protocols = join_strings(doc, ncfg_json_member(doc, entry, "not_protocols"));
		rule->source_ports = join_strings(doc, ncfg_json_member(doc, entry, "source_ports"));
		rule->not_source_ports =
		    join_strings(doc, ncfg_json_member(doc, entry, "not_source_ports"));
		rule->reject_with = member_text(doc, entry, "reject_with");
		rule->to_type = member_text(doc, entry, "to_type");
		rule->tcp_flags = join_strings(doc, ncfg_json_member(doc, entry, "tcp_flags"));
		rule->not_tcp_flags = join_strings(doc, ncfg_json_member(doc, entry, "not_tcp_flags"));
		rule->connections_over =
		    (long)ncfg_json_int(doc, ncfg_json_member(doc, entry, "connections_over"), 0);
		rule->mark = member_text(doc, entry, "mark");
		rule->ct_mark = member_text(doc, entry, "ct_mark");
		rule->set_mark = member_text(doc, entry, "set_mark");
		rule->set_ct_mark = member_text(doc, entry, "set_ct_mark");
		rule->set_class = member_text(doc, entry, "set_class");
		rule->jump = member_text(doc, entry, "jump");
		if (!rule->mark || !rule->ct_mark || !rule->set_mark || !rule->set_ct_mark ||
		    !rule->set_class || !rule->jump) {
			return 0;
		}
		rule->dscp = (long)ncfg_json_int(doc, ncfg_json_member(doc, entry, "dscp"), -1);
		rule->set_dscp = (long)ncfg_json_int(doc, ncfg_json_member(doc, entry, "set_dscp"), -1);
		rule->restore_mark =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "restore_mark"), 0);
		rule->save_mark = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "save_mark"), 0);
		rule->notrack = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "notrack"), 0);
		rule->spoofed = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "spoofed"), 0);
		rule->user = member_text(doc, entry, "user");
		rule->group = member_text(doc, entry, "group");
		rule->not_users = join_strings(doc, ncfg_json_member(doc, entry, "not_users"));
		rule->not_groups = join_strings(doc, ncfg_json_member(doc, entry, "not_groups"));
		if (!rule->user || !rule->group || !rule->not_users || !rule->not_groups) {
			return 0;
		}
		rule->limit = member_text(doc, entry, "limit");
		rule->limit_over = member_text(doc, entry, "limit_over");
		if (!rule->reject_with || !rule->to_type || !rule->tcp_flags || !rule->not_tcp_flags || !rule->limit ||
		    !rule->limit_over) {
			return 0;
		}
		if (!rule->not_from || !rule->not_to || !rule->not_ports || !rule->not_interfaces ||
		    !rule->not_out_interfaces || !rule->not_mac || !rule->not_icmp_types ||
		    !rule->not_protocols || !rule->source_ports || !rule->not_source_ports) {
			return 0;
		}
		if (!rule->name || !rule->action || !rule->protocol || !rule->ports || !rule->from ||
		    !rule->to || !rule->interface || !rule->out_interface || !rule->states ||
		    !rule->stations || !rule->hours || !rule->days || !rule->over) {
			return 0;
		}
		/* The document omits `any`; the editor shows the word. */
		if (!rule->protocol[0]) {
			free(rule->protocol);
			rule->protocol = dup_string("any");
			if (!rule->protocol) {
				return 0;
			}
		}
		/* A protocol with no word is its number, as the language writes it
		 * (10.1004). */
		if (strcmp(rule->protocol, "number") == 0) {
			char number[8];

			(void)snprintf(number, sizeof(number), "%lld",
			    (long long)ncfg_json_int(doc, ncfg_json_member(doc, entry, "protocol_number"),
			        0));
			free(rule->protocol);
			rule->protocol = dup_string(number);
			if (!rule->protocol) {
				return 0;
			}
		}
	}
	return 1;
}

int ncfg_client_firewall(ncfg_client_t *client, ncfg_firewall_config_t *out, char *err,
                         size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t firewall = ncfg_json_member(doc, ncfg_json_root(doc), "firewall");
	if (ncfg_json_type(doc, firewall) != NCFG_JSON_OBJECT) {
		ncfg_json_free(doc);
		return 1;
	}
	out->present = 1;
	out->presets = join_strings(doc, ncfg_json_member(doc, firewall, "presets"));
	out->replaces = join_strings(doc, ncfg_json_member(doc, firewall, "replaces"));
	if (!out->presets || !out->replaces ||
	    !read_firewall_chain(doc, ncfg_json_member(doc, firewall, "input"), &out->input) ||
	    !read_firewall_chain(doc, ncfg_json_member(doc, firewall, "forward"), &out->forward) ||
	    !read_firewall_chain(doc, ncfg_json_member(doc, firewall, "output"), &out->output) ||
	    /* 0346: only where the document has them. */
	    ((out->has_prerouting = ncfg_json_type(doc, ncfg_json_member(doc, firewall,
	        "prerouting")) == NCFG_JSON_OBJECT) &&
	    !read_firewall_chain(doc, ncfg_json_member(doc, firewall, "prerouting"),
	        &out->prerouting)) ||
	    ((out->has_postrouting = ncfg_json_type(doc, ncfg_json_member(doc, firewall,
	        "postrouting")) == NCFG_JSON_OBJECT) &&
	    !read_firewall_chain(doc, ncfg_json_member(doc, firewall, "postrouting"),
	        &out->postrouting))) {
		ncfg_firewall_config_free(out);
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	/* The firewall's own chains (10.1011). */
	{
		uint32_t chains = ncfg_json_member(doc, firewall, "chains");
		size_t   count = ncfg_json_type(doc, chains) == NCFG_JSON_ARRAY
		    ? ncfg_json_count(doc, chains) : 0u;

		if (count && !(out->chains = calloc(count, sizeof(*out->chains)))) {
			ncfg_firewall_config_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
		for (size_t i = 0; i < count; i++) {
			uint32_t entry = ncfg_json_at(doc, chains, (uint32_t)i);

			out->chain_count = i + 1u;
			out->chains[i].name = member_text(doc, entry, "name");
			if (!out->chains[i].name ||
			    !read_firewall_chain(doc, entry, &out->chains[i].chain)) {
				ncfg_firewall_config_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_meshes_free(ncfg_meshes_t *meshes)
{
	if (!meshes) {
		return;
	}
	for (size_t i = 0; i < meshes->count; i++) {
		free(meshes->items[i].id);
		free(meshes->items[i].device);
		free(meshes->items[i].band);
		free(meshes->items[i].security);
		free(meshes->items[i].credential);
		free(meshes->items[i].unmodelled);
	}
	free(meshes->items);
	meshes->items = NULL;
	meshes->count = 0;
}

int ncfg_client_meshes(ncfg_client_t *client, ncfg_meshes_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t meshes = ncfg_json_member(doc, ncfg_json_root(doc), "meshes");
	uint32_t count = ncfg_json_count(doc, meshes);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t           entry = ncfg_json_at(doc, meshes, i);
		uint32_t           security = ncfg_json_member(doc, entry, "security");
		ncfg_mesh_entry_t *item = &out->items[i];

		item->id = member_text(doc, entry, "id");
		item->device = member_text(doc, entry, "device");
		item->channel = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "channel"), -1);
		item->band = member_text(doc, entry, "band");
		item->security = member_text(doc, security, "type");
		item->credential = security_credential(doc, security);
		item->unmodelled = dup_string("");
		/* The mesh ID is the label in every block the language can write
		 * (the renderer refuses any other), so it is checked rather than
		 * edited: a document whose ID differs came from somewhere else. */
		{
			char *hex = member_text(doc, entry, "mesh_id");
			char  label[2 * 32 + 1];
			size_t at;

			label[0] = '\0';
			for (at = 0; item->id && item->id[at] && at < 32u; at++) {
				(void)snprintf(label + 2u * at, 3u, "%02x", (unsigned char)item->id[at]);
			}
			if (hex && strcmp(hex, label) != 0) {
				note_unmodelled(&item->unmodelled, "mesh_id (not its label)");
			}
			free(hex);
		}
		if (!item->id || !item->device || !item->band || !item->security ||
		    !item->credential || !item->unmodelled) {
			ncfg_meshes_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_leases_free(ncfg_leases_t *leases)
{
	if (!leases) {
		return;
	}
	for (size_t i = 0; i < leases->count; i++) {
		free(leases->items[i].interface);
		free(leases->items[i].address);
		free(leases->items[i].mac);
		free(leases->items[i].hostname);
	}
	free(leases->items);
	leases->items = NULL;
	leases->count = 0;
}

int ncfg_client_leases(ncfg_client_t *client, ncfg_leases_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t backends = ncfg_json_member(doc, ncfg_json_root(doc), "backends");
	for (uint32_t i = 0; i < ncfg_json_count(doc, backends); i++) {
		uint32_t backend = ncfg_json_at(doc, backends, i);
		uint32_t leases = ncfg_json_member(doc, backend, "leases");
		uint32_t count = ncfg_json_count(doc, leases);

		if (!count ||
		    !ncfg_json_string_equals(doc, ncfg_json_member(doc, backend, "kind"), "dhcp_server")) {
			continue;
		}
		ncfg_lease_entry_t *grown = realloc(out->items, (out->count + count) * sizeof(*grown));
		if (!grown) {
			ncfg_leases_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
		out->items = grown;
		for (uint32_t at = 0; at < count; at++) {
			uint32_t            lease = ncfg_json_at(doc, leases, at);
			ncfg_lease_entry_t *one = &out->items[out->count++];

			one->interface = member_text(doc, backend, "interface");
			one->address = member_text(doc, lease, "address");
			one->mac = member_text(doc, lease, "mac");
			one->hostname = member_text(doc, lease, "hostname");
			one->expires = ncfg_json_int(doc, ncfg_json_member(doc, lease, "expires"), 0);
			if (!one->interface || !one->address || !one->mac || !one->hostname) {
				ncfg_leases_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_reservations_free(ncfg_reservations_t *reservations)
{
	if (!reservations) {
		return;
	}
	for (size_t i = 0; i < reservations->count; i++) {
		free(reservations->items[i].interface);
		free(reservations->items[i].name);
		free(reservations->items[i].mac);
		free(reservations->items[i].address);
	}
	free(reservations->items);
	reservations->items = NULL;
	reservations->count = 0;
}

int ncfg_client_reservations(ncfg_client_t *client, ncfg_reservations_t *out, char *err,
    size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t interfaces = ncfg_json_member(doc, ncfg_json_root(doc), "interfaces");
	for (uint32_t i = 0; i < ncfg_json_count(doc, interfaces); i++) {
		uint32_t interface = ncfg_json_at(doc, interfaces, i);
		uint32_t hosts = ncfg_json_member(doc, ncfg_json_member(doc, interface, "dhcp_server"),
		                                  "hosts");
		uint32_t count = ncfg_json_count(doc, hosts);

		if (!count) {
			continue;
		}
		ncfg_reserved_t *grown = realloc(out->items, (out->count + count) * sizeof(*grown));
		if (!grown) {
			ncfg_reservations_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
		out->items = grown;
		for (uint32_t at = 0; at < count; at++) {
			uint32_t         host = ncfg_json_at(doc, hosts, at);
			ncfg_reserved_t *one = &out->items[out->count++];

			one->interface = member_text(doc, interface, "name");
			one->name = member_text(doc, host, "name");
			one->mac = member_text(doc, host, "mac");
			one->address = member_text(doc, host, "address");
			if (!one->interface || !one->name || !one->mac || !one->address) {
				ncfg_reservations_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_firewall_counts_free(ncfg_firewall_counts_t *counts)
{
	if (!counts) {
		return;
	}
	for (size_t i = 0; i < counts->count; i++) {
		free(counts->items[i].chain);
		free(counts->items[i].name);
		free(counts->items[i].members);
	}
	free(counts->items);
	counts->items = NULL;
	counts->count = 0;
}

static void lines_free(char **lines, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		free(lines[i]);
	}
	free(lines);
}

void ncfg_firewall_elsewhere_free(ncfg_firewall_elsewhere_t *found)
{
	if (!found) {
		return;
	}
	lines_free(found->neighbours, found->neighbour_count);
	lines_free(found->input_droppers, found->input_dropper_count);
	lines_free(found->forward_droppers, found->forward_dropper_count);
	lines_free(found->legacy4, found->legacy4_count);
	lines_free(found->legacy6, found->legacy6_count);
	memset(found, 0, sizeof(*found));
}

int ncfg_client_firewall_elsewhere(ncfg_client_t *client, ncfg_firewall_elsewhere_t *out,
    char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	const uint32_t root = ncfg_json_root(doc);
	const struct {
		const char *name;
		char     ***list;
		size_t     *count;
	} fields[] = {
		{ "filter_neighbours", &out->neighbours, &out->neighbour_count },
		{ "input_droppers", &out->input_droppers, &out->input_dropper_count },
		{ "forward_droppers", &out->forward_droppers, &out->forward_dropper_count },
		{ "iptables_legacy", &out->legacy4, &out->legacy4_count },
		{ "ip6tables_legacy", &out->legacy6, &out->legacy6_count },
	};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		const uint32_t array = ncfg_json_member(doc, root, fields[i].name);

		*fields[i].list = string_list(doc, array, fields[i].count);
		if (*fields[i].count && !*fields[i].list) {
			*fields[i].count = 0;
			ncfg_firewall_elsewhere_free(out);
			ncfg_json_free(doc);
			set_error(err, err_size, "out of memory");
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

int ncfg_client_firewall_counts(ncfg_client_t *client, ncfg_firewall_counts_t *out, char *err,
    size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t firewall = ncfg_json_member(doc, ncfg_json_root(doc), "firewall");
	uint32_t rules = ncfg_json_member(doc, firewall, "rules");
	for (uint32_t i = 0; i < ncfg_json_count(doc, rules); i++) {
		uint32_t rule = ncfg_json_at(doc, rules, i);
		uint32_t packets = ncfg_json_member(doc, rule, "packets");
		char    *chain;
		char    *name;
		size_t   at;

		if (ncfg_json_type(doc, packets) != NCFG_JSON_NUMBER) {
			continue;
		}
		chain = member_text(doc, rule, "chain");
		name = member_text(doc, rule, "name");
		if (!chain || !name) {
			free(chain);
			free(name);
			ncfg_firewall_counts_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
		/* A written rule is several kernel rules sharing its name: one
		 * entry, their counts summed. */
		for (at = 0; at < out->count; at++) {
			if (strcmp(out->items[at].chain, chain) == 0 &&
			    strcmp(out->items[at].name, name) == 0) {
				break;
			}
		}
		if (at == out->count) {
			ncfg_firewall_count_t *grown =
			    realloc(out->items, (out->count + 1u) * sizeof(*grown));

			if (!grown) {
				free(chain);
				free(name);
				ncfg_firewall_counts_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
			out->items = grown;
			memset(&out->items[at], 0, sizeof(out->items[at]));
			out->items[at].chain = chain;
			out->items[at].name = name;
			out->count++;
		} else {
			free(chain);
			free(name);
		}
		out->items[at].packets += (unsigned long long)ncfg_json_int(doc, packets, 0);
		out->items[at].bytes +=
		    (unsigned long long)ncfg_json_int(doc, ncfg_json_member(doc, rule, "bytes"), 0);
	}
	/* The slots (0340): a rule a family, one entry a slot, with what each
	 * family's set holds joined into one list. */
	uint32_t slots = ncfg_json_member(doc, firewall, "slots");
	for (uint32_t i = 0; i < ncfg_json_count(doc, slots); i++) {
		uint32_t slot = ncfg_json_at(doc, slots, i);
		uint32_t members = ncfg_json_member(doc, slot, "members");
		char    *chain = member_text(doc, slot, "chain");
		char    *name = member_text(doc, slot, "name");
		size_t   at;

		if (!chain || !name) {
			free(chain);
			free(name);
			ncfg_firewall_counts_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
		for (at = 0; at < out->count; at++) {
			if (out->items[at].slot && strcmp(out->items[at].chain, chain) == 0 &&
			    strcmp(out->items[at].name, name) == 0) {
				break;
			}
		}
		if (at == out->count) {
			ncfg_firewall_count_t *grown =
			    realloc(out->items, (out->count + 1u) * sizeof(*grown));

			if (!grown) {
				free(chain);
				free(name);
				ncfg_firewall_counts_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
			out->items = grown;
			memset(&out->items[at], 0, sizeof(out->items[at]));
			out->items[at].chain = chain;
			out->items[at].name = name;
			out->items[at].slot = 1;
			out->items[at].members = dup_string("");
			out->count++;
			if (!out->items[at].members) {
				ncfg_firewall_counts_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
		} else {
			free(chain);
			free(name);
		}
		out->items[at].packets +=
		    (unsigned long long)ncfg_json_int(doc, ncfg_json_member(doc, slot, "packets"), 0);
		out->items[at].bytes +=
		    (unsigned long long)ncfg_json_int(doc, ncfg_json_member(doc, slot, "bytes"), 0);
		for (uint32_t m = 0; m < ncfg_json_count(doc, members); m++) {
			size_t      length = 0;
			const char *address = ncfg_json_string(doc, ncfg_json_at(doc, members, m),
			    &length);
			char        one[64];

			(void)snprintf(one, sizeof(one), "%.*s", (int)length, address ? address : "");
			if (one[0] && !join_one(&out->items[at].members, one)) {
				ncfg_firewall_counts_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_mappings_free(ncfg_mappings_t *mappings)
{
	if (!mappings) {
		return;
	}
	for (size_t i = 0; i < mappings->count; i++) {
		free(mappings->items[i].protocol);
		free(mappings->items[i].address);
		free(mappings->items[i].description);
	}
	free(mappings->items);
	mappings->items = NULL;
	mappings->count = 0;
}

int ncfg_client_upnp_mappings(ncfg_client_t *client, ncfg_mappings_t *out, char *err,
    size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_status(client, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t backends = ncfg_json_member(doc, ncfg_json_root(doc), "backends");
	for (uint32_t i = 0; i < ncfg_json_count(doc, backends); i++) {
		uint32_t backend = ncfg_json_at(doc, backends, i);
		uint32_t mappings = ncfg_json_member(doc, backend, "mappings");
		uint32_t count = ncfg_json_count(doc, mappings);

		if (!count ||
		    !ncfg_json_string_equals(doc, ncfg_json_member(doc, backend, "kind"), "upnp")) {
			continue;
		}
		ncfg_mapping_entry_t *grown = realloc(out->items, (out->count + count) * sizeof(*grown));
		if (!grown) {
			ncfg_mappings_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
		out->items = grown;
		for (uint32_t at = 0; at < count; at++) {
			uint32_t              mapping = ncfg_json_at(doc, mappings, at);
			ncfg_mapping_entry_t *one = &out->items[out->count++];

			one->protocol = member_text(doc, mapping, "protocol");
			one->address = member_text(doc, mapping, "address");
			one->description = member_text(doc, mapping, "description");
			one->external_port =
			    ncfg_json_int(doc, ncfg_json_member(doc, mapping, "external_port"), 0);
			one->internal_port =
			    ncfg_json_int(doc, ncfg_json_member(doc, mapping, "internal_port"), 0);
			one->expires = ncfg_json_int(doc, ncfg_json_member(doc, mapping, "expires"), 0);
			if (!one->protocol || !one->address || !one->description) {
				ncfg_mappings_free(out);
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_dns_records_free(ncfg_dns_records_t *records)
{
	if (!records) {
		return;
	}
	for (size_t i = 0; i < records->count; i++) {
		ncfg_dns_record_entry_t *one = &records->items[i];

		free(one->name);
		free(one->address);
		free(one->cname);
		free(one->mx);
		free(one->txt);
		free(one->srv);
		free(one->forward);
	}
	free(records->items);
	records->items = NULL;
	records->count = 0;
}

int ncfg_client_dns_records(ncfg_client_t *client, ncfg_dns_records_t *out, char *err,
                            size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t records = ncfg_json_member(doc, ncfg_json_root(doc), "dns_records");
	uint32_t count = ncfg_json_count(doc, records);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t                 entry = ncfg_json_at(doc, records, i);
		ncfg_dns_record_entry_t *one = &out->items[i];

		one->name = member_text(doc, entry, "name");
		one->address = joined_words(doc, ncfg_json_member(doc, entry, "address"));
		one->cname = member_text(doc, entry, "cname");
		one->mx = member_text(doc, entry, "mx");
		one->preference = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "preference"), -1);
		one->txt = member_text(doc, entry, "txt");
		one->srv = member_text(doc, entry, "srv");
		one->port = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "port"), -1);
		one->priority = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "priority"), -1);
		one->weight = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "weight"), -1);
		one->forward = joined_words(doc, ncfg_json_member(doc, entry, "forward"));
		if (!one->name || !one->address || !one->cname || !one->mx || !one->txt || !one->srv ||
		    !one->forward) {
			ncfg_dns_records_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_block_lists_free(ncfg_block_lists_t *lists)
{
	if (!lists) {
		return;
	}
	for (size_t i = 0; i < lists->count; i++) {
		free(lists->items[i].name);
		free(lists->items[i].domain);
		free(lists->items[i].file);
		free(lists->items[i].url);
		free(lists->items[i].allow);
	}
	free(lists->items);
	lists->items = NULL;
	lists->count = 0;
}

int ncfg_client_block_lists(ncfg_client_t *client, ncfg_block_lists_t *out, char *err,
                            size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t lists = ncfg_json_member(doc, ncfg_json_root(doc), "block_lists");
	uint32_t count = ncfg_json_count(doc, lists);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t                 entry = ncfg_json_at(doc, lists, i);
		ncfg_block_list_entry_t *one = &out->items[i];

		one->name = member_text(doc, entry, "name");
		one->domain = joined_words(doc, ncfg_json_member(doc, entry, "domain"));
		one->file = joined_words(doc, ncfg_json_member(doc, entry, "file"));
		one->url = joined_words(doc, ncfg_json_member(doc, entry, "url"));
		one->allow = joined_words(doc, ncfg_json_member(doc, entry, "allow"));
		if (!one->name || !one->domain || !one->file || !one->url || !one->allow) {
			ncfg_block_lists_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_host_lists_free(ncfg_host_lists_t *lists)
{
	if (!lists) {
		return;
	}
	for (size_t i = 0; i < lists->count; i++) {
		free(lists->items[i].name);
		free(lists->items[i].mac);
		free(lists->items[i].addresses);
		free(lists->items[i].file);
		free(lists->items[i].sha256);
	}
	free(lists->items);
	lists->items = NULL;
	lists->count = 0;
}

int ncfg_client_host_lists(ncfg_client_t *client, ncfg_host_lists_t *out, char *err,
                           size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t lists = ncfg_json_member(doc, ncfg_json_root(doc), "host_lists");
	uint32_t count = ncfg_json_count(doc, lists);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, lists, i);

		out->items[i].name = member_text(doc, entry, "name");
		out->items[i].mac = join_strings(doc, ncfg_json_member(doc, entry, "mac"));
		out->items[i].addresses = join_strings(doc, ncfg_json_member(doc, entry, "address"));
		out->items[i].file = join_strings(doc, ncfg_json_member(doc, entry, "file"));
		out->items[i].sha256 = join_strings(doc, ncfg_json_member(doc, entry, "sha256"));
		if (!out->items[i].name || !out->items[i].mac || !out->items[i].addresses ||
		    !out->items[i].file || !out->items[i].sha256) {
			ncfg_host_lists_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_zones_free(ncfg_zones_t *zones)
{
	if (!zones) {
		return;
	}
	for (size_t i = 0; i < zones->count; i++) {
		free(zones->items[i].name);
		free(zones->items[i].reach);
		free(zones->items[i].client_limit);
		free(zones->items[i].hosts);
		free(zones->items[i].clients);
	}
	free(zones->items);
	zones->items = NULL;
	zones->count = 0;
}

int ncfg_client_zones(ncfg_client_t *client, ncfg_zones_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t zones = ncfg_json_member(doc, ncfg_json_root(doc), "zones");
	uint32_t count = ncfg_json_count(doc, zones);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, zones, i);

		out->items[i].name = member_text(doc, entry, "name");
		out->items[i].reach = join_strings(doc, ncfg_json_member(doc, entry, "reach"));
		out->items[i].client_limit = member_text(doc, entry, "client_limit");
		out->items[i].hosts = join_strings(doc, ncfg_json_member(doc, entry, "hosts"));
		out->items[i].clients = join_strings(doc, ncfg_json_member(doc, entry, "clients"));
		if (!out->items[i].name || !out->items[i].reach || !out->items[i].client_limit ||
		    !out->items[i].hosts || !out->items[i].clients) {
			ncfg_zones_free(out);
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

/* ------------------------------------------------------------------------ *
 * The switches and controllers this host sets (10.1123)
 * ------------------------------------------------------------------------ */

static char *secret_reference(const ncfg_json_doc_t *doc, uint32_t object, const char *name);

/* Text that is kept, or marks the conversion failed: NULL is out of memory. */
static char *kept(int *failed, char *text)
{
	if (!text) {
		*failed = 1;
	}
	return text;
}

/* A string member, NULL where the member is absent -- what a block leaves to
 * the device -- and "" never invented. OOM is *FAILED. */
static char *member_or_null(const ncfg_json_doc_t *doc, uint32_t object, const char *name,
                            int *failed)
{
	size_t      length = 0;
	const char *text;

	if (!has_member(doc, object, name)) {
		return NULL;
	}
	text = ncfg_json_string(doc, ncfg_json_member(doc, object, name), &length);
	return kept(failed, dup_text(text ? text : "", text ? length : 0u));
}

/* A choice a block may leave out: -1 absent, else 0 or 1. */
static int choice_of(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	if (!has_member(doc, object, name)) {
		return -1;
	}
	return ncfg_json_bool(doc, ncfg_json_member(doc, object, name), 0) ? 1 : 0;
}

static int int_of(const ncfg_json_doc_t *doc, uint32_t object, const char *name, int fallback)
{
	int64_t value = ncfg_json_int(doc, ncfg_json_member(doc, object, name), fallback);

	return value < -2147483647 || value > 2147483647 ? fallback : (int)value;
}

static char **kept_list(int *failed, const ncfg_json_doc_t *doc, uint32_t array, size_t *count)
{
	char **items = string_list(doc, array, count);

	if (*count && !items) {
		*failed = 1;
		*count = 0;
	}
	for (size_t at = 0; items && at < *count; at++) {
		if (!items[at]) {
			*failed = 1;
		}
	}
	return items;
}

static void list_free(char **items, size_t count)
{
	for (size_t at = 0; items && at < count; at++) {
		free(items[at]);
	}
	free(items);
}

/* The entry of LIST named NAME, or NCFG_JSON_NONE. */
static uint32_t named_entry(const ncfg_json_doc_t *doc, uint32_t list, const char *name)
{
	uint32_t count = ncfg_json_count(doc, list);

	for (uint32_t at = 0; name && at < count; at++) {
		uint32_t entry = ncfg_json_at(doc, list, at);

		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "name"), name)) {
			return entry;
		}
	}
	return NCFG_JSON_NONE;
}

/* The block half of `show` and the observation half of `status`, both
 * asked; a refusal of either is the call's. */
static int ask_both(ncfg_client_t *client, ncfg_json_doc_t **shown, ncfg_json_doc_t **status,
                    char *err, size_t err_size)
{
	*status = NULL;
	*shown = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!*shown) {
		return 0;
	}
	if (took_refusal(*shown, err, err_size)) {
		ncfg_json_free(*shown);
		*shown = NULL;
		return 0;
	}
	*status = ncfg_client_status(client, err, err_size);
	if (!*status || took_refusal(*status, err, err_size)) {
		ncfg_json_free(*status);
		ncfg_json_free(*shown);
		*shown = *status = NULL;
		return 0;
	}
	return 1;
}

static void switch_entry_free(ncfg_managed_switch_entry_t *sw)
{
	free(sw->name);
	free(sw->address);
	free(sw->snmp_version);
	free(sw->snmp_user);
	free(sw->snmp_auth);
	free(sw->snmp_privacy);
	free(sw->auth_secret);
	free(sw->privacy_secret);
	free(sw->community_secret);
	free(sw->system_name);
	free(sw->location);
	free(sw->contact);
	list_free(sw->vlans, sw->vlan_count);
	list_free(sw->vlan_names, sw->vlan_name_count);
	list_free(sw->uplinks, sw->uplink_count);
	for (size_t at = 0; sw->ports && at < sw->port_count; at++) {
		free(sw->ports[at].name);
		free(sw->ports[at].alias);
	}
	free(sw->ports);
	free(sw->note);
	free(sw->object_id);
	free(sw->seen_system_name);
	free(sw->seen_location);
	free(sw->seen_contact);
	free(sw->save_known);
	list_free(sw->seen_vlans, sw->seen_vlan_count);
	list_free(sw->seen_vlan_names, sw->seen_vlan_name_count);
	for (size_t at = 0; sw->seen_ports && at < sw->seen_port_count; at++) {
		free(sw->seen_ports[at].name);
		free(sw->seen_ports[at].alias);
	}
	free(sw->seen_ports);
	for (size_t at = 0; sw->neighbours && at < sw->neighbour_count; at++) {
		free(sw->neighbours[at].port);
		free(sw->neighbours[at].system_name);
		free(sw->neighbours[at].port_id);
		free(sw->neighbours[at].port_description);
		free(sw->neighbours[at].chassis);
	}
	free(sw->neighbours);
	free(sw->neighbours_note);
	memset(sw, 0, sizeof(*sw));
}

void ncfg_managed_switches_free(ncfg_managed_switches_t *switches)
{
	if (!switches) {
		return;
	}
	for (size_t at = 0; switches->items && at < switches->count; at++) {
		switch_entry_free(&switches->items[at]);
	}
	free(switches->items);
	switches->items = NULL;
	switches->count = 0;
}

static void read_switch_block(const ncfg_json_doc_t *doc, uint32_t entry,
                              ncfg_managed_switch_entry_t *sw, int *failed)
{
	uint32_t ports = ncfg_json_member(doc, entry, "ports");
	uint32_t count = ncfg_json_count(doc, ports);

	sw->name = kept(failed, member_text(doc, entry, "name"));
	sw->address = kept(failed, member_text(doc, entry, "address"));
	sw->port = int_of(doc, entry, "port", 0);
	sw->snmp_version = kept(failed, member_text(doc, entry, "snmp_version"));
	sw->snmp_user = kept(failed, member_text(doc, entry, "snmp_user"));
	sw->snmp_auth = kept(failed, member_text(doc, entry, "snmp_auth"));
	sw->snmp_privacy = kept(failed, member_text(doc, entry, "snmp_privacy"));
	sw->auth_secret = kept(failed, secret_reference(doc, entry, "auth_secret"));
	sw->privacy_secret = kept(failed, secret_reference(doc, entry, "privacy_secret"));
	sw->community_secret = kept(failed, secret_reference(doc, entry, "community_secret"));
	sw->system_name = member_or_null(doc, entry, "system_name", failed);
	sw->location = member_or_null(doc, entry, "location", failed);
	sw->contact = member_or_null(doc, entry, "contact", failed);
	sw->vlans = kept_list(failed, doc, ncfg_json_member(doc, entry, "vlans"), &sw->vlan_count);
	sw->vlan_names = kept_list(failed, doc, ncfg_json_member(doc, entry, "vlan_names"),
	    &sw->vlan_name_count);
	sw->management_vlan = int_of(doc, entry, "management_vlan", 0);
	sw->uplinks = kept_list(failed, doc, ncfg_json_member(doc, entry, "uplinks"),
	    &sw->uplink_count);
	sw->save = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "save"), 0);
	if (count) {
		sw->ports = calloc(count, sizeof(*sw->ports));
		if (!sw->ports) {
			*failed = 1;
			return;
		}
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                  port = ncfg_json_at(doc, ports, at);
		ncfg_switch_port_block_t *one = &sw->ports[sw->port_count++];

		one->name = kept(failed, member_text(doc, port, "name"));
		one->alias = member_or_null(doc, port, "alias", failed);
		one->enabled = choice_of(doc, port, "enabled");
		one->poe = choice_of(doc, port, "poe");
	}
}

static void read_switch_seen(const ncfg_json_doc_t *doc, uint32_t seen,
                             ncfg_managed_switch_entry_t *sw, int *failed)
{
	uint32_t ports = ncfg_json_member(doc, seen, "ports");
	uint32_t heard = ncfg_json_member(doc, seen, "neighbours");
	uint32_t count;

	sw->observed = 1;
	sw->reachable = ncfg_json_bool(doc, ncfg_json_member(doc, seen, "reachable"), 0);
	sw->note = kept(failed, member_text(doc, seen, "note"));
	sw->age = int_of(doc, seen, "age", 0);
	sw->object_id = kept(failed, member_text(doc, seen, "object_id"));
	sw->seen_system_name = kept(failed, member_text(doc, seen, "system_name"));
	sw->seen_location = kept(failed, member_text(doc, seen, "location"));
	sw->seen_contact = kept(failed, member_text(doc, seen, "contact"));
	sw->standard_vlans = ncfg_json_bool(doc, ncfg_json_member(doc, seen, "standard_vlans"), 0);
	sw->save_known = kept(failed, member_text(doc, seen, "save_known"));
	sw->seen_vlans = kept_list(failed, doc, ncfg_json_member(doc, seen, "vlans"),
	    &sw->seen_vlan_count);
	sw->seen_vlan_names = kept_list(failed, doc, ncfg_json_member(doc, seen, "vlan_names"),
	    &sw->seen_vlan_name_count);
	sw->neighbours_note = kept(failed, member_text(doc, seen, "neighbours_note"));
	count = ncfg_json_count(doc, ports);
	if (count && !(sw->seen_ports = calloc(count, sizeof(*sw->seen_ports)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                 port = ncfg_json_at(doc, ports, at);
		ncfg_switch_port_seen_t *one = &sw->seen_ports[sw->seen_port_count++];

		one->name = kept(failed, member_text(doc, port, "name"));
		one->alias = kept(failed, member_text(doc, port, "alias"));
		one->enabled = int_of(doc, port, "enabled", -1);
		one->link = int_of(doc, port, "link", -1);
		one->poe = int_of(doc, port, "poe", -1);
		one->pvid = int_of(doc, port, "pvid", 0);
	}
	count = ncfg_json_count(doc, heard);
	if (count && !(sw->neighbours = calloc(count, sizeof(*sw->neighbours)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                 one_heard = ncfg_json_at(doc, heard, at);
		ncfg_switch_neighbour_t *one = &sw->neighbours[sw->neighbour_count++];

		one->port = kept(failed, member_text(doc, one_heard, "port"));
		one->system_name = kept(failed, member_text(doc, one_heard, "system_name"));
		one->port_id = kept(failed, member_text(doc, one_heard, "port_id"));
		one->port_description = kept(failed, member_text(doc, one_heard, "port_description"));
		one->chassis = kept(failed, member_text(doc, one_heard, "chassis"));
	}
}

int ncfg_client_managed_switches(ncfg_client_t *client, ncfg_managed_switches_t *out, char *err,
                                 size_t err_size)
{
	ncfg_json_doc_t *shown;
	ncfg_json_doc_t *status;
	int              failed = 0;

	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;
	if (!ask_both(client, &shown, &status, err, err_size)) {
		return 0;
	}
	uint32_t blocks = ncfg_json_member(shown, ncfg_json_root(shown), "managed_switches");
	uint32_t seen = ncfg_json_member(status, ncfg_json_root(status), "managed_switches");
	uint32_t count = ncfg_json_count(shown, blocks);

	if (count && !(out->items = calloc(count, sizeof(*out->items)))) {
		failed = 1;
	}
	for (uint32_t at = 0; !failed && at < count; at++) {
		ncfg_managed_switch_entry_t *sw = &out->items[out->count++];
		uint32_t                     found;

		read_switch_block(shown, ncfg_json_at(shown, blocks, at), sw, &failed);
		found = failed ? NCFG_JSON_NONE : named_entry(status, seen, sw->name);
		if (found != NCFG_JSON_NONE) {
			read_switch_seen(status, found, sw, &failed);
		}
	}
	ncfg_json_free(shown);
	ncfg_json_free(status);
	if (failed) {
		ncfg_managed_switches_free(out);
		set_error(err, err_size, "out of memory");
		return 0;
	}
	return 1;
}

static void unifi_entry_free(ncfg_unifi_entry_t *u)
{
	free(u->name);
	free(u->url);
	free(u->api_key);
	free(u->certificate);
	free(u->site);
	for (size_t at = 0; u->vlans && at < u->vlan_count; at++) {
		free(u->vlans[at].name);
	}
	free(u->vlans);
	for (size_t at = 0; u->access_points && at < u->access_point_count; at++) {
		ncfg_unifi_access_point_block_t *point = &u->access_points[at];

		free(point->name);
		free(point->vlan);
		list_free(point->bands, point->band_count);
		free(point->security);
		free(point->passphrase);
		free(point->proto);
	}
	free(u->access_points);
	free(u->problem);
	free(u->version);
	free(u->presented);
	for (size_t at = 0; u->networks && at < u->network_count; at++) {
		free(u->networks[at].name);
		free(u->networks[at].management);
	}
	free(u->networks);
	for (size_t at = 0; u->broadcasts && at < u->broadcast_count; at++) {
		free(u->broadcasts[at].name);
		free(u->broadcasts[at].security);
		free(u->broadcasts[at].vlan);
		free(u->broadcasts[at].bands);
	}
	free(u->broadcasts);
	for (size_t at = 0; u->devices && at < u->device_count; at++) {
		ncfg_unifi_device_seen_t *device = &u->devices[at];

		free(device->name);
		free(device->model);
		free(device->mac_address);
		free(device->address);
		free(device->state);
		free(device->firmware);
	}
	free(u->devices);
	free(u->devices_problem);
	list_free(u->owned, u->owned_count);
	free(u->private_note);
	for (size_t at = 0; u->radios && at < u->radio_count; at++) {
		free(u->radios[at].device);
		free(u->radios[at].device_name);
		free(u->radios[at].radio);
		free(u->radios[at].band);
	}
	free(u->radios);
	for (size_t at = 0; u->bssids && at < u->bssid_count; at++) {
		free(u->bssids[at].device);
		free(u->bssids[at].device_name);
		free(u->bssids[at].bssid);
		free(u->bssids[at].essid);
		free(u->bssids[at].radio);
		free(u->bssids[at].band);
	}
	free(u->bssids);
	for (size_t at = 0; u->ports && at < u->port_count; at++) {
		ncfg_unifi_port_seen_t *port = &u->ports[at];

		free(port->device);
		free(port->device_name);
		free(port->name);
		free(port->poe_mode);
		free(port->poe_watts);
		free(port->networks_from);
		free(port->native);
		free(port->tagging);
		list_free(port->tagged, port->tagged_count);
		list_free(port->excluded, port->excluded_count);
	}
	free(u->ports);
	memset(u, 0, sizeof(*u));
}

void ncfg_unifis_free(ncfg_unifis_t *unifis)
{
	if (!unifis) {
		return;
	}
	for (size_t at = 0; unifis->items && at < unifis->count; at++) {
		unifi_entry_free(&unifis->items[at]);
	}
	free(unifis->items);
	unifis->items = NULL;
	unifis->count = 0;
}

static void read_unifi_block(const ncfg_json_doc_t *doc, uint32_t entry, ncfg_unifi_entry_t *u,
                             int *failed)
{
	uint32_t vlans = ncfg_json_member(doc, entry, "vlans");
	uint32_t points = ncfg_json_member(doc, entry, "access_points");
	uint32_t count;

	u->name = kept(failed, member_text(doc, entry, "name"));
	u->url = kept(failed, member_text(doc, entry, "url"));
	u->api_key = kept(failed, secret_reference(doc, entry, "api_key"));
	u->certificate = kept(failed, member_text(doc, entry, "certificate"));
	u->site = kept(failed, member_text(doc, entry, "site"));
	count = ncfg_json_count(doc, vlans);
	if (count && !(u->vlans = calloc(count, sizeof(*u->vlans)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                 vlan = ncfg_json_at(doc, vlans, at);
		ncfg_unifi_vlan_block_t *one = &u->vlans[u->vlan_count++];

		one->name = kept(failed, member_text(doc, vlan, "name"));
		one->id = int_of(doc, vlan, "id", 0);
		one->enabled = choice_of(doc, vlan, "enabled");
	}
	count = ncfg_json_count(doc, points);
	if (count && !(u->access_points = calloc(count, sizeof(*u->access_points)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                         point = ncfg_json_at(doc, points, at);
		uint32_t                         security = ncfg_json_member(doc, point, "security");
		ncfg_unifi_access_point_block_t *one = &u->access_points[u->access_point_count++];

		one->name = kept(failed, member_text(doc, point, "name"));
		one->vlan = kept(failed, member_text(doc, point, "vlan"));
		one->bands = kept_list(failed, doc, ncfg_json_member(doc, point, "bands"),
		    &one->band_count);
		one->enabled = choice_of(doc, point, "enabled");
		one->hidden = choice_of(doc, point, "hidden");
		one->fast_roaming = choice_of(doc, point, "fast_roaming");
		one->steering = choice_of(doc, point, "steering");
		one->isolate_stations = choice_of(doc, point, "isolate_stations");
		one->security = kept(failed, member_text(doc, security, "type"));
		one->passphrase = kept(failed, secret_reference(doc, security, "passphrase"));
		/* The model's word for the generation, in the configuration's
		 * spelling, which is what a block is written back in. */
		one->proto = kept(failed, member_text(doc, security, "proto"));
		if (one->proto && strcmp(one->proto, "wpa2_wpa3") == 0) {
			free(one->proto);
			one->proto = kept(failed, dup_string("wpa2+wpa3"));
		}
	}
}

/* The private API's rows of an observation (10.1115), as written there:
 * absent is not given. */
/* A string member, or NULL where it is absent, null or not a string: what
 * the controller did not give. OOM is *FAILED. */
static char *given_text(const ncfg_json_doc_t *doc, uint32_t object, const char *name,
                        int *failed)
{
	size_t      length = 0;
	const char *text = ncfg_json_string(doc, ncfg_json_member(doc, object, name), &length);

	return text ? kept(failed, dup_text(text, length)) : NULL;
}

static void read_unifi_private(const ncfg_json_doc_t *doc, uint32_t seen, ncfg_unifi_entry_t *u,
                               int *failed)
{
	uint32_t radios = ncfg_json_member(doc, seen, "radios");
	uint32_t bssids = ncfg_json_member(doc, seen, "bssids");
	uint32_t ports = ncfg_json_member(doc, seen, "ports");
	uint32_t count;

	u->private_read = ncfg_json_bool(doc, ncfg_json_member(doc, seen, "private_read"), 0);
	u->private_note = given_text(doc, seen, "private_note", failed);
	count = ncfg_json_count(doc, radios);
	if (count && !(u->radios = calloc(count, sizeof(*u->radios)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                 one = ncfg_json_at(doc, radios, at);
		ncfg_unifi_radio_seen_t *row = &u->radios[u->radio_count++];

		row->device = given_text(doc, one, "device", failed);
		row->device_name = given_text(doc, one, "device_name", failed);
		row->radio = given_text(doc, one, "radio", failed);
		row->band = given_text(doc, one, "band", failed);
		row->channel = int_of(doc, one, "channel", -1);
		row->clients = int_of(doc, one, "clients", -1);
		row->utilisation = int_of(doc, one, "utilisation", -1);
	}
	count = ncfg_json_count(doc, bssids);
	if (count && !(u->bssids = calloc(count, sizeof(*u->bssids)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                 one = ncfg_json_at(doc, bssids, at);
		ncfg_unifi_bssid_seen_t *row = &u->bssids[u->bssid_count++];

		row->device = given_text(doc, one, "device", failed);
		row->device_name = given_text(doc, one, "device_name", failed);
		row->bssid = given_text(doc, one, "bssid", failed);
		row->essid = given_text(doc, one, "essid", failed);
		row->radio = given_text(doc, one, "radio", failed);
		row->band = given_text(doc, one, "band", failed);
		row->channel = int_of(doc, one, "channel", -1);
		row->clients = int_of(doc, one, "clients", -1);
	}
	count = ncfg_json_count(doc, ports);
	if (count && !(u->ports = calloc(count, sizeof(*u->ports)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                one = ncfg_json_at(doc, ports, at);
		ncfg_unifi_port_seen_t *row = &u->ports[u->port_count++];

		row->device = given_text(doc, one, "device", failed);
		row->device_name = given_text(doc, one, "device_name", failed);
		row->port = int_of(doc, one, "port", -1);
		row->name = given_text(doc, one, "name", failed);
		row->link = int_of(doc, one, "link", -1);
		row->speed = int_of(doc, one, "speed", -1);
		row->poe_capable = int_of(doc, one, "poe_capable", -1);
		row->poe_mode = given_text(doc, one, "poe_mode", failed);
		row->poe_watts = given_text(doc, one, "poe_watts", failed);
		row->networks_from = given_text(doc, one, "networks_from", failed);
		row->native = given_text(doc, one, "native", failed);
		row->tagging = given_text(doc, one, "tagging", failed);
		row->tagged = kept_list(failed, doc, ncfg_json_member(doc, one, "tagged"),
		    &row->tagged_count);
		row->excluded = kept_list(failed, doc, ncfg_json_member(doc, one, "excluded"),
		    &row->excluded_count);
	}
}

static void read_unifi_seen(const ncfg_json_doc_t *doc, uint32_t seen, ncfg_unifi_entry_t *u,
                            int *failed)
{
	uint32_t networks = ncfg_json_member(doc, seen, "vlans");
	uint32_t points = ncfg_json_member(doc, seen, "access_points");
	uint32_t devices = ncfg_json_member(doc, seen, "devices");
	uint32_t count;

	u->observed = 1;
	u->reached = ncfg_json_bool(doc, ncfg_json_member(doc, seen, "reached"), 0);
	u->problem = kept(failed, member_text(doc, seen, "problem"));
	u->version = kept(failed, member_text(doc, seen, "version"));
	u->certificate_matches = int_of(doc, seen, "certificate_matches", -1);
	u->presented = kept(failed, member_text(doc, seen, "presented"));
	u->devices_problem = kept(failed, member_text(doc, seen, "devices_problem"));
	u->owned = kept_list(failed, doc, ncfg_json_member(doc, seen, "owned"), &u->owned_count);
	count = ncfg_json_count(doc, networks);
	if (count && !(u->networks = calloc(count, sizeof(*u->networks)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                   network = ncfg_json_at(doc, networks, at);
		ncfg_unifi_network_seen_t *one = &u->networks[u->network_count++];

		one->name = kept(failed, member_text(doc, network, "name"));
		one->management = kept(failed, member_text(doc, network, "management"));
		one->vlan_id = int_of(doc, network, "vlan_id", 0);
		one->enabled = ncfg_json_bool(doc, ncfg_json_member(doc, network, "enabled"), 0);
	}
	count = ncfg_json_count(doc, points);
	if (count && !(u->broadcasts = calloc(count, sizeof(*u->broadcasts)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                     point = ncfg_json_at(doc, points, at);
		ncfg_unifi_broadcast_seen_t *one = &u->broadcasts[u->broadcast_count++];

		one->name = kept(failed, member_text(doc, point, "name"));
		one->security = kept(failed, member_text(doc, point, "security"));
		one->vlan = kept(failed, member_text(doc, point, "vlan"));
		one->bands = kept(failed, join_strings(doc, ncfg_json_member(doc, point, "bands")));
		one->enabled = ncfg_json_bool(doc, ncfg_json_member(doc, point, "enabled"), 0);
		one->hidden = ncfg_json_bool(doc, ncfg_json_member(doc, point, "hidden"), 0);
		one->steering = ncfg_json_bool(doc, ncfg_json_member(doc, point, "steering"), 0);
		one->isolate_stations = ncfg_json_bool(doc, ncfg_json_member(doc, point,
		    "isolate_stations"), 0);
		one->fast_roaming = ncfg_json_bool(doc, ncfg_json_member(doc, point, "fast_roaming"), 0);
		one->passphrase_matches = int_of(doc, point, "passphrase_matches", -1);
	}
	read_unifi_private(doc, seen, u, failed);
	count = ncfg_json_count(doc, devices);
	if (count && !(u->devices = calloc(count, sizeof(*u->devices)))) {
		*failed = 1;
		return;
	}
	for (uint32_t at = 0; at < count; at++) {
		uint32_t                  device = ncfg_json_at(doc, devices, at);
		ncfg_unifi_device_seen_t *one = &u->devices[u->device_count++];

		one->name = kept(failed, member_text(doc, device, "name"));
		one->model = kept(failed, member_text(doc, device, "model"));
		one->mac_address = kept(failed, member_text(doc, device, "mac_address"));
		one->address = kept(failed, member_text(doc, device, "address"));
		one->state = kept(failed, member_text(doc, device, "state"));
		one->firmware = kept(failed, member_text(doc, device, "firmware"));
		one->firmware_updatable = ncfg_json_bool(doc, ncfg_json_member(doc, device,
		    "firmware_updatable"), 0);
	}
}

int ncfg_client_unifis(ncfg_client_t *client, ncfg_unifis_t *out, char *err, size_t err_size)
{
	ncfg_json_doc_t *shown;
	ncfg_json_doc_t *status;
	int              failed = 0;

	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;
	if (!ask_both(client, &shown, &status, err, err_size)) {
		return 0;
	}
	uint32_t blocks = ncfg_json_member(shown, ncfg_json_root(shown), "unifi");
	uint32_t seen = ncfg_json_member(status, ncfg_json_root(status), "unifi");
	uint32_t count = ncfg_json_count(shown, blocks);

	if (count && !(out->items = calloc(count, sizeof(*out->items)))) {
		failed = 1;
	}
	for (uint32_t at = 0; !failed && at < count; at++) {
		ncfg_unifi_entry_t *u = &out->items[out->count++];
		uint32_t            found;

		u->certificate_matches = -1;
		read_unifi_block(shown, ncfg_json_at(shown, blocks, at), u, &failed);
		found = failed ? NCFG_JSON_NONE : named_entry(status, seen, u->name);
		if (found != NCFG_JSON_NONE) {
			read_unifi_seen(status, found, u, &failed);
		}
	}
	ncfg_json_free(shown);
	ncfg_json_free(status);
	if (failed) {
		ncfg_unifis_free(out);
		set_error(err, err_size, "out of memory");
		return 0;
	}
	return 1;
}

int ncfg_client_unifi_fingerprint(ncfg_client_t *client, const char *url, char **certificate,
                                  char *err, size_t err_size)
{
	if (!certificate) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	*certificate = NULL;
	if (!url || strncmp(url, "https://", 8) != 0) {
		set_error(err, err_size, "a controller is reached at https://HOST[:PORT]");
		return 0;
	}

	char request[512];
	int head = snprintf(request, sizeof(request), "{\"request\":\"unifi_fingerprint\",\"url\":");
	if (head < 0 || (size_t)head >= sizeof(request)) {
		set_error(err, err_size, "the address is too long to ask about");
		return 0;
	}
	size_t at = (size_t)head;
	size_t span = ncfg_client_quote(url, request + at, sizeof(request) - at);
	if (!span || at + span + 2 > sizeof(request)) {
		set_error(err, err_size, "the address is too long to ask about");
		return 0;
	}
	at += span;
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t root = ncfg_json_root(doc);
	char *found = NULL;
	if (ncfg_json_string_equals(doc, ncfg_json_member(doc, root, "response"), "fingerprint")) {
		found = member_text(doc, root, "certificate");
	}
	ncfg_json_free(doc);
	if (!found || strncmp(found, "sha256:", 7) != 0) {
		free(found);
		set_error(err, err_size, "the daemon did not answer with a certificate");
		return 0;
	}
	*certificate = found;
	return 1;
}

void ncfg_traffic_devices_free(ncfg_traffic_devices_t *devices)
{
	for (size_t i = 0; devices && i < devices->count; i++) {
		free(devices->items[i].address);
		free(devices->items[i].mac);
		free(devices->items[i].name);
	}
	if (devices) {
		free(devices->items);
		devices->items = NULL;
		devices->count = 0;
	}
}

int ncfg_client_traffic(ncfg_client_t *client, ncfg_traffic_devices_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"traffic\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t root = ncfg_json_root(doc);
	uint32_t rows = ncfg_json_member(doc, root, "devices");
	uint32_t count = ncfg_json_count(doc, rows);

	out->over_ms = ncfg_json_int(doc, ncfg_json_member(doc, root, "over_ms"), 0);
	out->uncounted = ncfg_json_int(doc, ncfg_json_member(doc, root, "uncounted"), 0);
	if (count) {
		out->items = calloc(count, sizeof(*out->items));
		if (!out->items) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, rows, i);

		out->items[i].address = member_text(doc, entry, "address");
		out->items[i].mac = member_text(doc, entry, "mac");
		out->items[i].name = member_text(doc, entry, "name");
		out->items[i].down = ncfg_json_int(doc, ncfg_json_member(doc, entry, "down"), 0);
		out->items[i].up = ncfg_json_int(doc, ncfg_json_member(doc, entry, "up"), 0);
		out->items[i].connections = ncfg_json_int(doc, ncfg_json_member(doc, entry, "connections"), 0);
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_log_entries_free(ncfg_log_entries_t *entries)
{
	if (!entries) {
		return;
	}
	for (size_t i = 0; i < entries->count; i++) {
		free(entries->items[i].level);
		free(entries->items[i].subsystem);
		free(entries->items[i].text);
	}
	free(entries->items);
	entries->items = NULL;
	entries->count = 0;
}

int ncfg_client_log(ncfg_client_t *client, ncfg_log_entries_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"log\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t lines = ncfg_json_member(doc, ncfg_json_root(doc), "lines");
	uint32_t count = ncfg_json_count(doc, lines);
	if (!count) {
		/* A daemon told to log errors only may have written none. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, lines, i);

		out->items[i].at_ms = ncfg_json_int(doc, ncfg_json_member(doc, entry, "at_ms"), 0);
		out->items[i].level = member_text(doc, entry, "level");
		out->items[i].subsystem = member_text(doc, entry, "subsystem");
		out->items[i].text = member_text(doc, entry, "text");
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_bluetooths_free(ncfg_bluetooths_t *devices)
{
	if (!devices) {
		return;
	}
	for (size_t i = 0; i < devices->count; i++) {
		free(devices->items[i].id);
		free(devices->items[i].address);
		free(devices->items[i].profile);
	}
	free(devices->items);
	devices->items = NULL;
	devices->count = 0;
}

int ncfg_client_bluetooth(ncfg_client_t *client, ncfg_bluetooths_t *out, char *err,
                          size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t devices = ncfg_json_member(doc, ncfg_json_root(doc), "bluetooth");
	uint32_t count = ncfg_json_count(doc, devices);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, devices, i);
		out->items[i].id = member_text(doc, entry, "id");
		out->items[i].address = member_text(doc, entry, "address");
		out->items[i].profile = member_text(doc, entry, "profile");
		out->items[i].autoconnect =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "autoconnect"), 0);
	}
	ncfg_json_free(doc);
	return 1;
}

/* A principal as the configuration spells it.
 *
 * The wire form is either a bare string -- "root", "any" -- or a one-member
 * object, {"group":"netdev"}. Rendered back to the configuration's own
 * spelling rather than to something this file invents, so that what a table
 * shows is what an operator would type.
 */
/* `now` where the object has it, else `before` -- a tier's name since 0327
 * and the one it replaced. */
static const char *tier_member_name(const ncfg_json_doc_t *doc, uint32_t object, const char *now,
    const char *before)
{
	return ncfg_json_member(doc, object, now) != NCFG_JSON_NONE ? now : before;
}

static char *principal_text(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	uint32_t member = ncfg_json_member(doc, object, name);
	size_t length = 0;
	const char *text = ncfg_json_string(doc, member, &length);

	if (text) {
		return dup_text(text, length);
	}
	for (size_t i = 0; i < 2; i++) {
		const char *kind = i ? "group" : "user";
		uint32_t inner = ncfg_json_member(doc, member, kind);
		const char *who = ncfg_json_string(doc, inner, &length);
		if (who) {
			char rendered[160];
			(void)snprintf(rendered, sizeof(rendered), "%s:%.*s", kind, (int)length,
			    who);
			return dup_string(rendered);
		}
	}
	return dup_string("");
}

void ncfg_globals_free(ncfg_globals_t *globals)
{
	if (!globals) {
		return;
	}
	free(globals->networking);
	free(globals->profile);
	free(globals->remote_visitors);
	free(globals->regdom);
	free(globals->upnp_uplink);
	free(globals->upnp_lan);
	free(globals->iptv_uplink);
	free(globals->iptv_lan);
	free(globals->ipv6_relay_uplink);
	free(globals->ipv6_relay_lan);
	free(globals->mdns_between);
	free(globals->flow_offload);
	free(globals->locked);
	free(globals->connectivity_requires);
	free(globals->connectivity_ignore);
	free(globals->hostname);
	free(globals->on_drift);
	free(globals->control_view);
	free(globals->control_users);
	free(globals->control_laptop);
	free(globals->control_root);
	memset(globals, 0, sizeof(*globals));
}

void ncfg_interface_config_free(ncfg_interface_config_t *config)
{
	if (!config) {
		return;
	}
	for (size_t i = 0; i < config->source_count; i++) {
		free(config->sources[i].source);
		free(config->sources[i].address);
		free(config->sources[i].options);
	}
	free(config->sources);
	for (size_t i = 0; i < config->route_count; i++) {
		free(config->routes[i].destination);
		free(config->routes[i].via);
		free(config->routes[i].src);
	}
	free(config->routes);
	free(config->dns.mode);
	free(config->dns.servers);
	free(config->dns.search);
	free(config->dns.domains);
	free(config->dns.server_text);
	free(config->dns.transport);
	free(config->dns.dnssec);
	free(config->dns.host_mode);
	free(config->on_drift);
	free(config->probe_command);
	free(config->probe_args);
	free(config->dhcp_range);
	free(config->dhcp_dns);
	free(config->dhcp_gateway);
	free(config->dhcp_domain);
	free(config->dhcp_ntp);
	free(config->dhcp_boot_file);
	free(config->dhcp_boot_server);
	free(config->dhcp_tftp_server);
	free(config->dhcp_wpad);
	free(config->dhcp_range6);
	free(config->dhcp_relay);
	free(config->dhcp_block);
	for (size_t i = 0; i < config->dhcp_option_count; i++) {
		free(config->dhcp_options[i].name);
		free(config->dhcp_options[i].kind);
		free(config->dhcp_options[i].value);
	}
	free(config->dhcp_options);
	for (size_t i = 0; i < config->reservation_count; i++) {
		free(config->reservations[i].name);
		free(config->reservations[i].mac);
		free(config->reservations[i].address);
	}
	free(config->reservations);
	for (size_t i = 0; i < config->port_forward_count; i++) {
		free(config->port_forwards[i].name);
		free(config->port_forwards[i].protocol);
		free(config->port_forwards[i].to);
		free(config->port_forwards[i].from);
	}
	free(config->port_forwards);
	free(config->ipv6_token);
	free(config->zone);
	free(config->away_from);
	free(config->nat_address);
	free(config->nat_family);
	free(config->guard);
	free(config->advertise_backend);
	free(config->advertise_prefixes);
	free(config->dot1x_method);
	free(config->dot1x_identity);
	free(config->dot1x_anonymous_identity);
	free(config->dot1x_phase2);
	free(config->dot1x_domain_suffix_match);
	free(config->dot1x_ca_cert);
	free(config->dot1x_client_cert);
	free(config->dot1x_private_key);
	free(config->dot1x_password);
	free(config->unmodelled);
	memset(config, 0, sizeof(*config));
}

/* Append a key name to the running list of what a form cannot express. */
static void note_unmodelled(char **list, const char *key)
{
	/* No sink: a reader serving something that has no form to delete content
	 * from, which is how one parser serves two kinds of block. */
	if (!list) {
		return;
	}
	if (!*list) {
		*list = dup_string(key);
		return;
	}
	size_t length = strlen(*list) + strlen(key) + 3;
	char *joined = malloc(length);
	if (!joined) {
		return;
	}
	snprintf(joined, length, "%s, %s", *list, key);
	free(*list);
	*list = joined;
}

/* Append ` word` or ` word value` to an entry's options. */
static int add_option(char **options, const char *word, const char *value)
{
	size_t had = strlen(*options);
	size_t length = had + strlen(word) + (value ? strlen(value) + 1u : 0u) + 2u;
	char  *grown = realloc(*options, length);

	if (!grown) {
		return 0;
	}
	(void)snprintf(grown + had, length - had, "%s%s%s%s", had ? " " : "", word,
	    value ? " " : "", value ? value : "");
	*options = grown;
	return 1;
}

static int add_number_option(char **options, const char *word, const ncfg_json_doc_t *doc,
                             uint32_t entry, const char *member)
{
	uint32_t value = ncfg_json_member(doc, entry, member);
	char     number[24];

	if (ncfg_json_type(doc, value) != NCFG_JSON_NUMBER) {
		return 1;
	}
	(void)snprintf(number, sizeof(number), "%lld", (long long)ncfg_json_int(doc, value, 0));
	return add_option(options, word, number);
}

/*
 * One addressing entry back in the language's words: its `address` (the CIDR,
 * or the `@pd:` reference) and its `options`, the modifiers after the head.
 *
 * Every member a source has is one the language can say, since the DHCP
 * lease settings and a delegation's index left the model (0339).
 */
static int source_text(const ncfg_json_doc_t *doc, uint32_t entry, const char *source,
                       ncfg_address_source_t *out)
{
	out->options = dup_string("");
	if (!out->options) {
		return 0;
	}
	if (strcmp(source, "delegated") == 0) {
		uint32_t prefix = ncfg_json_member(doc, entry, "prefix");
		char    *from = member_text(doc, prefix, "source");
		char    *suffix = member_text(doc, entry, "suffix");
		long long subnet = (long long)ncfg_json_int(doc, ncfg_json_member(doc, prefix, "subnet"), 0);
		char      text[256];

		if (!from || !suffix) {
			free(from);
			free(suffix);
			return 0;
		}
		if (subnet) {
			(void)snprintf(text, sizeof(text), "@pd:%s/%lld=%s", from, subnet, suffix);
		} else {
			(void)snprintf(text, sizeof(text), "@pd:%s=%s", from, suffix);
		}
		free(from);
		free(suffix);
		out->address = dup_string(text);
		return out->address != NULL;
	}
	out->address = member_text(doc, entry, "address");
	if (!out->address) {
		return 0;
	}
	if (strcmp(source, "static") == 0) {
		char *peer = member_text(doc, entry, "peer");
		int   ok = peer && (!peer[0] || add_option(&out->options, "peer", peer));

		free(peer);
		return ok && add_number_option(&out->options, "preferred_lft", doc, entry,
		                 "preferred_lifetime")
		    && add_number_option(&out->options, "valid_lft", doc, entry, "valid_lifetime");
	}
	if (strcmp(source, "dhcp6") == 0) {
		uint32_t pd = ncfg_json_member(doc, entry, "prefix_delegation");

		if (ncfg_json_type(doc, pd) != NCFG_JSON_OBJECT) {
			return 1;
		}
		char *hint = member_text(doc, pd, "hint");
		int   ok = hint && add_option(&out->options, "pd", NULL)
		    && (!hint[0] || add_option(&out->options, "pd_hint", hint))
		    && add_number_option(&out->options, "pd_length", doc, pd, "length");

		free(hint);
		return ok;
	}
	if (strcmp(source, "slaac") == 0) {
		char *privacy = member_text(doc, entry, "privacy");
		int   ok = privacy && (!privacy[0] || strcmp(privacy, "none") == 0
		                       || add_option(&out->options, "privacy", privacy));

		free(privacy);
		return ok;
	}
	return 1;
}

/*
 * The `addressing` list, as a form carries it.
 *
 * Every source in the document's order, with the CIDR beside a static one.
 */
static int read_sources(const ncfg_json_doc_t *doc, uint32_t list,
                        ncfg_address_source_t **into, size_t *into_count)
{
	uint32_t count = ncfg_json_count(doc, list);

	if (!count) {
		return 1;
	}
	*into = calloc(count, sizeof(**into));
	if (!*into) {
		return 0;
	}
	*into_count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, list, i);

		(*into)[i].source = member_text(doc, entry, "source");
		if (!(*into)[i].source) {
			return 0;
		}
		if (!source_text(doc, entry, (*into)[i].source, &(*into)[i])) {
			return 0;
		}
	}
	return 1;
}

/*
 * The `routes` list, as a form carries it: destination, gateway, metric,
 * source, table and onlink -- every member a route has since its `scope` and
 * `proto` left the model (0339), so there is nothing left to name unmodelled.
 */
static int read_routes(const ncfg_json_doc_t *doc, uint32_t list, ncfg_route_t **into,
                       size_t *into_count)
{
	uint32_t count = ncfg_json_count(doc, list);

	if (!count) {
		return 1;
	}
	*into = calloc(count, sizeof(**into));
	if (!*into) {
		return 0;
	}
	*into_count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, list, i);

		(*into)[i].destination = member_text(doc, entry, "destination");
		(*into)[i].via = member_text(doc, entry, "via");
		(*into)[i].metric =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "metric"), -1);
		(*into)[i].src = member_text(doc, entry, "src");
		(*into)[i].table = (long long)ncfg_json_int(doc, ncfg_json_member(doc, entry, "table"), -1);
		(*into)[i].onlink = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "onlink"), 0);
		if (!(*into)[i].destination || !(*into)[i].via || !(*into)[i].src) {
			return 0;
		}
	}
	return 1;
}

/* A list of strings out of the document, space-joined for a form. */
static char *joined_by(const ncfg_json_doc_t *doc, uint32_t array, char between)
{
	char *joined = dup_text("", 0);
	size_t length = 0;

	if (!joined) {
		return NULL;
	}
	uint32_t count = ncfg_json_count(doc, array);
	for (uint32_t i = 0; i < count; i++) {
		size_t one_length = 0;
		const char *one = ncfg_json_string(doc, ncfg_json_at(doc, array, i), &one_length);

		if (!one || !one_length) {
			continue;
		}
		char *grown = realloc(joined, length + (length ? 1u : 0u) + one_length + 1u);
		if (!grown) {
			free(joined);
			return NULL;
		}
		joined = grown;
		if (length) {
			joined[length] = between;
			length += 1u;
		}
		memcpy(joined + length, one, one_length);
		length += one_length;
		joined[length] = '\0';
	}
	return joined;
}

static char *joined_words(const ncfg_json_doc_t *doc, uint32_t array)
{
	return joined_by(doc, array, ' ');
}

/* One named field out of each object in an array, space-joined. */
static char *joined_field(const ncfg_json_doc_t *doc, uint32_t array, const char *field)
{
	char *joined = dup_text("", 0);
	size_t length = 0;

	if (!joined) {
		return NULL;
	}
	uint32_t count = ncfg_json_count(doc, array);
	for (uint32_t i = 0; i < count; i++) {
		size_t one_length = 0;
		const char *one = ncfg_json_string(doc,
		    ncfg_json_member(doc, ncfg_json_at(doc, array, i), field), &one_length);

		if (!one || !one_length) {
			continue;
		}
		char *grown = realloc(joined, length + (length ? 1u : 0u) + one_length + 1u);
		if (!grown) {
			free(joined);
			return NULL;
		}
		joined = grown;
		if (length) {
			joined[length] = ' ';
			length += 1u;
		}
		memcpy(joined + length, one, one_length);
		length += one_length;
		joined[length] = '\0';
	}
	return joined;
}

/*
 * The routing domains, space-joined as the language writes them: `~corp.example`
 * for an exclusive one, which is resolved's spelling and the compiler's
 * (lower_global.c). It was refused as unmodelled until 10.615, when the
 * prefix turned out to be all a form needed to carry it.
 */
static char *routing_domains(const ncfg_json_doc_t *doc, uint32_t array)
{
	char  *joined = dup_string("");
	size_t length = 0;

	for (uint32_t i = 0; joined && i < ncfg_json_count(doc, array); i++) {
		uint32_t    domain = ncfg_json_at(doc, array, i);
		size_t      one_length = 0;
		const char *one = ncfg_json_string(doc, ncfg_json_member(doc, domain, "suffix"),
		    &one_length);
		int         tilde = ncfg_json_bool(doc, ncfg_json_member(doc, domain, "exclusive"), 0);
		char       *grown;

		if (!one || !one_length) {
			continue;
		}
		grown = realloc(joined, length + 1u + (size_t)tilde + one_length + 1u);
		if (!grown) {
			free(joined);
			return NULL;
		}
		joined = grown;
		if (length) {
			joined[length++] = ' ';
		}
		if (tilde) {
			joined[length++] = '~';
		}
		memcpy(joined + length, one, one_length);
		length += one_length;
		joined[length] = '\0';
	}
	return joined;
}

/* The servers as the language writes them, space-joined. */
static char *joined_servers(const ncfg_json_doc_t *doc, uint32_t array)
{
	char    *joined = dup_string("");
	uint32_t count = ncfg_json_count(doc, array);

	for (uint32_t i = 0; joined && i < count; i++) {
		char  *one = dns_server_text(doc, ncfg_json_at(doc, array, i));
		size_t size = one ? strlen(joined) + strlen(one) + 2u : 0u;
		char  *grown = one ? malloc(size) : NULL;

		if (grown) {
			(void)snprintf(grown, size, "%s%s%s", joined, joined[0] ? " " : "", one);
		}
		free(one);
		free(joined);
		joined = grown;
	}
	return joined;
}

/*
 * The interface's own DNS scope.
 *
 * A scope that says nothing is not content: `mode` `none` with three empty
 * lists is what every interface carries unless somebody wrote something, and
 * reporting that as unrepresentable is what stopped netcfgd's own generated
 * wifi block from being editable at all.
 */
static int read_dns(const ncfg_json_doc_t *doc, uint32_t scope, ncfg_dns_scope_t *dns,
                    char **unmodelled)
{
	dns->host_mode = member_text(doc, ncfg_json_member(doc, ncfg_json_member(doc,
	    ncfg_json_root(doc), "globals"), "dns"), "mode");
	if (!dns->host_mode) {
		return 0;
	}
	if (scope == NCFG_JSON_NONE) {
		dns->mode = dup_string("");
		dns->servers = dup_string("");
		dns->server_text = dup_string("");
		dns->search = dup_string("");
		dns->domains = dup_string("");
		dns->transport = dup_string("");
		dns->dnssec = dup_string("");
		return dns->mode && dns->servers && dns->server_text && dns->search && dns->domains &&
		    dns->transport && dns->dnssec;
	}
	dns->mode = member_text(doc, scope, "mode");
	/* **Servers and domains are objects, not strings.** A server carries an
	 * address and optionally a port and an SNI name; a routing domain carries
	 * a suffix and whether it is exclusive. The shim offers the addresses
	 * alone, and a form edits the server as the language writes it. */
	dns->servers = joined_field(doc, ncfg_json_member(doc, scope, "servers"), "addr");
	dns->search = joined_words(doc, ncfg_json_member(doc, scope, "search"));
	dns->domains = routing_domains(doc, ncfg_json_member(doc, scope, "domains"));
	dns->server_text = joined_servers(doc, ncfg_json_member(doc, scope, "servers"));
	dns->transport = member_text(doc, scope, "transport");
	dns->dnssec = member_text(doc, scope, "dnssec");
	if (!dns->mode || !dns->servers || !dns->server_text || !dns->search || !dns->domains ||
	    !dns->transport || !dns->dnssec) {
		return 0;
	}
	/* The part of a scope no form has a field for: resolv.conf's options are
	 * content, so a save must not drop them. */
	if (ncfg_json_count(doc, ncfg_json_member(doc, scope, "options"))) {
		note_unmodelled(unmodelled, "dns (options)");
	}
	return 1;
}

void ncfg_devices_free(ncfg_devices_t *devices)
{
	if (!devices) {
		return;
	}
	for (size_t i = 0; i < devices->count; i++) {
		free(devices->items[i].name);
		free(devices->items[i].kind);
		free(devices->items[i].mac);
		free(devices->items[i].policy);
		free(devices->items[i].said);
	}
	free(devices->items);
	memset(devices, 0, sizeof(*devices));
}

/*
 * A secret reference, as the config language spells it.
 *
 * `@secret:name` for the ordinary file provider and `@secret:<provider>:name`
 * for the rest, which is exactly what the renderer writes -- so a caller can
 * show this and write it back without ever holding key material.
 */
static char *secret_reference(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	uint32_t reference = ncfg_json_member(doc, object, name);

	if (reference == NCFG_JSON_NONE || ncfg_json_type(doc, reference) != NCFG_JSON_OBJECT) {
		return dup_string("");
	}
	char *provider = member_text(doc, reference, "provider");
	char *secret = member_text(doc, reference, "name");
	if (!provider || !secret) {
		free(provider);
		free(secret);
		return NULL;
	}
	size_t length = strlen(provider) + strlen(secret) + sizeof("@secret::");
	char *spelled = malloc(length);
	if (spelled) {
		if (strcmp(provider, "file") == 0) {
			snprintf(spelled, length, "@secret:%s", secret);
		} else {
			snprintf(spelled, length, "@secret:%s:%s", provider, secret);
		}
	}
	free(provider);
	free(secret);
	return spelled;
}

/* The `kind` word out of a device block, whose shape is `{"kind": "..."}`. */
static char *device_kind(const ncfg_json_doc_t *doc, uint32_t device)
{
	uint32_t kind = ncfg_json_member(doc, device, "kind");

	if (kind == NCFG_JSON_NONE) {
		return dup_string("");
	}
	char *word = ncfg_json_type(doc, kind) == NCFG_JSON_STRING
	    ? member_text(doc, device, "kind")
	    : member_text(doc, kind, "kind");
	/*
	 * **The document's spelling is not always the language's.** The model
	 * spells a variant in snake case -- `wire_guard`, `open_vpn` -- and the
	 * config file spells each as one word. A caller that passed the document's
	 * spelling to a form found no such kind, so the device looked like a
	 * physical one and a save would have written a `device` block with no
	 * tunnel in it at all. Both were wrong the same way and both were invisible
	 * for the same reason: the refusal list that should have caught them named
	 * the language's word too.
	 *
	 * A table rather than a chain of ifs, so a third variant is one line and
	 * the mistake cannot be made a third time silently.
	 */
	static const struct {
		const char *document;
		const char *language;
	} spelled[] = {
		{ "wire_guard", "wireguard" },
		{ "open_vpn", "openvpn" },
	};
	for (size_t i = 0; word && i < sizeof(spelled) / sizeof(spelled[0]); i++) {
		if (strcmp(word, spelled[i].document) == 0) {
			free(word);
			return dup_string(spelled[i].language);
		}
	}
	return word;
}

/* Which extra policy block a device carries, as one word. */
static char *device_policy(const ncfg_json_doc_t *doc, uint32_t device)
{
	if (has_member(doc, device, "wifi")) {
		return dup_string("wifi");
	}
	if (has_member(doc, device, "modem")) {
		return dup_string("modem");
	}
	return dup_string("");
}

/* What the holder of the workplace's VPN on NAME says, by STATUS's backends. */
static char *vpn_says(const ncfg_json_doc_t *status, const char *name)
{
	uint32_t backends = ncfg_json_member(status, ncfg_json_root(status), "backends");
	uint32_t count = ncfg_json_count(status, backends);

	for (uint32_t i = 0; name && i < count; i++) {
		uint32_t backend = ncfg_json_at(status, backends, i);

		if (ncfg_json_string_equals(status, ncfg_json_member(status, backend, "kind"), "openconnect") &&
		    ncfg_json_string_equals(status, ncfg_json_member(status, backend, "interface"), name) &&
		    ncfg_json_bool(status, ncfg_json_member(status, backend, "running"), 0)) {
			return member_text(status, backend, "said");
		}
	}
	return dup_string("");
}

int ncfg_client_devices(ncfg_client_t *client, ncfg_devices_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	/*
	 * Two questions in one request each, because the answer is a union: the
	 * document says which devices are described and the observation says
	 * which exist. Either alone loses something real -- a card nobody has
	 * configured is the commonest thing on a fresh machine, and a block whose
	 * card is out is what somebody is looking for when nothing came up.
	 */
	ncfg_json_doc_t *shown = ncfg_client_request(client, "{\"request\":\"show\"}", err,
	    err_size);
	if (!shown) {
		return 0;
	}
	if (took_refusal(shown, err, err_size)) {
		ncfg_json_free(shown);
		return 0;
	}
	ncfg_json_doc_t *status = ncfg_client_status(client, err, err_size);
	if (!status) {
		ncfg_json_free(shown);
		return 0;
	}
	if (took_refusal(status, err, err_size)) {
		ncfg_json_free(shown);
		ncfg_json_free(status);
		return 0;
	}

	uint32_t devices = ncfg_json_member(shown, ncfg_json_root(shown), "devices");
	uint32_t described = ncfg_json_count(shown, devices);
	uint32_t links = ncfg_json_member(status, ncfg_json_root(status), "links");
	uint32_t present = ncfg_json_count(status, links);

	out->items = calloc((size_t)described + present, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(shown);
		ncfg_json_free(status);
		return 0;
	}

	for (uint32_t i = 0; i < described; i++) {
		uint32_t device = ncfg_json_at(shown, devices, i);
		ncfg_device_t *row = &out->items[out->count++];

		row->name = member_text(shown, device, "name");
		row->configured = 1;
		row->kind = device_kind(shown, device);
		row->managed = ncfg_json_bool(shown, ncfg_json_member(shown, device, "managed"), 1);
		row->policy = device_policy(shown, device);
		row->mac = dup_string("");
		row->said = vpn_says(status, row->name);
		{
			uint32_t kind = ncfg_json_member(shown, device, "kind");

			row->by_person = row->kind && strcmp(row->kind, "openconnect") == 0
			    && ncfg_json_member(shown, kind, "password") == NCFG_JSON_NONE
			    && ncfg_json_member(shown, kind, "client_cert") == NCFG_JSON_NONE;
		}
		if (!row->name || !row->kind || !row->policy || !row->mac || !row->said) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(shown);
			ncfg_json_free(status);
			return 0;
		}
	}

	for (uint32_t i = 0; i < present; i++) {
		uint32_t link = ncfg_json_at(status, links, i);
		char *name = member_text(status, link, "name");

		if (!name) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(shown);
			ncfg_json_free(status);
			return 0;
		}
		ncfg_device_t *row = NULL;
		for (size_t j = 0; j < out->count; j++) {
			if (strcmp(out->items[j].name, name) == 0) {
				row = &out->items[j];
				break;
			}
		}
		if (row) {
			free(name);
		} else {
			row = &out->items[out->count++];
			row->name = name;
			row->kind = dup_string("");
			row->policy = dup_string("");
			row->managed = 1;
			row->mac = dup_string("");
			if (!row->kind || !row->policy || !row->mac) {
				set_error(err, err_size, "out of memory");
				ncfg_json_free(shown);
				ncfg_json_free(status);
				return 0;
			}
		}
		row->present = 1;
		/* The kernel's answers, which the document does not hold: what the
		 * adapter is actually using rather than what it was asked for. */
		free(row->mac);
		row->mac = member_text(status, link, "mac");
		row->mtu = (int)ncfg_json_int(status, ncfg_json_member(status, link, "mtu"), 0);
		if (!row->mac) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(shown);
			ncfg_json_free(status);
			return 0;
		}
	}

	ncfg_json_free(shown);
	ncfg_json_free(status);
	return 1;
}

void ncfg_device_config_free(ncfg_device_config_t *config)
{
	if (!config) {
		return;
	}
	free(config->on_unmanage);
	free(config->kind);
	free(config->members);
	free(config->bond_mode);
	free(config->bond_primary);
	free(config->parent);
	free(config->vlan_protocol);
	free(config->peer);
	free(config->macvlan_mode);
	free(config->tunnel_mode);
	free(config->local);
	free(config->remote);
	free(config->tunnel_rule);
	free(config->private_key);
	free(config->username);
	free(config->password);
	free(config->service);
	free(config->ac);
	free(config->config);
	free(config->owner);
	free(config->group);
	free(config->tun_mode);
	free(config->report_writer);
	free(config->xfrm_connection);
	free(config->xfrm_child);
	free(config->server);
	free(config->vpn_protocol);
	free(config->server_pin);
	free(config->ca_cert);
	free(config->client_cert);
	free(config->key_file);
	free(config->phy);
	free(config->qdisc_kind);
	for (size_t i = 0; i < config->qdisc_class_count; i++) {
		free(config->qdisc_classes[i].name);
		free(config->qdisc_classes[i].parent);
		free(config->qdisc_classes[i].queue);
	}
	free(config->qdisc_classes);
	free(config->qdisc_default);
	for (size_t i = 0; i < config->peer_count; i++) {
		free(config->peers[i].name);
		free(config->peers[i].public_key);
		free(config->peers[i].endpoint);
		free(config->peers[i].allowed_ips);
		free(config->peers[i].preshared_key);
	}
	free(config->peers);
	free(config->mac);
	free(config->duplex);
	free(config->wol);
	free(config->wifi_backend);
	free(config->powersave);
	free(config->mac_policy);
	free(config->regdom);
	free(config->portal_check);
	free(config->sim);
	free(config->apn);
	free(config->sim_pin);
	free(config->resolvers);
	free(config->roaming);
	free(config->master);
	free(config->bridge_vlans);
	free(config->unmodelled);
	memset(config, 0, sizeof(*config));
}

/* A `Toggle` out of the document: `unmanaged`, `on` or `off`. */
static ncfg_toggle_t read_toggle(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	char *word = member_text(doc, object, name);
	ncfg_toggle_t answer = ncfg_toggle_unmanaged;

	if (word && strcmp(word, "on") == 0) {
		answer = ncfg_toggle_on;
	} else if (word && strcmp(word, "off") == 0) {
		answer = ncfg_toggle_off;
	}
	free(word);
	return answer;
}

/*
 * The fields one kind of link needs, out of the document's `kind` object.
 *
 * Internally tagged -- `{"kind": "bridge", "members": [...]}` -- so the fields
 * sit beside the word rather than under it. Every field is read whatever the
 * kind says: a member list on a VLAN is not there to read, and asking for it
 * costs nothing and keeps this one pass rather than eight.
 */
static int read_kind(const ncfg_json_doc_t *doc, uint32_t kind, ncfg_device_config_t *out)
{
	out->vlan_id = -1;
	out->vxlan_id = -1;
	out->forward_delay = -1;
	out->hello_time = -1;
	out->max_age = -1;
	out->ageing_time = -1;
	out->bridge_priority = -1;
	if (kind == NCFG_JSON_NONE || ncfg_json_type(doc, kind) != NCFG_JSON_OBJECT) {
		out->members = dup_string("");
		out->bond_mode = dup_string("");
		out->bond_primary = dup_string("");
		out->parent = dup_string("");
		out->vlan_protocol = dup_string("");
		out->peer = dup_string("");
		out->macvlan_mode = dup_string("");
		out->tunnel_mode = dup_string("");
		out->local = dup_string("");
		out->remote = dup_string("");
		out->tunnel_rule = dup_string("");
		out->private_key = dup_string("");
		out->username = dup_string("");
		out->password = dup_string("");
		out->service = dup_string("");
		out->ac = dup_string("");
		out->config = dup_string("");
		out->owner = dup_string("");
		out->group = dup_string("");
		out->tun_mode = dup_string("");
		out->qdisc_kind = dup_string("");
		out->qdisc_default = dup_string("");
		out->tunnel_key = -1;
		return out->members && out->bond_mode && out->bond_primary && out->parent
		    && out->vlan_protocol && out->peer && out->macvlan_mode && out->tunnel_mode && out->local
		    && out->remote && out->tunnel_rule && out->private_key && out->username && out->password
		    && out->service && out->ac && out->config && out->owner && out->group
		    && out->tun_mode && out->qdisc_kind && out->qdisc_default;
	}

	out->members = joined_words(doc, ncfg_json_member(doc, kind, "members"));
	out->stp = ncfg_json_bool(doc, ncfg_json_member(doc, kind, "stp"), 0);
	out->vlan_filtering = ncfg_json_bool(doc, ncfg_json_member(doc, kind, "vlan_filtering"), 0);
	out->forward_delay = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "forward_delay"), -1);
	out->hello_time = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "hello_time"), -1);
	out->max_age = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "max_age"), -1);
	out->ageing_time = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "ageing_time"), -1);
	out->bridge_priority = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "priority"), -1);
	out->bond_mode = member_text(doc, kind, "mode");
	out->bond_primary = member_text(doc, kind, "primary");
	out->miimon = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "miimon"), 0);
	out->parent = member_text(doc, kind, "parent");
	out->vlan_protocol = member_text(doc, kind, "protocol");
	out->peer = member_text(doc, kind, "peer");
	out->vrf_table = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "table"), 0);
	out->local = member_text(doc, kind, "local");
	out->remote = member_text(doc, kind, "remote");
	out->tunnel_rule = member_text(doc, kind, "rule");
	out->port = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "port"), 0);
	out->ttl = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "ttl"), 0);
	out->tunnel_key = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "key"), -1);
	out->listen_port = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "listen_port"), 0);
	out->fwmark = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "fwmark"), 0);
	out->private_key = secret_reference(doc, kind, "private_key");
	if (!out->private_key) {
		return 0;
	}
	/* pppoe and openvpn, which share a login: a username and a password by
	 * reference. `config` is openvpn's path to the operator's own file. */
	out->username = member_text(doc, kind, "username");
	out->password = secret_reference(doc, kind, "password");
	out->service = member_text(doc, kind, "service");
	out->ac = member_text(doc, kind, "ac");
	out->config = member_text(doc, kind, "config");
	/* tun and tap, where `mode` is the pair's own word rather than a bond's or
	 * a tunnel's: read by the kind, like the other two `mode`s above. */
	out->owner = member_text(doc, kind, "owner");
	out->group = member_text(doc, kind, "group");
	/* xfrm's, whose names no other kind uses (0323, 10.864). */
	out->xfrm_if_id = (long long)ncfg_json_int(doc, ncfg_json_member(doc, kind, "if_id"), 0);
	out->report_writer = member_text(doc, kind, "report_writer");
	out->xfrm_connection = member_text(doc, kind, "connection");
	out->xfrm_child = member_text(doc, kind, "child");
	out->server = member_text(doc, kind, "server");
	out->vpn_protocol = member_text(doc, kind, "protocol");
	out->server_pin = member_text(doc, kind, "server_pin");
	out->ca_cert = member_text(doc, kind, "ca_cert");
	out->client_cert = member_text(doc, kind, "client_cert");
	out->key_file = member_text(doc, kind, "private_key");
	out->phy = member_text(doc, kind, "phy");
	if (!out->username || !out->password || !out->service || !out->ac || !out->config
	    || !out->owner || !out->group || !out->report_writer || !out->xfrm_connection
	    || !out->xfrm_child || !out->server || !out->vpn_protocol || !out->server_pin || !out->ca_cert
	    || !out->client_cert || !out->key_file) {
		return 0;
	}

	uint32_t peers = ncfg_json_member(doc, kind, "peers");
	uint32_t peer_count = ncfg_json_count(doc, peers);
	if (peer_count) {
		out->peers = calloc(peer_count, sizeof(*out->peers));
		if (!out->peers) {
			return 0;
		}
		out->peer_count = peer_count;
		for (uint32_t i = 0; i < peer_count; i++) {
			uint32_t peer = ncfg_json_at(doc, peers, i);

			out->peers[i].name = member_text(doc, peer, "name");
			/* Not a secret: a peer's public key is its identity and goes in
			 * the file as itself, which is why it is text here and the two
			 * keys beside it are references. */
			out->peers[i].public_key = member_text(doc, peer, "public_key");
			out->peers[i].endpoint = member_text(doc, peer, "endpoint");
			out->peers[i].allowed_ips =
			    joined_words(doc, ncfg_json_member(doc, peer, "allowed_ips"));
			out->peers[i].preshared_key = secret_reference(doc, peer, "preshared_key");
			out->peers[i].keepalive =
			    (int)ncfg_json_int(doc, ncfg_json_member(doc, peer, "keepalive"), 0);
			if (!out->peers[i].name || !out->peers[i].public_key
			    || !out->peers[i].endpoint || !out->peers[i].allowed_ips
			    || !out->peers[i].preshared_key) {
				return 0;
			}
		}
	}

	/* `mode` and `id` are two words doing three jobs between them: a bond's
	 * mode and a macvlan's and a tunnel's are all `mode`, and a VLAN's id and
	 * a VXLAN's are both `id`. Told apart by the kind, which is the only thing
	 * that can tell them apart. */
	char *word = member_text(doc, kind, "kind");
	if (word && strcmp(word, "macvlan") == 0) {
		out->macvlan_mode = member_text(doc, kind, "mode");
		out->tunnel_mode = dup_string("");
	} else if (word && strcmp(word, "tunnel") == 0) {
		out->tunnel_mode = ncfg_json_bool(doc, ncfg_json_member(doc, kind, "ds_lite"), 0) ?
		    dup_string("ds-lite") :
		    member_text(doc, kind, ncfg_json_member(doc, kind, "shared") ? "shared" : "mode");
		/* A far end by name is what the form's field holds too (10.1180). */
		if (out->remote && !out->remote[0]) {
			free(out->remote);
			out->remote = member_text(doc, kind, "remote_name");
		}
		out->macvlan_mode = dup_string("");
	} else {
		out->macvlan_mode = dup_string("");
		out->tunnel_mode = dup_string("");
	}
	if (word && strcmp(word, "tun") == 0) {
		char *over = member_text(doc, kind, "clat_uplink");

		out->tun_mode = member_text(doc, kind, "mode");
		/* A tun to the kernel, and to who writes one a tunnel over an uplink (10.1181). */
		if (over && over[0]) {
			free(out->kind);
			free(out->tunnel_mode);
			free(out->parent);
			out->kind = dup_string("tunnel");
			out->tunnel_mode = dup_string("464xlat");
			out->parent = over;
			over = NULL;
		}
		free(over);
		if (!out->kind || !out->tunnel_mode) {
			free(word);
			return 0;
		}
	} else {
		out->tun_mode = dup_string("");
	}
	if (!out->tun_mode) {
		free(word);
		return 0;
	}
	if (word && strcmp(word, "vlan") == 0) {
		out->vlan_id = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "id"), -1);
	} else if (word && strcmp(word, "vxlan") == 0) {
		out->vxlan_id = (int)ncfg_json_int(doc, ncfg_json_member(doc, kind, "id"), -1);
	}
	free(word);

	return out->members && out->bond_mode && out->bond_primary && out->parent
	    && out->vlan_protocol && out->peer && out->macvlan_mode && out->tunnel_mode && out->local && out->remote &&
	    out->tunnel_rule;
}

/*
 * A shaped rate in bits/s, as the document holds it, or 0 for none.
 *
 * Exact, so nothing is rounded on the way to a form: it used to come back in
 * kbit with a rate finer than that refused as unmodelled (10.613), which left
 * `1234567bit` uneditable for the sake of a unit.
 */
static long long rate_bits(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	int64_t bits = ncfg_json_int(doc, ncfg_json_member(doc, object, name), 0);

	return bits > 0 ? (long long)bits : 0;
}

/*
 * The device's queueing, and the ingress rate that lives beside it.
 *
 * **Two documents' worth of one block.** `qdisc { ingress_bandwidth = ... }`
 * compiles into a scheduler on this device plus an `ifb-<name>` device
 * carrying the arriving rate, because the kernel cannot queue on the way in.
 * The operator wrote one block; this puts the halves back together so a form
 * can show one.
 */
static int read_qdisc(const ncfg_json_doc_t *doc, uint32_t devices, uint32_t found,
                      ncfg_device_config_t *out)
{
	uint32_t qdisc = ncfg_json_member(doc, found, "qdisc");

	if (ncfg_json_type(doc, qdisc) != NCFG_JSON_OBJECT) {
		out->qdisc_kind = dup_string("");
		out->qdisc_default = dup_string("");
		return out->qdisc_kind != NULL && out->qdisc_default != NULL;
	}
	out->qdisc_kind = member_text(doc, qdisc, "kind");
	out->qdisc_default = member_text(doc, qdisc, "default_class");
	if (!out->qdisc_kind || !out->qdisc_default) {
		return 0;
	}
	out->bandwidth_bits = rate_bits(doc, qdisc, "bandwidth_bits");
	/* An htb tree's classes (10.1008). */
	{
		uint32_t classes = ncfg_json_member(doc, qdisc, "classes");
		size_t   count = ncfg_json_type(doc, classes) == NCFG_JSON_ARRAY
		    ? ncfg_json_count(doc, classes) : 0u;

		if (count) {
			out->qdisc_classes = calloc(count, sizeof(*out->qdisc_classes));
			if (!out->qdisc_classes) {
				return 0;
			}
		}
		for (size_t i = 0; i < count; i++) {
			uint32_t                  entry = ncfg_json_at(doc, classes, (uint32_t)i);
			ncfg_qdisc_class_entry_t *one = &out->qdisc_classes[i];
			uint32_t                  priority = ncfg_json_member(doc, entry, "priority");

			out->qdisc_class_count = i + 1u;
			one->name = member_text(doc, entry, "name");
			one->parent = member_text(doc, entry, "parent");
			one->queue = member_text(doc, entry, "queue");
			one->rate_bits = rate_bits(doc, entry, "rate_bits");
			one->ceil_bits = rate_bits(doc, entry, "ceil_bits");
			one->priority = ncfg_json_type(doc, priority) == NCFG_JSON_NUMBER
			    ? (int)ncfg_json_int(doc, priority, -1) : -1;
			if (!one->name || !one->parent || !one->queue) {
				return 0;
			}
		}
	}

	/* The redirect names the `ifb` netcfgd made, and that device's own rate is
	 * what the operator asked for as `ingress_bandwidth`. */
	char *redirect = member_text(doc, found, "ingress_redirect");
	if (!redirect) {
		return 0;
	}
	if (redirect[0]) {
		for (uint32_t i = 0; i < ncfg_json_count(doc, devices); i++) {
			uint32_t entry = ncfg_json_at(doc, devices, i);
			if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "name"), redirect)) {
				continue;
			}
			out->ingress_bandwidth_bits =
			    rate_bits(doc, ncfg_json_member(doc, entry, "qdisc"), "bandwidth_bits");
			break;
		}
	}
	free(redirect);
	return 1;
}

/*
 * What this device is a port of, and the VLANs it carries there.
 *
 * `master_by_members` is found by asking every other device whether its kind
 * lists this one: the compiler turns a bridge's `members` into `master` on
 * each member (lower.c), so the document cannot say which end was written,
 * and a form that wrote `master` into the port's own block would be stating
 * the membership twice.
 */
static int read_port(const ncfg_json_doc_t *doc, uint32_t devices, uint32_t found,
                     const char *device, ncfg_device_config_t *out)
{
	out->master = member_text(doc, found, "master");
	if (!out->master) {
		return 0;
	}
	for (uint32_t i = 0; out->master[0] && i < ncfg_json_count(doc, devices); i++) {
		uint32_t entry = ncfg_json_at(doc, devices, i);
		uint32_t kind = ncfg_json_member(doc, entry, "kind");
		uint32_t members = ncfg_json_member(doc, kind, "members");

		if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "name"), out->master)) {
			continue;
		}
		for (uint32_t m = 0; m < ncfg_json_count(doc, members); m++) {
			if (ncfg_json_string_equals(doc, ncfg_json_at(doc, members, m), device)) {
				out->master_by_members = 1;
			}
		}
	}

	uint32_t vlans = ncfg_json_member(doc, found, "bridge_vlans");
	uint32_t count = ncfg_json_count(doc, vlans);
	if (!count) {
		return 1;
	}
	out->bridge_vlans = calloc(count, sizeof(*out->bridge_vlans));
	if (!out->bridge_vlans) {
		return 0;
	}
	out->bridge_vlan_count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t vlan = ncfg_json_at(doc, vlans, i);

		out->bridge_vlans[i].vid = (int)ncfg_json_int(doc, ncfg_json_member(doc, vlan, "vid"), 0);
		out->bridge_vlans[i].pvid = ncfg_json_bool(doc, ncfg_json_member(doc, vlan, "pvid"), 0);
		out->bridge_vlans[i].untagged =
		    ncfg_json_bool(doc, ncfg_json_member(doc, vlan, "untagged"), 0);
	}
	return 1;
}

int ncfg_client_device_config(ncfg_client_t *client, const char *device,
                              ncfg_device_config_t *out, char *err, size_t err_size)
{
	if (!out || !device) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->managed = 1;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t devices = ncfg_json_member(doc, ncfg_json_root(doc), "devices");
	uint32_t count = ncfg_json_count(doc, devices);
	uint32_t found = 0;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, devices, i);
		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "name"), device)) {
			found = entry;
			break;
		}
	}
	if (!found) {
		/* No block for it, which is the ordinary state of an adapter nobody
		 * has configured. The defaults are what a form opens on. */
		out->on_unmanage = dup_string("");
		out->kind = dup_string("");
		out->mac = dup_string("");
		out->duplex = dup_string("");
		out->wol = dup_string("");
		out->unmodelled = dup_string("");
		out->wifi_backend = dup_string("");
		out->powersave = dup_string("");
		out->mac_policy = dup_string("");
		out->regdom = dup_string("");
		out->portal_check = dup_string("");
		out->sim = dup_string("");
		out->apn = dup_string("");
		out->master = dup_string("");
		int whole = read_kind(doc, NCFG_JSON_NONE, out) && out->on_unmanage && out->kind
		    && out->mac && out->duplex && out->wol && out->unmodelled && out->master;
		ncfg_json_free(doc);
		return whole;
	}
	out->present = 1;
	out->managed = ncfg_json_bool(doc, ncfg_json_member(doc, found, "managed"), 1);
	out->on_unmanage = member_text(doc, found, "on_unmanage");
	out->kind = device_kind(doc, found);
	if (!read_kind(doc, ncfg_json_member(doc, found, "kind"), out)) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->mac = member_text(doc, found, "mac");
	out->mtu = (int)ncfg_json_int(doc, ncfg_json_member(doc, found, "mtu"), 0);

	uint32_t link = ncfg_json_member(doc, found, "link_settings");
	if (link != NCFG_JSON_NONE) {
		out->autoneg = read_toggle(doc, link, "autoneg");
		out->speed = (int)ncfg_json_int(doc, ncfg_json_member(doc, link, "speed"), 0);
		out->duplex = member_text(doc, link, "duplex");
		out->wol = member_text(doc, link, "wol");
		out->rx_ring = (int)ncfg_json_int(doc, ncfg_json_member(doc, link, "rx_ring"), 0);
		out->tx_ring = (int)ncfg_json_int(doc, ncfg_json_member(doc, link, "tx_ring"), 0);
		out->gro = read_toggle(doc, link, "gro");
		out->gso = read_toggle(doc, link, "gso");
		out->tso = read_toggle(doc, link, "tso");
		out->rx_checksum = read_toggle(doc, link, "rx_checksum");
		out->tx_checksum = read_toggle(doc, link, "tx_checksum");
	} else {
		out->duplex = dup_string("");
		out->wol = dup_string("");
	}

	if (!read_qdisc(doc, devices, found, out)) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	if (!read_port(doc, devices, found, device, out)) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t wifi = ncfg_json_member(doc, found, "wifi");
	if (wifi != NCFG_JSON_NONE) {
		out->has_wifi = 1;
		out->wifi_backend = member_text(doc, wifi, "backend");
		out->wifi_autoconnect = ncfg_json_bool(doc, ncfg_json_member(doc, wifi, "autoconnect"), 1);
		out->powersave = member_text(doc, wifi, "powersave");
		out->mac_policy = member_text(doc, wifi, "mac_policy");
		out->scan_randomization =
		    ncfg_json_bool(doc, ncfg_json_member(doc, wifi, "scan_randomization"), 0);
		out->wds = ncfg_json_bool(doc, ncfg_json_member(doc, wifi, "wds"), 0);
		out->regdom = member_text(doc, wifi, "regdom");
		out->portal_check = member_text(doc, wifi, "portal_check");
	} else {
		out->wifi_backend = dup_string("");
		out->powersave = dup_string("");
		out->mac_policy = dup_string("");
		out->regdom = dup_string("");
		out->portal_check = dup_string("");
	}

	uint32_t modem = ncfg_json_member(doc, found, "modem");
	if (modem != NCFG_JSON_NONE) {
		out->has_modem = 1;
		out->sim = joined_words(doc, ncfg_json_member(doc, modem, "sim"));
		out->apn = member_text(doc, modem, "apn");
		out->sim_pin = member_text(doc, ncfg_json_member(doc, modem, "pin"), "name");
		/* Read since 10.1103 added it: before, the device dialog wrote a
		 * modem block back without it, and a save put the dead lease's
		 * nameservers back. */
		out->resolvers = member_text(doc, modem, "resolvers");
		{
			const uint32_t roams = ncfg_json_member(doc, modem, "roaming");

			/* Absent and null alike: nobody said. */
			out->roaming = dup_string(roams == NCFG_JSON_NONE ||
			        ncfg_json_bool(doc, roams, 0) != ncfg_json_bool(doc, roams, 1)
			    ? "" : ncfg_json_bool(doc, roams, 0) ? "yes" : "no");
		}
	} else {
		out->sim = dup_string("");
		out->apn = dup_string("");
		out->sim_pin = dup_string("");
		out->resolvers = dup_string("");
		out->roaming = dup_string("");
	}

	/*
	 * What a form of these fields cannot carry, by the interface editor's
	 * rule: only what a save would actually delete. A `kind` other than
	 * `physical` is the important one -- a bridge or a bond carries members,
	 * and a form that wrote the block back without them would empty it.
	 */
	/*
	 * **Only the kinds a form cannot hold.** It used to be every kind but
	 * `physical`, because no screen could express one; a bridge's members, a
	 * VLAN's parent and id and the rest are fields now. What is left is the
	 * kinds that carry something else entirely -- a `WireGuard` tunnel's peers
	 * and keys, a PPPoE session's credentials, an `OpenVPN` link's own config
	 * file -- and `ifb`, which netcfgd synthesises and nobody writes.
	 */
	/*
	 * **`ifb` alone now.** netcfgd synthesises one per interface that asks for
	 * ingress shaping and nobody writes one by hand, so a form for it would be
	 * a form for something the document generates. `tun` left this list when
	 * netcfgd learned to make one (0254).
	 */
	/*
	 * **`ifb` alone, and it is netcfgd's own.** One is synthesised per
	 * interface that asks for `ingress_bandwidth` -- the kernel cannot queue
	 * on the way in, so arriving traffic is redirected onto an `ifb` where it
	 * has become egress. The config language refuses `kind = "ifb"` outright,
	 * so there is nothing for a form to write and the sentence says which of
	 * the two reasons this is.
	 */
	/* A radio's phy, a field of the form's since 10.1011's window pass; it
	 * was the last kind the dialog could not choose, after `xfrm` (10.903). */
	if (out->kind && strcmp(out->kind, "ifb") == 0) {
		note_unmodelled(&out->unmodelled, "ifb (netcfgd makes this one; shape the "
		    "interface it belongs to)");
	}
	/* A bridge port's isolation (10.912). */
	out->isolated = ncfg_json_bool(doc, ncfg_json_member(doc, found, "isolated"), 0);
	if (!out->unmodelled) {
		out->unmodelled = dup_string("");
	}

	int whole = out->on_unmanage && out->kind && out->mac && out->duplex && out->wol
	    && out->wifi_backend && out->powersave && out->mac_policy && out->regdom
	    && out->portal_check && out->sim && out->apn && out->resolvers && out->roaming
	    && out->master && out->unmodelled;
	ncfg_json_free(doc);
	if (!whole) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	return 1;
}

/* Bytes as `data_limit` is written: the largest unit that divides them. */
static void amount_text(int64_t bytes, char *out, size_t out_size)
{
	static const struct {
		const char *unit;
		int64_t     size;
	} units[] = { { "TB", 1000000000000 }, { "GB", 1000000000 }, { "MB", 1000000 }, { "kB", 1000 },
		{ "B", 1 } };
	size_t at = 0;

	out[0] = '\0';
	if (bytes <= 0) {
		return;
	}
	while (bytes % units[at].size != 0) {
		at++;
	}
	(void)snprintf(out, out_size, "%lld%s", (long long)(bytes / units[at].size), units[at].unit);
}

int ncfg_client_interface_config(ncfg_client_t *client, const char *interface,
    ncfg_interface_config_t *out, char *err, size_t err_size)
{
	if (!out || !interface) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	out->preference = -1;
	out->enabled = 1;
	/* Not written, until the document says otherwise (10.767). */
	out->probe_interval = -1;
	out->probe_timeout = -1;
	out->probe_down_after = -1;
	out->probe_up_after = -1;
	out->probe_hold_down = -1;
	out->probe_require_lease = -1;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t interfaces = ncfg_json_member(doc, ncfg_json_root(doc), "interfaces");
	uint32_t count = ncfg_json_count(doc, interfaces);
	uint32_t found = 0;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, interfaces, i);
		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "name"), interface)) {
			found = entry;
			break;
		}
	}
	if (!found) {
		ncfg_json_free(doc);
		return 1;
	}
	out->present = 1;

	out->enabled = ncfg_json_bool(doc, ncfg_json_member(doc, found, "enabled"), 1);
	out->forwarding = ncfg_json_bool(doc, ncfg_json_member(doc, found, "forwarding"), 0);
	out->nat = ncfg_json_bool(doc, ncfg_json_member(doc, found, "nat"), 0);
	out->clamp_mss = ncfg_json_bool(doc, ncfg_json_member(doc, found, "clamp_mss"), 0);
	uint32_t preference = ncfg_json_member(doc, found, "preference");
	if (preference != NCFG_JSON_NONE) {
		out->preference = (int)ncfg_json_int(doc, preference, -1);
	}

	if (!read_sources(doc, ncfg_json_member(doc, found, "addressing"), &out->sources,
	        &out->source_count)
	    || !read_routes(doc, ncfg_json_member(doc, found, "routes"), &out->routes,
	        &out->route_count)
	    || !read_dns(doc, ncfg_json_member(doc, found, "dns"), &out->dns,
	        &out->unmodelled)) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->on_drift = member_text(doc, found, "on_drift");
	if (!out->on_drift) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t probe = ncfg_json_member(doc, found, "probe");
	if (probe != NCFG_JSON_NONE) {
		out->probe_command = member_text(doc, probe, "command");
		/* Absent stays -1: the document writes a probe value only where the
		 * configuration did. */
		out->probe_interval =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, probe, "interval"), -1);
		out->probe_timeout =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, probe, "timeout"), -1);
		out->probe_down_after =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, probe, "down_after"), -1);
		out->probe_up_after =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, probe, "up_after"), -1);
		out->probe_hold_down =
		    (int)ncfg_json_int(doc, ncfg_json_member(doc, probe, "hold_down"), -1);
		{
			uint32_t lease = ncfg_json_member(doc, probe, "require_lease");

			out->probe_require_lease = lease == NCFG_JSON_NONE ? -1 :
			    ncfg_json_bool(doc, lease, 1);
		}
		uint32_t args = ncfg_json_member(doc, probe, "args");
		uint32_t args_count = ncfg_json_count(doc, args);
		char *joined = dup_string("");
		for (uint32_t i = 0; i < args_count; i++) {
			size_t one_length = 0;
			const char *raw = ncfg_json_string(doc, ncfg_json_at(doc, args, i),
			    &one_length);
			char *one = dup_text(raw ? raw : "", raw ? one_length : 0);
			size_t length = strlen(joined) + strlen(one) + 2;
			char *next = malloc(length);
			if (next) {
				snprintf(next, length, "%s%s%s", joined, joined[0] ? " " : "", one);
				free(joined);
				joined = next;
			}
			free(one);
		}
		out->probe_args = joined;
	}
	if (!out->probe_command) {
		out->probe_command = dup_string("");
	}
	if (!out->probe_args) {
		out->probe_args = dup_string("");
	}

	/*
	 * What the fields above cannot carry. Named, so a caller can refuse rather
	 * than overwrite.
	 *
	 * **Only where the key holds something.** This used to name any key that
	 * was present, and a compiled interface carries `hooks: []` and a default
	 * `dns` scope whether anybody wrote them or not -- so netcfgd's own
	 * generated wifi block reported two unrepresentable keys, and the editor
	 * refused to open it for editing at all. An empty list is not content.
	 */
	/*
	 * A DHCP server, carried since 10.608 but for its reservations. It joined
	 * this list late (10.606) -- added to the model in 0297 and not here, so
	 * the interface dialog would have deleted it -- and left it again when
	 * the dialog gained its range, lease and DNS.
	 */
	uint32_t server = ncfg_json_member(doc, found, "dhcp_server");
	out->dhcp_lease = -1;
	if (ncfg_json_type(doc, server) == NCFG_JSON_OBJECT) {
		char *start = member_text(doc, server, "range_start");
		char *end = member_text(doc, server, "range_end");

		out->dhcp_server = 1;
		out->dhcp_lease = (int)ncfg_json_int(doc, ncfg_json_member(doc, server, "lease"), -1);
		out->dhcp_dns = joined_words(doc, ncfg_json_member(doc, server, "dns"));
		out->dhcp_dns_forward =
		    ncfg_json_bool(doc, ncfg_json_member(doc, server, "dns_forward"), 0);
		out->dhcp_dns_intercept =
		    ncfg_json_bool(doc, ncfg_json_member(doc, server, "dns_intercept"), 0);
		/* The standard options (0303). */
		out->dhcp_gateway = member_text(doc, server, "gateway");
		out->dhcp_domain = member_text(doc, server, "domain");
		out->dhcp_ntp = joined_words(doc, ncfg_json_member(doc, server, "ntp"));
		out->dhcp_boot_file = member_text(doc, server, "boot_file");
		out->dhcp_boot_server = member_text(doc, server, "boot_server");
		out->dhcp_tftp_server = member_text(doc, server, "tftp_server");
		out->dhcp_wpad = member_text(doc, server, "wpad");
		out->dhcp_relay = joined_words(doc, ncfg_json_member(doc, server, "relay"));
		out->dhcp_block = joined_words(doc, ncfg_json_member(doc, server, "block"));
		{
			char *start6 = member_text(doc, server, "range6_start");
			char *end6 = member_text(doc, server, "range6_end");

			if (start6 && end6 && *start6 && *end6) {
				size_t length = strlen(start6) + strlen(end6) + 2;

				out->dhcp_range6 = malloc(length);
				if (out->dhcp_range6) {
					snprintf(out->dhcp_range6, length, "%s-%s", start6, end6);
				}
			}
			free(start6);
			free(end6);
		}
		if (start && end && *start && *end) {
			size_t length = strlen(start) + strlen(end) + 2;

			out->dhcp_range = malloc(length);
			if (out->dhcp_range) {
				snprintf(out->dhcp_range, length, "%s-%s", start, end);
			}
		}
		free(start);
		free(end);
		/* The reservations, a table in the dialog since 10.612. */
		uint32_t hosts = ncfg_json_member(doc, server, "hosts");
		uint32_t host_count = ncfg_json_count(doc, hosts);
		if (host_count) {
			out->reservations = calloc(host_count, sizeof(*out->reservations));
			if (!out->reservations) {
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
			out->reservation_count = host_count;
			for (uint32_t i = 0; i < host_count; i++) {
				uint32_t host = ncfg_json_at(doc, hosts, i);
				out->reservations[i].name = member_text(doc, host, "name");
				out->reservations[i].mac = member_text(doc, host, "mac");
				out->reservations[i].address = member_text(doc, host, "address");
			}
		}
		/* The custom options (0303), each value in the spelling its type
		 * is written with, so the dialog writes it back unchanged. */
		uint32_t options = ncfg_json_member(doc, server, "options");
		uint32_t option_count = ncfg_json_count(doc, options);
		if (option_count) {
			out->dhcp_options = calloc(option_count, sizeof(*out->dhcp_options));
			if (!out->dhcp_options) {
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
			out->dhcp_option_count = option_count;
			for (uint32_t i = 0; i < option_count; i++) {
				uint32_t                  entry = ncfg_json_at(doc, options, i);
				ncfg_dhcp_option_entry_t *one = &out->dhcp_options[i];
				int64_t                   number =
				    ncfg_json_int(doc, ncfg_json_member(doc, entry, "number"), 0);
				char                      spelled[24];

				one->name = member_text(doc, entry, "name");
				one->code = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "code"), 0);
				one->kind = member_text(doc, entry, "kind");
				if (one->kind && strcmp(one->kind, "ip") == 0) {
					one->value = joined_words(doc, ncfg_json_member(doc, entry, "ip"));
				} else if (one->kind && (strcmp(one->kind, "text") == 0 ||
				                            strcmp(one->kind, "hex") == 0)) {
					one->value = member_text(doc, entry, "text");
				} else {
					if (one->kind && strcmp(one->kind, "bool") == 0) {
						snprintf(spelled, sizeof(spelled), "%s", number ? "true" : "false");
					} else {
						snprintf(spelled, sizeof(spelled), "%lld", (long long)number);
					}
					one->value = dup_string(spelled);
				}
			}
		}
	}
	{
		uint32_t forwards = ncfg_json_member(doc, found, "port_forwards");
		uint32_t forward_count = ncfg_json_count(doc, forwards);
		if (forward_count) {
			out->port_forwards = calloc(forward_count, sizeof(*out->port_forwards));
			if (!out->port_forwards) {
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				return 0;
			}
			out->port_forward_count = forward_count;
			for (uint32_t i = 0; i < forward_count; i++) {
				uint32_t entry = ncfg_json_at(doc, forwards, i);
				uint32_t hairpin = ncfg_json_member(doc, entry, "hairpin");
				ncfg_forward_entry_t *one = &out->port_forwards[i];

				one->name = member_text(doc, entry, "name");
				one->protocol = member_text(doc, entry, "protocol");
				one->port = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "port"), 0);
				one->port_last =
				    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "port_last"), 0);
				/* The reservation's name where the forward named one
				 * (10.618), so the dialog writes the name back rather than
				 * pinning the forward to the address it stood for. */
				one->to = member_says(doc, entry, "to_host")
				    ? member_text(doc, entry, "to_host")
				    : member_text(doc, entry, "to");
				one->to_port =
				    (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "to_port"), -1);
				one->hairpin = ncfg_json_type(doc, hairpin) == NCFG_JSON_BOOL
				    ? ncfg_json_bool(doc, hairpin, 1) : -1;
				one->from = member_text(doc, entry, "from");
			}
		}
	}
	out->ipv6_token = member_text(doc, found, "ipv6_token");
	out->zone = member_text(doc, found, "zone");
	out->away_from = joined_by(doc, ncfg_json_member(doc, found, "away_from"), '\n');
	amount_text(ncfg_json_int(doc, ncfg_json_member(doc, found, "data_limit"), 0), out->data_limit,
	    sizeof(out->data_limit));
	out->data_limit_day = (int)ncfg_json_int(doc, ncfg_json_member(doc, found, "data_limit_day"), 0);
	out->nat_address = member_text(doc, found, "nat_address");
	out->nat_family = member_text(doc, found, "nat_family");
	out->guard = member_text(doc, ncfg_json_member(doc, found, "guard"), "reason");
	out->advertise_lifetime = -1;
	{
		uint32_t policy = ncfg_json_member(doc, found, "advertise");
		if (ncfg_json_type(doc, policy) == NCFG_JSON_OBJECT) {
			uint32_t backend = ncfg_json_member(doc, policy, "backend");
			uint32_t prefixes = ncfg_json_member(doc, policy, "prefixes");
			char    *joined = dup_string("");

			out->advertise = 1;
			out->advertise_managed = ncfg_json_bool(doc, ncfg_json_member(doc, policy, "managed"), 0);
			out->advertise_other =
			    ncfg_json_bool(doc, ncfg_json_member(doc, policy, "other_config"), 0);
			out->advertise_dns = ncfg_json_bool(doc, ncfg_json_member(doc, policy, "dns"), 1);
			out->advertise_lifetime =
			    (int)ncfg_json_int(doc, ncfg_json_member(doc, policy, "lifetime"), -1);
			if (ncfg_json_type(doc, backend) == NCFG_JSON_OBJECT) {
				note_unmodelled(&out->unmodelled, "advertise (an exec backend)");
				out->advertise_backend = dup_string("");
			} else {
				size_t      length = 0;
				const char *word = ncfg_json_string(doc, backend, &length);
				out->advertise_backend = dup_text(word ? word : "auto", word ? length : 4);
			}
			for (uint32_t i = 0; joined && i < ncfg_json_count(doc, prefixes); i++) {
				uint32_t ref = ncfg_json_at(doc, prefixes, i);
				char    *source = member_text(doc, ref, "source");
				long long subnet = ncfg_json_int(doc, ncfg_json_member(doc, ref, "subnet"), 0);
				char      one[160];
				char     *grown;

				if (subnet) {
					snprintf(one, sizeof(one), "@pd:%s/%lld", source ? source : "", subnet);
				} else {
					snprintf(one, sizeof(one), "@pd:%s", source ? source : "");
				}
				free(source);
				grown = malloc(strlen(joined) + strlen(one) + 2);
				if (grown) {
					sprintf(grown, "%s%s%s", joined, *joined ? " " : "", one);
				}
				free(joined);
				joined = grown;
			}
			/* The prefixes the file knows (0304), in the same field: the
			 * language takes both in one `prefixes` list. */
			{
				uint32_t statics = ncfg_json_member(doc, policy, "static_prefixes");
				char    *more = joined_words(doc, statics);

				if (joined && more && *more) {
					char *grown = malloc(strlen(joined) + strlen(more) + 2);

					if (grown) {
						sprintf(grown, "%s%s%s", joined, *joined ? " " : "", more);
					}
					free(joined);
					joined = grown;
				}
				free(more);
			}
			out->advertise_prefixes = joined;
		}
	}
	{
		uint32_t eap = ncfg_json_member(doc, found, "dot1x");
		uint32_t password = ncfg_json_member(doc, eap, "password");

		out->dot1x = ncfg_json_type(doc, eap) == NCFG_JSON_OBJECT;
		out->dot1x_method = member_text(doc, eap, "method");
		out->dot1x_identity = member_text(doc, eap, "identity");
		out->dot1x_anonymous_identity = member_text(doc, eap, "anonymous_identity");
		out->dot1x_phase2 = member_text(doc, eap, "phase2");
		out->dot1x_domain_suffix_match = member_text(doc, eap, "domain_suffix_match");
		out->dot1x_ca_cert = cert_text(doc, ncfg_json_member(doc, eap, "ca_cert"));
		out->dot1x_client_cert = cert_text(doc, ncfg_json_member(doc, eap, "client_cert"));
		out->dot1x_private_key = cert_text(doc, ncfg_json_member(doc, eap, "private_key"));
		out->dot1x_password = ncfg_json_type(doc, password) == NCFG_JSON_OBJECT
		    ? reference_text(doc, password) : dup_string("");
		if (!out->dot1x_method || !out->dot1x_identity || !out->dot1x_anonymous_identity ||
		    !out->dot1x_phase2 || !out->dot1x_domain_suffix_match || !out->dot1x_ca_cert ||
		    !out->dot1x_client_cert || !out->dot1x_private_key || !out->dot1x_password) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			return 0;
		}
	}
	if (!out->advertise_backend) {
		out->advertise_backend = dup_string("");
	}
	if (!out->advertise_prefixes) {
		out->advertise_prefixes = dup_string("");
	}
	if (!out->dhcp_range) {
		out->dhcp_range = dup_string("");
	}
	if (!out->dhcp_dns) {
		out->dhcp_dns = dup_string("");
	}
	if (!out->dhcp_range || !out->dhcp_dns) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	/* Nothing left on this list since 10.612: `advertise`, `dot1x`, `guard`,
	 * `ipv6_token` and `port_forwards` all have fields, and what of
	 * `advertise` the dialog cannot write is named above. */
	/* **`hooks` is no longer on that list.** It was, and correctly so while no
	 * client could carry one: a form that loaded the keys it knew and saved
	 * the block deleted the hooks. Since 0258 the interface editor renders
	 * them, and what it cannot get hold of -- a body netcfgd would not hand
	 * over, which is the `root` tier saying no -- it refuses on for itself,
	 * because that refusal is about the caller rather than about the block. */
	if (!out->unmodelled) {
		out->unmodelled = dup_string("");
	}

	ncfg_json_free(doc);
	return 1;
}

int ncfg_client_globals(ncfg_client_t *client, ncfg_globals_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t globals = ncfg_json_member(doc, ncfg_json_root(doc), "globals");
	out->networking = member_text(doc, globals, "networking");
	if (!out->networking[0]) {
		/* Absent means the default, and the default is on. A blank cell
		 * would read as "netcfgd does not know", which is a different
		 * thing from "this machine does networking". */
		free(out->networking);
		out->networking = dup_string("on");
	}
	out->profile = member_text(doc, globals, "profile");
	out->on_drift = member_text(doc, globals, "on_drift_default");
	if (!out->on_drift[0]) {
		/* Absent is "follow the default" (10.770), which is reconcile; shown
		 * as such for the reason `networking` is above. */
		free(out->on_drift);
		out->on_drift = dup_string("reconcile");
	}
	out->confirm = (int)ncfg_json_int(doc, ncfg_json_member(doc, globals, "confirm_default"), 0);

	/* Either the string "none"/"from_dhcp" or {"static":"name"}, which is the
	 * same shape a principal takes and is read the same way. */
	uint32_t hostname = ncfg_json_member(doc, globals, "hostname_policy");
	size_t length = 0;
	const char *policy = ncfg_json_string(doc, hostname, &length);
	if (policy) {
		out->hostname = dup_text(policy, length);
	} else {
		out->hostname = member_text(doc, hostname, "static");
	}

	/* The tiers' names since 0327, and the ones a daemon from before it
	 * writes, so a newer window still reads an older machine's policy. */
	uint32_t control = ncfg_json_member(doc, globals, "control");
	out->control_view = principal_text(doc, control,
	    tier_member_name(doc, control, "view", "observe"));
	out->control_laptop = principal_text(doc, control,
	    tier_member_name(doc, control, "laptop", "wifi"));
	out->control_root = principal_text(doc, control,
	    tier_member_name(doc, control, "root", "admin"));
	out->control_users = grants_text(doc, ncfg_json_member(doc, control, "users"));

	uint32_t remote = ncfg_json_member(doc, globals, "remote");
	out->remote_view = ncfg_json_bool(doc, ncfg_json_member(doc, remote,
	    tier_member_name(doc, remote, "view", "observe")), 0);
	out->remote_laptop = ncfg_json_bool(doc, ncfg_json_member(doc, remote,
	    tier_member_name(doc, remote, "laptop", "wifi")), 0);
	out->remote_root = ncfg_json_bool(doc, ncfg_json_member(doc, remote,
	    tier_member_name(doc, remote, "root", "admin")), 0);
	out->remote_visitors = member_text(doc, remote, "visitors");
	out->regdom = member_text(doc, globals, "regdom");

	uint32_t upnp = ncfg_json_member(doc, globals, "upnp");
	out->upnp_uplink = member_text(doc, upnp, "uplink");
	out->upnp_lan = join_strings(doc, ncfg_json_member(doc, upnp, "lan"));
	uint32_t iptv = ncfg_json_member(doc, globals, "iptv");
	out->iptv_uplink = member_text(doc, iptv, "uplink");
	out->iptv_lan = join_strings(doc, ncfg_json_member(doc, iptv, "lan"));
	uint32_t relay = ncfg_json_member(doc, globals, "ipv6_relay");
	out->ipv6_relay_uplink = member_text(doc, relay, "uplink");
	out->ipv6_relay_lan = join_strings(doc, ncfg_json_member(doc, relay, "lan"));
	out->mdns_between = join_strings(doc, ncfg_json_member(doc, globals, "mdns_between"));
	out->flow_offload = member_text(doc, globals, "flow_offload");
	out->locked = join_strings(doc, ncfg_json_member(doc, globals, "locked"));
	{
		uint32_t connectivity = ncfg_json_member(doc, globals, "connectivity");

		out->connectivity_requires = member_text(doc, connectivity, "requires");
		out->connectivity_ignore = join_strings(doc,
		    ncfg_json_member(doc, connectivity, "ignore"));
	}
	{
		uint32_t in_use = ncfg_json_member(doc, globals, "in_use");
		uint32_t nfs = ncfg_json_member(doc, in_use, "nfs");
		uint32_t ssh = ncfg_json_member(doc, in_use, "ssh");
		uint32_t estate = ncfg_json_member(doc, in_use, "estate");

		/* Absent is no choice, which a bool's fallback cannot say. */
		out->in_use_nfs = nfs == NCFG_JSON_NONE ? -1 : ncfg_json_bool(doc, nfs, 1);
		out->in_use_ssh = ssh == NCFG_JSON_NONE ? -1 : ncfg_json_bool(doc, ssh, 1);
		out->in_use_estate = estate == NCFG_JSON_NONE ? -1 : ncfg_json_bool(doc, estate, 1);
	}

	ncfg_json_free(doc);
	return 1;
}

void ncfg_client_hooks_free(ncfg_hooks_t *hooks)
{
	if (!hooks) {
		return;
	}
	for (size_t i = 0; i < hooks->count; i++) {
		free(hooks->items[i].interface);
		free(hooks->items[i].phase);
		free(hooks->items[i].path);
	}
	free(hooks->items);
	hooks->items = NULL;
	hooks->count = 0;
}

int ncfg_client_hooks(ncfg_client_t *client, ncfg_hooks_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t interfaces = ncfg_json_member(doc, ncfg_json_root(doc), "interfaces");
	uint32_t interface_count = ncfg_json_count(doc, interfaces);

	/* Counted first, because the rows are spread across interfaces and one
	 * allocation is easier to reason about than a growing array. */
	size_t total = 0;
	for (uint32_t i = 0; i < interface_count; i++) {
		uint32_t hooks = ncfg_json_member(doc, ncfg_json_at(doc, interfaces, i), "hooks");
		total += ncfg_json_count(doc, hooks);
	}
	if (!total) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(total, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = total;

	size_t row = 0;
	for (uint32_t i = 0; i < interface_count; i++) {
		uint32_t interface = ncfg_json_at(doc, interfaces, i);
		char *name = member_text(doc, interface, "name");
		uint32_t hooks = ncfg_json_member(doc, interface, "hooks");
		uint32_t count = ncfg_json_count(doc, hooks);
		for (uint32_t j = 0; j < count && row < total; j++, row++) {
			uint32_t entry = ncfg_json_at(doc, hooks, j);
			out->items[row].interface = dup_string(name ? name : "");
			out->items[row].phase = member_text(doc, entry, "phase");
			out->items[row].path = member_text(doc, entry, "path");
		}
		free(name);
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_modems_free(ncfg_modems_t *modems)
{
	if (!modems) {
		return;
	}
	for (size_t i = 0; i < modems->count; i++) {
		free(modems->items[i].device);
		for (size_t j = 0; j < modems->items[i].sim_count; j++) {
			free(modems->items[i].sim[j]);
		}
		free(modems->items[i].sim);
		free(modems->items[i].selected);
		free(modems->items[i].apn);
		free(modems->items[i].roaming);
		for (size_t j = 0; j < modems->items[i].card_count; j++) {
			free(modems->items[i].cards[j].source);
			free(modems->items[i].cards[j].iccid);
		}
		free(modems->items[i].cards);
	}
	free(modems->items);
	modems->items = NULL;
	modems->count = 0;
}

int ncfg_client_modems(ncfg_client_t *client, ncfg_modems_t *out, char *err,
                       size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"modem_list\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t modems = ncfg_json_member(doc, ncfg_json_root(doc), "modems");
	uint32_t count = ncfg_json_count(doc, modems);
	if (!count) {
		/* A machine with no modem is the ordinary case, not an error --
		 * and calloc(0, n) may return NULL, which the next line would
		 * read as being out of memory. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, modems, i);
		out->items[i].device = member_text(doc, entry, "device");
		out->items[i].selected = member_text(doc, entry, "selected");
		out->items[i].apn = member_text(doc, entry, "apn");
		out->items[i].cycle_pending =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "cycle_pending"), 0);
		out->items[i].roaming = member_text(doc, entry, "roaming");

		/* Before `sim`, because the loop below `continue`s on a modem
		 * block that lists no source -- an ordinary configuration, an APN
		 * with the SIM left alone -- and anything after it would be
		 * skipped for exactly those. */
		uint32_t cards = ncfg_json_member(doc, entry, "cards");
		uint32_t seen = ncfg_json_count(doc, cards);
		if (seen) {
			out->items[i].cards = calloc(seen, sizeof(*out->items[i].cards));
			if (!out->items[i].cards) {
				set_error(err, err_size, "out of memory");
				ncfg_json_free(doc);
				ncfg_modems_free(out);
				return 0;
			}
			out->items[i].card_count = seen;
			for (uint32_t j = 0; j < seen; j++) {
				uint32_t card = ncfg_json_at(doc, cards, j);
				out->items[i].cards[j].source =
				    member_text(doc, card, "source");
				out->items[i].cards[j].iccid =
				    member_text(doc, card, "iccid");
			}
		}

		uint32_t sim = ncfg_json_member(doc, entry, "sim");
		uint32_t sources = ncfg_json_count(doc, sim);
		if (!sources) {
			/* A modem block with no source listed is an ordinary
			 * configuration: an APN, and the SIM left alone. */
			continue;
		}
		out->items[i].sim = calloc(sources, sizeof(*out->items[i].sim));
		if (!out->items[i].sim) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			ncfg_modems_free(out);
			return 0;
		}
		out->items[i].sim_count = sources;
		for (uint32_t j = 0; j < sources; j++) {
			size_t length = 0;
			const char *text =
			    ncfg_json_string(doc, ncfg_json_at(doc, sim, j), &length);
			out->items[i].sim[j] = dup_text(text ? text : "", text ? length : 0);
		}
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_stations_free(ncfg_stations_t *stations)
{
	if (!stations) {
		return;
	}
	for (size_t i = 0; i < stations->count; i++) {
		free(stations->items[i].address);
		free(stations->items[i].hostname);
		free(stations->items[i].ipv4);
		free(stations->items[i].user);
	}
	free(stations->items);
	free(stations->interface);
	free(stations->access_point);
	free(stations->access_control);
	memset(stations, 0, sizeof(*stations));
}

/* An optional number: whether the member was there, and what it said. */
static int member_number(const ncfg_json_doc_t *doc, uint32_t object, const char *name,
                         long long *out)
{
	uint32_t value = ncfg_json_member(doc, object, name);

	if (value == NCFG_JSON_NONE) {
		return 0;
	}
	*out = (long long)ncfg_json_int(doc, value, 0);
	return 1;
}

int ncfg_client_ap_stations(ncfg_client_t *client, const char *interface, ncfg_stations_t *out,
                            char *err, size_t err_size)
{
	char request[512];

	if (!out || !interface) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!wifi_request(request, sizeof(request), "ap_stations", interface)) {
		set_error(err, err_size, "interface name is too long to ask about");
		return 0;
	}
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t root = ncfg_json_root(doc);
	out->interface = member_text(doc, root, "interface");
	out->access_point = member_text(doc, root, "access_point");
	out->access_control = member_text(doc, root, "access_control");
	uint32_t list = ncfg_json_member(doc, root, "stations");
	uint32_t count = ncfg_json_count(doc, list);
	if (count) {
		out->items = calloc(count, sizeof(*out->items));
		if (!out->items) {
			set_error(err, err_size, "out of memory");
			ncfg_json_free(doc);
			ncfg_stations_free(out);
			return 0;
		}
		out->count = count;
	}
	for (uint32_t i = 0; i < count; i++) {
		uint32_t        entry = ncfg_json_at(doc, list, i);
		ncfg_station_t *one = &out->items[i];
		long long       number = 0;

		one->address = member_text(doc, entry, "address");
		one->hostname = member_text(doc, entry, "hostname");
		one->ipv4 = member_text(doc, entry, "ipv4");
		one->user = member_text(doc, entry, "user");
		one->authorized = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "authorized"), 0);
		one->listed = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "listed"), 0);
		if ((one->has_signal = member_number(doc, entry, "signal", &number)) != 0) {
			one->signal = (int)number;
		}
		one->has_connected =
		    member_number(doc, entry, "connected_seconds", &one->connected_seconds);
		one->has_inactive = member_number(doc, entry, "inactive_msec", &one->inactive_msec);
		one->has_rx = member_number(doc, entry, "rx_bytes", &one->rx_bytes);
		one->has_tx = member_number(doc, entry, "tx_bytes", &one->tx_bytes);
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_client_probes_free(ncfg_probes_t *probes)
{
	if (!probes) {
		return;
	}
	for (size_t i = 0; i < probes->count; i++) {
		free(probes->items[i].name);
		free(probes->items[i].directory);
		free(probes->items[i].text);
	}
	free(probes->items);
	probes->items = NULL;
	probes->count = 0;
}

void ncfg_client_hook_scripts_free(ncfg_hook_scripts_t *scripts)
{
	if (!scripts) {
		return;
	}
	for (size_t i = 0; i < scripts->count; i++) {
		free(scripts->items[i].interface);
		free(scripts->items[i].network);
		free(scripts->items[i].phase);
		free(scripts->items[i].path);
		free(scripts->items[i].text);
	}
	free(scripts->items);
	scripts->items = NULL;
	scripts->count = 0;
}

int ncfg_client_hook_scripts(ncfg_client_t *client, ncfg_hook_scripts_t *out, char *err,
    size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"hook_list\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t hooks = ncfg_json_member(doc, ncfg_json_root(doc), "hooks");
	uint32_t count = ncfg_json_count(doc, hooks);
	if (!count) {
		/* A machine with no hooks is the ordinary answer, and calloc(0, n) may
		 * return NULL -- which the next line would read as being out of
		 * memory. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, hooks, i);
		out->items[i].interface = member_text(doc, entry, "interface");
		out->items[i].network = member_text(doc, entry, "network");
		out->items[i].phase = member_text(doc, entry, "phase");
		out->items[i].path = member_text(doc, entry, "path");
		out->items[i].text = member_text(doc, entry, "text");
		/* Defaulting to 0 rather than 1: a daemon that did not say is one this
		 * client should not write a hook body back to. */
		out->items[i].readable =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "readable"), 0);
	}
	ncfg_json_free(doc);
	return 1;
}

int ncfg_client_probes(ncfg_client_t *client, ncfg_probes_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"probe_list\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t probes = ncfg_json_member(doc, ncfg_json_root(doc), "probes");
	uint32_t count = ncfg_json_count(doc, probes);
	if (!count) {
		/* A machine with no scripts is an ordinary answer -- and calloc(0, n)
		 * may return NULL, which the next line would read as being out of
		 * memory. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, probes, i);
		out->items[i].name = member_text(doc, entry, "name");
		out->items[i].directory = member_text(doc, entry, "directory");
		out->items[i].text = member_text(doc, entry, "text");
		out->items[i].editable =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "editable"), 0);
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_radios_free(ncfg_radios_t *radios)
{
	if (!radios) {
		return;
	}
	for (size_t i = 0; i < radios->count; i++) {
		free(radios->items[i].interface);
	}
	free(radios->items);
	memset(radios, 0, sizeof(*radios));
}

int ncfg_client_radios(ncfg_client_t *client, ncfg_radios_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no output");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"radios\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t root = ncfg_json_root(doc);
	uint32_t list = ncfg_json_member(doc, root, "radios");
	uint32_t count = ncfg_json_count(doc, list);
	if (!count) {
		/* A machine with no radio is a real answer, and calloc(0) may return
		 * NULL without failing -- which the free path would then read as an
		 * allocation that went wrong. Same trap convert_links() documents. */
		ncfg_json_free(doc);
		return 1;
	}

	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, list, i);
		out->items[i].interface = member_text(doc, entry, "interface");
		out->items[i].activated =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "activated"), 0);
		out->items[i].supplicant =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "supplicant"), 0);
		if (!out->items[i].interface) {
			set_error(err, err_size, "out of memory");
			ncfg_radios_free(out);
			ncfg_json_free(doc);
			return 0;
		}
	}
	ncfg_json_free(doc);
	return 1;
}

/*
 * radio_set and tunnel_set: the same two members, an interface and which way.
 */
static int interface_set(ncfg_client_t *client, const char *verb, const char *interface,
             int activate, char *err, size_t err_size)
{
	char request[512];
	int head = snprintf(request, sizeof(request), "{\"request\":\"%s\",\"interface\":", verb);
	if (head < 0 || (size_t)head >= sizeof(request)) {
		return 0;
	}
	size_t at = (size_t)head;
	if (!ncfg_client_quote(interface, request + at, sizeof(request) - at)) {
		set_error(err, err_size, "that interface name does not fit in one request");
		return 0;
	}
	at += strlen(request + at);
	int span = snprintf(request + at, sizeof(request) - at, ",\"activate\":%s}",
	            activate ? "true" : "false");
	if (span < 0 || (size_t)span >= sizeof(request) - at) {
		set_error(err, err_size, "that interface name does not fit in one request");
		return 0;
	}

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_radio_set(ncfg_client_t *client, const char *interface, int activate, char *err,
              size_t err_size)
{
	if (!interface) {
		set_error(err, err_size, "a radio needs a name");
		return 0;
	}
	return interface_set(client, "radio_set", interface, activate, err, err_size);
}

int ncfg_client_uplink_make(ncfg_client_t *client, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"uplink_make\"}", err,
	    err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wifi_share(ncfg_client_t *client, const char *name, const char *passphrase,
    int guests, const char *interface, unsigned seconds, char *err, size_t err_size)
{
	char             quoted[3][512] = { "", "", "" };
	char             request[2048];
	char             confirm[32] = "";
	ncfg_json_doc_t *doc;
	int              done;

	if (!name || !*name) {
		set_error(err, err_size, "the wifi needs a name");
		return 0;
	}
	if (!ncfg_client_quote(name, quoted[0], sizeof(quoted[0])) ||
	    !ncfg_client_quote(passphrase ? passphrase : "", quoted[1], sizeof(quoted[1])) ||
	    (interface && !ncfg_client_quote(interface, quoted[2], sizeof(quoted[2])))) {
		memset(quoted, 0, sizeof(quoted));
		set_error(err, err_size, "the name or the password is too long to send");
		return 0;
	}
	if (seconds) {
		(void)snprintf(confirm, sizeof(confirm), ",\"confirm\":%u", seconds);
	}
	(void)snprintf(request, sizeof(request),
	    "{\"request\":\"wifi_share\",\"name\":%s,\"passphrase\":%s%s%s%s%s}", quoted[0], quoted[1],
	    guests ? ",\"guests\":true" : "", interface ? ",\"interface\":" : "",
	    interface ? quoted[2] : "", confirm);
	doc = ncfg_client_request(client, request, err, err_size);
	memset(request, 0, sizeof(request));
	memset(quoted, 0, sizeof(quoted));
	if (!doc) {
		return 0;
	}
	done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wifi_button(ncfg_client_t *client, const char *interface, int press, char *state,
    size_t state_size, char *station, size_t station_size, char *err, size_t err_size)
{
	char             quoted[128];
	char             request[256];
	char            *what;
	char            *who;
	ncfg_json_doc_t *doc;
	int              done;

	if (!interface || !ncfg_client_quote(interface, quoted, sizeof(quoted))) {
		set_error(err, err_size, "the access point's radio needs a name");
		return 0;
	}
	(void)snprintf(request, sizeof(request), "{\"request\":\"wifi_button\",\"interface\":%s%s}",
	    quoted, press ? ",\"press\":true" : "");
	doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	done = !took_refusal(doc, err, err_size);
	if (done) {
		what = member_text(doc, ncfg_json_root(doc), "state");
		who = member_text(doc, ncfg_json_root(doc), "station");
		(void)snprintf(state, state_size, "%s", what && what[0] ? what : "idle");
		(void)snprintf(station, station_size, "%s", who ? who : "");
		free(what);
		free(who);
	}
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wake(ncfg_client_t *client, const char *device, const char *interface, char *err,
    size_t err_size)
{
	char             called[256];
	char             where[128] = "";
	char             request[512];
	ncfg_json_doc_t *doc;
	int              done;

	if (!device || !ncfg_client_quote(device, called, sizeof(called)) ||
	    (interface && !ncfg_client_quote(interface, where, sizeof(where)))) {
		set_error(err, err_size, "a device to wake needs a name or an address");
		return 0;
	}
	(void)snprintf(request, sizeof(request), "{\"request\":\"wake\",\"device\":%s%s%s}", called,
	    interface ? ",\"interface\":" : "", where);
	doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_slot_set(ncfg_client_t *client, const char *slot, const char *address, int add,
    const char *lifetime, char *err, size_t err_size)
{
	char   request[512];
	size_t at;
	int    span;

	if (!slot || !address) {
		set_error(err, err_size, "a slot write needs a slot and an address");
		return 0;
	}
	at = (size_t)snprintf(request, sizeof(request), "{\"request\":\"slot_set\",\"slot\":");
	if (!ncfg_client_quote(slot, request + at, sizeof(request) - at)) {
		set_error(err, err_size, "that slot name does not fit in one request");
		return 0;
	}
	at += strlen(request + at);
	span = snprintf(request + at, sizeof(request) - at, ",\"address\":");
	if (span < 0 || (size_t)span >= sizeof(request) - at) {
		return 0;
	}
	at += (size_t)span;
	if (!ncfg_client_quote(address, request + at, sizeof(request) - at)) {
		set_error(err, err_size, "that address does not fit in one request");
		return 0;
	}
	at += strlen(request + at);
	span = snprintf(request + at, sizeof(request) - at, ",\"add\":%s", add ? "true" : "false");
	if (span < 0 || (size_t)span >= sizeof(request) - at) {
		return 0;
	}
	at += (size_t)span;
	if (lifetime && lifetime[0]) {
		span = snprintf(request + at, sizeof(request) - at, ",\"lifetime\":");
		if (span < 0 || (size_t)span >= sizeof(request) - at) {
			return 0;
		}
		at += (size_t)span;
		if (!ncfg_client_quote(lifetime, request + at, sizeof(request) - at)) {
			set_error(err, err_size, "that lifetime does not fit in one request");
			return 0;
		}
		at += strlen(request + at);
	}
	if (at + 2u > sizeof(request)) {
		set_error(err, err_size, "that slot write does not fit in one request");
		return 0;
	}
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_tunnel_set(ncfg_client_t *client, const char *interface, int activate, char *err,
               size_t err_size)
{
	if (!interface) {
		set_error(err, err_size, "a tunnel needs a name");
		return 0;
	}
	return interface_set(client, "tunnel_set", interface, activate, err, err_size);
}

static int convert_scan(const ncfg_json_doc_t *doc, ncfg_scan_t *out, char *err, size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);
	uint32_t points = ncfg_json_member(doc, root, "access_points");
	uint32_t count = ncfg_json_count(doc, points);

	out->interface = member_text(doc, root, "interface");
	if (!out->interface) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	/* Before the empty-list return below, which is the whole point of it:
	 * "nothing is in range" and "netcfgd could not scan" are different answers,
	 * and a scan that failed hands back an empty list with the reason in here.
	 * Reading it after that return would drop it in exactly the case it exists
	 * for. */
	out->stale = member_text(doc, root, "stale");
	if (!out->stale) {
		set_error(err, err_size, "out of memory");
		ncfg_scan_free(out);
		return 0;
	}
	if (!count) {
		/* A radio that found nothing is a real answer, and the same
		 * calloc(0) trap convert_links() documents applies here. */
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_scan_free(out);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, points, i);
		ncfg_access_point_t *item = &out->items[i];

		item->bssid = member_text(doc, entry, "bssid");
		item->ssid = member_text(doc, entry, "ssid");
		item->name = member_text(doc, entry, "name");
		/* Asked separately from the text, because absent and empty are
		 * different networks: the daemon omits `name` when the SSID is
		 * not valid UTF-8, and a hidden network broadcasts an SSID that
		 * genuinely is empty. member_text() flattens both to "", so the
		 * distinction has to come from the member itself. */
		item->named = ncfg_json_member(doc, entry, "name") != NCFG_JSON_NONE;
		item->display = ncfg_access_point_display(item->named, item->name, item->ssid);
		item->configured = member_text(doc, entry, "configured");
		item->frequency = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "frequency"), 0);
		item->signal = (int)ncfg_json_int(doc, ncfg_json_member(doc, entry, "signal"), 0);
		item->secured = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "secured"), 0);
		/* Defaults to 0, which is what a daemon older than the field sends:
		 * an absent member reads as "not enterprise", so a client asks for a
		 * passphrase exactly as it did before rather than showing nothing. */
		item->enterprise =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "enterprise"), 0);
		/* Same default and the same reason. A daemon older than this field
		 * sends nothing, which reads as "not OWE" -- the answer every client
		 * assumed before the field existed, so nothing gets worse. What it
		 * buys where it is present: `secured` is 0 for an OWE network exactly
		 * as it is for an open one, and joining them is not the same thing. */
		item->owe = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "owe"), 0);
		if (!item->bssid || !item->ssid || !item->name || !item->configured
		    || !item->display) {
			set_error(err, err_size, "out of memory");
			ncfg_scan_free(out);
			return 0;
		}
	}
	return 1;
}

static int convert_wifi_status(const ncfg_json_doc_t *doc, ncfg_wifi_status_t *out, char *err,
                   size_t err_size)
{
	uint32_t root = ncfg_json_root(doc);

	out->interface = member_text(doc, root, "interface");
	out->state = member_text(doc, root, "state");
	out->ssid = member_text(doc, root, "ssid");
	out->name = member_text(doc, root, "name");
	out->bssid = member_text(doc, root, "bssid");
	out->network = member_text(doc, root, "network");
	out->blocked = member_text(doc, root, "blocked");
	out->own_station = member_text(doc, root, "own_station");
	if (!out->interface || !out->state || !out->ssid || !out->name || !out->bssid
	    || !out->network || !out->blocked || !out->own_station) {
		set_error(err, err_size, "out of memory");
		ncfg_wifi_status_free(out);
		return 0;
	}

	uint32_t list = ncfg_json_member(doc, root, "not_trying");
	uint32_t count = ncfg_json_count(doc, list);
	if (!count) {
		/* Absent and empty are one answer, and calloc(0) is the trap
		 * convert_links() documents. */
		return 1;
	}
	out->not_trying = calloc(count, sizeof(*out->not_trying));
	if (!out->not_trying) {
		set_error(err, err_size, "out of memory");
		ncfg_wifi_status_free(out);
		return 0;
	}
	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, list, i);
		ncfg_not_trying_t *one = &out->not_trying[i];

		out->not_trying_count++;
		one->ssid = member_text(doc, entry, "ssid");
		one->name = member_text(doc, entry, "name");
		one->flags = member_text(doc, entry, "flags");
		if (!one->ssid || !one->name || !one->flags) {
			set_error(err, err_size, "out of memory");
			ncfg_wifi_status_free(out);
			return 0;
		}
	}
	return 1;
}

/*
 * Append `,"key":"value"` with the value quoted, or nothing when it is NULL.
 *
 * Returns 0 if it would not fit, which the caller turns into a refusal rather
 * than a shorter request: a truncated request is a different request, and one
 * of these members is a passphrase.
 */
static int append_member(char *out, size_t out_size, size_t *at, const char *key,
             const char *value)
{
	if (!value) {
		return 1;
	}
	int head = snprintf(out + *at, out_size - *at, ",\"%s\":", key);
	if (head < 0 || (size_t)head >= out_size - *at) {
		return 0;
	}
	*at += (size_t)head;
	size_t span = ncfg_client_quote(value, out + *at, out_size - *at);
	if (!span) {
		return 0;
	}
	*at += span;
	return 1;
}

/*
 * Wipe a buffer that held a secret.
 *
 * Through a volatile pointer so the compiler cannot decide the writes are dead
 * -- which it may, and does, for a plain memset to a local about to go out of
 * scope. This is the one request in this library that carries a passphrase, so
 * it is the one place worth the care.
 */
static void wipe(char *buffer, size_t size)
{
	volatile char *p = (volatile char *)buffer;

	while (size--) {
		*p++ = '\0';
	}
}

int ncfg_client_wifi_add(ncfg_client_t *client, const ncfg_network_t *network, char *err,
             size_t err_size)
{
	if (!network || !network->ssid) {
		set_error(err, err_size, "a network needs an ssid, as lowercase hex");
		return 0;
	}

	const size_t request_size = 2048u + (network->eap && network->eap->ca_certificate
	    ? strlen(network->eap->ca_certificate) * 2u : 0u);
	char        *request = malloc(request_size);
	if (!request) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	int head = snprintf(request, request_size, "{\"request\":\"wifi_add\",\"ssid\":");
	if (head < 0 || (size_t)head >= request_size) {
		free(request);
		return 0;
	}
	size_t at = (size_t)head;

	int built = ncfg_client_quote(network->ssid, request + at, request_size - at) > 0;
	if (built) {
		at += strlen(request + at);
	}
	built = built && append_member(request, request_size, &at, "id", network->id)
	    && append_member(request, request_size, &at, "passphrase", network->passphrase)
	    && append_member(request, request_size, &at, "proto", network->proto);

	if (built && network->hidden) {
		int span = snprintf(request + at, request_size - at, ",\"hidden\":true");
		built = span >= 0 && (size_t)span < request_size - at;
		if (built) {
			at += (size_t)span;
		}
	}
	if (built && network->metric >= 0) {
		int span = snprintf(request + at, request_size - at, ",\"metric\":%d",
		            network->metric);
		built = span >= 0 && (size_t)span < request_size - at;
		if (built) {
			at += (size_t)span;
		}
	}
	if (built && network->eap) {
		const ncfg_eap_t *eap = network->eap;
		/* Required by the daemon, and refused here so the message names the
		 * missing field rather than arriving as a round trip that says the
		 * request would not deserialise. */
		if (!eap->method || !eap->identity) {
			wipe(request, request_size);
			free(request);
			set_error(err, err_size,
			      "an enterprise network needs a method and an identity");
			return 0;
		}
		int span = snprintf(request + at, request_size - at, ",\"eap\":{");
		built = span >= 0 && (size_t)span < request_size - at;
		if (built) {
			at += (size_t)span;
		}
		/* `method` opens the object, so it is written without the leading
		 * comma append_member() adds and the rest follow it. */
		built = built
		    && snprintf(request + at, request_size - at, "\"method\":") > 0;
		if (built) {
			at += strlen(request + at);
			built = ncfg_client_quote(eap->method, request + at,
			                  request_size - at) > 0;
		}
		if (built) {
			at += strlen(request + at);
		}
		built = built
		    && append_member(request, request_size, &at, "identity", eap->identity)
		    && append_member(request, request_size, &at, "anonymous_identity",
		               eap->anonymous_identity)
		    && append_member(request, request_size, &at, "phase2", eap->phase2)
		    && append_member(request, request_size, &at, "ca_cert", eap->ca_cert)
		    && append_member(request, request_size, &at, "client_cert",
		               eap->client_cert)
		    && append_member(request, request_size, &at, "domain_suffix_match",
		               eap->domain_suffix_match)
		    && append_member(request, request_size, &at, "ca_certificate",
		               eap->ca_certificate);
		if (built && at + 1 < request_size) {
			request[at++] = '}';
		} else {
			built = 0;
		}
	}
	if (built && network->owe) {
		int span = snprintf(request + at, request_size - at, ",\"owe\":true");
		built = span >= 0 && (size_t)span < request_size - at;
		if (built) {
			at += (size_t)span;
		}
	}
	if (!built || at + 2 > request_size) {
		wipe(request, request_size);
		free(request);
		set_error(err, err_size, "that network does not fit in one request");
		return 0;
	}
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	/* Before anything else, including the error path: the passphrase has been
	 * written to the socket and has no further business in this process. */
	wipe(request, request_size);
	free(request);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

/*
 * The buffer this needs is sized rather than fixed, which is the one way it
 * differs from every other request here.
 *
 * A certificate is the value this exists for and a PEM is kilobytes, so the
 * 2048-byte stack buffer the other requests use would refuse exactly the case
 * worth having. Worst case for JSON escaping is six bytes out per byte in
 * (\u00XX for a control character), plus the fixed text and the name.
 */
/*
 * Both writers are one function: the requests differ only in their verb, and
 * two copies of this would drift in the quoting, which is the half that has to
 * be right.
 */
static int put_named_text(ncfg_client_t *client, const char *verb, const char *name,
    const char *text, int replace, unsigned confirm, char *err, size_t err_size)
{
	if (!name || !text) {
		set_error(err, err_size, "a drop-in needs a name and some text");
		return 0;
	}
	if (!*text) {
		/* Refused here as well as at the daemon: an empty drop-in is a file
		 * that configures nothing, and the round trip would not say which
		 * name was empty. Removing one is its own verb. */
		set_error(err, err_size, "an empty drop-in is a file that configures nothing");
		return 0;
	}

	const size_t need = 64 + strlen(verb) + strlen(name) * 6 + strlen(text) * 6;
	char *request = malloc(need);
	if (!request) {
		set_error(err, err_size, "that drop-in does not fit in memory");
		return 0;
	}

	int head = snprintf(request, need, "{\"request\":\"%s\",\"name\":", verb);
	int built = head > 0 && (size_t)head < need;
	size_t at = built ? (size_t)head : 0;
	if (built) {
		built = ncfg_client_quote(name, request + at, need - at) > 0;
	}
	if (built) {
		at += strlen(request + at);
		built = append_member(request, need, &at, "text", text);
	}
	if (built && replace) {
		int span = snprintf(request + at, need - at, ",\"replace\":true");
		built = span >= 0 && (size_t)span < need - at;
		if (built) {
			at += (size_t)span;
		}
	}
	if (built && confirm) {
		int span = snprintf(request + at, need - at, ",\"confirm\":%u", confirm);
		built = span >= 0 && (size_t)span < need - at;
		if (built) {
			at += (size_t)span;
		}
	}
	if (!built || at + 2 > need) {
		free(request);
		set_error(err, err_size, "that drop-in does not fit in one request");
		return 0;
	}
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	free(request);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_config_put(ncfg_client_t *client, const char *name, const char *text, int replace,
    char *err, size_t err_size)
{
	return put_named_text(client, "config_put", name, text, replace, 0, err, err_size);
}

int ncfg_client_config_put_confirmed(ncfg_client_t *client, const char *name, const char *text,
    int replace, unsigned seconds, char *err, size_t err_size)
{
	return put_named_text(client, "config_put", name, text, replace, seconds, err, err_size);
}

static void free_texts(char **texts, size_t count)
{
	for (size_t i = 0; texts && i < count; i++) {
		free(texts[i]);
	}
	free(texts);
}

void ncfg_import_free(ncfg_import_t *import)
{
	if (!import) {
		return;
	}
	free(import->text);
	free(import->name);
	free_texts(import->left, import->left_count);
	free_texts(import->left_why, import->left_count);
	free_texts(import->notes, import->note_count);
	memset(import, 0, sizeof(*import));
}

int ncfg_client_firewall_import(ncfg_client_t *client, ncfg_import_t *out, char *err,
                                size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"firewall_import\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t root = ncfg_json_root(doc);
	uint32_t remarks = ncfg_json_member(doc, root, "remarks");
	uint32_t count = ncfg_json_count(doc, remarks);
	int      ok = 1;

	if (ncfg_json_type(doc, ncfg_json_member(doc, root, "text")) == NCFG_JSON_STRING) {
		out->text = member_text(doc, root, "text");
		ok = out->text != NULL;
	}
	out->name = ncfg_json_type(doc, ncfg_json_member(doc, root, "name")) == NCFG_JSON_STRING
	    ? member_text(doc, root, "name") : strdup("firewall");
	ok = ok && out->name;
	out->left = calloc(count + 1u, sizeof(*out->left));
	out->left_why = calloc(count + 1u, sizeof(*out->left_why));
	out->notes = calloc(count + 1u, sizeof(*out->notes));
	ok = ok && out->left && out->left_why && out->notes;
	for (uint32_t i = 0; ok && i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, remarks, i);
		char    *why = member_text(doc, entry, "why");

		ok = why != NULL;
		if (ncfg_json_type(doc, ncfg_json_member(doc, entry, "line")) == NCFG_JSON_STRING) {
			out->left_why[out->left_count] = why;
			out->left[out->left_count] = member_text(doc, entry, "line");
			ok = ok && out->left[out->left_count] != NULL;
			out->left_count++;
		} else {
			out->notes[out->note_count++] = why;
		}
	}
	ncfg_json_free(doc);
	if (!ok) {
		ncfg_import_free(out);
		set_error(err, err_size, "out of memory");
	}
	return ok;
}

void ncfg_saved_elsewhere_free(ncfg_saved_elsewhere_list_t *list)
{
	for (size_t i = 0; i < list->count; i++) {
		free(list->items[i].name);
		free(list->items[i].from);
		free(list->items[i].security);
		free(list->items[i].state);
		free(list->items[i].why);
	}
	free(list->items);
	memset(list, 0, sizeof(*list));
}

int ncfg_client_wifi_import(ncfg_client_t *client, int take, const char *const *names, size_t count,
    ncfg_saved_elsewhere_list_t *out, char *err, size_t err_size)
{
	static const char opening[] = "{\"request\":\"wifi_import\"";
	size_t            need = sizeof(opening) + 32u;
	size_t            at = sizeof(opening) - 1u;
	char             *request;
	ncfg_json_doc_t  *doc;
	uint32_t          networks;
	int               ok = 1;

	memset(out, 0, sizeof(*out));
	for (size_t i = 0; take && i < count; i++) {
		need += strlen(names[i]) * 6u + 4u;
	}
	request = malloc(need);
	if (!request) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	memcpy(request, opening, sizeof(opening));
	if (take) {
		at += (size_t)snprintf(request + at, need - at, ",\"take\":true");
	}
	for (size_t i = 0; take && ok && i < count; i++) {
		at += (size_t)snprintf(request + at, need - at, "%s", i ? "," : ",\"names\":[");
		ok = ncfg_client_quote(names[i], request + at, need - at) > 0;
		at += ok ? strlen(request + at) : 0;
	}
	if (!ok) {
		free(request);
		set_error(err, err_size, "a network's name cannot be asked for");
		return 0;
	}
	(void)snprintf(request + at, need - at, "%s}", take && count > 0 ? "]" : "");
	doc = ncfg_client_request(client, request, err, err_size);
	free(request);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	networks = ncfg_json_member(doc, ncfg_json_root(doc), "networks");
	out->items = calloc(ncfg_json_count(doc, networks) + 1u, sizeof(*out->items));
	ok = out->items != NULL;
	for (uint32_t i = 0; ok && i < ncfg_json_count(doc, networks); i++) {
		uint32_t                entry = ncfg_json_at(doc, networks, i);
		ncfg_saved_elsewhere_t *one = &out->items[out->count++];

		one->name = member_text(doc, entry, "name");
		one->from = member_text(doc, entry, "from");
		one->security = member_text(doc, entry, "security");
		one->state = member_text(doc, entry, "state");
		one->why = member_text(doc, entry, "why");
		ok = one->name && one->from && one->security && one->state && one->why;
	}
	ncfg_json_free(doc);
	if (!ok) {
		ncfg_saved_elsewhere_free(out);
		set_error(err, err_size, "out of memory");
	}
	return ok;
}

void ncfg_visitor_answer_free(ncfg_visitor_answer_t *answer)
{
	if (answer->password) {
		wipe(answer->password, strlen(answer->password));
	}
	free(answer->name);
	free(answer->password);
	free(answer->code);
	free(answer->note);
	free(answer->why);
	memset(answer, 0, sizeof(*answer));
}

int ncfg_client_visitor_let(ncfg_client_t *client, const char *name, ncfg_visitor_answer_t *out,
    char *err, size_t err_size)
{
	struct {
		const char *key;
		char      **at;
	} members[] = { { "name", &out->name }, { "password", &out->password }, { "code", &out->code },
		{ "note", &out->note }, { "why", &out->why } };
	char             request[256] = "{\"request\":\"visitor_let\"";
	size_t           length = strlen(request);
	ncfg_json_doc_t *doc;
	char            *state;
	uint32_t         root;
	int              ok = 1;

	memset(out, 0, sizeof(*out));
	if (name) {
		(void)snprintf(request + length, sizeof(request) - length, ",\"name\":");
		length = strlen(request);
		if (!ncfg_client_quote(name, request + length, sizeof(request) - length - 2u)) {
			set_error(err, err_size, "that name is too long to ask for");
			return 0;
		}
		length = strlen(request);
	}
	(void)snprintf(request + length, sizeof(request) - length, "}");
	doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	root = ncfg_json_root(doc);
	state = member_text(doc, root, "state");
	for (size_t at = 0; at < sizeof(members) / sizeof(members[0]); at++) {
		*members[at].at = ncfg_json_type(doc, ncfg_json_member(doc, root, members[at].key)) ==
		        NCFG_JSON_STRING ? member_text(doc, root, members[at].key) : strdup("");
		ok = ok && *members[at].at != NULL;
	}
	ok = ok && state != NULL;
	out->done = ok && (strcmp(state, "let") == 0 || strcmp(state, "refused") == 0);
	free(state);
	ncfg_json_free(doc);
	if (!ok) {
		ncfg_visitor_answer_free(out);
		set_error(err, err_size, "out of memory");
	}
	return ok;
}

void ncfg_configs_free(ncfg_configs_t *configs)
{
	if (!configs) {
		return;
	}
	for (size_t i = 0; i < configs->count; i++) {
		free(configs->items[i].name);
		free(configs->items[i].file);
		free(configs->items[i].text);
	}
	free(configs->items);
	configs->items = NULL;
	configs->count = 0;
}

int ncfg_client_configs(ncfg_client_t *client, ncfg_configs_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"config_list\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t configs = ncfg_json_member(doc, ncfg_json_root(doc), "configs");
	uint32_t count = ncfg_json_count(doc, configs);
	if (!count) {
		/* A machine with no configuration at all: netcfgd.conf absent and
		 * conf.d empty, which is what a fresh install looks like. An answer,
		 * not a failure, so this returns 1 with nothing in it. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, configs, i);
		/* Absent rather than empty on the wire for `netcfgd.conf`, which
		 * `member_text` renders as an empty string -- the same thing a
		 * caller has to treat as "no name" either way. */
		out->items[i].name = member_text(doc, entry, "name");
		out->items[i].file = member_text(doc, entry, "file");
		out->items[i].text = member_text(doc, entry, "text");
		out->items[i].removable =
		    ncfg_json_bool(doc, ncfg_json_member(doc, entry, "removable"), 0);
	}
	ncfg_json_free(doc);
	return 1;
}

void ncfg_past_configs_free(ncfg_past_configs_t *past)
{
	if (!past) {
		return;
	}
	for (size_t i = 0; i < past->count; i++) {
		free(past->items[i].who);
		free(past->items[i].files);
	}
	free(past->items);
	memset(past, 0, sizeof(*past));
}

/* The strings of ARRAY, a line each; NULL out of memory. */
static char *lines_of(const ncfg_json_doc_t *doc, uint32_t array)
{
	const uint32_t count = ncfg_json_count(doc, array);
	size_t         need = 1;
	size_t         at = 0;
	size_t         length;

	for (uint32_t i = 0; i < count; i++) {
		length = 0;
		(void)ncfg_json_string(doc, ncfg_json_at(doc, array, i), &length);
		need += length + 1u;
	}
	char *out = malloc(need);
	if (!out) {
		return NULL;
	}
	for (uint32_t i = 0; i < count; i++) {
		length = 0;
		const char *line = ncfg_json_string(doc, ncfg_json_at(doc, array, i), &length);

		if (line) {
			memcpy(out + at, line, length);
			at += length;
			out[at++] = '\n';
		}
	}
	out[at] = '\0';
	return out;
}

int ncfg_client_config_history(ncfg_client_t *client, ncfg_past_configs_t *out, char *err,
    size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"config_history\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	const uint32_t root = ncfg_json_root(doc);
	const uint32_t kept = ncfg_json_member(doc, root, "snapshots");
	const uint32_t count = ncfg_json_count(doc, kept);
	int            ok = 1;

	out->undo = ncfg_json_bool(doc, ncfg_json_member(doc, root, "undo"), 0);
	out->items = count ? calloc(count, sizeof(*out->items)) : NULL;
	ok = !count || out->items != NULL;
	for (uint32_t i = 0; ok && i < count; i++) {
		const uint32_t      entry = ncfg_json_at(doc, kept, i);
		ncfg_past_config_t *one = &out->items[out->count++];

		one->number = ncfg_json_int(doc, ncfg_json_member(doc, entry, "number"), 0);
		one->time = ncfg_json_int(doc, ncfg_json_member(doc, entry, "time"), 0);
		one->who = member_text(doc, entry, "who");
		one->files = lines_of(doc, ncfg_json_member(doc, entry, "files"));
		ok = one->who != NULL && one->files != NULL;
	}
	ncfg_json_free(doc);
	if (!ok) {
		ncfg_past_configs_free(out);
		set_error(err, err_size, "out of memory");
	}
	return ok;
}

int ncfg_client_config_snapshot(ncfg_client_t *client, int64_t number, ncfg_snapshot_t *out,
    char **left_out, char *err, size_t err_size)
{
	char request[96];
	int  ok = 1;

	memset(out, 0, sizeof(*out));
	if (left_out) {
		*left_out = NULL;
	}
	if (number > 0) {
		(void)snprintf(request, sizeof(request),
		    "{\"request\":\"config_snapshot\",\"number\":%lld}", (long long)number);
	} else {
		(void)snprintf(request, sizeof(request), "{\"request\":\"config_snapshot\"}");
	}
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	const uint32_t root = ncfg_json_root(doc);
	const uint32_t files = ncfg_json_member(doc, root, "configs");
	const uint32_t count = ncfg_json_count(doc, files);

	for (uint32_t i = 0; ok && i < count; i++) {
		const uint32_t entry = ncfg_json_at(doc, files, i);
		size_t         length = 0;
		const char    *text = ncfg_json_string(doc, ncfg_json_member(doc, entry, "text"), &length);
		char          *file = member_text(doc, entry, "file");

		if (!file || !text) {
			set_error(err, err_size, file ? "the answer has a file with no text" : "out of memory");
			ok = 0;
		} else {
			ok = ncfg_snapshot_add(out, file, text, length, 0u, err, err_size);
		}
		free(file);
	}
	if (ok && left_out) {
		*left_out = lines_of(doc, ncfg_json_member(doc, root, "left_out"));
		if (!*left_out) {
			set_error(err, err_size, "out of memory");
			ok = 0;
		}
	}
	ncfg_json_free(doc);
	if (!ok) {
		ncfg_snapshot_free(out);
	}
	return ok;
}

int ncfg_client_config_restore(ncfg_client_t *client, int64_t number, const ncfg_snapshot_t *set,
    unsigned seconds, char *err, size_t err_size)
{
	size_t need = 160;
	size_t at;

	if (number <= 0 && (!set || set->count == 0u)) {
		set_error(err, err_size, "there is nothing to restore");
		return 0;
	}
	for (size_t i = 0; number <= 0 && i < set->count; i++) {
		need += 32u + (strlen(set->at[i].file) + set->at[i].length) * 6u;
	}
	char *request = malloc(need);
	if (!request) {
		set_error(err, err_size, "out of memory");
		return 0;
	}
	int built = 1;
	if (number > 0) {
		at = (size_t)snprintf(request, need, "{\"request\":\"config_restore\",\"number\":%lld",
		    (long long)number);
	} else {
		at = (size_t)snprintf(request, need, "{\"request\":\"config_restore\",\"files\":[");
		for (size_t i = 0; built && i < set->count; i++) {
			at += (size_t)snprintf(request + at, need - at, "%s{\"file\":", i ? "," : "");
			const size_t span = ncfg_client_quote(set->at[i].file, request + at, need - at);

			at += span;
			built = span > 0 && append_member(request, need, &at, "text", set->at[i].text);
			if (built) {
				request[at++] = '}';
			}
		}
		request[at++] = ']';
	}
	if (built && seconds > 0u) {
		at += (size_t)snprintf(request + at, need - at, ",\"confirm\":%u", seconds);
	}
	(void)snprintf(request + at, need - at, "}");
	if (!built) {
		free(request);
		set_error(err, err_size, "that configuration does not fit in one request");
		return 0;
	}
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	free(request);
	if (!doc) {
		return 0;
	}
	const int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

void ncfg_client_explanation_free(ncfg_explanation_t *explanation)
{
	if (!explanation) {
		return;
	}
	for (size_t i = 0; i < explanation->count; i++) {
		free(explanation->items[i].topic);
		free(explanation->items[i].detail);
		free(explanation->items[i].source);
	}
	free(explanation->items);
	free(explanation->subject);
	explanation->items = NULL;
	explanation->subject = NULL;
	explanation->count = 0;
}

/* One `explain` REQUEST, its answer into OUT, which has been emptied. */
static int explanation_read(ncfg_client_t *client, const char *request, ncfg_explanation_t *out,
    char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	out->subject = member_text(doc, ncfg_json_root(doc), "subject");
	uint32_t facts = ncfg_json_member(doc, ncfg_json_root(doc), "facts");
	uint32_t count = ncfg_json_count(doc, facts);
	if (!count) {
		/* An explanation with no facts is a real answer: netcfgd knows the
		 * name and has nothing to say about it. The caller distinguishes it
		 * from a refusal by this returning 1. */
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, facts, i);
		out->items[i].topic = member_text(doc, entry, "topic");
		out->items[i].detail = member_text(doc, entry, "detail");
		/* Absent rather than empty when a fact has no place -- the field is
		 * `skip_serializing_if` on the wire -- so this is null and the view
		 * decides what an empty cell looks like. */
		out->items[i].source = member_text(doc, entry, "source");
	}
	ncfg_json_free(doc);
	return 1;
}

int ncfg_client_explain(ncfg_client_t *client, const char *interface, ncfg_explanation_t *out,
            char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->subject = NULL;
	out->count = 0;
	if (!interface || !*interface) {
		set_error(err, err_size, "no interface to explain");
		return 0;
	}

	/* `{"subject":{"subject":"interface","name":...}}`, and the repeated key
	 * is the wire's own: `Subject` is serde-tagged on the field name
	 * `subject`, so the member holding it and the tag inside it are spelled
	 * the same. Written from `doc/schema/socket.json` rather than from the
	 * Rust type -- guessing `kind` here cost one round trip that came back
	 * "missing field `subject`", which is the daemon reading a tagged enum
	 * and finding no tag.
	 *
	 * A tagged object rather than a flat string because the protocol has
	 * three subjects and only one of them is a bare name: an address and a
	 * route each need the interface as well, so a string would be a second
	 * grammar nobody wrote down. */
	char request[512];
	int head = snprintf(request, sizeof(request),
	            "{\"request\":\"explain\",\"subject\":{\"subject\":\"interface\",\"name\":");
	if (head < 0 || (size_t)head >= sizeof(request)) {
		set_error(err, err_size, "interface name is too long to ask about");
		return 0;
	}
	size_t at = (size_t)head;
	size_t span = ncfg_client_quote(interface, request + at, sizeof(request) - at);
	if (!span || at + span + 3 > sizeof(request)) {
		set_error(err, err_size, "interface name is too long to ask about");
		return 0;
	}
	at += span;
	request[at++] = '}';
	request[at++] = '}';
	request[at] = '\0';

	return explanation_read(client, request, out, err, err_size);
}

int ncfg_client_explain_slow(ncfg_client_t *client, ncfg_explanation_t *out, int *looking, char *err,
    size_t err_size)
{
	if (!out || !looking) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	*looking = 0;
	if (!explanation_read(client, "{\"request\":\"explain\",\"subject\":{\"subject\":\"slow\"}}", out, err,
	        err_size)) {
		return 0;
	}
	*looking = out->count == 1u && out->items[0].topic && strcmp(out->items[0].topic, "looking") == 0;
	return 1;
}

void ncfg_secrets_free(ncfg_secrets_t *secrets)
{
	if (!secrets) {
		return;
	}
	for (size_t i = 0; i < secrets->count; i++) {
		free(secrets->items[i].name);
		free(secrets->items[i].used_by);
	}
	free(secrets->items);
	secrets->items = NULL;
	secrets->count = 0;
}

int ncfg_client_secrets(ncfg_client_t *client, ncfg_secrets_t *out, char *err, size_t err_size)
{
	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	out->items = NULL;
	out->count = 0;

	ncfg_json_doc_t *doc =
	    ncfg_client_request(client, "{\"request\":\"secret_list\"}", err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}

	uint32_t secrets = ncfg_json_member(doc, ncfg_json_root(doc), "secrets");
	uint32_t count = ncfg_json_count(doc, secrets);
	if (!count) {
		ncfg_json_free(doc);
		return 1;
	}
	out->items = calloc(count, sizeof(*out->items));
	if (!out->items) {
		set_error(err, err_size, "out of memory");
		ncfg_json_free(doc);
		return 0;
	}
	out->count = count;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t entry = ncfg_json_at(doc, secrets, i);
		out->items[i].name = member_text(doc, entry, "name");
		out->items[i].stored = ncfg_json_bool(doc, ncfg_json_member(doc, entry, "stored"), 0);

		/* Joined here rather than in the view: the seam puts the models
		 * below the widgets, and "which blocks use this" is a model. */
		char joined[512];
		joined[0] = '\0';
		uint32_t used = ncfg_json_member(doc, entry, "used_by");
		uint32_t users = ncfg_json_count(doc, used);
		for (uint32_t j = 0; j < users; j++) {
			size_t length = 0;
			const char *text = ncfg_json_string(doc, ncfg_json_at(doc, used, j), &length);
			size_t at = strlen(joined);
			if (!text || at >= sizeof(joined)) {
				continue;
			}
			(void)snprintf(joined + at, sizeof(joined) - at, "%s%.*s", at ? ", " : "",
			    (int)length, text);
		}
		out->items[i].used_by = dup_string(joined);
	}
	ncfg_json_free(doc);
	return 1;
}

int ncfg_client_profile_save(ncfg_client_t *client, const char *name, int replace, char *err,
                             size_t err_size)
{
	if (!name || !name[0]) {
		set_error(err, err_size, "a profile needs a name to be saved as");
		return 0;
	}

	char stack[512];
	char *request = stack;
	size_t need = 96 + strlen(name) * 6;

	if (need > sizeof(stack)) {
		request = malloc(need);
		if (!request) {
			set_error(err, err_size, "that name does not fit in memory");
			return 0;
		}
	} else {
		need = sizeof(stack);
	}

	int head = snprintf(request, need, "{\"request\":\"profile_save\",\"name\":");
	int built = head > 0 && (size_t)head < need;
	size_t at = built ? (size_t)head : 0;
	if (built) {
		built = ncfg_client_quote(name, request + at, need - at) > 0;
	}
	if (built) {
		at += strlen(request + at);
		int tail = snprintf(request + at, need - at, "%s}",
		    replace ? ",\"replace\":true" : "");
		built = tail > 0 && (size_t)tail < need - at;
	}
	if (!built) {
		if (request != stack) {
			free(request);
		}
		set_error(err, err_size, "that name does not fit in one request");
		return 0;
	}

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (request != stack) {
		free(request);
	}
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_profile_set(ncfg_client_t *client, const char *name, char *err, size_t err_size)
{
	/* NULL is "stop using a profile", which is a real state rather than a
	 * missing argument -- so it is sent as the request with no name, not
	 * refused here. */
	char stack[512];
	char *request = stack;
	size_t need = sizeof(stack);

	if (!name) {
		snprintf(stack, sizeof(stack), "{\"request\":\"profile_set\"}");
	} else {
		need = 64 + strlen(name) * 6;
		if (need > sizeof(stack)) {
			request = malloc(need);
			if (!request) {
				set_error(err, err_size, "that name does not fit in memory");
				return 0;
			}
		} else {
			need = sizeof(stack);
		}

		int head = snprintf(request, need, "{\"request\":\"profile_set\",\"name\":");
		int built = head > 0 && (size_t)head < need;
		size_t at = built ? (size_t)head : 0;
		if (built) {
			built = ncfg_client_quote(name, request + at, need - at) > 0;
		}
		if (built) {
			at += strlen(request + at);
		}
		if (!built || at + 2 > need) {
			if (request != stack) {
				free(request);
			}
			set_error(err, err_size, "that name does not fit in one request");
			return 0;
		}
		request[at++] = '}';
		request[at] = '\0';
	}

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (request != stack) {
		free(request);
	}
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_probe_put(ncfg_client_t *client, const char *name, const char *text, int replace,
    char *err, size_t err_size)
{
	return put_named_text(client, "probe_put", name, text, replace, 0, err, err_size);
}

int ncfg_client_secret_put(ncfg_client_t *client, const char *name, const char *value,
               int replace, char *err, size_t err_size)
{
	if (!name || !value) {
		set_error(err, err_size, "a secret needs a name and a value");
		return 0;
	}
	if (!*value) {
		/* Refused here rather than at the daemon, which refuses it too: an
		 * empty secret fails at the moment it is used rather than now, and
		 * the round trip would not say which file was empty. */
		set_error(err, err_size, "an empty secret is one that fails when it is used");
		return 0;
	}

	const size_t name_len = strlen(name);
	const size_t value_len = strlen(value);
	/* 64 covers the fixed text and the `replace` member with room over. */
	const size_t need = 64 + name_len * 6 + value_len * 6;
	char *request = malloc(need);
	if (!request) {
		set_error(err, err_size, "that secret does not fit in memory");
		return 0;
	}

	int head = snprintf(request, need, "{\"request\":\"secret_put\",\"name\":");
	int built = head > 0 && (size_t)head < need;
	size_t at = built ? (size_t)head : 0;
	if (built) {
		built = ncfg_client_quote(name, request + at, need - at) > 0;
	}
	if (built) {
		at += strlen(request + at);
		built = append_member(request, need, &at, "value", value);
	}
	if (built && replace) {
		int span = snprintf(request + at, need - at, ",\"replace\":true");
		built = span >= 0 && (size_t)span < need - at;
		if (built) {
			at += (size_t)span;
		}
	}
	if (!built || at + 2 > need) {
		wipe(request, need);
		free(request);
		set_error(err, err_size, "that secret does not fit in one request");
		return 0;
	}
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	/* Before anything else, including the error path: the value has been
	 * written to the socket and has no further business in this process. */
	wipe(request, need);
	free(request);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wifi_scan(ncfg_client_t *client, const char *interface, ncfg_scan_t *out,
              char *err, size_t err_size)
{
	if (!out || !interface) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	char request[512];
	if (!wifi_request(request, sizeof(request), "wifi_scan", interface)) {
		set_error(err, err_size, "interface name is too long to ask about");
		return 0;
	}
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_scan(doc, out, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wifi_status(ncfg_client_t *client, const char *interface,
                ncfg_wifi_status_t *out, char *err, size_t err_size)
{
	if (!out || !interface) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	char request[512];
	if (!wifi_request(request, sizeof(request), "wifi_status", interface)) {
		set_error(err, err_size, "interface name is too long to ask about");
		return 0;
	}
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_wifi_status(doc, out, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wifi_connect(ncfg_client_t *client, const char *interface, const char *network,
                 char *err, size_t err_size)
{
	if (!interface || !network) {
		set_error(err, err_size, "no network to join");
		return 0;
	}

	char request[768];
	int head = snprintf(request, sizeof(request), "{\"request\":\"wifi_connect\",\"interface\":");
	if (head < 0 || (size_t)head >= sizeof(request)) {
		return 0;
	}
	size_t at = (size_t)head;
	size_t span = ncfg_client_quote(interface, request + at, sizeof(request) - at);
	if (!span) {
		set_error(err, err_size, "interface name is too long to ask about");
		return 0;
	}
	at += span;
	int mid = snprintf(request + at, sizeof(request) - at, ",\"network\":");
	if (mid < 0 || (size_t)mid >= sizeof(request) - at) {
		return 0;
	}
	at += (size_t)mid;
	/* The network's id, quoted for the same reason the interface is: it comes
	 * from a `network` block whose label an operator chose, and 0069 lets that
	 * be any string the config language accepts. */
	span = ncfg_client_quote(network, request + at, sizeof(request) - at);
	if (!span) {
		set_error(err, err_size, "network name is too long to ask about");
		return 0;
	}
	at += span;
	if (at + 2 > sizeof(request)) {
		return 0;
	}
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wifi_password_refused(const char *why)
{
	return why && strstr(why, "WRONG_KEY") != NULL;
}

int ncfg_client_wifi_password(ncfg_client_t *client, const char *id, const char *password, char *err,
    size_t err_size)
{
	char             quoted[256];
	char             request[2048];
	size_t           at;
	int              head;
	int              done = 0;
	ncfg_json_doc_t *doc;

	if (!id || !password || !password[0] || !ncfg_client_quote(id, quoted, sizeof(quoted))) {
		set_error(err, err_size, "a new password needs a network and what it is");
		return 0;
	}
	head = snprintf(request, sizeof(request), "{\"request\":\"wifi_password\",\"id\":%s,\"passphrase\":",
	    quoted);
	at = (size_t)head;
	/* Room for the closing brace, and the copy wiped whatever comes of it. */
	if (!ncfg_client_quote(password, request + at, sizeof(request) - at - 1u)) {
		set_error(err, err_size, "that password does not fit in one request");
	} else {
		at += strlen(request + at);
		request[at++] = '}';
		request[at] = '\0';
		doc = ncfg_client_request(client, request, err, err_size);
		if (doc) {
			done = !took_refusal(doc, err, err_size);
			ncfg_json_free(doc);
		}
	}
	wipe(request, sizeof(request));
	return done;
}

int ncfg_client_wifi_forget(ncfg_client_t *client, const char *id, char *err, size_t err_size)
{
	if (!id || !*id) {
		set_error(err, err_size, "no network to forget");
		return 0;
	}

	/* Not wifi_request(): that one writes an `interface` member, and this
	 * carries an `id`. One member's name apart, and it is the member the
	 * daemon dispatches on -- a shared helper taking the key as a third
	 * string would read as though the two were the same request. */
	char request[512];
	int head = snprintf(request, sizeof(request), "{\"request\":\"wifi_forget\",\"id\":");
	if (head < 0 || (size_t)head >= sizeof(request)) {
		set_error(err, err_size, "network id is too long to ask about");
		return 0;
	}
	size_t at = (size_t)head;
	size_t span = ncfg_client_quote(id, request + at, sizeof(request) - at);
	if (!span || at + span + 2 > sizeof(request)) {
		set_error(err, err_size, "network id is too long to ask about");
		return 0;
	}
	at += span;
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

/*
 * The two `..._delete` calls differ in one word of their request and in
 * nothing else, so they share the building of it. Two copies would be two
 * chances to get the quoting wrong, and only one of them would have a test.
 */
static int delete_by_name(ncfg_client_t *client, const char *verb, const char *name, char *err,
              size_t err_size)
{
	char request[512];
	int head = snprintf(request, sizeof(request), "{\"request\":\"%s\",\"name\":", verb);
	if (head < 0 || (size_t)head >= sizeof(request)) {
		set_error(err, err_size, "name is too long to ask about");
		return 0;
	}
	size_t at = (size_t)head;
	size_t span = ncfg_client_quote(name, request + at, sizeof(request) - at);
	if (!span || at + span + 2 > sizeof(request)) {
		set_error(err, err_size, "name is too long to ask about");
		return 0;
	}
	at += span;
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_config_delete(ncfg_client_t *client, const char *name, char *err,
                  size_t err_size)
{
	if (!name || !*name) {
		set_error(err, err_size, "no drop-in to remove");
		return 0;
	}
	return delete_by_name(client, "config_delete", name, err, err_size);
}

int ncfg_client_profile_delete(ncfg_client_t *client, const char *name, char *err,
                   size_t err_size)
{
	if (!name || !*name) {
		set_error(err, err_size, "no profile to delete");
		return 0;
	}
	return delete_by_name(client, "profile_delete", name, err, err_size);
}

int ncfg_client_secret_delete(ncfg_client_t *client, const char *name, char *err,
                  size_t err_size)
{
	if (!name || !*name) {
		set_error(err, err_size, "no credential to remove");
		return 0;
	}
	return delete_by_name(client, "secret_delete", name, err, err_size);
}

int ncfg_client_secret_get(ncfg_client_t *client, const char *name, char **value, char *err,
               size_t err_size)
{
	if (!value) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	*value = NULL;
	if (!name || !*name) {
		set_error(err, err_size, "no credential to show");
		return 0;
	}

	char request[512];
	int head = snprintf(request, sizeof(request), "{\"request\":\"secret_get\",\"name\":");
	if (head < 0 || (size_t)head >= sizeof(request)) {
		set_error(err, err_size, "name is too long to ask about");
		return 0;
	}
	size_t at = (size_t)head;
	size_t span = ncfg_client_quote(name, request + at, sizeof(request) - at);
	if (!span || at + span + 2 > sizeof(request)) {
		set_error(err, err_size, "name is too long to ask about");
		return 0;
	}
	at += span;
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	if (took_refusal(doc, err, err_size)) {
		ncfg_json_free(doc);
		return 0;
	}
	uint32_t root = ncfg_json_root(doc);
	size_t length = 0;
	const char *text = NULL;
	if (ncfg_json_string_equals(doc, ncfg_json_member(doc, root, "response"), "secret")) {
		text = ncfg_json_string(doc, ncfg_json_member(doc, root, "value"), &length);
	}
	if (!text) {
		ncfg_json_free(doc);
		set_error(err, err_size, "the daemon did not answer with a credential");
		return 0;
	}
	if (memchr(text, '\0', length)) {
		ncfg_json_free(doc);
		set_error(err, err_size, "`%s` holds a NUL byte, which cannot be shown as text",
		          name);
		return 0;
	}
	char *copy = malloc(length + 1);
	if (!copy) {
		ncfg_json_free(doc);
		set_error(err, err_size, "out of memory");
		return 0;
	}
	memcpy(copy, text, length);
	copy[length] = '\0';
	ncfg_json_free(doc);
	*value = copy;
	return 1;
}

void ncfg_client_secret_value_free(char *value)
{
	if (value) {
		ncfg_fuzznet_wipe(value, strlen(value));
		free(value);
	}
}

int ncfg_client_wifi_switch(ncfg_client_t *client, int on, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_client_request(client, on ? "{\"request\":\"wifi_switch\",\"on\":true}"
	                                                      : "{\"request\":\"wifi_switch\",\"on\":false}",
	    err, err_size);
	const int        done = doc && !took_refusal(doc, err, err_size);

	ncfg_json_free(doc);
	return done;
}

int ncfg_client_wifi_disconnect(ncfg_client_t *client, const char *interface, char *err,
                size_t err_size)
{
	if (!interface) {
		set_error(err, err_size, "no interface to leave");
		return 0;
	}

	char request[512];
	if (!wifi_request(request, sizeof(request), "wifi_disconnect", interface)) {
		set_error(err, err_size, "interface name is too long to ask about");
		return 0;
	}
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size);
	ncfg_json_free(doc);
	return done;
}

/*
 * `"name":["a","b"]`, appended, or nothing at all for an empty list.
 *
 * Absent rather than `[]` because the daemon defaults both to empty and an
 * empty array says the same thing at more length -- and because a request that
 * carries consent keys on every apply makes "did the operator agree to
 * something" invisible in a packet capture and in the daemon's log.
 *
 * Returns 0 if it would not fit, which the caller turns into a refusal rather
 * than a truncated request: half a consent list is consent to the wrong things.
 */
static int append_consent(char *out, size_t out_size, size_t *at, const char *name,
              const char *const *values, size_t count)
{
	if (!count) {
		return 1;
	}
	int written = snprintf(out + *at, out_size - *at, ",\"%s\":[", name);
	if (written < 0 || (size_t)written >= out_size - *at) {
		return 0;
	}
	*at += (size_t)written;

	for (size_t i = 0; i < count; i++) {
		if (i) {
			if (*at + 1 >= out_size) {
				return 0;
			}
			out[(*at)++] = ',';
		}
		/* Quoted, never interpolated. An interface name is not guaranteed
		 * to be a bare word, and a name with a quote in it would produce a
		 * request that consents to something else. */
		size_t span = ncfg_client_quote(values[i], out + *at, out_size - *at);
		if (!span) {
			return 0;
		}
		*at += span;
	}
	if (*at + 2 >= out_size) {
		return 0;
	}
	out[(*at)++] = ']';
	out[*at] = '\0';
	return 1;
}

int ncfg_client_apply(ncfg_client_t *client, unsigned confirm_seconds,
              const ncfg_consent_t *consent, ncfg_journal_t *out, char *err,
              size_t err_size)
{
	/* Not NCFG_LINE_MAX: that bounds what may be *read* from a socket, and a
	 * megabyte of it on the stack is a way to fall off the end of one. An
	 * interface name is at most 15 characters, so this holds several hundred
	 * of them -- past any machine's interface count, and still a bound. */
	char request[8192];
	size_t at = 0;

	if (!out) {
		set_error(err, err_size, "no result to fill in");
		return 0;
	}
	memset(out, 0, sizeof(*out));

	/* No window means the field is left out, not sent as zero: `confirm` is
	 * an option on the daemon's side and `"confirm":0` is a window of no
	 * seconds, which arms and expires. Two spellings of "no" where one of
	 * them reverts the change is not a thing to leave to a reader. */
	int written = confirm_seconds
	              ? snprintf(request, sizeof(request),
	                 "{\"request\":\"apply\",\"confirm\":%u", confirm_seconds)
	              : snprintf(request, sizeof(request), "{\"request\":\"apply\"");
	if (written < 0 || (size_t)written >= sizeof(request)) {
		set_error(err, err_size, "cannot build the request");
		return 0;
	}
	at = (size_t)written;

	/* Two lists and never one flag: they consent to different things, and
	 * 0087's neighbour argument applies here too -- an operator who accepted
	 * an outage on one interface has not agreed to leave a key on another. */
	if (consent
	    && (!append_consent(request, sizeof(request), &at, "allow_disruption", consent->disrupt,
	            consent->disrupt_count)
	    || !append_consent(request, sizeof(request), &at, "strand_credentials",
	               consent->strand, consent->strand_count))) {
		set_error(err, err_size, "that is more consent than one request can carry");
		return 0;
	}
	if (at + 2 > sizeof(request)) {
		set_error(err, err_size, "cannot build the request");
		return 0;
	}
	request[at++] = '}';
	request[at] = '\0';

	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);
	if (!doc) {
		return 0;
	}
	int done = !took_refusal(doc, err, err_size) && convert_journal(doc, out, err, err_size);
	ncfg_json_free(doc);
	return done;
}

/*
 * A request whose whole answer is whether it worked.
 *
 * Anything that is neither `ok` nor `error` is a failure rather than a success
 * with an unread body: this is the second implementation of a pinned surface,
 * and quietly accepting a response it does not recognise is how a client comes
 * to report that a confirm landed when it did not.
 */
static int simple_request(ncfg_client_t *client, const char *request, char *err, size_t err_size)
{
	ncfg_json_doc_t *doc = ncfg_client_request(client, request, err, err_size);

	if (!doc) {
		return 0;
	}
	int done = 1;
	if (took_refusal(doc, err, err_size)) {
		done = 0;
	} else if (!ncfg_json_string_equals(doc, ncfg_json_member(doc, ncfg_json_root(doc),
	                              "response"), "ok")) {
		set_error(err, err_size, "netcfgd answered %s with something other than ok",
		      request);
		done = 0;
	}
	ncfg_json_free(doc);
	return done;
}

int ncfg_client_confirm(ncfg_client_t *client, char *err, size_t err_size)
{
	return simple_request(client, "{\"request\":\"confirm\"}", err, err_size);
}

int ncfg_client_revert(ncfg_client_t *client, char *err, size_t err_size)
{
	return simple_request(client, "{\"request\":\"revert\"}", err, err_size);
}

/* ----------------------------------------------------------------- monitor */

struct ncfg_monitor {
	int    fd;
	int    held; /* fuzznet's stream, whose lines are not JSON */
	ncfg_fuzznet_events_t events;
	char  *buffer; /* what has arrived and not yet been given out, partial
	        * lines included */
	size_t length;
	size_t capacity;
};

ncfg_monitor_t *ncfg_monitor_open(const char *socket_path, char *err, size_t err_size)
{
	if (err && err_size) {
		err[0] = '\0';
	}
	if (!socket_path || !*socket_path) {
		socket_path = ncfg_client_default_socket();
	}

	/* **Fuzznet's stream first** (0309, 10.732), and the control socket for a caller
	 * it will not hold: past its four, or with no node. */
	char run_dir[sizeof(((ncfg_client_t *)0)->path)];
	int held = 0;
	int fd = -1;
	if (ncfg_fuzznet_run_dir_of(socket_path, run_dir, sizeof(run_dir))) {
		char why[NCFG_ERROR_MAX];

		fd = ncfg_fuzznet_events_hold(run_dir, why, sizeof(why));
		held = fd >= 0;
	}
	if (fd < 0) {
		fd = connect_socket(socket_path, err, err_size);
		if (fd < 0) {
			char why[NCFG_ERROR_MAX];

			if (ncfg_fuzznet_run_dir_of(socket_path, run_dir, sizeof(run_dir))) {
				fd = ncfg_fuzznet_events_tick(run_dir, why, sizeof(why));
			}
			if (fd < 0) {
				return NULL;
			}
			held = 1;
		}
	}

	/* The request goes out while the descriptor is still blocking, and
	 * nothing is ever written to it again. Twenty-two bytes into a socket
	 * nobody has written to cannot be a partial write worth spinning on,
	 * and doing it in this order means the non-blocking half of this file
	 * has no write path at all to get wrong. */
	static const char request[] = "{\"request\":\"monitor\"}\n";
	if (!held && !write_all(fd, request, sizeof(request) - 1u)) {
		set_error(err, err_size, "cannot subscribe to netcfgd at %s: %s", socket_path,
		      strerror(errno));
		close(fd);
		return NULL;
	}

	int flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
		/* Without this the descriptor is a trap: the header promises
		 * ncfg_monitor_next never blocks, and a UI that called it from
		 * its event loop on a blocking descriptor would freeze the whole
		 * window the first time the daemon went quiet mid-line. */
		set_error(err, err_size, "cannot make the monitor stream non-blocking: %s",
		      strerror(errno));
		close(fd);
		return NULL;
	}

	ncfg_monitor_t *monitor = calloc(1, sizeof(*monitor));
	if (!monitor) {
		set_error(err, err_size, "out of memory");
		close(fd);
		return NULL;
	}
	monitor->fd = fd;
	monitor->held = held;
	if (held) {
		ncfg_fuzznet_events_begin(&monitor->events, run_dir);
	}
	return monitor;
}

void ncfg_monitor_close(ncfg_monitor_t *monitor)
{
	if (!monitor) {
		return;
	}
	if (monitor->fd >= 0) {
		close(monitor->fd);
	}
	if (monitor->held) {
		ncfg_fuzznet_events_end(&monitor->events);
	}
	free(monitor->buffer);
	free(monitor);
}

int ncfg_monitor_fd(const ncfg_monitor_t *monitor)
{
	return monitor ? monitor->fd : -1;
}

/*
 * One line from the stream, or NULL with `*waiting` set when none is complete.
 *
 * This is read_line again, and knowingly. The two differ in the one place that
 * matters: that one loops until a whole line exists and calls the end of the
 * connection a failure to answer, because a request without a response is
 * broken; this one returns "nothing yet" and treats a short read as the
 * ordinary case. Teaching one function both would put a mode flag on the
 * request path, and the failure that follows -- ncfg_client_request returning
 * successfully with no document because the daemon was merely slow -- is worse
 * than thirty duplicated lines.
 */
static char *monitor_line(ncfg_monitor_t *monitor, size_t *length_out, int *waiting, char *err,
              size_t err_size)
{
	*waiting = 0;
	for (;;) {
		char *newline = monitor->length
		            ? memchr(monitor->buffer, '\n', monitor->length)
		            : NULL;
		if (newline) {
			size_t line_length = (size_t)(newline - monitor->buffer);
			char *line = dup_text(monitor->buffer, line_length);
			if (!line) {
				set_error(err, err_size, "out of memory");
				return NULL;
			}
			size_t consumed = line_length + 1u;
			memmove(monitor->buffer, monitor->buffer + consumed,
			    monitor->length - consumed);
			monitor->length -= consumed;
			*length_out = line_length;
			return line;
		}

		if (monitor->length >= NCFG_LINE_MAX) {
			set_error(err, err_size,
			      "netcfgd sent more than %u bytes of event with no end of line",
			      NCFG_LINE_MAX);
			return NULL;
		}
		if (monitor->length == monitor->capacity) {
			size_t next = monitor->capacity ? monitor->capacity * 2u : 8192u;
			char *grown = realloc(monitor->buffer, next);
			if (!grown) {
				set_error(err, err_size, "out of memory");
				return NULL;
			}
			monitor->buffer = grown;
			monitor->capacity = next;
		}
		ssize_t got = read(monitor->fd, monitor->buffer + monitor->length,
		           monitor->capacity - monitor->length);
		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				/* The ordinary answer. Whatever arrived stays in
				 * the buffer, so a line split across two wakeups
				 * is one line and not two halves thrown away. */
				*waiting = 1;
				return NULL;
			}
			set_error(err, err_size, "cannot read the monitor stream: %s",
			      strerror(errno));
			return NULL;
		}
		if (got == 0) {
			set_error(err, err_size, "netcfgd closed the monitor stream");
			return NULL;
		}
		monitor->length += (size_t)got;
	}
}

/*
 * One event, filled in from the line it arrived on.
 *
 * `summary` is the daemon's own sentence wherever the event has one, and is
 * composed here only for the kinds that carry none -- a confirm window's
 * seconds are a number, and a pane cannot draw a number without saying what it
 * counts. Where netcfgd has words, they are used verbatim: two vocabularies for
 * one event is how a bug report ends up describing something nobody can find in
 * the daemon's source.
 */
static int convert_event(const ncfg_json_doc_t *doc, const char *raw, size_t raw_length,
             ncfg_event_t *out)
{
	uint32_t root = ncfg_json_root(doc);
	char composed[160];

	memset(out, 0, sizeof(*out));
	out->kind = member_text(doc, root, "event");
	if (!out->kind) {
		return 0;
	}
	out->interface = member_text(doc, root, "interface");
	out->raw = dup_text(raw, raw_length);

	if (ncfg_json_type(doc, ncfg_json_member(doc, root, "summary")) == NCFG_JSON_STRING) {
		out->summary = member_text(doc, root, "summary");
	} else if (strcmp(out->kind, "reloaded") == 0) {
		uint32_t diagnostics = ncfg_json_member(doc, root, "diagnostics");
		if (ncfg_json_type(doc, diagnostics) == NCFG_JSON_STRING) {
			out->summary = member_text(doc, root, "diagnostics");
		} else {
			out->summary = dup_string(
			    ncfg_json_bool(doc, ncfg_json_member(doc, root, "ok"), 0)
			        ? "the configuration was reloaded"
			        : "the configuration did not compile");
		}
	} else if (strcmp(out->kind, "confirm_armed") == 0) {
		snprintf(composed, sizeof(composed), "a confirm window is open for %lld seconds",
		     (long long)ncfg_json_int(doc, ncfg_json_member(doc, root, "seconds"), 0));
		out->summary = dup_string(composed);
	} else if (strcmp(out->kind, "confirm_resolved") == 0) {
		out->summary = dup_string(
		    ncfg_json_bool(doc, ncfg_json_member(doc, root, "confirmed"), 0)
		        ? "the change was confirmed"
		        : "the change was reverted");
	} else {
		/* A kind this build has never heard of still becomes an event
		 * with its line in `raw`, rather than being dropped. An event
		 * netcfgd grew after this client was compiled should look
		 * unfamiliar in a pane, not invisible. */
		out->summary = dup_text("", 0);
	}

	if (!out->interface || !out->raw || !out->summary) {
		ncfg_event_free(out);
		return 0;
	}
	return 1;
}

int ncfg_monitor_next(ncfg_monitor_t *monitor, ncfg_event_t *out, char *err, size_t err_size)
{
	if (err && err_size) {
		err[0] = '\0';
	}
	if (!monitor || !out) {
		set_error(err, err_size, "no monitor");
		return -1;
	}
	memset(out, 0, sizeof(*out));

	size_t line_length = 0;
	int waiting = 0;
	char *line = NULL;
	if (monitor->held) {
		const char *taken = NULL;

		/* Everything heard so far, before anything else is read. */
		while (!ncfg_fuzznet_events_take(&monitor->events, &taken, &line_length)) {
			char *heard = monitor_line(monitor, &line_length, &waiting, err, err_size);

			if (!heard) {
				return waiting ? 0 : -1;
			}
			ncfg_fuzznet_events_heard(&monitor->events, heard);
			free(heard);
		}
		line = dup_text(taken, line_length);
		if (!line) {
			set_error(err, err_size, "out of memory");
			return -1;
		}
	} else {
		line = monitor_line(monitor, &line_length, &waiting, err, err_size);
		if (!line) {
			return waiting ? 0 : -1;
		}
	}

	char parse_error[NCFG_ERROR_MAX];
	ncfg_json_doc_t *doc = ncfg_json_parse(line, line_length, parse_error,
	                       sizeof(parse_error));
	if (!doc) {
		/* Not skipped. A stream that sends a line this cannot read is one
		 * this cannot follow, and carrying on would mean a pane that
		 * looks live while it has stopped understanding the daemon. */
		set_error(err, err_size, "netcfgd sent an event this cannot read: %s",
		      parse_error);
		free(line);
		return -1;
	}

	int result = 1;
	if (took_refusal(doc, err, err_size)) {
		/* The daemon says yes to `monitor` by saying nothing at all and
		 * streaming, so its no arrives here rather than at open time:
		 * the tier check happens before the subscription and a refusal
		 * is the only line that connection will ever carry. */
		result = -1;
	} else if (!convert_event(doc, line, line_length, out)) {
		set_error(err, err_size, "out of memory");
		result = -1;
	}
	ncfg_json_free(doc);
	free(line);
	return result;
}

size_t ncfg_client_quote(const char *text, char *out, size_t out_size)
{
	if (!text || !out || out_size < 3u) {
		return 0;
	}
	size_t at = 0;
	out[at++] = '"';

	for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
		char escape[7];
		size_t span;

		switch (*p) {
		case '"':  memcpy(escape, "\\\"", 2); span = 2; break;
		case '\\': memcpy(escape, "\\\\", 2); span = 2; break;
		case '\b': memcpy(escape, "\\b", 2);  span = 2; break;
		case '\f': memcpy(escape, "\\f", 2);  span = 2; break;
		case '\n': memcpy(escape, "\\n", 2);  span = 2; break;
		case '\r': memcpy(escape, "\\r", 2);  span = 2; break;
		case '\t': memcpy(escape, "\\t", 2);  span = 2; break;
		default:
			if (*p < 0x20u) {
				/* The remaining control characters, which JSON
				 * has no short escape for. */
				span = (size_t)snprintf(escape, sizeof(escape), "\\u%04x", *p);
			} else {
				escape[0] = (char)*p;
				span = 1;
			}
			break;
		}
		if (at + span + 2u > out_size) {
			return 0;
		}
		memcpy(out + at, escape, span);
		at += span;
	}
	out[at++] = '"';
	out[at] = '\0';
	return at;
}
