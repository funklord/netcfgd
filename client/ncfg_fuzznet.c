/*
 * ncfg_fuzznet.c -- what ncfg_fuzznet.h describes.
 *
 * A page is somebody else's bytes -- another host's, through fuzznet -- so
 * it is read as hostile: digits only where numbers are, no number a `size_t`
 * cannot carry, COUNT exactly the bytes that follow, and a gathering that
 * makes no progress or outgrows its bound stops rather than looping.
 */
#include "ncfg_fuzznet.h"
/* fuzznet's rule for text a terminal may be handed and a name may hold
 * (its sec 2071, 2087), header-only: one rule, not a second copy. */
#include "../fuzznet/wire/drawable.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* A page unescaped: one local reply line (1024), or another host's answer read
 * in binary, as wide as fuzznet lets one be (FZN_DAEMON_CALL_WIDE_MAX, its sec
 * 2082; 10.1137). */
#define PAGE_CAP 65536u

static void say(char *err, size_t err_size, const char *format, ...)
{
	va_list args;

	if (!err || err_size == 0u) {
		return;
	}
	va_start(args, format);
	(void)vsnprintf(err, err_size, format, args);
	va_end(args);
}

int ncfg_fuzznet_escape(const char *text, char *out, size_t out_size)
{
	static const char hex[] = "0123456789abcdef";
	size_t            at = 0;

	if (!out || out_size == 0u) {
		return 0;
	}
	for (; text && *text; text++) {
		const unsigned char c = (unsigned char)*text;

		if (c <= ' ' || c == '%' || c == ',' || c == 0x7f) {
			if (at + 3u >= out_size) {
				return 0;
			}
			out[at++] = '%';
			out[at++] = hex[c >> 4];
			out[at++] = hex[c & 0x0f];
		} else {
			if (at + 1u >= out_size) {
				return 0;
			}
			out[at++] = (char)c;
		}
	}
	out[at] = '\0';
	return 1;
}

static int hex_value(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

long ncfg_fuzznet_unescape(const char *text, size_t length, char *out, size_t out_size)
{
	size_t at = 0;
	size_t wrote = 0;

	if (!text || !out) {
		return -1;
	}
	while (at < length) {
		char c = text[at];

		if (c == '%') {
			int high;
			int low;

			if (length - at < 3u || (high = hex_value(text[at + 1u])) < 0 ||
			    (low = hex_value(text[at + 2u])) < 0) {
				return -1;
			}
			c = (char)((high << 4) | low);
			at += 3u;
		} else {
			at++;
		}
		if (wrote >= out_size) {
			return -1;
		}
		out[wrote++] = c;
	}
	return (long)wrote;
}

/*
 * One line of the socket into `out`, from `buffer` (which holds `*have`
 * bytes read already). 1 with the line, its newline taken off; otherwise 0,
 * with `*cause` saying which way it failed (and `errno` intact for a wait
 * that failed).
 *
 * **The four were one sentence** -- "gave no answer that fits" -- so a save
 * that failed under load (project.md 10.937) could only be guessed at: a
 * deadline missed, a daemon that hung up, and a line too long are different
 * faults with different fixes (10.946).
 */
enum read_cause { READ_OK, READ_TIMEOUT, READ_CLOSED, READ_TOO_LONG, READ_WAIT_FAILED };

static int read_line(int fd, int wait_ms, char *buffer, size_t buffer_size, size_t *have,
    char *out, size_t out_size, enum read_cause *cause)
{
	struct pollfd wait;
	char         *end;

	*cause = READ_OK;
	while (!(end = memchr(buffer, '\n', *have))) {
		ssize_t n;
		int     ready;

		if (*have + 1u >= buffer_size) {
			*cause = READ_TOO_LONG;
			return 0;
		}
		wait.fd = fd;
		wait.events = POLLIN;
		ready = poll(&wait, 1, wait_ms);
		if (ready <= 0) {
			*cause = ready == 0 ? READ_TIMEOUT : READ_WAIT_FAILED;
			return 0;
		}
		n = recv(fd, buffer + *have, buffer_size - 1u - *have, 0);
		if (n <= 0) {
			if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
				continue;
			}
			*cause = READ_CLOSED;
			return 0;
		}
		*have += (size_t)n;
	}
	{
		const size_t length = (size_t)(end - buffer);

		if (length >= out_size) {
			*cause = READ_TOO_LONG;
			return 0;
		}
		memcpy(out, buffer, length);
		out[length] = '\0';
		if (length && out[length - 1u] == '\r') {
			out[length - 1u] = '\0';
		}
		*have -= length + 1u;
		memmove(buffer, end + 1, *have);
	}
	return 1;
}

/* Every byte of `bytes` within the wait: 1, or 0 with a sentence. */
static int send_within(int fd, const char *path, const char *bytes, size_t length, int wait_ms,
    char *why, size_t why_size)
{
	struct pollfd wait;
	size_t        sent = 0;

	while (sent < length) {
		ssize_t n;

		wait.fd = fd;
		wait.events = POLLOUT;
		if (poll(&wait, 1, wait_ms) <= 0) {
			say(why, why_size, "fuzznet at %s did not take the request", path);
			return 0;
		}
		n = send(fd, bytes + sent, length - sent, MSG_NOSIGNAL);
		if (n < 0 && errno != EAGAIN && errno != EINTR) {
			say(why, why_size, "fuzznet at %s: %s", path, strerror(errno));
			return 0;
		}
		if (n > 0) {
			sent += (size_t)n;
		}
	}
	return 1;
}

static int wait_told_after;
static void (*wait_told)(void);

void ncfg_fuzznet_on_wait(int after_ms, void (*told)(void))
{
	wait_told_after = after_ms;
	wait_told = told;
}

/* What is left of `wait_ms` for the answer, having told whoever asked to be where it was
 * not there in time. */
static int wait_saying_so(int fd, int wait_ms)
{
	struct pollfd wait;

	if (!wait_told || wait_ms <= wait_told_after) {
		return wait_ms;
	}
	wait.fd = fd;
	wait.events = POLLIN;
	if (poll(&wait, 1, wait_told_after) != 0) {
		return wait_ms; /* there, or an error the reader is to meet and say */
	}
	wait_told();
	return wait_ms - wait_told_after;
}

/* `ncfg_fuzznet_ask`, and `*sent` set once any of the line may have gone. */
static int ask_noting_sent(const char *path, const char *line, char *reply, size_t reply_size,
    int wait_ms, int *silent, int *sent, char *why, size_t why_size)
{
	struct sockaddr_un address;
	char               buffer[4096];
	size_t             length;
	size_t             have = 0;
	enum read_cause    cause;
	int                fd;

	*silent = 1;
	why[0] = '\0';
	if (reply_size) {
		reply[0] = '\0';
	}
	if (!path || !path[0] || strlen(path) >= sizeof(address.sun_path) || !line ||
	    reply_size == 0u) {
		say(why, why_size, "no fuzznet socket path fits");
		return 0;
	}
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		say(why, why_size, "no socket: %s", strerror(errno));
		return 0;
	}
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	memcpy(address.sun_path, path, strlen(path) + 1u);
	if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) != 0 &&
	    errno != EINPROGRESS) {
		say(why, why_size, "fuzznet is not at %s: %s", path, strerror(errno));
		(void)close(fd);
		return 0;
	}
	length = strlen(line);
	if (length + (length && line[length - 1u] == '\n' ? 0u : 1u) > NCFG_FUZZNET_REQUEST_MAX) {
		say(why, why_size, "a line to fuzznet is at most %u bytes, and this is %zu",
		    NCFG_FUZZNET_REQUEST_MAX, length);
		(void)close(fd);
		*silent = 0;
		return 0;
	}
	if (sent) {
		*sent = 1;
	}
	if (!send_within(fd, path, line, length, wait_ms, why, why_size) ||
	    ((length == 0u || line[length - 1u] != '\n') &&
	        !send_within(fd, path, "\n", 1u, wait_ms, why, why_size))) {
		(void)close(fd);
		return 0;
	}
	if (!read_line(fd, wait_saying_so(fd, wait_ms), buffer, sizeof(buffer), &have, reply,
	        reply_size, &cause)) {
		if (cause == READ_TIMEOUT) {
			say(why, why_size, "fuzznet at %s gave no answer within %d ms", path, wait_ms);
		} else if (cause == READ_WAIT_FAILED) {
			say(why, why_size, "waiting for fuzznet at %s failed: %s", path,
			    strerror(errno));
		} else if (cause == READ_CLOSED) {
			say(why, why_size, "fuzznet at %s closed the connection without answering",
			    path);
		} else {
			say(why, why_size, "fuzznet at %s answered with a line longer than %zu bytes",
			    path, (reply_size < sizeof(buffer) ? reply_size : sizeof(buffer)) - 1u);
		}
		reply[0] = '\0';
		(void)close(fd);
		return 0;
	}
	(void)close(fd);
	*silent = 0;
	return 1;
}

/*
 * `ask_noting_sent`, through a daemon busy with a peer: fuzznet refuses a call to
 * another host while one of its steps waits, up to 3 s, and says to ask again. That
 * is the usual state of a daemon just started, which a client that started it would
 * otherwise hand on as a failure (0314). Nothing has run, so asking again is safe.
 */
static int ask_again(const char *path, const char *line, char *reply, size_t reply_size,
    int wait_ms, int *silent, int *sent, char *why, size_t why_size)
{
	static const char     busy[] = "error the node is waiting on a peer";
	const struct timespec look = { 0, 50000000L };
	int                   looks;

	for (looks = 0;; looks++) {
		int asked = ask_noting_sent(path, line, reply, reply_size, wait_ms, silent, sent, why,
		    why_size);

		if (!asked || looks >= 80 || strncmp(reply, busy, sizeof(busy) - 1u) != 0) {
			return asked;
		}
		(void)nanosleep(&look, NULL);
	}
}

int ncfg_fuzznet_ask(const char *path, const char *line, char *reply, size_t reply_size,
    int wait_ms, int *silent, char *why, size_t why_size)
{
	return ask_again(path, line, reply, reply_size, wait_ms, silent, NULL, why, why_size);
}

/*
 * The face's socket, as the store's `face` file names it, into `out`: one
 * line, an absolute path, which is how fuzznetd writes it and reads it
 * (`face_socket` in its `node/daemon.c`). 0 where there is no face.
 */
int ncfg_fuzznet_face(const char *store, char *out, size_t out_size)
{
	char   path[1100];
	FILE  *file;
	size_t length;

	if (!store || !store[0] || !out || out_size < 2u) {
		return 0;
	}
	(void)snprintf(path, sizeof(path), "%s/face", store);
	file = fopen(path, "r");
	if (!file) {
		return 0;
	}
	length = fread(out, 1u, out_size - 1u, file);
	(void)fclose(file);
	while (length && (out[length - 1u] == '\n' || out[length - 1u] == '\r')) {
		length--;
	}
	out[length] = '\0';
	return length > 0u && out[0] == '/';
}

uint64_t ncfg_status_page_digest(const char *bytes, size_t length)
{
	uint64_t hash = 0xcbf29ce484222325ull;
	size_t   at;

	for (at = 0; at < length; at++) {
		hash ^= (unsigned char)bytes[at];
		hash *= 0x100000001b3ull;
	}
	return hash;
}

/* Decimal digits at `*at` into `*out`, then the byte `end`: 1, or 0. */
static int number(const char *page, size_t length, size_t *at, char end, size_t *out)
{
	size_t value = 0;
	size_t start = *at;

	while (*at < length && page[*at] >= '0' && page[*at] <= '9') {
		size_t digit = (size_t)(page[*at] - '0');

		if (value > (NCFG_STATUS_PAGE_TOTAL_MAX - digit) / 10u) {
			return 0; /* past any status this side would gather */
		}
		value = value * 10u + digit;
		(*at)++;
	}
	if (*at == start || *at - start > 1u + 9u || *at >= length || page[*at] != end) {
		return 0;
	}
	(*at)++;
	*out = value;
	return 1;
}

int ncfg_status_page_read(const char *page, size_t length, ncfg_status_page_t *out)
{
	size_t   at = 3;
	size_t   digits;
	uint64_t digest = 0;

	if (!page || !out || length < 3u || memcmp(page, "ok ", 3u) != 0) {
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!number(page, length, &at, ' ', &out->total) ||
	    !number(page, length, &at, ' ', &out->from) ||
	    !number(page, length, &at, ' ', &out->count)) {
		return 0;
	}
	for (digits = 0; digits < 16u; digits++, at++) {
		char c = at < length ? page[at] : '\0';
		int  value = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;

		if (value < 0) {
			return 0;
		}
		digest = (digest << 4) | (uint64_t)value;
	}
	if (at >= length || page[at] != '\n') {
		return 0;
	}
	at++;
	if (out->from > out->total || out->count > out->total - out->from ||
	    length - at != out->count) {
		return 0;
	}
	out->digest = digest;
	out->bytes = page + at;
	return 1;
}

int ncfg_status_pages_join(ncfg_status_page_ask_fn ask, void *context, char **out,
    size_t *length, char *err, size_t err_size)
{
	char *page;
	int   attempt;

	if (!ask || !out || !length) {
		say(err, err_size, "nothing to ask the status of");
		return 0;
	}
	*out = NULL;
	*length = 0;
	page = malloc(PAGE_CAP);
	if (!page) {
		say(err, err_size, "no memory for a page of the status");
		return 0;
	}
	for (attempt = 0; attempt < 4; attempt++) {
		ncfg_status_page_t first = { 0, 0, 0, 0, NULL };
		ncfg_status_page_t one;
		char              *whole = NULL;
		size_t             from = 0;
		size_t             got = 0;
		int                moved = 0;

		do {
			if (!ask(context, from, page, PAGE_CAP, &got, err, err_size)) {
				free(whole);
				free(page);
				return 0;
			}
			if (!ncfg_status_page_read(page, got, &one)) {
				say(err, err_size, "the answer is not a page of the status: %.80s",
				    got ? page : "(empty)");
				free(whole);
				free(page);
				return 0;
			}
			if (from == 0) {
				first = one;
				whole = malloc(first.total + 1u);
				if (!whole) {
					say(err, err_size, "the status did not fit in memory");
					free(page);
					return 0;
				}
			}
			if (one.digest != first.digest || one.total != first.total) {
				moved = 1; /* another status: these pages are not one */
				break;
			}
			if (one.from != from || (one.count == 0u && from < one.total)) {
				say(err, err_size,
				    "the status came back from %zu when %zu was asked, or without progress",
				    one.from, from);
				free(whole);
				free(page);
				return 0;
			}
			memcpy(whole + from, one.bytes, one.count);
			from += one.count;
		} while (from < first.total);
		if (moved) {
			free(whole);
			continue;
		}
		whole[first.total] = '\0';
		if (ncfg_status_page_digest(whole, first.total) != first.digest) {
			say(err, err_size, "the pages joined are not the status their digest names");
			free(whole);
			free(page);
			return 0;
		}
		free(page);
		*out = whole;
		*length = first.total;
		return 1;
	}
	free(page);
	say(err, err_size, "the status moved faster than it could be read whole");
	return 0;
}

/* The value of `name=` in `<run_dir>/node`, one `name=value` a line. */
static int node_value(const char *run_dir, const char *name, char *out, size_t out_size)
{
	char        path[1100];
	char        text[2400];
	const char *at = text;
	size_t      name_length = strlen(name);
	size_t      got;
	FILE       *file;

	(void)snprintf(path, sizeof(path), "%s/node", run_dir);
	file = fopen(path, "r");
	if (!file) {
		return 0;
	}
	got = fread(text, 1u, sizeof(text) - 1u, file);
	(void)fclose(file);
	text[got] = '\0';
	while (*at) {
		const char *end = strchr(at, '\n');
		size_t      length = end ? (size_t)(end - at) : strlen(at);

		if (length > name_length && strncmp(at, name, name_length) == 0 &&
		    at[name_length] == '=') {
			length -= name_length + 1u;
			if (length == 0u || length >= out_size) {
				return 0;
			}
			memcpy(out, at + name_length + 1u, length);
			out[length] = '\0';
			return 1;
		}
		at += length + (end ? 1u : 0u);
	}
	return 0;
}

/* The face a fuzznet daemon names beside its own socket, `<socket>.face`, 0644
 * (fuzznet a1793cc2): its own path where it is the face, the face's where it
 * follows, kept current within a second. Read as `ncfg_fuzznet_face` reads
 * the store's, one absolute path. */
static int face_beside(const char *socket, char *out, size_t out_size)
{
	char   path[1100];
	FILE  *file;
	size_t length;

	if (out_size < 2u || (size_t)snprintf(path, sizeof(path), "%s.face", socket) >=
	    sizeof(path)) {
		return 0;
	}
	file = fopen(path, "r");
	if (!file) {
		return 0;
	}
	length = fread(out, 1u, out_size - 1u, file);
	(void)fclose(file);
	while (length && (out[length - 1u] == '\n' || out[length - 1u] == '\r')) {
		length--;
	}
	out[length] = '\0';
	return length > 0u && out[0] == '/';
}

int ncfg_fuzznet_daemon_socket(const char *run_dir, char *out, size_t out_size)
{
	char store[1024];
	char own[1100];
	int  wrote;

	if (!run_dir || !out || out_size == 0u) {
		return 0;
	}
	/*
	 * **First what this machine's daemon says beside its socket** (project.md
	 * 10.919): readable by anyone who may reach the socket, where the store's
	 * own `face` below is under /root. A non-root `ncfg` beside a raidcfgd
	 * that is the face used to fall back to netcfgd's follower socket, which
	 * fuzznet serves to its own user alone.
	 */
	if ((size_t)snprintf(own, sizeof(own), "%s/fuzznet.sock", run_dir) < sizeof(own) &&
	    face_beside(own, out, out_size)) {
		return 1;
	}
	if (node_value(run_dir, "store", store, sizeof(store)) &&
	    ncfg_fuzznet_face(store, out, out_size)) {
		return 1;
	}
	wrote = snprintf(out, out_size, "%s/fuzznet.sock", run_dir);
	return wrote > 0 && (size_t)wrote < out_size;
}

/* Where a page is asked: a socket, and the host for a call across the estate
 * (NULL for the daemon on this machine). */
/* Root's node, where `--at` goes for a user who is no host (10.1023); "" while
 * it goes through this user's own. */
static char at_root[1100];

typedef struct {
	const char *path;
	const char *host;
	const char *request; /* for `ask`; NULL asks `status` */
	const char *eventlog; /* for `eventlog`, its SINCE or `-`; wins over the others */
	char        staged[18]; /* `@DIGEST` once it went in pieces, else "" */
	int         wait_ms;    /* for `ask` on this machine; else fuzznet's round */
	int         ran_maybe;  /* the request may have reached the daemon */
	int         by_ask;     /* through root, `ask` even for what may be a read */
	int         via_root;   /* `path` is root's node, decided by whoever chose it */
} asked_t;

#define MAY_NOT "this user may not look at this machine's network"

int ncfg_fuzznet_says_may_not(const char *why)
{
	return why && strncmp(why, MAY_NOT, sizeof(MAY_NOT) - 1u) == 0;
}

/* What a reply other than `ok` means to the person asking. fuzznet's own word
 * for a caller the policy gives nothing is `denied`, which names neither who
 * refused nor what to do; HOST is NULL on this machine. */
static void say_refusal(const char *reply, const char *host, char *err, size_t err_size)
{
	if (strncmp(reply, "denied", 6) == 0 && host) {
		say(err, err_size, "that host lets no other look at its network: `sudo ncfg pair open` "
		    "on it lets the devices of its estate in");
	} else if (strncmp(reply, "denied", 6) == 0) {
		/* The netcfgd group holds `view` and `laptop` unless the
		 * configuration says otherwise (10.994), so joining it is the step;
		 * `control show` says who a machine that changed that is open to. */
		say(err, err_size, MAY_NOT ". To let them: `sudo usermod -aG netcfgd NAME`, "
		    "and log in again; `ncfg control show` says who this machine is open to");
	} else {
		say(err, err_size, "%.160s", strncmp(reply, "error ", 6) == 0 ? reply + 6 : reply);
	}
}

/* One page over fuzznet: `rrpc status [at HOST] FROM` on the socket in
 * `context`, the answer unescaped. A call across the estate waits for
 * fuzznet's round, three seconds (its sec 853), so it is given more. */
static int fuzznet_page(void *context, size_t from, char *page, size_t cap, size_t *length,
    char *err, size_t err_size)
{
	const asked_t *asked = context;
	char           line[NCFG_FUZZNET_REQUEST_MAX];
	char           reply[2048];
	int            silent = 0;
	long           n;

	/*
	 * **Another host's page in binary first** (10.1137): `rrpc ... at HOST` in
	 * text is a call whose answer is escaped onto one line, about 1 KB of a
	 * status, so a 7 KB one took eight calls, each waiting on the one before --
	 * 0.5 s apiece on a phone's dozing Wi-Fi (10.1122). In binary the host
	 * answers as wide as both let, the whole status in one. A program without
	 * fuzznet's client, or a node or host that cannot, is asked in text below.
	 */
	if (asked->host && !asked->eventlog && !asked->wait_ms && ncfg_fuzznet_call_at) {
		const char *request = asked->staged[0] ? asked->staged : asked->request;
		const char *procedure = !asked->request ? "status"
		    : asked->via_root && !asked->staged[0] && !asked->by_ask &&
		            !ncfg_fuzznet_request_writes(request)
		        ? "askview" : "ask";
		char        why[256] = "";
		int         wrote = request ? snprintf(line, sizeof(line), "%zu %s", from, request)
		                            : snprintf(line, sizeof(line), "%zu", from);
		int         said;

		if (wrote <= 0 || (size_t)wrote >= sizeof(line)) {
			say(err, err_size, "the request is too long for one call: %zu bytes",
			    strlen(request ? request : ""));
			return 0;
		}
		said = ncfg_fuzznet_call_at(asked->path, asked->host, procedure, line, (size_t)wrote,
		    page, cap, length, why, sizeof(why));
		if (said > 0) {
			return 1;
		}
		if (said == 0) {
			say_refusal(why, asked->host, err, err_size);
			return 0;
		}
	}
	if (asked->eventlog) {
		(void)snprintf(line, sizeof(line), "rrpc eventlog %s", asked->eventlog);
		if (asked->eventlog[0] != '-') {
			size_t used = strlen(line);

			(void)snprintf(line + used, sizeof(line) - used, " %zu", from);
		}
	} else if (asked->request) {
		const char *request = asked->staged[0] ? asked->staged : asked->request;
		/* Through root's node a read goes by `askview`, the procedure it
		 * grants a reader at other hosts; a change by `ask`, an admin's. */
		const char *procedure = asked->host && asked->via_root && !asked->staged[0] &&
		        !asked->by_ask && !ncfg_fuzznet_request_writes(request)
		    ? "askview" : "ask";
		int wrote = asked->host
		    ? snprintf(line, sizeof(line), "rrpc %s at %s %zu %s", procedure, asked->host, from,
		          request)
		    : snprintf(line, sizeof(line), "rrpc ask %zu %s", from, request);

		if (wrote <= 0 || (size_t)wrote >= sizeof(line)) {
			say(err, err_size, "the request is too long for one fuzznet line: %zu bytes",
			    strlen(asked->request));
			return 0;
		}
	} else if (asked->host) {
		(void)snprintf(line, sizeof(line), "rrpc status at %s %zu", asked->host, from);
	} else {
		(void)snprintf(line, sizeof(line), "rrpc status %zu", from);
	}
	if (asked->wait_ms) {
		int sent = 0;

		if (!ask_again(asked->path, line, reply, sizeof(reply), asked->wait_ms, &silent,
		        &sent, err, err_size)) {
			((asked_t *)context)->ran_maybe |= sent;
			return 0;
		}
		/* fuzznet's own `ok` or its refusal of the call: the first means the
		 * daemon has it, the second that nothing behind fuzznet saw it. */
		((asked_t *)context)->ran_maybe |= strncmp(reply, "ok ", 3) == 0;
	} else if (!ncfg_fuzznet_ask(asked->path, line, reply, sizeof(reply),
	               asked->host ? 8000 : 2000, &silent, err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok ", 3) != 0) {
		say_refusal(reply, asked->host, err, err_size);
		return 0;
	}
	n = ncfg_fuzznet_unescape(reply + 3, strlen(reply + 3), page, cap);
	if (n < 0) {
		say(err, err_size, "fuzznet's answer is not escaped as fuzznet escapes");
		return 0;
	}
	*length = (size_t)n;
	return 1;
}

/*
 * The pages of `asked`, asking again while the daemon says it is still at it: a
 * procedure answers at once, so a slow request runs beside fuzznet's loop and is
 * collected. Bounded by the longest wait such a request has, with room over.
 */
static int pages_of_work(asked_t *asked, char **out, size_t *length, char *err, size_t err_size)
{
	const struct timespec look = { 0, 100000000L };
	int                   looks;

	for (looks = 0;; looks++) {
		int joined = ncfg_status_pages_join(fuzznet_page, asked, out, length, err, err_size);

		if (!joined || !strstr(*out, "working on that; ask again")) {
			return joined;
		}
		if (looks >= 150) {
			return joined; /* said to the caller as it stands */
		}
		free(*out);
		*out = NULL;
		(void)nanosleep(&look, NULL);
	}
}

int ncfg_fuzznet_status(const char *run_dir, char **out, size_t *length, char *err,
    size_t err_size)
{
	char path[1100];

	asked_t asked;

	if (!ncfg_fuzznet_daemon_socket(run_dir, path, sizeof(path))) {
		say(err, err_size, "no fuzznet socket path fits");
		return 0;
	}
	memset(&asked, 0, sizeof(asked));
	asked.path = path;
	return ncfg_status_pages_join(fuzznet_page, &asked, out, length, err, err_size);
}

static int user_host_answers(const char *socket_path);

int ncfg_fuzznet_at_through_root(const char *run_dir, int answering)
{
	/* A command wants a node that answers now: with none, it says what it
	 * said before there was a way through root, which is to join. A window
	 * that lives long takes the path, for a node that comes up later. */
	if (!ncfg_fuzznet_daemon_socket(run_dir, at_root, sizeof(at_root)) ||
	    (answering && !user_host_answers(at_root))) {
		at_root[0] = '\0';
		return 0;
	}
	return 1;
}

int ncfg_fuzznet_at_is_root(void)
{
	return at_root[0] != '\0';
}

int ncfg_fuzznet_at_socket(char *out, size_t out_size)
{
	if (!out || out_size == 0u) {
		return 0;
	}
	if (at_root[0]) {
		const int wrote = snprintf(out, out_size, "%s", at_root);

		return wrote > 0 && (size_t)wrote < out_size;
	}
	return ncfg_fuzznet_user_socket(out, out_size);
}

#define BY_OWN_MAX 512u
static char   by_own[BY_OWN_MAX][NCFG_FUZZNET_KEY_TEXT];
static size_t by_own_count;

static int is_by_own(const char *host)
{
	size_t at;

	for (at = 0; host && at < by_own_count; at++) {
		if (strcmp(by_own[at], host) == 0) {
			return 1;
		}
	}
	return 0;
}

void ncfg_fuzznet_at_by_own(const char *host)
{
	if (host && strlen(host) == NCFG_FUZZNET_KEY_TEXT - 1u && by_own_count < BY_OWN_MAX &&
	    !is_by_own(host)) {
		(void)snprintf(by_own[by_own_count++], sizeof(by_own[0]), "%s", host);
	}
}

int ncfg_fuzznet_at_socket_for(const char *host, char *out, size_t out_size)
{
	return is_by_own(host) ? ncfg_fuzznet_user_socket(out, out_size)
	                       : ncfg_fuzznet_at_socket(out, out_size);
}

int ncfg_fuzznet_user_socket(char *out, size_t out_size)
{
	const char *run = getenv("XDG_RUNTIME_DIR");
	int         wrote;

	if (!out || out_size == 0u) {
		return 0;
	}
	if (run && run[0] == '/') {
		wrote = snprintf(out, out_size, "%s/fuzznet/fuzznetd.sock", run);
	} else {
		wrote = snprintf(out, out_size, "/tmp/fuzznet-%lu/fuzznetd.sock",
		    (unsigned long)getuid());
	}
	return wrote > 0 && (size_t)wrote < out_size;
}

/* Connected and let go, with nothing asked: a socket left behind by a node that
 * died refuses, and this is asked before every use. */
static int user_host_answers(const char *socket_path)
{
	struct sockaddr_un address;
	int                fd;
	int                up;

	if (strlen(socket_path) >= sizeof(address.sun_path)) {
		return 0;
	}
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		return 0;
	}
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	memcpy(address.sun_path, socket_path, strlen(socket_path) + 1u);
	up = connect(fd, (const struct sockaddr *)&address, sizeof(address)) == 0;
	(void)close(fd);
	return up;
}

int ncfg_fuzznet_user_lock(char *out, size_t out_size)
{
	char *slash;

	if (!out || !ncfg_fuzznet_user_socket(out, out_size)) {
		return 0;
	}
	slash = strrchr(out, '/');
	if (!slash || (size_t)(slash - out) + sizeof("/ncfg-clients.lock") > out_size) {
		return 0;
	}
	memcpy(slash, "/ncfg-clients.lock", sizeof("/ncfg-clients.lock"));
	return 1;
}

/* Where a person's store is, as fuzznet's default puts it: only joining makes one,
 * so this is whether they are a host (0314). A look, and nothing read. */
int ncfg_fuzznet_user_joined(void)
{
	const char *data = getenv("XDG_DATA_HOME");
	const char *home = getenv("HOME");
	char        path[1100];
	struct stat seen;
	int         wrote;

	if (data && data[0] == '/') {
		wrote = snprintf(path, sizeof(path), "%s/fuzznet", data);
	} else if (home && home[0] == '/') {
		wrote = snprintf(path, sizeof(path), "%s/.local/share/fuzznet", home);
	} else {
		return 0;
	}
	return wrote > 0 && (size_t)wrote < sizeof(path) && stat(path, &seen) == 0 &&
	       S_ISDIR(seen.st_mode);
}

#ifndef __ANDROID__
/*
 * This process's hold on the host daemon, for as long as it runs (0314): a shared
 * lock, which the kernel lets go of however the process ends. Taken before the
 * daemon is looked for or started. One going away holds the lock exclusively until
 * it has gone, so a look that waits here finds nothing and starts another rather
 * than leaning on one that is stopping.
 */
static int user_host_hold(char *why, size_t why_size)
{
	static _Atomic int    held = -1;
	const struct timespec look = { 0, 10000000L };
	char                  path[1100];
	char                 *slash;
	int                   fd;
	int                   looks;
	int                   none = -1;

	if (held >= 0) {
		return 1;
	}
	if (!ncfg_fuzznet_user_lock(path, sizeof(path))) {
		say(why, why_size, "this user's host lock path does not fit");
		return 0;
	}
	/* The daemon makes these too, private, but this comes first. */
	slash = strrchr(path, '/');
	*slash = '\0';
	(void)mkdir(path, 0700);
	*slash = '/';
	fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (fd < 0) {
		say(why, why_size, "could not open %s: %s", path, strerror(errno));
		return 0;
	}
	for (looks = 0; flock(fd, LOCK_SH | LOCK_NB) != 0; looks++) {
		if (looks >= 500) {
			say(why, why_size, "this user's host is taking too long to stop");
			(void)close(fd);
			return 0;
		}
		(void)nanosleep(&look, NULL);
	}
	if (!atomic_compare_exchange_strong(&held, &none, fd)) {
		(void)close(fd); /* another thread of this process holds it */
	}
	return 1;
}

/*
 * Twice forked, so a window that never reaps does not keep a zombie, and in a
 * session of its own, so the node outlives the terminal. Only what is safe
 * after a fork in a process with threads, which a window is: the path is read
 * before it. `ncfg` is the program itself where this is `ncfg`, and the one on
 * the PATH where this is a window.
 */
/* 1 where `ncfg` is on the PATH: without one there is nothing to wait for, and
 * a window asks this from its own thread. */
static int user_host_program(void)
{
	const char *path = getenv("PATH");
	char        candidate[4096];

	while (path && *path) {
		const char  *end = strchr(path, ':');
		const size_t length = end ? (size_t)(end - path) : strlen(path);
		const int    wrote = snprintf(candidate, sizeof(candidate), "%.*s/ncfg", (int)length, path);

		if (wrote > 0 && (size_t)wrote < sizeof(candidate) && access(candidate, X_OK) == 0) {
			return 1;
		}
		path = end ? end + 1 : NULL;
	}
	return 0;
}

static int user_host_spawn(void)
{
	char *const argv[] = { (char *)"ncfg", (char *)"host", (char *)"--while-held", NULL };
	char        self[4096];
	ssize_t     length = readlink("/proc/self/exe", self, sizeof(self) - 1u);
	int         own = 0;
	pid_t       child;

	if (length > 8) {
		self[length] = '\0';
		own = strcmp(self + length - 8, "/netcfgd") == 0;
	}
	if (!own && !user_host_program()) {
		return 0;
	}
	child = fork();
	if (child == 0) {
		int fd;

		(void)setsid();
		if (fork() != 0) {
			_exit(0);
		}
		fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, 0);
			(void)dup2(fd, 1);
			(void)dup2(fd, 2);
		}
		for (fd = 3; fd < 1024; fd++) {
			(void)close(fd);
		}
		if (own) {
			(void)execv(self, argv);
		}
		(void)execvp("ncfg", argv);
		_exit(127);
	}
	if (child > 0) {
		(void)waitpid(child, NULL, 0);
	}
	return child > 0;
}
#endif

int ncfg_fuzznet_user_host(int start, char *why, size_t why_size)
{
	char socket[1100];

	if (!ncfg_fuzznet_user_socket(socket, sizeof(socket))) {
		say(why, why_size, "this user's host socket path does not fit");
		return 0;
	}
#ifndef __ANDROID__
	if (start != NCFG_FUZZNET_HOST_LOOK) {
		const struct timespec look = { 0, 10000000L };
		int                   looks;

		if (start == NCFG_FUZZNET_HOST_USE && !ncfg_fuzznet_user_joined() &&
		    !user_host_answers(socket)) {
			say(why, why_size, "this user is no host yet: `ncfg join` with a host's code");
			return 0;
		}
		if (!user_host_hold(why, why_size)) {
			return 0;
		}
		if (user_host_answers(socket)) {
			return 1;
		}
		if (!user_host_spawn()) {
			say(why, why_size, "this user's host did not start: `ncfg` is not installed");
			return 0;
		}
		for (looks = 0; looks < 500; looks++) {
			if (user_host_answers(socket)) {
				return 1;
			}
			(void)nanosleep(&look, NULL);
		}
		say(why, why_size, "this user's host did not start");
		return 0;
	}
#else
	(void)start;
#endif
	if (user_host_answers(socket)) {
		return 1;
	}
	say(why, why_size, "this user's host is not running");
	return 0;
}

int ncfg_fuzznet_status_at(const char *socket, const char *host, char **out, size_t *length,
    char *err, size_t err_size)
{
	asked_t asked;
	size_t  at;

	/* The key as fuzznet writes it, 64 hex digits: anything else would put
	 * a word of the caller's into the line fuzznet reads. */
	for (at = 0; host && host[at]; at++) {
		char c = host[at];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
			break;
		}
	}
	if (!socket || !host || at != 64u || host[at] != '\0') {
		say(err, err_size, "a host is its key, 64 lower-case hex digits");
		return 0;
	}
	memset(&asked, 0, sizeof(asked));
	asked.path = socket;
	asked.host = host;
	return ncfg_status_pages_join(fuzznet_page, &asked, out, length, err, err_size);
}

/* A piece of a long request: what fits fuzznet's 512-byte line beside `call
 * askpart at HOST TOTAL OFFSET DIGEST ` (about 110 bytes), with room to
 * spare; and the longest request sent whole beside `rrpc ask at HOST FROM `. */
#define ASK_PIECE 360u

/* `request` to `host` in pieces, in order, each answered `ok HAVE TOTAL`. */
static int send_in_pieces(const char *socket, const char *host, const char *request,
    char *err, size_t err_size)
{
	size_t   total = strlen(request);
	uint64_t digest = ncfg_status_page_digest(request, total);
	size_t   offset = 0;

	while (offset < total) {
		char   line[NCFG_FUZZNET_REQUEST_MAX];
		char   reply[256];
		size_t piece = total - offset < ASK_PIECE ? total - offset : ASK_PIECE;
		int    silent = 0;
		int    wrote = host
		    ? snprintf(line, sizeof(line), "rrpc askpart at %s %zu %zu %016llx %.*s", host,
		          total, offset, (unsigned long long)digest, (int)piece, request + offset)
		    : snprintf(line, sizeof(line), "rrpc askpart %zu %zu %016llx %.*s", total, offset,
		          (unsigned long long)digest, (int)piece, request + offset);

		if (wrote <= 0 || (size_t)wrote >= sizeof(line)) {
			say(err, err_size, "a piece of the request does not fit a line");
			return 0;
		}
		if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 8000, &silent, err,
		        err_size)) {
			return 0;
		}
		/* fuzznet's `ok`, then the node's escaped `ok%20HAVE%20TOTAL` -- or,
		 * staged at many hosts, propagation's own `ok TOTAL ANSWERED`. */
		if (host && ncfg_fuzznet_target_is_many(host) ? strncmp(reply, "ok ", 3) != 0
		                                              : strncmp(reply, "ok ok%20", 8) != 0) {
			say(err, err_size, "sending the request in pieces: %.160s", reply);
			return 0;
		}
		offset += piece;
	}
	return 1;
}

int ncfg_fuzznet_ask_at(const char *socket, const char *host, const char *request, char **out,
    size_t *length, char *err, size_t err_size)
{
	return ncfg_fuzznet_ask_routed(socket, host, socket && at_root[0] && strcmp(socket, at_root) == 0,
	    request, out, length, err, err_size);
}

int ncfg_fuzznet_route_for(const char *host, char *out, size_t out_size, int *via_root)
{
	if (!ncfg_fuzznet_at_socket_for(host, out, out_size)) {
		return 0;
	}
	if (via_root) {
		*via_root = at_root[0] && strcmp(out, at_root) == 0;
	}
	return 1;
}

int ncfg_fuzznet_ask_routed(const char *socket, const char *host, int via_root,
    const char *request, char **out, size_t *length, char *err, size_t err_size)
{
	asked_t asked;
	size_t  at;

	for (at = 0; host && host[at]; at++) {
		char c = host[at];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
			break;
		}
	}
	if (!socket || !host || at != 64u || host[at] != '\0') {
		say(err, err_size, "a host is its key, 64 lower-case hex digits");
		return 0;
	}
	/* One line: a newline in it would be a second request to fuzznet. */
	if (!request || strchr(request, '\n')) {
		say(err, err_size, "a request is one line");
		return 0;
	}
	memset(&asked, 0, sizeof(asked));
	asked.path = socket;
	asked.host = host;
	asked.request = request;
	asked.via_root = via_root;
	if (strlen(request) > ASK_PIECE) {
		if (!send_in_pieces(socket, host, request, err, err_size)) {
			return 0;
		}
		(void)snprintf(asked.staged, sizeof(asked.staged), "@%016llx",
		    (unsigned long long)ncfg_status_page_digest(request, strlen(request)));
	}
	/*
	 * **Through root's node a request goes by `askview` first** (10.1023),
	 * and by `ask` where that host answers that it is no read, or knows no
	 * `askview`: which requests are reads is the far host's table, and a
	 * second copy here would come to disagree with it. Either answer is
	 * given before anything runs, so asking again runs it once.
	 */
	{
		const int by_view = via_root && !asked.staged[0] && !ncfg_fuzznet_request_writes(request);
		const int got = pages_of_work(&asked, out, length, err, err_size);

		if (!by_view || (got ? !(strstr(*out, "\"error\"") &&
		                           strstr(*out, "`askview` carries reads alone"))
		                     : !(err && strstr(err, "no procedure askview")))) {
			return got;
		}
		if (got) {
			free(*out);
			*out = NULL;
			*length = 0;
		}
		memset(&asked, 0, sizeof(asked));
		asked.path = socket;
		asked.host = host;
		asked.request = request;
		asked.via_root = via_root;
		asked.by_ask = 1;
		if (err && err_size) {
			err[0] = '\0';
		}
		return pages_of_work(&asked, out, length, err, err_size);
	}
}

int ncfg_fuzznet_request_writes(const char *request)
{
	static const char *const verbs[] = { "config_put", "config_delete", "config_restore",
		"profile_set",
		"profile_save", "wifi_add", "wifi_forget" };
	const char *tag = request ? strstr(request, "\"request\":\"") : NULL;
	size_t      at;

	for (at = 0; tag && at < sizeof(verbs) / sizeof(verbs[0]); at++) {
		const size_t length = strlen(verbs[at]);

		if (strncmp(tag + 11, verbs[at], length) == 0 && tag[11 + length] == '"') {
			return 1;
		}
	}
	return 0;
}

/* The host waits 60 s; what is said after 50 it may not hear in time. */
#define SETTLE_SECONDS 50

void ncfg_fuzznet_reached_line(char *out, size_t out_size)
{
	static long long last;
	long long        now = (long long)time(NULL) * 64;

	/* Rising, and never one said before: the same line asked again may be
	 * answered from what was said the first time, and one that does not rise
	 * is the same call heard twice. */
	last = now > last ? now : last + 1;
	(void)snprintf(out, out_size, "{\"request\":\"confirm\",\"reached\":%lld}", last);
}

ncfg_settles_t ncfg_fuzznet_settles_at(const char *socket, const char *host, char *err,
    size_t err_size)
{
	char   line[64];
	char  *answer = NULL;
	size_t length = 0;
	int    knows;

	ncfg_fuzznet_reached_line(line, sizeof(line));
	if (!ncfg_fuzznet_ask_at(socket, host, line, &answer, &length, err, err_size)) {
		return NCFG_SETTLES_UNREACHED;
	}
	/* A host from before this refuses the member by name, and never waits. */
	knows = strstr(answer, "\"response\":\"ok\"") != NULL || strstr(answer, "\"reached: ") != NULL;
	free(answer);
	return knows ? NCFG_SETTLES : NCFG_SETTLES_NOT;
}

static ncfg_settled_t settle(const char *socket, const char *host,
    void (*waiting)(void *context, unsigned seconds), void *context, char *err, size_t err_size)
{
	const struct timespec pause = { 0, 400000000L };
	struct timespec       now;
	time_t                began;
	char                  why[256] = "";

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	began = now.tv_sec;
	while (now.tv_sec - began < SETTLE_SECONDS) {
		char   line[64];
		char  *answer = NULL;
		size_t length = 0;
		int    at_once = 0;

		ncfg_fuzznet_reached_line(line, sizeof(line));
		if (ncfg_fuzznet_ask_at(socket, host, line, &answer, &length, why, sizeof(why))) {
			if (strstr(answer, "\"response\":\"ok\"")) {
				free(answer);
				return NCFG_SETTLED_KEPT;
			}
			if (strstr(answer, "a person keeps it")) {
				free(answer);
				return NCFG_SETTLED_PERSONS;
			}
			if (strstr(answer, "the change was undone")) {
				free(answer);
				say(err, err_size, "that host has undone the change, and has what it had before");
				return NCFG_SETTLED_LOST;
			}
			if (!strstr(answer, "\"reached: ")) {
				say(err, err_size, "that host answered %.160s", answer);
				free(answer);
				return NCFG_SETTLED_LOST;
			}
			at_once = strstr(answer, "to be heard again") != NULL;
			free(answer);
		}
		(void)clock_gettime(CLOCK_MONOTONIC, &now);
		if (waiting) {
			waiting(context, (unsigned)(now.tv_sec - began));
		}
		if (!at_once) {
			(void)nanosleep(&pause, NULL);
		}
	}
	say(err, err_size, "the change was made, and that host has not been reached since, so it puts "
	    "back what it had: give it a minute (%.120s)", why[0] ? why : "no answer");
	return NCFG_SETTLED_LOST;
}

ncfg_settled_t ncfg_fuzznet_settle_at(const char *socket, const char *host,
    void (*waiting)(void *context, unsigned seconds), void *context, char *err, size_t err_size)
{
	const ncfg_settled_t how = settle(socket, host, waiting, context, err, err_size);

	if (waiting) {
		waiting(context, NCFG_SETTLE_OVER);
	}
	return how;
}

int ncfg_fuzznet_run_dir_of(const char *socket_path, char *out, size_t out_size)
{
	const char *slash = socket_path ? strrchr(socket_path, '/') : NULL;

	if (!slash || slash == socket_path || strcmp(slash, "/netcfgd.sock") != 0 ||
	    (size_t)(slash - socket_path) >= out_size) {
		return 0;
	}
	memcpy(out, socket_path, (size_t)(slash - socket_path));
	out[slash - socket_path] = '\0';
	return 1;
}

/* A request can take as long as an apply does; the control socket waits as
 * long, for the same daemon. */
#define ASK_HERE_WAIT_MS 300000

int ncfg_fuzznet_ask_here(const char *run_dir, const char *request, char **out, size_t *length,
    int *nothing_ran, char *err, size_t err_size)
{
	char    socket[1100];
	asked_t asked;
	int     joined;

	*nothing_ran = 1;
	if (!ncfg_fuzznet_daemon_socket(run_dir, socket, sizeof(socket))) {
		say(err, err_size, "this daemon serves no fuzznet node");
		return 0;
	}
	if (!request || strchr(request, '\n')) {
		*nothing_ran = 0;
		say(err, err_size, "a request is one line");
		return 0;
	}
	memset(&asked, 0, sizeof(asked));
	asked.path = socket;
	asked.request = request;
	asked.wait_ms = ASK_HERE_WAIT_MS;
	if (strlen(request) > ASK_PIECE) {
		/* A piece is not the request: until the whole of it is asked for
		 * below, nothing has run, so a failure here is still a fallback. */
		if (!send_in_pieces(socket, NULL, request, err, err_size)) {
			return 0;
		}
		(void)snprintf(asked.staged, sizeof(asked.staged), "@%016llx",
		    (unsigned long long)ncfg_status_page_digest(request, strlen(request)));
	}
	joined = pages_of_work(&asked, out, length, err, err_size);
	*nothing_ran = !joined && !asked.ran_maybe;
	return joined;
}

/* A key of 64 lower-case hex digits at `text`, ending at `end`. */
static int key_at(const char *text, const char *end)
{
	const char *at;

	if (end - text != 64) {
		return 0;
	}
	for (at = text; at < end; at++) {
		if (!((*at >= '0' && *at <= '9') || (*at >= 'a' && *at <= 'f'))) {
			return 0;
		}
	}
	return 1;
}

static int root_patience_ms;

void ncfg_fuzznet_root_patience(int milliseconds)
{
	root_patience_ms = milliseconds;
}

#define LATER_MS 8000

/* `ncfg_fuzznet_ask` of one of root's procedures, asked again while it is busy. Nothing
 * has been done where it says so, whatever was asked.
 *
 * **And asked again for the answer where it says `later`** (10.1209): root's netcfgd follows
 * another program's node and does the call once this one has ended. Whatever the patience,
 * since it has been taken. */
static int root_ask(const char *path, const char *line, char *reply, size_t reply_size, int wait_ms,
    int *silent, char *err, size_t err_size)
{
	const struct timespec look = {0, 200000000L};
	struct timespec       now;
	long long             until;
	long long             taken_until;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	until = (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 + root_patience_ms;
	taken_until = (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 + LATER_MS;
	for (;;) {
		if (!ncfg_fuzznet_ask(path, line, reply, reply_size, wait_ms, silent, err, err_size)) {
			return 0;
		}
		(void)clock_gettime(CLOCK_MONOTONIC, &now);
		if (strncmp(reply, "ok later%20", 11) == 0) {
			const struct timespec soon = {0, 20000000L};

			if ((long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 >= taken_until) {
				say(err, err_size, "this machine's netcfgd took the request and has not answered it");
				return 0;
			}
			(void)nanosleep(&soon, NULL);
			continue;
		}
		if (strncmp(reply, "ok busy%20", 10) != 0 ||
		    (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 >= until) {
			return 1;
		}
		(void)nanosleep(&look, NULL);
	}
}

/* `through_root`: asked of a root netcfgd's `hosts`, which hands on the same list
 * as a procedure's answer, escaped. */
static int members_of(const char *socket, int through_root,
    char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t cap, size_t *count, char *err, size_t err_size)
{
	char   reply[2048];
	size_t from = 0;
	size_t pages = 0;
	size_t total = 0;

	if (!socket || !keys || !count) {
		say(err, err_size, "nowhere to list the estate's members into");
		return 0;
	}
	*count = 0;
	do {
		char          line[48];
		char         *at;
		char         *end;
		unsigned long t;
		unsigned long f;
		size_t        taken = 0;
		int           silent = 0;

		(void)snprintf(line, sizeof(line), through_root ? "rrpc hosts %zu" : "list peer %zu", from);
		if (!(through_root ? root_ask : ncfg_fuzznet_ask)(socket, line, reply, sizeof(reply), 2000,
		        &silent, err, err_size)) {
			return 0;
		}
		if (through_root && strncmp(reply, "ok ", 3) == 0) {
			char plain[sizeof(reply)];
			long n = ncfg_fuzznet_unescape(reply + 3, strcspn(reply + 3, "\r\n"), plain,
			    sizeof(plain) - 1u);

			if (n < 0) {
				say(err, err_size, "netcfgd's host list is not one");
				return 0;
			}
			plain[n] = '\0';
			memcpy(reply, plain, (size_t)n + 1u);
		}
		if (strncmp(reply, "ok ", 3) != 0) {
			say(err, err_size, "fuzznet answered %.160s", reply);
			return 0;
		}
		t = strtoul(reply + 3, &end, 10);
		if (end == reply + 3 || *end != ' ') {
			say(err, err_size, "fuzznet's peer list is not one: %.80s", reply);
			return 0;
		}
		at = end + 1;
		f = strtoul(at, &end, 10);
		if (end == at || (*end != ' ' && *end != '\0') || f != from || t > 1000000ul) {
			say(err, err_size, "fuzznet's peer list is not one: %.80s", reply);
			return 0;
		}
		total = (size_t)t;
		at = end;
		while (*at == ' ') {
			char *word = ++at;
			char *stop = strchr(word, ' ');
			char *key_end;

			if (!stop) {
				stop = word + strlen(word);
			}
			key_end = memchr(word, ',', (size_t)(stop - word));
			if (!key_end) {
				key_end = stop;
			}
			if (!key_at(word, key_end)) {
				say(err, err_size, "fuzznet listed a peer that is not a key: %.80s", word);
				return 0;
			}
			taken++;
			if (key_end == stop) { /* no `,contact`: a member */
				if (*count >= cap) {
					say(err, err_size, "the estate has more than %zu members", cap);
					return 0;
				}
				memcpy(keys[*count], word, 64u);
				keys[*count][64] = '\0';
				(*count)++;
			}
			at = stop;
		}
		if (taken == 0 && from < total) {
			say(err, err_size, "fuzznet's peer list made no progress from %zu", from);
			return 0;
		}
		from += taken;
	} while (from < total && ++pages < 100000u);
	return from >= total;
}

int ncfg_fuzznet_members(const char *socket, char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t cap,
    size_t *count, char *err, size_t err_size)
{
	return members_of(socket, 0, keys, cap, count, err, err_size);
}

int ncfg_fuzznet_name_ok(const char *bytes, size_t length)
{
	const unsigned char *text = (const unsigned char *)bytes;

	return bytes && length > 0u && fzn_text_drawable(text, length) &&
	    !fzn_text_hides(text, length);
}

size_t ncfg_fuzznet_shown(const char *bytes, size_t length, char *out, size_t out_size)
{
	static const char    hex[] = "0123456789abcdef";
	const unsigned char *text = (const unsigned char *)bytes;
	size_t               at = 0;
	size_t               used = 0;
	int                  joined;

	if (!out || out_size == 0u) {
		return 0u;
	}
	if (!bytes) {
		length = 0u;
	}
	/* Where nothing hides, what draws nothing is an emoji's joiner or a
	 * flag's tags, and stays. */
	joined = length == 0u || !fzn_text_hides(text, length);
	while (at < length) {
		size_t         next = at;
		const uint32_t code = fzn_text_next_cp(text, length, &next);
		size_t         step = next > at && next <= length ? next - at : 1u;

		/* One character at a time: a byte that is no text, a control, and
		 * what hides are each said as `%XX`, the rest as it came. */
		if (fzn_text_drawable(text + at, step) && (joined || !fzn_cp_unseen(code))) {
			if (used + step >= out_size) {
				break;
			}
			memcpy(out + used, text + at, step);
			used += step;
		} else {
			size_t k;

			if (used + 3u * step >= out_size) {
				break;
			}
			for (k = 0; k < step; k++) {
				out[used++] = '%';
				out[used++] = hex[text[at + k] >> 4];
				out[used++] = hex[text[at + k] & 0x0fu];
			}
		}
		at += step;
	}
	out[used] = '\0';
	return used;
}

int ncfg_fuzznet_host_name(const char *socket, const char *key, char *out, size_t out_size)
{
	char        line[128];
	char        reply[512];
	char        why[256];
	char        name[64];
	const char *at;
	size_t      length;
	long        bytes;
	int         silent = 0;

	if (!socket || !key || !out || out_size == 0u ||
	    strlen(key) != NCFG_FUZZNET_KEY_TEXT - 1u) {
		return 0;
	}
	(void)snprintf(line, sizeof(line), "get setting host=%s host/name", key);
	/* `ok SCOPE VALUE`, SCOPE the level that set it, or `ok absent`. */
	if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 2000, &silent, why, sizeof(why)) ||
	    strncmp(reply, "ok ", 3u) != 0 || !(at = strchr(reply + 3, ' '))) {
		return 0;
	}
	at++;
	/* **The value is one escaped word** (fuzznet sec 668): a space or a
	 * control in it is no answer. Since fuzznet's sec 2087 it is UTF-8 that
	 * draws -- "\xc3\x85sas telefon" is `\xc3\x85sas%20telefon` -- held to the rule fuzznet
	 * holds a setting to, so what a host from before or a broken one says is
	 * shown by its key rather than as text that retitles a terminal or reads
	 * as another host's name. */
	length = strcspn(at, " \r\n");
	if (length == 0u || at[length] == ' ' ||
	    (bytes = ncfg_fuzznet_unescape(at, length, name, sizeof(name) - 1u)) <= 0 ||
	    (size_t)bytes >= out_size || !ncfg_fuzznet_name_ok(name, (size_t)bytes)) {
		return 0;
	}
	memcpy(out, name, (size_t)bytes);
	out[bytes] = '\0';
	return 1;
}

int ncfg_fuzznet_visits(const char *socket, char (*keys)[NCFG_FUZZNET_KEY_TEXT], size_t cap,
    size_t *count, char *err, size_t err_size)
{
	char     reply[4096];
	unsigned from = 0;
	unsigned pages;

	if (!socket || !keys || !count) {
		say(err, err_size, "nowhere to list the visits into");
		return 0;
	}
	*count = 0;
	/* Bounded: a page that does not move FROM forward ends it. */
	for (pages = 0; pages < 64u; pages++) {
		char          line[32];
		char         *at;
		char         *end;
		unsigned long f;
		unsigned long shown;
		unsigned long more;
		int           silent = 0;

		(void)snprintf(line, sizeof(line), "list visit %u", from);
		if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 2000, &silent, err,
		        err_size)) {
			return 0;
		}
		if (strncmp(reply, "ok ", 3) != 0) {
			say(err, err_size, "fuzznet answered %.160s", reply);
			return 0;
		}
		f = strtoul(reply + 3, &end, 10);
		at = end;
		shown = strtoul(at, &end, 10);
		at = end;
		more = strtoul(at, &end, 10);
		if (end == at || f != from) {
			say(err, err_size, "fuzznet's visit list is not one: %.80s", reply);
			return 0;
		}
		at = end;
		/* Rows `HOST,PRINCIPAL,WHERE:PORT,STATE,...`, a space before each;
		 * only a visit that is `in` is somewhere a call can go. */
		while (*at == ' ') {
			char  *row = ++at;
			size_t length = strcspn(row, " \r\n");
			char  *comma = memchr(row, ',', length);
			char  *state = row;
			size_t field;

			at = row + length;
			for (field = 0; field < 3u && state; field++) {
				state = memchr(state, ',', (size_t)(at - state));
				state = state ? state + 1 : NULL;
			}
			if (!comma || (size_t)(comma - row) != NCFG_FUZZNET_KEY_TEXT - 1u || !state ||
			    strncmp(state, "in,", 3u) != 0 || *count >= cap) {
				continue;
			}
			memcpy(keys[*count], row, NCFG_FUZZNET_KEY_TEXT - 1u);
			keys[*count][NCFG_FUZZNET_KEY_TEXT - 1u] = '\0';
			(*count)++;
		}
		if (more == 0u || shown == 0u) {
			return 1;
		}
		from += (unsigned)shown;
	}
	return 1;
}

int ncfg_fuzznet_root_members(const char *run_dir, char (*keys)[NCFG_FUZZNET_KEY_TEXT],
    size_t cap, size_t *count, char *err, size_t err_size)
{
	char path[1100];

	if (!ncfg_fuzznet_daemon_socket(run_dir, path, sizeof(path))) {
		say(err, err_size, "no fuzznet socket path fits");
		return 0;
	}
	return members_of(path, 1, keys, cap, count, err, err_size);
}

int ncfg_fuzznet_root_hostup(const char *run_dir, const char *args, char *out, size_t cap,
    char *err, size_t err_size)
{
	return ncfg_fuzznet_root_call(run_dir, "hostup", args, out, cap, err, err_size);
}

int ncfg_fuzznet_root_call(const char *run_dir, const char *procedure, const char *args,
    char *out, size_t cap, char *err, size_t err_size)
{
	char path[1100];
	char line[NCFG_FUZZNET_REQUEST_MAX]; /* a hold by a name escaped is some 260 bytes */
	char reply[4096];
	long n;
	int  silent = 0;

	if (!out || cap == 0u || !args) {
		say(err, err_size, "nothing to ask");
		return 0;
	}
	if (!ncfg_fuzznet_daemon_socket(run_dir, path, sizeof(path))) {
		say(err, err_size, "no fuzznet socket path fits");
		return 0;
	}
	if (!procedure || snprintf(line, sizeof(line), "rrpc %s %s", procedure, args) >=
	        (int)sizeof(line)) {
		say(err, err_size, "the request is too long");
		return 0;
	}
	if (!root_ask(path, line, reply, sizeof(reply), 4000, &silent, err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok ", 3) != 0) {
		say(err, err_size, "this machine's netcfgd answered %.200s", reply);
		return 0;
	}
	n = ncfg_fuzznet_unescape(reply + 3, strcspn(reply + 3, "\r\n"), out, cap - 1u);
	if (n < 0) {
		say(err, err_size, "netcfgd's answer is not escaped as fuzznet escapes");
		return 0;
	}
	out[n] = '\0';
	return 1;
}

int ncfg_fuzznet_grant_at(const char *socket, const char *host, const char *args, char *out,
    size_t cap, char *err, size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[2048];
	long n;
	int  silent = 0;

	if (!socket || !host || !args || !out || cap == 0u || strchr(args, '\n')) {
		say(err, err_size, "nothing to ask");
		return 0;
	}
	if (snprintf(line, sizeof(line), "rrpc grant at %s %s", host, args) >= (int)sizeof(line)) {
		say(err, err_size, "the request is too long");
		return 0;
	}
	if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 8000, &silent, err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok ", 3) != 0) {
		say(err, err_size, "fuzznet answered %.200s", reply);
		return 0;
	}
	n = ncfg_fuzznet_unescape(reply + 3, strcspn(reply + 3, "\r\n"), out, cap - 1u);
	if (n < 0) {
		say(err, err_size, "that host's answer is not escaped as fuzznet escapes");
		return 0;
	}
	out[n] = '\0';
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) {
		out[--n] = '\0';
	}
	return 1;
}

int ncfg_fuzznet_events_at(const char *socket, const char *host, size_t from, size_t *next,
    size_t *first, char (*subjects)[NCFG_FUZZNET_SUBJECT_TEXT], size_t cap, size_t *count,
    char *err, size_t err_size)
{
	char   line[160];
	char   reply[2048];
	char   text[2048];
	long   n;
	int    silent = 0;
	size_t digit;

	for (digit = 0; host && host[digit]; digit++) {
		if (!((host[digit] >= '0' && host[digit] <= '9') ||
		        (host[digit] >= 'a' && host[digit] <= 'f'))) {
			break;
		}
	}
	if (!socket || !host || digit != 64u || host[digit] != '\0' || !next || !first ||
	    !count) {
		say(err, err_size, "a host is its key, 64 lower-case hex digits");
		return 0;
	}
	*count = 0;
	(void)snprintf(line, sizeof(line), "rrpc events at %s %zu", host, from);
	if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), 8000, &silent, err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok ", 3) != 0) {
		say(err, err_size, "fuzznet answered %.160s", reply);
		return 0;
	}
	n = ncfg_fuzznet_unescape(reply + 3, strlen(reply + 3), text, sizeof(text) - 1u);
	if (n < 0) {
		say(err, err_size, "fuzznet's answer is not escaped as fuzznet escapes");
		return 0;
	}
	text[n] = '\0';
	return ncfg_fuzznet_events_read(text, (size_t)n, next, first, subjects, cap, count, err,
	    err_size);
}

/* Decimal digits only at `*at`, as the page reader reads them (no sign, no
 * space, which `strtoul` alone would take): 1 with the value, or 0. */
static int events_number(char **at, size_t *out)
{
	size_t value = 0;
	char  *start = *at;

	while (**at >= '0' && **at <= '9' && *at - start < 20) {
		size_t digit = (size_t)(**at - '0');

		if (value > ((size_t)-1 - digit) / 10u) {
			return 0;
		}
		value = value * 10u + digit;
		(*at)++;
	}
	if (*at == start) {
		return 0;
	}
	*out = value;
	return 1;
}

int ncfg_fuzznet_events_read(const char *text, size_t length, size_t *next, size_t *first,
    char (*subjects)[NCFG_FUZZNET_SUBJECT_TEXT], size_t cap, size_t *count, char *err,
    size_t err_size)
{
	char   copy[2048];
	char  *at = copy;
	size_t digit;

	if (!text || !next || !first || !count || length >= sizeof(copy) ||
	    memchr(text, '\0', length) != NULL) {
		say(err, err_size, "that node's events are not a list");
		return 0;
	}
	*count = 0;
	memcpy(copy, text, length);
	copy[length] = '\0';
	/* `NEXT FIRST`, then a SUBJECT and a NAME for each event: fuzznet's
	 * `fzn_node_events_since`, with no `ok` of its own inside the call's. */
	if (!events_number(&at, next) || *at++ != ' ' || !events_number(&at, first) ||
	    (*at != ' ' && *at != '\0')) {
		say(err, err_size, "that node's events are not a list: %.80s", copy);
		return 0;
	}
	while (*at == ' ') {
		char  *subject = ++at;
		size_t size;

		while (*at && *at != ' ') {
			at++;
		}
		size = (size_t)(at - subject);
		if (size == 0u || size >= NCFG_FUZZNET_SUBJECT_TEXT || *at != ' ') {
			say(err, err_size, "that node listed an event that is not one: %.80s", subject);
			return 0;
		}
		/* Lower-case letters and hyphens, as fuzznet publishes them -- held
		 * here too, not trusted to the other host's fuzznet, since a subject
		 * is printed and a quote in one would forge a line of `--json`. */
		for (digit = 0; digit < size; digit++) {
			if (!((subject[digit] >= 'a' && subject[digit] <= 'z') || subject[digit] == '-')) {
				say(err, err_size, "that node listed an event that is not one: %.80s",
				    subject);
				return 0;
			}
		}
		at++;
		while (*at && *at != ' ') {
			at++; /* the NAME, which netcfgd's events do not carry */
		}
		if (*count < cap) {
			memcpy(subjects[*count], subject, size);
			subjects[*count][size] = '\0';
		}
		(*count)++;
	}
	if (*at != '\0') {
		say(err, err_size, "that node's events are not a list: %.80s", copy);
		return 0;
	}
	/* More than room: NEXT is already past them all, so the ones not kept are
	 * gone from this caller's view -- said the way a gap is said, FIRST past
	 * the cursor, so the caller re-reads the status rather than missing them. */
	if (*count > cap) {
		*count = cap;
		*first = *next;
	}
	return 1;
}

int ncfg_fuzznet_target_is_many(const char *target)
{
	size_t at;

	if (!target) {
		return 0;
	}
	if (strcmp(target, "estate") == 0) {
		return 1;
	}
	if (strncmp(target, "group=", 6) != 0 || target[6] == '\0' || strlen(target + 6) > 32u) {
		return 0;
	}
	for (at = 6; target[at]; at++) {
		char c = target[at];

		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
		        c == '-')) {
			return 0;
		}
	}
	return 1;
}

int ncfg_fuzznet_do_many(const char *socket, const char *target, const char *request,
    char *rows, size_t rows_size, char *err, size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char named[18];
	int  silent = 0;
	int  wrote;

	if (!socket || !rows || rows_size == 0u || !request || strchr(request, '\n') ||
	    !ncfg_fuzznet_target_is_many(target)) {
		say(err, err_size, "propagation takes `estate` or `group=NAME`, and one request line");
		return 0;
	}
	named[0] = '\0';
	/* Long, so staged at every host first, as `--at HOST` stages at one. */
	if (strlen(request) > ASK_PIECE) {
		if (!send_in_pieces(socket, target, request, err, err_size)) {
			return 0;
		}
		(void)snprintf(named, sizeof(named), "@%016llx",
		    (unsigned long long)ncfg_status_page_digest(request, strlen(request)));
	}
	wrote = snprintf(line, sizeof(line), "rrpc do at %s %s", target, named[0] ? named : request);
	if (wrote <= 0 || (size_t)wrote >= sizeof(line)) {
		say(err, err_size, "the request does not fit one fuzznet line");
		return 0;
	}
	if (!ncfg_fuzznet_ask(socket, line, rows, rows_size, 60000, &silent, err, err_size)) {
		return 0;
	}
	if (strncmp(rows, "ok ", 3) != 0) {
		say(err, err_size, "fuzznet answered %.160s", rows);
		return 0;
	}
	return 1;
}

/* `get events` held on the fuzznet socket at `path`: the descriptor past its
 * `ok events`, or -1 with a sentence. */
static int hold_events_at(const char *path, char *why, size_t why_size)
{
	static const char  request[] = "get events\n";
	struct sockaddr_un address;
	char               buffer[256];
	char               reply[256];
	size_t             have = 0;
	int                fd;

	if (strlen(path) >= sizeof(address.sun_path)) {
		say(why, why_size, "no fuzznet socket path fits");
		return -1;
	}
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		say(why, why_size, "no socket: %s", strerror(errno));
		return -1;
	}
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	memcpy(address.sun_path, path, strlen(path) + 1u);
	if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
	    write(fd, request, sizeof(request) - 1u) != (ssize_t)(sizeof(request) - 1u)) {
		say(why, why_size, "fuzznet is not at %s: %s", path, strerror(errno));
		(void)close(fd);
		return -1;
	}
	/* Byte by byte, so nothing of the stream is read past its first line. */
	while (have + 1u < sizeof(buffer)) {
		struct pollfd wait = { fd, POLLIN, 0 };
		char          byte;

		if (poll(&wait, 1, 3000) <= 0 || read(fd, &byte, 1) != 1) {
			say(why, why_size, "fuzznet at %s gave no answer", path);
			(void)close(fd);
			return -1;
		}
		if (byte == '\n') {
			break;
		}
		buffer[have++] = byte;
	}
	memcpy(reply, buffer, have);
	reply[have] = '\0';
	if (strcmp(reply, "ok events") != 0) {
		say(why, why_size, "fuzznet would not hold its events: %.160s", reply);
		(void)close(fd);
		return -1;
	}
	return fd;
}

int ncfg_fuzznet_events_hold(const char *run_dir, char *why, size_t why_size)
{
	char path[1100];

	if (!ncfg_fuzznet_daemon_socket(run_dir, path, sizeof(path))) {
		say(why, why_size, "no fuzznet socket path fits");
		return -1;
	}
	return hold_events_at(path, why, why_size);
}

int ncfg_fuzznet_user_events_hold(char *why, size_t why_size)
{
	char path[1100];

	if (!ncfg_fuzznet_user_socket(path, sizeof(path))) {
		say(why, why_size, "this user's fuzznet socket path does not fit");
		return -1;
	}
	return hold_events_at(path, why, why_size);
}

static int event_json(const char *line, char *out, size_t out_size)
{
	static const struct {
		const char *subject;
		const char *event;
		const char *summary;
	} kinds[] = {
		{ "net-observed", "observed", "the machine changed: its status has what" },
		{ "net-reloaded", "reloaded", "the configuration was read again: its status has how" },
		{ "net-drift", "drift", "the machine drifted from its configuration" },
		{ "net-armed", "confirm_armed", "a confirm window opened" },
		{ "net-resolved", "confirm_resolved", "a confirm window closed" },
	};
	static const char word[] = "event ";

	if (!line || strncmp(line, word, sizeof(word) - 1u) != 0) {
		return 0;
	}
	line += sizeof(word) - 1u;
	for (size_t at = 0; at < sizeof(kinds) / sizeof(kinds[0]); at++) {
		size_t length = strlen(kinds[at].subject);
		int    wrote;

		if (strncmp(line, kinds[at].subject, length) != 0 ||
		    (line[length] != ' ' && line[length] != '\0')) {
			continue;
		}
		wrote = snprintf(out, out_size, "{\"event\":\"%s\",\"summary\":\"%s\"}",
		    kinds[at].event, kinds[at].summary);
		return wrote > 0 && (size_t)wrote < out_size;
	}
	return 0;
}

/* The events since `events->cursor` into `pending`, the cursor moved on. */
static int events_read(ncfg_fuzznet_events_t *events)
{
	char    path[1100];
	char    since[32];
	char    why[256];
	char   *text = NULL;
	char   *end = NULL;
	size_t  length = 0;
	asked_t asked;
	long    next;

	if (!ncfg_fuzznet_daemon_socket(events->run_dir, path, sizeof(path))) {
		return 0;
	}
	memset(&asked, 0, sizeof(asked));
	asked.path = path;
	(void)snprintf(since, sizeof(since), "%ld", events->cursor);
	asked.eventlog = events->cursor < 0 ? "-" : since;
	if (!ncfg_status_pages_join(fuzznet_page, &asked, &text, &length, why, sizeof(why))) {
		return 0;
	}
	next = strtol(text, &end, 10);
	if (end == text || *end != '\n' || next < 0) {
		free(text);
		return 0;
	}
	free(events->pending);
	events->pending = text;
	events->length = length;
	events->at = (size_t)(end + 1 - text);
	events->cursor = next;
	return 1;
}

int ncfg_fuzznet_events_tick(const char *run_dir, char *why, size_t why_size)
{
	static const char line[] = "event net-tick -\n";
	char              path[1100];
	char              reply[256];
	int               silent = 0;
	int               ends[2];
	pid_t             child;

	if (!ncfg_fuzznet_daemon_socket(run_dir, path, sizeof(path))) {
		say(why, why_size, "no fuzznet socket path fits");
		return -1;
	}
	if (!ncfg_fuzznet_ask(path, "rrpc eventlog -", reply, sizeof(reply), 2000, &silent, why,
	        why_size)) {
		return -1;
	}
	if (strncmp(reply, "ok ", 3) != 0) {
		say(why, why_size, "fuzznet would not hold netcfgd's events: %.120s", reply);
		return -1;
	}
	/* A socket, as every reader of a stream here reads with `recv`. */
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends) != 0) {
		say(why, why_size, "no socket pair: %s", strerror(errno));
		return -1;
	}
	/* Twice forked, as `user_host_spawn` is, for a window that never reaps, and only
	 * what is safe after a fork in a process with threads. The reader going takes
	 * this with it by the write failing, and the daemon going ends the stream as a
	 * held one ends. */
	child = fork();
	if (child == 0) {
		const struct timespec look = { 2, 0 };
		int                   fd;

		if (fork() != 0) {
			_exit(0);
		}
		for (fd = 3; fd < 1024; fd++) {
			if (fd != ends[1]) {
				(void)close(fd);
			}
		}
		while (user_host_answers(path) && write(ends[1], line, sizeof(line) - 1u) > 0) {
			(void)nanosleep(&look, NULL);
		}
		_exit(0);
	}
	(void)close(ends[1]);
	if (child < 0) {
		say(why, why_size, "no process to watch with: %s", strerror(errno));
		(void)close(ends[0]);
		return -1;
	}
	(void)waitpid(child, NULL, 0);
	return ends[0];
}

void ncfg_fuzznet_events_begin(ncfg_fuzznet_events_t *events, const char *run_dir)
{
	memset(events, 0, sizeof(*events));
	events->cursor = -1;
	(void)snprintf(events->run_dir, sizeof(events->run_dir), "%s", run_dir);
	(void)events_read(events);
}

void ncfg_fuzznet_events_heard(ncfg_fuzznet_events_t *events, const char *line)
{
	char json[256];

	/* Everything waiting is what this one was told of; only what has been given
	 * out already goes, or a burst heard together would lose its earlier half. */
	if (events->at < events->length) {
		return;
	}
	if (events->cursor >= 0 && events_read(events)) {
		return;
	}
	if (event_json(line, json, sizeof(json))) {
		size_t length = strlen(json);
		char  *copy = malloc(length + 2u);

		if (copy) {
			memcpy(copy, json, length);
			copy[length] = '\n';
			copy[length + 1u] = '\0';
			free(events->pending);
			events->pending = copy;
			events->length = length + 1u;
			events->at = 0;
		}
	}
}

int ncfg_fuzznet_events_take(ncfg_fuzznet_events_t *events, const char **line, size_t *length)
{
	char *newline;

	if (!events->pending || events->at >= events->length) {
		return 0;
	}
	*line = events->pending + events->at;
	newline = memchr(events->pending + events->at, '\n', events->length - events->at);
	*length = newline ? (size_t)(newline - *line) : events->length - events->at;
	events->at += *length + 1u;
	return 1;
}

void ncfg_fuzznet_events_end(ncfg_fuzznet_events_t *events)
{
	free(events->pending);
	events->pending = NULL;
}

/* ---- the estate's logins (10.954) ---- */

#define LOGIN_AUDIENCE "network"

/* A relayed verdict crosses the estate (fuzznet's stage 2), and hostapd's
 * RADIUS client waits 3 s a try. */
#define LOGIN_WAIT_MS 2500

#define LOGIN_ESCAPED(most) (3u * (most) + 1u)

void ncfg_fuzznet_wipe(void *bytes, size_t size)
{
	volatile unsigned char *at = bytes;

	while (size--) {
		*at++ = 0;
	}
}

int ncfg_login_principal(const char *name, char *out, size_t out_size)
{
	int length;

	if (!name || !name[0] || !out || !out_size) {
		return 0;
	}
	length = snprintf(out, out_size, "%s%s", strchr(name, ':') ? "" : "login:", name);
	return length > 0 && (size_t)length < out_size && (size_t)length <= NCFG_LOGIN_PRINCIPAL_MAX;
}

int ncfg_login_vlan(const char *attributes, long *vlan)
{
	const char *at = attributes;
	char       *end;

	while (at && *at) {
		while (*at == ' ') {
			at++;
		}
		/* A digit next, as `strtol` alone would take a sign or a space. */
		if (strncmp(at, "vlan=", 5u) == 0) {
			if (at[5] < '0' || at[5] > '9') {
				return 0;
			}
			*vlan = strtol(at + 5, &end, 10);
			return (*end == '\0' || *end == ' ') && *vlan >= 1 && *vlan <= 4094;
		}
		at = strchr(at, ' ');
	}
	return 0;
}

int ncfg_login_with_vlan(const char *attributes, long vlan, char *out, size_t out_size)
{
	const char *at = attributes ? attributes : "";
	size_t      used = 0;
	int         wrote;

	if (!out || !out_size) {
		return 0;
	}
	out[0] = '\0';
	while (*at) {
		size_t length = strcspn(at, " ");

		if (length && strncmp(at, "vlan=", 5u) != 0) {
			wrote = snprintf(out + used, out_size - used, "%s%.*s", used ? " " : "", (int)length,
			    at);
			if (wrote < 0 || (size_t)wrote >= out_size - used) {
				return 0;
			}
			used += (size_t)wrote;
		}
		at += length;
		at += strspn(at, " ");
	}
	if (vlan > 0) {
		wrote = snprintf(out + used, out_size - used, "%svlan=%ld", used ? " " : "", vlan);
		if (wrote < 0 || (size_t)wrote >= out_size - used) {
			return 0;
		}
	}
	return 1;
}

static size_t (*login_within)(const char *line, char *reply, size_t cap);

void ncfg_login_in_process(size_t (*ask)(const char *line, char *reply, size_t cap))
{
	login_within = ask;
}

/* Ask, and take any answer but `ok` as the refusal it is, in words for
 * whoever asked. */
static int login_ask_for(const char *socket, const char *line, int wait_ms, char *reply,
    size_t reply_size, char *err, size_t err_size)
{
	char why[256] = "";
	int  silent = 0;

	if (!socket) {
		const size_t length = login_within ? login_within(line, reply, reply_size - 1u) : 0u;

		reply[length < reply_size ? length : 0u] = '\0';
		reply[strcspn(reply, "\n")] = '\0';
		if (!reply[0]) {
			say(err, err_size, "the daemon's fuzznet node did not answer");
			return 0;
		}
	} else if (!ncfg_fuzznet_ask(socket, line, reply, reply_size, wait_ms, &silent, why,
	               sizeof(why))) {
		say(err, err_size, "%s", why[0] ? why : "the daemon's fuzznet node did not answer");
		return 0;
	}
	if (strncmp(reply, "ok", 2u) == 0 && (reply[2] == ' ' || reply[2] == '\0')) {
		return 1;
	}
	if (strncmp(reply, "denied", 6u) == 0) {
		say(err, err_size, "the estate's logins are managed by the user netcfgd runs as, and by "
		    "the user or group `control { root = ... }` names: you are neither");
		return 0;
	}
	say(err, err_size, "fuzznet refused: %s", strncmp(reply, "error ", 6u) == 0 ? reply + 6 : reply);
	return 0;
}

static int login_ask(const char *socket, const char *line, char *reply, size_t reply_size,
    char *err, size_t err_size)
{
	return login_ask_for(socket, line, LOGIN_WAIT_MS, reply, reply_size, err, err_size);
}

/* One escaped word unescaped whole into `out`, `-` being empty. */
static int login_word(const char *word, size_t length, char *out, size_t out_size)
{
	long got;

	if (length == 1u && word[0] == '-') {
		out[0] = '\0';
		return 1;
	}
	got = ncfg_fuzznet_unescape(word, length, out, out_size - 1u);
	if (got < 0 || memchr(out, '\0', (size_t)got)) {
		out[0] = '\0';
		return 0;
	}
	out[got] = '\0';
	return 1;
}

/*
 * Every row of `list WHAT`, each page: one row's fields, still escaped, to
 * `row`, which answers 0 to stop. fuzznet says how many it showed, so a page
 * cut short is seen. **A row that cannot be read ends the list as a failure**:
 * a list of who may log in that is quietly short says somebody may not.
 *
 * **A page is continued after the last row's name**, its fields but the last,
 * as fuzznet wrote them. Asked for by number, a login added or removed between
 * two pages moved the rest, and one of sixty went missing.
 */
static int login_pages(const char *socket, const char *what,
    int (*row)(void *ctx, const char *const *field, const size_t *length, size_t fields),
    void *ctx, char *err, size_t err_size)
{
	char          after[LOGIN_ESCAPED(NCFG_LOGIN_PRINCIPAL_MAX) + NCFG_LOGIN_PRINT_TEXT] = "";
	char          line[NCFG_FUZZNET_REQUEST_MAX];
	char          reply[4096];
	unsigned long first;
	unsigned long shown;
	int           more = 1;

	while (more) {
		const char   *at;
		const char   *name = NULL;
		size_t        name_length = 0;
		unsigned long read = 0;
		int           skip = 0;

		(void)snprintf(line, sizeof(line), "list %s%s%s", what, after[0] ? " after " : "", after);
		if (!login_ask(socket, line, reply, sizeof(reply), err, err_size)) {
			return 0;
		}
		if (sscanf(reply, "ok %lu %lu %d%n", &first, &shown, &more, &skip) != 3) {
			say(err, err_size, "fuzznet's list of logins was not one: %.80s", reply);
			return 0;
		}
		for (at = reply + skip; *at == ' '; read++) {
			const char *field[3];
			size_t      length[3];
			size_t      fields = 0;

			name = at + 1;
			do {
				name_length = fields ? (size_t)(at - name) : 0;
				at++;
				if (fields < 3u) {
					field[fields] = at;
					length[fields] = strcspn(at, " ,");
				}
				at += strcspn(at, " ,");
				fields++;
			} while (*at == ',');
			if (fields > 3u || !row(ctx, field, length, fields)) {
				say(err, err_size, "fuzznet listed a login this netcfgd cannot read");
				return 0;
			}
		}
		/* Nor the same page for ever, from a node that does not move on. */
		if (read != shown || (more && (!name_length || name_length >= sizeof(after) ||
		        (strlen(after) == name_length && memcmp(after, name, name_length) == 0)))) {
			say(err, err_size, "fuzznet's list of logins was cut short");
			return 0;
		}
		if (more) {
			memcpy(after, name, name_length);
			after[name_length] = '\0';
		}
	}
	return 1;
}

typedef struct {
	void  *items;
	size_t count;
} login_rows_t;

/* One more of `size` at the end, zeroed, or NULL. */
static void *login_row(login_rows_t *rows, size_t size)
{
	char *grown = realloc(rows->items, (rows->count + 1u) * size);

	if (!grown) {
		return NULL;
	}
	rows->items = grown;
	return memset(grown + rows->count++ * size, 0, size);
}

/* A whole list, into `*out` and `*count`. */
static int login_gather(const char *socket, const char *what,
    int (*row)(void *ctx, const char *const *field, const size_t *length, size_t fields),
    void **out, size_t *count, char *err, size_t err_size)
{
	login_rows_t rows = { NULL, 0 };
	const int    whole = login_pages(socket, what, row, &rows, err, err_size);

	if (!whole) {
		free(rows.items);
		rows.items = NULL;
		rows.count = 0;
	}
	*out = rows.items;
	*count = rows.count;
	return whole;
}

static int login_take(void *ctx, const char *const *field, const size_t *length, size_t fields)
{
	ncfg_login_t *one = fields == 2u ? login_row(ctx, sizeof(*one)) : NULL;

	return one && login_word(field[0], length[0], one->principal, sizeof(one->principal)) &&
	    login_word(field[1], length[1], one->attributes, sizeof(one->attributes));
}

int ncfg_login_list(const char *socket, ncfg_login_t **out, size_t *count, char *err,
    size_t err_size)
{
	void      *items;
	const int  whole = login_gather(socket, "login " LOGIN_AUDIENCE, login_take, &items, count, err,
	    err_size);

	*out = items;
	return whole;
}

static int certificate_take(void *ctx, const char *const *field, const size_t *length,
    size_t fields)
{
	ncfg_login_certificate_t *one = fields == 3u ? login_row(ctx, sizeof(*one)) : NULL;

	return one && login_word(field[0], length[0], one->principal, sizeof(one->principal)) &&
	    login_word(field[1], length[1], one->print, sizeof(one->print)) &&
	    login_word(field[2], length[2], one->label, sizeof(one->label));
}

int ncfg_login_certificate_list(const char *socket, ncfg_login_certificate_t **out,
    size_t *count, char *err, size_t err_size)
{
	void      *items;
	const int  whole = login_gather(socket, "login-certificate", certificate_take, &items, count, err,
	    err_size);

	*out = items;
	return whole;
}

static int base64_value(char c)
{
	return c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26
	    : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
}

size_t ncfg_login_certificate_der(const char *pem, size_t length, unsigned char *out, size_t cap)
{
	static const char begin[] = "-----BEGIN CERTIFICATE-----";
	const char       *at = pem;
	const char       *end = pem + length;
	unsigned          held = 0;
	int               bits = 0;
	size_t            wrote = 0;

	for (; (size_t)(end - at) >= sizeof(begin) - 1u; at++) {
		if (memcmp(at, begin, sizeof(begin) - 1u) == 0) {
			break;
		}
	}
	if ((size_t)(end - at) < sizeof(begin) - 1u) {
		/* The bytes themselves, as Windows saves one: a SEQUENCE as long as
		 * the file holding another first, where a PKCS#12 holds a number. */
		const unsigned char *raw = (const unsigned char *)pem;

		if (length > 5u && length <= cap && raw[0] == 0x30u && raw[1] == 0x82u &&
		    ((size_t)raw[2] << 8 | raw[3]) + 4u == length && raw[4] == 0x30u) {
			memcpy(out, raw, length);
			return length;
		}
		return 0;
	}
	for (at += sizeof(begin) - 1u; at < end && *at != '-' && *at != '='; at++) {
		const int value = base64_value(*at);

		if (value < 0) {
			if (*at == '\n' || *at == '\r' || *at == ' ' || *at == '\t') {
				continue;
			}
			return 0;
		}
		held = (held << 6 | (unsigned)value) & 0xffffffu;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (wrote >= cap) {
				return 0;
			}
			out[wrote++] = (unsigned char)(held >> bits);
		}
	}
	/* Its END line reached, or what was read is half a certificate. */
	return at < end ? wrote : 0;
}

int ncfg_login_certificate_set(const char *socket, const char *principal, const char *print,
    const char *label, char *err, size_t err_size)
{
	char who[LOGIN_ESCAPED(NCFG_LOGIN_PRINCIPAL_MAX)];
	char what[LOGIN_ESCAPED(NCFG_LOGIN_LABEL_MAX)];
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[512];
	int  length = -1;

	if (strlen(label) > NCFG_LOGIN_LABEL_MAX) {
		say(err, err_size, "a device's name is at most %u bytes", NCFG_LOGIN_LABEL_MAX);
		return 0;
	}
	if (ncfg_fuzznet_escape(principal, who, sizeof(who)) &&
	    ncfg_fuzznet_escape(label, what, sizeof(what))) {
		length = snprintf(line, sizeof(line), "set login-certificate %s %s%s%s", who, print,
		    what[0] ? " " : "", what);
	}
	if (length < 0 || (size_t)length >= sizeof(line) - 1u) {
		say(err, err_size, "that certificate does not fit in a request to fuzznet");
		return 0;
	}
	return login_ask(socket, line, reply, sizeof(reply), err, err_size);
}

int ncfg_login_certificate_remove(const char *socket, const char *print, char *err,
    size_t err_size)
{
	char line[128];
	char reply[512];

	(void)snprintf(line, sizeof(line), "remove login-certificate %.64s", print);
	return login_ask(socket, line, reply, sizeof(reply), err, err_size);
}

int ncfg_login_let_prove(const char *socket, char *err, size_t err_size)
{
	static const char setting[] = "setting estate auth/method/" LOGIN_AUDIENCE;
	char              line[96];
	char              reply[512];

	(void)snprintf(line, sizeof(line), "get %s", setting);
	if (!login_ask(socket, line, reply, sizeof(reply), err, err_size)) {
		return -1;
	}
	if (strncmp(reply, "ok absent", 9u) != 0) {
		return 0;
	}
	(void)snprintf(line, sizeof(line), "set %s mschap", setting);
	return login_ask(socket, line, reply, sizeof(reply), err, err_size) ? 1 : -1;
}

int ncfg_login_set(const char *socket, const char *principal, const char *attributes, char *err,
    size_t err_size)
{
	char ignored[8];

	/* Before the login and its password, as what PEAP needs is made when the
	 * password is set. Whoever may keep logins and not the estate's settings
	 * leaves it to the daemon, which does it for an access point. */
	(void)ncfg_login_let_prove(socket, ignored, sizeof(ignored));
	char who[LOGIN_ESCAPED(NCFG_LOGIN_PRINCIPAL_MAX)];
	char what[LOGIN_ESCAPED(NCFG_LOGIN_ATTRIBUTES_MAX)];
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[512];
	int  length = -1;

	if (ncfg_fuzznet_escape(principal, who, sizeof(who)) &&
	    ncfg_fuzznet_escape(attributes, what, sizeof(what))) {
		length = snprintf(line, sizeof(line), "set login " LOGIN_AUDIENCE " %s%s%s", who,
		    what[0] ? " " : "", what);
	}
	if (length < 0 || (size_t)length >= sizeof(line) - 1u) {
		say(err, err_size, "that login does not fit in a request to fuzznet");
		return 0;
	}
	return login_ask(socket, line, reply, sizeof(reply), err, err_size);
}

/* `VERB PRINCIPAL PASSWORD` into `line`, the caller's to wipe. */
static int login_password_line(const char *verb, const char *principal, const char *password,
    char *line, size_t line_size, char *err, size_t err_size)
{
	char         who[LOGIN_ESCAPED(NCFG_LOGIN_PRINCIPAL_MAX)];
	char         secret[LOGIN_ESCAPED(NCFG_LOGIN_PASSWORD_MAX)];
	const size_t given = strlen(password);
	int          length = -1;

	if (given == 0u || given > NCFG_LOGIN_PASSWORD_MAX) {
		say(err, err_size, "a password is 1 to %u bytes", NCFG_LOGIN_PASSWORD_MAX);
		return 0;
	}
	if (ncfg_fuzznet_escape(principal, who, sizeof(who)) &&
	    ncfg_fuzznet_escape(password, secret, sizeof(secret))) {
		length = snprintf(line, line_size, "%s %s %s", verb, who, secret);
	}
	ncfg_fuzznet_wipe(secret, sizeof(secret));
	if (length < 0 || (size_t)length >= line_size - 1u) {
		ncfg_fuzznet_wipe(line, line_size);
		say(err, err_size, "that name and password together do not fit in a request to fuzznet");
		return 0;
	}
	return 1;
}

int ncfg_login_password(const char *socket, const char *principal, const char *password,
    char *err, size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[512];
	int  kept;

	if (!login_password_line("set login-password", principal, password, line, sizeof(line), err,
	        err_size)) {
		return 0;
	}
	kept = login_ask(socket, line, reply, sizeof(reply), err, err_size);
	ncfg_fuzznet_wipe(line, sizeof(line));
	return kept;
}

int ncfg_login_remove(const char *socket, const char *principal, char *err, size_t err_size)
{
	char who[LOGIN_ESCAPED(NCFG_LOGIN_PRINCIPAL_MAX)];
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[512];

	if (!ncfg_fuzznet_escape(principal, who, sizeof(who))) {
		say(err, err_size, "that login does not fit in a request to fuzznet");
		return 0;
	}
	(void)snprintf(line, sizeof(line), "remove login " LOGIN_AUDIENCE " %s", who);
	return login_ask(socket, line, reply, sizeof(reply), err, err_size);
}

/* `ok admit PRINCIPAL SOURCE DECIDER ATTRIBUTES`, with PROOF after it for a
 * challenge, or `ok refuse WHY DECIDER`. */
static int login_verdict(const char *reply, int challenged, ncfg_login_verdict_t *verdict,
    char *err, size_t err_size)
{
	const char  *word[6];
	size_t       length[6];
	const char  *at;
	size_t       words = 0;
	const size_t whole = challenged ? 6u : 5u;

	for (at = reply + 2; *at == ' ' && words < 6u; words++) {
		word[words] = ++at;
		length[words] = strcspn(at, " ");
		at += length[words];
	}
	if (words == whole && *at == '\0' && length[0] == 5u && memcmp(word[0], "admit", 5u) == 0 &&
	    login_word(word[1], length[1], verdict->principal, sizeof(verdict->principal)) &&
	    login_word(word[2], length[2], verdict->source, sizeof(verdict->source)) &&
	    login_word(word[4], length[4], verdict->words, sizeof(verdict->words)) &&
	    (!challenged || (length[5] == 32u && strspn(word[5], "0123456789abcdefABCDEF") == 32u))) {
		if (challenged) {
			memcpy(verdict->proof, word[5], 32u);
			verdict->proof[32] = '\0';
		}
		verdict->admit = 1;
		return 1;
	}
	if (words == 3u && *at == '\0' && length[0] == 6u && memcmp(word[0], "refuse", 6u) == 0 &&
	    login_word(word[1], length[1], verdict->words, sizeof(verdict->words))) {
		return 1;
	}
	memset(verdict, 0, sizeof(*verdict));
	say(err, err_size, "fuzznet's verdict was not one: %.80s", challenged ? "" : reply);
	return 0;
}

/*
 * How long a verdict is waited for, whatever the time goes on: a host that
 * decides being busy, or one that is gone before fuzznet, after 3 s, asks the
 * next. Inside the 10 s FreeRADIUS gives a program. At 2.5 s a login failed
 * with the first of two such hosts switched off and the second there.
 */
#define LOGIN_VERDICT_MS 9000

static long login_clock_ms(void)
{
	struct timespec now = { 0, 0 };

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (long)now.tv_sec * 1000L + now.tv_nsec / 1000000L;
}

/* `ok busy SECONDS DECIDER`: waited out, 1 to ask again; 0 for any other
 * answer, and -1 where that is longer than there is until `until`. */
static int login_busy(const char *reply, long until, char *err, size_t err_size)
{
	struct timespec pause = { 0, 0 };
	unsigned long   seconds;

	if (strncmp(reply, "ok busy ", 8u) != 0) {
		return 0;
	}
	seconds = strtoul(reply + 8, NULL, 10);
	if (!seconds) {
		seconds = 1u;
	}
	if (seconds > LOGIN_VERDICT_MS / 1000u ||
	    login_clock_ms() + (long)seconds * 1000L >= until) {
		say(err, err_size, "whoever decides logins is busy: ask again in %lu s", seconds);
		return -1;
	}
	pause.tv_sec = (time_t)seconds;
	(void)nanosleep(&pause, NULL);
	return 1;
}

static int login_decide_line(const char *socket, const char *line, int challenged,
    ncfg_login_verdict_t *verdict, char *err, size_t err_size)
{
	const long until = login_clock_ms() + LOGIN_VERDICT_MS;
	char       reply[1024];
	int        busy;

	memset(verdict, 0, sizeof(*verdict));
	do {
		const long left = until - login_clock_ms();

		if (!login_ask_for(socket, line, left > 1L ? (int)left : 1, reply, sizeof(reply), err,
		        err_size)) {
			return 0;
		}
		busy = login_busy(reply, until, err, err_size);
	} while (busy > 0);
	return busy == 0 && login_verdict(reply, challenged, verdict, err, err_size);
}

int ncfg_login_decide(const char *socket, const char *principal, const char *password,
    ncfg_login_verdict_t *verdict, char *err, size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	int  decided;

	memset(verdict, 0, sizeof(*verdict));
	if (!login_password_line("ask login " LOGIN_AUDIENCE " password", principal, password, line,
	        sizeof(line), err, err_size)) {
		return 0;
	}
	decided = login_decide_line(socket, line, 0, verdict, err, err_size);
	ncfg_fuzznet_wipe(line, sizeof(line));
	return decided;
}

int ncfg_login_decide_certificate(const char *socket, const char *print,
    ncfg_login_verdict_t *verdict, char *err, size_t err_size)
{
	char line[128];

	(void)snprintf(line, sizeof(line), "ask login " LOGIN_AUDIENCE " certificate %.64s", print);
	return login_decide_line(socket, line, 0, verdict, err, err_size);
}

int ncfg_login_decide_challenge(const char *socket, const char *principal, const char *challenge,
    const char *answer, ncfg_login_verdict_t *verdict, char *err, size_t err_size)
{
	static const char hex[] = "0123456789abcdefABCDEF";
	char              who[LOGIN_ESCAPED(NCFG_LOGIN_PRINCIPAL_MAX)];
	char              line[NCFG_FUZZNET_REQUEST_MAX];
	char              digits[66]; /* both, in the one spelling fuzznet takes */
	size_t            at;

	memset(verdict, 0, sizeof(*verdict));
	if (strlen(challenge) != 16u || strspn(challenge, hex) != 16u || strlen(answer) != 48u ||
	    strspn(answer, hex) != 48u || !ncfg_fuzznet_escape(principal, who, sizeof(who))) {
		say(err, err_size, "that is no MSCHAPv2 challenge and its answer");
		return 0;
	}
	for (at = 0; at < 16u; at++) {
		digits[at] = (char)tolower((unsigned char)challenge[at]);
	}
	digits[at] = ' ';
	for (at = 0; at < 48u; at++) {
		digits[17u + at] = (char)tolower((unsigned char)answer[at]);
	}
	digits[65] = '\0';
	(void)snprintf(line, sizeof(line), "ask login " LOGIN_AUDIENCE " challenge %s mschap %s", who,
	    digits);
	return login_decide_line(socket, line, 1, verdict, err, err_size);
}

int ncfg_login_authorities(const char *socket, ncfg_login_authority_t **out, size_t *count,
    size_t *counted, char *err, size_t err_size)
{
	static const char hex[] = "0123456789abcdef";
	login_rows_t      rows = { NULL, 0 };
	char              reply[4096];
	const char       *at;
	char             *end;

	*out = NULL;
	*count = 0;
	*counted = 0;
	if (!login_ask(socket, "list login-authority " LOGIN_AUDIENCE, reply, sizeof(reply), err,
	        err_size)) {
		return 0;
	}
	*counted = strtoul(reply + 2, &end, 10);
	for (at = end; *at == ' ';) {
		ncfg_login_authority_t *one;
		const size_t            host = strspn(++at, hex);
		const size_t            how = at[host] == ',' ? strcspn(at + host + 1u, " ") : 0u;

		one = host == 64u && how && how < sizeof(one->how) ? login_row(&rows, sizeof(*one)) : NULL;
		if (!one) {
			free(rows.items);
			say(err, err_size, "fuzznet named an authority this netcfgd cannot read");
			return 0;
		}
		memcpy(one->host, at, host);
		memcpy(one->how, at + host + 1u, how);
		at += host + 1u + how;
	}
	*out = rows.items;
	*count = rows.count;
	return 1;
}

int ncfg_login_authority_at_hand(const ncfg_login_authority_t *authorities, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(authorities[at].how, "here") == 0 ||
		    strcmp(authorities[at].how, "answers") == 0) {
			return 1;
		}
	}
	return 0;
}

int ncfg_login_authority_add(const char *socket, const char *host, char *err, size_t err_size)
{
	char why[256] = "";
	char line[128];
	char reply[512];
	int  silent = 0;

	if (strlen(host) != 64u || strspn(host, "0123456789abcdef") != 64u) {
		say(err, err_size, "a host is its key, 64 lower-case hex digits");
		return 0;
	}
	(void)snprintf(line, sizeof(line), "grant auth " LOGIN_AUDIENCE " %s", host);
	if (!ncfg_fuzznet_ask(socket, line, reply, sizeof(reply), LOGIN_WAIT_MS, &silent, why,
	        sizeof(why))) {
		say(err, err_size, "%s", why[0] ? why : "the daemon's fuzznet node did not answer");
		return 0;
	}
	if (strncmp(reply, "ok", 2u) == 0) {
		return 1;
	}
	/* Who may check every password is the estate's root's to say, whatever tier
	 * netcfgd gives whoever asks. */
	if (strncmp(reply, "denied", 6u) == 0) {
		say(err, err_size, "only the user netcfgd runs as may name who checks passwords: run this "
		    "as root");
		return 0;
	}
	say(err, err_size, "fuzznet refused: %s%s", strncmp(reply, "error ", 6u) == 0 ? reply + 6 : reply,
	    strstr(reply, "root") ? " (run it on a host that holds the estate's root)" : "");
	return 0;
}

/* ------------------------------------------------------------------------ *
 * Visiting (project.md 10.1049)
 * ------------------------------------------------------------------------ */

int ncfg_visited_by_key(const ncfg_visited_t *row)
{
	return strncmp(row->principal, "fuzznet:", 8u) == 0;
}

/* One line to this user's host, its `ok` or why not. `line` may hold a password
 * and is wiped by whoever made it. */
static int visit_ask(const char *socket, const char *line, char *reply, size_t reply_size,
    char *err, size_t err_size)
{
	char why[256] = "";
	int  silent = 0;

	if (!ncfg_fuzznet_ask(socket, line, reply, reply_size, 5000, &silent, why, sizeof(why))) {
		say(err, err_size, "this user's host did not answer: %s", why);
		return 0;
	}
	if (strncmp(reply, "ok", 2u) != 0 || (reply[2] != ' ' && reply[2] != '\0')) {
		say(err, err_size, "%s", strncmp(reply, "error ", 6u) == 0 ? reply + 6 : reply);
		return 0;
	}
	return 1;
}

int ncfg_visit_begin(const char *socket, const char *code, const char *principal,
    const char *password, char host[NCFG_FUZZNET_KEY_TEXT], char *err, size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX + 1u];
	char who[3u * NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char word[3u * 128u + 1u];
	char reply[1024] = "";
	int  length;
	int  begun = 0;

	host[0] = '\0';
	if (!code || !code[0] || strpbrk(code, " \t\r\n")) {
		say(err, err_size, "a machine is its code, one word, or its key");
		return 0;
	}
	if (!principal) {
		length = snprintf(line, sizeof(line), "add visit %s key", code);
	} else if (!password || !password[0]) {
		say(err, err_size, "a name is logged in with its password");
		return 0;
	} else if (!ncfg_fuzznet_escape(principal, who, sizeof(who)) ||
	           !ncfg_fuzznet_escape(password, word, sizeof(word))) {
		ncfg_fuzznet_wipe(word, sizeof(word));
		say(err, err_size, "that name or password is longer than a login takes");
		return 0;
	} else {
		length = snprintf(line, sizeof(line), "add visit %s %s %s", code, who, word);
		ncfg_fuzznet_wipe(word, sizeof(word));
	}
	if (length <= 0 || (size_t)length >= sizeof(line)) {
		say(err, err_size, "that code is too long to be one");
	} else if (visit_ask(socket, line, reply, sizeof(reply), err, err_size)) {
		begun = strlen(reply) >= 67u && strspn(reply + 3, "0123456789abcdef") == 64u;
		if (begun) {
			(void)snprintf(host, NCFG_FUZZNET_KEY_TEXT, "%.64s", reply + 3);
		} else {
			say(err, err_size, "this user's host did not say which machine that is: %.80s", reply);
		}
	}
	/* fuzznet's words for this are its own grammar's. */
	if (!begun && strncmp(reply, "malformed", 9u) == 0) {
		say(err, err_size, "that is no such code: it goes in whole, as the other machine gave it");
	}
	ncfg_fuzznet_wipe(line, sizeof(line));
	return begun;
}

/* The next field of a row, to its comma or its end. */
static const char *visit_field(const char **at, const char *end, size_t *length)
{
	const char *field = *at;
	const char *comma = field < end ? memchr(field, ',', (size_t)(end - field)) : NULL;

	*length = (size_t)((comma ? comma : end) - field);
	*at = comma ? comma + 1 : end;
	return field;
}

/*
 * Every row of `list WHAT`, page by page (`ok FROM SHOWN MORE` and the rows), to
 * `row`, which answers 0 for one that cannot be read. Bounded: a page that does
 * not move on ends it.
 */
static int visit_pages(const char *socket, const char *what,
    int (*row)(void *context, const char *at, const char *end), void *context, char *err,
    size_t err_size)
{
	char     reply[4096];
	unsigned from = 0;
	unsigned pages;

	for (pages = 0; pages < 256u; pages++) {
		char          line[48];
		const char   *at;
		const char   *end;
		unsigned long here;
		unsigned long shown;
		unsigned long more;
		int           used = 0;

		(void)snprintf(line, sizeof(line), "list %s %u", what, from);
		if (!visit_ask(socket, line, reply, sizeof(reply), err, err_size)) {
			return 0;
		}
		if (sscanf(reply, "ok %lu %lu %lu%n", &here, &shown, &more, &used) != 3 || here != from) {
			say(err, err_size, "this user's host's list is not one: %.80s", reply);
			return 0;
		}
		end = reply + strcspn(reply, "\r\n");
		for (at = reply + used; at < end;) {
			const char *stop;

			if (*at == ' ') {
				at++;
				continue;
			}
			stop = memchr(at, ' ', (size_t)(end - at));
			stop = stop ? stop : end;
			if (!row(context, at, stop)) {
				say(err, err_size, "a row of this user's host's list cannot be read: %.*s",
				    (int)(stop - at > 80 ? 80 : stop - at), at);
				return 0;
			}
			at = stop;
		}
		if (more == 0u || shown == 0u) {
			return 1;
		}
		from += (unsigned)shown;
	}
	return 1;
}

typedef struct {
	const char        *host;
	ncfg_visit_state_t newest;
	unsigned long      in_s;
	int                found;
	int                asking;
} visit_look_t;

/* `HOST,PRINCIPAL,WHERE:PORT,STATE,AUDIENCE,IN,QUIET` */
static int visit_state_row(void *context, const char *at, const char *end)
{
	visit_look_t *look = context;
	size_t        length;
	const char   *field = visit_field(&at, end, &length);
	int           state = NCFG_VISIT_SILENT;
	unsigned long in_s;

	if (length != 64u) {
		return 0;
	}
	if (strncmp(field, look->host, 64u) != 0) {
		return 1;
	}
	(void)visit_field(&at, end, &length);
	(void)visit_field(&at, end, &length);
	field = visit_field(&at, end, &length);
	if (length == 2u && strncmp(field, "in", 2u) == 0) {
		state = NCFG_VISIT_IN;
	} else if (length == 6u && strncmp(field, "asking", 6u) == 0) {
		state = NCFG_VISIT_ASKING;
	} else if (length == 7u && strncmp(field, "refused", 7u) == 0) {
		state = NCFG_VISIT_REFUSED;
	} else if (length > 4u && strncmp(field, "busy", 4u) == 0) {
		state = NCFG_VISIT_BUSY;
	}
	(void)visit_field(&at, end, &length);
	field = visit_field(&at, end, &length);
	in_s = length ? strtoul(field, NULL, 10) : 0u;
	/* Two at one machine, one coming in and an older one: the one asking is
	 * not over, and after it the newest speaks for both. */
	look->asking |= state == NCFG_VISIT_ASKING;
	if (!look->found || in_s <= look->in_s) {
		look->newest = (ncfg_visit_state_t)state;
		look->in_s = in_s;
	}
	look->found = 1;
	return 1;
}

int ncfg_visit_state(const char *socket, const char *host, ncfg_visit_state_t *state, char *err,
    size_t err_size)
{
	visit_look_t look;

	memset(&look, 0, sizeof(look));
	look.host = host;
	*state = NCFG_VISIT_OVER;
	if (!host || strlen(host) != 64u) {
		say(err, err_size, "a machine is its key, 64 hex digits");
		return 0;
	}
	if (!visit_pages(socket, "visit", visit_state_row, &look, err, err_size)) {
		return 0;
	}
	*state = look.asking ? NCFG_VISIT_ASKING : look.found ? look.newest : NCFG_VISIT_OVER;
	return 1;
}

const char *ncfg_visit_why(ncfg_visit_state_t state)
{
	switch (state) {
	case NCFG_VISIT_REFUSED:
		return "not let in: that machine takes no such name and password, or no visit by your "
		       "own key";
	case NCFG_VISIT_BUSY:
		return "too many are at that machine's door: try again shortly";
	case NCFG_VISIT_SILENT:
		return "that machine did not answer: it is off, out of reach, lets nobody visit, or its "
		       "code was changed";
	case NCFG_VISIT_OVER:
		return "the visit ended: nothing was asked for a while, or that machine ended it";
	case NCFG_VISIT_ASKING:
	case NCFG_VISIT_IN:
	default:
		return "";
	}
}

int ncfg_visit_leave(const char *socket, const char *host, char *err, size_t err_size)
{
	char line[96];
	char reply[256];

	(void)snprintf(line, sizeof(line), "remove visit %.64s", host);
	return visit_ask(socket, line, reply, sizeof(reply), err, err_size);
}

typedef struct {
	ncfg_visited_t *rows;
	size_t          cap;
	size_t         *count;
} visited_into_t;

/* `HOST,PRINCIPAL,WHERE:PORT,AT,NAME` */
static int visited_row(void *context, const char *at, const char *end)
{
	visited_into_t *into = context;
	ncfg_visited_t *row;
	const char     *field;
	size_t          length;

	if (*into->count >= into->cap) {
		return 1;
	}
	row = &into->rows[*into->count];
	memset(row, 0, sizeof(*row));
	field = visit_field(&at, end, &length);
	if (length != 64u || strspn(field, "0123456789abcdef") < 64u) {
		return 0;
	}
	memcpy(row->host, field, 64u);
	field = visit_field(&at, end, &length);
	if (!login_word(field, length, row->principal, sizeof(row->principal))) {
		return 0;
	}
	field = visit_field(&at, end, &length);
	if (!login_word(field, length, row->where, sizeof(row->where))) {
		return 0;
	}
	(void)visit_field(&at, end, &length);
	field = visit_field(&at, end, &length);
	if (!login_word(field, length, row->name, sizeof(row->name))) {
		return 0;
	}
	(*into->count)++;
	return 1;
}

int ncfg_visited_list(const char *socket, ncfg_visited_t *rows, size_t cap, size_t *count,
    char *err, size_t err_size)
{
	visited_into_t into = { rows, cap, count };

	*count = 0;
	return visit_pages(socket, "visited", visited_row, &into, err, err_size);
}

int ncfg_visited_name(const char *socket, const char *host, const char *name, char *err,
    size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char word[3u * 64u + 1u] = "";
	char reply[256];

	if (name && (strlen(name) > 64u || !ncfg_fuzznet_escape(name, word, sizeof(word)))) {
		say(err, err_size, "a machine's name is at most 64 characters");
		return 0;
	}
	(void)snprintf(line, sizeof(line), "set visited %.64s%s%s", host, word[0] ? " " : "", word);
	return visit_ask(socket, line, reply, sizeof(reply), err, err_size);
}

int ncfg_visited_forget(const char *socket, const char *host, char *err, size_t err_size)
{
	char line[96];
	char reply[256];

	(void)snprintf(line, sizeof(line), "remove visited %.64s", host);
	return visit_ask(socket, line, reply, sizeof(reply), err, err_size);
}

int ncfg_visited_find(const ncfg_visited_t *rows, size_t count, const char *text, size_t *at)
{
	const size_t length = strlen(text);
	const int    hex = length >= 4u && strspn(text, "0123456789abcdef") == length;
	size_t       row;
	int          by_key;

	/* The name first: it is this user's own word, and one that happens to read
	 * as the start of a key was still meant as the name. */
	for (by_key = 0; by_key <= hex; by_key++) {
		int found = 0;

		for (row = 0; row < count; row++) {
			if (by_key ? strncmp(rows[row].host, text, length) == 0
			           : rows[row].name[0] && strcasecmp(rows[row].name, text) == 0) {
				*at = row;
				found++;
			}
		}
		if (found) {
			return found == 1 ? 1 : -1;
		}
	}
	return 0;
}
