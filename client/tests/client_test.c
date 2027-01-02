/*
 * client_test.c -- the reader and the connection, checked against real bytes.
 *
 * THE FIXTURE IS NOT A FIXTURE
 *   Every line of doc/schema/socket.json is fed to the reader. That file is
 *   the daemon's own frozen witness -- `make schema-bless` moves it and a
 *   change to it is a change somebody reviews -- so this is not a copy of what
 *   netcfgd sends, it is what netcfgd sends. A fixture written by hand to match
 *   would agree with itself and prove nothing, which is the mistake the sibling
 *   project records having made in its own wire tests.
 *
 *   It also means this test goes red when the protocol changes, which is the
 *   point: a second implementation of a pinned surface should find out at build
 *   time, not on somebody's laptop.
 *
 * THE CONNECTION IS A REAL SOCKET
 *   A fake daemon on a real AF_UNIX socket, answering in pieces chosen to be
 *   awkward: a reply split across two writes, and two replies in one. Both are
 *   things a real daemon does and both are where a hand-written line reader
 *   goes wrong.
 */
#include "../ncfg_client.h"
#include "../ncfg_fuzznet.h"
#include "../ncfg_json.h"
#include "../ncfg_ovpn.h"
#include "../ncfg_eap_config.h"
#include "../ncfg_wgadd.h"
#include "../ncfg_wgquick.h"
#include "../ncfg_wifi_code.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void ok(const char *what, int condition, const char *detail)
{
	if (condition) {
		printf("ok   %s\n", what);
		return;
	}
	printf("FAIL %s\n", what);
	if (detail && *detail) {
		printf("       %s\n", detail);
	}
	failures++;
}

/* Where a test socket goes, and whether it fits.
 *
 * `TMPDIR` for the reason every live script takes it: a suite that can only
 * run in one directory cannot run beside anything else, and a full `/tmp`
 * stopped this binary along with the rest.
 *
 * The length check is the half that is not optional. `snprintf` truncates
 * silently, and a truncated unix socket path is not an error -- it is a
 * *different* path, which two of these could then quietly share. The
 * hardcoded `/tmp` this replaces always fit, so nothing here had ever needed
 * to look; a `TMPDIR` an operator chose is not under that guarantee, and
 * `sun_path` is 108 bytes on Linux and smaller on other systems.
 *
 * Returns 0 and reports its own failure when the path will not fit.
 */
static int socket_path(char *path, size_t path_size, const char *what, int serial)
{
	const char *dir = getenv("TMPDIR");
	if (dir == NULL || *dir == '\0') {
		dir = "/tmp";
	}

	int wanted;
	if (serial < 0) {
		wanted = snprintf(path, path_size, "%s/ncfg-client-test-%d.sock", dir,
		                  (int)getpid());
	} else {
		wanted = snprintf(path, path_size, "%s/ncfg-client-test-%d-%d.sock", dir,
		                  (int)getpid(), serial);
	}
	if (wanted < 0 || (size_t)wanted >= path_size) {
		ok(what, 0, "TMPDIR is too long to hold a unix socket address");
		return 0;
	}
	return 1;
}

static void equals(const char *what, const char *actual, const char *expected)
{
	if (actual && strcmp(actual, expected) == 0) {
		printf("ok   %s\n", what);
		return;
	}
	printf("FAIL %s\n", what);
	printf("       expected: %s\n", expected);
	printf("       actual:   %s\n", actual ? actual : "(null)");
	failures++;
}

/* ------------------------------------------------------------------ reader */

static void reader_accepts_the_witness(const char *path)
{
	FILE *file = fopen(path, "r");
	if (!file) {
		printf("FAIL the witness at %s can be read\n", path);
		failures++;
		return;
	}

	char line[65536];
	unsigned parsed = 0;
	unsigned tagged = 0;
	unsigned refused = 0;
	char first_refusal[NCFG_ERROR_MAX] = "";

	while (fgets(line, sizeof(line), file)) {
		size_t length = strlen(line);
		while (length && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
			length--;
		}
		if (!length || line[0] == '#') {
			continue; /* the witness carries comments for its readers */
		}

		char err[NCFG_ERROR_MAX];
		ncfg_json_doc_t *doc = ncfg_json_parse(line, length, err, sizeof(err));
		if (!doc) {
			if (!refused) {
				/* Both halves are bounded, and the message's bound is
				 * what leaves room for the line: err is allowed to
				 * fill the whole buffer on its own, and then the
				 * ": " that says which line it was about is what
				 * gets cut. */
				snprintf(first_refusal, sizeof(first_refusal), "%.320s: %.120s",
				     err, line);
			}
			refused++;
			continue;
		}
		parsed++;

		/* Three kinds, and knowing which is the first thing any caller
		 * does. The third was a surprise: the witness pins `event`
		 * payloads on their own as well as wrapped, because a monitor
		 * stream carries them inside `{"response":"event",...}` and the
		 * payload is its own frozen shape. A client that only knew the
		 * two would read a stream and find nothing it recognised. */
		uint32_t root = ncfg_json_root(doc);
		if (ncfg_json_member(doc, root, "request") != NCFG_JSON_NONE ||
		    ncfg_json_member(doc, root, "response") != NCFG_JSON_NONE ||
		    ncfg_json_member(doc, root, "event") != NCFG_JSON_NONE) {
			tagged++;
		}
		ncfg_json_free(doc);
	}
	fclose(file);

	ok("every line of the socket witness parses", refused == 0, first_refusal);
	ok("and there were lines to parse, so this is not vacuous", parsed > 20, NULL);
	if (parsed != tagged) {
		char detail[128];
		snprintf(detail, sizeof(detail), "%u of %u lines are none of the three",
		     parsed - tagged, parsed);
		    ok("and each is a request, a response or an event", 0, detail);
	} else {
		ok("and each is a request, a response or an event", 1, NULL);
	}
}

static void reader_reads_what_it_should(void)
{
	char err[NCFG_ERROR_MAX];
	const char *text =
	    "{\"response\":\"status\",\"links\":[{\"name\":\"eth0\",\"mtu\":1500,"
	    "\"up\":true,\"mac\":null}],\"count\":-2}";
	ncfg_json_doc_t *doc = ncfg_json_parse(text, strlen(text), err, sizeof(err));

	if (!doc) {
		ok("a status parses", 0, err);
		return;
	}
	uint32_t root = ncfg_json_root(doc);
	uint32_t links = ncfg_json_member(doc, root, "links");
	uint32_t first = ncfg_json_at(doc, links, 0);
	char name[32];

	ncfg_json_copy_member(doc, first, "name", name, sizeof(name));
	equals("a nested member reads back", name, "eth0");
	ok("a number reads as an integer",
	   ncfg_json_int(doc, ncfg_json_member(doc, first, "mtu"), -1) == 1500, NULL);
	ok("a negative number too",
	   ncfg_json_int(doc, ncfg_json_member(doc, root, "count"), 0) == -2, NULL);
	ok("a boolean reads back",
	   ncfg_json_bool(doc, ncfg_json_member(doc, first, "up"), 0) == 1, NULL);
	ok("an array knows how long it is", ncfg_json_count(doc, links) == 1u, NULL);

	/* Absent and null are different answers, and netcfgd relies on the
	 * difference: it omits what it has nothing to say about and writes null
	 * where the answer is known to be nothing. */
	ok("null is a value that is present",
	   ncfg_json_member(doc, first, "mac") != NCFG_JSON_NONE &&
	       ncfg_json_type(doc, ncfg_json_member(doc, first, "mac")) == NCFG_JSON_NULL,
	   NULL);
	ok("and an absent member is not",
	   ncfg_json_member(doc, first, "carrier") == NCFG_JSON_NONE, NULL);
	ncfg_json_free(doc);
}

static void reader_unescapes(void)
{
	char err[NCFG_ERROR_MAX];
	/* A tab, a quote, a BMP escape and a surrogate pair -- the last because
	 * an SSID or an interface description may carry one, and half a pair
	 * written out would be invalid UTF-8 that Qt then refuses. */
	const char *text = "{\"s\":\"a\\tb\\\"c\\u00e5\\ud83d\\ude00\"}";
	ncfg_json_doc_t *doc = ncfg_json_parse(text, strlen(text), err, sizeof(err));

	if (!doc) {
		ok("an escaped string parses", 0, err);
		return;
	}
	size_t length = 0;
	const char *value = ncfg_json_string(doc, ncfg_json_member(doc, ncfg_json_root(doc), "s"),
	                     &length);
	const char expected[] = "a\tb\"c\xc3\xa5\xf0\x9f\x98\x80";

	ok("escapes and a surrogate pair come out as UTF-8",
	   value && length == sizeof(expected) - 1u && memcmp(value, expected, length) == 0,
	   value ? value : "(null)");
	ncfg_json_free(doc);
}

static void reader_refuses(void)
{
	static const struct {
		const char *what;
		const char *text;
	} bad[] = {
		{ "trailing data after the value", "{\"a\":1} {\"b\":2}" },
		{ "an unterminated string", "{\"a\":\"x}" },
		{ "an unterminated object", "{\"a\":1" },
		{ "a raw newline in a string", "{\"a\":\"x\ny\"}" },
		{ "an escape JSON does not have", "{\"a\":\"\\q\"}" },
		{ "a lone high surrogate", "{\"a\":\"\\ud83d\"}" },
		{ "a lone low surrogate", "{\"a\":\"\\ude00\"}" },
		{ "a number with a leading zero", "{\"a\":007}" },
		{ "a number that is only a sign", "{\"a\":-}" },
		{ "a member with no name", "{1:2}" },
		{ "a member with no colon", "{\"a\" 1}" },
		{ "a trailing comma", "{\"a\":1,}" },
		{ "a word that is not a literal", "{\"a\":tru}" },
		{ "nothing at all", "" },
	};

	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		char err[NCFG_ERROR_MAX];
		ncfg_json_doc_t *doc = ncfg_json_parse(bad[i].text, strlen(bad[i].text), err,
		                       sizeof(err));
		char what[128];
		snprintf(what, sizeof(what), "refused: %s", bad[i].what);
		if (doc) {
			ok(what, 0, "it was accepted");
			ncfg_json_free(doc);
		} else {
			/* The message has to say something, because a reader that
			 * refuses without saying why turns a protocol change into
			 * an afternoon. */
			ok(what, err[0] != '\0', "refused with no message");
		}
	}

	/* Deeper than the reader goes. Iterative parsing is what stops this
	 * being a stack overflow, and the cap is what stops it being a very long
	 * wait -- so the check is that it is refused rather than that it crashes,
	 * which is not something a test can assert about a crash. */
	char deep[NCFG_JSON_MAX_DEPTH * 2 + 16];
	size_t at = 0;
	for (int i = 0; i < NCFG_JSON_MAX_DEPTH + 2; i++) {
		deep[at++] = '[';
	}
	for (int i = 0; i < NCFG_JSON_MAX_DEPTH + 2; i++) {
		deep[at++] = ']';
	}
	char err[NCFG_ERROR_MAX];
	ncfg_json_doc_t *doc = ncfg_json_parse(deep, at, err, sizeof(err));
	ok("refused: nesting deeper than the reader goes", doc == NULL, "it was accepted");
	ncfg_json_free(doc);
}

static void quoting_escapes_what_it_must(void)
{
	char out[64];

	ncfg_client_quote("eth0", out, sizeof(out));
	equals("a plain name quotes to itself", out, "\"eth0\"");

	/* An interface name or an SSID is not a safe thing to interpolate: the
	 * model says an SSID is arbitrary octets, and a name with a quote in it
	 * would otherwise produce a request that means something else. */
	ncfg_client_quote("ev\"il\\", out, sizeof(out));
	equals("a quote and a backslash are escaped", out, "\"ev\\\"il\\\\\"");

	ncfg_client_quote("a\tb", out, sizeof(out));
	equals("a tab is escaped", out, "\"a\\tb\"");

	ok("a buffer too small writes nothing rather than half a string",
	   ncfg_client_quote("abcdefgh", out, 4) == 0, NULL);
}

/* -------------------------------------------------------------- connection */

/*
 * A fake daemon that answers awkwardly on purpose.
 *
 * The two answers are written in three pieces: half of the first, then the
 * rest of the first *and* all of the second in one write. A reader that
 * assumed one read is one line would pass the first check and lose the second
 * answer entirely.
 */
static void fake_daemon(int fd)
{
	const char *first_half = "{\"response\":\"hello\",\"ver";
	const char *rest_and_second = "sion\":1}\n{\"response\":\"ok\"}\n";
	char scratch[512];

	/* Read the first request, answer in two writes. */
	if (read(fd, scratch, sizeof(scratch)) <= 0) {
		return;
	}
	if (write(fd, first_half, strlen(first_half)) < 0) {
		return;
	}
	usleep(20000);
	if (write(fd, rest_and_second, strlen(rest_and_second)) < 0) {
		return;
	}
	/* The second request arrives after its answer already has. */
	if (read(fd, scratch, sizeof(scratch)) <= 0) {
		return;
	}
	/* Nothing more to send: the second answer is already in the client's
	 * buffer, and a client that dropped it will hang here rather than
	 * quietly passing. */
	usleep(200000);
}

/*
 * A refusal and a dead socket, told apart.
 *
 * WHY THIS EXISTS
 *   A long-running client cannot tell them apart from the error string, and
 *   the difference is the whole of whether to reconnect. netcfgd is restarted
 *   by every package upgrade; the TDE tray tested a pointer for "am I
 *   connected", so an upgrade left it asking on a socket whose other end was
 *   gone -- for ever, since nothing ever closed it -- and reading to its
 *   operator as the program having broken.
 *
 *   The daemon answers the first request with a refusal, which is netcfgd
 *   talking and leaves the connection good. Then it goes away, which is not.
 */
/*
 * A member's name, back out of the reader.
 *
 * WHY THIS EXISTS
 *   The node has carried `key_offset` and `key_length` since the reader was
 *   written and nothing handed the text out, so a caller refusing a member it
 *   did not know could not say which one. Two modules of the C port hit it
 *   within a day and each derived the base of the text by arithmetic on a
 *   member whose value was a string, then proved the derivation before
 *   trusting it. Careful, and neither should have had to be.
 */
static void a_member_can_be_asked_its_own_name(void)
{
	static const char line[] = "{\"response\":\"ok\",\"\":1,\"list\":[7,8]}";
	char err[NCFG_ERROR_MAX];
	ncfg_json_doc_t *doc = ncfg_json_parse(line, strlen(line), err, sizeof(err));
	uint32_t root;
	uint32_t member;
	size_t length = 0;
	const char *name;

	if (!doc) {
		ok("a document with an empty key parses", 0, err);
		return;
	}
	ok("a document with an empty key parses", 1, NULL);
	root = ncfg_json_root(doc);

	member = ncfg_json_member(doc, root, "response");
	name = ncfg_json_key(doc, member, &length);
	ok("a member knows the name it was reached by",
	   name && length == 8u && memcmp(name, "response", 8u) == 0, NULL);

	/* **The empty key is why this is not a length test.** `{"":1}` is valid
	 * JSON, its member is reached by "", and a reader that told "no key" from
	 * "empty key" by the length would call that member nameless. */
	member = ncfg_json_member(doc, root, "");
	name = ncfg_json_key(doc, member, &length);
	ok("and an empty name is a name rather than an absence",
	   name != NULL && length == 0u, NULL);

	/* Reached by position, so there is nothing to give back. */
	member = ncfg_json_at(doc, ncfg_json_member(doc, root, "list"), 1u);
	length = 99u;
	name = ncfg_json_key(doc, member, &length);
	ok("an element of an array has no name", name == NULL && length == 0u, NULL);
	ok("and neither has the root", ncfg_json_key(doc, root, NULL) == NULL, NULL);

	/* The bytes are counted, not terminated: they sit end to end with every
	 * other string in one buffer, so a `strlen` here runs into the next one. */
	name = ncfg_json_key(doc, ncfg_json_member(doc, root, "list"), &length);
	ok("a name is counted rather than terminated",
	   name && length == 4u && memcmp(name, "list", 4u) == 0 && name[4] != '\0', NULL);

	ncfg_json_free(doc);
}

/* One line from `fd`, to its newline, into `line`; its length. */
static size_t read_request(int fd, char *line, size_t size)
{
	size_t have = 0;
	ssize_t n;

	while (have + 1u < size && (have == 0u || line[have - 1u] != '\n') &&
	       (n = read(fd, line + have, size - 1u - have)) > 0) {
		have += (size_t)n;
	}
	line[have] = '\0';
	return have;
}

/* A listening socket at `path`, or -1. */
static int listen_at(const char *path)
{
	struct sockaddr_un address;
	int listener = socket(AF_UNIX, SOCK_STREAM, 0);

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
	if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
	    listen(listener, 4) < 0) {
		if (listener >= 0) {
			close(listener);
		}
		return -1;
	}
	return listener;
}

/*
 * A client on another node with its route fixed (10.1110): asked of the socket
 * it was given, by `askview` where that socket was said to be root's node and
 * by `ask` where not -- decided by the caller, with nothing in this process's
 * record of root's node (it is empty here, so a lookup would say `ask` both
 * times and would not reach this socket at all).
 *
 * HOW IT STOPS: the fake serves one connection per case under `alarm(10)` and
 * exits; the parent waits for it, and removes the socket and directory by name.
 */
static void node_route_fixed(void)
{
	static const char key[] = "abababababababababababababababababababababababababababababababab";
	char  dir[] = "/tmp/ncfg-client-route.XXXXXX";
	char  path[96];
	char  heard[2][256];
	int   via;

	if (!mkdtemp(dir)) {
		ok("a directory for the route test", 0, strerror(errno));
		return;
	}
	snprintf(path, sizeof(path), "%s/fuzznet.sock", dir);
	for (via = 1; via >= 0; via--) {
		char           err[NCFG_ERROR_MAX];
		int            pipe_fd[2];
		int            listener = listen_at(path);
		pid_t          child;
		ncfg_client_t *client;
		ncfg_json_doc_t *doc;

		heard[via][0] = '\0';
		if (listener < 0 || pipe(pipe_fd) != 0) {
			ok("the fake fuzznet for the route listens", 0, strerror(errno));
			break;
		}
		child = fork();
		if (child == 0) {
			char line[256];
			int  fd;

			close(pipe_fd[0]);
			alarm(10);
			fd = accept(listener, NULL, NULL);
			if (fd < 0) {
				_exit(1);
			}
			(void)read_request(fd, line, sizeof(line));
			(void)!write(pipe_fd[1], line, strlen(line));
			(void)!write(fd, "error not this fake's\n", 22u);
			close(fd);
			_exit(0);
		}
		close(listener);
		close(pipe_fd[1]);
		client = ncfg_client_open_at(key, err, sizeof(err));
		ncfg_client_set_route(client, path, via);
		doc = ncfg_client_request(client, "{\"request\":\"show\"}", err, sizeof(err));
		ncfg_json_free(doc);
		ncfg_client_close(client);
		{
			ssize_t got = read(pipe_fd[0], heard[via], sizeof(heard[via]) - 1u);

			heard[via][got > 0 ? got : 0] = '\0';
		}
		close(pipe_fd[0]);
		waitpid(child, NULL, 0);
		unlink(path);
	}
	rmdir(dir);
	ok("a node's fixed route through root's node asks by askview",
	   strncmp(heard[1], "rrpc askview at abababab", 24) == 0, heard[1]);
	ok("a node's fixed route through the person's own host asks by ask",
	   strncmp(heard[0], "rrpc ask at abababab", 20) == 0, heard[0]);
}

/*
 * The status over fuzznet first (doc/journal.md 10.690): beside a control socket
 * at `<run>/netcfgd.sock`, a fuzznet at `<run>/fuzznet.sock` that answers
 * `rrpc status FROM` in pages, and the two statuses say which they are. The
 * fuzznet one is taken; once fuzznet refuses, the control socket's is.
 *
 * HOW IT STOPS: each fake serves a fixed count of connections under
 * `alarm(10)` and exits; the parent waits for both, and removes the two
 * sockets and the directory by name.
 */
static void status_over_fuzznet_first(void)
{
	static const char fuzznet_json[] =
	    "{\"response\":\"status\",\"links\":[],\"said_by\":\"fuzznet\"}";
	char dir[] = "/tmp/ncfg-client-fz.XXXXXX";
	char control[96];
	char fuzznet[96];
	char err[NCFG_ERROR_MAX];
	pid_t control_child;
	pid_t fuzznet_child;
	int control_listener;
	int fuzznet_listener;

	if (!mkdtemp(dir)) {
		ok("a directory for the fuzznet test", 0, strerror(errno));
		return;
	}
	snprintf(control, sizeof(control), "%s/netcfgd.sock", dir);
	snprintf(fuzznet, sizeof(fuzznet), "%s/fuzznet.sock", dir);
	control_listener = listen_at(control);
	fuzznet_listener = listen_at(fuzznet);
	if (control_listener < 0 || fuzznet_listener < 0) {
		ok("the two fake sockets listen", 0, strerror(errno));
		return;
	}

	/* fuzznet: two pages of its status, then a refusal. */
	fuzznet_child = fork();
	if (fuzznet_child == 0) {
		size_t total = strlen(fuzznet_json);
		size_t half = total / 2u;
		int at;

		close(control_listener);
		alarm(10);
		for (at = 0; at < 3; at++) {
			char line[128];
			char page[512];
			char escaped[1400];
			int fd = accept(fuzznet_listener, NULL, NULL);
			size_t from = at == 1 ? half : 0u;
			size_t count = at == 0 ? half : total - half;
			size_t i;
			size_t w = 0;
			int wrote;

			if (fd < 0) {
				_exit(1);
			}
			(void)read_request(fd, line, sizeof(line));
			if (at == 2) {
				(void)!write(fd, "error no procedure status here\n", 31u);
				close(fd);
				continue;
			}
			wrote = snprintf(page, sizeof(page), "ok %zu %zu %zu %016llx\n", total, from,
			                 count,
			                 (unsigned long long)ncfg_status_page_digest(fuzznet_json, total));
			memcpy(page + wrote, fuzznet_json + from, count);
			memcpy(escaped, "ok ", 3u);
			w = 3;
			for (i = 0; i < (size_t)wrote + count; i++) {
				unsigned char c = (unsigned char)page[i];

				if (c <= ' ' || c == '%' || c == ',' || c == 0x7f) {
					w += (size_t)snprintf(escaped + w, sizeof(escaped) - w, "%%%02x", c);
				} else {
					escaped[w++] = (char)c;
				}
			}
			escaped[w++] = '\n';
			(void)!write(fd, escaped, w);
			close(fd);
		}
		_exit(0);
	}
	/* The control socket: one connection, any number of requests. */
	control_child = fork();
	if (control_child == 0) {
		static const char answer[] =
		    "{\"response\":\"status\",\"links\":[],\"said_by\":\"control\"}\n";
		char line[256];
		int fd;

		close(fuzznet_listener);
		alarm(10);
		fd = accept(control_listener, NULL, NULL);
		while (fd >= 0 && read_request(fd, line, sizeof(line)) > 0) {
			(void)!write(fd, answer, strlen(answer));
		}
		_exit(0);
	}
	close(control_listener);
	close(fuzznet_listener);

	ncfg_client_t *client = ncfg_client_open(control, err, sizeof(err));
	ncfg_json_doc_t *first = client ? ncfg_client_status(client, err, sizeof(err)) : NULL;
	size_t length = 0;
	const char *said = first ? ncfg_json_string(first, ncfg_json_member(first,
	                               ncfg_json_root(first), "said_by"), &length) : NULL;
	ok("the status comes over fuzznet first, both pages joined",
	   said && length == 7u && memcmp(said, "fuzznet", 7u) == 0, err);
	ncfg_json_doc_t *second = client ? ncfg_client_status(client, err, sizeof(err)) : NULL;
	said = second ? ncfg_json_string(second, ncfg_json_member(second,
	                    ncfg_json_root(second), "said_by"), &length) : NULL;
	ok("and over the control socket once fuzznet will not answer",
	   said && length == 7u && memcmp(said, "control", 7u) == 0, err);
	if (first) {
		ncfg_json_free(first);
	}
	if (second) {
		ncfg_json_free(second);
	}
	if (client) {
		ncfg_client_close(client);
	}
	waitpid(fuzznet_child, NULL, 0);
	waitpid(control_child, NULL, 0);
	unlink(control);
	unlink(fuzznet);
	rmdir(dir);
}

/* One whole page of `json`, escaped as fuzznet escapes an answer. */
static void fake_page(int fd, const char *json)
{
	char   page[512];
	char   escaped[1400];
	size_t total = strlen(json);
	size_t w = 3;
	size_t i;
	int    wrote = snprintf(page, sizeof(page), "ok %zu 0 %zu %016llx\n", total, total,
	                        (unsigned long long)ncfg_status_page_digest(json, total));

	memcpy(page + wrote, json, total);
	memcpy(escaped, "ok ", 3u);
	for (i = 0; i < (size_t)wrote + total; i++) {
		unsigned char c = (unsigned char)page[i];

		if (c <= ' ' || c == '%' || c == ',' || c == 0x7f) {
			w += (size_t)snprintf(escaped + w, sizeof(escaped) - w, "%%%02x", c);
		} else {
			escaped[w++] = (char)c;
		}
	}
	escaped[w++] = '\n';
	(void)!write(fd, escaped, w);
}

/*
 * A request over fuzznet is never sent twice (0309, 10.712). Taken as `call
 * ask 0 REQUEST` where fuzznet answers; **where it was sent and nothing came
 * back it is an error and the control socket hears nothing**, since the daemon
 * may have run it and an `apply` asked again arms a second window; and only
 * where fuzznet itself refused the call, so that nothing behind it saw the
 * request, does it go to the control socket.
 *
 * HOW IT STOPS: each fake serves a fixed count of connections under `alarm(10)`
 * and exits, the control fake with the count of lines it read as its status.
 */
static void a_request_is_not_sent_twice(void)
{
	char dir[] = "/tmp/ncfg-client-ask.XXXXXX";
	char control[96];
	char fuzznet[96];
	char err[NCFG_ERROR_MAX];
	pid_t control_child;
	pid_t fuzznet_child;
	int control_listener;
	int fuzznet_listener;
	int status = 0;

	if (!mkdtemp(dir)) {
		ok("a directory for the ask test", 0, strerror(errno));
		return;
	}
	snprintf(control, sizeof(control), "%s/netcfgd.sock", dir);
	snprintf(fuzznet, sizeof(fuzznet), "%s/fuzznet.sock", dir);
	control_listener = listen_at(control);
	fuzznet_listener = listen_at(fuzznet);
	if (control_listener < 0 || fuzznet_listener < 0) {
		ok("the two fake sockets listen", 0, strerror(errno));
		return;
	}
	fuzznet_child = fork();
	if (fuzznet_child == 0) {
		char line[256];
		int  wanted = 0;
		int  at;

		close(control_listener);
		alarm(10);
		for (at = 0; at < 3; at++) {
			int fd = accept(fuzznet_listener, NULL, NULL);

			if (fd < 0) {
				_exit(1);
			}
			(void)read_request(fd, line, sizeof(line));
			if (at == 0) {
				wanted = strncmp(line, "rrpc ask 0 {\"request\":\"plan\"}", 29u) == 0;
				fake_page(fd, "{\"response\":\"plan\",\"said_by\":\"fuzznet\"}");
			} else if (at == 2) {
				(void)!write(fd, "error no procedure ask here\n", 28u);
			}
			close(fd); /* the second: taken, and never answered */
		}
		_exit(wanted ? 0 : 2);
	}
	control_child = fork();
	if (control_child == 0) {
		static const char answer[] = "{\"response\":\"plan\",\"said_by\":\"control\"}\n";
		char line[256];
		int  lines = 0;
		int  clients;

		close(fuzznet_listener);
		alarm(10);
		for (clients = 0; clients < 2; clients++) {
			int fd = accept(control_listener, NULL, NULL);

			while (fd >= 0 && read_request(fd, line, sizeof(line)) > 0) {
				lines++;
				(void)!write(fd, answer, strlen(answer));
			}
			close(fd);
		}
		_exit(lines);
	}
	close(control_listener);
	close(fuzznet_listener);

	ncfg_client_t *client = ncfg_client_open(control, err, sizeof(err));
	ncfg_json_doc_t *plan = client ? ncfg_client_plan(client, err, sizeof(err)) : NULL;
	size_t length = 0;
	const char *said = plan ? ncfg_json_string(plan, ncfg_json_member(plan, ncfg_json_root(plan),
	                              "said_by"), &length) : NULL;
	ok("a request goes over fuzznet where it answers",
	   said && length == 7u && memcmp(said, "fuzznet", 7u) == 0, err);
	if (plan) {
		ncfg_json_free(plan);
	}
	plan = client ? ncfg_client_plan(client, err, sizeof(err)) : NULL;
	ok("sent and unanswered is an error, not a second try on the socket", plan == NULL, err);
	ok("  and marks the client broken", client && ncfg_client_broken(client), "");
	if (plan) {
		ncfg_json_free(plan);
	}
	if (client) {
		ncfg_client_close(client);
	}
	client = ncfg_client_open(control, err, sizeof(err));
	plan = client ? ncfg_client_plan(client, err, sizeof(err)) : NULL;
	said = plan ? ncfg_json_string(plan, ncfg_json_member(plan, ncfg_json_root(plan), "said_by"),
	                               &length) : NULL;
	ok("fuzznet refusing the call sends it to the control socket",
	   said && length == 7u && memcmp(said, "control", 7u) == 0, err);
	if (plan) {
		ncfg_json_free(plan);
	}
	if (client) {
		ncfg_client_close(client);
	}
	waitpid(fuzznet_child, &status, 0);
	ok("the fake fuzznet read `rrpc ask 0 REQUEST`",
	   WIFEXITED(status) && WEXITSTATUS(status) == 0, "");
	waitpid(control_child, &status, 0);
	ok("the control socket heard the one request, and only that",
	   WIFEXITED(status) && WEXITSTATUS(status) == 1, "");
	unlink(control);
	unlink(fuzznet);
	rmdir(dir);
}

/*
 * With no control socket at all, a daemon that answers on fuzznet is reached there
 * (0309), which is the socket's retirement seen from a client. And one that does
 * not is the old sentence, naming the remedy.
 */
static void a_daemon_on_fuzznet_alone_opens(void)
{
	char   dir[] = "/tmp/ncfg-open.XXXXXX";
	char   control[128];
	char   fuzznet[128];
	char   err[NCFG_ERROR_MAX];
	pid_t  child;
	int    listener;
	int    status = 0;

	if (!mkdtemp(dir)) {
		ok("a scratch directory", 0, strerror(errno));
		return;
	}
	snprintf(control, sizeof(control), "%s/netcfgd.sock", dir);
	snprintf(fuzznet, sizeof(fuzznet), "%s/fuzznet.sock", dir);
	ncfg_client_t *client = ncfg_client_open(control, err, sizeof(err));
	ok("no socket of either kind is the sentence naming the remedy",
	   client == NULL && strstr(err, "netcfgd_select.sh netcfgd") != NULL, err);
	if (client) {
		ncfg_client_close(client);
	}
	listener = listen_at(fuzznet);
	if (listener < 0) {
		ok("the fake fuzznet listens", 0, strerror(errno));
		return;
	}
	child = fork();
	if (child == 0) {
		char line[256];

		alarm(10);
		for (int at = 0; at < 3; at++) {
			int fd = accept(listener, NULL, NULL);

			if (fd < 0) {
				_exit(1);
			}
			(void)read_request(fd, line, sizeof(line));
			if (at == 0) {
				(void)!write(fd, "ok served\n", 10u);
			} else if (at == 1) {
				fake_page(fd, "{\"response\":\"plan\",\"said_by\":\"fuzznet\"}");
			} else {
				(void)!write(fd, "error no procedure ask here\n", 28u);
			}
			close(fd);
		}
		_exit(0);
	}
	close(listener);
	client = ncfg_client_open(control, err, sizeof(err));
	ok("a daemon on fuzznet alone opens", client != NULL, err);
	ok("  and leaves no error behind", client == NULL || err[0] == '\0', err);
	ncfg_json_doc_t *plan = client ? ncfg_client_plan(client, err, sizeof(err)) : NULL;
	ok("  and answers over it", plan != NULL, err);
	if (plan) {
		ncfg_json_free(plan);
	}
	plan = client ? ncfg_client_plan(client, err, sizeof(err)) : NULL;
	ok("a refusal with no socket to fall back on is an error", plan == NULL, err);
	ok("  saying fuzznet's words", strstr(err, "no procedure") != NULL, err);
	if (plan) {
		ncfg_json_free(plan);
	}
	if (client) {
		ncfg_client_close(client);
	}
	waitpid(child, &status, 0);
	unlink(fuzznet);
	rmdir(dir);
}

/*
 * A client of another node (10.698): with this user's fuzznetd faked at
 * `$XDG_RUNTIME_DIR/fuzznet/fuzznetd.sock`, a request goes as `rrpc ask at
 * KEY 0 REQUEST` and the node's answer comes back as a document; the client
 * names its node and has no socket path, so nothing can reopen it onto this
 * machine; a fuzznet that answers `error` leaves it broken.
 *
 * HOW IT STOPS: the fake serves two connections under `alarm(10)` and exits;
 * the socket, its directory and the scratch directory are removed by name.
 */
static void a_client_of_another_node(void)
{
	static const char key[] =
	    "abababababababababababababababababababababababababababababababab";
	static const char json[] = "{\"response\":\"modems\",\"modems\":[]}";
	char dir[] = "/tmp/ncfg-client-at.XXXXXX";
	char runtime[64];
	char fuzznet[96];
	char socket_path[128];
	char err[NCFG_ERROR_MAX];
	char *saved = getenv("XDG_RUNTIME_DIR") ? strdup(getenv("XDG_RUNTIME_DIR")) : NULL;
	pid_t child;
	int listener;

	if (!mkdtemp(dir)) {
		ok("a directory for the node test", 0, strerror(errno));
		return;
	}
	snprintf(runtime, sizeof(runtime), "%s", dir);
	snprintf(fuzznet, sizeof(fuzznet), "%s/fuzznet", dir);
	snprintf(socket_path, sizeof(socket_path), "%s/fuzznetd.sock", fuzznet);
	(void)mkdir(fuzznet, 0700);
	listener = listen_at(socket_path);
	if (listener < 0) {
		ok("a fake fuzznetd listens", 0, strerror(errno));
		return;
	}
	child = fork();
	if (child == 0) {
		int at;

		alarm(10);
		for (at = 0; at < 2; at++) {
			char line[600];
			char page[256];
			char escaped[700];
			int fd = accept(listener, NULL, NULL);
			size_t i;
			size_t w = 3;
			int wrote;

			if (fd < 0) {
				_exit(1);
			}
			(void)read_request(fd, line, sizeof(line));
			if (at == 1 || strncmp(line, "rrpc ask at ", 12) != 0 ||
			    strncmp(line + 12, key, 64) != 0) {
				(void)!write(fd, "error no such host\n", 19u);
				close(fd);
				continue;
			}
			wrote = snprintf(page, sizeof(page), "ok %zu 0 %zu %016llx\n", strlen(json),
			                 strlen(json),
			                 (unsigned long long)ncfg_status_page_digest(json, strlen(json)));
			memcpy(page + wrote, json, strlen(json));
			memcpy(escaped, "ok ", 3u);
			for (i = 0; i < (size_t)wrote + strlen(json); i++) {
				unsigned char c = (unsigned char)page[i];

				if (c <= ' ' || c == '%' || c == ',' || c == 0x7f) {
					w += (size_t)snprintf(escaped + w, sizeof(escaped) - w, "%%%02x", c);
				} else {
					escaped[w++] = (char)c;
				}
			}
			escaped[w++] = '\n';
			(void)!write(fd, escaped, w);
			close(fd);
		}
		_exit(0);
	}
	close(listener);
	setenv("XDG_RUNTIME_DIR", runtime, 1);

	ok("a key that is not one is refused when opened",
	   ncfg_client_open_at("not-a-key", err, sizeof(err)) == NULL, NULL);
	ncfg_client_t *client = ncfg_client_open_at(key, err, sizeof(err));
	ok("a client of another node opens without connecting", client != NULL, err);
	if (client) {
		ok("  it names its node, and has no socket path to be reopened onto",
		   ncfg_client_node(client) && strcmp(ncfg_client_node(client), key) == 0 &&
		       strcmp(ncfg_client_socket_path(client), "") == 0, NULL);
		ncfg_json_doc_t *doc = ncfg_client_request(client, "{\"request\":\"modem_list\"}",
		                                           err, sizeof(err));
		ok("  a request is that node's answer, through ask",
		   doc && ncfg_json_string_equals(doc, ncfg_json_member(doc, ncfg_json_root(doc),
		                                  "response"), "modems") && !ncfg_client_broken(client),
		   err);
		if (doc) {
			ncfg_json_free(doc);
		}
		doc = ncfg_client_request(client, "{\"request\":\"modem_list\"}", err, sizeof(err));
		ok("  and a fuzznet that cannot carry it leaves the client broken",
		   doc == NULL && ncfg_client_broken(client), NULL);
		if (doc) {
			ncfg_json_free(doc);
		}
		ncfg_client_close(client);
	}
	waitpid(child, NULL, 0);
	if (saved) {
		setenv("XDG_RUNTIME_DIR", saved, 1);
		free(saved);
	} else {
		unsetenv("XDG_RUNTIME_DIR");
	}
	unlink(socket_path);
	rmdir(fuzznet);
	rmdir(dir);
}

static void a_refusal_is_not_a_dead_socket(void)
{
	struct sockaddr_un address;
	char path[sizeof(address.sun_path)];

	if (!socket_path(path, sizeof(path), "the reconnect test's socket path fits", -2)) {
		return;
	}
	unlink(path);

	int listener = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
	if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
	    listen(listener, 1) < 0) {
		ok("a daemon that will go away can be started", 0, strerror(errno));
		return;
	}

	pid_t child = fork();
	if (child == 0) {
		char scratch[512];
		int fd = accept(listener, NULL, NULL);
		if (fd >= 0) {
			const char *refusal =
			    "{\"response\":\"error\",\"message\":\"you may not\"}\n";
			if (read(fd, scratch, sizeof(scratch)) > 0) {
				(void)!write(fd, refusal, strlen(refusal));
			}
			/* And then it stops, the way a restart stops it -- but
			 * only after taking the next request, so what the client
			 * meets is end of file on the read rather than a write to
			 * a socket nobody holds. Both are a dead transport and
			 * they are different code paths; the other one is what
			 * `gui/tests/reconnect.cpp` produces, by killing a real
			 * daemon. */
			(void)!read(fd, scratch, sizeof(scratch));
			close(fd);
		}
		close(listener);
		_exit(0);
	}

	char err[NCFG_ERROR_MAX];
	ncfg_client_t *client = ncfg_client_open(path, err, sizeof(err));
	if (!client) {
		ok("the client connects to it", 0, err);
		kill(child, SIGTERM);
		waitpid(child, NULL, 0);
		close(listener);
		unlink(path);
		return;
	}
	ok("a fresh connection is not broken", !ncfg_client_broken(client), NULL);

	ncfg_json_doc_t *refused = ncfg_client_hello(client, err, sizeof(err));
	ok("a refusal arrives as an answer", refused != NULL, err);
	if (refused) {
		ncfg_json_free(refused);
	}
	/* **The half that matters.** netcfgd said no, which is netcfgd talking:
	 * a client that reconnected here would open a new socket every time
	 * somebody is told they may not do something. */
	ok("and does not make the connection broken", !ncfg_client_broken(client), NULL);

	/* The daemon has gone. The write may well succeed -- the kernel buffers
	 * it -- and the read is what finds out. */
	ncfg_json_doc_t *gone = ncfg_client_status(client, err, sizeof(err));
	ok("a request after the daemon went away fails", gone == NULL, NULL);
	if (gone) {
		ncfg_json_free(gone);
	}
	ok("and says the connection is broken, which is the cue to reopen",
	   ncfg_client_broken(client), err);

	ncfg_client_close(client);
	kill(child, SIGTERM);
	waitpid(child, NULL, 0);
	close(listener);
	unlink(path);
}

static void connection_reads_lines_however_they_arrive(void)
{
	/* Sized from sun_path rather than from a round number: a path longer
	 * than that cannot be connected to by anybody, so a buffer that could
	 * hold one only makes the truncation harder to see. */
	struct sockaddr_un address;
	char path[sizeof(address.sun_path)];

	if (!socket_path(path, sizeof(path), "the test's own socket path fits an address", -1)) {
		return;
	}
	unlink(path);

	int listener = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
	if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
	    listen(listener, 1) < 0) {
		ok("a fake daemon can be started", 0, strerror(errno));
		return;
	}

	pid_t child = fork();
	if (child == 0) {
		int fd = accept(listener, NULL, NULL);
		if (fd >= 0) {
			fake_daemon(fd);
			close(fd);
		}
		close(listener);
		_exit(0);
	}

	char err[NCFG_ERROR_MAX];
	ncfg_client_t *client = ncfg_client_open(path, err, sizeof(err));
	if (!client) {
		ok("the client connects to it", 0, err);
		kill(child, SIGTERM);
		waitpid(child, NULL, 0);
		unlink(path);
		close(listener);
		return;
	}
	ok("the client connects to it", 1, NULL);

	ncfg_json_doc_t *hello = ncfg_client_hello(client, err, sizeof(err));
	ok("an answer split across two writes is read as one line", hello != NULL, err);
	if (hello) {
		ok("and its contents survive",
		   ncfg_json_string_equals(hello, ncfg_json_member(hello, ncfg_json_root(hello),
		                           "response"),
		               "hello"),
		   NULL);
		ncfg_json_free(hello);
	}

	ncfg_json_doc_t *second = ncfg_client_status(client, err, sizeof(err));
	ok("and a second answer that arrived early is not lost", second != NULL, err);
	if (second) {
		ok("and is the right one",
		   ncfg_json_string_equals(second, ncfg_json_member(second, ncfg_json_root(second),
		                            "response"),
		               "ok"),
		   NULL);
		ncfg_json_free(second);
	}

	ncfg_client_close(client);
	kill(child, SIGTERM);
	waitpid(child, NULL, 0);
	close(listener);
	unlink(path);
}

static void a_refusal_is_an_answer_not_a_failure(void)
{
	char err[NCFG_ERROR_MAX];
	const char *text = "{\"response\":\"error\",\"message\":\"the wifi tier is root's\"}";
	ncfg_json_doc_t *doc = ncfg_json_parse(text, strlen(text), err, sizeof(err));

	if (!doc) {
		ok("an error response parses", 0, err);
		return;
	}
	size_t length = 0;
	const char *message = ncfg_client_error_message(doc, &length);

	ok("a refusal is recognised and its message read",
	   message && length == strlen("the wifi tier is root's") &&
	       memcmp(message, "the wifi tier is root's", length) == 0,
	   message ? message : "(null)");

	ncfg_json_free(doc);

	const char *fine = "{\"response\":\"ok\"}";
	doc = ncfg_json_parse(fine, strlen(fine), err, sizeof(err));
	ok("and a response that is not one is not mistaken for it",
	   doc && ncfg_client_error_message(doc, NULL) == NULL, NULL);
	ncfg_json_free(doc);
}

/* ------------------------------------------------------------------ models
 *
 * The fixtures below are copied out of doc/schema/plan.json and
 * doc/schema/socket.json rather than written to suit the code -- same reason
 * as the witness above, and the same failure mode if they were not: a plan
 * fixture invented here would agree with this implementation about a shape
 * neither of them had checked with the daemon.
 *
 * THE DAEMON IS STAGED, NOT FORKED
 *   These tests listen, connect, accept and write the answers into the socket
 *   before anything asks for them. The connection already has a check that an
 *   answer arriving early is kept, so leaning on that here costs nothing and
 *   buys determinism -- and the monitor check, which has to assert that
 *   *nothing* complete has arrived yet, cannot be sharing a stopwatch with a
 *   child process and still mean anything.
 */

static int listen_somewhere(char *path, size_t path_size)
{
	static int serial;
	struct sockaddr_un address;

	if (!socket_path(path, path_size, "the test's own socket path fits an address",
	                 ++serial)) {
		return -1;
	}
	unlink(path);

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);

	int listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0) {
		return -1;
	}
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
	    listen(listener, 1) < 0) {
		close(listener);
		return -1;
	}
	return listener;
}

static void send_bytes(int fd, const char *text)
{
	if (write(fd, text, strlen(text)) < 0) {
		printf("       (the test's own write failed: %s)\n", strerror(errno));
	}
}

/* What the client put on the wire, as a C string. Nothing here ever blocks:
 * every request checked this way was written before its answer was read. */
static const char *received(int fd, char *out, size_t out_size)
{
	ssize_t got = read(fd, out, out_size - 1u);

	out[got > 0 ? (size_t)got : 0u] = '\0';
	return out;
}

struct staged {
	char           path[128];
	int            listener;
	int            server;
	ncfg_client_t *client;
};

static void staged_close(struct staged *staged)
{
	ncfg_client_close(staged->client);
	if (staged->server >= 0) {
		close(staged->server);
	}
	if (staged->listener >= 0) {
		close(staged->listener);
	}
	unlink(staged->path);
	memset(staged, 0, sizeof(*staged));
}

static int staged_open(struct staged *staged, const char *what, const char *answers)
{
	char err[NCFG_ERROR_MAX];

	memset(staged, 0, sizeof(*staged));
	staged->server = -1;
	staged->listener = listen_somewhere(staged->path, sizeof(staged->path));
	if (staged->listener < 0) {
		ok(what, 0, strerror(errno));
		return 0;
	}
	staged->client = ncfg_client_open(staged->path, err, sizeof(err));
	if (!staged->client) {
		ok(what, 0, err);
		staged_close(staged);
		return 0;
	}
	staged->server = accept(staged->listener, NULL, NULL);
	if (staged->server < 0) {
		ok(what, 0, strerror(errno));
		staged_close(staged);
		return 0;
	}
	send_bytes(staged->server, answers);
	ok(what, 1, NULL);
	return 1;
}

/*
 * A plan, in the shapes doc/schema/plan.json pins.
 *
 * Three actions on purpose: one with an inverse, one whose inverse is an
 * explicit null, and one with no inverse member at all. netcfgd omits the field
 * today, but the model says "not reversible" for both spellings and a check
 * that only knew one would pass against a daemon that changed its mind.
 * The third also carries a reason with no interface, which is what a host-wide
 * action -- nat.replace, hostname.set -- looks like.
 */
static const char plan_response[] =
    "{\"response\":\"plan\",\"actions\":["
    "{\"id\":0,\"op\":{\"op\":\"bridge.vlan.add\",\"name\":\"br0\",\"vid\":7},"
    "\"reason\":{\"interface\":\"eth0\",\"field\":\"addressing[0]\","
    "\"desired\":\"192.168.1.10/24\",\"observed\":\"<absent>\"},\"depends_on\":[],"
    "\"inverse\":{\"op\":\"bridge.vlan.del\",\"name\":\"br0\",\"vid\":7}},"
    "{\"id\":45,\"op\":{\"op\":\"commit.arm\",\"window_seconds\":90},"
    "\"reason\":{\"interface\":\"eth0\",\"field\":\"confirm\",\"desired\":\"90\","
    "\"observed\":\"<absent>\"},\"depends_on\":[0],\"inverse\":null},"
    "{\"id\":43,\"op\":{\"op\":\"nat.replace\",\"uplinks\":[\"eth0\"]},"
    "\"reason\":{\"field\":\"nat\",\"desired\":\"eth0\",\"observed\":\"<absent>\"},"
    "\"depends_on\":[0]}"
    "],\"warnings\":[{\"message\":\"slaac is accepted but not yet applied by this build\","
    "\"interface\":\"eth0\"}],"
    "\"refusals\":[{\"interface\":\"eth0\",\"op\":\"link.down\","
    "\"guard\":\"the office runs on this\",\"reason\":{\"interface\":\"eth0\","
    "\"field\":\"enabled\",\"desired\":\"false\",\"observed\":\"true\"},"
    "\"override_with\":\"ncfg apply --allow-disruption eth0\"}],"
    "\"stranded\":[{\"interface\":\"wg0\",\"credential\":\"the WireGuard private key\","
    "\"irrevocable\":\"only every peer's administrator can revoke it\","
    "\"remove_with\":\"on_unmanage = \\\"clear\\\"\","
    "\"consent_with\":\"ncfg apply --strand-credentials wg0\"}]}\n";

static void a_plan_becomes_a_model(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_plan_t plan;

	if (!staged_open(&staged, "a plan answer can be staged", plan_response)) {
		return;
	}
	if (!ncfg_client_plan_of(staged.client, &plan, err, sizeof(err))) {
		ok("a plan converts to a model", 0, err);
		staged_close(&staged);
		return;
	}
	ok("a plan converts to a model", 1, NULL);
	ok("with every action in it", plan.action_count == 3u, NULL);

	if (plan.action_count == 3u) {
		/* The op is a tagged object in the wire shape and a name in the
		 * model, and since 0083 the tag is the name -- so this is a read
		 * rather than a translation, and no client carries a table of
		 * forty-seven strings that netcfgd would then be free to change.
		 *
		 * `bridge.vlan.add` on purpose. It is one of the three whose old
		 * tag differed from its name by more than a separator, so a client
		 * still guessing from `bridge_vlan_add` would say `bridge.vlan_add`
		 * and be right about the other forty-four. */
		equals("an op is the name the wire calls it", plan.actions[0].op,
		       "bridge.vlan.add");
		equals("and every op reads the same way", plan.actions[1].op, "commit.arm");
		ok("an id survives", plan.actions[0].id == 0 && plan.actions[1].id == 45, NULL);

		/* The reason is the half that matters: an action without it is
		 * the black box netcfgd exists not to be. */
		equals("a reason's interface reaches the model", plan.actions[0].interface,
		       "eth0");
		equals("and its field", plan.actions[0].field, "addressing[0]");
		equals("and what was wanted", plan.actions[0].desired, "192.168.1.10/24");
		equals("and what is there instead", plan.actions[0].observed, "<absent>");

		ok("an action with an inverse is reversible", plan.actions[0].reversible == 1,
		   NULL);
		ok("an action whose inverse is null is not", plan.actions[1].reversible == 0,
		   NULL);
		ok("and neither is one with no inverse at all", plan.actions[2].reversible == 0,
		   NULL);
		equals("an action the planner gave no interface names none",
		       plan.actions[2].interface, "");
	}

	ok("the warning is there", plan.warning_count == 1u, NULL);
	if (plan.warning_count == 1u) {
		equals("and says what it says", plan.warnings[0].message,
		       "slaac is accepted but not yet applied by this build");
		equals("and which interface it is about", plan.warnings[0].interface, "eth0");
		equals("and a plain warning has nothing to pass", plan.warnings[0].consent, "");
		equals("and nothing to change either", plan.warnings[0].remedy, "");
		equals("and no reason, being a sentence and not a dropped action",
		       plan.warnings[0].field, "");
	}

	ok("the refusal is there", plan.refusal_count == 1u, NULL);
	if (plan.refusal_count == 1u) {
		equals("and names the op it dropped", plan.refusals[0].message, "link.down");
		equals("and quotes the guard", plan.refusals[0].detail, "the office runs on this");
		/* Verbatim, because a refusal the operator cannot act on is just
		 * a complaint. */
		equals("and the exact command that consents to it", plan.refusals[0].consent,
		       "ncfg apply --allow-disruption eth0");
		equals("and nothing to change, a guard being a decision and not a typo",
		       plan.refusals[0].remedy, "");
		/* Constraint 7 in the place it matters most. A refusal that cannot
		 * say what the action would have been leaves an operator told no
		 * with no way to judge whether the no is right. */
		equals("and what the refused action would have been", plan.refusals[0].field,
		       "enabled");
		equals("and what it wanted to make it", plan.refusals[0].desired, "false");
		equals("and what it found instead", plan.refusals[0].observed, "true");
	}

	ok("the stranded credential is there", plan.stranded_count == 1u, NULL);
	if (plan.stranded_count == 1u) {
		equals("and names what is being left behind", plan.stranded[0].message,
		       "the WireGuard private key");
		equals("and on what", plan.stranded[0].interface, "wg0");
		equals("and why it cannot be taken back", plan.stranded[0].detail,
		       "only every peer's administrator can revoke it");
		equals("and how to mean it", plan.stranded[0].consent,
		       "ncfg apply --strand-credentials wg0");
		/* Both, and this is the one the first draft dropped: consent tells
		 * an operator how to walk away from a key, and only this tells them
		 * how to stop leaving it behind. `ncfg` prints this one first for
		 * the same reason. */
		equals("and how to not have to", plan.stranded[0].remedy,
		       "on_unmanage = \"clear\"");
	}

	ncfg_client_plan_free(&plan);
	/* Twice, because the error paths inside the conversion free a plan the
	 * caller will free again, and "it depends" is not a rule anybody keeps. */
	ncfg_client_plan_free(&plan);
	ok("and freeing a plan twice leaves it zeroed",
	   plan.actions == NULL && plan.action_count == 0u && plan.refusals == NULL, NULL);
	staged_close(&staged);
}

static const char status_response[] =
    "{\"response\":\"status\",\"links\":["
    "{\"name\":\"eth0\",\"kind\":\"\",\"up\":true,\"carrier\":false,\"mtu\":1500,"
    "\"mac\":\"02:00:00:00:00:01\"},"
    "{\"name\":\"br0\",\"kind\":\"bridge\",\"up\":true,\"carrier\":true,\"mtu\":9000,"
    "\"speed\":1000,\"duplex\":\"full\"},"
    /* A radio on a configured network. netcfgd resolves the association to
     * the document's id before sending it, so what arrives is the network's
     * name and never an SSID a client would have to match itself. */
    "{\"name\":\"wlan0\",\"kind\":\"wlan\",\"up\":true,\"carrier\":true,"
    "\"wireless\":true,\"network\":\"office\",\"mtu\":1500}],"
    "\"addresses\":[{\"interface\":\"eth0\",\"address\":\"192.0.2.1/24\"},"
    "{\"interface\":\"br0\",\"address\":\"10.0.0.1/24\"},"
    "{\"interface\":\"eth0\",\"address\":\"fe80::1/64\"}],"
    /* Two prefixes delegated over eth0, and a delegation for an interface
     * that is not in the list, which must land nowhere. */
    "\"delegations\":[{\"interface\":\"eth0\",\"prefixes\":[\"2001:db8:1234::/56\","
    "\"2001:db8:5678::/60\"]},{\"interface\":\"ppp0\",\"prefixes\":[\"2001:db8:9::/48\"]}]}\n";

/*
 * The leases netcfgd's DHCP servers hold (0303), from a status answer: two
 * servers' leases flattened, each with its interface, a v6 lease with no MAC,
 * and a backend of another kind carrying a `leases` member left alone.
 */
static const char leases_response[] =
    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"backends\":["
    "{\"kind\":\"dhcp_server\",\"interface\":\"lan0\",\"running\":true,\"leases\":["
    "{\"address\":\"192.168.7.103\",\"mac\":\"42:32:BA:BD:BB:DF\",\"hostname\":\"laptop\","
    "\"expires\":1893456000},"
    "{\"address\":\"fd00:7::188\",\"mac\":\"\",\"hostname\":\"\",\"expires\":0}]},"
    "{\"kind\":\"dhcp4\",\"interface\":\"wan0\",\"running\":true,\"leases\":["
    "{\"address\":\"203.0.113.9\"}]},"
    "{\"kind\":\"dhcp_server\",\"interface\":\"guest0\",\"running\":true,\"leases\":["
    "{\"address\":\"10.0.0.50\",\"mac\":\"AA:BB:CC:00:00:05\",\"hostname\":\"tv\","
    "\"expires\":1893456001}]}]}\n";

static void a_status_becomes_leases(void)
{
	struct staged staged;
	char          err[NCFG_ERROR_MAX];
	ncfg_leases_t leases;

	if (!staged_open(&staged, "a status answer with leases can be staged", leases_response)) {
		return;
	}
	if (!ncfg_client_leases(staged.client, &leases, err, sizeof(err))) {
		ok("a status converts to leases", 0, err);
		staged_close(&staged);
		return;
	}
	ok("the DHCP servers' leases are read, and only theirs", leases.count == 3u, NULL);
	if (leases.count == 3u) {
		ok("  each with its interface, address, MAC, name and expiry",
		    !strcmp(leases.items[0].interface, "lan0") &&
		        !strcmp(leases.items[0].address, "192.168.7.103") &&
		        !strcmp(leases.items[0].mac, "42:32:BA:BD:BB:DF") &&
		        !strcmp(leases.items[0].hostname, "laptop") &&
		        leases.items[0].expires == 1893456000LL,
		    NULL);
		ok("  a v6 lease with no MAC, never expiring",
		    !strcmp(leases.items[1].address, "fd00:7::188") && !leases.items[1].mac[0] &&
		        leases.items[1].expires == 0,
		    NULL);
		ok("  and a second server's, under its own interface",
		    !strcmp(leases.items[2].interface, "guest0") &&
		        !strcmp(leases.items[2].hostname, "tv"),
		    NULL);
	}
	ncfg_leases_free(&leases);
	staged_close(&staged);
}

/*
 * The ports UPnP has mapped (10.675), from a status answer: a upnp backend's
 * mappings, and a backend of another kind carrying a `mappings` member left
 * alone.
 */
static const char mappings_response[] =
    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"backends\":["
    "{\"kind\":\"upnp\",\"interface\":\"wan0\",\"running\":true,\"mappings\":["
    "{\"protocol\":\"TCP\",\"external_port\":18080,\"address\":\"192.168.1.20\","
    "\"internal_port\":8080,\"expires\":1893456000,\"description\":\"game server\"},"
    "{\"protocol\":\"UDP\",\"external_port\":3074,\"address\":\"192.168.1.21\","
    "\"internal_port\":3074,\"expires\":0,\"description\":\"\"}]},"
    "{\"kind\":\"dhcp_server\",\"interface\":\"lan0\",\"running\":true,\"mappings\":["
    "{\"protocol\":\"TCP\",\"address\":\"10.0.0.1\"}]}]}\n";

static void a_status_becomes_mappings(void)
{
	struct staged   staged;
	char            err[NCFG_ERROR_MAX];
	ncfg_mappings_t mappings;

	if (!staged_open(&staged, "a status answer with mappings can be staged",
	        mappings_response)) {
		return;
	}
	if (!ncfg_client_upnp_mappings(staged.client, &mappings, err, sizeof(err))) {
		ok("a status converts to mappings", 0, err);
		staged_close(&staged);
		return;
	}
	ok("the UPnP backend's mappings are read, and only its", mappings.count == 2u, NULL);
	if (mappings.count == 2u) {
		ok("  each with its protocol, ports, host, expiry and description",
		    !strcmp(mappings.items[0].protocol, "TCP") &&
		        mappings.items[0].external_port == 18080 &&
		        !strcmp(mappings.items[0].address, "192.168.1.20") &&
		        mappings.items[0].internal_port == 8080 &&
		        mappings.items[0].expires == 1893456000LL &&
		        !strcmp(mappings.items[0].description, "game server"),
		    NULL);
		ok("  and one never expiring with no description",
		    !strcmp(mappings.items[1].protocol, "UDP") && mappings.items[1].expires == 0 &&
		        !mappings.items[1].description[0],
		    NULL);
	}
	ncfg_mappings_free(&mappings);
	staged_close(&staged);
}

/*
 * What each firewall rule matched (10.901), from a status answer: a written
 * rule's kernel rules summed under its name, a log's rule and a rule with no
 * counter adding nothing, and a rule of the same name in another chain kept
 * apart.
 */
static const char counts_response[] =
    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"firewall\":{"
    "\"input\":\"drop\",\"forward\":\"drop\",\"output\":\"accept\",\"rules\":["
    "{\"chain\":\"input\",\"name\":\"ssh\",\"digest\":\"a\",\"action\":\"log\","
    "\"protocol\":\"tcp\",\"port\":22},"
    "{\"chain\":\"input\",\"name\":\"ssh\",\"digest\":\"a\",\"action\":\"accept\","
    "\"protocol\":\"tcp\",\"port\":22,\"packets\":5,\"bytes\":300},"
    "{\"chain\":\"input\",\"name\":\"ssh\",\"digest\":\"a\",\"action\":\"accept\","
    "\"protocol\":\"tcp\",\"port\":2222,\"packets\":2,\"bytes\":120},"
    "{\"chain\":\"forward\",\"name\":\"ssh\",\"digest\":\"b\",\"action\":\"drop\","
    "\"protocol\":\"tcp\",\"packets\":0,\"bytes\":0},"
    "{\"chain\":\"output\",\"name\":\"old\",\"digest\":\"c\",\"action\":\"drop\","
    "\"protocol\":\"any\"}]}}\n";

static void a_status_becomes_firewall_counts(void)
{
	struct staged          staged;
	char                   err[NCFG_ERROR_MAX];
	ncfg_firewall_counts_t counts;

	if (!staged_open(&staged, "a status answer with counters can be staged",
	        counts_response)) {
		return;
	}
	if (!ncfg_client_firewall_counts(staged.client, &counts, err, sizeof(err))) {
		ok("a status converts to firewall counts", 0, err);
		staged_close(&staged);
		return;
	}
	ok("one entry per written rule that counts, per chain", counts.count == 2u, NULL);
	if (counts.count == 2u) {
		ok("  its kernel rules summed, the log's adding nothing",
		    !strcmp(counts.items[0].chain, "input") && !strcmp(counts.items[0].name, "ssh") &&
		        counts.items[0].packets == 7u && counts.items[0].bytes == 420u,
		    NULL);
		ok("  and the same name in another chain kept apart, at zero",
		    !strcmp(counts.items[1].chain, "forward") && counts.items[1].packets == 0u,
		    NULL);
	}
	ncfg_firewall_counts_free(&counts);
	staged_close(&staged);
}

/*
 * One status for a run of reads (project.md 10.1122). A pane's read takes its
 * links, the inventory and the link sets, each read from the status; across
 * the estate a status is a call of the host per page, so three of them were
 * 24 calls one after another, 6 to 12 s on a phone's Wi-Fi. Held, the first
 * answers the rest; a write ends it; unheld, each read asks.
 *
 * HOW IT STOPS: the fake serves one connection under `alarm(10)`, until the
 * client closes it; the parent waits for it and removes the socket and the
 * directory by name.
 */
static void a_held_status_is_asked_once(void)
{
	static const char status[] =
	    "{\"response\":\"status\",\"links\":[{\"name\":\"lan0\",\"kind\":\"ethernet\"}],"
	    "\"inventory\":[],\"linksets\":[]}\n";
	char             dir[] = "/tmp/ncfg-client-hold.XXXXXX";
	char             path[96];
	char             err[NCFG_ERROR_MAX];
	char             heard[32];
	ssize_t          got;
	int              pipe_fd[2];
	int              listener;
	pid_t            child;
	ncfg_client_t   *client;
	ncfg_links_t     links;
	ncfg_inventory_t inventory;
	ncfg_linksets_t  sets;
	unsigned         answered;

	if (!mkdtemp(dir)) {
		ok("a directory for the hold test", 0, strerror(errno));
		return;
	}
	snprintf(path, sizeof(path), "%s/daemon.sock", dir);
	listener = listen_at(path);
	if (listener < 0 || pipe(pipe_fd) != 0) {
		ok("the fake daemon for the hold listens", 0, strerror(errno));
		rmdir(dir);
		return;
	}
	child = fork();
	if (child == 0) {
		char line[512];
		int  fd;

		close(pipe_fd[0]);
		alarm(10);
		fd = accept(listener, NULL, NULL);
		if (fd < 0) {
			_exit(1);
		}
		/* A letter a request: `s` a status, `w` anything else. */
		while (read_request(fd, line, sizeof(line)) > 0) {
			const int is_status = strstr(line, "\"request\":\"status\"") != NULL;

			(void)!write(pipe_fd[1], is_status ? "s" : "w", 1u);
			if (is_status) {
				(void)!write(fd, status, sizeof(status) - 1u);
			} else {
				(void)!write(fd, "{\"response\":\"ok\"}\n", 18u);
			}
		}
		close(fd);
		_exit(0);
	}
	close(listener);
	close(pipe_fd[1]);
	client = ncfg_client_open(path, err, sizeof(err));
	ok("a client of the fake daemon for the hold opens", client != NULL, err);
	if (client) {
		ncfg_json_doc_t *doc;

		(void)ncfg_client_hold_status(client, 1);
		ok("held, the links read",
		   ncfg_client_links(client, &links, err, sizeof(err)) && links.count == 1u, err);
		ncfg_links_free(&links);
		(void)ncfg_client_inventory(client, &inventory, err, sizeof(err));
		ncfg_inventory_free(&inventory);
		(void)ncfg_client_linksets(client, &sets, err, sizeof(err));
		ncfg_linksets_free(&sets);
		answered = ncfg_client_hold_status(client, 1);
		ok("  and one status answered all three", answered == 3u, NULL);
		(void)ncfg_client_links(client, &links, err, sizeof(err));
		ncfg_links_free(&links);
		doc = ncfg_client_request(client,
		    "{\"request\":\"config_put\",\"name\":\"x.conf\",\"text\":\"\"}", err, sizeof(err));
		ncfg_json_free(doc);
		(void)ncfg_client_links(client, &links, err, sizeof(err));
		ncfg_links_free(&links);
		(void)ncfg_client_hold_status(client, 0);
		(void)ncfg_client_links(client, &links, err, sizeof(err));
		ncfg_links_free(&links);
		(void)ncfg_client_links(client, &links, err, sizeof(err));
		ncfg_links_free(&links);
		ncfg_client_close(client);
	}
	waitpid(child, NULL, 0);
	got = read(pipe_fd[0], heard, sizeof(heard) - 1u);
	heard[got > 0 ? got : 0] = '\0';
	close(pipe_fd[0]);
	unlink(path);
	rmdir(dir);
	/* s: the three held reads; s w s: held again, a read, a write, and a read
	 * after it; s s: unheld, two reads. */
	equals("one status a hold, another after a write, and one a read unheld",
	       heard, "sswsss");
}

static void a_status_becomes_links(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_links_t links;

	if (!staged_open(&staged, "a status answer can be staged", status_response)) {
		return;
	}
	if (!ncfg_client_links(staged.client, &links, err, sizeof(err))) {
		ok("a status converts to links", 0, err);
		staged_close(&staged);
		return;
	}
	ok("a status converts to links", 1, NULL);
	ok("one row per link", links.count == 3u, NULL);

	if (links.count == 3u) {
		/* The addresses arrive as their own flat list keyed by
		 * interface, and joining them is the one thing in this
		 * conversion that two frontends would have done differently. */
		equals("every address of an interface is gathered, in the daemon's order",
		       links.items[0].addresses, "192.0.2.1/24, fe80::1/64");
		equals("and only that interface's", links.items[1].addresses, "10.0.0.1/24");
		equals("a link carries the prefixes delegated over it, in the lease's order",
		       links.items[0].delegated, "2001:db8:1234::/56, 2001:db8:5678::/60");
		equals("and a link nothing was delegated over carries none",
		       links.items[1].delegated, "");
		/* An empty kind is what the kernel says about a real NIC, and it
		 * stays empty: `eth0` is a convention, not a fact. */
		equals("a real NIC keeps its empty kind", links.items[0].kind, "");
		equals("and a virtual link its own", links.items[1].kind, "bridge");
		/* Up and carrier are separate answers: no cable is not the same
		 * state as not configured. */
		ok("up and carrier are two answers",
		   links.items[0].up == 1 && links.items[0].carrier == 0, NULL);
		equals("a link with no mac gets an empty string rather than a null",
		       links.items[1].mac, "");
		ok("the mtu comes through", links.items[1].mtu == 9000, NULL);
		/* 10.922: what the driver negotiated, and nothing where it says
		 * nothing. */
		ok("the negotiated speed comes through", links.items[1].speed == 1000, NULL);
		equals("  and the duplex", links.items[1].duplex, "full");
		ok("a link whose driver says none has speed 0", links.items[0].speed == 0, NULL);
		equals("  and an empty duplex rather than a null", links.items[0].duplex, "");
		/* The association, which is what decides this link's route metric:
		 * a network's `metric` replaces its interface's `preference` while
		 * that network is the one in use (0153). */
		equals("an associated radio names the network it joined",
		       links.items[2].network, "office");
		/* And the two links that are not radios say nothing rather than
		 * something. A cable has no network to be on, and an empty string is
		 * the honest rendering of that -- not a dash a screen must decode. */
		equals("a wired link names none", links.items[0].network, "");
	}
	ncfg_links_free(&links);
	staged_close(&staged);
}

/*
 * Three access points, chosen for the three ways a network can be named.
 *
 * `home` has a text name and a `network` block. `hidden` has a name that is
 * present and empty, which is what a hidden network broadcasts. The third sends
 * no `name` at all, which is what the daemon does when the SSID is not valid
 * UTF-8 -- and the hex is the only thing that can be shown for it. A client that
 * flattened those would draw the second and third identically.
 */
static const char scan_response[] =
    "{\"response\":\"wifi_scan\",\"interface\":\"wlan0\",\"access_points\":["
    "{\"bssid\":\"00:11:22:33:44:55\",\"frequency\":2412,\"signal\":-40,"
    "\"secured\":true,\"ssid\":\"686f6d65\",\"name\":\"home\",\"configured\":\"home\"},"
    "{\"bssid\":\"00:11:22:33:44:66\",\"frequency\":5180,\"signal\":-58,"
    "\"secured\":false,\"ssid\":\"\",\"name\":\"\"},"
    "{\"bssid\":\"00:11:22:33:44:77\",\"frequency\":2437,\"signal\":-71,"
    "\"secured\":true,\"ssid\":\"ff00ff\"}]}\n";

static void a_scan_becomes_access_points(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_scan_t scan;

	if (!staged_open(&staged, "a scan answer can be staged", scan_response)) {
		return;
	}
	if (!ncfg_client_wifi_scan(staged.client, "wlan0", &scan, err, sizeof(err))) {
		ok("a scan converts to access points", 0, err);
		staged_close(&staged);
		return;
	}
	ok("a scan converts to access points", 1, NULL);
	ok("one row per access point", scan.count == 3u, NULL);
	equals("the interface comes back with them", scan.interface, "wlan0");
	/* Fresh results say nothing, which is what makes the stale case below
	 * mean something rather than being a field that is always set. */
	equals("a fresh scan is not marked stale", scan.stale, "");

	if (scan.count == 3u) {
		equals("a text name arrives as text", scan.items[0].name, "home");
		ok("and is marked as having been sent", scan.items[0].named == 1, NULL);
		/* The distinction the whole struct exists for. Both of these have
		 * an empty `name` after conversion and they are not the same
		 * network: one broadcast an empty SSID, the other an SSID that is
		 * not text at all. */
		ok("a hidden network's empty name was sent", scan.items[1].named == 1, NULL);
		ok("an unprintable SSID sends no name at all", scan.items[2].named == 0, NULL);
		equals("and keeps its hex, which is the only name it has",
		       scan.items[2].ssid, "ff00ff");
		/* This is what decides whether a client may offer to join it. */
		equals("a configured network names its block", scan.items[0].configured, "home");
		equals("and an unconfigured one names nothing", scan.items[1].configured, "");
		ok("the numbers come through",
		   scan.items[0].frequency == 2412 && scan.items[0].signal == -40
		       && scan.items[0].secured == 1,
		   NULL);
		ok("and an open network is not marked secured", scan.items[1].secured == 0, NULL);
	}
	ncfg_scan_free(&scan);
	staged_close(&staged);
}

static void adding_a_network_sends_typed_fields_only(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[1024];

	char answers[512];
	snprintf(answers, sizeof(answers), "%s%s%s", "{\"response\":\"ok\"}\n",
	     "{\"response\":\"ok\"}\n", "{\"response\":\"ok\"}\n");
	if (!staged_open(&staged, "an add can be staged", answers)) {
		return;
	}

	const ncfg_network_t full = {
		.ssid = "686f6d65",
		.id = "home",
		.passphrase = "hunter2",
		.proto = "wpa3",
		.hidden = 1,
		.metric = 10,
	};
	if (ncfg_client_wifi_add(staged.client, &full, err, sizeof(err))) {
		equals("an add carries the typed fields and nothing else",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"wifi_add\",\"ssid\":\"686f6d65\",\"id\":\"home\","
		       "\"passphrase\":\"hunter2\",\"proto\":\"wpa3\",\"hidden\":true,"
		       "\"metric\":10}\n");
	} else {
		ok("an add carries the typed fields and nothing else", 0, err);
	}

	/* An open network: every optional left out rather than sent empty, which
	 * is the shape the witness pins and the one a client sends most. */
	const ncfg_network_t open = {
		.ssid = "63616665",
		.id = NULL,
		.passphrase = NULL,
		.proto = NULL,
		.hidden = 0,
		.metric = -1,
	};
	if (ncfg_client_wifi_add(staged.client, &open, err, sizeof(err))) {
		equals("and an open network mentions nothing it does not have",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"wifi_add\",\"ssid\":\"63616665\"}\n");
	} else {
		ok("and an open network mentions nothing it does not have", 0, err);
	}

	/* OWE: no credential, and saying so, because leaving it out would be the
	 * open network above -- which does not associate with one (0227). */
	const ncfg_network_t enhanced_open = {
		.ssid = "616972",
		.metric = -1,
		.owe = 1,
	};
	if (ncfg_client_wifi_add(staged.client, &enhanced_open, err, sizeof(err))) {
		equals("an OWE network says owe, and carries no credential",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"wifi_add\",\"ssid\":\"616972\",\"owe\":true}\n");
	} else {
		ok("an OWE network says owe, and carries no credential", 0, err);
	}

	staged_close(&staged);
}

/*
 * The enterprise arm, which is the one that has to produce a nested object.
 *
 * Worth a test of its own because the encoder writes this one by hand: every
 * other member goes through append_member(), which prefixes a comma, and the
 * first member inside `eap` must not have one. An extra comma is a request the
 * daemon rejects as malformed, and the message it would send back says nothing
 * about which client wrote it.
 */
static void an_enterprise_network_sends_a_nested_eap_object(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[1024];

	char answers[512];
	snprintf(answers, sizeof(answers), "%s%s", "{\"response\":\"ok\"}\n",
	     "{\"response\":\"ok\"}\n");
	if (!staged_open(&staged, "an enterprise add can be staged", answers)) {
		return;
	}

	const ncfg_eap_t eap = {
		.method = "peap",
		.identity = "you@corp.example",
		.anonymous_identity = NULL,
		.phase2 = "mschapv2",
		.ca_cert = "corp-ca",
		.client_cert = NULL,
	};
	const ncfg_network_t corp = {
		.ssid = "656475726f616d",
		.id = "eduroam",
		.passphrase = "hunter2",
		.proto = NULL,
		.hidden = 0,
		.metric = -1,
		.eap = &eap,
	};
	if (ncfg_client_wifi_add(staged.client, &corp, err, sizeof(err))) {
		equals("an enterprise add nests the eap object",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"wifi_add\",\"ssid\":\"656475726f616d\","
		       "\"id\":\"eduroam\",\"passphrase\":\"hunter2\",\"eap\":{"
		       "\"method\":\"peap\",\"identity\":\"you@corp.example\","
		       "\"phase2\":\"mschapv2\",\"ca_cert\":\"corp-ca\"}}\n");
	} else {
		ok("an enterprise add nests the eap object", 0, err);
	}

	/* Refused here rather than at the daemon: a round trip that answers "the
	 * request would not deserialise" names no field, and this one does. */
	const ncfg_eap_t nameless = {
		.method = "peap",
		.identity = NULL,
	};
	const ncfg_network_t incomplete = {
		.ssid = "656475726f616d",
		.metric = -1,
		.eap = &nameless,
	};
	ok("an enterprise network with no identity is refused before it is sent",
	   !ncfg_client_wifi_add(staged.client, &incomplete, err, sizeof(err)), err);

	staged_close(&staged);
}

/*
 * Storing a secret, and specifically storing one too big for the buffer every
 * other request uses.
 *
 * The size is the point. A certificate is what this call exists for and a PEM
 * is kilobytes, so a fixed 2048-byte request buffer would refuse exactly the
 * case worth having -- and would refuse it as "does not fit in one request",
 * which reads like a protocol limit rather than a client's own.
 */
static void storing_a_secret_carries_a_value_too_big_for_a_fixed_buffer(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	static char sent[65536];

	char answers[512];
	snprintf(answers, sizeof(answers), "%s%s%s", "{\"response\":\"ok\"}\n",
	     "{\"response\":\"ok\"}\n", "{\"response\":\"ok\"}\n");
	if (!staged_open(&staged, "a secret can be staged", answers)) {
		return;
	}

	if (ncfg_client_secret_put(staged.client, "corp-ca", "hunter2", 0, err, sizeof(err))) {
		equals("a secret carries a name and a value",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"secret_put\",\"name\":\"corp-ca\",\"value\":\"hunter2\"}\n");
	} else {
		ok("a secret carries a name and a value", 0, err);
	}

	/* Asked for rather than assumed, because a private key nobody has a copy
	 * of cannot be got back. */
	if (ncfg_client_secret_put(staged.client, "corp-ca", "hunter2", 1, err, sizeof(err))) {
		equals("and says so when it means to replace one",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"secret_put\",\"name\":\"corp-ca\",\"value\":\"hunter2\","
		       "\"replace\":true}\n");
	} else {
		ok("and says so when it means to replace one", 0, err);
	}

	/* Larger than the 2048-byte buffer the other requests use, which is the
	 * ordinary size for a certificate rather than an edge case. */
	static char pem[4096];
	memset(pem, 'A', sizeof(pem) - 1);
	pem[sizeof(pem) - 1] = '\0';
	if (ncfg_client_secret_put(staged.client, "corp-ca", pem, 1, err, sizeof(err))) {
		const char *got = received(staged.server, sent, sizeof(sent));
		ok("a certificate-sized value is not refused for its size",
		   got && strstr(got, pem) != NULL, got ? "the value did not arrive whole" : err);
	} else {
		ok("a certificate-sized value is not refused for its size", 0, err);
	}

	ok("an empty secret is refused before it is sent",
	   !ncfg_client_secret_put(staged.client, "corp-ca", "", 0, err, sizeof(err)), err);

	staged_close(&staged);
}

/*
 * The radio list, and taking one on.
 *
 * The three states are the reason this is worth a test of its own: a client
 * that renders "activated" and "not activated" and nothing else sends somebody
 * to press a button that cannot work, because the radio belongs to another
 * manager and netcfgd declines those.
 */
/* A slot write (0340): the slot, the address, which way, and a lifetime only
 * where one is given. */
static void a_slot_write_names_the_slot_and_the_member(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[1024];

	if (!staged_open(&staged, "two slot writes can be staged",
	        "{\"response\":\"ok\"}\n{\"response\":\"ok\"}\n")) {
		return;
	}
	if (ncfg_client_slot_set(staged.client, "quarantine", "192.0.2.7", 1, "30m", err,
	        sizeof(err))) {
		equals("a slot write names the slot, the member, the way and the lifetime",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"slot_set\",\"slot\":\"quarantine\",\"address\":\"192.0.2.7\","
		       "\"add\":true,\"lifetime\":\"30m\"}\n");
	} else {
		ok("a slot write names the slot, the member, the way and the lifetime", 0, err);
	}
	if (ncfg_client_slot_set(staged.client, "quarantine", "2001:db8::7", 0, NULL, err,
	        sizeof(err))) {
		equals("  and a removal carries no lifetime",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"slot_set\",\"slot\":\"quarantine\",\"address\":\"2001:db8::7\","
		       "\"add\":false}\n");
	} else {
		ok("  and a removal carries no lifetime", 0, err);
	}
	staged_close(&staged);
}

static void radios_carry_the_three_states_a_client_has_to_tell_apart(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[1024];

	char answers[1024];
	snprintf(answers, sizeof(answers), "%s%s%s",
	     "{\"response\":\"radios\",\"radios\":["
	     "{\"interface\":\"wlan0\",\"activated\":true,\"supplicant\":true},"
	     "{\"interface\":\"wlan1\",\"activated\":false,\"supplicant\":true},"
	     "{\"interface\":\"wlan2\",\"activated\":false,\"supplicant\":false}]}\n",
	     "{\"response\":\"ok\"}\n", "{\"response\":\"ok\"}\n");
	if (!staged_open(&staged, "a radio list can be staged", answers)) {
		return;
	}

	ncfg_radios_t radios;
	if (ncfg_client_radios(staged.client, &radios, err, sizeof(err))) {
		(void)received(staged.server, sent, sizeof(sent));
		ok("three radios come back", radios.count == 3, err);
		if (radios.count == 3) {
			ok("netcfgd's radio is activated and answering",
			   radios.items[0].activated && radios.items[0].supplicant, "");
			ok("another manager's is not activated and is answering",
			   !radios.items[1].activated && radios.items[1].supplicant, "");
			ok("a free radio is neither",
			   !radios.items[2].activated && !radios.items[2].supplicant, "");
			equals("and the name survives", radios.items[2].interface, "wlan2");
		}
		ncfg_radios_free(&radios);
	} else {
		ok("three radios come back", 0, err);
	}

	if (ncfg_client_radio_set(staged.client, "wlan2", 1, err, sizeof(err))) {
		equals("activating names the radio and says which way",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"radio_set\",\"interface\":\"wlan2\",\"activate\":true}\n");
	} else {
		ok("activating names the radio and says which way", 0, err);
	}

	if (ncfg_client_tunnel_set(staged.client, "ipsec0", 0, err, sizeof(err))) {
		equals("a tunnel is asked for by name and which way, as a radio is",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"tunnel_set\",\"interface\":\"ipsec0\",\"activate\":false}\n");
	} else {
		ok("a tunnel is asked for by name and which way, as a radio is", 0, err);
	}

	/* Freeing a list that was never filled in is nothing, which is the trap
	 * calloc(0) sets: a machine with no radio at all takes this path. */
	ncfg_radios_t empty;
	memset(&empty, 0, sizeof(empty));
	ncfg_radios_free(&empty);
	ok("freeing an empty radio list is nothing", 1, "");

	staged_close(&staged);
}

/* The modem list, which nothing here read until the cards arrived.
 *
 * `ncfg_client_modems` had no test at all -- the witness exercised the parser
 * by being parsed, which says it does not crash and nothing about what it
 * extracted. The cards made that worth fixing rather than extending: a source
 * and an ICCID are two strings that are only meaningful paired, and a parser
 * that dropped one would look exactly like a board that had not been on that
 * source yet. */
/*
 * A station list, as the daemon writes it: this is the socket witness's own
 * `ap_stations` line (doc/schema/socket.json), so the decoder is held to the
 * real shape rather than to a copy of it. One station with a lease name, one
 * whose name was not a plain host name and so carries only its address, and
 * one with no statistics at all (doc/journal.md 10.602).
 */
static void a_station_list_carries_who_and_the_lease_they_hold(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[1024];
	char answers[2048];

	snprintf(answers, sizeof(answers), "%s\n", "{\"response\":\"ap_stations\",\"interface\":\"wlan0\",\"access_point\":\"guest\",\"access_control\":\"deny\",\"stations\":[{\"address\":\"00:11:22:33:44:55\",\"hostname\":\"laptop\",\"ipv4\":\"192.168.4.120\",\"authorized\":true,\"listed\":true,\"signal\":-52,\"connected_seconds\":3600,\"inactive_msec\":40,\"rx_bytes\":100000,\"tx_bytes\":200000},{\"address\":\"66:77:88:99:aa:bb\",\"ipv4\":\"192.168.4.121\",\"authorized\":false,\"listed\":false,\"signal\":-70,\"connected_seconds\":10800,\"inactive_msec\":40,\"rx_bytes\":300000,\"tx_bytes\":600000},{\"address\":\"aa:bb:cc:dd:ee:ff\",\"user\":\"alice@example.org\",\"authorized\":true,\"listed\":false}]}");
	if (!staged_open(&staged, "a station list can be staged", answers)) {
		return;
	}

	ncfg_stations_t stations;
	if (ncfg_client_ap_stations(staged.client, "wlan0", &stations, err, sizeof(err))) {
		(void)received(staged.server, sent, sizeof(sent));
		ok("the request names the radio",
		   strstr(sent, "\"request\":\"ap_stations\"") && strstr(sent, "\"wlan0\""), sent);
		ok("three stations come back", stations.count == 3, err);
		equals("the access point is named", stations.access_point, "guest");
		equals("  and which way its list reads", stations.access_control, "deny");
		if (stations.count == 3) {
			equals("a station's name comes from its lease", stations.items[0].hostname,
			       "laptop");
			equals("  and its address", stations.items[0].ipv4, "192.168.4.120");
			ok("  with its numbers", stations.items[0].has_signal &&
			   stations.items[0].signal == -52 && stations.items[0].has_connected &&
			   stations.items[0].connected_seconds == 3600, "");
			ok("  and its standing", stations.items[0].authorized &&
			   stations.items[0].listed, "");
			equals("one whose name was not a host name has none",
			       stations.items[1].hostname, "");
			equals("  and keeps its address", stations.items[1].ipv4, "192.168.4.121");
			equals("a station that logged in through RADIUS says who (10.948)",
			       stations.items[2].user, "alice@example.org");
			equals("  and one that did not names nobody", stations.items[0].user, "");
			ok("one with no statistics says it has none, rather than zeroes",
			   !stations.items[2].has_signal && !stations.items[2].has_connected &&
			   !stations.items[2].has_rx, "");
		}
		ncfg_stations_free(&stations);
	} else {
		ok("three stations come back", 0, err);
	}
	staged_close(&staged);
}

static void a_modem_carries_the_card_read_in_each_source(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[1024];

	char answers[1024];
	snprintf(answers, sizeof(answers), "%s",
	     "{\"response\":\"modems\",\"modems\":["
	     "{\"device\":\"wwan0\",\"sim\":[\"esim\",\"socket\"],"
	     "\"selected\":\"socket\",\"apn\":\"im.cxn\",\"cycle_pending\":true,"
	     "\"cards\":[{\"source\":\"esim\",\"iccid\":\"8946111\"},"
	     "{\"source\":\"socket\",\"iccid\":\"8946222\"}]},"
	     "{\"device\":\"wwan1\",\"sim\":[\"socket\"],\"selected\":\"socket\","
	     "\"roaming\":\"held\"}]}\n");
	if (!staged_open(&staged, "a modem list can be staged", answers)) {
		return;
	}

	ncfg_modems_t modems;
	if (ncfg_client_modems(staged.client, &modems, err, sizeof(err))) {
		(void)received(staged.server, sent, sizeof(sent));
		ok("two modems come back", modems.count == 2, err);
		if (modems.count == 2) {
			equals("the device survives", modems.items[0].device, "wwan0");
			equals("and the source in use", modems.items[0].selected, "socket");
			ok("and the pending flag", modems.items[0].cycle_pending != 0, "");
			ok("both sources are listed", modems.items[0].sim_count == 2, "");
			equals("a modem at home says nothing of roaming", modems.items[0].roaming, "");
			equals("and one kept from it does", modems.items[1].roaming, "held");

			ok("both cards come back", modems.items[0].card_count == 2, "");
			if (modems.items[0].card_count == 2) {
				/* Paired, and in the document's order. A parser that
				 * took the fields positionally rather than by name
				 * would pass the counts above and fail here. */
				equals("the first card names its source",
				       modems.items[0].cards[0].source, "esim");
				equals("and its number",
				       modems.items[0].cards[0].iccid, "8946111");
				equals("the second names the other source",
				       modems.items[0].cards[1].source, "socket");
				equals("and its number",
				       modems.items[0].cards[1].iccid, "8946222");
			}

			/* **A modem with no `cards` member at all**, which is what a
			 * board netcfgd has not been on any source of looks like, and
			 * what an older daemon sends. Zero rather than a crash, and
			 * the count is what the caller loops on. */
			ok("a modem with no cards has none",
			   modems.items[1].card_count == 0 && modems.items[1].cards == NULL, "");
		}
		ncfg_modems_free(&modems);
	} else {
		ok("two modems come back", 0, err);
	}

	/* Freeing a list that was never filled in is nothing, which is the trap
	 * calloc(0) sets: a machine with no modem at all takes this path. */
	ncfg_modems_t empty;
	memset(&empty, 0, sizeof(empty));
	ncfg_modems_free(&empty);
	ok("freeing an empty modem list is nothing", 1, "");

	staged_close(&staged);
}

/* A scan that could not be taken says so, and says it even with no rows.
 *
 * **"Nothing is in range" and "netcfgd could not scan" are different answers.**
 * The daemon attaches to the supplicant's events before asking for a scan and
 * waits for the completion event; where that did not arrive it hands back the
 * previous scan's results with the reason attached. A client that dropped the
 * reason would show an empty list as "no access points in range" -- which is
 * the second answer printed as the first, and the whole complaint the daemon
 * side exists to answer.
 *
 * The empty list is the case that matters and is why this is a test of its
 * own: `convert_scan` returns early when there are no rows, so a reason read
 * after that return is dropped in exactly the case it was written for.
 */
/* An access point chooses its name: no control character of it reaches a terminal. */
static void a_name_with_a_control_in_it_is_shown_as_hex(void)
{
	static const struct { const char *name, *ssid, *shown; } cases[] = {
		{ "home", "686f6d65", "home" },
		{ "a\x1b[2J", "611b5b324a", "hex:611b5b324a" },
		{ "a\xc2\x9b" "2J", "61c29b324a", "hex:61c29b324a" },
		{ "caf\xc3\xa9", "636166c3a9", "caf\xc3\xa9" },
	};

	for (size_t at = 0; at < sizeof(cases) / sizeof(cases[0]); at++) {
		char *shown = ncfg_access_point_display(1, cases[at].name, cases[at].ssid);

		ok("an access point's name is shown as text, or as hex where it holds a control",
		   shown && !strcmp(shown, cases[at].shown), cases[at].ssid);
		free(shown);
	}
}

static void a_scan_that_could_not_be_taken_says_so(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_scan_t scan;

	static const char *const answer =
	    "{\"response\":\"wifi_scan\",\"interface\":\"wlan0\","
	    "\"access_points\":[],"
	    "\"stale\":\"the supplicant could not scan (ret=-16)\"}\n";

	if (!staged_open(&staged, "a stale scan answer can be staged", answer)) {
		return;
	}
	if (!ncfg_client_wifi_scan(staged.client, "wlan0", &scan, err, sizeof(err))) {
		ok("a stale scan is still an answer", 0, err);
		staged_close(&staged);
		return;
	}
	ok("a stale scan is still an answer", 1, NULL);
	ok("with no access points in it", scan.count == 0u, NULL);
	equals("and the reason it is stale",
	       scan.stale, "the supplicant could not scan (ret=-16)");
	ncfg_scan_free(&scan);

	/* Freeing twice is nothing, which is what the NULL above is for: a
	 * caller that frees on an error path and again at the end must not
	 * double-free the reason. */
	ncfg_scan_free(&scan);
	ok("freeing a scan twice is nothing", 1, NULL);

	staged_close(&staged);
}

static void joining_names_a_network_and_never_a_secret(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[512];

	char answers[512];
	snprintf(answers, sizeof(answers), "%s%s", "{\"response\":\"ok\"}\n",
	     "{\"response\":\"ok\"}\n");
	if (!staged_open(&staged, "a join can be staged", answers)) {
		return;
	}

	/* By id, never by SSID and never with a credential: that is decision
	 * 0013's boundary expressed as a request, and the reason no passphrase
	 * can cross this interface in either direction. */
	if (ncfg_client_wifi_connect(staged.client, "wlan0", "home", err, sizeof(err))) {
		equals("a join names the interface and the network block",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"wifi_connect\",\"interface\":\"wlan0\","
		       "\"network\":\"home\"}\n");
	} else {
		ok("a join names the interface and the network block", 0, err);
	}

	/* A network id is whatever an operator labelled a block, and 0069 lets
	 * that be any string the config language accepts. Interpolated, this one
	 * would join something else. */
	if (ncfg_client_wifi_connect(staged.client, "wlan0", "we\"ird", err, sizeof(err))) {
		equals("and a label with a quote in it is escaped rather than interpolated",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"wifi_connect\",\"interface\":\"wlan0\","
		       "\"network\":\"we\\\"ird\"}\n");
	} else {
		ok("and a label with a quote in it is escaped rather than interpolated", 0, err);
	}

	staged_close(&staged);
}

static const char journal_response[] =
    "{\"response\":\"journal\",\"records\":["
    "{\"id\":1,\"op\":\"addr.add\",\"interface\":\"eth0\","
    "\"reason\":{\"interface\":\"eth0\",\"field\":\"addressing[0]\","
    "\"desired\":\"192.0.2.1/24\",\"observed\":\"<absent>\"},\"outcome\":\"done\"},"
    "{\"id\":2,\"op\":\"link.up\",\"interface\":\"eth0\","
    "\"reason\":{\"interface\":\"eth0\",\"field\":\"enabled\",\"desired\":\"true\","
    "\"observed\":\"false\"},\"outcome\":\"failed\","
    "\"error\":\"the kernel refused: Operation not permitted\"}]}\n";

static void an_apply_becomes_a_journal(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[256];
	ncfg_journal_t journal;

	/* Three answers for three requests, queued in the order they are asked
	 * for. */
	char answers[4096];
	snprintf(answers, sizeof(answers), "%s{\"response\":\"ok\"}\n%s", journal_response,
	     journal_response);
	if (!staged_open(&staged, "an apply answer can be staged", answers)) {
		return;
	}

	if (!ncfg_client_apply(staged.client, 90, NULL, &journal, err, sizeof(err))) {
		ok("an apply converts to a journal", 0, err);
		staged_close(&staged);
		return;
	}
	ok("an apply converts to a journal", 1, NULL);
	equals("and the confirm window goes out the way the daemon spells it",
	       received(staged.server, sent, sizeof(sent)),
	       "{\"request\":\"apply\",\"confirm\":90}\n");
	ok("one record per action", journal.count == 2u, NULL);
	if (journal.count == 2u) {
		ok("an id survives", journal.items[0].id == 1 && journal.items[1].id == 2, NULL);
		/* The op is a bare name here and an object in a plan; both read
		 * the same, so a screen showing the two lists side by side does
		 * not have a gap in one of them. */
		equals("an op reads the same as it does in a plan", journal.items[0].op,
		       "addr.add");
		equals("the outcome is the daemon's own word", journal.items[0].outcome, "done");
		equals("a record that went fine has no detail", journal.items[0].detail, "");
		equals("and a failure carries what the kernel said", journal.items[1].detail,
		       "the kernel refused: Operation not permitted");
		equals("with the daemon's word for it", journal.items[1].outcome, "failed");
	}
	ncfg_client_journal_free(&journal);

	ok("a confirm is answered", ncfg_client_confirm(staged.client, err, sizeof(err)) == 1, err);
	equals("and asks for exactly that", received(staged.server, sent, sizeof(sent)),
	       "{\"request\":\"confirm\"}\n");

	/* No window means the field is left out rather than sent as zero: a
	 * window of zero seconds is one that arms and expires, which is not what
	 * "do not arm one" means. */
	if (ncfg_client_apply(staged.client, 0, NULL, &journal, err, sizeof(err))) {
		equals("an apply with no window does not mention confirm at all",
		       received(staged.server, sent, sizeof(sent)), "{\"request\":\"apply\"}\n");
		ncfg_client_journal_free(&journal);
	} else {
		ok("an apply with no window is still an apply", 0, err);
	}
	staged_close(&staged);
}

/*
 * A network's hook is listed as one, and is not an interface's.
 *
 * The daemon names it by `network` and leaves `interface` empty (project.md
 * 10.34), and an editor matching rows to its interface by name relies on
 * exactly that: an interface's entry has no network, a network's no interface.
 */
static void a_network_s_hook_is_listed_as_the_network_s(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_hook_scripts_t scripts;

	if (!staged_open(&staged, "a hook list can be staged",
	        "{\"response\":\"hooks\",\"hooks\":["
	        "{\"interface\":\"eth0\",\"phase\":\"up\",\"path\":\"/run/a\",\"text\":\"x\","
	        "\"readable\":true},"
	        "{\"interface\":\"\",\"network\":\"home\",\"phase\":\"up\",\"path\":\"/run/b\","
	        "\"text\":\"y\",\"readable\":true}]}\n")) {
		return;
	}
	if (!ncfg_client_hook_scripts(staged.client, &scripts, err, sizeof(err))) {
		ok("a hook list is read", 0, err);
		staged_close(&staged);
		return;
	}
	ok("both entries are read", scripts.count == 2u, NULL);
	if (scripts.count == 2u) {
		equals("an interface's hook names its interface", scripts.items[0].interface, "eth0");
		equals("  and no network", scripts.items[0].network, "");
		equals("a network's hook names its network", scripts.items[1].network, "home");
		equals("  and no interface", scripts.items[1].interface, "");
	}
	ncfg_client_hook_scripts_free(&scripts);
	staged_close(&staged);
}

static void a_daemon_refusal_is_a_zero_and_its_own_message(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_plan_t plan;
	ncfg_journal_t journal;

	static const char refusal[] =
	    "{\"response\":\"error\",\"message\":\"the root tier is root's\"}\n"
	    "{\"response\":\"error\",\"message\":\"the root tier is root's\"}\n";

	if (!staged_open(&staged, "a refusal can be staged", refusal)) {
		return;
	}
	/* The daemon's sentence and not one of this library's: a refusal names
	 * the tier that would have been needed, and replacing it would throw
	 * away the half that says what to do about it. */
	ok("a refused plan is a zero, not a failure to reach anything",
	   ncfg_client_plan_of(staged.client, &plan, err, sizeof(err)) == 0, NULL);
	equals("and err holds the daemon's own words", err, "the root tier is root's");
	ok("and the model is left empty rather than half filled in",
	   plan.actions == NULL && plan.action_count == 0u, NULL);

	ok("the same for an apply",
	   ncfg_client_apply(staged.client, 0, NULL, &journal, err, sizeof(err)) == 0, NULL);
	equals("with the same message", err, "the root tier is root's");
	staged_close(&staged);
}

/* ------------------------------------------------------- the user's events */

/* 10.1046: this user's own host's events, held on its socket under
 * $XDG_RUNTIME_DIR, past `ok events`, with what follows left to the reader. A
 * child plays the host, bounded by an alarm. */
static void the_user_hosts_events_are_held(void)
{
	char  dir[] = "/tmp/ncfg-user-events.XXXXXX";
	char  path[256];
	char  why[NCFG_ERROR_MAX] = "";
	char  line[64] = "";
	pid_t child;
	int   listener;
	int   fd;

	if (!mkdtemp(dir)) {
		ok("a runtime directory for the user's host", 0, strerror(errno));
		return;
	}
	snprintf(path, sizeof(path), "%s/fuzznet", dir);
	(void)mkdir(path, 0700);
	snprintf(path, sizeof(path), "%s/fuzznet/fuzznetd.sock", dir);
	listener = listen_at(path);
	if (listener < 0) {
		ok("the user's host listens", 0, strerror(errno));
		return;
	}
	child = fork();
	if (child == 0) {
		char asked[64];
		int  server;

		alarm(10);
		server = accept(listener, NULL, NULL);
		if (server >= 0 && read_request(server, asked, sizeof(asked)) > 0 &&
		    strcmp(asked, "get events\n") == 0) {
			send_bytes(server, "ok events\nevent estate -\n");
		}
		sleep(1);
		_exit(0);
	}
	(void)setenv("XDG_RUNTIME_DIR", dir, 1);
	fd = ncfg_fuzznet_user_events_hold(why, sizeof(why));
	ok("this user's host's events are held on its socket", fd >= 0, why);
	if (fd >= 0) {
		ssize_t got = read(fd, line, sizeof(line) - 1u);

		line[got > 0 ? got : 0] = '\0';
		equals("  and what follows `ok events` is left to the reader", line,
		       "event estate -\n");
		close(fd);
	}
	(void)waitpid(child, NULL, 0);
	close(listener);
	unlink(path);
	snprintf(path, sizeof(path), "%s/fuzznet", dir);
	rmdir(path);
	rmdir(dir);
}

/* 10.1047: the machines this user's host is visiting, from `list visit`: only
 * a visit that is `in`, by its key. A child plays the host, bounded by an alarm. */
static void the_machines_visited_are_listed(void)
{
	char  dir[] = "/tmp/ncfg-visits.XXXXXX";
	char  path[256];
	char  why[NCFG_ERROR_MAX] = "";
	char  keys[4][NCFG_FUZZNET_KEY_TEXT];
	size_t count = 0;
	pid_t child;
	int   listener;
	int   listed;

	if (!mkdtemp(dir)) {
		ok("a directory for the host", 0, strerror(errno));
		return;
	}
	snprintf(path, sizeof(path), "%s/fz.sock", dir);
	listener = listen_at(path);
	if (listener < 0) {
		ok("the host listens", 0, strerror(errno));
		return;
	}
	child = fork();
	if (child == 0) {
		char asked[64];
		int  server;

		alarm(10);
		server = accept(listener, NULL, NULL);
		if (server >= 0 && read_request(server, asked, sizeof(asked)) > 0 &&
		    strcmp(asked, "list visit 0\n") == 0) {
			send_bytes(server, "ok 0 2 0 "
			    "c0d36508f3aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,"
			    "login:al,192.0.2.7:46688,in,lab,40,2 "
			    "d1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,"
			    "login:al,192.0.2.8:46688,refused,-,0,0\n");
		}
		sleep(1);
		_exit(0);
	}
	listed = ncfg_fuzznet_visits(path, keys, 4u, &count, why, sizeof(why));
	ok("the visits are listed", listed, why);
	ok("  only the one that is in, by its whole key",
	   listed && count == 1u && strncmp(keys[0], "c0d36508f3aa", 12u) == 0 &&
	       strlen(keys[0]) == 64u, NULL);
	(void)waitpid(child, NULL, 0);
	close(listener);
	unlink(path);
	rmdir(dir);
}

/* ----------------------------------------------------------------- monitor */

static void the_monitor_hands_over_one_event_at_a_time(void)
{
	char path[128];
	char err[NCFG_ERROR_MAX];
	char sent[256];
	ncfg_event_t event;

	int listener = listen_somewhere(path, sizeof(path));
	if (listener < 0) {
		ok("a socket to monitor can be made", 0, strerror(errno));
		return;
	}
	ncfg_monitor_t *monitor = ncfg_monitor_open(path, err, sizeof(err));
	if (!monitor) {
		ok("a monitor connects", 0, err);
		close(listener);
		unlink(path);
		return;
	}
	ok("a monitor connects", 1, NULL);

	int server = accept(listener, NULL, NULL);
	if (server < 0) {
		ok("and the daemon side accepts it", 0, strerror(errno));
		ncfg_monitor_close(monitor);
		close(listener);
		unlink(path);
		return;
	}
	equals("and asks for a stream", received(server, sent, sizeof(sent)),
	       "{\"request\":\"monitor\"}\n");
	ok("and offers a descriptor an event loop can watch", ncfg_monitor_fd(monitor) >= 0, NULL);

	/* Two events in one write and the front half of a third: what a daemon
	 * that emitted a burst and then began another line looks like. */
	send_bytes(server,
	       "{\"response\":\"event\",\"event\":\"observed\","
	       "\"summary\":\"eth0 gained an address\"}\n"
	       "{\"response\":\"event\",\"event\":\"drift\",\"interface\":\"eth0\","
	       "\"summary\":\"an address we installed is gone\",\"action\":\"reconciled\"}\n");
	send_bytes(server, "{\"response\":\"event\",\"event\":\"confirm_armed\",\"sec");

	int got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("the first event arrives", got == 1, err);
	if (got == 1) {
		equals("with the daemon's own kind", event.kind, "observed");
		equals("and its own sentence", event.summary, "eth0 gained an address");
		ok("and the whole line, for a pane that wants everything",
		   strstr(event.raw, "\"response\":\"event\"") != NULL, event.raw);
		equals("and an event about no interface says so with an empty string",
		       event.interface, "");
		ncfg_event_free(&event);
	}

	got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("the second is not lost to the read that fetched the first", got == 1, err);
	if (got == 1) {
		equals("and is the other one", event.kind, "drift");
		equals("with the interface it is about", event.interface, "eth0");
		equals("and the daemon's summary rather than one of ours", event.summary,
		       "an address we installed is gone");
		ncfg_event_free(&event);
	}

	/* The ordinary answer, and the one a UI must not treat as trouble: a
	 * monitor that returned -1 here would put an error in a pane every time
	 * the daemon paused mid-line. */
	got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("half an event is nothing yet rather than an error", got == 0, err);
	ok("and says nothing, since there is nothing wrong", err[0] == '\0', err);

	send_bytes(server, "onds\":90}\n");
	got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("and the half that was kept completes the line", got == 1, err);
	if (got == 1) {
		equals("into the event it was", event.kind, "confirm_armed");
		/* Composed, because this event carries a number and nothing a
		 * pane could draw. Every kind that has words of its own keeps
		 * them. */
		equals("with a summary made for an event that has none of its own",
		       event.summary, "a confirm window is open for 90 seconds");
		ncfg_event_free(&event);
	}

	/* The other two kinds that carry no summary. A reload that failed has
	 * the compiler's diagnostics, which are words netcfgd already chose --
	 * so they are used rather than summarised into "reload failed", which
	 * is the sentence that sends somebody to the log to find out which
	 * line. */
	send_bytes(server,
	       "{\"response\":\"event\",\"event\":\"reloaded\",\"ok\":false,"
	       "\"diagnostics\":\"netcfgd.conf:3: unknown key\"}\n"
	       "{\"response\":\"event\",\"event\":\"confirm_resolved\","
	       "\"confirmed\":false}\n");

	got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("a failed reload arrives", got == 1, err);
	if (got == 1) {
		equals("and shows the compiler's own diagnostics", event.summary,
		       "netcfgd.conf:3: unknown key");
		ncfg_event_free(&event);
	}

	got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("a resolved confirm window arrives", got == 1, err);
	if (got == 1) {
		/* Confirmed and reverted are the two things that window can end
		 * as, and a pane that said "resolved" for both would be telling
		 * an operator nothing at the one moment they are watching. */
		equals("and says which way it went", event.summary, "the change was reverted");
		ncfg_event_free(&event);
	}

	/* A monitor that silently stopped would leave a pane looking merely
	 * quiet, which is the failure the header names. */
	close(server);
	got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("a stream that ends says so rather than going quiet", got == -1, NULL);
	ok("and names what happened", err[0] != '\0', NULL);

	ncfg_monitor_close(monitor);
	close(listener);
	unlink(path);
}

/*
 * What this connection may do, read off the handshake.
 *
 * Three independent answers and not a level. netcfgd's tiers are three group
 * memberships, and a machine may grant `root` to a group somebody is in while
 * `wifi` goes to one they are not -- so a client that filled in everything
 * "below" the highest would offer something the daemon refuses.
 */
static void the_handshake_says_what_this_connection_may_do(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_tiers_t tiers;

	/* Deliberately not a prefix: observe and admin, and no wifi. */
	const char *answers =
	    "{\"response\":\"hello\",\"protocol\":{\"major\":1,\"minor\":0},"
	    "\"schema\":{\"major\":1,\"minor\":0},\"tiers\":[\"observe\",\"admin\"]}\n"
	    "{\"response\":\"hello\",\"protocol\":{\"major\":1,\"minor\":0},"
	    "\"schema\":{\"major\":1,\"minor\":0}}\n"
	    "{\"response\":\"error\",\"message\":\"go away\"}\n";
	if (!staged_open(&staged, "a handshake can be staged", answers)) {
		return;
	}

	ok("the tiers are read", ncfg_client_tiers(staged.client, &tiers, err, sizeof(err)) == 1,
	   err);
	ok("and a tier the daemon named is held", tiers.view == 1 && tiers.root == 1, NULL);
	ok("and one it did not name is not, whatever its neighbours say",
	   tiers.laptop == 0, NULL);

	/* A daemon older than the field. Reported as success with nothing set, so
	 * the caller decides -- greying out every button against a daemon that
	 * would have answered is as wrong as offering everything. */
	ok("a daemon that says nothing is not a failure",
	   ncfg_client_tiers(staged.client, &tiers, err, sizeof(err)) == 1, err);
	ok("and grants nothing of its own accord",
	   tiers.view == 0 && tiers.laptop == 0 && tiers.root == 0, NULL);

	/* And a refusal is a failure, with nothing granted. */
	ok("a refused handshake is a failure",
	   ncfg_client_tiers(staged.client, &tiers, err, sizeof(err)) == 0, NULL);
	ok("and grants nothing", tiers.view == 0 && tiers.laptop == 0 && tiers.root == 0,
	   NULL);
	staged_close(&staged);
}

/*
 * Consent goes out as the daemon spells it, or not at all.
 *
 * The exact bytes, because this is the one request where being wrong is worse
 * than failing: a client that put an interface in the wrong list would have the
 * operator agreeing to leave a private key behind when they agreed to a brief
 * outage, and the daemon would do it. Two lists and never one flag, which is
 * `ncfg`'s own shape -- "deliberately not a blanket --force".
 */
static void consent_goes_out_the_way_the_daemon_spells_it(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	char sent[512];
	ncfg_journal_t journal;

	char answers[4096];
	snprintf(answers, sizeof(answers), "%s%s%s", journal_response, journal_response,
	     journal_response);
	if (!staged_open(&staged, "an apply with consent can be staged", answers)) {
		return;
	}

	const char *const disrupt[] = { "eth0", "wlan0" };
	const char *const strand[] = { "wg0" };

	/* Both lists, and a window, in the order the witness pins them. */
	ncfg_consent_t both = { disrupt, 2u, strand, 1u };
	if (ncfg_client_apply(staged.client, 90, &both, &journal, err, sizeof(err))) {
		equals("both consent lists reach the daemon",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"apply\",\"confirm\":90,"
		       "\"allow_disruption\":[\"eth0\",\"wlan0\"],"
		       "\"strand_credentials\":[\"wg0\"]}\n");
		ncfg_client_journal_free(&journal);
	} else {
		ok("both consent lists reach the daemon", 0, err);
	}

	/* One list alone leaves the other out entirely rather than sending an
	 * empty array: absent and empty mean the same thing to the daemon, and
	 * only one of them makes "did somebody consent to anything" answerable by
	 * looking at the request. */
	ncfg_consent_t one = { NULL, 0u, strand, 1u };
	if (ncfg_client_apply(staged.client, 0, &one, &journal, err, sizeof(err))) {
		equals("a list nobody filled in is not mentioned",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"apply\",\"strand_credentials\":[\"wg0\"]}\n");
		ncfg_client_journal_free(&journal);
	} else {
		ok("a list nobody filled in is not mentioned", 0, err);
	}

	/* An interface name is not guaranteed to be a bare word. Interpolated,
	 * this one would end the string and consent to something else. */
	const char *const odd[] = { "we\"ird" };
	ncfg_consent_t quoted = { odd, 1u, NULL, 0u };
	if (ncfg_client_apply(staged.client, 0, &quoted, &journal, err, sizeof(err))) {
		equals("and a name with a quote in it is escaped rather than interpolated",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"apply\",\"allow_disruption\":[\"we\\\"ird\"]}\n");
		ncfg_client_journal_free(&journal);
	} else {
		ok("and a name with a quote in it is escaped rather than interpolated", 0, err);
	}
	staged_close(&staged);
}

/*
 * The stream's other first line: a refusal.
 *
 * netcfgd answers `monitor` by saying nothing and streaming, so the only line
 * it ever writes for a client it will not serve is the refusal itself, and then
 * it closes. That makes this the ordinary experience of an unprivileged desktop
 * user opening the events pane -- not an edge case -- and the two ways to get
 * it wrong both end with a pane that lies: parse the refusal as an event and it
 * is drawn as a line of network activity, or notice only the close and report
 * "the stream ended" instead of the sentence naming the tier (0013) that would
 * have been needed.
 */
static void a_refused_stream_says_which_tier_it_wanted(void)
{
	char path[128];
	char err[NCFG_ERROR_MAX];
	char sent[256];
	ncfg_event_t event;

	int listener = listen_somewhere(path, sizeof(path));
	if (listener < 0) {
		ok("a socket to refuse on can be made", 0, strerror(errno));
		return;
	}
	ncfg_monitor_t *monitor = ncfg_monitor_open(path, err, sizeof(err));
	if (!monitor) {
		/* Opening still succeeds: the tier check happens on the daemon's
		 * side after the request, so there is nothing to refuse yet. */
		ok("a monitor connects before it is refused", 0, err);
		close(listener);
		unlink(path);
		return;
	}
	ok("a monitor connects before it is refused", 1, NULL);

	int server = accept(listener, NULL, NULL);
	if (server < 0) {
		ok("and the daemon side accepts it", 0, strerror(errno));
		ncfg_monitor_close(monitor);
		close(listener);
		unlink(path);
		return;
	}
	(void)received(server, sent, sizeof(sent));

	send_bytes(server, "{\"response\":\"error\",\"message\":\"monitor needs the view "
	           "tier; you are in none of its groups\"}\n");
	close(server);

	int got = ncfg_monitor_next(monitor, &event, err, sizeof(err));
	ok("a refusal is a failure of the stream, not an event on it", got == -1, NULL);
	equals("and arrives as the daemon's own sentence", err,
	       "monitor needs the view tier; you are in none of its groups");

	ncfg_monitor_close(monitor);
	close(listener);
	unlink(path);
}

static void freeing_what_was_never_filled_in_is_nothing(void)
{
	ncfg_links_t links;
	ncfg_plan_t plan;
	ncfg_journal_t journal;
	ncfg_event_t event;

	memset(&links, 0, sizeof(links));
	memset(&plan, 0, sizeof(plan));
	memset(&journal, 0, sizeof(journal));
	memset(&event, 0, sizeof(event));

	/* A caller that never made the request still has one of these on its
	 * stack, and the error paths inside the library free structs they only
	 * half filled. Both end up here. */
	ncfg_links_free(&links);
	ncfg_client_plan_free(&plan);
	ncfg_client_journal_free(&journal);
	ncfg_event_free(&event);
	ncfg_links_free(NULL);
	ncfg_client_plan_free(NULL);
	ncfg_client_journal_free(NULL);
	ncfg_event_free(NULL);

	ok("freeing a model that was never filled in is nothing",
	   links.items == NULL && links.count == 0u && plan.actions == NULL &&
	       plan.warnings == NULL && plan.stranded_count == 0u &&
	       journal.items == NULL && event.kind == NULL && event.raw == NULL,
	   NULL);
}

/* ------------------------------------------------------------ conformance
 *
 * The facts this implementation extracts, in a form the Rust one can be asked
 * for too.
 *
 * `make conformance` runs both over the same witness and diffs. That is the
 * only check in this tree that compares two *clients* rather than a client
 * against the daemon: the schema witness pins what netcfgd sends, and nothing
 * pinned what a second implementation made of it -- which is how three clients
 * came to spell one access point's name three ways.
 *
 * A dump mode on the test binary rather than a program of its own, because the
 * staging harness above is what makes the typed calls reachable without a
 * daemon, and a second copy of it would be the thing that drifts next.
 */
static void dump_scan(FILE *out, unsigned line, const char *response)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_scan_t scan;
	/* Two bytes larger than the caller's line buffer, so a maximum-length
	 * witness line plus its newline cannot be truncated into a different
	 * message -- which is a silent corruption, not a short one. */
	char answer[65538];

	snprintf(answer, sizeof(answer), "%s\n", response);
	if (!staged_open(&staged, "staging a scan for the dump", answer)) {
		return;
	}
	if (ncfg_client_wifi_scan(staged.client, "wlan0", &scan, err, sizeof(err))) {
		fprintf(out, "scan %u interface=%s\n", line, scan.interface);
		for (size_t i = 0; i < scan.count; i++) {
			const ncfg_access_point_t *ap = &scan.items[i];
			fprintf(out, "scan %u ap[%zu] bssid=%s\n", line, i, ap->bssid);
			fprintf(out, "scan %u ap[%zu] ssid=%s\n", line, i, ap->ssid);
			fprintf(out, "scan %u ap[%zu] named=%d\n", line, i, ap->named);
			fprintf(out, "scan %u ap[%zu] display=%s\n", line, i, ap->display);
			fprintf(out, "scan %u ap[%zu] configured=%s\n", line, i, ap->configured);
			fprintf(out, "scan %u ap[%zu] frequency=%d\n", line, i, ap->frequency);
			fprintf(out, "scan %u ap[%zu] signal=%d\n", line, i, ap->signal);
			fprintf(out, "scan %u ap[%zu] secured=%d\n", line, i, ap->secured);
		}
		ncfg_scan_free(&scan);
	} else {
		fprintf(out, "scan %u refused=%s\n", line, err);
	}
	staged_close(&staged);
}

static void dump_wifi_status(FILE *out, unsigned line, const char *response)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_wifi_status_t state;
	char answer[65538];

	snprintf(answer, sizeof(answer), "%s\n", response);
	if (!staged_open(&staged, "staging a wifi status for the dump", answer)) {
		return;
	}
	if (ncfg_client_wifi_status(staged.client, "wlan0", &state, err, sizeof(err))) {
		fprintf(out, "status %u interface=%s\n", line, state.interface);
		fprintf(out, "status %u state=%s\n", line, state.state);
		fprintf(out, "status %u ssid=%s\n", line, state.ssid);
		fprintf(out, "status %u name=%s\n", line, state.name);
		fprintf(out, "status %u bssid=%s\n", line, state.bssid);
		fprintf(out, "status %u network=%s\n", line, state.network);
		ncfg_wifi_status_free(&state);
	} else {
		fprintf(out, "status %u refused=%s\n", line, err);
	}
	staged_close(&staged);
}

/*
 * The naming cases both implementations are asked to render.
 *
 * Fixed rather than taken from the witness, and that is not belt-and-braces:
 * the witness carries exactly one access point and it has a text name, so the
 * two cases that actually drifted -- a hidden network and an SSID that is not
 * text -- appear in it nowhere. Drifting the C renderer back to its old
 * spelling was not caught until this table existed, which is this tree's own
 * rule about a gate that has never seen its subject.
 */
static const int naming_named[] = { 1, 1, 0 };
static const char *const naming_names[] = { "home", "", "" };
static const char *const naming_ssids[] = { "686f6d65", "", "ff00ff" };

/* The kind/name pairs the radio heuristic is asked about. Fixed rather than
 * taken from the witness, because the interesting cases -- a kind the kernel
 * did not give, a name that only looks wireless -- are ones no witness line
 * happens to contain. */
static const char *const radio_kinds[] = { "wlan", "",     "bridge", "vlan",
	                   "",     "",     "wlan" };
static const char *const radio_names[] = { "wlan0", "wlp0s20f3", "wl-bridge",
	                   "wlan0.10", "eth0", "wwan0", "enp1s0" };

/* What the radio rule is for, which the conformance diff cannot say.
 *
 * That target compares this library against `ncfg tui`'s Rust, and the two were
 * written from each other -- so they agree by construction and would agree just
 * as loudly about a wrong answer. This is the second witness on this side, and
 * it asserts the *ordering* rather than the two easy cases: a kind the kernel
 * gave decides alone, and the name is reached only where there is no kind.
 *
 * The last two are the ones that were wrong before. A VLAN on a radio inherits
 * the radio's name, so `wlan0.10` needed no odd naming to be called a radio. */
static void a_kind_the_kernel_gave_wins_over_the_name(void)
{
	ok("no kind, wireless name", ncfg_link_is_wireless("", "wlp0s20f3"), NULL);
	ok("null kind, wireless name", ncfg_link_is_wireless(NULL, "wlan0"), NULL);
	ok("no kind, wired name", !ncfg_link_is_wireless("", "eth0"), NULL);
	ok("no kind, wwan is not wlan", !ncfg_link_is_wireless("", "wwan0"), NULL);

	ok("kind wlan beats a wired name", ncfg_link_is_wireless("wlan", "enp1s0"), NULL);
	ok("a vlan on a radio is not a radio", !ncfg_link_is_wireless("vlan", "wlan0.10"),
	    "a VLAN inherits the radio's name");
	ok("a bridge is not a radio", !ncfg_link_is_wireless("bridge", "wl-br0"),
	    "sorts ahead of wlan0, so the TUI would have picked it");
}

/* Of several radios a screen shows one, and the first the kernel lists is as likely the one
 * doing nothing. Each case differs from the one before in what the second radio has. */
static void the_radio_in_use_is_shown(void)
{
#define TWO(first, second, rest) "{\"links\":[{\"name\":\"eth0\",\"wireless\":false}," \
	"{\"name\":\"wlan0\",\"wireless\":true" first "},{\"name\":\"wlan1\",\"wireless\":true" second \
	"}]" rest "}"
#define OUT(name) ",\"routes\":[{\"interface\":\"" name "\",\"destination\":\"default\",\"table\":254}]"
#define AP(name, runs) ",\"backends\":[{\"kind\":\"access_point\",\"interface\":\"" name \
	"\",\"running\":" runs "}]"
	static const struct {
		const char *what;
		const char *status;
		int         shown;
		int         offering;
	} cases[] = {
		{ "two alike: the first", TWO("", "", ""), 1, -1 },
		{ "the one that joined a network", TWO("", ",\"network\":\"home\"", ""), 2, -1 },
		{ "the one the internet goes through, over one merely joined",
		    TWO(",\"network\":\"home\"", ",\"network\":\"cafe\"", OUT("wlan1")), 2, -1 },
		{ "a default route of another table counts for nothing", TWO("", "",
		    ",\"routes\":[{\"interface\":\"wlan1\",\"destination\":\"default\",\"table\":100}]"), 1, -1 },
		{ "the one that is on", TWO(",\"rfkill\":{\"soft\":true,\"hard\":false}", "", ""), 2, -1 },
		{ "an idle one, over one this machine's access point is on",
		    TWO("", "", AP("wlan0", "true")), 2, 1 },
		{ "an access point that is not running counts for nothing",
		    TWO("", "", AP("wlan0", "false")), 1, -1 },
		{ "a cable is no radio, whatever goes through it", TWO("", "", OUT("eth0")), 1, -1 },
		{ "none", "{\"links\":[{\"name\":\"eth0\",\"wireless\":false}]}", -1, -1 },
		{ "no links at all", "{}", -1, -1 },
	};
	size_t at;

	for (at = 0; at < sizeof(cases) / sizeof(cases[0]); at++) {
		char             err[NCFG_ERROR_MAX] = "";
		ncfg_json_doc_t *doc = ncfg_json_parse(cases[at].status, strlen(cases[at].status), err,
		    sizeof(err));

		ok(cases[at].what, doc &&
		    ncfg_radio_main(doc, ncfg_json_root(doc)) == cases[at].shown &&
		    ncfg_radio_offering(doc, ncfg_json_root(doc)) == cases[at].offering, err);
		ncfg_json_free(doc);
	}
#undef TWO
#undef OUT
#undef AP
}

static void dump_facts(const char *witness, const char *out_path)
{
	FILE *file = fopen(witness, "r");
	FILE *out = fopen(out_path, "w");

	if (!file || !out) {
		fprintf(stderr, "conformance: cannot open %s or %s\n", witness, out_path);
		exit(1);
	}

	char line[65536];
	unsigned number = 0;
	while (fgets(line, sizeof(line), file)) {
		size_t length = strlen(line);
		while (length && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
			line[--length] = '\0';
		}
		number++;
		if (!length || line[0] == '#') {
			continue;
		}
		char err[NCFG_ERROR_MAX];
		ncfg_json_doc_t *doc = ncfg_json_parse(line, length, err, sizeof(err));
		if (!doc) {
			continue;
		}
		uint32_t tag = ncfg_json_member(doc, ncfg_json_root(doc), "response");
		int is_scan = ncfg_json_string_equals(doc, tag, "wifi_scan");
		int is_status = ncfg_json_string_equals(doc, tag, "wifi_status");
		ncfg_json_free(doc);

		if (is_scan) {
			dump_scan(out, number, line);
		} else if (is_status) {
			dump_wifi_status(out, number, line);
		}
	}
	fclose(file);

	for (size_t i = 0; i < sizeof(naming_named) / sizeof(naming_named[0]); i++) {
		char *display = ncfg_access_point_display(naming_named[i], naming_names[i],
		                     naming_ssids[i]);
		fprintf(out, "name named=%d name=%s ssid=%s display=%s\n", naming_named[i],
		    naming_names[i], naming_ssids[i], display ? display : "(oom)");
		free(display);
	}

	for (size_t i = 0; i < sizeof(radio_kinds) / sizeof(radio_kinds[0]); i++) {
		fprintf(out, "radio kind=%s name=%s wireless=%d\n", radio_kinds[i],
		    radio_names[i], ncfg_link_is_wireless(radio_kinds[i], radio_names[i]));
	}
	fclose(out);
}

/*
 * What a tray offers to join, from a scan.
 *
 * Both trays draw this list, so the rule is tested once, here, rather than in
 * either of them. The scan carries every case the rule distinguishes: an
 * access point nothing names, two carrying one network, two networks sharing
 * an SSID, and one that sent no text name.
 */
static ncfg_access_point_t heard_point(const char *name, const char *configured, int signal)
{
	ncfg_access_point_t point = {};

	point.name = (char *)name;
	point.named = *name != '\0';
	point.configured = (char *)configured;
	point.signal = signal;
	return point;
}

static void join_choices_are_the_saved_networks_heard(void)
{
	ncfg_access_point_t points[] = {
		heard_point("Cafe", "", -40),
		heard_point("Home", "home", -70),
		heard_point("Home", "home", -50),
		heard_point("Office", "office", -60),
		heard_point("Corp", "corp-psk", -75),
		heard_point("Corp", "corp-eap", -72),
		heard_point("", "attic", -80),
	};
	ncfg_join_choices_t choices = {};

	int got = ncfg_join_choices(points, sizeof(points) / sizeof(points[0]), "office", &choices);
	ok("the join choices are built", got == 1, NULL);
	ok("one per saved network, and none for a network nothing names", choices.count == 5,
	    NULL);
	if (choices.count == 5) {
		equals("the strongest first", choices.items[0].network, "home");
		ok("at the strongest signal any of its access points was heard at",
		    choices.items[0].signal == -50, NULL);
		equals("labelled with the name it broadcasts", choices.items[0].label, "Home");
		ok("the network the radio is on is current", choices.items[1].current &&
		    !strcmp(choices.items[1].network, "office"), NULL);
		ok("and only that one", !choices.items[0].current && !choices.items[2].current &&
		    !choices.items[3].current && !choices.items[4].current, NULL);
		/* Both halves of the pair, which is the half the first draft of this
		 * rule got wrong: relabelling in place left the second bare. */
		equals("two networks with one name carry their ids", choices.items[2].label,
		    "Corp  (corp-eap)");
		equals("both of them", choices.items[3].label, "Corp  (corp-psk)");
		equals("a network that sent no name is labelled by its id", choices.items[4].label,
		    "attic");
	}
	ncfg_join_choices_free(&choices);

	got = ncfg_join_choices(points, 1, NULL, &choices);
	ok("a scan of only unnamed networks offers nothing", got == 1 && choices.count == 0,
	    NULL);
	ncfg_join_choices_free(&choices);
}

/*
 * What a tray offers to add, from the same kind of scan.
 *
 * The cases are the ones the rule excludes, each beside a case it keeps: an
 * SSID saved under one access point and heard unsaved from another, a hidden
 * name, and two access points for one new SSID whose flags differ -- the
 * stronger one's are the ones carried. An OWE network is offered, saying so.
 */
static ncfg_access_point_t new_point(const char *ssid, const char *name, const char *configured,
                                     int signal, int secured)
{
	ncfg_access_point_t point = heard_point(name, configured, signal);

	point.ssid = (char *)ssid;
	point.secured = secured;
	return point;
}

static void new_choices_are_the_unsaved_networks_heard(void)
{
	ncfg_access_point_t points[] = {
		new_point("43616665", "Cafe", "", -60, 0),
		new_point("43616665", "Cafe", "", -45, 1),
		new_point("486f6d65", "Home", "home", -70, 1),
		new_point("486f6d65", "Home", "", -40, 1),
		new_point("", "", "", -30, 0),
		new_point("4c6962", "Lib", "", -75, 1),
		new_point("4f7765", "Owe", "", -35, 0),
	};
	points[5].enterprise = 1;
	points[6].owe = 1;
	ncfg_new_choices_t choices = {};

	int got = ncfg_new_choices(points, sizeof(points) / sizeof(points[0]), &choices);
	ok("the new choices are built", got == 1, NULL);
	ok("one per unsaved SSID, and none hidden or saved", choices.count == 3, NULL);
	if (choices.count == 3) {
		equals("the strongest first", choices.items[0].label, "Owe");
		ok("an OWE network says so, and is not secured", choices.items[0].owe == 1 &&
		    choices.items[0].secured == 0, NULL);
		equals("carrying the SSID as hex", choices.items[1].ssid, "43616665");
		ok("at the strongest signal heard", choices.items[1].signal == -45, NULL);
		ok("with the strongest access point's security", choices.items[1].secured == 1 &&
		    choices.items[1].owe == 0, NULL);
		equals("then the next", choices.items[2].label, "Lib");
		ok("an 802.1X network says so", choices.items[2].enterprise == 1, NULL);
	}
	ncfg_new_choices_free(&choices);

	got = ncfg_new_choices(points + 2, 1, &choices);
	ok("a scan of only saved networks offers nothing new", got == 1 && choices.count == 0,
	    NULL);
	ncfg_new_choices_free(&choices);
}

/*
 * A radio switched off says so. Not in the conformance dump, which the Rust
 * CLI's must match line for line: this is the C client reading a member the
 * daemon has sent since 0062 and every client here dropped.
 */
static void a_switched_off_radio_says_so(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_wifi_status_t state;

	if (!staged_open(&staged, "a blocked status can be staged",
	    "{\"response\":\"wifi_status\",\"interface\":\"wlan0\",\"state\":\"DISCONNECTED\","
	    "\"ssid\":\"\",\"name\":\"\",\"bssid\":\"\",\"network\":\"\",\"blocked\":"
	    "\"the radio is switched off at phy0 in software, which `rfkill unblock wifi` "
	    "clears\"}\n"
	    "{\"response\":\"wifi_status\",\"interface\":\"wlan0\",\"state\":\"COMPLETED\","
	    "\"ssid\":\"686f6d65\",\"name\":\"home\",\"bssid\":\"00:11:22:33:44:55\","
	    "\"network\":\"home\"}\n")) {
		return;
	}
	int got = ncfg_client_wifi_status(staged.client, "wlan0", &state, err, sizeof(err));
	ok("a switched-off radio's status arrives", got == 1, err);
	if (got == 1) {
		ok("and says what switched it off and what clears it",
		    strstr(state.blocked, "rfkill unblock wifi") != NULL, state.blocked);
		ncfg_wifi_status_free(&state);
	}
	got = ncfg_client_wifi_status(staged.client, "wlan0", &state, err, sizeof(err));
	ok("a radio that is on", got == 1, err);
	if (got == 1) {
		equals("says nothing about it", state.blocked, "");
		ok("and an answer with no list has none", state.not_trying_count == 0 &&
		    state.not_trying == NULL, NULL);
		ncfg_wifi_status_free(&state);
	}
	staged_close(&staged);
}

/* The networks the supplicant has given up on, from the witness's own line:
 * the half of a status `state` cannot say (0192). */
static void a_status_says_what_is_not_being_tried(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	ncfg_wifi_status_t state;

	if (!staged_open(&staged, "a status with networks not tried can be staged",
	    "{\"response\":\"wifi_status\",\"interface\":\"wlan0\",\"state\":\"SCANNING\","
	    "\"ssid\":\"\",\"name\":\"\",\"bssid\":\"\",\"network\":\"\",\"not_trying\":["
	    "{\"ssid\":\"4f6666696365\",\"name\":\"Office\",\"flags\":\"[TEMP-DISABLED]\"},"
	    "{\"ssid\":\"4c6162\",\"name\":\"Lab\",\"flags\":\"[DISABLED]\"}]}\n")) {
		return;
	}
	int got = ncfg_client_wifi_status(staged.client, "wlan0", &state, err, sizeof(err));
	ok("a status with networks not tried arrives", got == 1, err);
	if (got == 1) {
		ok("carrying both", state.not_trying_count == 2, NULL);
		if (state.not_trying_count == 2) {
			equals("the one given up on, by name", state.not_trying[0].name, "Office");
			equals("with the supplicant's flags", state.not_trying[0].flags,
			    "[TEMP-DISABLED]");
			equals("and its ssid as hex", state.not_trying[0].ssid, "4f6666696365");
			equals("and the one turned off", state.not_trying[1].flags, "[DISABLED]");
		}
		ncfg_wifi_status_free(&state);
	}
	staged_close(&staged);
}

/* What a tray says unasked when connectivity moves. Both trays say it. */
static void notice_is(const char *what, char *got, const char *wanted)
{
	if (wanted) {
		equals(what, got ? got : "(nothing)", wanted);
	} else {
		ok(what, got == NULL, got);
	}
	free(got);
}

/* The strength a tray shows, on NetworkManager's curve (10.775). */
static void a_signal_reads_as_networkmanager_reads_it(void)
{
	ok("-40 dBm is full strength", ncfg_signal_percent(-40) == 100, NULL);
	ok("and anything stronger is too", ncfg_signal_percent(-20) == 100, NULL);
	ok("-100 dBm is nothing", ncfg_signal_percent(-100) == 0, NULL);
	ok("and anything weaker is too", ncfg_signal_percent(-110) == 0, NULL);
	ok("-53 dBm is 79, as a real NetworkManager said", ncfg_signal_percent(-53) == 79,
	    NULL);
	ok("-70 dBm is half", ncfg_signal_percent(-70) == 50, NULL);
}

static void a_tray_says_when_the_network_moves(void)
{
	/* Nothing named, which the daemon does where no default route runs
	 * (10.777): said without a name, never as "to ." */
	notice_is("routed with no link named is said without a name",
	    ncfg_connectivity_notice(ncfg_rung_offline, "", ncfg_rung_routed, ""), "Connected.");
	notice_is("and losing the route with none named too",
	    ncfg_connectivity_notice(ncfg_rung_routed, "", ncfg_rung_local, ""),
	    "No default route: connected, and nowhere to send traffic.");
	notice_is("joining says where",
	    ncfg_connectivity_notice(ncfg_rung_offline, "", ncfg_rung_routed, "home"),
	    "Connected to home.");
	notice_is("the second a lease takes is not news",
	    ncfg_connectivity_notice(ncfg_rung_offline, "", ncfg_rung_local, "home"), NULL);
	notice_is("and the route after it is",
	    ncfg_connectivity_notice(ncfg_rung_local, "home", ncfg_rung_routed, "home"),
	    "Connected to home.");
	notice_is("moving to another network is said",
	    ncfg_connectivity_notice(ncfg_rung_routed, "home", ncfg_rung_routed, "cafe"),
	    "Connected to cafe.");
	notice_is("a probe confirming the route is not a change",
	    ncfg_connectivity_notice(ncfg_rung_routed, "home", ncfg_rung_online, "home"), NULL);
	notice_is("nor a probe going quiet",
	    ncfg_connectivity_notice(ncfg_rung_online, "home", ncfg_rung_routed, "home"), NULL);
	notice_is("losing the route on a network is said",
	    ncfg_connectivity_notice(ncfg_rung_online, "home", ncfg_rung_local, "home"),
	    "home has no default route: connected, and nowhere to send traffic.");
	notice_is("losing the network names it",
	    ncfg_connectivity_notice(ncfg_rung_routed, "home", ncfg_rung_offline, ""),
	    "Disconnected from home.");
	notice_is("from a network with no route too",
	    ncfg_connectivity_notice(ncfg_rung_local, "home", ncfg_rung_offline, NULL),
	    "Disconnected from home.");
	notice_is("and with no name, says so plainly",
	    ncfg_connectivity_notice(ncfg_rung_local, NULL, ncfg_rung_offline, NULL),
	    "Disconnected.");
	notice_is("and nothing when nothing moved",
	    ncfg_connectivity_notice(ncfg_rung_offline, "", ncfg_rung_offline, ""), NULL);
}

/*
 * The document's networks, which is a different list from a scan's.
 *
 * A configured network that is not broadcasting appears here and in no scan,
 * and that is the whole reason this call exists: every screen was built on
 * `wifi_scan`, so "which networks have I saved" could only be answered for the
 * ones in range. The fixture therefore carries a network with no counterpart
 * anywhere -- if this only ever ran against a document whose networks were all
 * in range, it would not be testing the case it was written for.
 */
static void saved_networks_come_from_the_document_not_a_scan(void)
{
	struct staged staged;
	ncfg_saved_networks_t networks = {};
	char err[NCFG_ERROR_MAX];

	if (!staged_open(&staged, "a client asking for saved networks connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"networks\":["
	    "{\"id\":\"home\",\"ssid\":\"686f6d65\",\"hidden\":false,"
	    "\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"file\","
	    "\"name\":\"home-secret\"}},\"metric\":50,"
	    "\"autoconnect\":true},"
	    /* An open network refers to no secret, and the field is empty rather
	     * than absent: a screen must be able to tell "needs none" from "has
	     * one you cannot see", and a blank cell spells both the same way. */
	    "{\"id\":\"campus\",\"ssid\":\"63616d707573\",\"hidden\":true,"
	    "\"security\":{\"type\":\"open\"},\"autoconnect\":false}"
	    "],\"globals\":{}}\n")) {
		return;
	}

	int got = ncfg_client_saved_networks(staged.client, &networks, err, sizeof(err));
	ok("the saved networks arrive", got == 1, err);
	if (got == 1) {
		ok("both of them", networks.count == 2, NULL);
		if (networks.count == 2) {
			equals("the first is named by its id", networks.items[0].id, "home");
			equals("and carries the ssid as hex", networks.items[0].ssid, "686f6d65");
			equals("and its security type", networks.items[0].security, "psk");
			/* The reference, so a screen can say a credential is configured
			 * without being able to read one. */
			equals("and the secret it refers to", networks.items[0].credential,
			       "home-secret");
			/* The other ranking, and it runs the other way up. Both are on
			 * one screen, so a reader that took them for one scale would
			 * order half of it backwards. */
			ok("and its metric, where lower wins", networks.items[0].metric == 50,
			   NULL);
			ok("and whether it joins by itself", networks.items[0].autoconnect == 1,
			   NULL);
			/* The second is the one no scan would show: hidden, not
			 * autoconnecting, and with no metric at all. A reader that
			 * defaulted these would look right on the first row and
			 * wrong on this one. */
			equals("the second is there too", networks.items[1].id, "campus");
			equals("with a different security type", networks.items[1].security,
			       "open");
			equals("and an open network refers to no secret",
			       networks.items[1].credential, "");
			/* **Negative, not zero.** 0 is a legal metric and the
			 * strongest one there is, so an absent metric read as 0
			 * would rank every unranked network above every cable. */
			ok("a metric the document did not name is absent, not zero",
			   networks.items[1].metric < 0, NULL);
			ok("and autoconnect false is carried rather than defaulted",
			   networks.items[1].autoconnect == 0, NULL);
			ok("and hidden is carried", networks.items[1].hidden == 1, NULL);
		}
		ncfg_saved_networks_free(&networks);
	}
	staged_close(&staged);
}

/*
 * `none` is a real answer and the default one.
 *
 * A machine whose resolv.conf was written by a NetworkManager that has since
 * been stopped keeps working off a stale file, with netcfgd deliberately not
 * touching it and nothing saying so. That was a real report. The mode has to
 * come back as `none` rather than as an empty string, because a screen cannot
 * tell "not configured" from "could not read it" otherwise.
 */
static void dns_reports_that_it_is_not_managing_resolution(void)
{
	struct staged staged;
	ncfg_dns_t dns = {};
	char err[NCFG_ERROR_MAX];

	/* Two answers: this call asks for the document and then the status,
	 * because the configured mode and whether it has taken effect are
	 * different facts. */
	if (!staged_open(&staged, "a client asking about dns connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"globals\":{\"dns\":"
	    "{\"mode\":\"none\",\"servers\":[],\"search\":[]}}}\n"
	    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"routes\":[],"
	    "\"dns\":[]}\n")) {
		return;
	}

	int got = ncfg_client_dns(staged.client, &dns, err, sizeof(err));
	ok("the dns settings arrive", got == 1, err);
	if (got == 1) {
		equals("and `none` comes back as itself", dns.mode, "none");
		ok("with no servers", dns.server_count == 0, NULL);
		ok("and nothing observed, so it is not managing resolution",
		   dns.managing == 0, NULL);
		ncfg_dns_free(&dns);
	}
	staged_close(&staged);
}

/*
 * Configured servers are objects, and their addresses come back (10.895).
 * Read as strings until 2026-11-21, so the DNS tab listed blanks. A server
 * comes back as the language writes it, port and certificate name with it, and
 * so do the routing domains (10.1012) and the transport and DNSSEC (10.1161):
 * the tab writes every one, and resolv.conf's options are all it cannot.
 */
static void dns_servers_are_read_from_their_objects(void)
{
	struct staged staged;
	ncfg_dns_t dns = {};
	char err[NCFG_ERROR_MAX];

	if (!staged_open(&staged, "a client asking about dns servers connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"globals\":{\"dns\":"
	    "{\"mode\":\"none\",\"servers\":[{\"addr\":\"9.9.9.9\"},"
	    "{\"addr\":\"2620:fe::fe\",\"port\":853,\"sni\":\"dns.example\"},"
	    "{\"addr\":\"192.0.2.1\",\"port\":5353},{\"addr\":\"2620:fe::9\",\"sni\":\"a.example\"}],"
	    "\"transport\":\"tls\",\"dnssec\":\"allow\",\"search\":[\"home.example\"],"
	    "\"domains\":[{\"suffix\":\"corp.example\",\"exclusive\":true},"
	    "{\"suffix\":\"home.example\"}]}}}\n"
	    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"routes\":[],"
	    "\"dns\":[]}\n")) {
		return;
	}
	int got = ncfg_client_dns(staged.client, &dns, err, sizeof(err));
	ok("the dns servers arrive", got == 1, err);
	if (got == 1) {
		static const char *const wanted[] = { "9.9.9.9", "[2620:fe::fe]:853#dns.example",
			"192.0.2.1:5353", "2620:fe::9#a.example" };

		ok("all four of them", dns.server_count == 4, NULL);
		for (size_t at = 0; at < dns.server_count && at < 4; at++) {
			equals("each as the language writes it", dns.servers[at], wanted[at]);
		}
		equals("with DNS over TLS", dns.transport, "tls");
		equals("and DNSSEC", dns.dnssec, "allow");
		equals("and nothing the tab cannot write", dns.unmodelled, "");
		ok("and the routing domains come back as written, `~` for an exclusive one",
		   dns.domains && strcmp(dns.domains, "~corp.example home.example") == 0, dns.domains);
		ncfg_dns_free(&dns);
	}
	staged_close(&staged);
}

/*
 * The switches and controllers a host sets, block and observation side by
 * side (10.1123): matched by name, a block the daemon has not observed yet
 * marked so, what a block leaves out NULL or -1 rather than "" or 0, and the
 * secrets references and never values.
 */
static void switches_and_controllers_are_read_beside_what_was_seen(void)
{
	struct staged            staged;
	ncfg_managed_switches_t  switches = {};
	ncfg_unifis_t            unifis = {};
	char                     err[NCFG_ERROR_MAX];
	int                      got;

	if (!staged_open(&staged, "a client asking for managed switches connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"managed_switches\":["
	    "{\"name\":\"core\",\"address\":\"10.0.0.2\",\"snmp_user\":\"netcfgd\","
	    "\"auth_secret\":{\"provider\":\"file\",\"name\":\"core-auth\"},"
	    "\"privacy_secret\":{\"provider\":\"file\",\"name\":\"core-privacy\"},"
	    "\"vlans\":[\"1: 1 2 3 24\",\"10: 4 5 24t\"],\"vlan_names\":[\"10: staff\"],"
	    "\"uplinks\":[\"24\"],\"ports\":[{\"name\":\"4\",\"alias\":\"\",\"poe\":false}],"
	    "\"save\":true},{\"name\":\"edge\",\"address\":\"10.0.0.3\"}]}\n"
	    "{\"response\":\"status\",\"links\":[],\"managed_switches\":[{\"name\":\"core\","
	    "\"reachable\":true,\"age\":12,\"object_id\":\"1.3.6.1.4.1.11\",\"system_name\":\"sw\","
	    "\"standard_vlans\":true,\"vlans\":[\"1: 1 2 3 24\"],\"ports\":[{\"name\":\"4\","
	    "\"alias\":\"printer\",\"enabled\":1,\"poe\":1,\"pvid\":1,\"link\":0}],"
	    "\"neighbours\":[{\"port\":\"24\",\"system_name\":\"router\",\"port_id\":\"name eth0\","
	    "\"chassis\":\"mac 02:00:00:00:00:01\"}],\"neighbours_note\":\"\"}]}\n")) {
		return;
	}
	got = ncfg_client_managed_switches(staged.client, &switches, err, sizeof(err));
	ok("the managed switches arrive", got == 1 && switches.count == 2u, err);
	if (got == 1 && switches.count == 2u) {
		const ncfg_managed_switch_entry_t *core = &switches.items[0];
		const ncfg_managed_switch_entry_t *edge = &switches.items[1];

		ok("  the block's VLANs, uplink and secrets by reference",
		   core->vlan_count == 2u && strcmp(core->vlans[1], "10: 4 5 24t") == 0 &&
		       core->uplink_count == 1u && strcmp(core->auth_secret, "@secret:core-auth") == 0 &&
		       strcmp(core->community_secret, "") == 0 && core->save == 1,
		   core->auth_secret);
		ok("  a port's alias written empty is \"\", and a PoE it leaves is -1 elsewhere",
		   core->port_count == 1u && core->ports[0].alias && !core->ports[0].alias[0] &&
		       core->ports[0].poe == 0 && core->ports[0].enabled == -1 && !core->system_name,
		   NULL);
		ok("  what the switch holds: a port's link, PVID and PoE, and its neighbour",
		   core->observed && core->reachable && core->age == 12 && core->seen_port_count == 1u &&
		       core->seen_ports[0].link == 0 && core->seen_ports[0].pvid == 1 &&
		       core->seen_ports[0].poe == 1 && core->neighbour_count == 1u &&
		       strcmp(core->neighbours[0].system_name, "router") == 0,
		   NULL);
		ok("  and a block not yet observed says so", !edge->observed && edge->seen_port_count == 0u,
		   NULL);
	}
	ncfg_managed_switches_free(&switches);
	staged_close(&staged);

	if (!staged_open(&staged, "a client asking for unifi controllers connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"unifi\":[{\"name\":\"office\","
	    "\"url\":\"https://192.0.2.1:11443\",\"api_key\":{\"provider\":\"file\",\"name\":\"k\"},"
	    "\"certificate\":\"sha256:aa\",\"site\":\"default\",\"vlans\":[{\"name\":\"staff\","
	    "\"id\":10,\"enabled\":false}],\"access_points\":[{\"name\":\"Office\",\"vlan\":\"staff\","
	    "\"bands\":[\"2.4\",\"5\"],\"fast_roaming\":true,\"security\":{\"type\":\"psk\","
	    "\"passphrase\":{\"provider\":\"file\",\"name\":\"office-psk\"},\"proto\":\"wpa2\"}}]}]}\n"
	    "{\"response\":\"status\",\"links\":[],\"unifi\":[{\"name\":\"office\",\"reached\":false,"
	    "\"problem\":\"not the one recognised\",\"certificate_matches\":0,"
	    "\"presented\":\"sha256:bb\",\"devices\":[{\"name\":\"AP\",\"model\":\"U7 Pro\","
	    "\"state\":\"ONLINE\",\"firmware\":\"8.0.19\",\"firmware_updatable\":true}],"
	    "\"private_read\":true,\"private_note\":\"read, but the site's networks were not\","
	    "\"radios\":[{\"device\":\"02:00:00:00:00:a1\",\"radio\":\"na\",\"band\":\"5\","
	    "\"channel\":36,\"clients\":7,\"utilisation\":-1}],"
	    "\"bssids\":[{\"bssid\":\"02:00:00:00:a1:20\",\"essid\":\"Office\",\"radio\":\"na\","
	    "\"channel\":36,\"clients\":4}],"
	    "\"ports\":[{\"device_name\":\"Rack\",\"port\":1,\"link\":1,\"speed\":1000,"
	    "\"poe_capable\":1,\"poe_mode\":\"auto\",\"poe_watts\":\"4.32\",\"networks_from\":"
	    "\"Uplink trunk\",\"native\":\"Default\",\"tagging\":\"custom\",\"tagged\":"
	    "[\"staff\",\"iot\"]}]}]}\n")) {
		return;
	}
	got = ncfg_client_unifis(staged.client, &unifis, err, sizeof(err));
	ok("the unifi controllers arrive", got == 1 && unifis.count == 1u, err);
	if (got == 1 && unifis.count == 1u) {
		const ncfg_unifi_entry_t *u = &unifis.items[0];

		ok("  the block: its key by reference, a VLAN's choice, a psk's passphrase by reference",
		   strcmp(u->api_key, "@secret:k") == 0 && u->vlan_count == 1u && u->vlans[0].id == 10 &&
		       u->vlans[0].enabled == 0 && u->access_point_count == 1u &&
		       strcmp(u->access_points[0].passphrase, "@secret:office-psk") == 0 &&
		       strcmp(u->access_points[0].proto, "wpa2") == 0 &&
		       u->access_points[0].band_count == 2u && u->access_points[0].hidden == -1 &&
		       u->access_points[0].fast_roaming == 1,
		   NULL);
		ok("  and the pin that did not match, with the certificate shown instead, and a device",
		   u->observed && !u->reached && u->certificate_matches == 0 &&
		       strcmp(u->presented, "sha256:bb") == 0 && u->device_count == 1u &&
		       strcmp(u->devices[0].model, "U7 Pro") == 0 && u->devices[0].firmware_updatable,
		   NULL);
		ok("  the private API's rows, read only (10.1115), what was not given NULL and -1, and "
		   "the profile a port's networks are from",
		   u->private_read && u->private_note && u->radio_count == 1u &&
		       strcmp(u->radios[0].band, "5") == 0 && u->radios[0].clients == 7 &&
		       u->radios[0].utilisation == -1 && !u->radios[0].device_name &&
		       u->bssid_count == 1u && strcmp(u->bssids[0].essid, "Office") == 0 &&
		       u->bssids[0].clients == 4 && !u->bssids[0].band && u->port_count == 1u &&
		       u->ports[0].port == 1 && u->ports[0].link == 1 &&
		       strcmp(u->ports[0].poe_watts, "4.32") == 0 &&
		       strcmp(u->ports[0].native, "Default") == 0 && u->ports[0].tagged_count == 2u &&
		       strcmp(u->ports[0].tagged[1], "iot") == 0 && u->ports[0].excluded_count == 0u &&
		       !u->ports[0].name && strcmp(u->ports[0].networks_from, "Uplink trunk") == 0,
		   NULL);
	}
	ncfg_unifis_free(&unifis);
	staged_close(&staged);
}

/*
 * An access point's station list, as an editor should show it (10.591).
 *
 * The GUI's dialog is filled from this and writes it back as the block. Where
 * the block names a host list, `stations` is the list resolved, and a dialog
 * filled from it would save the addresses and drop the list. So the client
 * gives back what was written: the references, then the addresses beside
 * them. The second access point names no list and keeps reading `stations`.
 */
static void an_access_point_keeps_the_lists_it_names(void)
{
	struct staged         staged;
	ncfg_access_points_t  points = {};
	char                  err[NCFG_ERROR_MAX];

	if (!staged_open(&staged, "a client asking for access points connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"access_points\":["
	    "{\"id\":\"family\",\"ssid\":\"66\",\"device\":\"wlan0\","
	    "\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"allow\","
	    "\"stations\":[\"00:00:00:00:00:01\",\"00:00:00:00:00:02\",\"00:00:00:00:00:03\"],"
	    "\"lists\":[\"kids\",\"parents\"],\"written\":[\"00:00:00:00:00:03\"]}},"
	    "{\"id\":\"guest\",\"ssid\":\"67\",\"device\":\"wlan1\","
	    "\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"deny\","
	    "\"stations\":[\"00:00:00:00:00:09\"],\"prefixes\":[\"aa:bb:cc:*\"]}}"
	    "],\"globals\":{}}\n"
	    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"routes\":[]}\n")) {
		return;
	}

	int got = ncfg_client_access_points(staged.client, &points, err, sizeof(err));
	ok("the access points arrive", got == 1, err);
	if (got == 1 && points.count == 2) {
		equals("one naming lists is shown naming them, then what was written beside them",
		    points.items[0].stations,
		    "@host_list:kids @host_list:parents 00:00:00:00:00:03");
		equals("one naming none is shown its stations, and its prefixes beside them",
		    points.items[1].stations, "00:00:00:00:00:09 aa:bb:cc:*");
	} else {
		ok("both of them", 0, NULL);
	}
	ncfg_access_points_free(&points);
	staged_close(&staged);
}

/*
 * What the two wifi dialogs could not write back (10.606).
 *
 * Both save a whole block with `replace`, so what they have no field for is
 * deleted by pressing Save -- a network's pinned BSSID and its routes, an
 * access point's width and steering, measured by reading the dialogs. The
 * client names them so the dialog can refuse; one network and one access
 * point carry nothing beyond the form, and say so with an empty string.
 */
static void what_the_wifi_dialogs_cannot_carry_is_named(void)
{
	struct staged         staged;
	ncfg_saved_networks_t networks = {};
	ncfg_access_points_t  points = {};
	char                  err[NCFG_ERROR_MAX];

	if (!staged_open(&staged, "a client asking for what the wifi dialogs can carry connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"networks\":["
	    "{\"id\":\"office\",\"security\":{\"type\":\"open\"},\"hidden\":false,"
	    "\"autoconnect\":true,\"metered\":false,\"bssid\":[\"02:00:00:00:00:01\"],"
	    "\"addressing\":[{\"source\":\"dhcp4\"},{\"source\":\"dhcp6\","
	    "\"prefix_delegation\":{\"length\":56}}],"
	    "\"routes\":[{\"destination\":\"10.0.0.0/8\",\"via\":\"192.168.1.1\"}],"
	    "\"hooks\":[]},"
	    "{\"id\":\"plain\",\"security\":{\"type\":\"open\"},\"hidden\":false,"
	    "\"autoconnect\":true,\"metered\":false,\"addressing\":[{\"source\":\"dhcp6\"}],"
	    "\"routes\":[],\"hooks\":[]}"
	    "],\"globals\":{}}\n"
	    "{\"response\":\"document\",\"schema_version\":1,\"access_points\":["
	    "{\"id\":\"wide\",\"ssid\":\"77\",\"device\":\"wlan0\","
	    "\"security\":{\"type\":\"open\"},\"hidden\":false,\"width\":160,"
	    "\"neighbour_reports\":true,\"steering\":{\"signal\":-75,\"band\":true},"
	    "\"fast_roaming\":true},"
	    "{\"id\":\"small\",\"ssid\":\"73\",\"device\":\"wlan1\","
	    "\"security\":{\"type\":\"open\"},\"hidden\":false,\"isolate_stations\":true,\"join_button\":true},"
	    "{\"id\":\"office\",\"ssid\":\"6f\",\"device\":\"wlan2\","
	    "\"security\":{\"type\":\"radius\",\"server\":\"192.0.2.5\","
	    "\"port\":11812,\"secret\":{\"name\":\"office-radius\"},"
	    "\"vlans\":[{\"id\":10,\"bridge\":\"br-staff\"},{\"id\":20,\"bridge\":\"br-guest\"}]},"
	    "\"hidden\":false}"
	    "],\"globals\":{}}\n"
	    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"routes\":[]}\n")) {
		return;
	}

	int got = ncfg_client_saved_networks(staged.client, &networks, err, sizeof(err));
	ok("the saved networks arrive", got == 1 && networks.count == 2, err);
	if (got == 1 && networks.count == 2) {
		/* A pinned BSSID and a route are fields since 10.612, and two
		 * addressing sources since 10.615, when the network dialog gained the
		 * interface's list. */
		equals("a network addressed twice, pinned and routed, names nothing",
		    networks.items[0].unmodelled, "");
		equals("  the pinned BSSID is read", networks.items[0].bssid, "02:00:00:00:00:01");
		ok("  both sources are read", networks.items[0].source_count == 2, NULL);
		if (networks.items[0].source_count == 2) {
			/* **The part after the head**, which Save dropped until 10.615:
			 * a prefix delegation request read as the language writes it. */
			equals("  with the dhcp6 one's prefix delegation as its options",
			    networks.items[0].sources[1].options, "pd pd_length 56");
		}
		/* A `dhcp6` source is the whole of what a lease says since its mode
		 * and rapid commit left the model (0339), so nothing is named. */
		equals("and a plain dhcp6 source names nothing",
		    networks.items[1].unmodelled, "");
	}
	ncfg_saved_networks_free(&networks);

	got = ncfg_client_access_points(staged.client, &points, err, sizeof(err));
	ok("the access points arrive", got == 1 && points.count == 3, err);
	if (got == 1 && points.count == 3) {
		/* A RADIUS access point is the dialog's since 10.952: its server,
		 * port, secret and VLANs read into fields, and nothing named. */
		equals("an access point asking a RADIUS server names nothing the dialog cannot carry",
		    points.items[2].unmodelled, "");
		equals("  its server is read", points.items[2].radius_server, "192.0.2.5");
		ok("  and its port", points.items[2].radius_port == 11812, NULL);
		equals("  and its secret, as the language writes it", points.items[2].credential,
		    "@secret:office-radius");
		equals("  and its VLANs, each to its bridge", points.items[2].radius_vlans,
		    "10=br-staff 20=br-guest");
		equals("and one that asks none has none", points.items[1].radius_server, "");
		/* Width, neighbour reports and steering are fields since 10.607,
		 * fast roaming since 10.612. */
		equals("an access point carrying fast roaming names nothing the dialog cannot carry",
		    points.items[0].unmodelled, "");
		ok("  and fast roaming is read", points.items[0].fast_roaming == 1, NULL);
		ok("  and its width, reports and steering are read into fields",
		    points.items[0].width == 160 && points.items[0].neighbour_reports &&
		        points.items[0].steering && points.items[0].steering_signal == -75 &&
		        points.items[0].steering_band,
		    NULL);
		equals("and one the dialog can write whole names nothing",
		    points.items[1].unmodelled, "");
		ok("  and has no width and no steering", points.items[1].width == -1 &&
		    !points.items[1].steering, NULL);
		/* A guest network since 10.648, and the control is the first, which
		 * does not say it. */
		ok("  and its stations kept apart is read", points.items[1].isolate_stations == 1 &&
		    points.items[0].isolate_stations == 0, NULL);
		ok("  and that a device may join by its button", points.items[1].join_button == 1 &&
		    points.items[0].join_button == 0, NULL);
	}
	ncfg_access_points_free(&points);
	staged_close(&staged);
}

/*
 * An enterprise network and a passphrase kept somewhere other than the file
 * store, read as the language writes them (10.611): the network dialog writes
 * these back, so a reference rebuilt from the network's id would repoint the
 * credential, and an 802.1X block it could not read was one it refused.
 */
static void credentials_and_eap_are_read_as_written(void)
{
	struct staged         staged;
	ncfg_saved_networks_t networks = {};
	char                  err[NCFG_ERROR_MAX];

	if (!staged_open(&staged, "a client asking for an enterprise network connects",
	    "{\"response\":\"document\",\"schema_version\":1,\"networks\":["
	    "{\"id\":\"home\",\"hidden\":false,\"autoconnect\":true,\"metered\":false,"
	    "\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"keyring\","
	    "\"name\":\"house\"}},\"routes\":[],\"hooks\":[]},"
	    "{\"id\":\"eduroam\",\"hidden\":false,\"autoconnect\":true,\"metered\":false,"
	    "\"security\":{\"type\":\"eap\",\"method\":\"tls\",\"identity\":\"me@uni.example\","
	    "\"domain_suffix_match\":\"radius.uni.example\","
	    "\"ca_cert\":{\"path\":\"/etc/ssl/uni-ca.pem\"},"
	    "\"client_cert\":{\"stored\":{\"provider\":\"file\",\"name\":\"uni-cert\"}},"
	    "\"private_key\":{\"stored\":{\"provider\":\"file\",\"name\":\"uni-key\"}},"
	    "\"password\":{\"provider\":\"file\",\"name\":\"campus\"}},"
	    "\"routes\":[],\"hooks\":[]}"
	    "],\"globals\":{}}\n")) {
		return;
	}
	int got = ncfg_client_saved_networks(staged.client, &networks, err, sizeof(err));
	ok("the saved networks arrive", got == 1 && networks.count == 2, err);
	if (got == 1 && networks.count == 2) {
		equals("a passphrase in the keyring is referenced as the language writes it",
		    networks.items[0].credential_reference, "@secret:keyring:house");
		equals("an enterprise network's method is read", networks.items[1].eap_method, "tls");
		equals("  and its identity", networks.items[1].identity, "me@uni.example");
		equals("  and the server name its certificate must carry",
		    networks.items[1].domain_suffix_match, "radius.uni.example");
		equals("  a CA certificate on disk as its path", networks.items[1].ca_cert,
		    "/etc/ssl/uni-ca.pem");
		equals("  a stored client certificate as its reference", networks.items[1].client_cert,
		    "@secret:uni-cert");
		equals("  and the private key the same way", networks.items[1].private_key,
		    "@secret:uni-key");
		equals("  and a password under another name than the network's",
		    networks.items[1].credential_reference, "@secret:campus");
		equals("and none of it is something the dialog cannot carry",
		    networks.items[1].unmodelled, "");
	}
	ncfg_saved_networks_free(&networks);
	staged_close(&staged);
}

/* 10.1185: a phone sharing its connection, by its lease or by the network it gives out. */
static void a_link_knows_a_phone_shares_its_connection(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX] = "";
	ncfg_links_t links;

	if (!staged_open(&staged, "an answer with two phones can be staged",
	        "{\"response\":\"status\",\"links\":["
	        "{\"name\":\"wlan0\",\"index\":2,\"kind\":\"wlan\"},"
	        "{\"name\":\"wlan1\",\"index\":3,\"kind\":\"wlan\"},"
	        "{\"name\":\"eth0\",\"index\":4,\"kind\":\"\"}],"
	        "\"addresses\":[{\"interface\":\"wlan0\",\"address\":\"192.168.43.7/24\"},"
	        "{\"interface\":\"wlan1\",\"address\":\"172.20.10.3/28\"},"
	        "{\"interface\":\"eth0\",\"address\":\"172.20.10.3/24\"}],\"routes\":[],"
	        "\"reports\":[{\"interface\":\"wlan0\",\"metered\":true}]}\n")) {
		return;
	}
	if (ncfg_client_links(staged.client, &links, err, sizeof(err)) && links.count == 3u) {
		ok("a lease that says a phone shares its connection seems metered",
		    links.items[0].seems_metered == 1, NULL);
		ok("  and an iPhone's network does", links.items[1].seems_metered == 1, NULL);
		ok("  but not a network of that number and another size",
		    links.items[2].seems_metered == 0, NULL);
		ncfg_links_free(&links);
	} else {
		ok("a status with phones converts to links", 0, err);
	}
	staged_close(&staged);
}

/* 10.1186: a tunnel turned on that stays down where this machine is. */
static void a_link_knows_why_its_tunnel_is_held_off(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX] = "";
	ncfg_links_t links;

	if (!staged_open(&staged, "an answer with a tunnel held off can be staged",
	        "{\"response\":\"status\",\"links\":["
	        "{\"name\":\"wg0\",\"index\":2,\"kind\":\"wireguard\"},"
	        "{\"name\":\"wg1\",\"index\":3,\"kind\":\"wireguard\"}],"
	        "\"addresses\":[],\"routes\":[],\"reports\":[],"
	        "\"held_off\":[{\"interface\":\"wg0\",\"why\":\"place\",\"at\":\"Home\"}]}\n")) {
		return;
	}
	if (ncfg_client_links(staged.client, &links, err, sizeof(err)) && links.count == 2u) {
		equals("a tunnel held off says why", links.items[0].held_off, "place");
		equals("  and at which network", links.items[0].held_off_at, "Home");
		ok("  and one that is not says nothing", links.items[1].held_off == NULL, NULL);
		ncfg_links_free(&links);
	} else {
		ok("a status with a tunnel held off converts to links", 0, err);
	}
	staged_close(&staged);
}

/*
 * A default route is what separates "addressed" from "connected".
 *
 * The tray drew a radio as connected on association alone, which is true of a
 * machine that never got a lease. Table 254 only: a default route in another
 * table is reached through a policy rule and says nothing about where ordinary
 * traffic goes, so the fixture carries one of those on a second link to make
 * sure it is not counted.
 */
static void a_link_knows_whether_a_default_route_leaves_through_it(void)
{
	struct staged staged;
	ncfg_links_t links = {};
	char err[NCFG_ERROR_MAX];

	if (!staged_open(&staged, "a client asking for links connects",
	    "{\"response\":\"status\",\"links\":["
	    "{\"name\":\"eth0\",\"kind\":\"\",\"mac\":\"\",\"mtu\":1500,"
	    "\"up\":true,\"carrier\":true},"
	    "{\"name\":\"eth1\",\"kind\":\"\",\"mac\":\"\",\"mtu\":1500,"
	    "\"up\":true,\"carrier\":true}"
	    "],\"addresses\":[],\"routes\":["
	    "{\"interface\":\"eth0\",\"destination\":\"default\",\"table\":254},"
	    "{\"interface\":\"eth1\",\"destination\":\"default\",\"table\":100},"
	    "{\"interface\":\"eth1\",\"destination\":\"10.0.0.0/8\",\"table\":254}"
	    "]}\n")) {
		return;
	}

	int got = ncfg_client_links(staged.client, &links, err, sizeof(err));
	ok("the links arrive", got == 1, err);
	if (got == 1 && links.count == 2) {
		ok("a link with a default route in the main table says so",
		   links.items[0].default_route == 1, NULL);
		/* eth1 has a default route in table 100 and an ordinary route in
		 * the main one. Either read alone would call it routed. */
		ok("a default route in another table does not count",
		   links.items[1].default_route == 0, NULL);
	} else {
		ok("two links arrive", 0, "wrong count");
	}
	ncfg_links_free(&links);
	staged_close(&staged);
}

/*
 * An unreachable daemon is answered, not asked about.
 *
 * The message used to end "Is the daemon running?" -- the right question and
 * the wrong sentence, because the answer is no and the reader was left to work
 * out what to type. Reported by an operator with the package freshly
 * installed: "netcfgd-gui says it is not running as usual ... I always have to
 * mess around to start it when NM is running."
 *
 * Both remedies are pinned, because there are two states and this layer cannot
 * tell them apart: a machine where netcfgd is merely unstarted, and one where
 * another daemon still holds the interfaces and has to be stood down first.
 * Naming only `systemctl` sends somebody to start a daemon on a machine
 * NetworkManager owns.
 *
 * Pinning the WORDS rather than that it failed, for `evidence.md`'s reason: a
 * refusal that stops describing its own case fails silently, and this one is
 * read by somebody who is already stuck.
 */
static void an_unreachable_daemon_says_what_to_do(void)
{
	char err[NCFG_ERROR_MAX];
	err[0] = 'x';
	ncfg_client_t *client =
	    ncfg_client_open("/nonexistent-netcfgd-run-dir/netcfgd.sock", err, sizeof(err));
	ok("connecting to a socket that is not there fails", client == NULL, NULL);
	if (client) {
		ncfg_client_close(client);
		return;
	}
	ok("and the path is in the message", strstr(err, "/nonexistent-netcfgd-run-dir") != NULL,
	   err);
	ok("and it answers the question rather than asking it",
	   strstr(err, "netcfgd is not running") != NULL, err);
	ok("and names how to start it, by systemctl only where systemd runs",
	   (strstr(err, "systemctl enable --now netcfgd") != NULL) ==
	   (access("/run/systemd/system", F_OK) == 0), err);
	ok("and how to take the machine from another daemon",
	   strstr(err, "netcfgd_select.sh netcfgd") != NULL, err);
	ok("and does not ask whether the daemon is running", strstr(err, "Is the daemon") == NULL,
	   err);
}

/*
 * Removing a credential names it and carries nothing else.
 *
 * **The message is the whole of the bound.** `secret_delete` is `root` and
 * the protocol says that is all that guards it: no `replace` to withhold, no
 * second question, because replacing is recoverable by whoever knows the value
 * and removing is not (0042). So what this pins is that the request cannot
 * grow a field -- a value, a path, a flag -- without somebody noticing here.
 *
 * And that a name is quoted rather than interpolated: `ncfg_client_quote`
 * exists because a name is not guaranteed to be a bare word, and a client that
 * built this with `snprintf("%s")` would send a broken line for a name with a
 * quote in it.
 */
/*
 * Reading a credential back hands the caller the value and a refusal the
 * daemon's sentence (0328). The daemon decides who may; this pins that the
 * client asks by name alone, copies the value whole, and does not mistake a
 * refusal or another kind of answer for an empty password.
 */
static void a_secret_is_read_back_whole_or_not_at_all(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	static char sent[65536];
	char *value = NULL;

	if (!staged_open(&staged, "a secret can be read back",
	         "{\"response\":\"secret\",\"name\":\"guest\",\"value\":\"hunter2 \\\"x\\\"\"}\n"
	         "{\"response\":\"error\",\"message\":\"not permitted: secret_get needs the `root` tier\"}\n"
	         "{\"response\":\"ok\"}\n")) {
		return;
	}

	if (ncfg_client_secret_get(staged.client, "guest", &value, err, sizeof(err))) {
		equals("reading a credential carries its name and nothing else",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"secret_get\",\"name\":\"guest\"}\n");
		equals("and the value comes back whole, escapes undone", value, "hunter2 \"x\"");
	} else {
		ok("reading a credential carries its name and nothing else", 0, err);
	}
	ncfg_client_secret_value_free(value);

	ok("a refusal is a failure, not an empty value",
	   !ncfg_client_secret_get(staged.client, "guest", &value, err, sizeof(err)) && !value &&
	       strstr(err, "root") != NULL,
	   err);
	ok("and so is an answer that carries no credential",
	   !ncfg_client_secret_get(staged.client, "guest", &value, err, sizeof(err)) && !value,
	   err);

	staged_close(&staged);
}

static void removing_a_secret_names_it_and_nothing_else(void)
{
	struct staged staged;
	char err[NCFG_ERROR_MAX];
	static char sent[65536];

	if (!staged_open(&staged, "a secret can be removed",
	         "{\"response\":\"ok\"}\n{\"response\":\"ok\"}\n")) {
		return;
	}

	if (ncfg_client_secret_delete(staged.client, "corp-ca", err, sizeof(err))) {
		equals("removing a credential carries its name and nothing else",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"secret_delete\",\"name\":\"corp-ca\"}\n");
	} else {
		ok("removing a credential carries its name and nothing else", 0, err);
	}

	if (ncfg_client_secret_delete(staged.client, "say \"hello\"", err, sizeof(err))) {
		equals("and a name that is not a bare word is quoted",
		       received(staged.server, sent, sizeof(sent)),
		       "{\"request\":\"secret_delete\",\"name\":\"say \\\"hello\\\"\"}\n");
	} else {
		ok("and a name that is not a bare word is quoted", 0, err);
	}

	/* No round trip for an empty name: there is nothing to ask about, and a
	 * request carrying "" would be a client asking the daemon to decide
	 * something the client already knows. */
	ok("an empty name is refused here rather than sent",
	   !ncfg_client_secret_delete(staged.client, "", err, sizeof(err)), err);

	staged_close(&staged);
}

/* A login's attributes (project.md 10.954): netcfgd's VLAN read strictly, and
 * changed without dropping what another consumer keeps beside it. */
static void login_attributes(void)
{
	char out[NCFG_LOGIN_ATTRIBUTES_MAX + 1u];
	char who[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
	char longest[200];
	long vlan = 0;

	ok("a login's VLAN is read among others",
	    ncfg_login_vlan("zone=lab vlan=20 hours=8", &vlan) && vlan == 20, "");
	ok("  and one out of range, signed or trailing is none",
	    !ncfg_login_vlan("vlan=0", &vlan) && !ncfg_login_vlan("vlan=4095", &vlan) &&
	        !ncfg_login_vlan("vlan=+5", &vlan) && !ncfg_login_vlan("vlan=5x", &vlan) &&
	        !ncfg_login_vlan("xvlan=5", &vlan) && !ncfg_login_vlan("", &vlan), "");
	ok("changing it keeps the others",
	    ncfg_login_with_vlan("zone=lab vlan=20 hours=8", 30, out, sizeof(out)) &&
	        !strcmp(out, "zone=lab hours=8 vlan=30"), out);
	ok("  and so does taking it away",
	    ncfg_login_with_vlan("zone=lab vlan=20", 0, out, sizeof(out)) && !strcmp(out, "zone=lab"),
	    out);
	ok("  and one that would not fit is refused, not cut",
	    !ncfg_login_with_vlan("zone=lab", 30, out, 12), "");
	ok("a bare name is the estate's own",
	    ncfg_login_principal("alice", who, sizeof(who)) && !strcmp(who, "login:alice"), who);
	ok("  one naming its source is as given",
	    ncfg_login_principal("local:bob", who, sizeof(who)) && !strcmp(who, "local:bob"), who);
	memset(longest, 'a', sizeof(longest) - 1u);
	longest[sizeof(longest) - 1u] = '\0';
	ok("  and none, or one too long, is no principal",
	    !ncfg_login_principal("", who, sizeof(who)) &&
	        !ncfg_login_principal(longest, who, sizeof(who)), "");
}

#define WG_KEY "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

/* What a file becomes, or what is said of it, has WANTED in it. */
static int wgquick_gives(const char *file, int taken, const char *wanted)
{
	ncfg_wgquick_t tunnel;
	char           why[NCFG_ERROR_MAX] = "";
	const int      took = ncfg_wgquick_read("se-1", file, &tunnel, why, sizeof(why));
	const int      found = took == taken && strstr(took ? tunnel.text : why, wanted) != NULL &&
	    !strstr(took ? tunnel.text : why, "SECRET");

	if (!found) {
		printf("  got: %s\n", took ? tunnel.text : why);
	}
	ncfg_wgquick_free(&tunnel);
	return found;
}

static void a_providers_file_is_a_tunnel(void)
{
	static const char interface[] = "[Interface]\nPrivateKey = " WG_KEY "\n";
	static const char peer[] = "[Peer]\nPublicKey=" WG_KEY "\n";
	ncfg_wgquick_t    tunnel;
	char              file[2048];
	char              name[16];
	char              why[NCFG_ERROR_MAX] = "";

	printf("\n-- a wg-quick file (10.975)\n");
	ok("it is named for the file, where that can name an interface",
	    ncfg_wgquick_name_of("/home/ann/se-1.conf", name, sizeof(name)) && !strcmp(name, "se-1") &&
	    !ncfg_wgquick_name_of("my vpn.conf", name, sizeof(name)) &&
	    !ncfg_wgquick_name_of("sweden-stockholm-001.conf", name, sizeof(name)), why);

	(void)snprintf(file, sizeof(file), "%sAddress = 10.9.0.2, fd09::2/128\nDNS = 10.9.0.1, corp.example"
	    "\nPostUp = iptables -A x # theirs\r\n\n%sPresharedKey = " WG_KEY "\nAllowedIPs = 0.0.0.0/0,::/0\n"
	    "Endpoint = se.vpn.example:51820\nPersistentKeepalive = 25\n", interface, peer);
	ok("one that takes everything has its addresses, names and the rules for both families",
	    ncfg_wgquick_read("se-1", file, &tunnel, why, sizeof(why)) &&
	    strstr(tunnel.text, "enabled = false") && strstr(tunnel.text, "\"10.9.0.2/32\", \"fd09::2/128\"") &&
	    strstr(tunnel.text, "servers = [\"10.9.0.1\"]") && strstr(tunnel.text, "search = [\"corp.example\"]") &&
	    strstr(tunnel.text, "family = \"inet6\"") && strstr(tunnel.text, "suppress_prefixlength = 0"), why);
	ok("its keys are secrets",
	    tunnel.secret_count == 2u && !strcmp(tunnel.secrets[0].name, "se-1") &&
	    !strcmp(tunnel.secrets[1].name, "se-1-psk1") && !strcmp(tunnel.secrets[1].value, WG_KEY), why);
	ok("and a command in it is named and not taken",
	    tunnel.notes && strstr(tunnel.notes, "PostUp") && !strstr(tunnel.text, "iptables"), why);
	ncfg_wgquick_free(&tunnel);

	(void)snprintf(file, sizeof(file), "%s%sAllowedIPs = 10.1.2.3/8, 192.0.2.0/24\n", interface, peer);
	ok("one for some networks has a route to each, and no rule",
	    wgquick_gives(file, 1, "routes = [\"10.0.0.0/8\", \"192.0.2.0/24\"]") &&
	    !wgquick_gives(file, 1, "rule"), why);
	(void)snprintf(file, sizeof(file), "%sTable = off\n%sAllowedIPs = 0.0.0.0/0\n", interface, peer);
	ok("and `Table = off` has none",
	    wgquick_gives(file, 1, "allowed_ips") && !wgquick_gives(file, 1, "routes"), why);

	(void)snprintf(file, sizeof(file), "%s%sAllowedIPs = 0.0.0.0/0\nEndpoint = a\"b:1\n", interface, peer);
	ok("a quote is refused, by its line",
	    wgquick_gives(file, 0, "line 6: `Endpoint`"), why);
	(void)snprintf(file, sizeof(file), "%sDNS = 1.1.1.1\"\n%sAllowedIPs = 0.0.0.0/0\n", interface, peer);
	ok("wherever it is",
	    wgquick_gives(file, 0, "line 3"), why);
	ok("a key is never quoted back",
	    wgquick_gives("[Interface]\nPrivateKey = SECRET\n", 0, "line 2"), why);
	ok("a file cut short is refused",
	    wgquick_gives(interface, 0, "no [Peer]"), why);
	ok("and so is another VPN's",
	    wgquick_gives("client\nremote x 1194\n", 0, "line 1 is not"), why);
}

static int ovpn_allows(const char *text, char *why, size_t size)
{
	why[0] = '\0';
	return ncfg_ovpn_allowed(text, strlen(text), why, size);
}

/* What openvpn runs as root is not in a file netcfgd keeps (0327, 10.1157). */
static void a_kept_openvpn_file_runs_nothing(void)
{
	static const char provider[] = "\xef\xbb\xbf# a provider's\r\nclient\r\ndev tun\r\nproto udp\r\n"
	    "remote a.example 1194 udp\r\nremote b.example 443 tcp\r\nremote-random\r\nresolv-retry infinite\r\n"
	    "nobind\r\npersist-key\r\npersist-tun\r\nuser nobody\r\ngroup nogroup\r\ncipher AES-256-GCM\r\n"
	    "data-ciphers \"AES-256-GCM:AES-128-GCM\"\r\nauth SHA512\r\nauth-nocache\r\ntls-client\r\n"
	    "tls-version-min 1.2 or-highest\r\nremote-cert-tls server\r\nverify-x509-name 'vpn a' name\r\n"
	    "key-direction 1\r\ncomp-lzo no\r\nreneg-sec 0\r\nmssfix 1450\r\nverb 3 # quiet\r\nmute 20\r\n"
	    "auth-user-pass\r\nredirect-gateway def1 ipv6\r\npull-filter ignore \"route-ipv6 \"\r\n"
	    "setenv opt block-outside-dns\r\nhttp-proxy p.example 8080 auto\r\n"
	    "<connection>\r\nremote c.example\r\nproto tcp\r\n</connection>\r\n"
	    "<ca>\r\nup /in/a/block\r\n</ca>\r\n<tls-crypt>\r\nx\r\n  </tls-crypt> and so on\r\n";
	static const char *const runs[] = {
		"up /tmp/x", "down /tmp/x", "route-up /tmp/x", "route-pre-down /tmp/x", "ipchange /tmp/x",
		"plugin /tmp/x.so", "tls-verify /tmp/x", "auth-user-pass-verify /tmp/x via-env",
		"client-connect /tmp/x", "learn-address /tmp/x", "iproute /tmp/x", "script-security 3",
		"dns-updown /tmp/x", "tls-crypt-v2-verify /tmp/x", "engine /tmp/x", "providers /tmp/x",
		"pkcs11-providers /tmp/x", "setenv PATH /tmp", "setenv-safe a b", "setenv opt up /tmp/x",
		"config /tmp/x", "cd /tmp", "chroot /tmp", "log /etc/x", "log-append /etc/x", "status /etc/x",
		"writepid /etc/x", "management /tmp/x unix", "tmp-dir /tmp", "askpass /tmp/x", "dev-node /tmp/x",
		"ca /tmp/x", "cert x.crt", "key x.key", "pkcs12 x", "tls-auth ta.key 1", "ca [inline]",
		"crl-verify /tmp/x", "auth-user-pass /tmp/x", "http-proxy h 1 /tmp/x", "http-proxy h 1 auto x",
		"socks-proxy h 1 /tmp/x", "no-such-word", "remote a 1 udp /tmp/x",
		/* How else openvpn reads one, and what is not to be read plainly. */
		"--up /tmp/x", "  \t--up /tmp/x", "\r\v\fup /tmp/x", "\"up\" /tmp/x", "'up' /tmp/x", "u\\p /tmp/x",
		"\\up /tmp/x", "\"--up\" /tmp/x", "up\t/tmp/x\r", "UP /tmp/x", "verb \"3", "verb 3\\", "verb \x01",
		"<up>\nx\n</up>", "<ca>\nx", "--<ca>\nx\n</ca>\nup /tmp/x", "<ca> # x\nx\n\t</ca>x\nup /tmp/x",
		"<ca>\nx\n< /ca>\n</ca>\nup /tmp/x", "</connection>", "<ca> x",
		"<connection>\nremote x\nup /tmp/x\n</connection>", "<connection>\nremote x\n<ca>\nx\n</ca>\n</connection>",
		"<connection>\nremote x"
	};
	char   file[1024];
	char   piece[320];
	char   why[NCFG_ERROR_MAX];
	char   left[256];
	char  *without;
	size_t at;

	printf("\n-- what a kept OpenVPN file may hold (10.1157)\n");
	ok("what a provider hands out is allowed", ovpn_allows(provider, why, sizeof(why)), why);
	for (at = 0; at < sizeof(runs) / sizeof(runs[0]); at++) {
		(void)snprintf(file, sizeof(file), "client\nremote x\n%s\n", runs[at]);
		ok(runs[at], !ovpn_allows(file, why, sizeof(why)) && !strstr(why, "/tmp") && !strstr(why, "no-such"),
		    why);
	}
	/* A long line comes to openvpn in pieces, and the second begins with the end tag. */
	memset(piece, 'A', 255);
	piece[255] = '\0';
	(void)snprintf(file, sizeof(file), "<ca>\n%s</ca>\nup /tmp/x\n</ca>\n", piece);
	ok("a block whose end only openvpn would see is refused", !ovpn_allows(file, why, sizeof(why)), why);
	(void)snprintf(file, sizeof(file), "<pkcs12>\n%s%s\n</pkcs12>\n", piece, piece);
	ok("  and one long line of a key is not", ovpn_allows(file, why, sizeof(why)), why);
	(void)snprintf(file, sizeof(file), "remote %s\n", piece);
	ok("a line past openvpn's own limit is refused", !ovpn_allows(file, why, sizeof(why)), why);
	ok("and a byte of nothing, which hides what is after it",
	    !ncfg_ovpn_allowed("client\0\nup x\n", 13u, why, sizeof(why)), why);
	without = ncfg_ovpn_without("client\nup /x\nremote x\n--down /x\nlog /y\n<ca>\nup\n</ca>\n", left, sizeof(left));
	ok("what the tunnel does without is left out, and said",
	    without && !strcmp(without, "client\nremote x\n<ca>\nup\n</ca>\n") &&
	    !strcmp(left, "line 2 `up`, line 4 `down`, line 5 `log`"), left);
	free(without);
	ok("  but not where something else is wrong, a check of the server's least of all",
	    !ncfg_ovpn_without("up /x\ntls-verify /x\n", left, sizeof(left)) &&
	    !ncfg_ovpn_without("up /x\nca ca.crt\n", left, sizeof(left)) &&
	    !ncfg_ovpn_without("client\n", left, sizeof(left)), left);
}

static void an_openvpn_file_is_kept_unread(void)
{
	static const char file[] = "# work\r\nclient\r\ndev tun\nremote vpn.example 1194\n<ca>\nup /in/a/block\n"
	    "</ca>\n<key>\nSECRET\n</key>\n";
	static const char elsewhere[] = "client\nremote x\nca ca.crt\n--key  me.key\ncert [inline]\n"
	    "up /etc/x.sh\nauth-user-pass login.txt\n;pkcs12 no.p12\n";
	ncfg_wgquick_t    taken;
	char             *huge = malloc(NCFG_OVPN_MAX + 2u);
	char              name[16];
	char              why[NCFG_ERROR_MAX] = "";

	printf("\n-- an OpenVPN file (10.1157)\n");
	ok("it is told from a wg-quick one, and from what is neither",
	    ncfg_ovpn_is(file) && ncfg_ovpn_is(elsewhere) &&
	    !ncfg_ovpn_is("[Interface]\nPrivateKey = x\n[Peer]\nremote = 1\n") && !ncfg_ovpn_is("hello\n") &&
	    !ncfg_ovpn_is("<ca>\nremote x\n</ca>\n") && !ncfg_ovpn_is(""), "");
	ok("and named for its file",
	    ncfg_wgquick_name_of("/home/ann/work.ovpn", name, sizeof(name)) && !strcmp(name, "work"), "");
	ok("the whole of it is a secret, as it came, and the drop-in names that",
	    ncfg_ovpn_take("work", file, NULL, NULL, &taken, why, sizeof(why)) &&
	    taken.secret_count == 1u && !strcmp(taken.secrets[0].name, "work") &&
	    !strcmp(taken.secrets[0].value, file) && strstr(taken.text, "config = \"@secret:work\"") &&
	    strstr(taken.text, "enabled = false") && !strstr(taken.text, "username") &&
	    !strstr(taken.text, "SECRET") && !taken.notes[0], why);
	ncfg_wgquick_free(&taken);
	ok("one that refers to files is refused, naming each and never a value of it",
	    !ncfg_ovpn_take("work", elsewhere, NULL, NULL, &taken, why, sizeof(why)) &&
	    strstr(why, "line 3 `ca`: it names a file") && strstr(why, "line 4 `key`, line 5 `cert`, line 6") &&
	    !strstr(why, "me.key"), why);
	ok("one that would ask on a console is known, and one that names a file for it is not that",
	    ncfg_ovpn_asks_login("client\nauth-user-pass\n") &&
	    ncfg_ovpn_asks_login("auth-user-pass # yours\n") && !ncfg_ovpn_asks_login(elsewhere) &&
	    !ncfg_ovpn_asks_login("<x>\nauth-user-pass\n</x>\n"), "");
	ok("a login is the language's own, its name quoted and its password a secret",
	    ncfg_ovpn_take("work", file, "a\"n\\n", "pass word", &taken, why, sizeof(why)) &&
	    strstr(taken.text, "username = \"a\\\"n\\\\n\"") &&
	    strstr(taken.text, "password = \"@secret:work.login\"") && !strstr(taken.text, "pass word") &&
	    taken.secret_count == 2u && !strcmp(taken.secrets[1].name, "work.login") &&
	    !strcmp(taken.secrets[1].value, "pass word"), why);
	ncfg_wgquick_free(&taken);
	ok("half a login, a line in one, and a name that is no interface are refused",
	    !ncfg_ovpn_take("work", file, "ann", NULL, &taken, why, sizeof(why)) &&
	    !ncfg_ovpn_take("work", file, "an\nn", "x", &taken, why, sizeof(why)) &&
	    !ncfg_ovpn_take("work", file, "ann", "x\ny", &taken, why, sizeof(why)) &&
	    !ncfg_ovpn_take("../work", file, NULL, NULL, &taken, why, sizeof(why)) &&
	    !ncfg_ovpn_take("sixteen-letters-", file, NULL, NULL, &taken, why, sizeof(why)), "");
	if (huge) {
		size_t at;

		memset(huge, '#', NCFG_OVPN_MAX + 1u);
		for (at = 63u; at < NCFG_OVPN_MAX; at += 64u) {
			huge[at] = '\n';
		}
		huge[NCFG_OVPN_MAX + 1u] = '\0';
		ok("and one byte more than 65536",
		    !ncfg_ovpn_take("work", huge, NULL, NULL, &taken, why, sizeof(why)) && strstr(why, "65536"), why);
		huge[NCFG_OVPN_MAX] = '\0';
		ok("  which itself is taken", ncfg_ovpn_take("work", huge, NULL, NULL, &taken, why, sizeof(why)),
		    why);
		ncfg_wgquick_free(&taken);
	}
	free(huge);
}

/* A university's file, and the ones that must not be taken (10.1188). */
#define UNIVERSITY_CA \
	"MIIBlTCCATugAwIBAgIUVyYqUt953aOoE0sdzlipxt/GB3owCgYIKoZIzj0EAwIwIDEeMBwGA1UE" \
	"AwwVRXhhbXBsZSBVbml2ZXJzaXR5IENBMB4XDTI2MTIzMTExMzEyM1oXDTQ2MTIyNjExMzEyM1ow" \
	"IDEeMBwGA1UEAwwVRXhhbXBsZSBVbml2ZXJzaXR5IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD" \
	"QgAE+n2hHqoukzqtmH187XSMcOF5B0qiwxByFappeWgdhEDlfGefkcJ5yiKAE/jrKm1/T5P1cszb" \
	"rxyXIueduT2hfKNTMFEwHQYDVR0OBBYEFN37st3r8o9QsI801szQrWIt1YjCMB8GA1UdIwQYMBaA" \
	"FN37st3r8o9QsI801szQrWIt1YjCMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIh" \
	"APMART2oyNIbgN26sAJXCVliQD6pu3uZYnJ3or3fVG0sAiBwXK7UbMpvUhKXnFmQ1Mwbkdbnxpsx" \
	"6k5pwgBB5CMcFg=="
#define UNIVERSITY_SERVER "<CA format=\"X.509\" encoding=\"base64\">\n" UNIVERSITY_CA "\n</CA>" \
	"<ServerID>radius1.example.ac.uk</ServerID><ServerID>radius2.example.ac.uk</ServerID>"
#define UNIVERSITY_WAY(type, server, inner) "<AuthenticationMethod><EAPMethod><Type>" type \
	"</Type></EAPMethod><ServerSideCredential>" server "</ServerSideCredential><ClientSideCredential>" \
	"<OuterIdentity>anonymous@example.ac.uk</OuterIdentity><InnerIdentitySuffix>example.ac.uk" \
	"</InnerIdentitySuffix></ClientSideCredential><InnerAuthenticationMethod>" inner \
	"</InnerAuthenticationMethod></AuthenticationMethod>"
#define UNIVERSITY(ways, networks) "<?xml version=\"1.0\"?>\n<EAPIdentityProviderList a=\"b>\">" \
	"<EAPIdentityProvider ID=\"x\"><AuthenticationMethods>" ways "</AuthenticationMethods>" \
	"<CredentialApplicability>" networks "</CredentialApplicability><ProviderInfo><DisplayName>" \
	"Example &amp; Sons<!-- not this --></DisplayName></ProviderInfo></EAPIdentityProvider>" \
	"</EAPIdentityProviderList>\n"
#define PAP_INSIDE  "<NonEAPAuthMethod><Type>1</Type></NonEAPAuthMethod>"
#define V2_INSIDE   "<EAPMethod><Type>26</Type></EAPMethod>"
#define EDUROAM     "<IEEE80211><SSID>eduroam</SSID></IEEE80211>"

static void a_university_s_file_is_read(void)
{
	static const char full[] = UNIVERSITY(UNIVERSITY_WAY("13", UNIVERSITY_SERVER, "")
	    UNIVERSITY_WAY("21", UNIVERSITY_SERVER, PAP_INSIDE)
	    UNIVERSITY_WAY("25", UNIVERSITY_SERVER, V2_INSIDE), EDUROAM);
	static const char numbered[] = UNIVERSITY(UNIVERSITY_WAY("25", UNIVERSITY_SERVER, V2_INSIDE),
	    "<IEEE80211><ConsortiumOID>001bc50460</ConsortiumOID></IEEE80211>");
	static const struct {
		const char *what;
		const char *text;
		const char *why;
	} refused[] = {
		{ "one that does not say which server is real is refused",
		    UNIVERSITY(UNIVERSITY_WAY("21", "", PAP_INSIDE), EDUROAM), "anybody could ask for your" },
		{ "one that needs a certificate of one's own says so",
		    UNIVERSITY(UNIVERSITY_WAY("13", UNIVERSITY_SERVER, ""), EDUROAM), "a certificate of their own" },
		{ "a certificate that is not one is refused",
		    UNIVERSITY(UNIVERSITY_WAY("21", "<CA>M!</CA>", PAP_INSIDE), EDUROAM), "damaged" },
		{ "a way netcfgd has not is refused",
		    UNIVERSITY(UNIVERSITY_WAY("43", UNIVERSITY_SERVER, ""), EDUROAM), "does not have" },
		{ "one for no network is refused",
		    UNIVERSITY(UNIVERSITY_WAY("21", UNIVERSITY_SERVER, PAP_INSIDE), ""), "which network" },
		{ "a DOCTYPE is refused", "<!DOCTYPE a [<!ENTITY b \"c\">]><a>&b;</a>", "DOCTYPE" },
		{ "another kind of file is refused", "[wifi]\nssid=x\n", "not an .eap-config" },
		{ "a web page is refused", "<html><body>Sign in</body></html>", "cat.eduroam.org" },
		{ "one cut short is refused", "<EAPIdentityProviderList><EAPIdentityProvider>", "complete" }
	};
	ncfg_eap_config_file_t file;
	char                   why[512] = "";
	char                   who[512] = "";
	size_t                 at;

	ok("a university's file is read", ncfg_eap_config_read(full, sizeof(full) - 1u, &file, why,
	    sizeof(why)), why);
	ok("  its network", strcmp(file.ssid, "eduroam") == 0, file.ssid);
	ok("  the first way netcfgd has", strcmp(file.method, "ttls") == 0, file.method);
	ok("  and what goes inside it", strcmp(file.phase2, "auth=PAP") == 0, file.phase2);
	ok("  the servers' names", strcmp(file.server_names, "radius1.example.ac.uk;radius2.example.ac.uk") == 0, file.server_names);
	ok("  who one is outside", strcmp(file.anonymous_identity, "anonymous@example.ac.uk") == 0, file.anonymous_identity);
	ok("  whose it is", strcmp(file.provider, "Example & Sons") == 0, file.provider);
	ok("  and the CA as PEM, in lines", file.ca_pem &&
	    strncmp(file.ca_pem, "-----BEGIN CERTIFICATE-----\nMII", 31) == 0 &&
	    strstr(file.ca_pem, "\n-----END CERTIFICATE-----\n") && strcspn(file.ca_pem + 28, "\n") == 64u,
	    file.ca_pem ? file.ca_pem : "none");
	ok("a user name gets its realm", ncfg_eap_config_identity(&file, "ann", who, sizeof(who), why,
	    sizeof(why)) && strcmp(who, "ann@example.ac.uk") == 0, who);
	ok("  and keeps one below it", ncfg_eap_config_identity(&file, "ann@Student.example.ac.uk", who,
	    sizeof(who), why, sizeof(why)) && strcmp(who, "ann@Student.example.ac.uk") == 0, who);
	ok("  and another place's is refused", !ncfg_eap_config_identity(&file, "ann@notexample.ac.uk", who,
	    sizeof(who), why, sizeof(why)) && strstr(why, "@example.ac.uk"), why);
	ncfg_eap_config_free(&file);
	ok("the network's number stands for its name", ncfg_eap_config_read(numbered,
	    sizeof(numbered) - 1u, &file, why, sizeof(why)) && strcmp(file.ssid, "eduroam") == 0 &&
	    strcmp(file.method, "peap") == 0 && strcmp(file.phase2, "auth=MSCHAPV2") == 0, why);
	ncfg_eap_config_free(&file);
	for (at = 0; at < sizeof(refused) / sizeof(refused[0]); at++) {
		why[0] = '\0';
		ok(refused[at].what, !ncfg_eap_config_read(refused[at].text, strlen(refused[at].text), &file,
		    why, sizeof(why)) && strstr(why, refused[at].why) && !file.ca_pem, why);
	}
}

static void a_password_is_changed(void)
{
	struct staged staged;
	char     sent[1024];
	char     err[NCFG_ERROR_MAX] = "";
	char     long_one[2100];

	if (!staged_open(&staged, "a new password can be staged", "{\"response\":\"ok\"}\n")) {
		return;
	}
	ok("a network's password is changed", ncfg_client_wifi_password(staged.client, "eduroam", "a \"b\"",
	    err, sizeof(err)), err);
	equals("  the network by its name, the password quoted", received(staged.server, sent, sizeof(sent)),
	    "{\"request\":\"wifi_password\",\"id\":\"eduroam\",\"passphrase\":\"a \\\"b\\\"\"}\n");
	memset(long_one, 'x', sizeof(long_one) - 1u);
	long_one[sizeof(long_one) - 1u] = '\0';
	ok("  and asked for again where a join says it was wrong, and only there",
	    ncfg_client_wifi_password_refused("`home` did not join on `wlan0`: the password is not this "
	        "network's (WRONG_KEY)") &&
	    !ncfg_client_wifi_password_refused("`home` did not join on `wlan0`: it did not join within 20s") &&
	    !ncfg_client_wifi_password_refused(NULL), err);
	ok("  and one too long is refused, not cut", !ncfg_client_wifi_password(staged.client, "eduroam",
	    long_one, err, sizeof(err)) && strstr(err, "does not fit") != NULL, err);
	staged_close(&staged);
}

static void a_device_is_called_to_wake(void)
{
	struct staged staged;
	char     sent[1024];
	char     err[NCFG_ERROR_MAX] = "";

	if (!staged_open(&staged, "a call to wake can be staged",
	        "{\"response\":\"wake\",\"device\":\"00:11:22:33:44:55\",\"interfaces\":[\"br0\"]}\n"
	        "{\"response\":\"error\",\"message\":\"no device here\"}\n")) {
		return;
	}
	ok("a device is called to wake", ncfg_client_wake(staged.client, "nas", "br0", err, sizeof(err)), err);
	equals("  by its name, where it is", received(staged.server, sent, sizeof(sent)),
	    "{\"request\":\"wake\",\"device\":\"nas\",\"interface\":\"br0\"}\n");
	ok("  and one nobody knows is a refusal", !ncfg_client_wake(staged.client, "tv", NULL, err,
	    sizeof(err)) && strcmp(err, "no device here") == 0, err);
	equals("  asked for everywhere", received(staged.server, sent, sizeof(sent)),
	    "{\"request\":\"wake\",\"device\":\"tv\"}\n");
	staged_close(&staged);
}

/* A device let onto a tunnel served here: both halves, and the other device's read
 * by what reads a provider's (10.1158). */
static void a_device_is_let_in(void)
{
	static const unsigned char secret[NCFG_WGADD_KEY] = { 1, 2, 3 };
	static const unsigned char open[NCFG_WGADD_KEY] = { 0xff, 0xfe, 9 };
	static const char key[] = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
	static const char drop_in[] = "# device wg0 { wireguard { } }\ndevice wg1 { wireguard { } }\n"
	    "device \"wg0\" {\n\twireguard {\n\t\tprivate_key = \"}\" # }\n\t\tpeer \"laptop\" { }\n\t}\n"
	    "}\ninterface wg0 { }\n";
	ncfg_wgadd_ask_t ask = { "Ann's phone", key, 51820, "10.9.0.1/24, fd09::1/64,fe80::1/64",
	    "10.9.0.2/32 10.9.0.4/30 0.0.0.0/0 fd09::2/128", "vpn.example.org", NULL, 0 };
	ncfg_wgadd_t   made;
	ncfg_wgquick_t read;
	char          *into;
	char           address[64];
	char           why[NCFG_ERROR_MAX] = "";
	size_t         at;

	printf("\n-- a device let onto a tunnel (10.1158)\n");
	ok("it is given the next address free in each network, and only that",
	    ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) &&
	    !strcmp(made.addresses, "10.9.0.3/32, fd09::3/128") &&
	    strstr(made.peer, "allowed_ips = [\"10.9.0.3/32\", \"fd09::3/128\"]") &&
	    strstr(made.peer, "public_key = \"//4JAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\""), why);
	ok("its private key is in its own file and not in the peer",
	    made.config && strstr(made.config, "PrivateKey = AQIDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n") &&
	    !strstr(made.peer, "AQID"), "");
	ok("which reads as a provider's does, for the tunnel's networks alone",
	    made.config && ncfg_wgquick_read("wg0", made.config, &read, why, sizeof(why)) && !read.notes[0] &&
	    read.secret_count == 1u && strstr(read.text, "config = [\"10.9.0.3/32\", \"fd09::3/128\"]") &&
	    strstr(read.text, "routes = [\"10.9.0.0/24\", \"fd09::/64\"]") &&
	    strstr(read.text, "endpoint = \"vpn.example.org:51820\"") && strstr(read.text, key), why);
	ncfg_wgquick_free(&read);

	into = ncfg_wgadd_into(drop_in, "wg0", "Ann's phone", made.peer, why, sizeof(why));
	ok("the peer goes last in that tunnel's block, all else as it was",
	    into && !strncmp(into, drop_in, (size_t)(strstr(drop_in, "\t}\n}") - drop_in)) &&
	    !strncmp(into + (strstr(drop_in, "\t}\n}") - drop_in), made.peer, strlen(made.peer)) &&
	    !strcmp(into + (strstr(drop_in, "\t}\n}") - drop_in) + strlen(made.peer),
	        strstr(drop_in, "\t}\n}")), into ? into : why);
	ok("  once",
	    into && !ncfg_wgadd_into(into, "wg0", "Ann's phone", made.peer, why, sizeof(why)) &&
	    strstr(why, "already"), why);
	ok("  and nowhere where there is no such tunnel, or its block does not end",
	    !ncfg_wgadd_into(drop_in, "wg2", "x", made.peer, why, sizeof(why)) &&
	    !ncfg_wgadd_into("device wg0 { wireguard {", "wg0", "x", made.peer, why, sizeof(why)) &&
	    !ncfg_wgadd_into("device wg0 { x { wireguard { } } }", "wg0", "x", made.peer, why, sizeof(why)), "");
	free(into);
	ncfg_wgadd_free(&made);
	ok("freeing it leaves nothing to show", !made.config && !made.peer, "");

	ask.everything = 1;
	ask.endpoint = "[2001:db8::1]:443";
	ask.dns = "10.9.0.1 fd09::1";
	ok("everything, by an IPv6 address and with resolvers, reads too",
	    ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) &&
	    strstr(made.config, "AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = [2001:db8::1]:443\n") &&
	    strstr(made.config, "DNS = 10.9.0.1, fd09::1\n") &&
	    ncfg_wgquick_read("wg0", made.config, &read, why, sizeof(why)) && !read.notes[0], why);
	ncfg_wgquick_free(&read);
	ncfg_wgadd_free(&made);

	ask.addresses = "10.9.0.1/30";
	ask.taken = "10.9.0.2/32";
	ok("a full network is said to be, its broadcast address not given out",
	    !ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) && strstr(why, "taken"), why);
	ask.addresses = "10.9.0.1/32";
	ok("  and one of a single address to have no room",
	    !ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) && strstr(why, "no network"), why);
	ask.addresses = "10.9.255.254/16";
	ask.taken = "10.9.0.0/17 10.9.128.0/17";
	ok("  and one whose every address was looked at to be taken",
	    !ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) && strstr(why, "taken"), why);

	ask.addresses = "10.9.0.1/24";
	ask.taken = "";
	{
		static const char *const names[] = { "", " x", "x ", "a\"b", "a\\b", "a\nb",
			"sixty-five-bytes-sixty-five-bytes-sixty-five-bytes-sixty-five-byt" };
		static const char *const endpoints[] = { "", "a b", "x:", "x:0", "x:65536", "x:1x", "x\n:1", "[::1",
			"[::1]x", "-x", "http://x/", "2001:db8::1]", "fe80::1%eth0" };
		int refused = 1;

		for (at = 0; at < sizeof(names) / sizeof(names[0]); at++) {
			ask.name = names[at];
			refused = refused && !ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why));
		}
		ask.name = "x";
		ok("a name the grammar could not hold is refused", refused, "");
		for (refused = 1, at = 0; at < sizeof(endpoints) / sizeof(endpoints[0]); at++) {
			ask.endpoint = endpoints[at];
			refused = refused && !ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why));
		}
		ok("and an endpoint that is none", refused, why);
	}
	ask.endpoint = "2001:db8::1";
	ok("an IPv6 address by itself is one, with the tunnel's port",
	    ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) &&
	    strstr(made.config, "Endpoint = [2001:db8::1]:51820\n"), why);
	ncfg_wgadd_free(&made);
	ask.public_key = "";
	ok("a tunnel that is not up has no key to give, and that is said",
	    !ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) && strstr(why, "not up"), why);
	ask.public_key = key;
	ask.listen_port = 0;
	ok("  nor one with no port a way in",
	    !ncfg_wgadd_make(&ask, secret, open, &made, why, sizeof(why)) && strstr(why, "listen port"), why);
	ok("the address offered is one that is reached from elsewhere",
	    ncfg_wgadd_public("192.168.1.2/24, 100.64.0.1/10, fd00::1/64, 203.0.113.9/24", address,
	        sizeof(address)) && !strcmp(address, "203.0.113.9") &&
	    !ncfg_wgadd_public("10.0.0.1/8,172.31.0.1/12,169.254.1.1/16,127.0.0.1/8,fe80::1/64,::1/128",
	        address, sizeof(address)), address);
}

/* A network written as a code, and the code read back into the same one. */
static int code_round(const char *ssid, const char *passphrase, int hidden, const char *wanted)
{
	ncfg_wifi_code_t from;
	ncfg_wifi_code_t back;
	char             text[NCFG_WIFI_CODE_MAX];
	char             why[NCFG_ERROR_MAX] = "";

	memset(&from, 0, sizeof(from));
	from.ssid_size = strlen(ssid);
	memcpy(from.ssid, ssid, from.ssid_size);
	from.security = passphrase[0] ? NCFG_WIFI_CODE_WPA : NCFG_WIFI_CODE_OPEN;
	from.hidden = hidden;
	(void)snprintf(from.passphrase, sizeof(from.passphrase), "%s", passphrase);
	if (!ncfg_wifi_code_write(&from, text, sizeof(text), why, sizeof(why)) || strcmp(text, wanted) != 0) {
		printf("  got: %s%s\n", text, why);
		return 0;
	}
	return ncfg_wifi_code_read(text, strlen(text), &back, why, sizeof(why)) &&
	    memcmp(&from, &back, sizeof(from)) == 0;
}

/* CODE refused, with WANTED in the reason, nothing left behind, and no word of
 * a passphrase in the reason. */
static int code_refused_bytes(const char *code, size_t size, const char *wanted)
{
	static const ncfg_wifi_code_t empty;
	ncfg_wifi_code_t              read;
	char                          why[NCFG_ERROR_MAX] = "";
	const int                     took = ncfg_wifi_code_read(code, size, &read, why, sizeof(why));

	if (took || !strstr(why, wanted) || strstr(why, "SECRET") || memcmp(&read, &empty, sizeof(read)) != 0) {
		printf("  got: %d %s\n", took, why);
		return 0;
	}
	return 1;
}

static int code_refused(const char *code, const char *wanted)
{
	return code_refused_bytes(code, strlen(code), wanted);
}

static int code_reads(const char *code, int security, const char *ssid, const char *passphrase)
{
	ncfg_wifi_code_t read;
	char             why[NCFG_ERROR_MAX] = "";

	if (!ncfg_wifi_code_read(code, strlen(code), &read, why, sizeof(why)) || read.security != security ||
	    read.ssid_size != strlen(ssid) || memcmp(read.ssid, ssid, read.ssid_size) != 0 ||
	    strcmp(read.passphrase, passphrase) != 0) {
		printf("  got: %d %.32s %s\n", read.security, (const char *)read.ssid, why);
		return 0;
	}
	return 1;
}

static void a_network_is_a_code(void)
{
	ncfg_wifi_code_t code;
	char             text[2 * NCFG_WIFI_CODE_MAX];
	char             why[NCFG_ERROR_MAX] = "";

	printf("\n-- a network as the code a phone reads (10.1156)\n");
	ok("a passphrase, and WPA whichever generation",
	    code_round("Guest", "cafe au lait", 0, "WIFI:T:WPA;S:Guest;P:cafe au lait;;"), "");
	ok("an open one says so, and carries no passphrase",
	    code_round("Cafe", "", 0, "WIFI:T:nopass;S:Cafe;;"), "");
	ok("a hidden one says so",
	    code_round("Attic", "12345678", 1, "WIFI:T:WPA;S:Attic;P:12345678;H:true;;"), "");
	ok("the five characters that mean something are escaped, and come back",
	    code_round("a;b,c:d\"e\\f", "\\;,:\"\\;,:\"", 0,
	        "WIFI:T:WPA;S:a\\;b\\,c\\:d\\\"e\\\\f;P:\\\\\\;\\,\\:\\\"\\\\\\;\\,\\:\\\";;"), "");
	ok("a name past ASCII is its UTF-8",
	    code_round("K\xc3\xb6ket", "12345678", 0, "WIFI:T:WPA;S:K\xc3\xb6ket;P:12345678;;"), "");
	memset(&code, 0, sizeof(code));
	code.ssid_size = 32u;
	memset(code.ssid, ';', 32u);
	code.security = NCFG_WIFI_CODE_WPA;
	memset(code.passphrase, ';', NCFG_WIFI_CODE_PASSPHRASE_MAX);
	ok("the longest there is fits, and comes back",
	    ncfg_wifi_code_write(&code, text, NCFG_WIFI_CODE_MAX, why, sizeof(why)) &&
	    ncfg_wifi_code_read(text, strlen(text), &code, why, sizeof(why)) && code.ssid_size == 32u &&
	    strlen(code.passphrase) == NCFG_WIFI_CODE_PASSPHRASE_MAX, why);
	ok("and where there is no room it is refused, not cut",
	    !ncfg_wifi_code_write(&code, text, 60u, why, sizeof(why)) && strstr(why, "fit"), why);
	memcpy(code.ssid, "\xff\xfe", 2u);
	ok("a name that is not text is not written, since a phone would look for another",
	    !ncfg_wifi_code_write(&code, text, sizeof(text), why, sizeof(why)) && strstr(why, "not text"), why);

	ok("fields in any order, and the type left out for an open one",
	    code_reads("wifi:S:Cafe;;", NCFG_WIFI_CODE_OPEN, "Cafe", "") &&
	    code_reads("WIFI:P:12345678;H:false;S:x;T:WPA2;;", NCFG_WIFI_CODE_WPA, "x", "12345678"), "");
	ok("SAE, which Android writes, is WPA3 only, and so is `R:1`",
	    code_reads("WIFI:S:x;T:SAE;P:pw;;", NCFG_WIFI_CODE_WPA3, "x", "pw") &&
	    code_reads("WIFI:T:WPA;R:1;S:x;P:12345678;;", NCFG_WIFI_CODE_WPA3, "x", "12345678"), "");
	ok("quotes round a name are the writer's, escaped ones the name's",
	    code_reads("WIFI:T:WPA;S:\"BEEF\";P:12345678;;", NCFG_WIFI_CODE_WPA, "BEEF", "12345678") &&
	    code_reads("WIFI:T:nopass;S:\\\"BEEF\\\";;", NCFG_WIFI_CODE_OPEN, "\"BEEF\"", ""), "");
	ok("a name that is no text is taken as its bytes",
	    code_reads("WIFI:T:nopass;S:\xff\xfe;;", NCFG_WIFI_CODE_OPEN, "\xff\xfe", ""), "");

	ok("a login is refused in words, by its type or by its method",
	    code_refused("WIFI:T:WPA2-EAP;S:work;E:PEAP;I:ann;P:SECRET;;", "802.1X") &&
	    code_refused("WIFI:T:WPA;S:work;E:TTLS;P:SECRET;;", "802.1X"), "");
	ok("and WEP, and a kind nobody knows",
	    code_refused("WIFI:T:WEP;S:old;P:SECRET;;", "WEP") &&
	    code_refused("WIFI:T:WPA9;S:x;P:SECRET;;", "WPA9"), "");
	ok("another kind of code is none",
	    code_refused("https://example.org/", "not a code") && code_refused("", "not a code") &&
	    code_refused("WIFI", "not a code"), "");
	ok("an escape of what needs none, or at the end, is refused",
	    code_refused("WIFI:T:WPA;S:x;P:SECRET\\n;;", "backslash") &&
	    code_refused("WIFI:T:WPA;S:x;P:SECRET\\", "backslash"), "");
	ok("a control character is, in the name and in the passphrase",
	    code_refused("WIFI:T:WPA;S:x\ny;P:SECRET;;", "control character") &&
	    code_refused("WIFI:T:WPA;S:x;P:SECRET\n\tpsk=1;;", "not text"), "");
	ok("a NUL too, wherever it stands",
	    code_refused_bytes("WIFI:T:WPA;S:x\0y;P:SECRET;;", 27u, "control character") &&
	    code_refused_bytes("WIFI:T:nopass;S:x;;\0y", 21u, "after its end"), "");
	ok("a name of 33 bytes is refused, and one of none",
	    code_refused("WIFI:T:nopass;S:123456789012345678901234567890123;;", "1 to 32") &&
	    code_refused("WIFI:T:nopass;S:;;", "1 to 32") && code_refused("WIFI:T:nopass;;", "names no"), "");
	ok("a thing said twice is refused",
	    code_refused("WIFI:T:WPA;S:a;S:b;P:SECRET;;", "twice"), "");
	ok("a passphrase without its type is not joined open, nor a type without its passphrase",
	    code_refused("WIFI:S:x;P:SECRET;;", "says has none") &&
	    code_refused("WIFI:T:WPA;S:x;;", "has none"), "");
	ok("nor one that goes on after its end, nor a field with no value",
	    code_refused("WIFI:T:nopass;S:x;;WIFI:T:nopass;S:y;;", "after its end") &&
	    code_refused("WIFI:T:nopass;S:x;Hidden", "no value"), "");
	memset(text, 'a', sizeof(text));
	memcpy(text, "WIFI:T:WPA;S:x;P:", 17u);
	ok("one longer than any is refused, and a passphrase longer than any",
	    code_refused_bytes(text, sizeof(text), "longer than any") &&
	    code_refused_bytes(text, 17u + NCFG_WIFI_CODE_PASSPHRASE_MAX + 1u, "too long"), "");
	ok("a passphrase that is no UTF-8 is refused",
	    code_refused("WIFI:T:WPA;S:x;P:SECRET\xc0\xaf;;", "not text"), "");
}

int main(int argc, char **argv)
{
	/* `--facts OUT WITNESS`: the conformance dump, not the test run. */
	if (argc > 3 && !strcmp(argv[1], "--facts")) {
		dump_facts(argv[3], argv[2]);
		return 0;
	}

	const char *witness = (argc > 1) ? argv[1] : "../doc/schema/socket.json";

	a_providers_file_is_a_tunnel();
	an_openvpn_file_is_kept_unread();
	a_kept_openvpn_file_runs_nothing();
	a_university_s_file_is_read();
	a_device_is_called_to_wake();
	a_password_is_changed();
	a_device_is_let_in();
	a_network_is_a_code();
	reader_accepts_the_witness(witness);
	reader_reads_what_it_should();
	login_attributes();
	reader_unescapes();
	reader_refuses();
	quoting_escapes_what_it_must();
	connection_reads_lines_however_they_arrive();
	a_member_can_be_asked_its_own_name();
	a_refusal_is_not_a_dead_socket();
	status_over_fuzznet_first();
	node_route_fixed();
	a_request_is_not_sent_twice();
	a_daemon_on_fuzznet_alone_opens();
	a_client_of_another_node();
	a_refusal_is_an_answer_not_a_failure();
	a_plan_becomes_a_model();
	a_status_becomes_links();
	a_held_status_is_asked_once();
	a_status_becomes_leases();
	a_status_becomes_mappings();
	a_status_becomes_firewall_counts();
	a_scan_becomes_access_points();
	a_scan_that_could_not_be_taken_says_so();
	a_name_with_a_control_in_it_is_shown_as_hex();
	joining_names_a_network_and_never_a_secret();
	adding_a_network_sends_typed_fields_only();
	an_enterprise_network_sends_a_nested_eap_object();
	storing_a_secret_carries_a_value_too_big_for_a_fixed_buffer();
	radios_carry_the_three_states_a_client_has_to_tell_apart();
	a_slot_write_names_the_slot_and_the_member();
	a_modem_carries_the_card_read_in_each_source();
	a_station_list_carries_who_and_the_lease_they_hold();
	saved_networks_come_from_the_document_not_a_scan();
	join_choices_are_the_saved_networks_heard();
	new_choices_are_the_unsaved_networks_heard();
	a_tray_says_when_the_network_moves();
	a_signal_reads_as_networkmanager_reads_it();
	a_switched_off_radio_says_so();
	a_status_says_what_is_not_being_tried();
	credentials_and_eap_are_read_as_written();
	what_the_wifi_dialogs_cannot_carry_is_named();
	an_access_point_keeps_the_lists_it_names();
	switches_and_controllers_are_read_beside_what_was_seen();
	dns_reports_that_it_is_not_managing_resolution();
	dns_servers_are_read_from_their_objects();
	a_link_knows_whether_a_default_route_leaves_through_it();
	a_link_knows_a_phone_shares_its_connection();
	a_link_knows_why_its_tunnel_is_held_off();
	an_apply_becomes_a_journal();
	a_network_s_hook_is_listed_as_the_network_s();
	a_daemon_refusal_is_a_zero_and_its_own_message();
	the_handshake_says_what_this_connection_may_do();
	consent_goes_out_the_way_the_daemon_spells_it();
	the_user_hosts_events_are_held();
	the_machines_visited_are_listed();
	the_monitor_hands_over_one_event_at_a_time();
	a_refused_stream_says_which_tier_it_wanted();
	freeing_what_was_never_filled_in_is_nothing();
	a_kind_the_kernel_gave_wins_over_the_name();
	the_radio_in_use_is_shown();
	removing_a_secret_names_it_and_nothing_else();
	a_secret_is_read_back_whole_or_not_at_all();
	an_unreachable_daemon_says_what_to_do();

	printf("\n");
	if (failures) {
		printf("client_test: %d failed\n", failures);
		return 1;
	}
	printf("client_test: all checks passed\n");
	return 0;
}
