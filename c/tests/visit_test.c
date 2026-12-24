/*
 * visit_test.c -- what an owner is told of who may visit, and what each may do
 * (`ncfg/visit.h`, project.md 10.1049), against a scripted node. Who gets in, and
 * the same over real ones, is node_visit.sh's.
 *
 * WHY THIS EXISTS
 *   `ncfg visitor` is where an owner looks before they trust the door. A tier read
 *   too low says somebody can do less than they can, and no live run would show
 *   it: fuzznet judges by its settings and not by what is printed here.
 *
 * HOW IT STOPS: the node is a child that answers one connection at a time under
 * `alarm(20)` and is killed at the end. The directory is mkdtemp's.
 *
 * A NODE OF BEFORE: fuzznet's client asks logins and visits in binary first
 * (fuzznet a011e0e4) and by the verb where the node answers its first frame
 * with a STATUS malformed, as one from before that category does. This one is
 * such a node, so the lines below are what is read.
 */
#include "ncfg/visit.h"

/* fuzznet's STATUS, by its path: the tests see no fuzznet include of their own. */
#include "../../fuzznet/wire/status.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
	printf("%-72s %s\n", what, ok ? "ok" : "FAILED");
	failures += !ok;
}

/* The node's side: a line asked, by how it starts, and its answer. The settings
 * are escaped as fuzznet escapes them, `%20` a space and `%3d` an `=`. */
typedef struct {
	const char *asked;
	const char *answer;
} line_t;

static const line_t script[] = {
	{ "get setting host visit/audience", "ok host config\n" },
	{ "get setting host visit/admin", "ok host login:boss\n" },
	/* al reads by name and writes by name everywhere; bo writes in three of the
	 * four; cy is nobody's by name and reads as anybody; and `ask` is the one
	 * where bo may not. */
	{ "get setting host visit/permit/status", "ok host login:al=rwx%20login:bo=rwx%20any=rx\n" },
	{ "get setting host visit/permit/askview", "ok host login:al=rwx%20login:bo=rwx%20any=rx\n" },
	{ "get setting host visit/permit/askpart", "ok host login:al=rwx%20login:bo=rwx%20any=rx\n" },
	{ "get setting host visit/permit/ask", "ok host login:al=rwx%20login:bo=rx%20any=rx\n" },
	{ "list login config", "ok 0 4 0 login:al,- login:bo,- login:boss,- login:cy,-\n" },
	{ "list visitor", "ok 0 1 0 login:bo,kept,12,3\n" },
};

static void serve(int listener)
{
	(void)alarm(20);
	for (;;) {
		char    line[1024];
		size_t  have = 0;
		ssize_t got;
		size_t  at;
		int     fd = accept(listener, NULL, NULL);

		if (fd < 0) {
			_exit(0);
		}
		/* A binary request, a two-byte length first: read whole, and refused as
		 * a node from before its category refuses it, so the client asks by the
		 * verb. A text line starts with a letter. */
		if (read(fd, line, 1u) == 1 && (unsigned char)line[0] < 0x20u) {
			uint8_t frame[256];
			size_t  length;
			size_t  said;

			if (read(fd, line + 1, 1u) == 1) {
				length = ((size_t)(unsigned char)line[0] << 8) | (unsigned char)line[1];
				for (have = 0; have < length && read(fd, line, 1u) == 1; have++) {
				}
			}
			said = fzn_status_write(frame + 2, sizeof(frame) - 2u, FZN_STATUS_MALFORMED,
			    "a node from before binary logins");
			frame[0] = (uint8_t)(said >> 8);
			frame[1] = (uint8_t)said;
			got = said ? write(fd, frame, said + 2u) : 0;
			(void)got;
			(void)close(fd);
			continue;
		}
		have = 1;
		while (line[0] != '\n' && have < sizeof(line) - 1u && (got = read(fd, line + have, 1u)) == 1 &&
		    line[have] != '\n') {
			have++;
		}
		line[have] = '\0';
		for (at = 0; at < sizeof(script) / sizeof(script[0]); at++) {
			/* The whole subject: `.../ask` is the start of `.../askview`. */
			const size_t length = strlen(script[at].asked);

			if (strncmp(line, script[at].asked, length) == 0 &&
			    (line[length] == '\0' || line[length] == ' ')) {
				got = write(fd, script[at].answer, strlen(script[at].answer));
				break;
			}
		}
		if (at == sizeof(script) / sizeof(script[0])) {
			fprintf(stderr, "the script has no answer to: %s\n", line);
			got = write(fd, "error not in the script\n", 24u);
		}
		(void)got;
		(void)close(fd);
	}
}

static const ncfg_visitor_t *called(const ncfg_visitor_t *rows, size_t count, const char *who)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(rows[at].principal, who) == 0) {
			return &rows[at];
		}
	}
	return NULL;
}

int main(void)
{
	char                  dir[] = "/tmp/ncfg-visit.XXXXXX";
	char                  path[64];
	char                  err[512] = "";
	struct sockaddr_un    address;
	ncfg_visitor_t        rows[8];
	ncfg_visitor_let_t    told;
	const ncfg_visitor_t *one;
	size_t                count = 0;
	int                   open = 0;
	int                   listed;
	int                   listener;
	pid_t                 node;

	if (!mkdtemp(dir)) {
		return 1;
	}
	(void)snprintf(path, sizeof(path), "%s/node", dir);
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	(void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(listener, 16) != 0) {
		return 1;
	}
	node = fork();
	if (node == 0) {
		serve(listener);
	}
	(void)close(listener);

	listed = ncfg_visitor_list(path, rows, 8u, &count, &open, err, sizeof(err));
	check(listed && count == 4u && open, "everybody with a login for the door is listed");
	if (!listed) {
		printf("    %s\n", err);
	}
	one = called(rows, count, "login:al");
	check(one && one->tier == NCFG_VISITORS_LAPTOP && !one->in,
	    "one granted changes of every procedure may make them");
	one = called(rows, count, "login:bo");
	check(one && one->tier == NCFG_VISITORS_VIEW && one->in,
	    "one who may not in a single procedure may look, and is in now");
	one = called(rows, count, "login:boss");
	check(one && one->tier == NCFG_VISITORS_ADMIN, "one who may do everything here is admin");
	one = called(rows, count, "login:cy");
	check(one && one->tier == NCFG_VISITORS_VIEW, "and one with no word of their own has anybody's");

	err[0] = '\0';
	check(!ncfg_visitor_let(path, "login:al", (ncfg_visitors_t)9, &told, err, sizeof(err)) &&
	        strstr(err, "view, laptop or admin") && !told.password[0],
	    "a tier that is none lets nobody in");
	(void)kill(node, SIGTERM);
	(void)waitpid(node, NULL, 0);
	count = 3u;
	err[0] = '\0';
	check(!ncfg_visitor_list(path, rows, 8u, &count, &open, err, sizeof(err)) && count == 0u &&
	        !open && err[0],
	    "with no node there is no list, and a sentence");
	(void)unlink(path);
	(void)rmdir(dir);
	if (failures) {
		return 1;
	}
	printf("visit: every check passed\n");
	return 0;
}
