/*
 * fuzznet_line_test.c -- the escape, and the bounded one-line conversation
 * (`client/ncfg_fuzznet.c`, 10.688), against a scripted socket.
 *
 * WHAT IS CHECKED
 *   The escape round-trips every byte, unescaping refuses a broken `%XX` and
 *   an output that does not fit, and a reply is read whole; a socket that
 *   never answers is given up on within the wait, and none there is said to
 *   be silent rather than refusing.
 *
 * HOW IT STOPS: each server child serves a counted few connections and exits, under
 * `alarm(10)` either way; the scratch directory is mkdtemp's and the four
 * names written in it are removed by name.
 */
#include "ncfg_fuzznet.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* Three connections: an answer to the line, a reply split in two sends,
 * and one never answered (held until the client gives up). */
/*
 * The whole line, to its newline. `ncfg_fuzznet_ask` sends the newline as a
 * second write, so one `recv` could leave it unread, and closing a unix socket
 * with data unread resets the peer: the client lost a reply it had been sent,
 * under load only, and on a different check each time.
 */
static void read_line_of(int fd, char *line, size_t size)
{
	size_t have = 0;

	while (have + 1u < size) {
		ssize_t got = recv(fd, line + have, size - 1u - have, 0);

		if (got <= 0) {
			break;
		}
		have += (size_t)got;
		if (memchr(line, '\n', have)) {
			break;
		}
	}
	line[have] = '\0';
}

static void serve(int listener)
{
	int at;

	alarm(10);
	for (at = 0; at < 9; at++) {
		char    line[256];
		size_t  have = 0;
		ssize_t n;
		int     fd = accept(listener, NULL, NULL);

		if (fd < 0) {
			_exit(1);
		}
		/* To the newline, which the client may send apart from the line. */
		while (at != 2 && have + 1u < sizeof(line) && !memchr(line, '\n', have) &&
		    (n = recv(fd, line + have, sizeof(line) - 1u - have, 0)) > 0) {
			have += (size_t)n;
		}
		line[have] = '\0';
		if (at == 0) {
			char reply[300];

			(void)snprintf(reply, sizeof(reply), "ok you said %s", line);
			(void)send(fd, reply, strlen(reply), MSG_NOSIGNAL);
		} else if (at == 1) {
			(void)send(fd, "ok in ", 6u, MSG_NOSIGNAL);
			usleep(50000);
			(void)send(fd, "two\n", 4u, MSG_NOSIGNAL);
		} else if (at == 2) {
			char drain[64];

			/* Until the client closes. One `recv` took the line and hung up,
			 * so this case tested a close rather than a silence -- passing on
			 * its timing alone until the message said which (10.946). */
			while (recv(fd, drain, sizeof(drain), 0) > 0) {
			}
		} else if (at == 4) {
			/* A line longer than any reply the client keeps (10.946). */
			static char long_line[5001];

			memset(long_line, 'a', 5000u);
			long_line[5000] = '\n';
			(void)send(fd, long_line, sizeof(long_line), MSG_NOSIGNAL);
		} else if (at == 7) {
			(void)send(fd, "ok ok%200%200%200\n", 18u, MSG_NOSIGNAL);
		} else if (at > 4) {
			/* Root's node while its round waits on another host. */
			(void)send(fd, "ok busy%20fuzznet%20waits%0A\n", 29u, MSG_NOSIGNAL);
		}
		/* And the fourth hangs up having read the line (10.946). */
		close(fd);
	}
	_exit(0);
}

static int told_of_a_wait;

static void tell_of_a_wait(void)
{
	told_of_a_wait++;
}

static long ms_since(const struct timespec *start)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (long)(now.tv_sec - start->tv_sec) * 1000L + (now.tv_nsec - start->tv_nsec) / 1000000L;
}

int main(void)
{
	char               dir[] = "/tmp/ncfg-fzline.XXXXXX";
	char               path[128];
	char               gone[128];
	char               escaped[1024];
	char               back[512];
	char               all[256];
	char               reply[512];
	char               why[256];
	struct sockaddr_un address;
	struct timespec    start;
	int                listener;
	int                silent = 0;
	int                status = 0;
	long               n;
	pid_t              child;
	size_t             at;

	/* 10.1138: somebody else's text for a terminal -- UTF-8 as it came, an
	 * emoji's joiner too, and a control, an override and a stray byte as %XX. */
	{
		static const char said[] = "\xc3\x85sa \xf0\x9f\x91\xa9\xe2\x80\x8d\xf0\x9f\x92\xbb";
		static const char bad[] = "a\x1b]0;x\x07 \xe2\x80\xae" "b\xff";
		char              shown[128];

		check(ncfg_fuzznet_shown(said, strlen(said), shown, sizeof(shown)) == strlen(said) &&
		        strcmp(shown, said) == 0,
		    "text past ASCII is shown as it came, an emoji's joiner too");
		(void)ncfg_fuzznet_shown(bad, strlen(bad), shown, sizeof(shown));
		check(strcmp(shown, "a%1b]0;x%07 %e2%80%aeb%ff") == 0,
		    "  and a control, an override and a stray byte as %XX");
		check(ncfg_fuzznet_shown(said, strlen(said), shown, 3u) == 2u &&
		        strcmp(shown, "\xc3\x85") == 0,
		    "  cut whole, never inside a character");
		check(ncfg_fuzznet_name_ok("\xc3\x85sa", 4u) && !ncfg_fuzznet_name_ok("", 0u) &&
		        !ncfg_fuzznet_name_ok("a\xe2\x80\x8b" "b", 5u),
		    "  a name is text that draws and hides nothing");
	}
	for (at = 0; at < sizeof(all); at++) {
		all[at] = (char)(at + 1u); /* every byte but NUL, which a C string cannot hold */
	}
	all[255] = '\0';
	n = ncfg_fuzznet_escape(all, escaped, sizeof(escaped))
	        ? ncfg_fuzznet_unescape(escaped, strlen(escaped), back, sizeof(back))
	        : -1;
	check(n == 255 && memcmp(back, all, 255u) == 0 && !strchr(escaped, ' ') &&
	        !strchr(escaped, ',') && strstr(escaped, "%25") && strstr(escaped, "%7f"),
	    "the escape round-trips every byte, and escapes space, comma, % and DEL");
	n = ncfg_fuzznet_unescape("a%2", 3u, back, sizeof(back));
	check(n == -1, "a truncated escape is refused");
	n = ncfg_fuzznet_unescape("a%zz", 4u, back, sizeof(back));
	check(n == -1, "  and one that is not hex");
	n = ncfg_fuzznet_unescape("%4A%4a", 6u, back, sizeof(back));
	check(n == 2 && back[0] == 'J' && back[1] == 'J', "  and either case of hex is read");
	n = ncfg_fuzznet_unescape("abcd", 4u, back, 3u);
	check(n == -1, "an output that does not fit is refused, not cut");
	check(!ncfg_fuzznet_escape("a b", escaped, 5u), "  and an escape that does not fit");

	if (!mkdtemp(dir)) {
		perror("mkdtemp");
		return 1;
	}
	(void)snprintf(path, sizeof(path), "%s/s", dir);
	(void)snprintf(gone, sizeof(gone), "%s/none", dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	memcpy(address.sun_path, path, strlen(path) + 1u);
	if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(listener, 4) != 0) {
		perror("listen");
		return 1;
	}
	child = fork();
	if (child == 0) {
		serve(listener);
	}
	close(listener);

	check(ncfg_fuzznet_ask(path, "rrpc status 0", reply, sizeof(reply), 1000, &silent, why,
	          sizeof(why)) &&
	        strcmp(reply, "ok you said rrpc status 0") == 0 && !silent,
	    "a line is asked with its newline added, and the reply read back");
	check(ncfg_fuzznet_ask(path, "x\n", reply, sizeof(reply), 1000, &silent, why,
	          sizeof(why)) &&
	        strcmp(reply, "ok in two") == 0,
	    "  a reply in two pieces is read whole");
	clock_gettime(CLOCK_MONOTONIC, &start);
	ncfg_fuzznet_on_wait(100, tell_of_a_wait);
	check(!ncfg_fuzznet_ask(path, "y", reply, sizeof(reply), 200, &silent, why, sizeof(why)) &&
	        silent && ms_since(&start) < 2000,
	    "a socket that never answers is given up on within the wait");
	/* 10.946: the three ways an answer fails each say which. They were one
	 * sentence, "gave no answer that fits", and a save failing under load
	 * (10.937) could then only be guessed at. */
	check(strstr(why, "gave no answer within 200 ms") != NULL,
	    "  and says it waited, and for how long");
	check(told_of_a_wait == 1, "  and who asked to be told that it waits was, once");
	ncfg_fuzznet_on_wait(0, NULL);
	check(!ncfg_fuzznet_ask(path, "y", reply, sizeof(reply), 1000, &silent, why, sizeof(why)) &&
	        strstr(why, "closed the connection without answering") != NULL,
	    "a daemon that hangs up is said to have hung up");
	check(!ncfg_fuzznet_ask(path, "y", reply, sizeof(reply), 1000, &silent, why, sizeof(why)) &&
	        strstr(why, "answered with a line longer than") != NULL,
	    "and a line too long to keep is said to be too long");
	/* One of root's procedures while its node's round waits on a host switched off. */
	{
		char link_path[160];

		(void)snprintf(link_path, sizeof(link_path), "%s/fuzznet.sock", dir);
		check(symlink(path, link_path) == 0, "a run directory's socket");
		ncfg_fuzznet_root_patience(5000);
		check(ncfg_fuzznet_root_call(dir, "alarms", "list 0", reply, sizeof(reply), why, sizeof(why)) &&
		        strcmp(reply, "ok 0 0 0") == 0,
		    "root's node is asked again while it is busy, by a command that waits");
		ncfg_fuzznet_root_patience(0);
		clock_gettime(CLOCK_MONOTONIC, &start);
		check(ncfg_fuzznet_root_call(dir, "alarms", "list 0", reply, sizeof(reply), why, sizeof(why)) &&
		        strncmp(reply, "busy ", 5) == 0 && ms_since(&start) < 1000,
		    "  and once by a window, which is told so");
		(void)unlink(link_path);
	}
	check(!ncfg_fuzznet_ask(gone, "y", reply, sizeof(reply), 200, &silent, why, sizeof(why)) &&
	        silent && strstr(why, "not at") != NULL,
	    "and none there is silence, said as such");

	/* Where the daemon is asked (10.689): its run directory's socket, until
	 * `<run>/node` names a store whose `face` names another. */
	{
		char  where[256];
		char  file[200];
		FILE *out;
		int   fell_back;
		int   faced;

		fell_back = ncfg_fuzznet_daemon_socket(dir, where, sizeof(where)) &&
		    strcmp(where + strlen(dir), "/fuzznet.sock") == 0;
		(void)snprintf(file, sizeof(file), "%s/node", dir);
		out = fopen(file, "w");
		if (out) {
			(void)fprintf(out, "key=00\nstore=%s\n", dir);
			(void)fclose(out);
		}
		(void)snprintf(file, sizeof(file), "%s/face", dir);
		out = fopen(file, "w");
		if (out) {
			(void)fprintf(out, "%s/elsewhere.sock\n", dir);
			(void)fclose(out);
		}
		faced = ncfg_fuzznet_daemon_socket(dir, where, sizeof(where)) &&
		    strcmp(where + strlen(dir), "/elsewhere.sock") == 0;
		check(fell_back && faced,
		    "the daemon's socket is the run directory's, or the one its store's face names");
		/* 10.919: what the daemon names beside its socket comes first --
		 * readable where the store's face, under /root, is not. */
		(void)snprintf(file, sizeof(file), "%s/fuzznet.sock.face", dir);
		out = fopen(file, "w");
		if (out) {
			(void)fprintf(out, "%s/raid.sock\n", dir);
			(void)fclose(out);
		}
		check(ncfg_fuzznet_daemon_socket(dir, where, sizeof(where)) &&
		        strcmp(where + strlen(dir), "/raid.sock") == 0,
		    "  and the face named beside its socket comes before the store's");
		(void)unlink(file);
		(void)snprintf(file, sizeof(file), "%s/node", dir);
		(void)unlink(file);
		(void)snprintf(file, sizeof(file), "%s/face", dir);
		(void)unlink(file);
	}

	(void)waitpid(child, &status, 0);
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "the server served all five");

	/* Another node's events from a cursor (10.703): fuzznet's `events`, its
	 * `NEXT FIRST ...` escaped inside the call's own `ok`, as
	 * `fzn_node_events_since` writes it -- these answers first carried an
	 * inner `ok` too, agreeing with a parser that expected one, which the
	 * live test caught. A quote in a subject is
	 * refused, since a subject is printed into `--json`; a page holding more
	 * than room is said as a gap. */
	{
		static char subjects[2][NCFG_FUZZNET_SUBJECT_TEXT];
		static const char *const answers[] = {
			"ok 7%203%20net-observed%20-%20net-drift%20-\n",
			"ok 8%203%20net-%22x%20-\n",
			"ok 9%203%20a%20-%20b%20-%20c%20-\n",
		};
		static const char host[] =
		    "abababababababababababababababababababababababababababababababab";
		size_t next = 0;
		size_t first = 0;
		size_t count = 0;
		int    fine;

		listener = socket(AF_UNIX, SOCK_STREAM, 0);
		(void)unlink(path);
		if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
		    listen(listener, 4) != 0) {
			perror("listen");
			return 1;
		}
		child = fork();
		if (child == 0) {
			size_t page;

			alarm(10);
			for (page = 0; page < sizeof(answers) / sizeof(answers[0]); page++) {
				char line[160];
				int  fd = accept(listener, NULL, NULL);

				if (fd < 0) {
					_exit(1);
				}
				read_line_of(fd, line, sizeof(line));
				(void)send(fd, answers[page], strlen(answers[page]), MSG_NOSIGNAL);
				close(fd);
			}
			_exit(0);
		}
		close(listener);
		fine = ncfg_fuzznet_events_at(path, host, 5u, &next, &first, subjects, 2u, &count, why,
		    sizeof(why));
		check(fine && next == 7u && first == 3u && count == 2u &&
		        strcmp(subjects[0], "net-observed") == 0 && strcmp(subjects[1], "net-drift") == 0,
		    "another node's events read from a cursor, with where to ask from next");
		fine = ncfg_fuzznet_events_at(path, host, 7u, &next, &first, subjects, 2u, &count, why,
		    sizeof(why));
		check(!fine && strstr(why, "not one") != NULL,
		    "  a subject with a quote in it is refused, not printed");
		fine = ncfg_fuzznet_events_at(path, host, 8u, &next, &first, subjects, 2u, &count, why,
		    sizeof(why));
		check(fine && count == 2u && first == next && first > 8u,
		    "  and more than room is said as a gap, not dropped quietly");
		(void)waitpid(child, &status, 0);
	}

	/* The estate's members (10.692): `list peer` in two pages, a contact
	 * among them, which is no member and is left out. */
	{
		static char keys[4][NCFG_FUZZNET_KEY_TEXT];
		static const char *const pages[] = {
			"ok 3 0 "
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,contact\n",
			"ok 3 2 cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n",
			"ok 3 0 "
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,contact\n",
			"ok 3 2 cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n",
			"ok 1 0 not-a-key\n",
		};
		size_t count = 0;
		int    fine;

		listener = socket(AF_UNIX, SOCK_STREAM, 0);
		(void)unlink(path);
		if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
		    listen(listener, 4) != 0) {
			perror("listen");
			return 1;
		}
		child = fork();
		if (child == 0) {
			size_t page;

			alarm(10);
			for (page = 0; page < sizeof(pages) / sizeof(pages[0]); page++) {
				char line[64];
				int  fd = accept(listener, NULL, NULL);

				if (fd < 0) {
					_exit(1);
				}
				read_line_of(fd, line, sizeof(line));
				(void)send(fd, pages[page], strlen(pages[page]), MSG_NOSIGNAL);
				close(fd);
			}
			_exit(0);
		}
		close(listener);
		fine = ncfg_fuzznet_members(path, keys, 4u, &count, why, sizeof(why));
		check(fine && count == 2u && keys[0][0] == 'a' && keys[1][0] == 'c' &&
		        strlen(keys[1]) == 64u,
		    "the members are every page's keys, and a contact is left out");
		fine = ncfg_fuzznet_members(path, keys, 1u, &count, why, sizeof(why));
		check(!fine && strstr(why, "more than") != NULL,
		    "  more of them than room is said, not a list cut short");
		fine = ncfg_fuzznet_members(path, keys, 4u, &count, why, sizeof(why));
		check(!fine && strstr(why, "not a key") != NULL,
		    "  and a peer that is not a key is refused");
		(void)waitpid(child, &status, 0);
	}
	/* What the estate calls a host, read here and asked of nobody. */
	{
		static const char        key[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
		static const char *const replies[] = { "ok host nas-01.home\n", "ok absent\n",
			"denied a follower serves its own user alone\n", "ok host two words\n",
			"ok host \xc3\x85sas%20telefon%20\xf0\x9f\x93\xb1\n",
			"ok host %e2%80%aemallory\n", "ok host bell%07\n", "ok host %c0%af\n",
			"ok host %f0%9f%91%a9%e2%80%8d%f0%9f%92%bb\n" };
		char                     name[64] = "";

		listener = socket(AF_UNIX, SOCK_STREAM, 0);
		(void)unlink(path);
		if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
		    listen(listener, 4) != 0) {
			perror("listen");
			return 1;
		}
		child = fork();
		if (child == 0) {
			size_t turn;

			alarm(10);
			for (turn = 0; turn < sizeof(replies) / sizeof(replies[0]); turn++) {
				char line[128];
				int  fd = accept(listener, NULL, NULL);

				if (fd < 0) {
					_exit(1);
				}
				read_line_of(fd, line, sizeof(line));
				(void)send(fd, strncmp(line, "get setting host=aaaa", 21) == 0 ? replies[turn]
				    : "error not what was expected\n", strlen(replies[turn]), MSG_NOSIGNAL);
				close(fd);
			}
			_exit(0);
		}
		close(listener);
		check(ncfg_fuzznet_host_name(path, key, name, sizeof(name)) &&
		        strcmp(name, "nas-01.home") == 0,
		    "a host's name is the one the estate says");
		check(!ncfg_fuzznet_host_name(path, key, name, sizeof(name)), "  one with none has none");
		check(!ncfg_fuzznet_host_name(path, key, name, sizeof(name)),
		    "  nor where settings may not be read");
		check(!ncfg_fuzznet_host_name(path, key, name, sizeof(name)),
		    "  and what is no name is not one");
		/* 10.1138, fuzznet's sec 2087: UTF-8 that draws, escaped as a word. */
		check(ncfg_fuzznet_host_name(path, key, name, sizeof(name)) &&
		        strcmp(name, "\xc3\x85sas telefon \xf0\x9f\x93\xb1") == 0,
		    "  a name past ASCII, an emoji in it, is the name");
		check(!ncfg_fuzznet_host_name(path, key, name, sizeof(name)),
		    "  one that turns the writing's direction is none");
		check(!ncfg_fuzznet_host_name(path, key, name, sizeof(name)),
		    "  nor one with a control in it");
		check(!ncfg_fuzznet_host_name(path, key, name, sizeof(name)),
		    "  nor an overlong form");
		check(ncfg_fuzznet_host_name(path, key, name, sizeof(name)) &&
		        strcmp(name, "\xf0\x9f\x91\xa9\xe2\x80\x8d\xf0\x9f\x92\xbb") == 0,
		    "  and an emoji's joiner is part of the name");
		(void)waitpid(child, &status, 0);
	}
	/* A daemon busy with a peer says to ask again, usually one just started (0314):
	 * asked again, past the wait, and the caller sees only the answer. */
	{
		char said[128];
		int  fine;

		listener = socket(AF_UNIX, SOCK_STREAM, 0);
		(void)unlink(path);
		check(listener >= 0 && bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0 &&
		        listen(listener, 4) == 0,
		    "a socket for the busy daemon");
		child = fork();
		if (child == 0) {
			static const char *const replies[] = {
				"error the node is waiting on a peer; ask again\n",
				"error the node is waiting on a peer; ask again\n",
				"ok done\n",
			};
			int turn;

			alarm(10);
			for (turn = 0; turn < 3; turn++) {
				int  fd = accept(listener, NULL, NULL);
				char line[64];

				read_line_of(fd, line, sizeof(line));
				if (write(fd, replies[turn], strlen(replies[turn])) < 0) {
					_exit(1);
				}
				close(fd);
			}
			_exit(0);
		}
		close(listener);
		fine = ncfg_fuzznet_ask(path, "rrpc status 0", said, sizeof(said), 1000, &silent, why,
		    sizeof(why));
		check(fine && strncmp(said, "ok done", 7) == 0,
		    "a daemon waiting on a peer is asked again until it answers");
		(void)waitpid(child, &status, 0);
	}
	(void)unlink(path);
	(void)rmdir(dir);
	if (failures) {
		printf("\nfuzznet_line_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("\nfuzznet_line_test: all checks passed\n");
	return 0;
}
