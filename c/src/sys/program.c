/*
 * program.c -- one program, run to its end. program.h says for what.
 */
#define _GNU_SOURCE /* pipe2 */

#include "ncfg/program.h"

#include "ncfg/base.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SAID_MAX 512u

static int64_t now_ms(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void shut(int *fd)
{
	if (*fd >= 0) {
		(void)close(*fd);
		*fd = -1;
	}
}

int ncfg_program_run(const char *const *argv, const char *input, size_t max, int deadline_ms,
    char **out, char *err, size_t err_size)
{
	/* A socket pair for its input, since a program that stops reading would
	 * otherwise cost this one a SIGPIPE. */
	int           in[2] = { -1, -1 };
	int           printed[2] = { -1, -1 };
	int           complained[2] = { -1, -1 };
	const int64_t until = now_ms() + deadline_ms;
	size_t        sent = 0;
	const size_t  to_send = input ? strlen(input) : 0u;
	size_t        used = 0;
	size_t        said = 0;
	char          complaint[SAID_MAX + 1u];
	char         *text = malloc(max + 1u);
	pid_t         child = -1;
	int           status = 0;
	const char   *problem = NULL;

	if (out) {
		*out = NULL;
	}
	if (access(argv[0], X_OK) != 0) {
		ncfg_error_set(err, err_size, "%s: %s", argv[0], strerror(errno));
		free(text);
		return 0;
	}
	if (!text || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, in) != 0 ||
	    pipe2(printed, O_CLOEXEC) != 0 || pipe2(complained, O_CLOEXEC) != 0 ||
	    (child = fork()) < 0) {
		ncfg_error_set(err, err_size, "%s could not be started: %s", argv[0], strerror(errno));
		goto failed;
	}
	if (child == 0) {
		(void)setpgid(0, 0);
		(void)dup2(in[1], 0);
		(void)dup2(printed[1], 1);
		(void)dup2(complained[1], 2);
		(void)execv(argv[0], (char *const *)(uintptr_t)(const void *)argv);
		_exit(127);
	}
	(void)setpgid(child, child);
	shut(&in[1]);
	shut(&printed[1]);
	shut(&complained[1]);
	(void)fcntl(in[0], F_SETFL, O_NONBLOCK);
	if (to_send == 0u) {
		shut(&in[0]);
	}
	while (!problem && (printed[0] >= 0 || complained[0] >= 0)) {
		struct pollfd look[3] = { { .fd = in[0], .events = POLLOUT, .revents = 0 },
			{ .fd = printed[0], .events = POLLIN, .revents = 0 },
			{ .fd = complained[0], .events = POLLIN, .revents = 0 } };
		const int64_t left = until - now_ms();
		ssize_t       got;

		if (left <= 0) {
			problem = "did not finish in time";
			break;
		}
		if (poll(look, 3, (int)left) < 0 && errno != EINTR) {
			problem = "could not be waited for";
			break;
		}
		if (look[0].revents) {
			got = send(in[0], input + sent, to_send - sent, MSG_NOSIGNAL);
			if (got > 0) {
				sent += (size_t)got;
			}
			if (sent == to_send || (got < 0 && errno != EAGAIN && errno != EINTR)) {
				shut(&in[0]);
			}
		}
		if (look[1].revents) {
			got = read(printed[0], text + used, max - used + (used == max ? 1u : 0u));
			if (got > 0 && used == max) {
				problem = "printed more than is read";
			} else if (got > 0) {
				used += (size_t)got;
			} else if (got == 0 || errno != EINTR) {
				shut(&printed[0]);
			}
		}
		if (look[2].revents) {
			char more[256];

			got = read(complained[0], more, sizeof(more));
			if (got > 0) {
				const size_t room = SAID_MAX - said;
				const size_t take = (size_t)got < room ? (size_t)got : room;

				memcpy(complaint + said, more, take);
				said += take;
			} else if (got == 0 || errno != EINTR) {
				shut(&complained[0]);
			}
		}
	}
	/* It may have closed what it prints to and gone on. */
	while (!problem && waitpid(child, &status, WNOHANG) == 0) {
		if (now_ms() >= until) {
			problem = "did not finish in time";
			break;
		}
		(void)poll(NULL, 0, 5);
	}
	if (problem) {
		(void)kill(-child, SIGKILL);
		while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
		}
	}
	complaint[said] = '\0';
	complaint[strcspn(complaint, "\r\n")] = '\0';
	if (problem || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		ncfg_error_set(err, err_size, "%s %s%s%s", argv[0],
		    problem ? problem : WIFEXITED(status) ? "failed" : "was killed",
		    complaint[0] ? ": " : "", complaint);
		goto failed;
	}
	text[used] = '\0';
	shut(&in[0]);
	if (out) {
		*out = text;
	} else {
		free(text);
	}
	return 1;

failed:
	shut(&in[0]);
	shut(&in[1]);
	shut(&printed[0]);
	shut(&printed[1]);
	shut(&complained[0]);
	shut(&complained[1]);
	free(text);
	return 0;
}
