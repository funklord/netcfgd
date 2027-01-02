/*
 * holder.c -- the process that keeps a workplace VPN up (`openconnect.h`): it starts
 * openconnect, hands it the password, and when it leaves reads why.
 *
 * WHAT IT MUST NOT DO
 *   Offer a password again that was turned down. A workplace locks the account after a
 *   few, for the person's mail as well as the VPN. So it tries again only after an ending
 *   that is known to have been something else; whatever it does not recognise waits for
 *   somebody, who starts it again by turning the VPN off and on, or by a new password.
 */
#include "ncfg/openconnect.h"

#include "../backend_internal.h"
#include "ncfg/base.h"
#include "ncfg/log.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define LOG_READ_MAX      (256u * 1024u)
#define FIRST_WAIT_MS     5000
#define LONGEST_WAIT_MS   60000
/* How long openconnect has to log off before it is killed; the stop waits longer. */
#define LOG_OFF_MS        3000

/* ---- why a try ended --------------------------------------------------------- */

/* The line of LOG with MARK in it, the last one, into OUT; 0 where there is none. */
static int line_with(const char *log, const char *mark, char *out, size_t out_size)
{
	const char *found = NULL;
	const char *walk;
	size_t      length;
	size_t      at;

	for (walk = log; (walk = strstr(walk, mark)) != NULL; walk++) {
		found = walk;
	}
	if (!found) {
		return 0;
	}
	while (found > log && found[-1] != '\n') {
		found--;
	}
	length = strcspn(found, "\r\n");
	if (length >= out_size) {
		length = out_size - 1u;
	}
	/* A server's words among them, for a state file, a document and a terminal: plain
	 * text, whatever it sent. */
	for (at = 0; at < length; at++) {
		out[at] = found[at] >= 0x20 && found[at] < 0x7f ? found[at] : '?';
	}
	out[length] = '\0';
	return 1;
}

int ncfg_openconnect_ending(const char *log, int was_up, char *said, size_t said_size)
{
	/* No way to the server, or none to its web server: nothing was asked for. */
	static const char *const unreached[] = { "getaddrinfo failed", "Failed to connect to ",
		"Failed to open HTTPS connection", "Failed to reconnect to ", "Unexpected 50",
		"SSL connection failure" };
	static const char *const turned_down[] = { "Login failed", "ogin denied", "uthentication failure",
		"uthentication failed", "nvalid username or password", "Invalid credentials", "ccount is locked" };
	/* A person's sign-in that is over, as the server words it or openconnect does. */
	static const char *const over[] = { "Cookie was rejected", "Cookie is not acceptable",
		"Session terminated by server", "VPN service unavailable" };
	char   line[256];
	char   pin[128];
	size_t at;

	if (line_with(log, "failed verification", line, sizeof(line))) {
		char reason[160] = "";

		/* Before the password, so trying again costs nothing, and a hotel's sign-in page is
		 * the ordinary cause: it mends itself once somebody has signed in there. */
		(void)line_with(log, "Reason: ", reason, sizeof(reason));
		(void)snprintf(said, said_size, "the server's certificate is not one this machine trusts%s%s",
		    reason[0] ? ", " : "", reason[0] ? reason + sizeof("Reason: ") - 1u : "");
		if (line_with(log, "--servercert ", pin, sizeof(pin))) {
			const size_t used = strlen(said);

			(void)snprintf(said + used, said_size - used, "; if it is the right server, its "
			    "`server_pin` is %s", strstr(pin, "--servercert ") + sizeof("--servercert ") - 1u);
		}
		return 1;
	}
	if (was_up) {
		(void)snprintf(said, said_size, "the connection was lost, and it is being signed in to again");
		return 1;
	}
	for (at = 0; at < sizeof(turned_down) / sizeof(turned_down[0]); at++) {
		if (line_with(log, turned_down[at], line, sizeof(line))) {
			(void)snprintf(said, said_size, "the server turned the login down: %s", line);
			return 0;
		}
	}
	for (at = 0; at < sizeof(over) / sizeof(over[0]); at++) {
		if (line_with(log, over[at], line, sizeof(line))) {
			(void)snprintf(said, said_size, "the sign-in is over: %s", line);
			return 0;
		}
	}
	if (strstr(log, "User input required in non-interactive mode")) {
		(void)snprintf(said, said_size, "the server asked again or for something more, which is most "
		    "often a wrong password, or a group that is not in the configuration. Where it was "
		    "a one-time code, leave `password` out and sign in with `ncfg tunnel login`");
		return 0;
	}
	for (at = 0; at < sizeof(unreached) / sizeof(unreached[0]); at++) {
		if (line_with(log, unreached[at], line, sizeof(line))) {
			(void)snprintf(said, said_size, "the server could not be reached: %s", line);
			return 1;
		}
	}
	if (line_with(log, "Failed to ", line, sizeof(line))) {
		(void)snprintf(said, said_size, "openconnect could not sign in: %s", line);
	} else {
		(void)snprintf(said, said_size, "openconnect left without saying why");
	}
	return 0;
}

/* ---- the process ------------------------------------------------------------- */

static int woken[2] = { -1, -1 };

static void told(int signal_number)
{
	const int kept = errno;

	(void)!write(woken[1], signal_number == SIGCHLD ? "c" : "x", 1);
	errno = kept;
}

/* Waits until somebody asks it to stop (1), or for a child that went or MILLISECONDS to
 * pass (0); -1 is no limit. */
static int asked_to_stop(int milliseconds)
{
	struct pollfd wait = { .fd = woken[0], .events = POLLIN, .revents = 0 };
	char          why[16];
	ssize_t       got;

	if (poll(&wait, 1, milliseconds) <= 0) {
		return 0;
	}
	got = read(woken[0], why, sizeof(why));
	return got > 0 && memchr(why, 'x', (size_t)got) != NULL;
}

/* The same, whatever children went: the whole of MILLISECONDS, or for ever at -1. A try that
 * ended before it was looked at leaves its signal behind, which is no reason to hurry. */
static int stopped_within(int milliseconds)
{
	struct timespec from;
	struct timespec now;
	long            left = milliseconds;

	(void)clock_gettime(CLOCK_MONOTONIC, &from);
	while (milliseconds < 0 || left > 0) {
		if (asked_to_stop((int)left)) {
			return 1;
		}
		(void)clock_gettime(CLOCK_MONOTONIC, &now);
		if (milliseconds >= 0) {
			left = milliseconds - (long)(now.tv_sec - from.tv_sec) * 1000 -
			    (now.tv_nsec - from.tv_nsec) / 1000000;
		}
	}
	return 0;
}

typedef struct {
	char config[NCFG_OPENCONNECT_PATH_MAX];
	char auth[NCFG_OPENCONNECT_PATH_MAX];
	char state[NCFG_OPENCONNECT_PATH_MAX];
	char log[NCFG_OPENCONNECT_PATH_MAX];
} files_t;

/* CONFIG with its ".conf" made SUFFIX. */
static int beside(const char *config, const char *suffix, char *out)
{
	const size_t length = strlen(config);
	int          written;

	if (length < 5u || strcmp(config + length - 5u, ".conf") != 0) {
		return 0;
	}
	written = snprintf(out, NCFG_OPENCONNECT_PATH_MAX, "%.*s%s", (int)(length - 5u), config, suffix);
	return written > 0 && written < NCFG_OPENCONNECT_PATH_MAX;
}

static void say(const files_t *files, const char *word, const char *sentence)
{
	char text[NCFG_OPENCONNECT_SAID_MAX + 64];
	char why[NCFG_ERROR_MAX];

	(void)snprintf(text, sizeof(text), "%s%s%s\n", word, sentence ? ": " : "", sentence ? sentence : "");
	if (!ncfg_backend_write_file(files->state, text, strlen(text), 0644, why, sizeof(why))) {
		ncfg_log_emitf("openconnect", NCFG_LOG_WARNING, "the VPN's state could not be written, so "
		    "`%s` is not seen: %s", word, why);
	}
}

/* openconnect, its password in a pipe; -1 where it could not be started. */
static pid_t launch(const files_t *files, const char *program)
{
	char    option[NCFG_OPENCONNECT_PATH_MAX + sizeof("--config=")];
	char   *argv[3];
	char   *password;
	size_t  length = 0;
	int     in[2];
	pid_t   child;

	if (pipe(in) != 0) {
		return -1;
	}
	(void)snprintf(option, sizeof(option), "--config=%s", files->config);
	child = fork();
	if (child == 0) {
		const int out = open(files->log, O_WRONLY | O_CREAT | O_TRUNC, 0644);

		/* Gone with its holder, however that ends: one left alone would be a tunnel
		 * nobody stops. */
		(void)prctl(PR_SET_PDEATHSIG, SIGTERM);
		(void)signal(SIGHUP, SIG_DFL);
		(void)signal(SIGPIPE, SIG_DFL);
		(void)signal(SIGCHLD, SIG_DFL);
		(void)signal(SIGTERM, SIG_DFL);
		(void)signal(SIGINT, SIG_DFL);
		if (out < 0 || dup2(in[0], STDIN_FILENO) < 0 || dup2(out, STDOUT_FILENO) < 0 ||
		    dup2(out, STDERR_FILENO) < 0) {
			_exit(127);
		}
		(void)close(in[0]);
		(void)close(in[1]);
		(void)close(out);
		(void)close(woken[0]);
		(void)close(woken[1]);
		/* Its messages are read, so they are to be in one language. */
		(void)setenv("LC_ALL", "C", 1);
		argv[0] = (char *)(uintptr_t)program;
		argv[1] = option;
		argv[2] = NULL;
		execv(program, argv);
		(void)fprintf(stderr, "Failed to run %s: %s\n", program, strerror(errno));
		_exit(127);
	}
	(void)close(in[0]);
	password = child > 0 ? ncfg_backend_read_file(files->auth, &length, 4096u) : NULL;
	if (password) {
		/* Under a pipe's room, so neither write waits for the reader. */
		(void)!write(in[1], password, length);
		(void)!write(in[1], "\n", 1);
		explicit_bzero(password, length);
		free(password);
	}
	(void)close(in[1]);
	return child;
}

/* CHILD told to log off, and killed where it does not. */
static void end(pid_t child)
{
	int waited;

	(void)kill(child, SIGTERM);
	for (waited = 0; waited < LOG_OFF_MS; waited += 50) {
		if (waitpid(child, NULL, WNOHANG) == child) {
			return;
		}
		(void)poll(NULL, 0, 50);
	}
	ncfg_log_emitf("openconnect", NCFG_LOG_WARNING, "openconnect had not logged off after %d ms, and is "
	    "killed", LOG_OFF_MS);
	(void)kill(child, SIGKILL);
	(void)waitpid(child, NULL, 0);
}

/* Whether openconnect goes on from a person's sign-in (10.1217), by its configuration. */
static int by_cookie(const files_t *files)
{
	size_t length = 0;
	char  *text = ncfg_backend_read_file(files->config, &length, 16u * 1024u);
	int    is = text && strstr(text, "\ncookie-on-stdin\n") != NULL;

	free(text);
	return is;
}

static int hold(const files_t *files, const char *program)
{
	const int person = by_cookie(files);
	int       wait_ms = FIRST_WAIT_MS;

	for (;;) {
		char   said[NCFG_OPENCONNECT_SAID_MAX] = "";
		char   state[16] = "";
		char  *log;
		char  *now;
		size_t length = 0;
		const char *name;
		pid_t  child;
		int    was_up;
		int    again;

		if (person && access(files->auth, R_OK) != 0) {
			/* Nothing to go on from, until the one that holds this is another. */
			if (stopped_within(-1)) {
				return 0;
			}
			continue;
		}
		say(files, "joining", NULL);
		child = launch(files, program);
		while (child > 0 && waitpid(child, NULL, WNOHANG) == 0) {
			if (asked_to_stop(-1)) {
				end(child);
				return 0;
			}
		}
		/* The script wrote `up` over `joining`, where it came to that. */
		now = ncfg_backend_read_file(files->state, &length, 1024u);
		if (now) {
			(void)snprintf(state, sizeof(state), "%s", now);
			free(now);
		}
		was_up = strncmp(state, "up", 2) == 0;
		log = ncfg_backend_read_file(files->log, &length, LOG_READ_MAX);
		again = ncfg_openconnect_ending(log ? log : "", was_up, said, sizeof(said));
		free(log);
		if (was_up) {
			wait_ms = FIRST_WAIT_MS;
		}
		name = strrchr(files->config, '/') ? strrchr(files->config, '/') + 1 : files->config;
		ncfg_log_emitf("openconnect", again ? NCFG_LOG_INFO : NCFG_LOG_WARNING, "the VPN on %.*s is not "
		    "connected: %s; %s", (int)strcspn(name, "."), name, said, again ? "trying again" : "not trying again by itself, since a "
		    "password turned down a few times locks an account");
		say(files, again ? "waiting" : person ? "ended sign-in" : "ended refused", said);
		if (person && !again) {
			(void)unlink(files->auth);
		}
		if (stopped_within(again ? wait_ms : -1)) {
			return 0;
		}
		wait_ms = wait_ms * 2 > LONGEST_WAIT_MS ? LONGEST_WAIT_MS : wait_ms * 2;
	}
}

int ncfg_openconnect_main(int argc, char **argv)
{
	files_t          files;
	struct sigaction stops;
	char             text[32];
	char             err[NCFG_ERROR_MAX] = "";
	pid_t            child;

	if (argc != 4 || !beside(argv[1], ".conf", files.config) || !beside(argv[1], ".auth", files.auth) ||
	    !beside(argv[1], ".state", files.state) || !beside(argv[1], ".log", files.log)) {
		(void)fprintf(stderr, "%s: CONFIG PID PROGRAM, as netcfgd starts it\n", argc > 0 ? argv[0] : "netcfgd");
		return 2;
	}
	ncfg_log_accept_from_env();
	child = fork();
	if (child != 0) {
		return child < 0;
	}
	(void)setsid();
	if (pipe(woken) != 0 || fcntl(woken[1], F_SETFL, O_NONBLOCK) != 0) {
		_exit(1);
	}
	memset(&stops, 0, sizeof(stops));
	stops.sa_handler = told;
	(void)sigaction(SIGTERM, &stops, NULL);
	(void)sigaction(SIGINT, &stops, NULL);
	(void)sigaction(SIGCHLD, &stops, NULL);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	/* Before the pid, which is what its start waits for. */
	if (by_cookie(&files) && access(files.auth, R_OK) != 0) {
		say(&files, "ended sign-in", "nobody has signed in yet");
	}
	(void)snprintf(text, sizeof(text), "%ld\n", (long)getpid());
	if (!ncfg_backend_write_file(argv[2], text, strlen(text), 0644, err, sizeof(err))) {
		ncfg_log_emitf("openconnect", NCFG_LOG_ERROR, "not started: %s", err);
		_exit(1);
	}
	_exit(hold(&files, argv[3]));
}
