/*
 * visitor_told.c -- what came of letting a visitor in, handed from the process
 * that did it to the daemon that was asked. `ncfg/visit.h` says why there are two.
 *
 * A line to each member, its name first. It holds a password until it is taken,
 * so it is root's alone, in memory (`/run`), and gone when it has been read.
 */
#include "ncfg/visit.h"

#include "ncfg/log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAKING ".making"

typedef struct {
	const char *key;
	char       *at;
	size_t      room;
} member_t;

#define MEMBERS 5u

static void members_of(ncfg_visitor_told_t *told, member_t out[MEMBERS])
{
	const member_t all[MEMBERS] = { { "name", told->name, sizeof(told->name) },
		{ "password", told->password, sizeof(told->password) },
		{ "code", told->code, sizeof(told->code) }, { "note", told->note, sizeof(told->note) },
		{ "why", told->why, sizeof(told->why) } };

	memcpy(out, all, sizeof(all));
}

int ncfg_visitor_told_path(const char *run_dir, unsigned long user, int making, char *out,
    size_t out_size)
{
	int length = snprintf(out, out_size, "%s/visitor-let.%lu%s", run_dir, user, making ? MAKING : "");

	return length > 0 && (size_t)length < out_size;
}

int ncfg_visitor_told_write(const char *path, const ncfg_visitor_told_t *told)
{
	ncfg_visitor_told_t copy = *told;
	member_t            member[MEMBERS];
	char                making[4200];
	char               *turn;
	FILE               *out;
	size_t              at;
	int                 fd;
	int                 ok;

	if (snprintf(making, sizeof(making), "%s" MAKING, path) >= (int)sizeof(making)) {
		return 0;
	}
	/* The daemon made it, which is how it knows this is under way. */
	fd = open(making, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
	out = fd >= 0 ? fdopen(fd, "w") : NULL;
	if (!out) {
		ncfg_log_emitf("visit", NCFG_LOG_ERROR, "what came of letting a visitor in could not be "
		    "handed over: %s: %s", making, strerror(errno));
		if (fd >= 0) {
			(void)close(fd);
		}
		return 0;
	}
	members_of(&copy, member);
	for (at = 0; at < MEMBERS; at++) {
		/* A sentence of fuzznet's may have a line of its own in it. */
		for (turn = member[at].at; *turn; turn++) {
			if (*turn == '\n' || *turn == '\r') {
				*turn = ' ';
			}
		}
		if (member[at].at[0]) {
			(void)fprintf(out, "%s %s\n", member[at].key, member[at].at);
		}
	}
	explicit_bzero(&copy, sizeof(copy));
	ok = !ferror(out);
	ok = fclose(out) == 0 && ok;
	if (!ok || rename(making, path) != 0) {
		ncfg_log_emitf("visit", NCFG_LOG_ERROR, "what came of letting a visitor in could not be "
		    "written to %s: %s", path, strerror(errno));
		(void)unlink(making);
		return 0;
	}
	return 1;
}

int ncfg_visitor_told_take(const char *path, ncfg_visitor_told_t *told)
{
	member_t member[MEMBERS];
	char     line[1100];
	FILE    *in;
	int      fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	size_t   at;

	memset(told, 0, sizeof(*told));
	in = fd >= 0 ? fdopen(fd, "r") : NULL;
	if (!in) {
		if (fd >= 0) {
			(void)close(fd);
		}
		return 0;
	}
	(void)unlink(path);
	members_of(told, member);
	while (fgets(line, (int)sizeof(line), in)) {
		line[strcspn(line, "\n")] = '\0';
		for (at = 0; at < MEMBERS; at++) {
			const size_t length = strlen(member[at].key);

			if (strncmp(line, member[at].key, length) == 0 && line[length] == ' ') {
				(void)snprintf(member[at].at, member[at].room, "%s", line + length + 1u);
			}
		}
	}
	explicit_bzero(line, sizeof(line));
	(void)fclose(in);
	return 1;
}
