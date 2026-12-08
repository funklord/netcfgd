/*
 * host_util.c -- the shared operations of the host module.
 *
 * See `host_internal.h`. The one thing here that is a decision rather than
 * plumbing is the temporary file's name in `ncfg_host_write_atomically`, and
 * `state.h` has the measurement behind it.
 */
#include "host_internal.h"

#include "ncfg/base.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

char *ncfg_host_join(const char *dir, const char *leaf, char *err, size_t err_size)
{
	size_t length;
	char *out;

	if (!dir || !leaf) {
		ncfg_error_set(err, err_size, "a path was asked for with nothing to build it from");
		return NULL;
	}
	length = strlen(dir) + 1u + strlen(leaf) + 1u;
	out = malloc(length);
	if (!out) {
		ncfg_error_set(err, err_size, "out of memory building a path");
		return NULL;
	}
	(void)snprintf(out, length, "%s/%s", dir, leaf);
	return out;
}

int ncfg_host_make_directory(const char *path, mode_t mode, char *err, size_t err_size)
{
	char *work;
	char *at;
	int ok = 1;
	int failure;

	if (!path || !path[0]) {
		ncfg_error_set(err, err_size, "a directory was asked for with no name");
		return 0;
	}
	work = strdup(path);
	if (!work) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	for (at = work + 1; *at; at++) {
		if (*at != '/') {
			continue;
		}
		*at = '\0';
		if (mkdir(work, mode) != 0 && errno != EEXIST) {
			ok = 0;
			break;
		}
		*at = '/';
	}
	if (ok && mkdir(work, mode) != 0 && errno != EEXIST) {
		ok = 0;
	}
	failure = errno;
	if (!ok) {
		ncfg_error_set(err, err_size, "could not create %s: %s", path, strerror(failure));
	}
	free(work);
	/* errno is the mkdir's on a failure, kept for a caller that classifies it. */
	errno = failure;
	return ok;
}

int ncfg_host_make_write_directory(const char *path, mode_t mode, int *denied, char *err,
    size_t err_size)
{
	int failure;

	if (ncfg_host_make_directory(path, mode, err, err_size)) {
		return 1;
	}
	failure = errno;
	if (denied && path && path[0] && (failure == EACCES || failure == EPERM || failure == EROFS)) {
		*denied = 1;
	}
	return 0;
}

static int write_all(int fd, const void *bytes, size_t length)
{
	const char *at = bytes;
	size_t written = 0;

	while (written < length) {
		ssize_t put = write(fd, at + written, length - written);

		if (put < 0) {
			if (errno == EINTR) {
				continue;
			}
			return 0;
		}
		written += (size_t)put;
	}
	return 1;
}

int ncfg_host_write_atomically(const char *path, const void *bytes, size_t length, mode_t mode,
    char *err, size_t err_size)
{
	/*
	 * **Distinguishes one call from the next within a process.** The process
	 * id alone is not enough: two threads of one process share it, and the
	 * defect this naming exists for is two writers landing on one temporary.
	 */
	static unsigned long sequence;
	const char *slash;
	char *directory;
	char *temporary;
	size_t temporary_size;
	int fd;

	if (!path || !path[0]) {
		ncfg_error_set(err, err_size, "a file was asked for with no name");
		return 0;
	}
	/* After the guard: searching a NULL path first crashed where the guard
	 * meant to answer with a sentence (cppcheck, 10.945). */
	slash = strrchr(path, '/');
	directory = slash ? strndup(path, (size_t)(slash - path)) : strdup(".");
	if (!directory || !directory[0]) {
		/* A path of `/x` has an empty parent, which is the root. */
		free(directory);
		directory = strdup("/");
	}
	if (!directory) {
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	if (!ncfg_host_make_directory(directory, (mode_t)0755, err, err_size)) {
		free(directory);
		return 0;
	}
	temporary_size = strlen(directory) + strlen(slash ? slash + 1 : path) + 64u;
	temporary = malloc(temporary_size);
	if (!temporary) {
		free(directory);
		ncfg_error_set(err, err_size, "out of memory");
		return 0;
	}
	(void)snprintf(temporary, temporary_size, "%s/.%s.%ld.%lu", directory,
	    slash ? slash + 1 : path, (long)getpid(), sequence++);
	free(directory);

	/*
	 * **`O_EXCL`, so that the mode on the open is the mode the file gets.**
	 *
	 * `open` applies its mode only when it creates the file, so writing a
	 * credential back over a temporary an earlier run left would inherit
	 * whatever that one was. That is a real hazard and it used to be answered
	 * with an `fchmod` on the descriptor -- which fixed it and broke something
	 * else: **`fchmod` ignores the umask**, so `0666` stopped meaning "and let
	 * the umask decide" and started meaning 0666. Every file netcfgd writes
	 * under `/run` came out world-writable, `owned.json` among them -- the
	 * record that decides what netcfgd will remove, which any local user could
	 * then edit. The Rust's files on this machine are 0644; these were 0666.
	 *
	 * Creating exclusively answers both at once. There is no file to inherit a
	 * mode from, so the open's mode is the whole of it and the umask reduces
	 * it as every comment about these files already says it does. A leftover
	 * is removed rather than written into: the name carries this process' id
	 * and a counter, so one that exists is this program's own from a run that
	 * died between the create and the rename.
	 */
	fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL, mode);
	if (fd < 0 && errno == EEXIST) {
		(void)unlink(temporary);
		fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL, mode);
	}
	if (fd < 0) {
		ncfg_error_set(err, err_size, "could not write %s: %s", path, strerror(errno));
		free(temporary);
		return 0;
	}
	if (!write_all(fd, bytes, length) ||
	    /* Durable before it is visible. A rename that beats the data to disk
	     * is a truncated file after a power cut, which on a router is the
	     * failure that needs a serial cable. */
	    fsync(fd) != 0 || close(fd) != 0) {
		ncfg_error_set(err, err_size, "could not write %s: %s", path, strerror(errno));
		(void)unlink(temporary);
		free(temporary);
		return 0;
	}
	if (rename(temporary, path) != 0) {
		ncfg_error_set(err, err_size, "could not write %s: %s", path, strerror(errno));
		(void)unlink(temporary);
		free(temporary);
		return 0;
	}
	free(temporary);
	return 1;
}

/* Read an open descriptor whole, up to `ceiling`, and close it. */
static char *read_whole(int fd, size_t *length_out, size_t ceiling)
{
	char *body = NULL;
	size_t length = 0;
	size_t capacity = 0;

	if (length_out) {
		*length_out = 0;
	}
	for (;;) {
		ssize_t got;

		if (length + 1u >= capacity) {
			size_t want = capacity ? capacity * 2u : 8192u;
			char *grown;

			/* One byte past the ceiling, plus the terminator: a file of
			 * exactly `ceiling` bytes is content and must read, and the
			 * byte after it is what makes "too big" observable. */
			if (want > ceiling + 2u) {
				want = ceiling + 2u;
			}
			if (length + 1u >= want) {
				free(body);
				(void)close(fd);
				errno = EFBIG;
				return NULL;
			}
			grown = realloc(body, want);
			if (!grown) {
				free(body);
				(void)close(fd);
				errno = ENOMEM;
				return NULL;
			}
			body = grown;
			capacity = want;
		}
		got = read(fd, body + length, capacity - length - 1u);
		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			free(body);
			(void)close(fd);
			return NULL;
		}
		if (got == 0) {
			break;
		}
		length += (size_t)got;
		/* The callers here read files netcfgd or a helper wrote. One that has
		 * grown without bound is a fault rather than content, and reading it
		 * whole in order to say so would be the fault happening twice. */
		if (length > ceiling) {
			free(body);
			(void)close(fd);
			errno = EFBIG;
			return NULL;
		}
	}
	(void)close(fd);
	if (!body) {
		body = malloc(1u);
		if (!body) {
			errno = ENOMEM;
			return NULL;
		}
	}
	body[length] = '\0';
	if (length_out) {
		*length_out = length;
	}
	return body;
}

char *ncfg_host_read_file(const char *path, size_t *length_out, size_t ceiling)
{
	int fd;

	if (length_out) {
		*length_out = 0;
	}
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		return NULL;
	}
	return read_whole(fd, length_out, ceiling);
}

/*
 * **A file somebody else may have put there**: not followed if it is a link,
 * not waited on if it is a FIFO, and read only if it is a regular file.
 *
 * For directories netcfgd hands to another account -- a tunnel's report
 * directory under `report_writer` (10.863), Alpine's charon running as
 * `ipsec`. Opened plainly, a FIFO there blocked the reader for good, and the
 * daemon reads reports on every observation, so the account a network-facing
 * daemon drops to could stop netcfgd; and a link there pointed root's read at
 * any file on the machine (10.875). `O_NONBLOCK` is what keeps the open of a
 * FIFO from waiting for a writer; the `fstat` then refuses it, and a device
 * with it.
 */
char *ncfg_host_read_regular(const char *path, size_t *length_out, size_t ceiling)
{
	struct stat what;
	int fd;

	if (length_out) {
		*length_out = 0;
	}
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		return NULL;
	}
	if (fstat(fd, &what) != 0 || !S_ISREG(what.st_mode)) {
		(void)close(fd);
		errno = EINVAL;
		return NULL;
	}
	return read_whole(fd, length_out, ceiling);
}

int ncfg_host_strings_add_bytes(char ***items, size_t *count, size_t *capacity,
    const char *text, size_t length)
{
	char *copy;

	if (*count == *capacity) {
		size_t want = *capacity ? *capacity * 2u : 8u;
		char **grown = realloc(*items, want * sizeof(*grown));

		if (!grown) {
			return 0;
		}
		*items = grown;
		*capacity = want;
	}
	copy = malloc(length + 1u);
	if (!copy) {
		return 0;
	}
	if (length) {
		memcpy(copy, text, length);
	}
	copy[length] = '\0';
	(*items)[*count] = copy;
	(*count)++;
	return 1;
}

int ncfg_host_strings_add(char ***items, size_t *count, size_t *capacity, const char *text)
{
	return ncfg_host_strings_add_bytes(items, count, capacity, text, strlen(text));
}

static int by_name(const void *one, const void *other)
{
	const char *const *a = one;
	const char *const *b = other;

	return strcmp(*a, *b);
}

void ncfg_host_strings_sort_unique(char **items, size_t *count)
{
	size_t kept = 0;
	size_t i;

	if (!items || *count < 1u) {
		return;
	}
	qsort(items, *count, sizeof(*items), by_name);
	for (i = 0; i < *count; i++) {
		if (kept && strcmp(items[kept - 1u], items[i]) == 0) {
			free(items[i]);
			continue;
		}
		items[kept++] = items[i];
	}
	*count = kept;
}

void ncfg_host_strings_free(char **items, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		free(items[i]);
	}
	free(items);
}

int ncfg_host_is_staging(const char *name)
{
	return name && name[0] == '.';
}
