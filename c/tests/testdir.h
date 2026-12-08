/*
 * testdir.h -- a directory of a test's own, and nothing outside it.
 *
 * WHY THIS EXISTS AT ALL
 *   The daemon these tests are a port of runs on the machine they are built
 *   on, with that machine's real configuration in `/etc/netcfgd` and its real
 *   credentials in `/etc/netcfgd/secrets`. **A test that took a default path
 *   would be editing the developer's network.** So every test that touches a
 *   filesystem takes one of these and passes its path in explicitly; nothing
 *   here ever falls back to a default, and `ncfg_state_resolve_dir`'s default
 *   is asserted by reading the constant rather than by letting anything write
 *   there.
 *
 *   The Rust has `netcfgd_testdir::TestDir` for the same reason, and its
 *   comment carries the rule this copies: **the process id alone is not
 *   enough, tests in one binary share it.** `mkdtemp` answers that by asking
 *   the kernel for a name nobody else holds.
 *
 * WHAT IT REMOVES
 *   Everything under the directory it made, and it is allowed to do that by a
 *   pattern because the *directory* is one this process created: `mkdtemp`
 *   under `TMPDIR`, the path recorded, and the removal refuses to start unless
 *   the path it was handed is the one that was made. That is the test
 *   `~/.claude/guidelines` sets for a wildcard removal -- vouch for the
 *   directory when you cannot vouch for the names -- and the names here are
 *   genuinely not knowable: a projection is named after an interface and a
 *   staging file after a pid.
 */
#ifndef NCFG_TESTDIR_H
#define NCFG_TESTDIR_H

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* The one directory this binary made, so that the removal can refuse anything
 * else. Filled by `testdir_make` and never written again. */
static char testdir_path[256];

/*
 * Make it, or leave with a sentence.
 *
 * Failing to make one is not a test failure to be counted and carried past: a
 * suite that carried on would run every following case against whatever the
 * empty path happens to mean, which is the working directory.
 */
static inline void testdir_remove(const char *path);
static inline void testdir_at_exit(void);
/* The process that made it: a forked child that exits is not its owner. */
static pid_t testdir_owner;

/*
 * **A second call makes a subdirectory of the first** (10.945). This was one
 * global overwritten by each call, so `liveness_test` and `confirm_test`, which
 * make a second directory for one case, then had their final `testdir_remove`
 * refused as "not the directory this test made" -- and both directories stayed.
 * About 970 had accumulated in `/tmp` when cppcheck's pass happened to count
 * them. Under the first, one removal takes both.
 */
static inline const char *testdir_make(const char *what)
{
	const char *base = getenv("TMPDIR");

	if (testdir_path[0]) {
		static char inner[8][320];
		static int  made;
		char       *slot = inner[made % 8];

		made++;
		(void)snprintf(slot, sizeof(inner[0]), "%s/%s-%d", testdir_path, what, made);
		if (mkdir(slot, 0700) != 0) {
			printf("could not make a directory to work in under %s\n", testdir_path);
			exit(1);
		}
		return slot;
	}
	if (!base || base[0] != '/') {
		base = "/tmp";
	}
	(void)snprintf(testdir_path, sizeof(testdir_path), "%s/netcfgd-c-%s-XXXXXX", base, what);
	if (!mkdtemp(testdir_path)) {
		printf("could not make a directory to work in under %s\n", base);
		exit(1);
	}
	/* Removed at exit whether or not the test remembered to, which
	 * `seen_test` did not. A test that crashes runs no handler and leaves
	 * its directory; that one is a failure already. */
	testdir_owner = getpid();
	(void)atexit(testdir_at_exit);
	return testdir_path;
}

/* `<testdir>/<leaf>` in the caller's buffer, which it may then join to again. */
static inline const char *testdir_in(const char *base, const char *leaf, char *out, size_t out_size)
{
	(void)snprintf(out, out_size, "%s/%s", base, leaf);
	return out;
}

static inline int testdir_exists(const char *path)
{
	struct stat about;

	return stat(path, &about) == 0;
}

/* The permission bits, or -1 where it is not there. */
static inline int testdir_mode(const char *path)
{
	struct stat about;

	if (stat(path, &about) != 0) {
		return -1;
	}
	return (int)(about.st_mode & (mode_t)0777);
}

/* The whole file, NUL-terminated, or NULL. The caller frees it. */
static inline char *testdir_read(const char *path, size_t *length_out)
{
	FILE *file = fopen(path, "rb");
	char *body;
	long length;
	size_t got;

	if (length_out) {
		*length_out = 0;
	}
	if (!file) {
		return NULL;
	}
	if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0) {
		(void)fclose(file);
		return NULL;
	}
	rewind(file);
	body = malloc((size_t)length + 1u);
	if (!body) {
		(void)fclose(file);
		return NULL;
	}
	got = fread(body, 1u, (size_t)length, file);
	body[got] = '\0';
	if (length_out) {
		*length_out = got;
	}
	(void)fclose(file);
	return body;
}

/*
 * Make a directory and every parent of it, for a fixture tree.
 *
 * Here rather than in the file that wanted it first: three test files build a
 * `proc` or a `run` tree now, and a `mkdir -p` written per file is three places
 * to get the "already exists" case wrong. Errors are ignored exactly as a
 * fixture wants them to be -- the check that follows fails on the file not
 * being there, which is a better sentence than one about `mkdir`.
 */
static inline void testdir_mkdirp(const char *path)
{
	char   copy[1024];
	size_t i;

	(void)snprintf(copy, sizeof(copy), "%s", path);
	for (i = 1u; copy[i] != '\0'; i++) {
		if (copy[i] == '/') {
			copy[i] = '\0';
			(void)mkdir(copy, 0700);
			copy[i] = '/';
		}
	}
	(void)mkdir(copy, 0700);
}

/* Write one, for a fixture. Returns 1. */
static inline int testdir_write(const char *path, const char *bytes, size_t length)
{
	FILE *file = fopen(path, "wb");
	size_t put;

	if (!file) {
		return 0;
	}
	put = length ? fwrite(bytes, 1u, length, file) : 0u;
	return fclose(file) == 0 && put == length;
}

/*
 * One level, recursively, with a depth bound.
 *
 * **This was three levels of hand-unrolled loops and a fixture four deep
 * defeated it.** `cli_reset_test` builds `etc/profile/office/10-office.conf`;
 * the innermost loop unlinked files three levels down, so the file at the
 * fourth survived, so `office` could not be removed, so nothing above it
 * could either. Every run left its whole tree behind -- one hundred and
 * seventy of them accumulated in `/tmp` over a single day's work before
 * anybody counted.
 *
 * The depth bound is what makes recursion here defensible rather than a
 * second way to lose a filesystem: a directory tree arriving from a symlink
 * loop or a fixture nobody meant to nest has an end. `NCFG_TESTDIR_MAX_DEPTH`
 * is far deeper than any fixture and far shallower than anything that could
 * run away, and reaching it says so rather than passing over it, because a
 * remover that quietly gave up is exactly what produced the pile above.
 *
 * `lstat`, not `stat`: a symlink is unlinked as a symlink. Following one is
 * how a remover bounded to its own directory reaches outside it.
 */
#define NCFG_TESTDIR_MAX_DEPTH 16

static inline void testdir_remove_within(const char *path, int depth)
{
	DIR *open_dir;
	const struct dirent *found;

	if (depth > NCFG_TESTDIR_MAX_DEPTH) {
		printf("refusing to go deeper than %d levels under `%s`; something is "
		    "wrong with the fixture\n", NCFG_TESTDIR_MAX_DEPTH, testdir_path);
		return;
	}
	open_dir = opendir(path);
	if (!open_dir) {
		return;
	}
	while ((found = readdir(open_dir)) != NULL) {
		char child[1024];
		struct stat about;

		if (strcmp(found->d_name, ".") == 0 || strcmp(found->d_name, "..") == 0) {
			continue;
		}
		if ((size_t)snprintf(child, sizeof(child), "%s/%s", path, found->d_name) >=
		    sizeof(child)) {
			printf("refusing to remove a path longer than %zu bytes under `%s`\n",
			    sizeof(child), testdir_path);
			continue;
		}
		if (lstat(child, &about) == 0 && S_ISDIR(about.st_mode)) {
			testdir_remove_within(child, depth + 1);
			(void)rmdir(child);
			continue;
		}
		(void)unlink(child);
	}
	(void)closedir(open_dir);
}

/*
 * Refuses anything that is not the directory this binary made, which is the
 * guard that makes the recursion defensible: an unset or mistyped path here
 * would otherwise be the classic way a clean step eats something it should
 * not.
 */
static inline void testdir_remove(const char *path)
{
	if (!path || !path[0] || !testdir_path[0] || strcmp(path, testdir_path) != 0) {
		printf("refusing to remove `%s`, which is not the directory this test made\n",
		    path ? path : "");
		return;
	}
	testdir_remove_within(path, 0);
	(void)rmdir(path);
}

/*
 * **The cleanup's failure is the test's failure.** A directory still there at
 * exit -- a removal refused, a file the remover could not take -- fails the
 * binary, because the alternative was a green suite and a filling `/tmp`,
 * which is what the global above produced for weeks (10.945).
 */
static inline void testdir_at_exit(void)
{
	/* Only where it was made: a child forked by a case and leaving through
	 * `exit` would otherwise delete the directory under its parent. */
	if (getpid() != testdir_owner || !testdir_path[0] || !testdir_exists(testdir_path)) {
		return;
	}
	testdir_remove(testdir_path);
	if (testdir_exists(testdir_path)) {
		printf("left `%s` behind: something under it could not be removed\n",
		    testdir_path);
		fflush(stdout);
		_exit(1);
	}
}

/*
 * A whole argument in the recorder's output, rather than a substring of it.
 *
 * `strstr(said, "-P")` reads a file of newline-separated argv as one string,
 * and several of those arguments are **paths**: the run directory, the hook.
 * A binary's scratch directory is `netcfgd-c-<what>-XXXXXX`, so a `mkdtemp`
 * that picks `P` for the first of its six characters puts a literal `-P` into
 * every path the client is given, and "no delegation is solicited" fails for a
 * directory name. One run in sixty-two -- which is the rate at which a failure
 * is read as somebody else's flake rather than as a defect in the check.
 *
 * The positive assertion had the same fault pointing the other way, and it is
 * the worse half: it would have passed on the directory name alone with the
 * `-P` deleted from the argv builder entirely.
 */
static inline int argv_has(const char *recorded, const char *argument)
{
	size_t length = strlen(argument);
	const char *at = recorded;

	while (at && *at) {
		const char *end = strchr(at, '\n');
		size_t      span = end ? (size_t)(end - at) : strlen(at);

		if (span == length && memcmp(at, argument, length) == 0) {
			return 1;
		}
		at = end ? end + 1 : NULL;
	}
	return 0;
}

/*
 * It lives here rather than in a test because it was written twice.
 *
 * `dhcp_test.c` had this function and this reasoning; `service_test.c` carried
 * the same `strstr(said, "-P")` with neither, and cost a session's
 * investigation to arrive back at the same answer -- three mechanisms proposed
 * and refused before anybody looked at the pattern. A third site in
 * `supplicant_launch_test.c` was using the raw `strstr` as a liveness check
 * whose comment claimed "a string that is known to be there", which a path
 * satisfies silently.
 *
 * All three include this header, so one copy reaches all three and the next
 * recorder-reading test finds it without having to be told.
 *
 * **Which needles are at risk has a bound, so the sweep is finishable.** The
 * suffix `mkdtemp` writes is alphanumeric, and the template puts one hyphen in
 * front of it -- so a path can supply `-P`, and cannot supply `--anything`:
 *
 *     -P                  1 in 62, which is the measured rate
 *     -250                1 in 62 cubed, and the haystack holds no paths
 *     --auth-user-pass    impossible, the suffix carries no hyphen
 *
 * That is why `openvpn_test`'s `strstr(arguments, "--auth-user-pass")` is
 * sound while these three were not, and why the error-message assertions
 * elsewhere are a different question: their haystack is prose this project
 * writes, not a path it was handed. **Use this for an argument read back out
 * of a recording; a long flag in a message the code emitted is not the same
 * hazard.**
 */

#endif /* NCFG_TESTDIR_H */
