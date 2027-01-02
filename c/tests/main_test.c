/*
 * main_test.c -- the multi-call entry point, without starting anything.
 *
 * WHAT CAN BE CHECKED HERE AND WHAT MAY NOT BE RUN
 *   This is a network configuration daemon and the machine these tests build
 *   on is somebody's workstation. So nothing here execs the program, opens a
 *   netlink socket, takes the apply lock or touches the daemon's socket.
 *   Everything below calls the entry points as functions -- which is what the
 *   multi-call shape buys and why `main.c` is four lines: the dispatch, the
 *   option parsing, the usage text, the version surface and every exit status
 *   are ordinary calls, and only `main` itself is out of reach.
 *
 *   `ncfg_main_probe` is called for one case only: the one where no URL was
 *   given, which returns before `ncfg_portal_helper` is reached. Calling it
 *   with a URL would shed every privilege in this process and never give them
 *   back, and would then resolve a name on whatever network this machine is
 *   on. `portal_test.c` drives the helper properly, in children of its own.
 *
 * WHY THE ONE THING THIS FILE MAY NOT DO IS CHECKED RATHER THAN AGREED
 *   `netcfgd` used to refuse to start, which is what made calling its entry
 *   point from here harmless. It starts now: it binds a control socket, takes
 *   the apply lock and begins reconciling. So the rule is that this file calls
 *   `ncfg_main_netcfgd_parse` and never `ncfg_main_netcfgd`, and the rule
 *   enforces itself -- this file reads its own source and refuses to contain
 *   the call, and reads `main_internal.h` to check that the assembly has no
 *   other name to reach it by. A comment asking the next person to remember is
 *   not a guard; it is a note next to the thing that went wrong.
 */
#include "../src/main/main_internal.h"

#include "ncfg/apply.h"
#include "ncfg/base.h"
#include "ncfg/dns.h"
#include "ncfg/cli.h"
#include "ncfg/document.h"
#include "ncfg/config.h"
#include "ncfg/log.h"
#include "ncfg/portal.h"
#include "ncfg/state.h"

#include "testdir.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static void detail(const char *label, const char *text)
{
	printf("       %s: %s\n", label, text ? text : "(none)");
}

/* ------------------------------------------------------------------------ *
 * Capturing what a program printed
 * ------------------------------------------------------------------------ *
 *
 * Both streams, because these entry points use both and the difference is a
 * decision rather than an accident: what a program produces goes to stdout
 * through `ncfg_out_*` and leaves at 141 when the reader has gone (0261),
 * while a refusal goes to stderr without going through it. Rendering into a
 * buffer instead would be testing a second printer the program does not use.
 */

static int   saved[2] = { -1, -1 };
static char  capture_file[320];
static char *captured;

static void capture_begin(int which)
{
	int fd;

	(void)fflush(stdout);
	(void)fflush(stderr);
	saved[which == STDERR_FILENO ? 1 : 0] = dup(which);
	fd = open(capture_file, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || saved[which == STDERR_FILENO ? 1 : 0] < 0) {
		printf("could not redirect %d to %s\n", which, capture_file);
		exit(1);
	}
	(void)dup2(fd, which);
	(void)close(fd);
}

/* What was written, owned by this file and replaced by the next capture. */
static const char *capture_end(int which)
{
	int    slot = which == STDERR_FILENO ? 1 : 0;
	FILE  *file;
	long   size;
	size_t got;

	(void)fflush(stdout);
	(void)fflush(stderr);
	(void)dup2(saved[slot], which);
	(void)close(saved[slot]);
	saved[slot] = -1;

	free(captured);
	captured = NULL;
	file = fopen(capture_file, "rb");
	if (!file) {
		return "";
	}
	(void)fseek(file, 0, SEEK_END);
	size = ftell(file);
	(void)fseek(file, 0, SEEK_SET);
	if (size < 0) {
		(void)fclose(file);
		return "";
	}
	captured = malloc((size_t)size + 1u);
	if (!captured) {
		(void)fclose(file);
		return "";
	}
	got = fread(captured, 1, (size_t)size, file);
	captured[got] = '\0';
	(void)fclose(file);
	return captured;
}

/* Whether `text` holds `wanted` as a whole line. */
static int has_line(const char *text, const char *wanted)
{
	const char *at = text;
	size_t      length = strlen(wanted);

	while (at) {
		if (strncmp(at, wanted, length) == 0 && (at[length] == '\n' || at[length] == '\0')) {
			return 1;
		}
		at = strchr(at, '\n');
		if (at) {
			at++;
		}
	}
	return 0;
}

static void line(const char *text, const char *wanted, const char *what)
{
	int found = has_line(text, wanted);

	if (!found) {
		detail("wanted this line", wanted);
	}
	check(found, what);
}

/* A source file of this tree's, read from wherever the test was started --
 * `cli_test.c`'s arrangement, which is how these binaries are run both from
 * `c/` and from `c/tests/`. NULL where none of the three roots held it. */
static char *read_source(const char *relative)
{
	static const char *const roots[] = { "..", ".", "../.." };
	size_t root;

	for (root = 0; root < sizeof(roots) / sizeof(roots[0]); root++) {
		char  path[320];
		FILE *file;
		long  size;

		(void)snprintf(path, sizeof(path), "%s/%s", roots[root], relative);
		file = fopen(path, "rb");
		if (!file) {
			continue;
		}
		(void)fseek(file, 0, SEEK_END);
		size = ftell(file);
		(void)fseek(file, 0, SEEK_SET);
		if (size >= 0) {
			char *source = malloc((size_t)size + 1u);

			if (source) {
				source[fread(source, 1, (size_t)size, file)] = '\0';
				(void)fclose(file);
				return source;
			}
		}
		(void)fclose(file);
	}
	return NULL;
}

/* ------------------------------------------------------------------------ *
 * The dispatch
 * ------------------------------------------------------------------------ */

/*
 * One image, three programs, and no fourth.
 *
 * The three shapes `argv[0]` actually arrives in are all here, because they
 * are the three ways the binary is reached: a symlink through `PATH`, an
 * absolute path from an init system, and a relative one out of a build tree.
 */
static void the_name_chooses_the_program(void)
{
	check(ncfg_main_program_for("ncfg") == NCFG_MAIN_PROGRAM_CLIENT,
	    "`ncfg` through PATH is the client");
	check(ncfg_main_program_for("/usr/bin/ncfg") == NCFG_MAIN_PROGRAM_CLIENT,
	    "and so is an absolute path to it");
	check(ncfg_main_program_for("./c/ncfg") == NCFG_MAIN_PROGRAM_CLIENT,
	    "and so is one out of a build tree");
	check(ncfg_main_program_for("netcfgd") == NCFG_MAIN_PROGRAM_DAEMON,
	    "`netcfgd` is the daemon");
	check(ncfg_main_program_for("/usr/sbin/netcfgd") == NCFG_MAIN_PROGRAM_DAEMON,
	    "and so is the path an init system would use");
	check(ncfg_main_program_for(NCFG_PORTAL_HELPER_NAME) == NCFG_MAIN_PROGRAM_PROBE,
	    "the third name is the captive-portal child");

	/*
	 * Everything else refuses, and the near misses are the point: a prefix
	 * match or a `strncmp` with the wrong length would start a daemon for
	 * somebody who typed a client's name, which is the one wrong answer this
	 * dispatch can give.
	 */
	check(ncfg_main_program_for("netcfgd-mdns") == NCFG_MAIN_PROGRAM_MDNS,
	    "what carries mDNS is itself");
	check(ncfg_main_program_for("netcfgd-iptv") == NCFG_MAIN_PROGRAM_IPTV,
	    "and so is what carries television");
	check(ncfg_main_program_for("netcfgd-ipv6-relay") == NCFG_MAIN_PROGRAM_IPV6_RELAY,
	    "and what shares a /64");
	check(ncfg_main_program_for("netcfgd-clat") == NCFG_MAIN_PROGRAM_CLAT,
	    "and what translates IPv4");
	check(ncfg_main_program_for("netcfgd-openconnect") == NCFG_MAIN_PROGRAM_OPENCONNECT,
	    "and what holds a workplace's VPN");
	check(ncfg_main_program_for("ncfgd") == NCFG_MAIN_PROGRAM_NONE,
	    "a name that is neither is neither");
	check(ncfg_main_program_for("netcfg") == NCFG_MAIN_PROGRAM_NONE,
	    "a prefix of the daemon's name is not the daemon");
	check(ncfg_main_program_for("ncfg2") == NCFG_MAIN_PROGRAM_NONE,
	    "and a name the client's is a prefix of is not the client");
	check(ncfg_main_program_for("netcfgd-probe-x") == NCFG_MAIN_PROGRAM_NONE,
	    "nor is one the helper's name is a prefix of");
	check(ncfg_main_program_for("") == NCFG_MAIN_PROGRAM_NONE,
	    "an empty argv[0] is not a program");
	check(ncfg_main_program_for(NULL) == NCFG_MAIN_PROGRAM_NONE,
	    "and neither is none at all -- execve takes an empty vector");

	/* A path that ends in a separator names a directory, and this answers no
	 * name rather than the component above it. Rust's `file_name` answers
	 * `bin` here, which is a directory being read as a program. */
	check(ncfg_main_program_for("/usr/bin/") == NCFG_MAIN_PROGRAM_NONE,
	    "a trailing slash resolves to no name, not to the directory above");
	check(strcmp(ncfg_main_basename("/usr/bin/ncfg"), "ncfg") == 0,
	    "the name is the text after the last separator");
	check(strcmp(ncfg_main_basename("ncfg"), "ncfg") == 0,
	    "and a bare name is already that text");
	check(strcmp(ncfg_main_basename(NULL), "") == 0, "NULL is the empty name");
}

/*
 * Called as neither: it says what the two names are, and it does not guess.
 *
 * The exit status is its own, and it is not the daemon's `1`: a script that
 * saw "this image does not know which program it is" as "the daemon would not
 * start" would be told the machine's configuration failed by an installation
 * mistake.
 */
static void neither_name_says_what_the_names_are(void)
{
	const char *printed;
	int         code;

	capture_begin(STDERR_FILENO);
	code = ncfg_main_miscalled("netcfgd-typo");
	printed = capture_end(STDERR_FILENO);

	check(code == NCFG_MAIN_EXIT_MISCALLED, "being called by neither name exits 2");
	check(code != NCFG_MAIN_EXIT_FAILED,
	    "and that is not the status a daemon that would not start leaves");
	check(strstr(printed, "`netcfgd`") != NULL, "the refusal names the daemon");
	check(strstr(printed, "`ncfg`") != NULL, "and the client");
	check(strstr(printed, "netcfgd-typo") != NULL, "and repeats what it was called as");
	line(printed, "install it as `netcfgd` and symlink `ncfg` to it",
	    "and says what the install looks like");
}

/*
 * `argv[0]` is made legible before it is printed back.
 *
 * It is chosen by whoever ran the program, the refusal above repeats it to a
 * terminal, and the one thing known at that moment is that the name is wrong.
 * The Rust prints it raw. Here an escape sequence arrives as dots.
 */
static void the_name_it_repeats_cannot_drive_a_terminal(void)
{
	char        legible[NCFG_MAIN_NAME_MAX];
	char        long_name[NCFG_MAIN_NAME_KEEP + 40];
	const char *printed;

	ncfg_main_legible_name("a\033[2Jb", legible, sizeof(legible));
	check(strchr(legible, '\033') == NULL, "an escape byte does not survive the copy");
	check(strcmp(legible, "a.[2Jb") == 0, "it is a dot, and the rest is left alone");

	ncfg_main_legible_name("/usr/local/libexec/net cfgd", legible, sizeof(legible));
	check(strcmp(legible, "/usr/local/libexec/net cfgd") == 0,
	    "a path with a space in it is a path, and is kept whole");

	memset(long_name, 'x', sizeof(long_name));
	long_name[sizeof(long_name) - 1u] = '\0';
	ncfg_main_legible_name(long_name, legible, sizeof(legible));
	check(strlen(legible) == (size_t)NCFG_MAIN_NAME_KEEP + 3u,
	    "a name past the ceiling is cut to it");
	check(strcmp(legible + NCFG_MAIN_NAME_KEEP, "...") == 0,
	    "and says there was more, rather than reading as the whole name");

	/* And the refusal actually uses it, which is the part that would rot: a
	 * legible copy nothing printed would pass every check above. */
	capture_begin(STDERR_FILENO);
	(void)ncfg_main_miscalled("bad\033[2Jname");
	printed = capture_end(STDERR_FILENO);
	check(strchr(printed, '\033') == NULL, "and the refusal prints that copy, not argv[0]");
}

/* ------------------------------------------------------------------------ *
 * `netcfgd`
 * ------------------------------------------------------------------------ */

/* A command line, built where a test needs one. Nothing is owned: these point
 * at literals that outlive the call, which is what `argv` does. */
/*
 * What `run_netcfgd` answers for a command line that parsed and left something
 * to do. No real exit status is 120, and a test that expects it is saying "the
 * parse got this far", which is the whole of what a test may ask for here.
 */
#define WOULD_START 120

static int run_netcfgd(const char *one, const char *two)
{
	char                     *argv[3];
	int                       count = 1;
	struct ncfg_main_options  options;
	int                       done = 0;
	int                       code = NCFG_MAIN_EXIT_OK;

	memset(&options, 0, sizeof(options));
	argv[0] = (char *)(uintptr_t)(const void *)"netcfgd";
	argv[1] = NULL;
	argv[2] = NULL;
	if (one) {
		argv[count++] = (char *)(uintptr_t)(const void *)one;
	}
	if (two) {
		argv[count++] = (char *)(uintptr_t)(const void *)two;
	}
	/*
	 * **`_parse`, never `ncfg_main_netcfgd`, and that is a safety rule rather
	 * than a style one.** This runs the daemon's entry point inside the test
	 * process, which is what the multi-call shape is for and is right for
	 * everything below. It is also one wiring commit away from starting a
	 * network configuration daemon inside `make check`, on a machine with a
	 * real network -- the one this suite is developed on. That stopped being
	 * hypothetical the day the assembly was written: the entry point now binds
	 * a control socket, takes the apply lock and reconciles.
	 *
	 * So the parse is a function of its own and this calls that. A parse that
	 * says nothing follows returns the terminal exit code; a command line
	 * that would have gone on to start something returns
	 * `WOULD_START`, which is a value no real run produces.
	 */
	if (!ncfg_main_netcfgd_parse(count, argv, &options, &done, &code)) {
		return code;
	}
	return done ? NCFG_MAIN_EXIT_OK : WOULD_START;
}


/*
 * Every option the help text offers has an arm that dispatches it.
 *
 * `reload` drifted out of `ncfg` for a whole milestone: the request was in the
 * protocol, in the schema and in the authorisation table, and no shipped
 * client could send it, because nothing compared the two lists. A daemon's
 * help is worse -- it is read by exactly the person who has no other way to
 * find out what the flags are.
 */
static void every_option_in_the_help_text_is_parsed(void)
{
	char       *source = read_source("src/main/daemon_main.c");
	const char *at = ncfg_main_netcfgd_usage();
	unsigned    checked = 0;

	if (!source) {
		check(0, "the parser's source can be read");
		return;
	}

	while (at && *at) {
		const char *end = strchr(at, '\n');
		const char *word = at;
		char        name[64];
		size_t      taken = 0;

		while (*word == ' ') {
			word++;
		}
		if (word[0] != '-' || word[1] != '-') {
			at = end ? end + 1 : NULL;
			continue;
		}
		while (taken + 1u < sizeof(name) && word[taken] &&
		    (word[taken] == '-' || (word[taken] >= 'a' && word[taken] <= 'z'))) {
			name[taken] = word[taken];
			taken++;
		}
		name[taken] = '\0';
		if (taken > 2u) {
			char wanted[96];
			int  found;

			(void)snprintf(wanted, sizeof(wanted), "\"%s\") == 0", name);
			found = strstr(source, wanted) != NULL;
			if (!found) {
				detail("offered with nothing to parse it", name);
			}
			check(found, "an option in the help text has an arm");
			checked++;
		}
		at = end ? end + 1 : NULL;
	}
	free(source);
	/* The vacuous-pass guard: a reformatted usage that stopped matching would
	 * otherwise report a clean run having compared nothing. */
	check(checked >= 6u, "and the usage text was walked, not merely opened");
}

/*
 * The help text says where the daemon reads from, and says it once.
 *
 * The Rust writes those paths out as literal text beside the constants that
 * decide them, which is the same path in two places and the help is the copy
 * nobody recompiles. Here they are pasted in from the constants, so this check
 * is that the paste actually happened rather than that two strings agree.
 */
static void the_help_text_carries_the_real_defaults(void)
{
	const char *usage = ncfg_main_netcfgd_usage();
	const char *printed;
	int         code;

	check(strstr(usage, NCFG_CONFIG_DIR_DEFAULT) != NULL,
	    "the help names the configuration directory it would read");
	check(strstr(usage, NCFG_FACTORY_DIR_DEFAULT) != NULL, "and the factory one");
	check(strstr(usage, NCFG_RUN_DIR_DEFAULT) != NULL, "and the run directory");
	check(strstr(usage, NCFG_CONFIG_DIR_ENV) != NULL,
	    "and the environment variable that overrides the first");
	check(strstr(usage, "--version") != NULL,
	    "and mentions --version, or nobody will run it");

	/* Nothing is asserted between these two calls: a `check` writes to stdout
	 * too, and would land in the capture it is checking. */
	capture_begin(STDOUT_FILENO);
	code = run_netcfgd("--help", NULL);
	printed = capture_end(STDOUT_FILENO);
	check(code == NCFG_MAIN_EXIT_OK, "`--help` exits 0");
	line(printed, "netcfgd -- network configuration daemon",
	    "and prints the help on stdout, where a pager can read it");
	check(strcmp(printed, ncfg_main_netcfgd_usage()) == 0,
	    "and prints exactly the text this test walked");
}

/*
 * The version surface, and the one fact it may not have two spellings of.
 *
 * `harmonization.md` asks for the holder in `--version`, and the Rust shares
 * `CARGO_PKG_VERSION` and `netcfgd_model::COPYRIGHT` between the two programs
 * so they cannot come to disagree about a fact neither owns. The C port has no
 * constants module, so `cli.h` holds the only spelling and the daemon reads
 * it; this checks that it is read rather than restated.
 */
static void the_version_agrees_with_the_client(void)
{
	const char *printed;
	int         code;

	check(strstr(NCFG_CLI_COPYRIGHT, "Copyright (C)") != NULL,
	    "the line is recognisable as a copyright notice");
	check(strchr(NCFG_CLI_COPYRIGHT, '<') && strchr(NCFG_CLI_COPYRIGHT, '@'),
	    "and carries the name and the address harmonization.md asks for");

	capture_begin(STDOUT_FILENO);
	code = run_netcfgd("--version", NULL);
	printed = capture_end(STDOUT_FILENO);
	check(code == NCFG_MAIN_EXIT_OK, "`--version` exits 0");
	line(printed, "netcfgd " NCFG_CLI_VERSION, "the daemon prints the version first");
	line(printed, NCFG_CLI_COPYRIGHT, "and the copyright line under it");

	capture_begin(STDOUT_FILENO);
	ncfg_cli_print_version();
	printed = capture_end(STDOUT_FILENO);
	line(printed, "ncfg " NCFG_CLI_VERSION, "and the client prints the same version");
	line(printed, NCFG_CLI_COPYRIGHT, "and the same copyright line");
}

/*
 * A command line that was wrong is refused, by name, on stderr.
 *
 * An option silently ignored is the fault this arm exists to prevent:
 * `--no-apply-on-start` misspelt and skipped is a daemon that applies on start,
 * which is the one thing that flag is for. And a missing value is not read from
 * the option after it -- `--config-dir --poll-config` would otherwise put the
 * machine's configuration in a directory named after a flag and say nothing.
 */
static void a_wrong_command_line_is_refused_by_name(void)
{
	const char *printed;
	int         code;

	capture_begin(STDERR_FILENO);
	code = run_netcfgd("--no-apply-on-strat", NULL);
	printed = capture_end(STDERR_FILENO);
	check(code == NCFG_MAIN_EXIT_FAILED, "an unknown option exits 1");
	line(printed, "netcfgd: unknown option `--no-apply-on-strat`",
	    "and is named rather than skipped");

	capture_begin(STDERR_FILENO);
	code = run_netcfgd("--config-dir", NULL);
	printed = capture_end(STDERR_FILENO);
	check(code == NCFG_MAIN_EXIT_FAILED, "an option with no value exits 1");
	line(printed, "netcfgd: --config-dir needs a value", "and says which option it was");

	capture_begin(STDERR_FILENO);
	code = run_netcfgd("--socket", NULL);
	printed = capture_end(STDERR_FILENO);
	line(printed, "netcfgd: --socket needs a value", "and the same for every one that takes one");
	check(code == NCFG_MAIN_EXIT_FAILED, "which is the same status");

	/* The value is taken even where it looks like a flag: `--config-dir
	 * --poll-config` is a wrong command line, but it is the operator's and
	 * guessing at it would be worse than obeying it. What must not happen is
	 * the flag being silently consumed as an option in its own right. */
	capture_begin(STDERR_FILENO);
	code = run_netcfgd("--config-dir", "--poll-config");
	printed = capture_end(STDERR_FILENO);
	check(strstr(printed, "unknown option") == NULL,
	    "a value that looks like a flag is a value, not an unknown option");
	check(code == WOULD_START,
	    "and the command line parses, with the flag taken as the value it was put after");

	/* An escape sequence in an option name is an option name somebody chose,
	 * and it reaches the same terminal `argv[0]` does. */
	capture_begin(STDERR_FILENO);
	(void)run_netcfgd("--we\033[2Jird", NULL);
	printed = capture_end(STDERR_FILENO);
	check(strchr(printed, '\033') == NULL,
	    "and an option name it repeats back cannot drive a terminal either");
}


/* ------------------------------------------------------------------------ *
 * Where a daemon would read, write and listen
 * ------------------------------------------------------------------------ */

/*
 * The four paths, resolved the way every other caller resolves them.
 *
 * Worth a check rather than taken on trust because the Rust wrote the same
 * defaults out as literal text beside the constants holding them, and the help
 * was the copy nobody recompiled. Here they are `config.h`'s and `state.h`'s
 * own answers, called -- so what this asserts is that they were called.
 */
static void the_paths_are_the_ones_every_other_caller_resolves(void)
{
	struct ncfg_main_options options;
	ncfg_main_where_t        where;
	char                     err[NCFG_ERROR_MAX];

	memset(&options, 0, sizeof(options));
	err[0] = '\0';
	check(ncfg_main_netcfgd_where(&options, &where, err, sizeof(err)),
	    "an empty command line resolves to somewhere");
	check(strcmp(where.config, NCFG_CONFIG_DIR_DEFAULT) == 0,
	    "the configuration directory is the one the help names");
	check(strcmp(where.factory, NCFG_FACTORY_DIR_DEFAULT) == 0, "and so is the factory one");
	check(strcmp(where.run, NCFG_RUN_DIR_DEFAULT) == 0, "and so is the run directory");
	/*
	 * The socket is `netcfgd.sock` under the run directory and is written down
	 * in exactly one place. The help says so too, which is the pair that would
	 * otherwise drift.
	 */
	check(strcmp(where.socket, NCFG_RUN_DIR_DEFAULT "/netcfgd.sock") == 0,
	    "and the socket is under the run directory, as the help says");
	check(strstr(ncfg_main_netcfgd_usage(), "/netcfgd.sock") != NULL,
	    "and the help says the same thing this resolved");
	/*
	 * And the two credential directories, which are under the directories this
	 * daemon was given rather than under `/etc` and `/run`. A daemon pointed at
	 * a scratch tree that read the machine's real credentials would be the
	 * `testdir.h` hazard with the defaults moved one layer up.
	 */
	check(strcmp(where.secrets, NCFG_CONFIG_DIR_DEFAULT "/secrets") == 0,
	    "the secrets directory is under the configuration directory in force");
	check(strcmp(where.certs, NCFG_RUN_DIR_DEFAULT "/certs") == 0,
	    "and the certificate directory is under the run directory in force");

	/*
	 * **And the resolver file, which is the one this struct was missing.**
	 * The daemon writes it and the observation compares it, so one answer
	 * rather than two spellings -- and the environment is honoured, because
	 * that variable is how a test is kept off the file that decides whether
	 * this machine can resolve a name at all. Every call site wrote the
	 * constant out instead, so a live script pointed at these programs would
	 * have rewritten the machine's own.
	 */
	check(strcmp(where.resolv, NCFG_RESOLV_CONF) == 0,
	    "the resolver file is the machine's when nothing says otherwise");
	(void)setenv(NCFG_RESOLV_CONF_ENV, "/tmp/not-a-real-resolv.conf", 1);
	err[0] = '\0';
	check(ncfg_main_netcfgd_where(&options, &where, err, sizeof(err)) &&
	    strcmp(where.resolv, "/tmp/not-a-real-resolv.conf") == 0,
	    "  and the environment's where one is set, which is what a test points away");
	(void)unsetenv(NCFG_RESOLV_CONF_ENV);
	err[0] = '\0';
	check(ncfg_main_netcfgd_where(&options, &where, err, sizeof(err)) &&
	    strcmp(where.resolv, NCFG_RESOLV_CONF) == 0,
	    "  and back to the machine's once it is unset");
	/* And the two forwarders' drop-ins, which were left behind when
	 * `resolv.conf` was done: three files, one rule, and the round that fixed
	 * one of them is why this walks all three. */
	check(strcmp(where.dnsmasq, NCFG_DNSMASQ_CONF) == 0 &&
	    strcmp(where.unbound, NCFG_UNBOUND_CONF) == 0,
	    "and the two forwarding resolvers' drop-ins are the machine's by default");
	(void)setenv(NCFG_DNSMASQ_CONF_ENV, "/tmp/not-a-real-dnsmasq.conf", 1);
	(void)setenv(NCFG_UNBOUND_CONF_ENV, "/tmp/not-a-real-unbound.conf", 1);
	err[0] = '\0';
	check(ncfg_main_netcfgd_where(&options, &where, err, sizeof(err)) &&
	    strcmp(where.dnsmasq, "/tmp/not-a-real-dnsmasq.conf") == 0 &&
	    strcmp(where.unbound, "/tmp/not-a-real-unbound.conf") == 0,
	    "  and both follow their own variable, which is how a forwarder is tested "
	    "without one installed");
	(void)unsetenv(NCFG_DNSMASQ_CONF_ENV);
	(void)unsetenv(NCFG_UNBOUND_CONF_ENV);

	/* What was typed wins over the environment and over the default. */
	options.config_dir = "/tmp/not-a-real-config";
	options.run_dir = "/tmp/not-a-real-run";
	err[0] = '\0';
	check(ncfg_main_netcfgd_where(&options, &where, err, sizeof(err)) &&
	    strcmp(where.config, "/tmp/not-a-real-config") == 0,
	    "what was typed wins over the default");
	check(strcmp(where.socket, "/tmp/not-a-real-run/netcfgd.sock") == 0,
	    "and the socket follows the run directory it was given");
	check(strcmp(where.secrets, "/tmp/not-a-real-config/secrets") == 0 &&
	    strcmp(where.certs, "/tmp/not-a-real-run/certs") == 0,
	    "and so do both credential directories, rather than staying on the defaults");

	/*
	 * **The remote socket is beside the socket, not under the run
	 * directory.** A second netcfgd told to listen elsewhere would otherwise
	 * put its remote socket back in `/run/netcfgd`, which is the one place it
	 * must not write.
	 */
	options.socket = "/tmp/elsewhere/ctl.sock";
	err[0] = '\0';
	check(ncfg_main_netcfgd_where(&options, &where, err, sizeof(err)) &&
	    strcmp(where.socket, "/tmp/elsewhere/ctl.sock") == 0,
	    "an explicit socket path is kept as it was typed");
	check(strcmp(where.remote_socket, "/tmp/elsewhere/remote.sock") == 0,
	    "and the remote socket is beside it rather than under the run directory");

	/* A path that does not fit is refused rather than truncated: a daemon
	 * whose configuration directory is a prefix of the one somebody named is
	 * worse than one that will not start. */
	{
		char long_one[NCFG_MAIN_PATH_MAX + 32];

		memset(long_one, 'x', sizeof(long_one));
		long_one[0] = '/';
		long_one[sizeof(long_one) - 1u] = '\0';
		memset(&options, 0, sizeof(options));
		options.socket = long_one;
		err[0] = '\0';
		check(!ncfg_main_netcfgd_where(&options, &where, err, sizeof(err)),
		    "a path that does not fit is refused rather than cut down");
		check(strstr(err, "does not fit") != NULL, "and says so");
	}
	check(!ncfg_main_netcfgd_where(NULL, &where, err, sizeof(err)),
	    "and there is nothing to resolve without a command line");
}

/* ------------------------------------------------------------------------ *
 * The policy the sockets are bound under
 * ------------------------------------------------------------------------ */

/*
 * The control policy is **copied**, and the copy outlives the document.
 *
 * `ncfg_daemon_serve_t` borrows the policies and they must outlive the server,
 * while `state->desired` is replaced by every reload -- so a socket pointed at
 * the document's own block would read freed memory the first time somebody
 * wrote in the configuration directory. The document is freed here before the
 * copy is read, and ASan is the assertion.
 */
static void the_control_policy_is_copied_and_outlives_its_document(void)
{
	ncfg_main_policy_t policy;
	ncfg_document_t   *document;
	char               text[512];
	char               err[NCFG_ERROR_MAX];

	err[0] = '\0';
	check(ncfg_main_policy_copy(NULL, &policy, err, sizeof(err)),
	    "a machine with no compiled configuration still has a policy");
	check(policy.control.view.kind == NCFG_PRINCIPAL_ROOT &&
	    policy.control.laptop.kind == NCFG_PRINCIPAL_ROOT &&
	    policy.control.root.kind == NCFG_PRINCIPAL_ROOT,
	    "and it is root everywhere, which is the safe reading of a file that would "
	    "not compile");
	check(!ncfg_main_remote_is_open(&policy.remote),
	    "with nothing open to anything off this machine");
	ncfg_main_policy_free(&policy);

	(void)snprintf(text, sizeof(text),
	    "{\"schema_version\":{\"major\":1,\"minor\":1},\"globals\":{\"control\":"
	    "{\"view\":{\"group\":\"netdev\"},\"laptop\":\"any\"},\"remote\":"
	    "{\"view\":true,\"agent\":{\"user\":\"agent\"}}},"
	    "\"devices\":[],\"interfaces\":[],\"networks\":[]}");
	err[0] = '\0';
	document = ncfg_document_read(text, strlen(text), err, sizeof(err));
	if (!document) {
		detail("the policy fixture did not read", err);
		check(0, "the policy fixture reads");
		return;
	}
	err[0] = '\0';
	/* Rights follow the configuration (10.972): given and taken away while the
	 * daemon runs, and nothing said where nothing changed. */
	(void)ncfg_main_policy_copy(NULL, &policy, err, sizeof(err));
	check(ncfg_main_policy_follow(&policy, document) &&
	    policy.control.laptop.kind == NCFG_PRINCIPAL_ANY &&
	    ncfg_main_remote_is_open(&policy.remote), "a right given is had by a daemon that runs");
	check(!ncfg_main_policy_follow(&policy, document), "  once, and not at every look");
	/* 10.1047: a visitor's ceiling follows too, alone of everything else. */
	{
		ncfg_document_t *visited = ncfg_document_read(text, strlen(text), err, sizeof(err));

		if (visited) {
			visited->globals.remote.visitors.has = 1;
			visited->globals.remote.visitors.value = NCFG_VISITORS_VIEW;
		}
		check(visited && ncfg_main_policy_follow(&policy, visited) &&
		    policy.remote.visitors.has && policy.remote.visitors.value == NCFG_VISITORS_VIEW,
		    "a change to `visitors` alone is followed while the daemon runs");
		check(ncfg_main_policy_follow(&policy, document) && !policy.remote.visitors.has,
		    "  and taken away again");
		ncfg_document_free(visited);
	}
	check(!ncfg_main_policy_follow(&policy, NULL) &&
	    policy.control.laptop.kind == NCFG_PRINCIPAL_ANY,
	    "a configuration that did not compile takes none away");
	{
		ncfg_document_t *closed = ncfg_document_new(NULL, 0u);

		/* Taken away, a grant goes back to the default (10.994), not to
		 * whatever was there before it. */
		check(closed && ncfg_main_policy_follow(&policy, closed) &&
		    ncfg_principal_is_default(&policy.control.laptop) &&
		    ncfg_principal_is_default(&policy.control.view) &&
		    policy.control.root.kind == NCFG_PRINCIPAL_ROOT &&
		    !ncfg_main_remote_is_open(&policy.remote), "and one taken away is gone");
		ncfg_document_free(closed);
	}
	ncfg_main_policy_free(&policy);

	check(ncfg_main_policy_copy(document, &policy, err, sizeof(err)),
	    "a document's control policy is copied");
	ncfg_document_free(document);

	check(policy.control.view.kind == NCFG_PRINCIPAL_GROUP &&
	    policy.control.view.name && strcmp(policy.control.view.name, "netdev") == 0,
	    "and the copy is readable after the document it came from is gone");
	check(policy.control.laptop.kind == NCFG_PRINCIPAL_ANY,
	    "with every tier carried over, not just the first");
	check(ncfg_main_remote_is_open(&policy.remote),
	    "a remote policy that opens one tier is open");
	check(policy.remote.agent.name && strcmp(policy.remote.agent.name, "agent") == 0,
	    "and the agent it names comes across too");
	ncfg_main_policy_free(&policy);
	ncfg_main_policy_free(&policy);
	check(1, "and freeing it twice is nothing");

	{
		ncfg_remote_policy_t shut;

		memset(&shut, 0, sizeof(shut));
		check(!ncfg_main_remote_is_open(&shut),
		    "a remote policy that opens nothing is not open");
		check(!ncfg_main_remote_is_open(NULL), "and neither is none at all");
		shut.root = 1;
		check(ncfg_main_remote_is_open(&shut),
		    "one that opens only admin is open, which is the arm a two-tier check "
		    "would miss");
		check(ncfg_main_port_is_wanted(&shut), "and its port is served");
		shut.root = 0;
		check(!ncfg_main_port_is_wanted(&shut) && !ncfg_main_port_is_wanted(NULL),
		    "as it is not where nothing opens it");
		shut.visitors.has = 1;
		shut.visitors.value = NCFG_VISITORS_NONE;
		check(!ncfg_main_port_is_wanted(&shut), "nor for visitors written as none");
		shut.visitors.value = NCFG_VISITORS_VIEW;
		check(ncfg_main_port_is_wanted(&shut) && !ncfg_main_remote_is_open(&shut),
		    "but for visitors alone it is, with no remote socket, or none could come");
	}
}

/* ------------------------------------------------------------------------ *
 * The one thing this file may not do
 * ------------------------------------------------------------------------ */

/*
 * **The tests may not start the daemon, checked rather than agreed.**
 *
 * Everything above runs the daemon's command line inside the test process.
 * That was harmless while the entry point refused to start; it is not now.
 * What would happen is a network configuration daemon binding a control
 * socket, taking the apply lock and reconciling, inside `make check`, on
 * whatever workstation ran it.
 *
 * Two things stop that and neither is a comment. This file does not call the
 * entry point, which it checks by reading itself; and the assembly behind the
 * entry point is `static`, so there is no second name to reach it by, which it
 * checks by reading the header that would have to declare one.
 */
static void nothing_here_can_start_a_daemon(void)
{
	char *own = read_source("tests/main_test.c");
	char *header = read_source("src/main/main_internal.h");
	char *source = read_source("src/main/daemon_main.c");
	char  forbidden[64];

	/*
	 * Joined here rather than written out, because the first version of this
	 * check failed against a file that does not make the call: the needle was
	 * a literal, so the check found *itself*. A test that reads its own source
	 * has to be written so that saying what it forbids is not doing it.
	 */
	(void)snprintf(forbidden, sizeof(forbidden), "%s(count, argv)", "ncfg_main_netcfgd");
	check(own != NULL, "this file can read itself");
	if (own) {
		check(strstr(own, forbidden) == NULL,
		    "and no check here starts the daemon by calling its entry point");
		free(own);
	}

	check(header != NULL, "the header that declares this program's parts can be read");
	if (header) {
		/* The assembly has no declaration, so nothing outside its own file can
		 * name it -- which is a stronger guarantee than a rule about what a
		 * test calls, because it is the linker's rather than a reader's. */
		check(strstr(header, "ncfg_main_netcfgd_start") == NULL,
		    "and the assembly is not declared anywhere a test could reach it");
		free(header);
	}
	check(source != NULL, "and the daemon's own source can be read");
	if (source) {
		check(strstr(source, "static int start(const options_t *options)") != NULL,
		    "and the assembly it holds is static, which is what makes that true");
		free(source);
	}
}

/* ------------------------------------------------------------------------ *
 * `netcfgd-probe`
 * ------------------------------------------------------------------------ */

/*
 * The one arm of the helper that can be called in this process.
 *
 * Everything past it sheds every privilege and cannot give them back, so the
 * case with a URL belongs to `portal_test.c`, which drives real children. What
 * is checked here is that the argument is required rather than defaulted: a
 * helper that fetched something when told nothing would be a process with no
 * capabilities reaching a network nobody named.
 */
static void the_probe_child_needs_a_url(void)
{
	const char *printed;
	char       *argv[1];
	int         code;

	argv[0] = (char *)(uintptr_t)(const void *)NCFG_PORTAL_HELPER_NAME;
	capture_begin(STDOUT_FILENO);
	code = ncfg_main_probe(1, argv);
	printed = capture_end(STDOUT_FILENO);

	check(code == NCFG_MAIN_EXIT_FAILED, "the helper with no URL exits 1");
	line(printed, "usage: netcfgd-probe <url>", "and says what it wanted");
	check(strcmp(NCFG_PORTAL_HELPER_NAME, "netcfgd-probe") == 0,
	    "and the name in that line is the one the daemon execs it under");
	check(ncfg_main_program_for(NCFG_PORTAL_HELPER_NAME) == NCFG_MAIN_PROGRAM_PROBE,
	    "which this image answers to");
}

/* ------------------------------------------------------------------------ *
 * The exit statuses, as a set
 * ------------------------------------------------------------------------ */

/*
 * Three statuses that mean three things, and the client's five are not these.
 *
 * `ncfg` promises four in its usage text plus a fifth for a usage error, and a
 * script reading a daemon's status for that shape would be reading something
 * that was never promised. What matters here is only that these three are
 * distinct: success, would not start, and does not know which program it is.
 */
static void the_statuses_are_three_different_things(void)
{
	check(NCFG_MAIN_EXIT_OK == 0, "success is 0, as every program's is");
	check(NCFG_MAIN_EXIT_FAILED != NCFG_MAIN_EXIT_OK,
	    "a daemon that would not start is not success");
	check(NCFG_MAIN_EXIT_MISCALLED != NCFG_MAIN_EXIT_FAILED,
	    "and an image called by the wrong name is not a daemon that would not start");
	check(NCFG_MAIN_EXIT_OK == NCFG_CLI_EXIT_OK,
	    "the two programs agree about what success is");
}

/*
 * The guard is gone, and what is left of it is asserted rather than assumed.
 *
 * **This used to say "this build does not reconcile".** It reconciles now, by
 * default, which 0265 decided -- so `ncfg_main_netcfgd_may_reconcile` and the
 * refusal it fronted are gone, and the checks that asked whether the guard
 * still answered 0 went with them. Deleting the whole function would have been
 * wrong: two things it asserted are still worth holding, and one of them is
 * new.
 *
 * What stays:
 *
 *   * The facts that used to stop this build are still asserted closed, in
 *     both directions, for the reason the old comment gave: a check standing
 *     for a fact that is no longer true is as bad as a missing one.
 *   * `--try-the-c-daemon` is still **accepted**. That is the compatibility
 *     promise of 0265 and it is the half a tidying pass would take away: a
 *     unit file carrying the retired flag has to start, not fail on an unknown
 *     option, and nothing else in this tree would notice if it stopped.
 *   * No init script passes it. The reason has changed -- it used to be that
 *     an installer handing every machine the flag would make the refusal
 *     worthless -- and what it is now is that a retired flag should not be
 *     acquiring new callers on its way out.
 */
static void this_build_does_not_reconcile(void)
{
	char              *main_source = read_source("src/main/daemon_main.c");
	char              *executor = read_source("src/apply/kernel.c");
	ncfg_owned_state_t owned;
	ncfg_op_t          op;
	char               message[NCFG_ERROR_MAX];

	/*
	 * **The loop is not asked for permission any more**, so there is nothing
	 * here to call. What used to stand in this spot was a latch, two checks
	 * that it defaulted to refusing, and a source grep for the call that
	 * consulted it. All four described a gate 0265 removed.
	 *
	 * Nothing replaces them, and that is the honest outcome rather than a hole:
	 * the old comment said as much about the other direction -- "a test that
	 * proved this daemon reconciles would be a daemon reconciling the machine
	 * running the suite". The live suite is what exercises the default now, on
	 * 34 scripts that no longer pass a flag to get a daemon.
	 */
	free(main_source);

	/*
	 * **Three source checks stood here and all three are gone**, which is the
	 * direction this file should move in. Two grepped the watcher for the
	 * narration; one grepped `daemon_main.c` for the reply-socket sweep. Each
	 * is driven now -- `loop_test.c` opens the watches over a directory of
	 * its own, with a fake radio in it and a dead reply socket beside a live
	 * one -- and a source check kept beside a behavioural one is a second
	 * thing to keep true.
	 *
	 * What is left here is the guard that cannot be driven: a test that
	 * proved this daemon reconciles would be a daemon reconciling the machine
	 * running the suite.
	 */
	/*
	 * **And no init script passes it**, which is a grep of the packaging
	 * rather than of this program. The reason has moved with 0265: it used to
	 * be that an installer handing every machine the flag would make the
	 * refusal worthless, and it is now that a flag on its way out should not be
	 * picking up callers -- a unit file that acquired it would be carrying a
	 * line that does nothing but print a note on every start. One check per
	 * init this project ships, named, so that a fifth arriving without one is a
	 * file this test does not read rather than a silent pass.
	 */
	{
		static const char *const installed[] = { "packaging/systemd/netcfgd.service",
			"packaging/systemd/netcfgd-exclusive.conf", "packaging/openrc/netcfgd",
			"packaging/procd/netcfgd" };
		size_t at;

		for (at = 0; at < sizeof(installed) / sizeof(installed[0]); at++) {
			char *text = read_source(installed[at]);
			char  what[160];

			(void)snprintf(what, sizeof(what), "  and %s does not pass it",
			    installed[at]);
			check(text != NULL && strstr(text, "--try-the-c-daemon") == NULL, what);
			free(text);
		}
	}

	/*
	 * The parser is what sets it, from that spelling and no other -- and it
	 * still accepts it, which after 0265 is the point of the field. A parse
	 * that failed here is a unit file that will not start.
	 */
	{
		char       *argv[3];
		options_t   options;
		int         done = 0;
		int         code = 0;

		argv[0] = (char *)"netcfgd";
		argv[1] = (char *)"--try-the-c-daemon";
		argv[2] = NULL;
		memset(&options, 0, sizeof(options));
		check(ncfg_main_netcfgd_parse(2, argv, &options, &done, &code) &&
		        options.try_the_c_daemon,
		    "  which the parser sets from the flag");
		argv[1] = (char *)"--no-apply-on-start";
		memset(&options, 0, sizeof(options));
		check(ncfg_main_netcfgd_parse(2, argv, &options, &done, &code) &&
		        !options.try_the_c_daemon,
		    "  and no other option sets it");
	}

	/*
	 * The first of the two old reasons, read from the file that creates a
	 * link. A source read rather than a call, because what is being asserted
	 * is that `create_link` reaches the marking at all -- the bytes it builds
	 * are `apply_kernel_test.c`'s subject and are checked there against the
	 * wire layer.
	 */
	if (executor) {
		/* The definition *and* the call: a marker nothing invokes is the
		 * same machine as no marker at all, and a grep for the name alone
		 * would find the one without the other. */
		check(strstr(executor, "static void mark_as_ours") != NULL &&
		    strstr(executor, "ncfg_kernel_build_altname") != NULL &&
		    strstr(executor, "mark_as_ours(kernel,") != NULL,
		    "  a link this build creates is marked as netcfgd's, which it was not");
		free(executor);
	} else {
		check(0, "  a link this build creates is marked as netcfgd's, which it was not");
	}

	/* And the second: an apply's effects reach the ownership record. */
	memset(&owned, 0, sizeof(owned));
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_CREATE;
	op.u.link_create.name = "br0";
	check(ncfg_owned_absorb(&owned, &op) && owned.created_link_count == 1u,
	    "  and what an apply did is folded into the ownership record, which it was not");
	ncfg_owned_free(&owned);

	/*
	 * And the third, which was a reason of its own until this wave: an apply
	 * that stopped halfway left nothing under `/run` saying where. The writer
	 * exists and the pass reaches it -- `reconcile_test.c` drives a pass and
	 * reads the file back, and this asserts the two facts that check cannot
	 * see from inside: that the call is declared at all, and that the daemon's
	 * pass is the file that makes it.
	 */
	message[0] = '\0';
	check(!ncfg_apply_write_journal(NULL, NULL, message, sizeof(message)) &&
	    message[0] != '\0',
	    "  and the journal of an apply has a writer, which it did not");
	{
		char *pass = read_source("src/daemon/reconcile_pass.c");
		char *record = read_source("src/daemon/record.c");

		/*
		 * The two files that would have to change, which is 10.208's rule
		 * about asserting a negative over a location. Both halves, because
		 * either alone is a machine that records nothing: the pass has to
		 * reach the fold, and the fold is what writes the journal. They were
		 * one file until the revert path needed the same pair.
		 */
		check(pass && strstr(pass, "ncfg_daemon_record_what_ran(loop->state") != NULL &&
		    record && strstr(record, "ncfg_apply_write_journal(state->paths.run") != NULL,
		    "  and the pass that reconciles a machine writes one");
		free(pass);
		free(record);
	}

	/*
	 * What stops it now, checked rather than described. `ncfg_apply_supported`
	 * is asked by `execute` one action at a time and `ncfg_apply` stops at the
	 * first failure, so an op it refuses is a plan that changes a machine and
	 * stops halfway -- and a `link.create` for a pppoe session is one of them.
	 *
	 * **The subject was a bond and had to move**, which is this check working
	 * rather than rotting: a bond is created now that `document.h` publishes
	 * its mode number. What is wanted here is a kind that is refused for a
	 * reason no numbering can close -- a pppoe session is brought up by a
	 * helper process, and this build starts none.
	 */
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_CREATE;
	op.u.link_create.name = "ppp0";
	{
		static ncfg_interface_kind_t pppoe;

		pppoe.kind = (int)NCFG_KIND_PPPOE;
		op.u.link_create.kind = &pppoe;
	}
	message[0] = '\0';
	check(!ncfg_apply_supported(&op, message, sizeof(message)) && message[0] != '\0',
	    "  and the executor still refuses an op it cannot carry out, while a plan runs");

	/*
	 * The other half of that sentence, which is the one that can rot silently:
	 * every kind this list says it *can* create must have a path in the
	 * executor. A tun is the case where the two can disagree without anything
	 * failing to compile -- `ncfg_kernel_newlink_of` refuses one by design, so
	 * a `link.create` for a tun would be refused in the middle of a plan by
	 * the very arrangement `ncfg_apply_supported` exists to prevent.
	 *
	 * Read from `kernel.c`, which is where `create_link` is. The file matters:
	 * the check this replaced read `kernel_link.c`, which has never held
	 * `create_link`, so it could not have gone red however the wiring landed.
	 */
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_CREATE;
	op.u.link_create.name = "tap0";
	{
		static ncfg_interface_kind_t tun;
		char                        *source = read_source("src/apply/kernel.c");

		tun.kind = (int)NCFG_KIND_TUN;
		op.u.link_create.kind = &tun;
		check(ncfg_apply_supported(&op, NULL, 0),
		    "  a tun is a kind this build says it can create");
		check(source && strstr(source, "static int create_tun") != NULL &&
		    strstr(source, "ncfg_tun_create(NCFG_TUN_CLONE_DEVICE") != NULL &&
		    strstr(source, "create_tun(kernel,") != NULL,
		    "  and `create_link` has the path that makes one, rather than saying so later");
		/*
		 * And that the path marks what it made, read **inside that function's
		 * body** rather than anywhere in the file -- `mark_as_ours` is called
		 * by the netlink path too, so a search of the whole file finds it
		 * whether or not the tun arm reaches it. That is the Rust's defect
		 * exactly (doc/journal.md 10.204): its tun arm returns twenty lines above
		 * the block that marks a created link, so the one kind whose
		 * ownership has nowhere else to live is the one kind without a mark.
		 * A sabotage that deleted the call from `create_tun` alone went
		 * unnoticed until this was narrowed to the body.
		 */
		if (source) {
			const char *body = strstr(source, "static int create_tun");
			const char *ends = body ? strstr(body, "static int create_link") : NULL;
			const char *marks = body ? strstr(body, "mark_as_ours(kernel,") : NULL;

			check(body && ends && marks && marks < ends,
			    "  and marks the device it made, which the Rust's own tun arm does not");
		} else {
			check(0, "  and marks the device it made, which the Rust's own tun arm does not");
		}
		/*
		 * **And the other arm, which nothing looked at.** The check above was
		 * narrowed to `create_tun`'s body precisely because `mark_as_ours` is
		 * called from the netlink path too -- and then nobody asserted the
		 * netlink path. A sabotage that deleted the call from `create_link`
		 * and left `create_tun` alone went green across the whole suite,
		 * which is the same gap 10.208 records one arm to the left: a check
		 * that narrows to avoid a false pass has to leave something covering
		 * what it narrowed away from.
		 *
		 * It matters as much as the tun's. 0136 gives every link netcfgd
		 * creates an alternative name because a link has no protocol field to
		 * carry ownership in; without the mark, ownership lives only in
		 * `/run`, and a restart that loses it leaves a device netcfgd may
		 * never take down again. Four more kinds are created through this arm
		 * than were last wave, so it carries more than it did.
		 */
		if (source) {
			const char *body = strstr(source, "static int create_link");
			const char *ends = body ? strstr(body, "\ntypedef int (*link_builder_t)") : NULL;
			const char *marks = body ? strstr(body, "mark_as_ours(kernel,") : NULL;

			check(body && ends && marks && marks < ends,
			    "  and so does the netlink arm, which four more kinds now reach");
		} else {
			check(0, "  and so does the netlink arm, which four more kinds now reach");
		}
		free(source);
	}
}

/*
 * **The ledger walks everything, or it lies by omission.**
 *
 * `--supported` is the completeness ledger `doc/c-transition.md` asks for, and
 * its whole value is that it cannot drift from what the build does -- every
 * row is an answer from `ncfg_apply_supported` or `ncfg_proto_request_name`
 * rather than a line somebody wrote. A loop that stopped one short would be a
 * ledger where every line was true and the file was false, which is the exact
 * failure a checklist has and the reason that section forbids one.
 *
 * So what is checked is the *count* of each subject against the enum that
 * bounds it, taken from the enum rather than written down here. A kind added
 * to either enumeration moves both sides together; a walk that skips one moves
 * only the dump.
 */
static void the_ledger_walks_every_kind(const char *dir)
{
	char   *text;
	size_t  length = 0;
	int     kept;
	int     fd;
	char    path[256];
	size_t  requests = 0;
	size_t  ops = 0;
	size_t  creates = 0;
	size_t  backends = 0;
	size_t  at;

	printf("\n-- the completeness ledger\n");
	/* `cli_control_test.c`'s arrangement: the ledger goes to stdout because it
	 * is an answer rather than a diagnostic (0261), so reading it back means
	 * pointing stdout at a file for the length of the call. */
	(void)snprintf(path, sizeof(path), "%s/ledger.txt", dir);
	(void)fflush(stdout);
	kept = dup(STDOUT_FILENO);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || kept < 0) {
		check(0, "stdout can be pointed at a file");
		return;
	}
	(void)dup2(fd, STDOUT_FILENO);
	(void)close(fd);
	ncfg_main_netcfgd_supported();
	(void)fflush(stdout);
	(void)dup2(kept, STDOUT_FILENO);
	(void)close(kept);
	text = testdir_read(path, &length);
	if (!text) {
		check(0, "the ledger can be read back");
		return;
	}
	for (at = 0; at < length; at++) {
		const char *line = text + at;
		const char *end = strchr(line, '\n');

		if (!end) {
			break;
		}
		if (strstr(line, "\"subject\":\"request\"") && (size_t)(end - line) > 0) {
			requests++;
		} else if (strstr(line, "\"subject\":\"op\"")) {
			ops++;
		} else if (strstr(line, "\"subject\":\"link.create\"")) {
			creates++;
		} else if (strstr(line, "\"subject\":\"backend.")) {
			backends++;
		}
		at = (size_t)(end - text);
	}
	/*
	 * **The last enumerator is named on purpose here, and naming it in the
	 * dump's own loops was the defect.** These four expectations used to be
	 * copies of the bounds `ncfg_main_netcfgd_supported` looped to -- the
	 * same `NCFG_BACKEND_DNS` on both sides -- so when a tenth backend kind
	 * arrived neither moved, they went on agreeing, and the dump reported
	 * eight kinds of ten with this check green above it. A check that reads
	 * its expectation from the generator tests that the generator agrees
	 * with itself.
	 *
	 * The loops are bounded by their name tables now, so they grow on their
	 * own and these constants do not. That is the whole point: the next kind
	 * appended to an enum makes the dump emit one more and leaves the number
	 * below it unchanged, and this check fails and says which of the four
	 * grew. The hard-coded member is the witness precisely because it cannot
	 * track what it is watching.
	 *
	 * It is also the only thing holding `backend_kind_words` to
	 * `ncfg_backend_kind_t`: `word_table_gate.py` reads the renderer's
	 * language tables and `observed.c`'s model tables are not among them, so
	 * a kind appended without a word would shorten the table-bounded loop
	 * instead of lengthening it -- and this check fails for that too, from
	 * the other side.
	 */
	check(requests == (size_t)NCFG_PROTO_REQ_COUNT,
	    "every request kind the protocol has is in the ledger");
	/* The four whose answer is a function of a kind are asked per kind
	 * instead, which is why this is the op count less four. */
	check(ops == (size_t)NCFG_OP_UNIFI_DELETE + 1u - 4u,
	    "and every op but the four asked per kind");
	check(creates == (size_t)NCFG_KIND_LAST + 1u,
	    "and `link.create` once for every interface kind there is");
	check(backends == ((size_t)NCFG_BACKEND_OPENCONNECT + 1u) * 3u,
	    "and each backend kind under each of the three backend verbs");
	free(text);
}

int main(void)
{
	const char *dir = testdir_make("main");

	the_ledger_walks_every_kind(dir);

	(void)snprintf(capture_file, sizeof(capture_file), "%s/printed", dir);

	the_name_chooses_the_program();
	this_build_does_not_reconcile();
	neither_name_says_what_the_names_are();
	the_name_it_repeats_cannot_drive_a_terminal();
	every_option_in_the_help_text_is_parsed();
	the_help_text_carries_the_real_defaults();
	the_version_agrees_with_the_client();
	a_wrong_command_line_is_refused_by_name();
	the_paths_are_the_ones_every_other_caller_resolves();
	the_control_policy_is_copied_and_outlives_its_document();
	nothing_here_can_start_a_daemon();
	the_probe_child_needs_a_url();
	the_statuses_are_three_different_things();

	free(captured);
	testdir_remove(dir);
	if (failures) {
		printf("\n%d check(s) failed\n", failures);
		return 1;
	}
	printf("\nmain: every check passed\n");
	return 0;
}
