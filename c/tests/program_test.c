/*
 * program_test.c -- one program run to its end (`sys/program.c`), and
 * iptables' own read and written through it (`sys/rules.c`).
 *
 * The programs are scripts written here, so nothing of the machine's firewall
 * is read or changed.
 */
#include "ncfg/program.h"
#include "ncfg/rules.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int  failures;
static char directory[] = "tests/program-XXXXXX";

static void check(int ok, const char *what)
{
	printf("%-72s %s\n", what, ok ? "ok" : "FAILED");
	failures += ok ? 0 : 1;
}

static const char *script(const char *name, const char *body, char *path, size_t size)
{
	FILE *file;

	(void)snprintf(path, size, "%s/%s", directory, name);
	file = fopen(path, "we");
	if (file) {
		(void)fprintf(file, "#!/bin/sh\n%s\n", body);
		(void)fclose(file);
		(void)chmod(path, 0700);
	}
	return path;
}

static int run(const char *body, const char *input, size_t max, int deadline, char **out, char *err)
{
	char        path[128];
	const char *argv[2] = { NULL, NULL };
	int         ok;

	argv[0] = script("one", body, path, sizeof(path));
	err[0] = '\0';
	ok = ncfg_program_run(argv, input, max, deadline, out, err, NCFG_ERROR_MAX);
	(void)unlink(path);
	return ok;
}

static void a_program_is_run_to_its_end(void)
{
	char  err[NCFG_ERROR_MAX];
	char *out = NULL;
	char *big = malloc(200001u);

	check(run("cat", "in\nand out\n", 100u, 5000, &out, err) && out &&
	    strcmp(out, "in\nand out\n") == 0, "what goes in comes out");
	free(out);
	if (big) {
		memset(big, 'x', 200000u);
		big[200000] = '\0';
		check(run("cat", big, 300000u, 5000, &out, err) && out && strlen(out) == 200000u,
		    "more than a pipe holds, both ways at once");
		free(out);
		check(run("exit 0", big, 100u, 5000, NULL, err), "a program that reads none of it is no fault");
		free(big);
	}
	check(!run("echo 'line 3 failed' >&2; echo more >&2; exit 2", NULL, 100u, 5000, &out, err) &&
	    strstr(err, "line 3 failed") && !strstr(err, "more") && !out,
	    "a failure says the first line it complained of");
	check(!run("yes", NULL, 1000u, 5000, &out, err) && strstr(err, "more than is read"),
	    "one that prints for ever is stopped");
	check(!run("sleep 30", NULL, 100u, 300, &out, err) && strstr(err, "in time"),
	    "and one that never ends");
	check(!run("exec 1>&- 2>&-; sleep 30", NULL, 100u, 300, &out, err) && strstr(err, "in time"),
	    "  also where it has closed what it prints to");
}

static void iptables_is_read_and_written(void)
{
	char   save[128];
	char   restore[128];
	char   kept[160];
	char   body[400];
	char   err[NCFG_ERROR_MAX] = "";
	char   read_back[128] = "";
	char **lines = NULL;
	size_t count = 0;
	FILE  *file;

	(void)script("save", "printf '# of a date\\n*filter\\n:INPUT DROP [21:1544]\\n"
	    "-A INPUT -j ACCEPT\\nCOMMIT\\n'", save, sizeof(save));
	(void)snprintf(kept, sizeof(kept), "%s/kept", directory);
	(void)snprintf(body, sizeof(body), "echo \"$*\" > %s; cat >> %s", kept, kept);
	(void)script("restore", body, restore, sizeof(restore));
	ncfg_rules_programs(NCFG_RULES_NFT4, save, restore);
	check(ncfg_rules_read(NCFG_RULES_NFT4, NULL, &lines, &count, err, sizeof(err)) && count == 4u &&
	    strcmp(lines[1], ":INPUT DROP") == 0, "a save is its lines, without date or counters");
	ncfg_rules_free(lines, count);
	check(ncfg_rules_write(NCFG_RULES_NFT4, "*filter\nCOMMIT\n", err, sizeof(err)),
	    "a script goes to the restore");
	file = fopen(kept, "re");
	if (file) {
		read_back[fread(read_back, 1u, sizeof(read_back) - 1u, file)] = '\0';
		(void)fclose(file);
	}
	check(strncmp(read_back, "--noflush ", 10u) == 0 && strstr(read_back, "*filter\nCOMMIT\n"),
	    "  which adds to what is there rather than emptying it");
	ncfg_rules_programs(NCFG_RULES_NFT4, "/nonexistent", NULL);
	check(ncfg_rules_read(NCFG_RULES_NFT4, NULL, &lines, &count, err, sizeof(err)) && count == 0u,
	    "a machine without that iptables has no rules in it");
	ncfg_rules_programs(NCFG_RULES_NFT4, NULL, NULL);
	(void)unlink(save);
	(void)unlink(restore);
	(void)unlink(kept);
}

int main(void)
{
	if (!mkdtemp(directory)) {
		printf("program_test: no directory to work in\n");
		return 1;
	}
	a_program_is_run_to_its_end();
	iptables_is_read_and_written();
	check(rmdir(directory) == 0, "and the scratch directory is left empty");
	if (failures) {
		printf("program_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("program_test: all passed\n");
	return 0;
}
