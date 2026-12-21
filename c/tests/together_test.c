/*
 * together_test.c -- one host's part of a change many hosts make at one instant
 * (`together.h`): what it holds, what it judges, when it goes ahead and when it does not.
 *
 * The pass that applies it is the loop's, and asked of three hosts by `make hull-home`'s
 * `together.sh`; here the state is a fixture over temporary directories, and the
 * observation a machine with one link.
 */
#include "ncfg/daemon.h"
#include "ncfg/together.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static int check(int condition, const char *what, const char *why)
{
	printf("%-76s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		printf("  %s\n", why && why[0] ? why : "(nothing said)");
		failures++;
	}
	return condition;
}

static char root[128];
static char err[NCFG_ERROR_MAX];

static void put(const char *name, const char *text)
{
	char  path[400];
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s/%s", root, name);
	file = fopen(path, "w");
	if (file) {
		(void)fputs(text, file);
		(void)fclose(file);
	}
}

static int there(const char *name)
{
	char path[400];

	(void)snprintf(path, sizeof(path), "%s/%s", root, name);
	return access(path, F_OK) == 0;
}

static int holds(const char *name, const char *text)
{
	char   path[400];
	char   read[400] = "";
	FILE  *file;
	size_t length;

	(void)snprintf(path, sizeof(path), "%s/%s", root, name);
	file = fopen(path, "r");
	if (!file) {
		return 0;
	}
	length = fread(read, 1, sizeof(read) - 1u, file);
	read[length] = '\0';
	(void)fclose(file);
	return strcmp(read, text) == 0;
}

static int observe(void *context, const ncfg_document_t *desired, ncfg_observed_t **out, char *why,
    size_t why_size)
{
	(void)context;
	(void)desired;
	*out = ncfg_observed_new(why, why_size);
	return *out != NULL;
}

#define LAN "interface lan0 {\n\tconfig = \"192.0.2.1/24\"\n}\n"
#define MOVED "interface lan0 {\n\tconfig = \"198.51.100.1/24\"\n}\n"

int main(void)
{
	ncfg_daemon_state_t state;
	char                factory[160], config[160], run[160];

	(void)snprintf(root, sizeof(root), "%s/ncfg-together.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR")
	                                                                             : "/tmp");
	if (!mkdtemp(root)) {
		perror("mkdtemp");
		return 1;
	}
	(void)snprintf(factory, sizeof(factory), "%s/factory", root);
	(void)snprintf(config, sizeof(config), "%s/etc", root);
	(void)snprintf(run, sizeof(run), "%s/run", root);
	(void)mkdir(factory, 0755);
	(void)mkdir(config, 0755);
	(void)mkdir(run, 0755);
	put("etc/netcfgd.conf", "global { }\n");
	(void)snprintf(err, sizeof(err), "%s/conf.d", config);
	(void)mkdir(err, 0755);
	put("etc/conf.d/lan.conf", LAN);
	put("etc/conf.d/old.conf", "interface old0 {\n\tconfig = \"null\"\n}\n");
	if (!check(ncfg_daemon_state_init(&state, factory, config, run, err, sizeof(err)) &&
	            (state.observe = observe) != NULL &&
	            ncfg_daemon_state_reload(&state, err, sizeof(err)) &&
	            ncfg_daemon_state_reobserve(&state, NULL, err, sizeof(err)) &&
	            ncfg_confirm_stood(run, state.desired, err, sizeof(err)),
	        "a host with a configuration that stood", err)) {
		return 1;
	}

	/* ---- held, and judged whole */
	check(!ncfg_together_hold(&state, "not a name", "lan", MOVED, err, sizeof(err)),
	    "a change's name is letters, digits and hyphens", err);
	check(!ncfg_together_hold(&state, "one", "../lan", MOVED, err, sizeof(err)) &&
	        state.together.stage == NCFG_TOGETHER_NONE,
	    "a drop-in's name is a name and no path", err);
	check(ncfg_together_hold(&state, "one", "lan", MOVED, err, sizeof(err)) &&
	        ncfg_together_hold(&state, "one", "old", NULL, err, sizeof(err)) &&
	        holds("etc/conf.d/lan.conf", LAN) && there("etc/conf.d/old.conf"),
	    "what is held changes nothing", err);
	check(!ncfg_together_hold(&state, "two", "lan", MOVED, err, sizeof(err)) && strstr(err, "one"),
	    "a second change is refused while one is held, and told which", err);
	check(!ncfg_together_arm(&state, "one", 1000, 60, err, sizeof(err)),
	    "nothing waits for an instant that was not judged", err);
	check(ncfg_together_check(&state, "one", NULL, err, sizeof(err)) &&
	        state.together.stage == NCFG_TOGETHER_READY,
	    "it compiles with both files changed, and is ready", err);
	check(ncfg_together_hold(&state, "one", "bad", "interface {", err, sizeof(err)) &&
	        !ncfg_together_check(&state, "one", NULL, err, sizeof(err)) &&
	        state.together.stage == NCFG_TOGETHER_HELD_,
	    "a file more that does not compile, and it is not", err);
	check(ncfg_together_hold(&state, "one", "bad", "", err, sizeof(err)) &&
	        ncfg_together_check(&state, "one", NULL, err, sizeof(err)),
	    "  the same file sent again replaces it", err);
	check(ncfg_together_hold(&state, "one", "nobody", NULL, err, sizeof(err)) &&
	        !ncfg_together_check(&state, "one", NULL, err, sizeof(err)) && strstr(err, "nobody"),
	    "one to be taken away that is not there is said", err);
	check(ncfg_together_drop(&state, "one", err, sizeof(err)) && !there("run/together") &&
	        state.together.stage == NCFG_TOGETHER_FAILED,
	    "let go of, nothing is left of it", err);
	check(ncfg_together_hold(&state, "two", "shut", "firewall {\n\tinput { default = \"drop\" }\n}\n", err,
	          sizeof(err)) && !ncfg_together_check(&state, "two", NULL, err, sizeof(err)),
	    "a change nobody could be reached after is not one to wait for", err);
	(void)ncfg_together_drop(&state, "two", err, sizeof(err));

	/* ---- the instant */
	check(ncfg_together_hold(&state, "three", "lan", MOVED, err, sizeof(err)) &&
	        ncfg_together_hold(&state, "three", "old", NULL, err, sizeof(err)) &&
	        ncfg_together_check(&state, "three", NULL, err, sizeof(err)) &&
	        ncfg_together_arm(&state, "three", 60000, 60, err, sizeof(err)) && !ncfg_together_due(&state) &&
	        holds("etc/conf.d/lan.conf", LAN),
	    "before its instant it is not due", err);
	check(ncfg_together_arm(&state, "three", 0, 60, err, sizeof(err)) && ncfg_together_due(&state),
	    "told again, the later word holds, and it is", err);
	check(holds("etc/conf.d/lan.conf", MOVED) && !there("etc/conf.d/old.conf") && state.guard_pending &&
	        state.guard_window == 60,
	    "the files are in place, with a window asked for over them", err);
	check(!ncfg_together_due(&state), "  and once only", err);
	ncfg_together_went(&state, 0);
	check(holds("etc/conf.d/lan.conf", LAN) && there("etc/conf.d/old.conf") &&
	        state.together.stage == NCFG_TOGETHER_UNDONE,
	    "with no window over it, it is put back at once", state.together.why);

	/* ---- too late */
	check(ncfg_together_hold(&state, "four", "lan", MOVED, err, sizeof(err)) &&
	        ncfg_together_check(&state, "four", NULL, err, sizeof(err)) &&
	        ncfg_together_arm(&state, "four", 0, 60, err, sizeof(err)),
	    "another change after one that is over", err);
	state.together.due -= NCFG_TOGETHER_LATE + 1000;
	check(!ncfg_together_due(&state) && state.together.stage == NCFG_TOGETHER_FAILED &&
	        holds("etc/conf.d/lan.conf", LAN) && strstr(state.together.why, "late"),
	    "a host that comes to it late does not make it", state.together.why);

	/* Held up for longer than two seconds, and still inside what the others hold. */
	check(ncfg_together_hold(&state, "late", "lan", MOVED, err, sizeof(err)) &&
	        ncfg_together_check(&state, "late", NULL, err, sizeof(err)) &&
	        ncfg_together_arm(&state, "late", 0, 10, err, sizeof(err)),
	    "one to be told in ten seconds", err);
	state.together.due -= 6000;
	check(!ncfg_together_due(&state) && holds("etc/conf.d/lan.conf", LAN),
	    "  is not made six seconds late, past half of them", state.together.why);
	check(ncfg_together_hold(&state, "held-up", "lan", MOVED, err, sizeof(err)) &&
	        ncfg_together_check(&state, "held-up", NULL, err, sizeof(err)) &&
	        ncfg_together_arm(&state, "held-up", 0, 60, err, sizeof(err)),
	    "one to be told in a minute", err);
	state.together.due -= 6000;
	check(ncfg_together_due(&state) && holds("etc/conf.d/lan.conf", MOVED),
	    "  is made six seconds late, as the others still hold it", state.together.why);
	ncfg_together_went(&state, 0);

	/* ---- forgotten */
	check(ncfg_together_hold(&state, "five", "lan", MOVED, err, sizeof(err)), "a change held", err);
	state.together.forgotten = 0;
	check(ncfg_together_look(&state, "five", err, sizeof(err)) &&
	        state.together.stage == NCFG_TOGETHER_FAILED && !there("run/together"),
	    "  with no word of when, it is let go", err);
	check(!ncfg_together_look(&state, "six", err, sizeof(err)), "one never held here is not known", err);

	/* ---- a profile, which would win over it */
	put("etc/conf.d/90-profile.conf", "global { profile = \"away\" }\n");
	check(ncfg_together_hold(&state, "seven", "lan", MOVED, err, sizeof(err)) &&
	        !ncfg_together_check(&state, "seven", NULL, err, sizeof(err)) && strstr(err, "profile"),
	    "a host on a profile says so", err);

	ncfg_daemon_state_free(&state);
	(void)snprintf(err, sizeof(err), "rm -r '%s'", root);
	if (system(err) != 0 || access(root, F_OK) == 0) {
		printf("%s is left\n", root);
		failures++;
	}
	if (failures) {
		printf("together_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("together_test: all checks passed\n");
	return 0;
}
