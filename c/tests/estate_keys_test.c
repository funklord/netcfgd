/*
 * estate_keys_test.c -- the estate's keys of a host's configuration, read as
 * its daemon reads them (project.md 10.1085).
 *
 * What `ncfg config compare` stands on: a host's own keys are left out, the
 * same configuration spread over other files or spaced otherwise reads the
 * same, an `override` takes the keys of the block it replaced away with it, a
 * credential is its reference, and files that do not compile are refused
 * rather than half read.
 */
#include "ncfg/config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

typedef struct {
	char text[8192];
} said_t;

static int collect(void *ctx, const char *key, const char *value)
{
	said_t *said = ctx;
	size_t  used = strlen(said->text);

	(void)snprintf(said->text + used, sizeof(said->text) - used, "%s = %s\n", key,
	    value);
	return 1;
}

static int read_files(const char *const *texts, size_t count, said_t *said)
{
	ncfg_config_text_t files[4];
	char               err[512];
	size_t             at;
	int                ok;

	memset(said, 0, sizeof(*said));
	for (at = 0; at < count; at++) {
		files[at].name = at == 0u ? "netcfgd.conf" : "conf.d/a.conf";
		files[at].text = texts[at];
		files[at].length = strlen(texts[at]);
	}
	err[0] = '\0';
	ok = ncfg_config_estate_keys(files, count, collect, said, err, sizeof(err));
	if (!ok) {
		(void)snprintf(said->text, sizeof(said->text), "refused: %s", err);
	}
	return ok;
}

static const char WHOLE[] =
    "global {\n"
    "\ton_drift = \"report\"\n"
    "}\n"
    "interface eth0 {\n"
    "\tconfig = \"dhcp\"\n"
    "\tpreference = 200\n"
    "}\n"
    "network \"Office\" {\n"
    "\tmetric = 50\n"
    "\twifi { psk = \"@secret:office\" }\n"
    "}\n"
    "network \"Open\" {\n"
    "\tmetric = 600\n"
    "\twifi { open = true; autoconnect = false }\n"
    "}\n";

static void a_host_s_own_keys_are_left_out(void)
{
	said_t      said;
	const char *texts[] = { WHOLE };

	check(read_files(texts, 1u, &said), "a configuration with networks and an interface is read");
	printf("%s", said.text);
	check(strstr(said.text, "network \"Office\" metric = 50\n") != NULL,
	    "a network's key is the estate's");
	check(strstr(said.text, "network \"Open\" wifi.open = true\n") != NULL,
	    "a key within a network's block, by its path");
	check(strstr(said.text, "preference") == NULL, "an interface's preference is the host's, and left out");
	check(strstr(said.text, "network \"Office\" wifi.psk = \"@secret:office\"\n") != NULL,
	    "a credential's reference travels as itself, and is compared");
}

static void the_same_in_other_files_reads_the_same(void)
{
	said_t      whole, split;
	const char *one[] = { WHOLE };
	const char *two[] = {
		"global { on_drift = \"report\" }\n"
		"interface eth0 { config = \"dhcp\"; preference = 100 }\n"
		"network \"Open\" {\n"
		"        metric = 600\n"
		"        wifi { autoconnect = false; open = true }\n"
		"}\n",
		"network \"Office\" { wifi { psk = \"@secret:office\" }; metric = 50 }\n",
	};

	(void)read_files(one, 1u, &whole);
	check(read_files(two, 2u, &split), "the same networks in two files, spaced otherwise, are read");
	check(strcmp(whole.text, split.text) == 0,
	    "and read the same, a host's own preference differing between them");
}

static void an_override_takes_its_block_s_keys_away(void)
{
	said_t      said;
	const char *texts[] = {
		WHOLE,
		"override network \"Open\" {\n\tmetric = 700\n\twifi { open = true }\n}\n",
	};

	check(read_files(texts, 2u, &said), "a drop-in overriding a network is read");
	check(strstr(said.text, "network \"Open\" metric = 700\n") != NULL,
	    "the drop-in's value stands");
	check(strstr(said.text, "network \"Open\" wifi.autoconnect") == NULL,
	    "and a key only the replaced block had is gone with it");
}

static void a_difference_is_seen(void)
{
	said_t      one, other;
	const char *texts[] = { WHOLE };
	const char *changed[] = {
		"global {\n\ton_drift = \"report\"\n}\n"
		"network \"Office\" {\n\tmetric = 60\n\twifi { psk = \"@secret:office\" }\n}\n"
		"network \"Open\" {\n\tmetric = 600\n\twifi { open = true; autoconnect = false }\n}\n",
	};

	(void)read_files(texts, 1u, &one);
	(void)read_files(changed, 1u, &other);
	check(strcmp(one.text, other.text) != 0, "a network's metric changed on one host is seen");
}

static void what_does_not_compile_is_refused(void)
{
	said_t      said;
	const char *texts[] = {
		"network \"Open\" { metric = 600 }\n",
		"network \"Open\" { metric = 700 }\n",
	};
	const char *broken[] = { "network \"Open\" { metric = \n" };

	check(!read_files(texts, 2u, &said) && strncmp(said.text, "refused: ", 9) == 0,
	    "a block defined twice without `override` is refused, as the daemon refuses it");
	check(!read_files(broken, 1u, &said), "a file that does not parse is refused");
}

int main(void)
{
	a_host_s_own_keys_are_left_out();
	the_same_in_other_files_reads_the_same();
	an_override_takes_its_block_s_keys_away();
	a_difference_is_seen();
	what_does_not_compile_is_refused();

	printf("estate_keys_test: %d check(s)\n", checks);
	if (failures == 0) {
		printf("estate_keys_test: all checks passed\n");
	} else {
		printf("estate_keys_test: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
