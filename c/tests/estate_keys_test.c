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

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

/* ---- the estate's file (0350): only what every host shares, taken where it compiles */

static void only_the_estate_s_keys_pass(void)
{
	char        err[512];
	const char *network = "network \"Office\" {\n\tmetric = 50\n\twifi { psk = \"@secret:office\" }\n}\n";
	const char *own = "network \"Office\" { metric = 50 }\ninterface eth0 {\n\tconfig = \"dhcp\"\n}\n";
	const char *unknown = "frobnicate { x = 1 }\n";

	check(ncfg_config_estate_only(network, strlen(network), err, sizeof(err)),
	    "a file of networks alone is the estate's");
	err[0] = '\0';
	check(!ncfg_config_estate_only(own, strlen(own), err, sizeof(err)) &&
	          strstr(err, "line 3") && strstr(err, "interface") && strstr(err, "each host's own"),
	    "one with an interface is refused, by its line and key");
	printf("    %s\n", err);
	err[0] = '\0';
	check(!ncfg_config_estate_only(unknown, strlen(unknown), err, sizeof(err)) && err[0],
	    "and one with a block this build does not know");
}

static int write_text(const char *path, const char *text)
{
	FILE *file = fopen(path, "w");
	int   ok = file && fputs(text, file) >= 0;

	return file && fclose(file) == 0 && ok;
}

static int file_says(const char *path, const char *text)
{
	char   got[4096];
	FILE  *file = fopen(path, "r");
	size_t n = file ? fread(got, 1u, sizeof(got) - 1u, file) : 0u;

	if (file) {
		(void)fclose(file);
	}
	got[n] = '\0';
	return file && strcmp(got, text) == 0;
}

static void a_version_is_taken_where_it_compiles(void)
{
	char        dir[] = "/tmp/estate_keys_test.XXXXXX";
	char        conf[600], conf_d[600], kept[600], own[600], factory[600], err[512];
	const char *first = "network \"Office\" {\n\tmetric = 70\n\twifi { psk = \"@secret:office\" }\n}\n";
	const char *second = "network \"Office\" {\n\tmetric = 70\n\twifi { psk = \"@secret:office\" }\n}\n"
	                     "network \"Guest\" {\n\tmetric = 900\n\twifi { open = true }\n}\n";
	const char *third = "interface eth0 {\n\tconfig = \"dhcp\"\n}\n";
	int         changed = -1;

	if (!mkdtemp(dir)) {
		check(0, "a configuration directory is made to take a version into");
		return;
	}
	(void)snprintf(conf, sizeof(conf), "%s/netcfgd.conf", dir);
	/* No factory layer: a directory that is not there. */
	(void)snprintf(factory, sizeof(factory), "%s/factory", dir);
	(void)snprintf(conf_d, sizeof(conf_d), "%s/conf.d", dir);
	(void)snprintf(kept, sizeof(kept), "%s/conf.d/" NCFG_ESTATE_DROP_IN ".conf", dir);
	(void)snprintf(own, sizeof(own), "%s/conf.d/guest.conf", dir);
	check(write_text(conf, "global {\n\ton_drift = \"report\"\n}\n") && mkdir(conf_d, 0755) == 0,
	    "a host with a configuration of its own");
	err[0] = '\0';
	check(ncfg_config_estate_take(dir, factory, first, strlen(first), &changed, err, sizeof(err)) &&
	          changed == 1 && file_says(kept, first),
	    "the estate's file is taken, as the first drop-in");
	if (err[0]) {
		printf("    %s\n", err);
	}
	check(ncfg_config_estate_take(dir, factory, first, strlen(first), &changed, err, sizeof(err)) &&
	          changed == 0,
	    "  and the same again writes nothing");
	check(!ncfg_config_estate_take(dir, factory, third, strlen(third), &changed, err, sizeof(err)) &&
	          file_says(kept, first),
	    "a version saying a host's own is refused, the last one kept");
	check(write_text(own, "network \"Guest\" {\n\tmetric = 10\n\twifi { open = true }\n}\n"),
	    "the host defines a network of its own");
	err[0] = '\0';
	check(!ncfg_config_estate_take(dir, factory, second, strlen(second), &changed, err, sizeof(err)) &&
	          file_says(kept, first) && strstr(err, "Guest"),
	    "a version defining it too does not compile here, and is refused, the last one kept");
	printf("    %s\n", err);
	(void)unlink(own);
	check(ncfg_config_estate_take(dir, factory, second, strlen(second), &changed, err, sizeof(err)) &&
	          changed == 1 && file_says(kept, second),
	    "  and is taken once the host's own is gone");
	(void)unlink(kept);
	(void)unlink(conf);
	check(rmdir(conf_d) == 0 && rmdir(dir) == 0, "nothing is left behind");
}

int main(void)
{
	a_host_s_own_keys_are_left_out();
	the_same_in_other_files_reads_the_same();
	an_override_takes_its_block_s_keys_away();
	a_difference_is_seen();
	what_does_not_compile_is_refused();
	only_the_estate_s_keys_pass();
	a_version_is_taken_where_it_compiles();

	printf("estate_keys_test: %d check(s)\n", checks);
	if (failures == 0) {
		printf("estate_keys_test: all checks passed\n");
	} else {
		printf("estate_keys_test: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
