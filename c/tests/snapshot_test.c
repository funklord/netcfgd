/*
 * snapshot_test.c -- the whole configuration as one: the archive, what is taken, what is
 * refused before anything is written, the history, and what a window puts back
 * (project.md 10.1164).
 */
#include "../src/main/loop_internal.h"

#include "ncfg/base.h"
#include "ncfg/daemon.h"
#include "ncfg/log.h"
#include "ncfg/observed.h"
#include "ncfg/snapshot.h"

#include "testdir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-76s %s\n", what, condition ? "ok" : "FAILED");
	failures += condition ? 0 : 1;
}

static char                base[256];
static char                config[300];
static char                factory[300];
static char                run[300];
static ncfg_daemon_state_t state;
static ncfg_main_desk_t    desk;

static void put(const char *file, const char *text, mode_t mode)
{
	char  path[700];
	char *slash;
	FILE *out;

	(void)snprintf(path, sizeof(path), "%s/%s", config, file);
	for (slash = strchr(path + strlen(config) + 1u, '/'); slash; slash = strchr(slash + 1, '/')) {
		*slash = '\0';
		(void)mkdir(path, 0755);
		*slash = '/';
	}
	out = fopen(path, "w");
	if (out) {
		(void)fputs(text, out);
		(void)fclose(out);
		(void)chmod(path, mode);
	}
}

static void drop(const char *file)
{
	char path[700];

	(void)snprintf(path, sizeof(path), "%s/%s", config, file);
	(void)unlink(path);
}

/* TEXT NULL for a file that is not to be there. */
static int holds(const char *file, const char *text)
{
	char  path[700];
	char  got[900] = "";
	FILE *in;

	(void)snprintf(path, sizeof(path), "%s/%s", config, file);
	in = fopen(path, "r");
	if (!in) {
		return text == NULL;
	}
	got[fread(got, 1, sizeof(got) - 1u, in)] = '\0';
	(void)fclose(in);
	return text && strcmp(got, text) == 0;
}

static mode_t mode_of(const char *file)
{
	char        path[700];
	struct stat about;

	(void)snprintf(path, sizeof(path), "%s/%s", config, file);
	return stat(path, &about) == 0 ? about.st_mode & 0777 : 0;
}

static void add(ncfg_snapshot_t *set, const char *file, const char *text)
{
	char err[NCFG_ERROR_MAX];

	if (!ncfg_snapshot_add(set, file, text, strlen(text), 0u, err, sizeof(err))) {
		check(0, err);
	}
}

/* ---------------------------------------------------------------- the archive */

static unsigned long sum_of(const unsigned char *header)
{
	unsigned long sum = 0;
	size_t        at;

	for (at = 0; at < 512u; at++) {
		sum += at >= 148u && at < 156u ? (unsigned long)' ' : header[at];
	}
	return sum;
}

/* One entry of KIND named NAME holding `x`, with a sum that is right. */
static int reads(const char *name, char kind, const char *size)
{
	unsigned char   bytes[2048];
	char            sum[8];
	char            err[NCFG_ERROR_MAX] = "";
	ncfg_snapshot_t set;
	int             ok;

	memset(bytes, 0, sizeof(bytes));
	memcpy(bytes, name, strlen(name));
	memcpy(bytes + 100, "0000644", 7u);
	memcpy(bytes + 124, size, strlen(size));
	bytes[156] = (unsigned char)kind;
	memcpy(bytes + 257, "ustar\0" "00", 8u);
	(void)snprintf(sum, sizeof(sum), "%06lo", sum_of(bytes));
	memcpy(bytes + 148, sum, 7u);
	bytes[155] = ' ';
	bytes[512] = 'x';
	ok = ncfg_snapshot_untar((const char *)bytes, sizeof(bytes), &set, err, sizeof(err));
	if (!ok) {
		printf("    %s: %s\n", name, err);
	}
	ncfg_snapshot_free(&set);
	return ok;
}

static void the_archive(void)
{
	ncfg_snapshot_t set = { NULL, 0 };
	ncfg_snapshot_t back = { NULL, 0 };
	char            err[NCFG_ERROR_MAX] = "";
	char            longer[180];
	char            command[2400];
	char            path[400];
	char           *bytes;
	char           *said;
	size_t          length = 0;

	(void)snprintf(longer, sizeof(longer), "profile/%0100d/lan.conf", 7);
	add(&set, "netcfgd.conf", "global { }\n");
	add(&set, "conf.d/empty.conf", "");
	add(&set, longer, "# a long name\n");
	bytes = ncfg_snapshot_tar(&set, 1767139200, &length, err, sizeof(err));
	check(bytes && ncfg_snapshot_untar(bytes, length, &back, err, sizeof(err)) &&
	    ncfg_snapshot_same(&set, &back), "what is written as an archive reads back the same");
	ncfg_snapshot_free(&back);
	check(bytes && !ncfg_snapshot_untar(bytes, 512u * 2u + 1u, &back, err, sizeof(err)),
	    "one cut short is refused");
	if (bytes) {
		bytes[3] ^= 1;
	}
	check(bytes && !ncfg_snapshot_untar(bytes, length, &back, err, sizeof(err)),
	    "and one with a header that was damaged");
	free(bytes);

	(void)snprintf(path, sizeof(path), "%s/x.tar", base);
	check(ncfg_snapshot_save(path, &set, 1767139200, 0600u, NULL, err, sizeof(err)), "and is a file");
	(void)snprintf(command, sizeof(command), "mkdir %s/out && tar -xf %s -C %s/out && "
	    "grep -q 'long name' %s/out/%s && test ! -s %s/out/conf.d/empty.conf", base, path, base, base,
	    longer, base);
	check(system(command) == 0, "  which `tar` unpacks with no netcfgd there");
	/* Its long names go in an entry of GNU's own, which is refused rather than guessed at. */
	(void)snprintf(command, sizeof(command), "cd %s/out && rm -rf profile && tar -cf ../y.tar .",
	    base);
	(void)snprintf(path, sizeof(path), "%s/y.tar", base);
	check(system(command) == 0 && ncfg_snapshot_load(path, &back, err, sizeof(err)) &&
	    back.count == 2u && ncfg_snapshot_find(&back, "conf.d/empty.conf"), "  and one `tar` packed again is read");
	ncfg_snapshot_free(&back);

	check(reads("conf.d/a.conf", '0', "00000000001"), "a plain file is taken");
	check(!reads("conf.d/../../shadow", '0', "00000000001"), "a name that climbs out is refused");
	check(!reads("/etc/shadow", '0', "00000000001"), "an absolute one is");
	check(!reads("conf.d//a", '0', "00000000001"), "and one with an empty part");
	check(!reads("conf.d/\033[2J", '0', "00000000001"), "and one that would write to a terminal");
	check(!reads("conf.d/a.conf", '2', "00000000000"), "a symbolic link is refused");
	check(!reads("conf.d/a.conf", '1', "00000000000"), "a hard link is");
	check(!reads("conf.d/a.conf", '3', "00000000000"), "a device is");
	check(!reads("conf.d/a.conf", '6', "00000000000"), "a pipe is");
	check(!reads("conf.d/a.conf", 'L', "00000000001"), "and a kind this does not know");
	check(!reads("conf.d/a.conf", '0', "77777777777"), "a size past the end is refused");
	check(!reads("conf.d/a.conf", '0', "9"), "and one that is no number");
	check(!ncfg_snapshot_add(&set, "netcfgd.conf", "", 0u, 0u, err, sizeof(err)),
	    "a name given twice is refused");
	check(!ncfg_snapshot_add(&set, "b", "a\0b", 3u, 0u, err, sizeof(err)), "and a text with a NUL");

	add(&back, "netcfgd.conf", "global { }\n# more\n");
	add(&back, "conf.d/new.conf", "# new\n");
	said = ncfg_snapshot_difference(&back, &set);
	check(said && strstr(said, "conf.d/new.conf would be removed") &&
	    strstr(said, "conf.d/empty.conf would be there again") &&
	    strstr(said, "netcfgd.conf would change\n\t- # more\n") && !strstr(said, "global"),
	    "the difference names each file and gives only the lines that differ");
	free(said);
	ncfg_snapshot_free(&back);
	ncfg_snapshot_free(&set);
}

/* ----------------------------------------------------------- what is taken, and put */

#define LAN "interface eth0 {\n\tconfig = \"192.0.2.2/24\"\n}\n"
#define LAN_NEW "interface eth0 {\n\tconfig = \"192.0.2.3/24\"\n}\n"

static void start_over(void)
{
	char command[1000];

	(void)snprintf(command, sizeof(command), "rm -rf '%s' '%s/state' '%s/undo'", config, run, run);
	if (!config[0] || !run[0] || system(command) != 0) {
		exit(1);
	}
	(void)mkdir(config, 0755);
	put("netcfgd.conf", "# the machine's\n", 0644);
	put("conf.d/lan.conf", LAN, 0600);
	put("profile/office/dns.conf", "# at work\n", 0644);
	put("probe/up", "#!/bin/sh\nexit 0\n", 0755);
	put("secrets/wifi", "NOT-A-REAL-SECRET", 0600);
	put("notes.txt", "nobody's\n", 0644);
}

static void taking(void)
{
	ncfg_snapshot_t set;
	ncfg_buf_t      left_out;
	char            err[NCFG_ERROR_MAX] = "";
	char            text[1200];

	start_over();
	ncfg_buf_init(&left_out, 0);
	check(ncfg_snapshot_take(config, factory, &set, NULL, err, sizeof(err)) && set.count == 4u &&
	    ncfg_snapshot_find(&set, "netcfgd.conf") && ncfg_snapshot_find(&set, "conf.d/lan.conf") &&
	    ncfg_snapshot_find(&set, "profile/office/dns.conf") && ncfg_snapshot_find(&set, "probe/up"),
	    "the configuration, its drop-ins, profiles and probes are taken, and nothing else");
	ncfg_snapshot_free(&set);

	(void)snprintf(text, sizeof(text), "include \"%s/site/a.conf\"\n"
	    "host_list \"near\" {\n\tfile = \"%s/near.txt\"\n}\n"
	    "host_list \"far\" {\n\tfile = \"%s/far.txt\"\n}\n", config, config, base);
	put("netcfgd.conf", text, 0644);
	put("site/a.conf", "# included\n", 0644);
	put("near.txt", "192.0.2.0/24\n", 0644);
	check(ncfg_snapshot_take(config, factory, &set, &left_out, err, sizeof(err)) &&
	    ncfg_snapshot_find(&set, "site/a.conf") && ncfg_snapshot_find(&set, "near.txt") &&
	    !ncfg_snapshot_find(&set, "notes.txt"), "with what it includes and the lists kept with it");
	ncfg_buf_free(&left_out);

	/* The same set tried from its own copy: the include is found there, not here. */
	drop("site/a.conf");
	{
		ncfg_document_t *document = ncfg_snapshot_try(config, factory, base, &set, err, sizeof(err));

		check(document != NULL, "it compiles from the set alone, an absolute include too");
		ncfg_document_free(document);
	}
	add(&set, "stray.txt", "x\n");
	check(!ncfg_snapshot_try(config, factory, base, &set, err, sizeof(err)) &&
	    strstr(err, "nothing in its configuration names it"), "a file nothing names is refused");
	ncfg_snapshot_free(&set);
}

static void refused(const char *file, const char *text, const char *why, const char *what)
{
	ncfg_snapshot_t  set = { NULL, 0 };
	ncfg_document_t *document;
	char             err[NCFG_ERROR_MAX] = "";

	add(&set, file, text);
	document = ncfg_snapshot_try(config, factory, base, &set, err, sizeof(err));
	check(!document && strstr(err, why), what);
	if (!strstr(err, why)) {
		printf("    said: %s\n", err);
	}
	ncfg_document_free(document);
	ncfg_snapshot_free(&set);
}

static void putting(void)
{
	ncfg_snapshot_t now;
	ncfg_snapshot_t then = { NULL, 0 };
	char            err[NCFG_ERROR_MAX] = "";
	char            path[700];
	char            other[700];

	start_over();
	refused("conf.d/lan.conf", "interface eth0 {\n", "etc/conf.d/lan.conf",
	    "one that does not compile is refused, by the name the file would have");
	refused("probe/up", "#!/bin/sh\n", "no configuration", "one with no configuration in it is");
	refused("secrets/wifi", "x", "not a file of a configuration", "one that brings a secret is");

	add(&then, "conf.d/lan.conf", LAN_NEW);
	add(&then, "conf.d/other.conf", "# x\n");
	check(ncfg_snapshot_take(config, factory, &now, NULL, err, sizeof(err)) &&
	    ncfg_snapshot_put(config, &now, &then, NULL, err, sizeof(err)) &&
	    holds("conf.d/lan.conf", LAN_NEW) && holds("conf.d/other.conf", "# x\n") &&
	    holds("netcfgd.conf", NULL) && holds("probe/up", NULL) && !mode_of("profile/office") &&
	    holds("secrets/wifi", "NOT-A-REAL-SECRET") && holds("notes.txt", "nobody's\n"),
	    "put back, what it has is there, what it has not is gone, the rest is let be");
	check(mode_of("conf.d/lan.conf") == 0600 && mode_of("conf.d/other.conf") == 0644,
	    "  and a file keeps who may read it");
	ncfg_snapshot_free(&now);

	start_over();
	(void)snprintf(path, sizeof(path), "%s/conf.d/lan.conf", config);
	(void)snprintf(other, sizeof(other), "%s/lan-elsewhere", base);
	(void)rename(path, other);
	check(symlink(other, path) == 0 && ncfg_snapshot_take(config, factory, &now, NULL, err,
	    sizeof(err)) && !ncfg_snapshot_put(config, &now, &then, NULL, err, sizeof(err)) &&
	    strstr(err, "a link") && holds("netcfgd.conf", "# the machine's\n") &&
	    holds("conf.d/other.conf", NULL), "a file that is a link stops it with nothing changed");
	ncfg_snapshot_free(&now);

	/* The last to be written cannot be: a directory is in its place. */
	start_over();
	(void)ncfg_snapshot_take(config, factory, &now, NULL, err, sizeof(err));
	ncfg_snapshot_free(&then);
	add(&then, "conf.d/lan.conf", LAN_NEW);
	add(&then, "notes.txt/deep", "x\n");
	check(!ncfg_snapshot_put(config, &now, &then, NULL, err, sizeof(err)) &&
	    holds("conf.d/lan.conf", LAN) && holds("netcfgd.conf", "# the machine's\n"),
	    "one that fails on the way takes back what it wrote");
	ncfg_snapshot_free(&now);
	ncfg_snapshot_free(&then);
}

/* ----------------------------------------------------------------- the history */

static void stands(void)
{
	char err[NCFG_ERROR_MAX] = "";

	if (!ncfg_daemon_state_reload(&state, err, sizeof(err))) {
		check(0, err);
	}
	ncfg_history_stood(&state, state.desired);
}

static void the_history(void)
{
	ncfg_history_t  list;
	ncfg_snapshot_t set;
	char            err[NCFG_ERROR_MAX] = "";
	char            text[700];
	unsigned        at;

	start_over();
	ncfg_history_list(run, &list);
	check(list.count == 0u, "with nothing kept there is an empty list");
	(void)snprintf(state.changed_by, sizeof(state.changed_by), "al");
	stands();
	ncfg_history_list(run, &list);
	check(list.count == 1u && list.at[0].number == 1u && strcmp(list.at[0].who, "al") == 0,
	    "a configuration that stands is kept, with who changed it");
	stands();
	ncfg_history_list(run, &list);
	check(list.count == 1u, "  and the same again is not written again");
	put("netcfgd.conf", "# the machine's, edited\n", 0644);
	stands();
	ncfg_history_list(run, &list);
	check(list.count == 2u && list.at[0].number == 2u && !list.at[0].who[0],
	    "an edit by hand is kept as nobody's");

	(void)ncfg_daemon_state_reload(&state, err, sizeof(err));
	put("conf.d/lan.conf", LAN_NEW, 0644);
	ncfg_history_stood(&state, state.desired);
	ncfg_history_list(run, &list);
	check(list.count == 2u, "one edited since it was applied has not stood, and is not kept");

	check(ncfg_history_read(run, 1u, &set, err, sizeof(err)) &&
	    ncfg_snapshot_find(&set, "conf.d/lan.conf") && !ncfg_snapshot_find(&set, "secrets/wifi"),
	    "one is read back by its number, with no secret in it");
	ncfg_snapshot_free(&set);
	check(!ncfg_history_read(run, 9u, &set, err, sizeof(err)), "and one never kept is refused");

	for (at = 0; at < NCFG_HISTORY_KEPT + 3u; at++) {
		(void)snprintf(text, sizeof(text), "# edit %u\n", at);
		put("netcfgd.conf", text, 0644);
		stands();
	}
	ncfg_history_list(run, &list);
	check(list.count == NCFG_HISTORY_KEPT && list.at[0].number == NCFG_HISTORY_KEPT + 5u &&
	    list.at[list.count - 1u].number == 6u, "only so many are kept, and a number is never reused");

	/* A directory that cannot be written costs the change nothing. */
	(void)snprintf(text, sizeof(text), "rm -rf '%s/state' && : > '%s/state'", run, run);
	check(system(text) == 0, "with no room to keep any");
	stands();
	check(state.desired != NULL, "  the change stands all the same");
}

/* ------------------------------------------------- what is asked, and by whom */

static int ask(ncfg_proto_request_t *request, uid_t uid, ncfg_arrival_t arrival, char *err,
    size_t err_size)
{
	ncfg_peer_t peer;
	ncfg_buf_t  out;
	int         ok;

	memset(&peer, 0, sizeof(peer));
	peer.uid = uid;
	err[0] = '\0';
	ncfg_buf_init(&out, NCFG_PROTO_MAX_LINE);
	ok = ncfg_main_answer(&desk, request, &peer, arrival, &out, err, err_size);
	ncfg_buf_free(&out);
	return ok;
}

static int restore(const char *file, const char *text, uid_t uid, ncfg_arrival_t arrival, char *err,
    size_t err_size)
{
	/* What start_over made, but for FILE, which holds TEXT, or is not there for NULL. */
	ncfg_proto_snapshot_file_t files[6];
	static const char *const   had[][2] = { { "netcfgd.conf", "# the machine's\n" },
		{ "conf.d/lan.conf", LAN }, { "profile/office/dns.conf", "# at work\n" },
		{ "probe/up", "#!/bin/sh\nexit 0\n" } };
	ncfg_proto_request_t       request;
	size_t                     at;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_RESTORE;
	for (at = 0; at < 4u; at++) {
		if (strcmp(had[at][0], file) != 0) {
			files[request.u.restore.file_count].file = ncfg_proto_str(had[at][0]);
			files[request.u.restore.file_count++].text = ncfg_proto_str(had[at][1]);
		}
	}
	if (text) {
		files[request.u.restore.file_count].file = ncfg_proto_str(file);
		files[request.u.restore.file_count++].text = ncfg_proto_str(text);
	}
	request.u.restore.files = files;
	return ask(&request, uid, arrival, err, err_size);
}

#define HOOK "interface eth0 {\n\tconfig = \"192.0.2.2/24\"\n\tpost_up {\n\t\ttrue\n\t}\n}\n"

static void who_may(void)
{
	ncfg_proto_request_t request;
	char                 err[NCFG_ERROR_MAX];

	start_over();
	check(!restore("conf.d/lan.conf", HOOK, 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)) &&
	    strstr(err, "uid 0") && holds("conf.d/lan.conf", LAN),
	    "the admin tier without uid 0 cannot restore a hook");
	check(!restore("conf.d/lan.conf", HOOK, 0, NCFG_ARRIVED_REMOTE, err, sizeof(err)) &&
	    holds("conf.d/lan.conf", LAN), "nor can another host, whatever its agent's uid");
	check(!restore("probe/up", "#!/bin/sh\nid\n", 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)) &&
	    holds("probe/up", "#!/bin/sh\nexit 0\n"), "nor change a probe, which runs as root");
	check(!restore("probe/up", NULL, 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)) &&
	    holds("probe/up", "#!/bin/sh\nexit 0\n"), "nor take one away");
	check(!restore("profile/office/dns.conf", HOOK, 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)),
	    "nor hide a hook in a profile nobody has chosen");
	check(!restore("profile/office/dns.conf", "interface {{{", 1000, NCFG_ARRIVED_LOCAL, err,
	    sizeof(err)) && holds("profile/office/dns.conf", "# at work\n"),
	    "nor leave one there that does not parse");
	put("netcfgd.conf", HOOK, 0644);
	check(!restore("netcfgd.conf", "# none\n", 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)) &&
	    holds("netcfgd.conf", HOOK), "nor take out of netcfgd.conf what uid 0 put in it");
	put("netcfgd.conf", "# the machine's\n", 0644);
	check(restore("conf.d/lan.conf", LAN_NEW, 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)) &&
	    holds("conf.d/lan.conf", LAN_NEW), "an address it may, as by config_put");
	check(state.changed_by[0] != '\0' && state.guard_pending, "  and it is somebody's change");
	ncfg_guard_undo(&state);

	start_over();
	check(restore("conf.d/lan.conf", HOOK, 0, NCFG_ARRIVED_LOCAL, err, sizeof(err)) &&
	    holds("conf.d/lan.conf", HOOK), "uid 0 here restores all of it");
	ncfg_guard_undo(&state);

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_SNAPSHOT;
	check(ask(&request, 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)),
	    "a configuration everybody may read is shown to who may view");
	put("profile/office/dns.conf", "# closed\n", 0600);
	check(!ask(&request, 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)) && strstr(err, "profile/office") &&
	    !ask(&request, 0, NCFG_ARRIVED_REMOTE, err, sizeof(err)),
	    "one with a file closed to them is not, nor to another host");
	check(ask(&request, 0, NCFG_ARRIVED_LOCAL, err, sizeof(err)), "  and is to uid 0 here");
	stands();
	request.u.snapshot.present = 1;
	request.u.snapshot.value = 1;
	check(!ask(&request, 1000, NCFG_ARRIVED_LOCAL, err, sizeof(err)) && strstr(err, "profile/office"),
	    "  one kept of it as little");
	request.u.snapshot.value = -1;
	check(!ask(&request, 0, NCFG_ARRIVED_LOCAL, err, sizeof(err)), "and there is no number -1");

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_RESTORE;
	request.u.restore.number.present = 1;
	request.u.restore.number.value = 1;
	request.u.restore.confirm.present = 1;
	request.u.restore.confirm.value = 60;
	put("conf.d/lan.conf", LAN_NEW, 0644);
	check(!ask(&request, 0, NCFG_ARRIVED_LOCAL, err, sizeof(err)) && holds("conf.d/lan.conf", LAN_NEW),
	    "a window that cannot be opened leaves the restore undone");
}

/* A request that writes several files is one change, and one of the history. */
static void several_files_are_one_change(void)
{
	static const char radio[] = "{\"links\":["
	    "{\"name\":\"eth0\",\"index\":1,\"kind\":\"\",\"wireless\":false,\"up\":true,"
	    "\"carrier\":true,\"mtu\":1500,\"offloads\":[],\"ownership\":\"unknown\","
	    "\"private_key_loaded\":false},"
	    "{\"name\":\"wlan0\",\"index\":2,\"kind\":\"\",\"wireless\":true,\"access_point\":true,"
	    "\"up\":true,\"carrier\":true,\"mtu\":1500,\"offloads\":[],\"ownership\":\"unknown\","
	    "\"private_key_loaded\":false}],"
	    "\"routes\":[{\"interface\":\"eth0\",\"destination\":\"default\",\"via\":\"192.0.2.1\","
	    "\"metric\":100,\"ownership\":\"unknown\"}]}";
	ncfg_proto_request_t request;
	ncfg_history_t       list;
	ncfg_snapshot_t      now;
	char                 err[NCFG_ERROR_MAX] = "";

	start_over();
	/* As netcfgd writes it: a block written by hand is not changed for this. */
	drop("conf.d/lan.conf");
	put("conf.d/interface-eth0.conf", LAN, 0600);
	stands();
	ncfg_observed_free(state.observed);
	state.observed = ncfg_observed_read(radio, strlen(radio), err, sizeof(err));
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_SHARE;
	request.u.wifi_share.name = ncfg_proto_str("Our guests");
	request.u.wifi_share.passphrase = ncfg_proto_str("NOT-A-REAL-SECRET");
	request.u.wifi_share.guests = 1;
	check(ask(&request, 0, NCFG_ARRIVED_LOCAL, err, sizeof(err)), "the internet is shared over wifi");
	if (err[0]) {
		printf("    %s\n", err);
	}
	ncfg_history_stood(&state, state.desired);
	ncfg_history_list(run, &list);
	check(ncfg_snapshot_take(config, factory, &now, NULL, err, sizeof(err)) && now.count > 5u &&
	    list.count == 2u && list.at[0].who[0] != '\0',
	    "  whose several files are one change of the history, and somebody's");
	ncfg_snapshot_free(&now);
	ncfg_guard_undo(&state);
	check(ncfg_snapshot_take(config, factory, &now, NULL, err, sizeof(err)) && now.count == 4u,
	    "  and are undone together");
	ncfg_snapshot_free(&now);
}

/* A window closing unconfirmed: every file goes back, not only the drop-ins. */
static void a_window_puts_all_of_it_back(void)
{
	ncfg_proto_request_t request;
	char                 err[NCFG_ERROR_MAX];
	char                 path[700];

	start_over();
	stands();
	put("netcfgd.conf", "# yesterday's mistake\n", 0644);
	put("profile/home/dns.conf", "# at home\n", 0600);
	put("conf.d/extra.conf", "# extra\n", 0644);
	drop("probe/up");
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_RESTORE;
	request.u.restore.number.present = 1;
	request.u.restore.number.value = 1;
	check(ask(&request, 0, NCFG_ARRIVED_LOCAL, err, sizeof(err)) &&
	    holds("netcfgd.conf", "# the machine's\n") && holds("conf.d/extra.conf", NULL) &&
	    holds("probe/up", "#!/bin/sh\nexit 0\n") && holds("profile/home/dns.conf", NULL) &&
	    mode_of("probe/up") == 0755, "restored by number, all of it is as it was");
	/* And a drop-in changed in the same window, which the whole covers. */
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str("lan");
	request.u.put.text = ncfg_proto_str(LAN_NEW);
	request.u.put.replace = 1;
	check(ask(&request, 0, NCFG_ARRIVED_LOCAL, err, sizeof(err)), "a change after it, in its window");
	ncfg_guard_undo(&state);
	check(holds("netcfgd.conf", "# yesterday's mistake\n") && holds("conf.d/extra.conf", "# extra\n") &&
	    holds("profile/home/dns.conf", "# at home\n") && holds("probe/up", NULL) &&
	    holds("conf.d/lan.conf", LAN), "undone, every file is what it was before the restore");
	check(mode_of("profile/home/dns.conf") == 0600, "  one that was closed is closed");
	(void)snprintf(path, sizeof(path), "%s/undo", run);
	check(access(path, F_OK) != 0, "  and nothing is left of it");
}

int main(void)
{
	char err[NCFG_ERROR_MAX] = "";

	ncfg_log_accept(NCFG_LOG_CRITICAL);
	(void)umask(022);
	(void)unsetenv("NCFG_STATE_DIR");
	(void)snprintf(base, sizeof(base), "%s", testdir_make("snapshot"));
	(void)snprintf(config, sizeof(config), "%s/etc", base);
	(void)snprintf(factory, sizeof(factory), "%s/factory", base);
	(void)snprintf(run, sizeof(run), "%s/run", base);
	(void)mkdir(config, 0755);
	(void)mkdir(factory, 0755);
	(void)mkdir(run, 0755);
	if (!ncfg_daemon_state_init(&state, factory, config, run, err, sizeof(err))) {
		printf("could not hold a daemon state: %s\n", err);
		return 1;
	}
	memset(&desk, 0, sizeof(desk));
	desk.state = &state;
	desk.where.ctrl_dir = base;
	desk.where.class_net = base;
	desk.where.run_dir = run;
	desk.secrets_dir = config;
	desk.certs_dir = run;
	desk.config_dir = config;
	desk.factory_dir = factory;

	the_archive();
	taking();
	putting();
	the_history();
	who_may();
	several_files_are_one_change();
	a_window_puts_all_of_it_back();

	ncfg_daemon_state_free(&state);
	testdir_remove(testdir_path);
	printf("snapshot_test: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
