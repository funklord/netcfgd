/*
 * pair.c -- `ncfg pair`: draw a one-use code a device joins this host's estate by
 * (doc/journal.md 10.722, 10.723).
 *
 * The terminal displays and the phone scans, and nothing goes back by hand:
 * fuzznet's invite (its sec 896) carries the device's key home over the network.
 * The code says where this host is, so the host's own address is set first.
 * `list` and `revoke` are the other end of that: what is let in can be put out.
 * `confirm` draws one that holds whoever scans it until the person here says yes;
 * a scanned code is otherwise enough, as the holder settled in fuzznet's sec 896.
 *
 * Asked of the daemon's fuzznet socket, whose verbs are its own user's, so this
 * is root's on a machine, as the node's trust is not grantable (fuzznet's
 * `node/permit.h`).
 */
#include "cli_internal.h"
#include "ncfg/base.h"
#include "ncfg/node.h"
#include "ncfg/state.h"
#include "subcommand_internal.h"
#include "ncfg_fuzznet.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <unistd.h>

/* The quiet zone the standard asks for, in modules. */
#define PAIR_QUIET 4u

/* How long a code stands, in seconds: fuzznet's own default, said so that the
 * wait and the sentence are the code's. */
#define PAIR_LIFE 600u

/* Whether module (x, y), quiet zone included, is dark. */
static int dark(const uint8_t *modules, size_t size, size_t x, size_t y)
{
	if (x < PAIR_QUIET || y < PAIR_QUIET || x >= size + PAIR_QUIET || y >= size + PAIR_QUIET) {
		return 0;
	}
	return modules[(y - PAIR_QUIET) * size + (x - PAIR_QUIET)] != 0;
}

/*
 * Two rows of modules to a line of half blocks, or a card's code is taller than
 * a terminal. **The colours are said, black on white**: on a dark terminal these
 * characters would otherwise be light on dark, an inverted code, which quirc does
 * not read.
 */
void ncfg_cli_pair_draw(FILE *out, const uint8_t *modules, size_t size)
{
	const size_t side = size + 2u * PAIR_QUIET;

	for (size_t y = 0; y < side; y += 2u) {
		fputs("\033[30;47m", out);
		for (size_t x = 0; x < side; x++) {
			int top = dark(modules, size, x, y);
			int bottom = y + 1u < side && dark(modules, size, x, y + 1u);

			fputs(top ? (bottom ? "\xe2\x96\x88" : "\xe2\x96\x80")
			          : (bottom ? "\xe2\x96\x84" : " "),
			    out);
		}
		fputs("\033[0m\n", out);
	}
}

/* Whether something holds netcfgd's port: binding it is the question that needs
 * no privilege and no second opinion on what the config said at the start. A
 * dual-stack socket, so it meets a holder of either family. */
int ncfg_cli_port_is_served(void)
{
	struct sockaddr_in6 here;
	int                 fd = socket(AF_INET6, SOCK_DGRAM, 0);
	int                 held;

	if (fd < 0) {
		return 1; /* no way to look, so the node's own answer decides */
	}
	memset(&here, 0, sizeof(here));
	here.sin6_family = AF_INET6;
	here.sin6_port = htons(NCFG_FUZZNET_PORT);
	held = bind(fd, (struct sockaddr *)&here, sizeof(here)) != 0 && errno == EADDRINUSE;
	close(fd);
	return held;
}

/*
 * The firewall somebody else loaded, where it drops what it was not told of:
 * a join is a datagram to this port, and one dropped is silence at both ends.
 * netcfgd cannot read whether a rule there lets it in, so this says what to
 * look for rather than that anything is wrong. Its own firewall is the
 * plan's to warn of. From the daemon's record, as this is asked of the daemon.
 */
void ncfg_cli_note_firewall(const char *run_dir)
{
	char             path[NCFG_CLI_TEXT_MAX + 32];
	char            *text = NULL;
	size_t           room = 0;
	FILE            *file;
	ncfg_observed_t *observed = NULL;

	(void)snprintf(path, sizeof(path), "%s/observed.json", run_dir);
	file = fopen(path, "re");
	if (!file) {
		return;
	}
	/* One document, read to its end: there is no NUL in it to stop at. */
	if (getdelim(&text, &room, '\0', file) > 0) {
		observed = ncfg_observed_read(text, strlen(text), NULL, 0);
	}
	free(text);
	(void)fclose(file);
	if (observed) {
		ncfg_cli_pair_firewall_notes(stdout, observed, NCFG_FUZZNET_PORT);
	}
	ncfg_observed_free(observed);
}

/* Whether legacy iptables, by its saved lines, drops a datagram to `port`:
 * its filter table's INPUT policy drops, and no INPUT rule names the port.
 * A rule naming it is taken as letting it in -- what it matches besides is
 * the operator's (a LAN-only source, as the ml350's). */
static int legacy_drops(char **lines, size_t count, unsigned port)
{
	char   word[32];
	int    filter = 0;
	int    drops = 0;
	size_t at;

	(void)snprintf(word, sizeof(word), "%u", port);
	for (at = 0; at < count; at++) {
		const char *line = lines[at];

		if (line[0] == '*') {
			filter = strcmp(line, "*filter") == 0;
		} else if (filter && strcmp(line, ":INPUT DROP") == 0) {
			drops = 1;
		} else if (filter && strncmp(line, "-A INPUT ", 9) == 0 && strstr(line, word) &&
		           strstr(line, "-j ACCEPT")) {
			return 0;
		}
	}
	return drops;
}

void ncfg_cli_pair_firewall_notes(FILE *out, const ncfg_observed_t *observed, unsigned port)
{
	for (size_t at = 0; observed && at < observed->input_dropper_count; at++) {
		const char *one = observed->input_droppers[at];
		const int   six = strncmp(one, "ip6 ", 4) == 0;

		fprintf(out, "This machine's firewall (%s) drops what no rule of its accepts, and this\n"
		             "comes in on UDP port %u. If none lets it in:\n"
		             "  %s -I INPUT -p udp --dport %u -j ACCEPT\n", one, port,
		    six ? "ip6tables" : "iptables", port);
	}
	/* Legacy iptables, which nftables cannot see (10.1034): what dropped
	 * the ml350's and dl180g6-03's joins on 2026-12-14 while this said
	 * nothing. */
	if (observed && legacy_drops(observed->iptables_legacy, observed->iptables_legacy_count, port)) {
		fprintf(out, "This machine's legacy iptables drops what its filter INPUT does not accept,\n"
		             "and no INPUT rule there names UDP port %u, which this comes in on. To let it\n"
		             "in from the LAN, and keep it at the next boot where iptables-persistent loads\n"
		             "/etc/iptables/rules.v4:\n"
		             "  iptables -I INPUT -s LAN/PREFIX -p udp --dport %u -j ACCEPT\n", port, port);
	}
	if (observed &&
	    legacy_drops(observed->ip6tables_legacy, observed->ip6tables_legacy_count, port)) {
		fprintf(out, "Its legacy ip6tables drops it the same way:\n"
		             "  ip6tables -I INPUT -p udp --dport %u -j ACCEPT\n", port);
	}
}

static int ask_node(const char *socket_path, const char *line, char *reply, size_t size,
    char *err, size_t err_size)
{
	char why[NCFG_ERROR_MAX];
	int  silent = 0;

	if (!ncfg_fuzznet_ask(socket_path, line, reply, size, 5000, &silent, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "netcfgd's node did not answer: %s", why);
		return 0;
	}
	return 1;
}

/* Say at the node that this machine is found at ADDRESS, as a code has to. */
static int publish_address(const char *socket_path, const char *address, char *err,
    size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[2048];

	/* Beside it, so that the daemon may move it when this machine does. */
	(void)snprintf(line, sizeof(line), "set setting host netcfgd/address %s", address);
	(void)ask_node(socket_path, line, reply, sizeof(reply), NULL, 0);
	(void)snprintf(line, sizeof(line), "set setting host net/address %s %u", address,
	    NCFG_FUZZNET_PORT);
	if (!ask_node(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok", 2) != 0) {
		ncfg_error_set(err, err_size, "netcfgd's node refused its address: %s", reply);
		return 0;
	}
	return 1;
}

int ncfg_cli_have_address(const char *socket_path, char *err, size_t err_size)
{
	char address[64];
	char reply[2048];

	if (!ask_node(socket_path, "get setting host net/address", reply, sizeof(reply), err,
	        err_size)) {
		return 0;
	}
	/* One there is the daemon's to keep, or somebody's own words. */
	if (strncmp(reply, "ok ", 3) == 0 && strncmp(reply, "ok absent", 9) != 0) {
		return 1;
	}
	if (!ncfg_node_outward_address(address, sizeof(address))) {
		ncfg_error_set(err, err_size,
		    "this machine has no route out, so a code could say nowhere to reach it");
		return 0;
	}
	return publish_address(socket_path, address, err, err_size);
}

/* How many members this node has, or -1 where it does not say. */
static long members_of(const char *socket_path)
{
	char  reply[256];
	char  why[NCFG_ERROR_MAX];
	int   silent = 0;
	char *end = NULL;
	long  total;

	if (!ncfg_fuzznet_ask(socket_path, "list peer", reply, sizeof(reply), 2000, &silent, why,
	        sizeof(why)) ||
	    strncmp(reply, "ok ", 3) != 0) {
		return -1;
	}
	total = strtol(reply + 3, &end, 10);
	return end == reply + 3 ? -1 : total;
}

/*
 * `ncfg pair open`: the one step somebody who does not know what `remote` is can
 * take (10.726). What it does is plain in the file it leaves, `conf.d/remote.conf`,
 * and undone by removing that. Only a machine's own daemon is restarted: the tiers
 * and the port are read at the start, and a run directory of somebody's test is not
 * this machine's service. By systemd where it runs, and otherwise by the init
 * script, which procd, OpenRC and sysvinit all answer `restart` to -- a router,
 * the appliance pairing is for, has no systemd (10.847).
 */
static int pair_open(const ncfg_cli_options_t *options, const char *run_dir, char *err,
    size_t err_size)
{
	static const char text[] = "# `ncfg pair open`: devices of this machine's estate may read\n"
	                           "# and change its network. Remove this file to close it again.\n"
	                           "# `root` includes reading: the tiers nest (0327).\n"
	                           "global {\n\tremote {\n\t\troot = true\n\t}\n}\n";
	ncfg_cli_wrote_t  wrote = { 0, 0, NULL, NULL };
	int               ok = ncfg_cli_put_text("remote", text, 1, "`remote`", options, &wrote, err,
	                       err_size);

	ncfg_cli_wrote_free(&wrote);
	if (!ok) {
		return 0;
	}
	if (strcmp(run_dir, NCFG_RUN_DIR_DEFAULT) == 0 && geteuid() == 0) {
		const char *restart = NULL;

		if (access("/run/systemd/system", F_OK) == 0) {
			restart = "systemctl restart netcfgd";
		} else if (access("/etc/init.d/netcfgd", X_OK) == 0) {
			restart = "/etc/init.d/netcfgd restart";
		}
		if (!restart) {
			puts("Open, once netcfgd restarts: it reads this at its start.");
			return 1;
		}
		if (system(restart) != 0) {
			ncfg_error_set(err, err_size, "opened, but `%s` failed: restart it, then "
			                              "`ncfg pair`", restart);
			return 0;
		}
		puts("Open. Devices of this machine's estate may read and change its network.");
		ncfg_cli_note_firewall(run_dir);
		return 1;
	}
	puts("Open, once netcfgd restarts: it reads this at its start.");
	return 1;
}

static const char *pair_cell(const void *list, size_t row, size_t key)
{
	const char (*keys)[NCFG_FUZZNET_KEY_TEXT] = list;

	(void)key;
	return keys[row];
}

/* The devices and other hosts this node serves, one key a line. */
static int pair_list(const char *socket_path, int json, char *err, size_t err_size)
{
	static char keys[4096][NCFG_FUZZNET_KEY_TEXT];
	size_t      total = 0;

	if (!ncfg_fuzznet_members(socket_path, keys, sizeof(keys) / sizeof(keys[0]), &total, err,
	        err_size)) {
		return 0;
	}
	if (json) {
		static const char *const names[] = { "host" };

		return ncfg_cli_say_rows("the devices this host serves", names, 1u, total, pair_cell, keys,
		    err, err_size);
	}
	for (size_t at = 0; at < total; at++) {
		puts(keys[at]);
	}
	return 1;
}

/*
 * A stolen phone is a capability to revoke (gui/project.md section 6): the signed
 * act first, which outlives the pairing and travels the estate, and then the
 * pairing, so its next frame finds no session here either.
 */
static int pair_revoke(const char *socket_path, const char *key, char *err, size_t err_size)
{
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char reply[256];
	int  wrote = 0;

	for (const char *at = key; *at; at++) {
		if (!((*at >= '0' && *at <= '9') || (*at >= 'a' && *at <= 'f'))) {
			wrote = -1;
			break;
		}
		wrote++;
	}
	if (wrote != 64) {
		ncfg_error_set(err, err_size, "a device is its key: 64 lower-case hex digits, as "
		                              "`ncfg pair list` gives them");
		return 0;
	}
	(void)snprintf(line, sizeof(line), "revoke peer %s", key);
	if (!ask_node(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok", 2) != 0) {
		ncfg_error_set(err, err_size, "netcfgd's node would not revoke it: %s", reply);
		return 0;
	}
	(void)snprintf(line, sizeof(line), "remove peer %s", key);
	if (!ask_node(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok", 2) != 0) {
		ncfg_error_set(err, err_size, "revoked, but its pairing stands: %s", reply);
		return 0;
	}
	puts("Revoked. It reaches nothing here again.");
	return 1;
}

/*
 * A device waiting on the person at this terminal (fuzznet's `list invite`): 1 let in,
 * 0 nobody waiting, -1 turned away or not answerable, said in `err`. The key is all
 * there is to show. Anything but yes turns it away, end of input included.
 */
static int pair_ask_person(const char *socket_path, char *err, size_t err_size)
{
	char reply[2048];
	char line[NCFG_FUZZNET_REQUEST_MAX];
	char answer[16];
	char key[NCFG_FUZZNET_KEY_TEXT];
	int  yes;

	if (!ask_node(socket_path, "list invite", reply, sizeof(reply), err, err_size)) {
		return -1;
	}
	if (sscanf(reply, "ok %*u %64[0-9a-f]", key) != 1 || strlen(key) != 64u) {
		return 0;
	}
	printf("A device asks to join: %s\nLet it in? [y/N] ", key);
	(void)fflush(stdout);
	yes = fgets(answer, sizeof(answer), stdin) && (answer[0] == 'y' || answer[0] == 'Y');
	(void)snprintf(line, sizeof(line), "%s invite %s", yes ? "grant" : "remove", key);
	if (!ask_node(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return -1;
	}
	if (strncmp(reply, "ok", 2) != 0) {
		ncfg_error_set(err, err_size, "netcfgd's node would not say so: %s", reply);
		return -1;
	}
	if (!yes) {
		ncfg_error_set(err, err_size, "turned away, and that code is spent");
		return -1;
	}
	return 1;
}

/*
 * `ncfg pair join CODE`, or `-` to read it from stdin: this machine joins the
 * estate an owner's invite is from (0320). The code goes in rather than out,
 * which is what a machine with no screen and no camera can do: the owner's
 * phone or desktop makes it, and it reaches this machine by whatever carrier
 * the appliance has -- a file written into the image at flash time, a paste
 * over SSH. Done when the node's root has moved to the owner's; the node
 * starts itself again in place to get there, and netcfgd stays up.
 */
static int pair_join(const char *socket_path, const char *given, char *err, size_t err_size)
{
	char   code[300];
	char   line[NCFG_FUZZNET_REQUEST_MAX];
	char   reply[2048];
	char   before[2048];
	size_t length;
	int    waited;

	if (strcmp(given, "-") == 0) {
		if (!fgets(code, sizeof(code), stdin)) {
			ncfg_error_set(err, err_size, "no code on stdin");
			return 0;
		}
	} else {
		(void)snprintf(code, sizeof(code), "%s", given);
	}
	length = strcspn(code, " \t\r\n");
	code[length] = '\0';
	if (strncmp(code, "FZI1:", 5) != 0 || length > 256u) {
		ncfg_error_set(err, err_size, "that is not an invite: one reads `FZI1:` and about 150 "
		                              "characters more");
		return 0;
	}
	if (!ncfg_cli_port_is_served()) {
		ncfg_error_set(err, err_size,
		    "this machine is not open to its estate, so a join has no port to ask from: "
		    "`ncfg pair open`, or `remote { view = true }` in the `global` block, and "
		    "restart netcfgd");
		return 0;
	}
	if (!ask_node(socket_path, "list root", before, sizeof(before), err, err_size)) {
		return 0;
	}
	(void)snprintf(line, sizeof(line), "add join %s", code);
	if (!ask_node(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok", 2) != 0) {
		ncfg_error_set(err, err_size, "netcfgd's node would not ask with that code: %s", reply);
		return 0;
	}
	/* The node asks for up to fifteen minutes; two are plenty on a LAN, and a
	 * code that is not answered by then is spent or its host is away. */
	for (waited = 0; waited < 120; waited++) {
		char         now[2048];
		struct timespec second = { 1, 0 };

		(void)nanosleep(&second, NULL);
		if (ask_node(socket_path, "list root", now, sizeof(now), NULL, 0) &&
		    strncmp(now, "ok", 2) == 0 && strcmp(now, before) != 0) {
			const char *root = strrchr(now, ' ');

			printf("joined the estate rooted at %s\n", root ? root + 1 : now + 3);
			return 1;
		}
	}
	ncfg_error_set(err, err_size, "no answer to the code in two minutes: its host may be "
	                              "unreachable from here, or the code spent or out of time");
	return 0;
}

int ncfg_cli_pair(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	static uint8_t modules[32768];
	char           run_dir[NCFG_CLI_TEXT_MAX];
	char           socket_path[1100];
	char           address[64];
	char           line[NCFG_FUZZNET_REQUEST_MAX];
	char           reply[2048];
	size_t         size = 0;
	long           before;
	int            confirm;
	int            answered = 0;

	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (!ncfg_fuzznet_daemon_socket(run_dir, socket_path, sizeof(socket_path))) {
		ncfg_error_set(err, err_size, "the daemon's fuzznet socket path does not fit");
		return 0;
	}
	if (count == 1u && strcmp(positional[0], "list") == 0) {
		return pair_list(socket_path, options->json, err, err_size);
	}
	if (count == 1u && strcmp(positional[0], "open") == 0) {
		return pair_open(options, run_dir, err, err_size);
	}
	if (count == 2u && strcmp(positional[0], "revoke") == 0) {
		return pair_revoke(socket_path, positional[1], err, err_size);
	}
	if (count == 2u && strcmp(positional[0], "join") == 0) {
		return pair_join(socket_path, positional[1], err, err_size);
	}
	confirm = count == 1u && strcmp(positional[0], "confirm") == 0;
	if (count != 0u && !confirm) {
		ncfg_error_set(err, err_size, "`ncfg pair` draws a code, and `confirm` one that asks "
		                              "you first; `join CODE` joins an owner's estate with "
		                              "theirs; `open`, `list` and `revoke KEY` are the rest "
		                              "of it");
		return 0;
	}
	if (!ncfg_cli_port_is_served()) {
		ncfg_error_set(err, err_size,
		    "this machine is not open to devices: `ncfg pair open` opens it, or write "
		    "`remote { root = true }` in the `global` block yourself and "
		    "restart netcfgd");
		return 0;
	}
	if (!ncfg_node_outward_address(address, sizeof(address))) {
		ncfg_error_set(err, err_size,
		    "this machine has no route out, so a code could say nowhere to reach it");
		return 0;
	}
	if (!publish_address(socket_path, address, err, err_size)) {
		return 0;
	}
	before = members_of(socket_path);
	/* With no word, the host setting `invite/confirm` says, which fuzznet leaves off. */
	(void)snprintf(line, sizeof(line), "add invite delegable %s%u", confirm ? "confirm " : "",
	    PAIR_LIFE);
	if (!ask_node(socket_path, line, reply, sizeof(reply), err, err_size)) {
		return 0;
	}
	if (strncmp(reply, "ok ", 3) != 0) {
		ncfg_error_set(err, err_size, "netcfgd's node would not make a code: %s", reply);
		return 0;
	}
	if (!ncfg_node_qr(reply + 3, modules, sizeof(modules), &size)) {
		ncfg_error_set(err, err_size, "the code would not fit");
		return 0;
	}
	ncfg_cli_pair_draw(stdout, modules, size);
	printf("\nTo manage this machine from a phone, scan this with the netcfgd app; from another\n"
	       "computer, run there as yourself `ncfg join` with the line below. To manage another\n"
	       "machine together with this one, run there `sudo ncfg pair join` with it instead.\n"
	       "It works once, for %u minutes, and %s.\n"
	       "It reaches this machine at %s, port %u.\n\n%s\n\n",
	    PAIR_LIFE / 60u,
	    confirm ? "you will be asked here before anybody who scans it joins"
	            : "whoever scans it may join, so show it to nobody else",
	    address, NCFG_FUZZNET_PORT, reply + 3);
	ncfg_cli_note_firewall(run_dir);
	(void)fflush(stdout);
	for (unsigned waited = 0; waited < PAIR_LIFE; waited++) {
		long now = members_of(socket_path);

		if (now > before && before >= 0) {
			puts("A device joined. `ncfg pair list` shows it, and `ncfg pair revoke KEY` "
			     "takes it back.");
			return 1;
		}
		/* Asked with no `confirm` too, as the host setting may have said so. */
		if (!answered) {
			int said = pair_ask_person(socket_path, err, err_size);

			if (said < 0) {
				return 0;
			}
			answered = said;
		}
		sleep(1);
	}
	ncfg_error_set(err, err_size, "nobody scanned it, and the code has run out");
	return 0;
}
