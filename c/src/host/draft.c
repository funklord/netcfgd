/*
 * draft.c -- `ncfg draft`'s text, from an observation. draft.h says why.
 */
#include "ncfg/draft.h"

#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/radio.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* rtnetlink's, by number: route protocols and the tables that are nobody's
 * policy, and `IFA_PROTO` for an address a router advertised. */
#define ROUTE_KERNEL    2
#define ROUTE_BOOT      3
#define ROUTE_STATIC    4
#define ROUTE_OURS      110
#define TABLE_MAIN      254
#define ADDRESS_FROM_RA 2

/* What a bridge has where nobody said otherwise. */
#define BRIDGE_PRIORITY      32768
#define BRIDGE_FORWARD_DELAY 15
#define BRIDGE_HELLO_TIME    2
#define BRIDGE_MAX_AGE       20
#define BRIDGE_AGEING_TIME   300

#define ETHERNET_MTU 1500

static int begins(const char *text, const char *with)
{
	return strncmp(text, with, strlen(with)) == 0;
}

/* Whether the link is a card: `/sys/class/net/NAME/device`. One the kernel
 * shows nothing of, as in a test, is taken for what it is called. */
static int is_hardware(const char *name)
{
	const char *root = getenv(NCFG_RADIO_CLASS_NET_ENV);
	char        path[512];

	root = root && root[0] ? root : "/sys/class/net";
	(void)snprintf(path, sizeof(path), "%s/%s", root, name);
	if (access(path, F_OK) != 0) {
		return 1;
	}
	(void)snprintf(path, sizeof(path), "%s/%s/device", root, name);
	return access(path, F_OK) == 0;
}

static int is_kind(const ncfg_observed_link_t *link, const char *kind)
{
	return strcmp(link->kind ? link->kind : "", kind) == 0;
}

/* ------------------------------------------------------------------------ *
 * The facts
 * ------------------------------------------------------------------------ */

static size_t read_small(const char *path, char *out, size_t out_size)
{
	FILE  *file = fopen(path, "re");
	size_t got = 0;

	if (file) {
		got = fread(out, 1, out_size - 1u, file);
		(void)fclose(file);
	}
	out[got] = '\0';
	return got;
}

/* Whether PID is in this program's network namespace: a container's DHCP
 * client names an `eth0` that is not this machine's. Unreadable is yes. */
static int same_namespace(const char *proc_root, const char *pid)
{
	char    path[512], ours[64], theirs[64];
	ssize_t our_length, their_length;

	(void)snprintf(path, sizeof(path), "%s/self/ns/net", proc_root);
	our_length = readlink(path, ours, sizeof(ours));
	(void)snprintf(path, sizeof(path), "%s/%s/ns/net", proc_root, pid);
	their_length = readlink(path, theirs, sizeof(theirs));
	return our_length <= 0 || their_length <= 0 ||
	    (our_length == their_length && memcmp(ours, theirs, (size_t)our_length) == 0);
}

/* Every argument that could name an interface: `ncfg_draft_write` matches them
 * against the links there are, so a word that is none costs nothing. */
static void note_client(const char *cmdline, size_t length, ncfg_draft_facts_t *out)
{
	size_t at = 0;

	while (at < length) {
		const char *word = cmdline + at;
		size_t      size = strlen(word);

		if (size > 0 && size < sizeof(out->dhcp_on[0]) && word[0] != '-' &&
		    !strchr(word, '/') && out->dhcp_on_count < NCFG_DRAFT_CLIENTS_MAX) {
			memcpy(out->dhcp_on[out->dhcp_on_count++], word, size + 1u);
		}
		at += size + 1u;
	}
}

static void read_processes(const char *proc_root, ncfg_draft_facts_t *out)
{
	DIR           *dir = opendir(proc_root);
	struct dirent *entry;

	if (!dir) {
		return;
	}
	while ((entry = readdir(dir)) != NULL) {
		char   path[512], comm[32], cmdline[1024];
		size_t length;

		if (!isdigit((unsigned char)entry->d_name[0])) {
			continue;
		}
		(void)snprintf(path, sizeof(path), "%s/%s/comm", proc_root, entry->d_name);
		if (read_small(path, comm, sizeof(comm)) == 0) {
			continue;
		}
		comm[strcspn(comm, "\n")] = '\0';
		if (strcmp(comm, "connmand") == 0) {
			out->connman = out->connman || same_namespace(proc_root, entry->d_name);
		} else if (strcmp(comm, "dhclient") == 0 || strcmp(comm, "udhcpc") == 0) {
			(void)snprintf(path, sizeof(path), "%s/%s/cmdline", proc_root, entry->d_name);
			length = read_small(path, cmdline, sizeof(cmdline));
			if (length > 0 && same_namespace(proc_root, entry->d_name)) {
				note_client(cmdline, length, out);
			}
		}
	}
	(void)closedir(dir);
}

static void read_resolver(const char *path, ncfg_draft_facts_t *out)
{
	FILE   *file = fopen(path, "re");
	char    line[512], target[512];
	ssize_t length = readlink(path, target, sizeof(target) - 1u);

	if (length > 0) {
		target[length] = '\0';
		out->resolvconf = strstr(target, "/resolvconf/") != NULL;
		out->resolved = strstr(target, "/systemd/resolve/") != NULL;
	}
	if (!file) {
		return;
	}
	while (fgets(line, sizeof(line), file)) {
		char word[64];

		line[strcspn(line, "\r\n")] = '\0';
		if (sscanf(line, " nameserver %63s", word) == 1) {
			if (out->server_count < NCFG_DRAFT_SERVERS_MAX) {
				memcpy(out->servers[out->server_count++], word, sizeof(word));
			}
		} else if (begins(line, "search ") || begins(line, "search\t")) {
			(void)snprintf(out->search, sizeof(out->search), "%.*s",
			    (int)(sizeof(out->search) - 1u), line + 7);
		}
	}
	(void)fclose(file);
}

void ncfg_draft_facts_read(const char *proc_root, const char *resolv_conf,
    ncfg_draft_facts_t *out)
{
	memset(out, 0, sizeof(*out));
	read_processes(proc_root, out);
	read_resolver(resolv_conf, out);
}

/* ------------------------------------------------------------------------ *
 * What a link is to a draft
 * ------------------------------------------------------------------------ */

/* A link another program makes and unmakes, and whose: Docker's bridges and
 * the ends of its containers' wires, libvirt's, LXC's. */
static const char *maker_of(const ncfg_observed_link_t *link)
{
	const char *name = link->name;

	if (is_kind(link, "bridge") && strcmp(name, "docker0") == 0) {
		return "Docker's";
	}
	if (is_kind(link, "bridge") && begins(name, "br-") && strlen(name) == 15u &&
	    strspn(name + 3, "0123456789abcdef") == 12u) {
		return "Docker's";
	}
	if (begins(name, "virbr") || begins(name, "vnet")) {
		return "libvirt's";
	}
	if (is_kind(link, "bridge") && (begins(name, "lxcbr") || begins(name, "lxdbr"))) {
		return "LXC's";
	}
	if (is_kind(link, "veth")) {
		return "a container's";
	}
	return NULL;
}

static int is_loopback_address(const char *address)
{
	return begins(address, "127.") || strcmp(address, "::1") == 0 || begins(address, "::1/");
}

/* An address worth writing down: not the one every IPv6 link makes itself,
 * nor the one a host gives itself when nobody answered. */
static int is_counted(const char *address)
{
	return !is_loopback_address(address) && !begins(address, "fe80:") &&
	    !begins(address, "169.254.");
}

static int is_v6(const char *address)
{
	return strchr(address, ':') != NULL;
}

static int client_on(const ncfg_draft_facts_t *facts, const char *name)
{
	size_t at;

	for (at = 0; at < facts->dhcp_on_count; at++) {
		if (strcmp(facts->dhcp_on[at], name) == 0) {
			return 1;
		}
	}
	return 0;
}

/* How a link gets its addresses. */
typedef struct {
	int dhcp4;
	int dhcp6;
	int slaac;
	/* `dhcp4` is a guess: ConnMan runs, and does not say. */
	int guessed;
	int statics;
} how_t;

/* An address somebody wrote down, rather than one a lease or a router
 * brought. Where a client runs and nothing on the link is marked leased -- the
 * client is a kind that does not say -- every IPv4 address is the client's. */
static int is_static(const ncfg_observed_address_t *seen, const how_t *how, int any_leased)
{
	return is_counted(seen->address) && !seen->leased &&
	    !(seen->proto.has && seen->proto.value == ADDRESS_FROM_RA) &&
	    (is_v6(seen->address) || any_leased || !how->dhcp4);
}

static int any_leased_v4(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; at < observed->address_count; at++) {
		if (strcmp(observed->addresses[at].interface, name) == 0 &&
		    observed->addresses[at].leased && !is_v6(observed->addresses[at].address)) {
			return 1;
		}
	}
	return 0;
}

static how_t how_addressed(const ncfg_observed_t *observed, const ncfg_draft_facts_t *facts,
    const ncfg_observed_link_t *link)
{
	how_t  how;
	size_t at;
	int    leased = 0, v4 = 0;

	memset(&how, 0, sizeof(how));
	for (at = 0; at < observed->address_count; at++) {
		const ncfg_observed_address_t *seen = &observed->addresses[at];

		if (strcmp(seen->interface, link->name) != 0 || !is_counted(seen->address)) {
			continue;
		}
		if (!is_v6(seen->address)) {
			v4++;
			leased += seen->leased;
		} else if (seen->proto.has && seen->proto.value == ADDRESS_FROM_RA) {
			how.slaac = 1;
		} else if (seen->leased) {
			/* A whole address is a server's; a /64 is a prefix somebody
			 * advertised and a client in userspace completed. */
			if (strstr(seen->address, "/128")) {
				how.dhcp6 = 1;
			} else {
				how.slaac = 1;
			}
		}
	}
	if (leased > 0 || (v4 > 0 && client_on(facts, link->name))) {
		how.dhcp4 = 1;
	} else if (v4 == 1 && facts->connman && !link->master && is_kind(link, "")) {
		how.dhcp4 = 1;
		how.guessed = 1;
	}
	for (at = 0; at < observed->address_count; at++) {
		const ncfg_observed_address_t *seen = &observed->addresses[at];

		if (strcmp(seen->interface, link->name) == 0 && is_static(seen, &how, leased > 0)) {
			how.statics++;
		}
	}
	return how;
}

static int carries_default(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; at < observed->route_count; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];

		if (route->interface && strcmp(route->interface, name) == 0 &&
		    strcmp(route->destination, "default") == 0 &&
		    (!route->table.has || route->table.value == TABLE_MAIN)) {
			return 1;
		}
	}
	return 0;
}

static int is_parent(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];

		if (link->parent && strcmp(link->parent, name) == 0 && !maker_of(link) &&
		    is_kind(link, "vlan")) {
			return 1;
		}
	}
	return 0;
}

/* Nothing is in it: a bridge or a bond without a port. Loading the bonding
 * module makes a `bond0`, which is nobody's configuration. */
static int is_empty(const ncfg_observed_t *observed, const ncfg_observed_link_t *link)
{
	size_t at;

	if (!is_kind(link, "bridge") && !is_kind(link, "bond")) {
		return 0;
	}
	for (at = 0; at < observed->link_count; at++) {
		if (observed->links[at].master && strcmp(observed->links[at].master, link->name) == 0) {
			return 0;
		}
	}
	return 1;
}

/* The kinds this writes: a physical link, and the ones made of others. */
static int is_written(const ncfg_observed_link_t *link)
{
	return is_kind(link, "") || is_kind(link, "bridge") || is_kind(link, "bond") ||
	    is_kind(link, "vlan");
}

static const ncfg_observed_link_t *written_master(const ncfg_observed_t *observed,
    const ncfg_observed_link_t *link)
{
	const ncfg_observed_link_t *master =
	    link->master ? ncfg_observed_link(observed, link->master) : NULL;

	return master && is_written(master) && !maker_of(master) ? master : NULL;
}

/* ------------------------------------------------------------------------ *
 * The `device` block
 * ------------------------------------------------------------------------ */

static void members_of(const ncfg_observed_t *observed, const char *name, ncfg_buf_t *out)
{
	size_t at;
	int    any = 0;

	ncfg_buf_addf(out, "\t\tmembers = [");
	for (at = 0; at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];

		if (link->master && strcmp(link->master, name) == 0 && !maker_of(link)) {
			ncfg_buf_addf(out, "%s\"%s\"", any ? ", " : "", link->name);
			any = 1;
		}
	}
	ncfg_buf_addf(out, "]\n");
}

static void number(ncfg_buf_t *out, const char *key, ncfg_optint_t value, int64_t usual)
{
	if (value.has && value.value != usual) {
		ncfg_buf_addf(out, "\t\t%s = %lld\n", key, (long long)value.value);
	}
}

/* A bridge takes the lowest of its ports' addresses for its own unless it was
 * given one, so an address that is not that was somebody's choice -- and has
 * to be kept, where the card passes no other (ml350's `bridge_hw`). */
static int mac_is_chosen(const ncfg_observed_t *observed, const ncfg_observed_link_t *bridge)
{
	const char *lowest = NULL;
	size_t      at;

	for (at = 0; at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];

		if (link->master && strcmp(link->master, bridge->name) == 0 && link->mac &&
		    (!lowest || strcasecmp(link->mac, lowest) < 0)) {
			lowest = link->mac;
		}
	}
	return bridge->mac && lowest && strcasecmp(bridge->mac, lowest) != 0;
}

static void write_device(const ncfg_observed_t *observed, const ncfg_observed_link_t *link,
    ncfg_buf_t *out)
{
	ncfg_buf_t body;

	ncfg_buf_init(&body, 0);
	if (link->mtu != ETHERNET_MTU) {
		ncfg_buf_addf(&body, "\tmtu = %lld\n", (long long)link->mtu);
	}
	if (is_kind(link, "bridge")) {
		if (mac_is_chosen(observed, link)) {
			ncfg_buf_addf(&body, "\tmac = \"%s\"\n", link->mac);
		}
		ncfg_buf_addf(&body, "\tbridge {\n");
		members_of(observed, link->name, &body);
		if (link->bridge && link->bridge->stp) {
			ncfg_buf_addf(&body, "\t\tstp = true\n");
			number(&body, "forward_delay", link->bridge->forward_delay, BRIDGE_FORWARD_DELAY);
			number(&body, "hello_time", link->bridge->hello_time, BRIDGE_HELLO_TIME);
			number(&body, "max_age", link->bridge->max_age, BRIDGE_MAX_AGE);
			number(&body, "priority", link->bridge->priority, BRIDGE_PRIORITY);
		}
		if (link->bridge) {
			number(&body, "ageing_time", link->bridge->ageing_time, BRIDGE_AGEING_TIME);
			if (link->bridge->vlan_filtering) {
				ncfg_buf_addf(&body, "\t\tvlan_filtering = true\n"
				    "\t\t# Which VLANs each port is in is not drafted: `vlans` on the\n"
				    "\t\t# port's own `device` block says it.\n");
			}
		}
		ncfg_buf_addf(&body, "\t}\n");
	} else if (is_kind(link, "bond")) {
		ncfg_buf_addf(&body, "\tbond {\n");
		members_of(observed, link->name, &body);
		if (link->bond && link->bond->mode) {
			ncfg_buf_addf(&body, "\t\tmode = \"%s\"\n", link->bond->mode);
		}
		if (link->bond) {
			number(&body, "miimon", link->bond->miimon, 0);
		}
		if (link->bond && link->bond->primary) {
			ncfg_buf_addf(&body, "\t\tprimary = \"%s\"\n", link->bond->primary);
		}
		ncfg_buf_addf(&body, "\t}\n");
	} else if (is_kind(link, "vlan") && link->vlan && link->vlan->id.has && link->parent) {
		ncfg_buf_addf(&body, "\tvlan {\n\t\tparent = \"%s\"\n\t\tid = %lld\n\t}\n",
		    link->parent, (long long)link->vlan->id.value);
	}
	{
		const int speed = link->advertised_speed.has && link->advertised_speed.value > 0 &&
		    link->autoneg.has && link->autoneg.value && link->speed_restricted;
		/*
		 * **Wake-on-LAN that is on is written down**, whoever turned it on --
		 * a driver's default included -- because the configuration is where
		 * the estate learns a machine can be woken (`host/wake`, 10.1022). A
		 * box that is off between jobs and woken only by its magic packet
		 * (dl180g6-03) would otherwise join as one nobody can wake.
		 */
		const int wol = link->wol.has && link->wol.value > 0;
		char      letters[16];

		if (speed) {
			ncfg_buf_addf(&body, "\t# It offers this speed alone, of those it has.\n");
		}
		if (wol) {
			ncfg_wol_text((uint32_t)link->wol.value, letters, sizeof(letters));
			ncfg_buf_addf(&body, "\t# It wakes by these, and its estate may wake it so.\n");
		}
		if (speed || wol) {
			ncfg_buf_addf(&body, "\tethtool {\n");
			if (speed) {
				ncfg_buf_addf(&body, "\t\tautoneg = \"on\"\n\t\tspeed = %lld\n",
				    (long long)link->advertised_speed.value);
			}
			if (wol) {
				ncfg_buf_addf(&body, "\t\twol = \"%s\"\n", letters);
			}
			ncfg_buf_addf(&body, "\t}\n");
		}
	}
	if (body.length > 0) {
		ncfg_buf_addf(out, "device %s {\n%s}\n", link->name, ncfg_buf_text(&body));
	}
	ncfg_buf_free(&body);
}

/* ------------------------------------------------------------------------ *
 * The `interface` block
 * ------------------------------------------------------------------------ */

typedef struct {
	ncfg_buf_t *out;
	size_t      count;
} list_t;

/* One entry of a list of strings, on a line of its own. */
static void entry(list_t *list, const char *text)
{
	ncfg_buf_addf(list->out, "\t\t\"%s\",\n", text);
	list->count++;
}

/* `key = "one"` for a list of one, the list otherwise. */
static void write_list(ncfg_buf_t *out, const char *key, const list_t *list)
{
	const char *text = ncfg_buf_text(list->out);

	if (list->count == 1u) {
		ncfg_buf_addf(out, "\t%s = %.*s\n", key, (int)(strlen(text) - 4u), text + 2);
	} else if (list->count > 1u) {
		ncfg_buf_addf(out, "\t%s = [\n%s\t]\n", key, text);
	}
}

static void write_routes(const ncfg_observed_t *observed, const ncfg_observed_link_t *link,
    const how_t *how, ncfg_buf_t *out)
{
	ncfg_buf_t text, left;
	list_t     list;
	size_t     at;

	ncfg_buf_init(&text, 0);
	ncfg_buf_init(&left, 0);
	list.out = &text;
	list.count = 0;
	for (at = 0; at < observed->route_count; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];
		char                         line[200];
		int                          v6;

		if (!route->interface || strcmp(route->interface, link->name) != 0 || !route->via ||
		    (route->table.has && route->table.value != TABLE_MAIN) ||
		    (route->proto.has && route->proto.value != ROUTE_BOOT &&
		    route->proto.value != ROUTE_STATIC && route->proto.value != ROUTE_OURS)) {
			continue;
		}
		v6 = is_v6(route->via);
		if (v6 ? how->slaac || how->dhcp6 : how->dhcp4) {
			/* The client brings its own default route. Another beside it may
			 * be the lease's or somebody's, and the kernel does not say. */
			if (strcmp(route->destination, "default") != 0) {
				ncfg_buf_addf(&left, "\t# A route to %s via %s is there too, the lease's or\n"
				    "\t# added by hand: if by hand, name it in `routes`.\n",
				    route->destination, route->via);
			}
			continue;
		}
		(void)snprintf(line, sizeof(line), "%s via %s", route->destination, route->via);
		if (route->metric.has && route->metric.value > 0 && !(v6 && route->metric.value == 1024)) {
			size_t length = strlen(line);

			(void)snprintf(line + length, sizeof(line) - length, " metric %lld",
			    (long long)route->metric.value);
		}
		entry(&list, line);
	}
	write_list(out, "routes", &list);
	ncfg_buf_addf(out, "%s", ncfg_buf_text(&left));
	ncfg_buf_free(&text);
	ncfg_buf_free(&left);
}

static void write_interface(const ncfg_observed_t *observed, const ncfg_observed_link_t *link,
    const how_t *how, int dns, ncfg_buf_t *out)
{
	ncfg_buf_t text;
	list_t     list;
	size_t     at;
	int        leased = any_leased_v4(observed, link->name);

	ncfg_buf_init(&text, 0);
	list.out = &text;
	list.count = 0;
	if (how->dhcp4) {
		entry(&list, "dhcp");
	}
	if (how->slaac) {
		entry(&list, "slaac");
	}
	if (how->dhcp6) {
		entry(&list, "dhcp6");
	}
	for (at = 0; at < observed->address_count; at++) {
		const ncfg_observed_address_t *seen = &observed->addresses[at];

		if (strcmp(seen->interface, link->name) == 0 && is_static(seen, how, leased)) {
			entry(&list, seen->address);
		}
	}
	if (list.count == 0) {
		ncfg_buf_addf(&text, "\t\t\"null\",\n");
		list.count = 1;
	}
	ncfg_buf_addf(out, "interface %s {\n", link->name);
	if (how->guessed) {
		ncfg_buf_addf(out, "\t# ConnMan gave it its address and does not say how. If it was a\n"
		    "\t# fixed one, write that here instead.\n");
	}
	write_list(out, "config", &list);
	write_routes(observed, link, how, out);
	if (dns && (how->dhcp4 || how->dhcp6 || how->slaac)) {
		ncfg_buf_addf(out, "\tdns { }\t# the nameservers this network hands out\n");
	}
	ncfg_buf_addf(out, "}\n");
	ncfg_buf_free(&text);
}

/* ------------------------------------------------------------------------ *
 * Name resolution
 * ------------------------------------------------------------------------ */

/* Writes the `global` block, and answers whether an interface with a lease
 * should take its nameservers. */
static int write_dns(const ncfg_draft_facts_t *facts, int any_lease, ncfg_buf_t *out,
    ncfg_buf_t *notes)
{
	const char *mode = facts->resolvconf ? "resolvconf" : "write_resolv_conf";
	int         loopback = 1;
	size_t      at;

	if (facts->resolved) {
		ncfg_buf_addf(out, "global {\n\tdns { mode = \"resolved\" }\n}\n");
		return 1;
	}
	for (at = 0; at < facts->server_count; at++) {
		loopback = loopback && is_loopback_address(facts->servers[at]);
	}
	if (facts->server_count == 0 && !any_lease) {
		return 0;
	}
	if (loopback && facts->server_count > 0 && !facts->connman) {
		ncfg_buf_addf(notes, "# This machine asks a resolver of its own (%s), so netcfgd leaves\n"
		    "# /etc/resolv.conf alone.\n", facts->servers[0]);
		return 0;
	}
	if (loopback && facts->server_count > 0) {
		ncfg_buf_addf(any_lease ? out : notes, "# The nameserver in /etc/resolv.conf, %s, is ConnMan's and goes with it.\n",
		    facts->servers[0]);
	}
	if (any_lease) {
		ncfg_buf_addf(out, "global {\n\tdns { mode = \"%s\" }\n}\n", mode);
		return 1;
	}
	if (loopback) {
		ncfg_buf_addf(notes, "# No lease brings a nameserver, so name one:\n"
		    "#global {\n#\tdns {\n#\t\tmode = \"%s\"\n#\t\tservers = [\"192.0.2.53\"]\n#\t}\n#}\n",
		    mode);
		return 0;
	}
	ncfg_buf_addf(out, "global {\n\tdns {\n\t\tmode = \"%s\"\n\t\tservers = [", mode);
	for (at = 0; at < facts->server_count; at++) {
		ncfg_buf_addf(out, "%s\"%s\"", at > 0 ? ", " : "", facts->servers[at]);
	}
	ncfg_buf_addf(out, "]\n");
	if (facts->search[0] != '\0') {
		char  copy[sizeof(facts->search)];
		char *rest = copy, *word;
		int   any = 0;

		memcpy(copy, facts->search, sizeof(copy));
		ncfg_buf_addf(out, "\t\tsearch = [");
		while ((word = strsep(&rest, " \t")) != NULL) {
			if (word[0] != '\0' && word[strspn(word, "abcdefghijklmnopqrstuvwxyz"
			    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._")] == '\0') {
				ncfg_buf_addf(out, "%s\"%s\"", any ? ", " : "", word);
				any = 1;
			}
		}
		ncfg_buf_addf(out, "]\n");
	}
	ncfg_buf_addf(out, "\t}\n}\n");
	return 0;
}

/* ------------------------------------------------------------------------ */

static const char *why_not(const ncfg_observed_link_t *link)
{
	if (link->wireless) {
		return "a radio. `ncfg wifi import take` takes the networks saved here, and\n"
		    "# `ncfg wifi add SSID` writes one, asking for the passphrase";
	}
	if (is_kind(link, "wireguard")) {
		return "a WireGuard tunnel, whose key only its owner has: see `wireguard` in\n"
		    "# netcfgd.conf.example";
	}
	if (begins(link->name, "ppp")) {
		return "a session some other program dialled: see `pppoe` in\n"
		    "# netcfgd.conf.example";
	}
	return "of a kind this does not write; LINK TYPES in netcfgd.conf.example\n"
	    "# may have it";
}

/* Take `text` as the file NAME, and leave the buffer empty for the next. */
static int add_file(ncfg_draft_t *draft, const char *kind, const char *link, ncfg_buf_t *text)
{
	ncfg_draft_file_t *files;
	ncfg_draft_file_t *file;

	if (ncfg_buf_failed(text)) {
		return 0;
	}
	if (text->length == 0) {
		return 1;
	}
	files = realloc(draft->files, (draft->file_count + 1u) * sizeof(*files));
	if (!files) {
		return 0;
	}
	draft->files = files;
	file = &files[draft->file_count];
	(void)snprintf(file->name, sizeof(file->name), "%s%s", kind, link);
	file->text = ncfg_buf_take(text, NULL);
	draft->file_count += file->text ? 1u : 0u;
	ncfg_buf_init(text, 0);
	return file->text != NULL;
}

void ncfg_draft_free(ncfg_draft_t *draft)
{
	size_t at;

	for (at = 0; at < draft->file_count; at++) {
		free(draft->files[at].text);
	}
	free(draft->files);
	free(draft->notes);
	memset(draft, 0, sizeof(*draft));
}

int ncfg_draft_make(const ncfg_observed_t *observed, const ncfg_draft_facts_t *facts,
    ncfg_draft_t *out, char *err, size_t err_size)
{
	ncfg_buf_t text, notes;
	size_t     at;
	int        any_lease = 0, by_radio = 0, dns, ok;

	memset(out, 0, sizeof(*out));
	ncfg_buf_init(&text, 0);
	ncfg_buf_init(&notes, 0);

	for (at = 0; at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];
		how_t                       how = how_addressed(observed, facts, link);

		by_radio = by_radio || (link->wireless && carries_default(observed, link->name));
		if (is_written(link) && !link->wireless && !maker_of(link) &&
		    (how.dhcp4 || how.dhcp6 || how.slaac)) {
			any_lease = 1;
		}
	}
	/* A machine out by wifi takes its nameservers from whichever network it is
	 * on: the ones it has now are this network's. */
	dns = write_dns(facts, any_lease || by_radio, &text, &notes);
	ok = add_file(out, "50-dns", "", &text);

	for (at = 0; ok && at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];
		const char                 *maker = maker_of(link);
		how_t                       how;
		int                         addressed;

		if (strcmp(link->name, "lo") == 0 || (link->master && maker &&
		    !written_master(observed, link))) {
			continue;
		}
		how = how_addressed(observed, facts, link);
		addressed = how.dhcp4 || how.dhcp6 || how.slaac || how.statics > 0;
		if (maker) {
			ncfg_buf_addf(&notes, "# %s: %s, and left to it.\n", link->name, maker);
			continue;
		}
		if (!is_written(link) || link->wireless) {
			if (addressed || carries_default(observed, link->name) || link->wireless ||
			    (link->up && !is_kind(link, "dummy"))) {
				ncfg_buf_addf(&notes, "# %s: %s.\n", link->name, why_not(link));
			}
			if (carries_default(observed, link->name) && out->uplink_missing[0] == '\0') {
				(void)snprintf(out->uplink_missing, sizeof(out->uplink_missing), "%s",
				    link->name);
				out->uplink_is_radio = link->wireless;
			}
			continue;
		}
		/* **A laptop's cable port, with no cable in it.** What ran before took
		 * a lease there whenever one was plugged in, and preferred it. */
		if (by_radio && !addressed && !link->master && is_kind(link, "") &&
		    !is_parent(observed, link->name) &&
		    ncfg_link_category_of(link, NULL) == NCFG_LINK_CATEGORY_ETHERNET &&
		    is_hardware(link->name)) {
			write_device(observed, link, &text);
			ok = add_file(out, "device-", link->name, &text);
			ncfg_buf_addf(&text, "interface %s {\n\tconfig = \"dhcp\"\n%s\t# With a cable in, this is the way out rather "
			    "than the wifi.\n\tpreference = 100\n}\n", link->name,
			    dns ? "\tdns { }\t# the nameservers this network hands out\n" : "");
			ok = ok && add_file(out, "interface-", link->name, &text);
			continue;
		}
		if (!written_master(observed, link) && !addressed && !is_parent(observed, link->name) &&
		    (is_kind(link, "") || is_empty(observed, link))) {
			ncfg_buf_addf(&notes, "# %s: no address%s, so nothing is written for it.\n",
			    link->name, !is_kind(link, "") ? " and nothing in it" :
			    link->carrier ? "" : " and no cable");
			continue;
		}
		write_device(observed, link, &text);
		ok = add_file(out, "device-", link->name, &text);
		if (ok && !written_master(observed, link)) {
			write_interface(observed, link, &how, dns, &text);
			ok = add_file(out, "interface-", link->name, &text);
			out->addressed += addressed ? 1u : 0u;
		}
	}
	if (observed->filter_neighbour_count > 0) {
		ncfg_buf_addf(&notes, "# The firewall another program loaded stays as it is, beside netcfgd:\n"
		    "#");
		for (at = 0; at < observed->filter_neighbour_count; at++) {
			ncfg_buf_addf(&notes, "%s %s", at > 0 ? "," : "", observed->filter_neighbours[at]);
		}
		ncfg_buf_addf(&notes, ".\n");
	}
	ok = ok && !ncfg_buf_failed(&notes);
	if (ok && notes.length > 0) {
		out->notes = ncfg_buf_take(&notes, NULL);
		ok = out->notes != NULL;
	}
	ncfg_buf_free(&text);
	ncfg_buf_free(&notes);
	if (!ok) {
		ncfg_draft_free(out);
		ncfg_error_set(err, err_size, "out of memory writing the configuration down");
	}
	return ok;
}

void ncfg_draft_print(const ncfg_draft_t *draft, ncfg_buf_t *out)
{
	size_t at;

	ncfg_buf_addf(out, "# What this machine's network runs as now, written by `ncfg draft`.\n"
	    "# Read it, and change what is not as you want it. `ncfg plan` says what\n"
	    "# netcfgd would do with it, and changes nothing.\n\n");
	for (at = 0; at < draft->file_count; at++) {
		ncfg_buf_addf(out, "%s\n", draft->files[at].text);
	}
	if (draft->notes) {
		ncfg_buf_addf(out, "# NOT WRITTEN HERE:\n#\n%s", draft->notes);
	}
}

int ncfg_draft_store(const ncfg_draft_t *draft, const char *config_dir, char *err,
    size_t err_size)
{
	char **there = NULL;
	char   path[1024];
	size_t count = 0, at;
	ncfg_buf_t head;
	int    ok;

	if (!ncfg_config_writable_files(config_dir, &there, &count, err, err_size)) {
		return 0;
	}
	if (count > 0) {
		ncfg_error_set(err, err_size, "%s is there already, and a draft is a first "
		    "configuration: `ncfg draft` prints one to compare with", there[0]);
		ncfg_config_paths_free(there, count);
		return 0;
	}
	ncfg_config_paths_free(there, count);
	(void)snprintf(path, sizeof(path), "%s/conf.d", config_dir);
	if ((mkdir(config_dir, 0755) != 0 && errno != EEXIST) ||
	    (mkdir(path, 0755) != 0 && errno != EEXIST)) {
		ncfg_error_set(err, err_size, "cannot make %s: %s", path, strerror(errno));
		return 0;
	}
	for (at = 0, ok = 1; ok && at < draft->file_count; at++) {
		(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, draft->files[at].name);
		ok = ncfg_config_write_atomically(path, draft->files[at].text,
		    strlen(draft->files[at].text), 0644, NULL, err, err_size);
	}
	ncfg_buf_init(&head, 0);
	ncfg_buf_addf(&head, "# How this machine's network ran when netcfgd took it over is in conf.d\n"
	    "# beside this file, written by `ncfg draft`: one file for each link, and\n"
	    "# 50-dns. Change them there, in the window or with `ncfg config`. What you\n"
	    "# add may go here. `ncfg plan` says what netcfgd would do with it.\n");
	if (draft->notes) {
		ncfg_buf_addf(&head, "#\n# NOT WRITTEN DOWN:\n#\n%s", draft->notes);
	}
	(void)snprintf(path, sizeof(path), "%s/netcfgd.conf", config_dir);
	if (ok) {
		ok = !ncfg_buf_failed(&head) && ncfg_config_write_atomically(path, ncfg_buf_text(&head),
		    head.length, 0644, NULL, err, err_size);
	}
	ncfg_buf_free(&head);
	/* Half a configuration is one that takes half the network away. */
	for (at = 0; !ok && at < draft->file_count; at++) {
		(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, draft->files[at].name);
		(void)unlink(path);
	}
	return ok;
}
