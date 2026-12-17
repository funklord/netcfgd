/*
 * firewall_import_test.c -- iptables' rules as a `firewall` block, and the text
 * that takes the old ones out and puts them back (project.md 10.1057).
 *
 * WHAT A CHECK HERE IS WORTH
 *   Every text the converter writes is compiled by the real compiler, since a
 *   block nobody can load is the failure a text comparison would miss. And
 *   every rule given is accounted for: converted, folded into one that says
 *   what it said, or named as left out. The first draft lost a rule with an
 *   `ipset` in it without a word, which is a drop that silently stopped
 *   dropping.
 */
#include "ncfg/firewall_import.h"
#include "ncfg/replaced.h"

#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/lower.h"
#include "ncfg/parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
	printf("%-72s %s\n", what, ok ? "ok" : "FAILED");
	failures += ok ? 0 : 1;
}

static ncfg_document_t *compiled(const char *text)
{
	char               message[NCFG_ERROR_MAX] = "";
	ncfg_ast_file_t   *file = NULL;
	ncfg_source_t      source;
	ncfg_lower_diags_t diags = { 0 };
	ncfg_document_t   *document;
	size_t             at;

	if (!text || !ncfg_parse(text, strlen(text), &file, NULL, message, sizeof(message))) {
		printf("  did not parse: %s\n%s\n", message, text ? text : "(no text)");
		return NULL;
	}
	source.name = "firewall.conf";
	source.file = file;
	document = ncfg_compile(&source, 1, ncfg_hook_sink_refusing(), &diags, message,
	    sizeof(message));
	for (at = 0; !document && at < diags.count; at++) {
		char rendered[NCFG_ERROR_MAX];

		ncfg_lower_diag_render(&diags.at[at], rendered, sizeof(rendered));
		printf("    %s\n", rendered);
	}
	if (!document) {
		printf("%s\n", text);
	}
	ncfg_lower_diags_free(&diags);
	ncfg_ast_file_free(file);
	return document;
}

static const char hard4[] =
    "*filter\n"
    ":INPUT DROP [0:0]\n"
    ":FORWARD DROP [0:0]\n"
    ":OUTPUT ACCEPT [0:0]\n"
    ":DOCKER - [0:0]\n"
    ":DOCKER-USER - [0:0]\n"
    ":LIBVIRT_INP - [0:0]\n"
    ":LOGDROP - [0:0]\n"
    ":mine - [0:0]\n"
    "-A INPUT -j LIBVIRT_INP\n"
    "-A INPUT -m conntrack --ctstate INVALID -j DROP\n"
    "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
    "-A INPUT -i eth+ -p tcp -m tcp --dport 6000:6010 -m comment --comment \"x \\\"quoted\\\" name\" -j ACCEPT\n"
    "-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -m connlimit --connlimit-above 20 --connlimit-mask 32 --connlimit-saddr -j REJECT --reject-with tcp-reset\n"
    "-A INPUT -m mac --mac-source 02:00:00:AA:00:01 -j ACCEPT\n"
    "-A INPUT -p icmp -m limit --limit 1/sec --limit-burst 5 -j ACCEPT\n"
    "-A INPUT -s 192.168.0.0/16 ! -d 192.168.1.1/32 -p udp -m multiport --dports 137,138 -j mine\n"
    "-A INPUT -p 47 -j ACCEPT\n"
    "-A INPUT -m limit --limit 3/min -j LOG --log-prefix \"dropped: \" --log-level 7\n"
    "-A INPUT -m set --match-set bad src -j DROP\n"
    "-A INPUT -j LOGDROP\n"
    "-A FORWARD -j DOCKER-USER\n"
    "-A FORWARD -i docker0 -o eth0 -j ACCEPT\n"
    "-A OUTPUT -o eth1 -m owner --uid-owner 1000 -j mine\n"
    "-A OUTPUT -d 10.0.0.0/8 -o eth2 -j REJECT --reject-with icmp-host-prohibited\n"
    "-A LIBVIRT_INP -i virbr0 -p udp -m udp --dport 67 -j ACCEPT\n"
    "-A LIBVIRT_INP -i virbr0 -p tcp -m tcp --dport 53 -j ACCEPT\n"
    "-A LOGDROP -j LOG\n"
    "-A LOGDROP -j DROP\n"
    "-A mine -s 192.168.1.9/32 -j RETURN\n"
    "-A mine -m addrtype --dst-type BROADCAST -j RETURN\n"
    "-A mine -j DROP\n"
    "COMMIT\n";
static const char hard6[] =
    "*filter\n"
    ":INPUT DROP [0:0]\n"
    ":FORWARD ACCEPT [0:0]\n"
    ":OUTPUT ACCEPT [0:0]\n"
    ":LOGDROP - [0:0]\n"
    "-A INPUT -m conntrack --ctstate INVALID -j DROP\n"
    "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
    "-A INPUT -m rt --rt-type 0 -j DROP\n"
    "-A INPUT -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT\n"
    "-A INPUT -p ipv6-icmp -j ACCEPT\n"
    "-A INPUT -s fe80::/10 -d fe80::/10 -p udp -m udp --sport 547 --dport 546 -j ACCEPT\n"
    "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n"
    "-A INPUT -j LOGDROP\n"
    "-A LOGDROP -j LOG\n"
    "-A LOGDROP -j DROP\n"
    "COMMIT\n";

static char *read_file(const char *path)
{
	FILE  *file = fopen(path, "re");
	char  *text = NULL;
	size_t room = 0;

	if (file && getdelim(&text, &room, '\0', file) < 0) {
		free(text);
		text = NULL;
	}
	if (file) {
		(void)fclose(file);
	}
	return text;
}

static const ncfg_firewall_rule_t *rule_of(const ncfg_firewall_chain_t *chain, const char *name)
{
	size_t at;

	for (at = 0; at < chain->rule_count; at++) {
		if (strcmp(chain->rules[at].name, name) == 0) {
			return &chain->rules[at];
		}
	}
	return NULL;
}

static const ncfg_firewall_chain_t *own_chain(const ncfg_firewall_t *firewall, const char *name)
{
	size_t at;

	for (at = 0; at < firewall->chain_count; at++) {
		if (strcmp(firewall->chains[at].name, name) == 0) {
			return &firewall->chains[at];
		}
	}
	return NULL;
}

static int left(const ncfg_firewall_import_t *import, const char *part)
{
	size_t at;

	for (at = 0; at < import->left_count; at++) {
		if (strstr(import->left[at].line, part)) {
			return 1;
		}
	}
	return 0;
}

static int noted(const ncfg_firewall_import_t *import, const char *part)
{
	size_t at;

	for (at = 0; at < import->note_count; at++) {
		if (strstr(import->notes[at], part)) {
			return 1;
		}
	}
	return 0;
}

static int replaces(const ncfg_firewall_t *firewall, const char *entry)
{
	size_t at;

	for (at = 0; at < firewall->replace_count; at++) {
		if (strcmp(firewall->replaces[at], entry) == 0) {
			return 1;
		}
	}
	return 0;
}

/* The holder's machines, as their files were: each converts whole. */
static void the_estate_s_firewalls_convert_whole(void)
{
	static const char *const machines[] = { "../tests/hull/home/nas", "../tests/hull/home/ml350",
		"../tests/hull/home/backup", "../tests/hull/takeover" };
	size_t                   at;

	for (at = 0; at < sizeof(machines) / sizeof(machines[0]); at++) {
		char                   path[128];
		char                   what[160];
		char                   err[NCFG_ERROR_MAX] = "";
		char                  *four;
		char                  *six;
		ncfg_firewall_import_t import;
		ncfg_document_t       *document = NULL;
		int                    ok;

		(void)snprintf(path, sizeof(path), "%s/rules.v4", machines[at]);
		four = read_file(path);
		(void)snprintf(path, sizeof(path), "%s/rules.v6", machines[at]);
		six = read_file(path);
		ok = four && ncfg_firewall_import_iptables(four, six, &import, err, sizeof(err));
		(void)snprintf(what, sizeof(what), "%s: converts, with nothing left out", machines[at]);
		check(ok && import.left_count == 0u && import.text, what);
		if (ok) {
			document = compiled(import.text);
			check(document && document->firewall &&
			    document->firewall->input.policy == NCFG_FIREWALL_POLICY_DROP &&
			    replaces(document->firewall, "iptables:filter/INPUT"),
			    "  and compiles, dropping what nothing accepts, as it did");
			ncfg_document_free(document);
			ncfg_firewall_import_free(&import);
		}
		free(four);
		free(six);
	}
}

static void what_the_hard_shapes_become(void)
{
	char                         err[NCFG_ERROR_MAX] = "";
	ncfg_firewall_import_t       import;
	ncfg_document_t             *document;
	const ncfg_firewall_t       *firewall;
	const ncfg_firewall_rule_t  *rule;
	const ncfg_firewall_chain_t *chain;

	if (!ncfg_firewall_import_iptables(hard4, hard6, &import, err, sizeof(err))) {
		check(0, err);
		return;
	}
	document = compiled(import.text);
	firewall = document ? document->firewall : NULL;
	check(firewall != NULL, "both families' rules in one block that compiles");
	if (!firewall) {
		ncfg_firewall_import_free(&import);
		return;
	}
	rule = rule_of(&firewall->input, "established");
	check(rule && rule->from_count == 0u, "a rule both families have is written once, for both");
	rule = rule_of(&firewall->input, "https");
	check(rule && rule->from_count == 1u && strcmp(rule->from[0], "::/0") == 0,
	    "one only IPv6 has says it is IPv6's");
	rule = rule_of(&firewall->input, "x -quoted- name");
	check(rule && rule->interface && strcmp(rule->interface, "eth*") == 0 &&
	    rule->port_range_count == 1u && strcmp(rule->from[0], "0.0.0.0/0") == 0,
	    "  and IPv4's likewise; `eth+` is `eth*`, a range a range, a comment the name");
	rule = rule_of(&firewall->input, "no tcp");
	check(rule && rule->reset && rule->connections_over == 20 && rule->tcp_flag_count == 1u &&
	    rule->not_tcp_flag_count == 3u, "flags, a connection limit and a TCP reset");
	rule = rule_of(&firewall->input, "icmp");
	check(rule && rule->limit && strcmp(rule->limit, "5/5s") == 0,
	    "1/sec with a burst of 5 is the same rate with the same burst");
	rule = rule_of(&firewall->input, "libvirt virbr0");
	check(rule && rule->action == NCFG_FIREWALL_ACCEPT && noted(&import, "LIBVIRT_INP"),
	    "what libvirt lets in is let in here too, and that is said");
	check(!replaces(firewall, "iptables:filter/LIBVIRT_INP") &&
	    !replaces(firewall, "iptables:filter/FORWARD") &&
	    !replaces(firewall, "iptables:filter/DOCKER-USER"),
	    "no chain another program keeps is replaced, nor the one it shares");
	check(firewall->forward.policy == NCFG_FIREWALL_POLICY_ACCEPT &&
	    firewall->forward.rule_count == 0u && noted(&import, "Docker"),
	    "forwarding that Docker decides stays with it, and that is said");
	rule = rule_of(&firewall->output, "eth1");
	check(rule && rule->user && strcmp(rule->user, "1000") == 0 && rule->jump &&
	    strcmp(rule->jump, "mine") == 0, "`-o` in OUTPUT is the interface, with its owner");
	rule = rule_of(&firewall->output, "no eth2");
	check(rule && rule->reject_with && strcmp(rule->reject_with, "admin-prohibited") == 0,
	    "an ICMP code netcfgd has no name of its own for is the nearest");
	chain = own_chain(firewall, "LOGDROP");
	check(chain && chain->rule_count == 2u && chain->rules[0].log,
	    "a chain of the operator's own comes along, LOG and all");
	chain = own_chain(firewall, "mine");
	check(chain && chain->rule_count == 3u && chain->rules[0].action == NCFG_FIREWALL_RETURN &&
	    chain->rules[2].action == NCFG_FIREWALL_DROP, "  and an exemption by RETURN");
	check(chain && chain->rule_count == 3u && chain->rules[1].to_type &&
	    strcmp(chain->rules[1].to_type, "broadcast") == 0, "  and one by the kind of address");
	check(noted(&import, "routing headers of type 0") && noted(&import, "hop limit"),
	    "what the kernel checks by itself is left off, and said to be");
	check(left(&import, "--match-set bad src"), "an ipset nobody here can match is named as left out");
	check(import.left_count == 1u, "  and nothing else is");
	ncfg_document_free(document);
	ncfg_firewall_import_free(&import);
}

static void one_family_alone(void)
{
	static const char v6[] = "*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n"
	    ":OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n";
	static const char empty[] = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n"
	    ":OUTPUT ACCEPT [0:0]\nCOMMIT\n";
	char                   err[NCFG_ERROR_MAX] = "";
	ncfg_firewall_import_t import;
	ncfg_document_t       *document;

	if (ncfg_firewall_import_iptables(NULL, v6, &import, err, sizeof(err))) {
		document = compiled(import.text);
		check(document && document->firewall->input.rule_count == 2u &&
		    strcmp(document->firewall->input.rules[0].from[0], "0.0.0.0/0") == 0 &&
		    document->firewall->input.rules[0].action == NCFG_FIREWALL_ACCEPT,
		    "with only IPv6 filtered, IPv4 is let through first, as it was");
		ncfg_document_free(document);
		ncfg_firewall_import_free(&import);
	}
	check(ncfg_firewall_import_iptables(empty, NULL, &import, err, sizeof(err)) && !import.text,
	    "a firewall that stops nothing is nothing to take over");
	ncfg_firewall_import_free(&import);
	check(!ncfg_firewall_import_iptables("*filter\n-A NOWHERE -j DROP\n", NULL, &import, err,
	    sizeof(err)) && strstr(err, "NOWHERE"), "a text that is not a save is refused");
}

/* Which of nft's tables is taken, and what is said of the others. A whole
 * ruleset of a real nft is tests/live/firewall_import.sh's. */
#define NFT(text) "{\"nftables\":[{\"metainfo\":{\"json_schema_version\":1}}," text "]}"
#define TABLE(family, name) "{\"table\":{\"family\":\"" family "\",\"name\":\"" name "\",\"handle\":1}}"
#define BASE(family, table, type, hook) "{\"chain\":{\"family\":\"" family "\",\"table\":\"" table \
	"\",\"name\":\"" hook "\",\"handle\":1,\"type\":\"" type "\",\"hook\":\"" hook \
	"\",\"prio\":0,\"policy\":\"drop\"}}"

/* What iptables translates, for an interface this machine has (10.1066). */
static void translations(const char *what, const char *rules, const char *six, int routed,
    const char *has, const char *has_not, const char *note)
{
	static const char      base[] = "interface wan0 {\n\tconfig = \"192.0.2.2/24\"\n}\n"
	    "interface lan0 {\n\tconfig = \"192.168.1.1/24\"\n}\n"
	    "firewall {\n\tinput { policy = \"accept\" }\n}\n";
	char                   err[NCFG_ERROR_MAX] = "";
	ncfg_firewall_import_t import;
	ncfg_document_t       *desired = compiled(base);
	ncfg_document_t       *after = NULL;
	ncfg_observed_address_t held;
	ncfg_observed_t        observed;
	int                    ok;

	memset(&observed, 0, sizeof(observed));
	memset(&held, 0, sizeof(held));
	held.interface = (char *)"wan0";
	held.address = (char *)"192.0.2.2/24";
	observed.addresses = &held;
	observed.address_count = 1u;
	ok = desired && ncfg_firewall_import_translations(rules, six, desired, &observed, routed,
	    &import, err, sizeof(err));
	if (ok) {
		ok = (!has || (import.text && strstr(import.text, has))) &&
		    (!has_not || !import.text || !strstr(import.text, has_not)) &&
		    (note ? noted(&import, note) : import.note_count == 0u);
		if (ok && import.text) {
			char *whole = malloc(strlen(base) + strlen(import.text) + 1u);

			if (whole) {
				(void)snprintf(whole, strlen(base) + strlen(import.text) + 1u, "%s%s", base,
				    import.text);
				after = compiled(whole);
			}
			ok = after != NULL;
			free(whole);
		}
		if (!ok) {
			printf("%s\n%s\n", import.text ? import.text : "(nothing)",
			    import.note_count ? import.notes[0] : "(no note)");
		}
		ncfg_firewall_import_free(&import);
	}
	ncfg_document_free(after);
	ncfg_document_free(desired);
	check(ok, what);
}

#define NAT_TABLE(rules) "*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n" \
	":DOCKER - [0:0]\n" rules "COMMIT\n"
#define MASQUERADE "-A POSTROUTING -o wan0 -j MASQUERADE\n"

static void what_iptables_translates(void)
{
	translations("a masquerade is `nat`", NAT_TABLE(MASQUERADE), NULL, 0, "\tnat = true\n", NULL,
	    NULL);
	translations("  but IPv4's alone where IPv6 is routed stays, `nat` being both's",
	    NAT_TABLE(MASQUERADE), NULL, 1, NULL, "nat = true", "routes IPv6 too");
	translations("  and goes where both masquerade", NAT_TABLE(MASQUERADE), NAT_TABLE(MASQUERADE), 1,
	    "\tnat = true\n", NULL, NULL);
	translations("IPv6's alone stays", NULL, NAT_TABLE(MASQUERADE), 1, NULL, "nat = true",
	    "POSTROUTING chain stays");
	translations("an address is `nat_address`", NAT_TABLE("-A POSTROUTING -s 10.0.0.0/8 -o wan0 "
	    "-j SNAT --to-source 192.0.2.2\n"), NULL, 1, "nat_address = \"192.0.2.2\"", "nat = true", NULL);
	translations("a range of them stays", NAT_TABLE("-A POSTROUTING -o wan0 -j SNAT --to-source "
	    "192.0.2.2-192.0.2.5\n"), NULL, 0, NULL, "translation", "translates to one address");
	translations("what is translated for one public network alone stays", NAT_TABLE("-A POSTROUTING "
	    "-s 198.51.100.0/24 -o wan0 -j MASQUERADE\n"), NULL, 0, NULL, "translation", "from 198.51.100.0/24");
	translations("Docker's own masquerade keeps the chain", NAT_TABLE(MASQUERADE
	    "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE\n"), NULL, 0, NULL, "nat = true",
	    "cannot say `!`");
	translations("a jump to Docker's chain is left there and the forward goes",
	    NAT_TABLE("-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n"
	    "-A PREROUTING -i wan0 -p tcp -m tcp --dport 443 -j DNAT --to-destination 192.168.1.10:8443\n"),
	    NULL, 0, "to_port = 8443", NULL, NULL);
	translations("a forward by the address it was sent to is the interface's that has it",
	    NAT_TABLE("-A PREROUTING -d 192.0.2.2/32 -p udp -m udp --dport 53 -j DNAT --to-destination "
	    "192.168.1.10\n"), NULL, 0, "translation \"wan0\"", NULL, NULL);
	translations("  and by one nothing has stays", NAT_TABLE("-A PREROUTING -d 192.0.2.99/32 -p udp "
	    "-m udp --dport 53 -j DNAT --to-destination 192.168.1.10\n"), NULL, 0, NULL, "translation",
	    "no address of the interface");
	translations("a redirect is a forward to this host", NAT_TABLE("-A PREROUTING -i lan0 -p tcp "
	    "-m tcp --dport 80 -j REDIRECT --to-ports 3128\n"), NULL, 0, "to = \"@self\"", NULL, NULL);
	translations("a chain of the operator's own keeps the one that jumps to it",
	    NAT_TABLE("-A PREROUTING -j mine\n"), NULL, 0, NULL, "translation", "nothing like `mine`");
	translations("an interface netcfgd does not have keeps its chain",
	    NAT_TABLE("-A POSTROUTING -o ppp9 -j MASQUERADE\n"), NULL, 0, NULL, "translation",
	    "no `interface ppp9`");
	translations("one chain that stays takes nothing with it", NAT_TABLE("-A PREROUTING -m mark "
	    "--mark 0x1 -j ACCEPT\n" MASQUERADE), NULL, 0,
	    "replaces = [\"iptables:nat/POSTROUTING\"]", "PREROUTING", "PREROUTING chain stays");
}

static void which_nftables_table_is_taken(void)
{
	char                   err[NCFG_ERROR_MAX] = "";
	ncfg_firewall_import_t import;
	ncfg_document_t       *document;

	check(ncfg_firewall_import_nftables(NFT(TABLE("inet", "fw") "," BASE("inet", "fw", "filter",
	    "input") "," BASE("inet", "fw", "route", "output")), "", 0, &import, err, sizeof(err)) &&
	    !import.text && noted(&import, "`output` does something other than filter"),
	    "a table that also marks is not taken, since it would go whole");
	ncfg_firewall_import_free(&import);
	check(ncfg_firewall_import_nftables(NFT(TABLE("inet", "fw") "," BASE("inet", "fw", "filter",
	    "input") "," BASE("inet", "fw", "nat", "postrouting")), "", 0, &import, err, sizeof(err)) &&
	    import.text && strcmp(import.translates, "inet/fw") == 0,
	    "one that also translates is, and said to, as that has to be taken over first");
	ncfg_firewall_import_free(&import);
	check(ncfg_firewall_import_nftables(NFT(TABLE("inet", "docker-bridges") "," BASE("inet",
	    "docker-bridges", "filter", "forward")), "", 0, &import, err, sizeof(err)) && !import.text &&
	    noted(&import, "Docker"), "nor one that is a program's");
	ncfg_firewall_import_free(&import);
	check(ncfg_firewall_import_nftables(NFT(TABLE("ip", "filter") "," BASE("ip", "filter", "filter",
	    "input")), "", 1, &import, err, sizeof(err)) && !import.text, "nor iptables' own");
	ncfg_firewall_import_free(&import);
	check(ncfg_firewall_import_nftables(NFT("{\"table\":{\"family\":\"inet\",\"name\":\"fw\","
	    "\"handle\":1,\"flags\":[\"owner\",\"persist\"]}}," BASE("inet", "fw", "filter", "input")),
	    "", 0, &import, err, sizeof(err)) && !import.text && noted(&import, "a running program owns it"),
	    "nor one the kernel lets nobody else take out");
	ncfg_firewall_import_free(&import);
	check(ncfg_firewall_import_nftables(NFT("{\"table\":{\"family\":\"inet\",\"name\":\"fw\","
	    "\"handle\":1,\"flags\":\"persist\"}}," BASE("inet", "fw", "filter", "input")), "", 0, &import,
	    err, sizeof(err)) && import.text, "  but one whose owner has gone is");
	ncfg_firewall_import_free(&import);
	check(ncfg_firewall_import_nftables(NFT(TABLE("inet", "fw4") "," BASE("inet", "fw4", "filter",
	    "input") "," BASE("inet", "fw4", "nat", "postrouting")), "", 0, &import, err, sizeof(err)) &&
	    !import.text && noted(&import, "/etc/config/firewall") &&
	    !noted(&import, "a table of its own"), "OpenWrt's is named, with where its rules are read");
	ncfg_firewall_import_free(&import);
	if (ncfg_firewall_import_nftables(NFT(TABLE("ip", "filter") "," BASE("ip", "filter", "filter",
	    "input") "," TABLE("ip6", "filter") "," BASE("ip6", "filter", "filter", "input") ","
	    TABLE("inet", "more") "," BASE("inet", "more", "filter", "input")), "", 0, &import, err,
	    sizeof(err))) {
		document = compiled(import.text);
		check(document && document->firewall->input.policy == NCFG_FIREWALL_POLICY_DROP &&
		    replaces(document->firewall, "nftables:ip/filter") &&
		    replaces(document->firewall, "nftables:ip6/filter"), "a table a family is one firewall");
		check(noted(&import, "`inet more` filters here as well"), "  and a third is said to stay");
		ncfg_document_free(document);
		ncfg_firewall_import_free(&import);
	}
	check(!ncfg_firewall_import_nftables("not json", "", 0, &import, err, sizeof(err)),
	    "what is no ruleset is refused");
}

/* firewalld's table in little, with its shapes: base chains named by kind and
 * hook, a zone's chain gone to always, its parts mostly empty. The whole of a real
 * one, and packets through it, is tests/live/firewalld_import.sh's. */
#define FWD_BASE(name, type, hook) "{\"chain\":{\"family\":\"inet\",\"table\":\"firewalld\",\"name\":\"" \
	name "\",\"type\":\"" type "\",\"hook\":\"" hook "\",\"prio\":10,\"policy\":\"accept\"}},"
#define FWD_CHAIN(name) "{\"chain\":{\"family\":\"inet\",\"table\":\"firewalld\",\"name\":\"" name "\"}},"
#define FWD_RULE(chain, expr) "{\"rule\":{\"family\":\"inet\",\"table\":\"firewalld\",\"chain\":\"" chain \
	"\",\"handle\":7,\"expr\":[" expr "]}},"
#define ON(name) "{\"match\":{\"op\":\"==\",\"left\":{\"meta\":{\"key\":\"iifname\"}},\"right\":\"" name "\"}},"
#define PORT(number) "{\"match\":{\"op\":\"==\",\"left\":{\"payload\":{\"protocol\":\"tcp\",\"field\":" \
	"\"dport\"}},\"right\":" number "}},"
#define GO(name) "{\"jump\":{\"target\":\"" name "\"}}"
#define REFUSE "{\"reject\":{\"type\":\"icmpx\",\"expr\":\"admin-prohibited\"}}"

static void firewalld_s_table(void)
{
	static const char ruleset[] = NFT(
	    "{\"table\":{\"family\":\"inet\",\"name\":\"firewalld\",\"flags\":[\"owner\",\"persist\"]}},"
	    FWD_BASE("nat_POSTROUTING", "nat", "postrouting") FWD_BASE("nat_OUTPUT", "nat", "output")
	    FWD_BASE("filter_PREROUTING", "filter", "prerouting") FWD_BASE("filter_INPUT", "filter", "input")
	    FWD_BASE("filter_OUTPUT", "filter", "output") FWD_CHAIN("filter_INPUT_POLICIES")
	    FWD_CHAIN("filter_OUTPUT_POLICIES") FWD_CHAIN("filter_IN_public") FWD_CHAIN("filter_IN_public_deny")
	    FWD_CHAIN("filter_IN_public_allow") FWD_CHAIN("nat_POST_public") FWD_CHAIN("nat_POST_public_allow")
	    FWD_RULE("nat_POSTROUTING", GO("nat_POST_public")) FWD_RULE("nat_OUTPUT", GO("nat_POST_public"))
	    FWD_RULE("nat_POST_public", GO("nat_POST_public_allow"))
	    FWD_RULE("nat_POST_public_allow", "{\"masquerade\":null}")
	    FWD_RULE("filter_PREROUTING", "{\"drop\":null}")
	    FWD_RULE("filter_INPUT", GO("filter_INPUT_POLICIES")) FWD_RULE("filter_INPUT", REFUSE)
	    FWD_RULE("filter_INPUT", "{\"drop\":null}")
	    FWD_RULE("filter_OUTPUT", GO("filter_OUTPUT_POLICIES"))
	    FWD_RULE("filter_OUTPUT_POLICIES", "{\"return\":null}")
	    FWD_RULE("filter_INPUT_POLICIES", ON("d0") GO("filter_IN_public"))
	    FWD_RULE("filter_INPUT_POLICIES", ON("d0") REFUSE)
	    FWD_RULE("filter_INPUT_POLICIES", GO("filter_IN_public"))
	    FWD_RULE("filter_IN_public", GO("filter_IN_public_deny"))
	    FWD_RULE("filter_IN_public", GO("filter_IN_public_allow"))
	    FWD_RULE("filter_IN_public_allow", PORT("22") "{\"accept\":null}")
	    FWD_RULE("filter_IN_public_allow", PORT("80") "{\"accept\":null}")
	    TABLE("ip", "none"));
	char                    err[NCFG_ERROR_MAX] = "";
	ncfg_firewall_import_t  import;
	ncfg_document_t        *document;
	const ncfg_firewall_t  *firewall;

	if (!ncfg_firewall_import_nftables(ruleset, "", 0, &import, err, sizeof(err))) {
		check(0, "firewalld's table is read");
		return;
	}
	document = compiled(import.text);
	firewall = document ? document->firewall : NULL;
	check(firewall && firewall->replace_count == 0u && noted(&import, "disable --now firewalld"),
	    "firewalld's is offered, to stand beside its own until that is stopped");
	check(firewall && firewall->input.rule_count == 5u &&
	    firewall->input.rules[0].action == NCFG_FIREWALL_JUMP &&
	    firewall->input.rules[1].action == NCFG_FIREWALL_REJECT &&
	    firewall->input.rules[2].action == NCFG_FIREWALL_ACCEPT &&
	    firewall->input.rules[3].action == NCFG_FIREWALL_ACCEPT &&
	    firewall->input.rules[4].action == NCFG_FIREWALL_REJECT,
	    "  a chain always gone to is written where it is gone from, in its place");
	check(firewall && firewall->chain_count == 1u && strcmp(firewall->chains[0].name, "IN_public") == 0 &&
	    firewall->chains[0].rule_count == 2u, "  one gone to by a zone's interface is a chain, whole");
	check(firewall && firewall->output.rule_count == 0u, "  and one that says nothing is not there");
	check(import.left_count == 0u && noted(&import, "which can follow and stops with it"),
	    "  what it translates is said to follow");
	check(noted(&import, "spoofed = true"), "  and so is its check of where IPv6 comes from");
	ncfg_document_free(document);
	ncfg_firewall_import_free(&import);
}

/* What firewalld translates, with the ways it goes to a zone's chain: by the
 * interface, again for each a packet came from, and for what is in no zone. */
#define OUT(name) "{\"match\":{\"op\":\"==\",\"left\":{\"meta\":{\"key\":\"oifname\"}},\"right\":\"" name "\"}},"
#define HIDES "{\"match\":{\"op\":\"!=\",\"left\":{\"meta\":{\"key\":\"oifname\"}},\"right\":\"lo\"}}," \
	"{\"masquerade\":null}"
#define RULE_AT(handle, chain, expr) "{\"rule\":{\"family\":\"inet\",\"table\":\"firewalld\",\"chain\":\"" \
	chain "\",\"handle\":" handle ",\"expr\":[" expr "]}},"

static void firewalld_s_translations(void)
{
	static const char ruleset[] = NFT(
	    FWD_BASE("nat_POSTROUTING", "nat", "postrouting") FWD_BASE("nat_PREROUTING", "nat", "prerouting")
	    RULE_AT("1", "nat_POSTROUTING", GO("nat_POST_Z"))
	    RULE_AT("2", "nat_POST_Z", ON("lan0") OUT("wan0") GO("nat_POST_ext"))
	    RULE_AT("3", "nat_POST_Z", OUT("wan0") GO("nat_POST_ext"))
	    RULE_AT("4", "nat_POST_Z", OUT("wan0") "{\"return\":null}")
	    RULE_AT("5", "nat_POST_Z", GO("nat_POST_ext"))
	    RULE_AT("6", "nat_POST_ext", HIDES)
	    RULE_AT("7", "nat_PREROUTING", GO("nat_PRE_Z"))
	    RULE_AT("8", "nat_PRE_Z", ON("wan0") GO("nat_PRE_ext"))
	    RULE_AT("9", "nat_PRE_Z", GO("nat_PRE_ext"))
	    RULE_AT("10", "nat_PRE_ext", PORT("8443") "{\"dnat\":{\"family\":\"ip\",\"addr\":\"192.168.1.9\","
	        "\"port\":443}}")
	    RULE_AT("11", "nat_PRE_ext", PORT("2222") "{\"redirect\":{\"port\":22}}")
	    RULE_AT("12", "nat_PRE_ext", PORT("70") "{\"dnat\":{\"family\":\"ip6\",\"addr\":\"fd00::9\"}}")
	    RULE_AT("13", "nat_PRE_ext", "{\"match\":{\"op\":\"==\",\"left\":{\"meta\":{\"key\":\"mark\"}},"
	        "\"right\":1}}," PORT("71") "{\"redirect\":{\"port\":22}}")
	    RULE_AT("14", "nat_PRE_Z", ON("other0") GO("nat_PRE_other"))
	    RULE_AT("15", "nat_PRE_other", PORT("72") "{\"redirect\":{\"port\":22}}")
	    TABLE("ip", "none"));
	static const char have[] = "device \"wan0\" { kind = \"physical\" }\n"
	    "interface \"wan0\" { config = [\"203.0.113.1/24\"] }\n";
	char                   err[NCFG_ERROR_MAX] = "";
	char                   both[4096];
	ncfg_observed_t        observed;
	ncfg_firewall_import_t import;
	ncfg_document_t       *desired = compiled(have);
	ncfg_document_t       *then = NULL;
	const ncfg_interface_t *wan;
	size_t                 at;
	int                    marks = 0;
	int                    places = 0;

	memset(&observed, 0, sizeof(observed));
	if (!desired || !ncfg_firewall_import_table_translations(ruleset, "", "inet/firewalld", 0, desired, &observed, 0,
	        &import, err, sizeof(err))) {
		check(0, "what firewalld translates is read");
		ncfg_document_free(desired);
		return;
	}
	(void)snprintf(both, sizeof(both), "%s%s", have, import.text ? import.text : "");
	then = compiled(both);
	wan = then ? &then->interfaces[0] : NULL;
	check(wan && wan->nat.has && wan->nat.value && wan->port_forward_count == 2u && import.name &&
	    strcmp(import.name, "translation") == 0 && !strstr(import.text, "replaces"),
	    "firewalld's masquerade and forwards are its interface's, once each, and take nothing out");
	for (at = 0; at < import.left_count; at++) {
		marks += strstr(import.left[at].why, "`mark`") != NULL;
		places += strstr(import.left[at].why, "no `interface other0`") != NULL;
	}
	check(import.left_count == 3u && marks == 1 && places == 1,
	    "  one for IPv6, one by a mark and one at no interface of ours are each named");
	ncfg_firewall_import_free(&import);
	check(then && ncfg_firewall_import_table_translations(ruleset, "", "inet/firewalld", 0, then, &observed, 0, &import,
	    err, sizeof(err)) && !import.text && import.left_count == 3u,
	    "  and what netcfgd has is not offered again");
	if (then) {
		ncfg_firewall_import_free(&import);
	}
	check(ncfg_firewall_import_table_translations(ruleset, "", "inet/firewalld", 0, desired, &observed, 1, &import, err,
	    sizeof(err)) && import.text && !strstr(import.text, "nat = true") && import.left_count == 4u,
	    "  a masquerade of IPv4 alone is named where IPv6 is routed, `nat` being both's");
	ncfg_firewall_import_free(&import);
	ncfg_document_free(then);
	ncfg_document_free(desired);
}

/* A save as the observation holds it: lines, without counters. */
static size_t lines_of(char *text, const char **out, size_t room)
{
	char  *rest = NULL;
	char  *line;
	size_t count = 0;

	for (line = strtok_r(text, "\n", &rest); line && count < room;
	    line = strtok_r(NULL, "\n", &rest)) {
		char *counters = line[0] == ':' ? strstr(line, " [") : NULL;

		if (counters) {
			*counters = '\0';
		}
		out[count++] = line;
	}
	return count;
}

static void the_old_rules_go_and_come_back(void)
{
	static const char *const entries[] = { "iptables:filter/INPUT", "iptables:filter/LOGDROP",
		"iptables:filter/mine" };
	static const char *const now[] = { "*filter", ":INPUT ACCEPT", ":LIBVIRT_INP -",
		"-A INPUT -j LIBVIRT_INP" };
	static const char *const loaded[] = { "*filter", ":INPUT DROP", "-A INPUT -i lo -j ACCEPT" };
	char        *text = strdup(hard4);
	const char  *lines[128];
	const size_t count = text ? lines_of(text, lines, 128u) : 0u;
	char       **held = NULL;
	size_t       held_count = 0;
	ncfg_buf_t   script;
	ncfg_buf_t   records;
	ncfg_buf_t   back;
	ncfg_buf_t   rest;

	ncfg_buf_init(&script, 0);
	ncfg_buf_init(&records, 0);
	ncfg_buf_init(&back, 0);
	ncfg_buf_init(&rest, 0);
	check(ncfg_replaced_take_out(NCFG_RULES_LEGACY4, lines, count, entries, 3u, &script, &records) &&
	    strstr(ncfg_buf_text(&script), ":INPUT ACCEPT [0:0]\n-F INPUT\n-A INPUT -j LIBVIRT_INP\n"),
	    "a base chain is emptied but for the jump to another program's");
	check(strstr(ncfg_buf_text(&script), "-X LOGDROP") && !strstr(ncfg_buf_text(&script), "-X mine"),
	    "a chain of one's own goes, unless a rule that stays still goes to it");
	check(!strstr(ncfg_buf_text(&script), "FORWARD") && !strstr(ncfg_buf_text(&script), "DOCKER"),
	    "  and nothing that was not named is touched");
	check(ncfg_replaced_entries(ncfg_buf_text(&records), &held, &held_count) && held_count == 2u,
	    "what went is on record");
	while (held_count) {
		free(held[--held_count]);
	}
	free(held);
	check(ncfg_replaced_put_back(ncfg_buf_text(&records), NCFG_RULES_LEGACY4, now, 4u, NULL, 0u,
	    &back) && strstr(ncfg_buf_text(&back), ":INPUT DROP [0:0]") &&
	    strstr(ncfg_buf_text(&back), "-F INPUT\n-A INPUT -j LIBVIRT_INP\n-A INPUT -m conntrack"),
	    "back, the policy and the rules are as they were, in order");
	check(strstr(ncfg_buf_text(&back), "-A LOGDROP -j DROP") != NULL, "  with the chain that went");
	ncfg_buf_free(&back);
	ncfg_buf_init(&back, 0);
	check(ncfg_replaced_put_back(ncfg_buf_text(&records), NCFG_RULES_LEGACY4, loaded, 3u, NULL, 0u,
	    &back) && back.length == 0u, "rules a boot script has loaded again are left as they are");
	ncfg_buf_free(&back);
	ncfg_buf_init(&back, 0);
	check(ncfg_replaced_put_back(ncfg_buf_text(&records), NCFG_RULES_LEGACY4, now, 4u, entries, 3u,
	    &back) && back.length == 0u, "what is still replaced does not come back");
	check(ncfg_replaced_keep(ncfg_buf_text(&records), entries, 1u, &rest) &&
	    strstr(ncfg_buf_text(&rest), "filter INPUT") && !strstr(ncfg_buf_text(&rest), "@ iptables-"
	    "legacy4 filter LOGDROP"), "  and a record goes when its entry does");
	ncfg_buf_free(&script);
	ncfg_buf_init(&script, 0);
	check(ncfg_replaced_take_out(NCFG_RULES_LEGACY4, now, 4u, entries, 3u, &script, NULL) &&
	    script.length == 0u, "taken out, there is nothing more to take out");
	check(ncfg_replaces_valid("iptables:filter/INPUT") && ncfg_replaces_valid("nftables:inet/fw4") &&
	    !ncfg_replaces_valid("filter/INPUT") && !ncfg_replaces_valid("iptables:filter") &&
	    !ncfg_replaces_valid("iptables:filter/IN PUT") && !ncfg_replaces_valid("iptables:filter/-X"),
	    "an entry is a holder, a table and a chain, and nothing iptables reads as more");
	ncfg_buf_free(&script);
	ncfg_buf_free(&records);
	ncfg_buf_free(&back);
	ncfg_buf_free(&rest);
	free(text);
}

int main(void)
{
	the_estate_s_firewalls_convert_whole();
	what_the_hard_shapes_become();
	one_family_alone();
	which_nftables_table_is_taken();
	firewalld_s_table();
	firewalld_s_translations();
	what_iptables_translates();
	the_old_rules_go_and_come_back();
	if (failures) {
		printf("firewall_import_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("firewall_import_test: all passed\n");
	return 0;
}
