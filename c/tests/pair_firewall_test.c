/*
 * pair_firewall_test.c -- what `ncfg pair` says of a firewall that would drop
 * a join (`ncfg_cli_pair_firewall_notes`, project.md 10.1036).
 *
 * The cases of 2026-12-14: the ml350's legacy iptables before its fuzznet
 * rule (INPUT drops, nothing names 48090 -- the note, with the command) and
 * after it (nothing said); an INPUT that accepts; the port named only in
 * another table; and nftables' own droppers, as before.
 *
 * HOW IT STOPS: no loop waits on anything.
 */
#include "ncfg/cli.h"
#include "ncfg/observed.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* What the notes say for `lines` as legacy IPv4 and `droppers` as nftables'. */
static char *said(const char *const *lines, size_t count, const char *const *droppers,
    size_t dropper_count)
{
	ncfg_observed_t observed;
	char           *text = NULL;
	size_t          size = 0;
	FILE           *out = open_memstream(&text, &size);

	memset(&observed, 0, sizeof(observed));
	observed.iptables_legacy = (char **)(uintptr_t)lines;
	observed.iptables_legacy_count = count;
	observed.input_droppers = (char **)(uintptr_t)droppers;
	observed.input_dropper_count = dropper_count;
	if (out) {
		ncfg_cli_pair_firewall_notes(out, &observed, 48090u);
		fclose(out);
	}
	return text ? text : strdup("");
}

int main(void)
{
	static const char *const before[] = {
		"*nat", ":PREROUTING ACCEPT", "COMMIT", "*filter", ":INPUT DROP", ":FORWARD DROP",
		":OUTPUT ACCEPT", "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -p tcp -m tcp --dport 22 -m comment --comment SSH -j SSH", "COMMIT",
	};
	static const char *const after[] = {
		"*filter", ":INPUT DROP",
		"-A INPUT -s 10.0.0.0/16 -p udp -m udp --dport 48090 -m comment --comment fuzznet -j ACCEPT",
		"COMMIT",
	};
	static const char *const accepts[] = { "*filter", ":INPUT ACCEPT", "COMMIT" };
	static const char *const elsewhere[] = {
		"*nat", "-A INPUT -p udp --dport 48090 -j ACCEPT", "COMMIT", "*filter", ":INPUT DROP",
		"COMMIT",
	};
	static const char *const nft[] = { "ip filter/INPUT" };
	char                    *text;

	text = said(before, sizeof(before) / sizeof(before[0]), NULL, 0);
	check(strstr(text, "legacy iptables drops") && strstr(text, "UDP port 48090") &&
	          strstr(text, "iptables -I INPUT -s LAN/PREFIX -p udp --dport 48090 -j ACCEPT"),
	    "legacy INPUT drops and nothing names the port: said, with the command");
	free(text);
	text = said(after, sizeof(after) / sizeof(after[0]), NULL, 0);
	check(text[0] == '\0', "  and once a rule names it, nothing is said");
	free(text);
	text = said(accepts, sizeof(accepts) / sizeof(accepts[0]), NULL, 0);
	check(text[0] == '\0', "an INPUT that accepts drops no join");
	free(text);
	text = said(elsewhere, sizeof(elsewhere) / sizeof(elsewhere[0]), NULL, 0);
	check(strstr(text, "legacy iptables drops") != NULL,
	    "the port named in another table lets nothing through filter's INPUT");
	free(text);
	text = said(NULL, 0, nft, 1u);
	check(strstr(text, "(ip filter/INPUT) drops") && !strstr(text, "legacy"),
	    "nftables' own dropper is said as before, and alone");
	free(text);
	printf("pair_firewall_test: %s\n", failures ? "FAILED" : "all passed");
	return failures ? 1 : 0;
}
