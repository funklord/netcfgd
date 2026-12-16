/*
 * plan_input_test.c -- what netcfgd runs, against what its own firewall drops
 * (doc/journal.md 10.620).
 *
 * WHAT IS CHECKED
 *   An `input` chain that drops by default is said, once, where it accepts no
 *   replies; and per interface where it would starve a DHCPv6 client or IPv6
 *   itself, and per WireGuard device where it would drop a peer's handshake.
 *   Each warning names the rule to write, and the rule named silences it --
 *   which is what proves the rule is the right one. And the regression the
 *   shared test had: a rule limited to `established` does not accept new
 *   traffic, so it no longer silences the DHCP server's warning.
 */
#include "planfix.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	printf("%-74s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

#define DROPPING(rules) \
	",\"firewall\":{\"input\":{\"policy\":\"drop\",\"rules\":[" rules "]}," \
	"\"forward\":{\"policy\":\"accept\"},\"output\":{\"policy\":\"accept\"}}"
#define REPLIES \
	"{\"name\":\"established\",\"action\":\"accept\",\"states\":[\"established\",\"related\"]}"
#define WAN_DEVICE "{\"name\":\"wan0\",\"kind\":{\"kind\":\"physical\"}}"
#define WAN(sources) "{\"name\":\"wan0\",\"addressing\":[" sources "]}"
#define DHCP6 "{\"source\":\"dhcp6\"}"
#define DHCP4 "{\"source\":\"dhcp4\"}"
#define WG_DEVICE \
	"{\"name\":\"wg0\",\"kind\":{\"kind\":\"wire_guard\"," \
	"\"private_key\":{\"provider\":\"keyring\",\"name\":\"wg\"},\"listen_port\":51820," \
	"\"peers\":[]}}"

static ncfg_plan_t *plan_of(const char *devices, const char *interfaces, const char *rules,
    ncfg_document_t **document, ncfg_observed_t **observed)
{
	return planfix_plan(devices, interfaces, "", rules, "\"links\":[]", document, observed);
}

static void no_replies_is_said_once(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(WAN_DEVICE, WAN(DHCP4), DROPPING(""), &document,
	    &observed);

	check(plan && planfix_warned(plan, "accepts no replies") &&
	        planfix_warned(plan, "state = [\"established\", \"related\"]"),
	    "an input chain dropping every reply is said, with the rule that fixes it");
	planfix_release(plan, document, observed);

	plan = plan_of(WAN_DEVICE, WAN(DHCP4), DROPPING(REPLIES), &document, &observed);
	check(plan && !planfix_warned(plan, "accepts no replies"),
	    "  and is silent once that rule is there");
	planfix_release(plan, document, observed);

	plan = plan_of(WAN_DEVICE, WAN(DHCP4), "", &document, &observed);
	check(plan && !planfix_warned(plan, "input chain"),
	    "  and nothing is said with no firewall at all");
	planfix_release(plan, document, observed);
}

static void a_dhcpv6_client_and_ipv6_are_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(WAN_DEVICE, WAN(DHCP6), DROPPING(REPLIES), &document,
	    &observed);

	check(plan && planfix_warned(plan, "no rule accepting DHCPv6 replies on wan0") &&
	        planfix_warned(plan, "port = [546]; interface = \"wan0\""),
	    "a DHCPv6 client behind a dropping input chain is said, even with replies accepted");
	check(plan && planfix_warned(plan, "no rule accepting ICMPv6 on wan0") &&
	        planfix_warned(plan, "protocol = \"icmpv6\"; interface = \"wan0\""),
	    "  and so is IPv6 itself, neighbour discovery being dropped");
	planfix_release(plan, document, observed);

	plan = plan_of(WAN_DEVICE, WAN(DHCP6), DROPPING(REPLIES
	    ",{\"name\":\"dhcpv6\",\"action\":\"accept\",\"protocol\":\"udp\",\"ports\":[546],"
	    "\"interface\":\"wan0\"},{\"name\":\"icmpv6\",\"action\":\"accept\","
	    "\"protocol\":\"icmpv6\",\"interface\":\"wan0\"}"), &document, &observed);
	check(plan && !planfix_warned(plan, "DHCPv6 replies") && !planfix_warned(plan, "ICMPv6"),
	    "  and neither once the rules each warning names are there");
	planfix_release(plan, document, observed);

	plan = plan_of(WAN_DEVICE, WAN(DHCP4), DROPPING(REPLIES), &document, &observed);
	check(plan && !planfix_warned(plan, "DHCPv6") && !planfix_warned(plan, "ICMPv6"),
	    "  while an IPv4-only interface is told about neither");
	planfix_release(plan, document, observed);
}

static void a_wireguard_listener_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(WG_DEVICE, "", DROPPING(REPLIES), &document, &observed);

	check(plan && planfix_warned(plan, "no rule accepting UDP 51820, where wg0 listens") &&
	        planfix_warned(plan, "protocol = \"udp\"; port = [51820] }"),
	    "a WireGuard device listening behind a dropping input chain is said");
	planfix_release(plan, document, observed);

	plan = plan_of(WG_DEVICE, "", DROPPING(REPLIES
	    ",{\"name\":\"wg\",\"action\":\"accept\",\"protocol\":\"udp\",\"ports\":[51820]}"),
	    &document, &observed);
	check(plan && !planfix_warned(plan, "where wg0 listens"),
	    "  and is silent once its port is accepted");
	planfix_release(plan, document, observed);
}

/* The shared test counted any accept rule with no protocol and no port, so a
 * rule limited to replies silenced the DHCP server's warning while letting no
 * request in. */
static void a_rule_for_replies_lets_no_request_in(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	/* The link observed up, because the DHCP server is planned from inside
	 * the link loop and a link that is not there plans nothing. */
	ncfg_plan_t     *plan = planfix_plan(
	    "{\"name\":\"br0\",\"kind\":{\"kind\":\"physical\"}}",
	    "{\"name\":\"br0\",\"addressing\":[{\"source\":\"static\","
	    "\"address\":\"192.168.1.1/24\"}],\"dhcp_server\":{\"dns\":[\"9.9.9.9\"]}}",
	    "", DROPPING(REPLIES), "\"links\":[" PLANFIX_LINK("br0", "") "]", &document,
	    &observed);

	check(plan && planfix_warned(plan, "no rule accepting DHCP on br0"),
	    "a rule accepting only replies does not count as accepting DHCP requests");
	planfix_release(plan, document, observed);
}

/* A masquerading router whose forward chain drops the replies. */
#define FORWARD_DROPPING(rules) \
	",\"firewall\":{\"input\":{\"policy\":\"accept\"},\"forward\":{\"policy\":\"drop\"," \
	"\"rules\":[" rules "]},\"output\":{\"policy\":\"accept\"}}"
#define MASQUERADING "{\"name\":\"wan0\",\"nat\":true,\"addressing\":[" DHCP4 "]}"

static void a_masquerade_whose_replies_are_dropped_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(WAN_DEVICE, MASQUERADING, FORWARD_DROPPING(""), &document,
	    &observed);

	check(plan && planfix_warned(plan, "wan0 masquerades and the firewall's forward chain") &&
	        planfix_warned(plan, "to `forward`"),
	    "a masquerade whose forward chain drops every reply is said");
	planfix_release(plan, document, observed);

	plan = plan_of(WAN_DEVICE, MASQUERADING, FORWARD_DROPPING(REPLIES), &document, &observed);
	check(plan && !planfix_warned(plan, "masquerades"),
	    "  and is silent once replies are accepted there");
	planfix_release(plan, document, observed);
}

/*
 * A bridge's forwarded frames, through a forward chain that drops (10.891):
 * Docker's `ip filter/FORWARD` once br_netfilter's switch is on. Said per
 * bridge with two ports, and only where both halves are true.
 */
#define RING_BRIDGE \
	"{\"name\":\"br-storage\",\"kind\":{\"kind\":\"bridge\"," \
	"\"members\":[\"eth2\",\"eth3\"],\"stp\":true,\"vlan_filtering\":false}}"
#define DOCKER_FORWARD "\"forward_droppers\":[\"ip filter/FORWARD\"]"

static void a_bridge_another_table_drops_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan;

	plan = planfix_plan(RING_BRIDGE, "", "", "",
	    "\"links\":[]," DOCKER_FORWARD ",\"bridge_nf_call_iptables\":true", &document,
	    &observed);
	check(plan && planfix_warned(plan, "br-storage forwards between its ports") &&
	        planfix_warned(plan, "`ip filter/FORWARD`") &&
	        planfix_warned(plan, "-i br-storage -o br-storage -j ACCEPT"),
	    "a bridge whose frames Docker's forward chain drops is said, with the remedy");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RING_BRIDGE, "", "", "",
	    "\"links\":[]," DOCKER_FORWARD ",\"bridge_nf_call_iptables\":false", &document,
	    &observed);
	check(plan && !planfix_warned(plan, "forwards between its ports"),
	    "  and not with br_netfilter's switch off");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RING_BRIDGE, "", "", "",
	    "\"links\":[],\"forward_droppers\":[\"ip6 filter/FORWARD\"],"
	    "\"bridge_nf_call_iptables\":true,\"bridge_nf_call_ip6tables\":false", &document,
	    &observed);
	check(plan && !planfix_warned(plan, "forwards between its ports"),
	    "  nor where only the other family's chain drops");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RING_BRIDGE, "", "", "",
	    "\"links\":[],\"bridge_nf_call_iptables\":true", &document, &observed);
	check(plan && !planfix_warned(plan, "forwards between its ports"),
	    "  nor where no forward chain drops");
	planfix_release(plan, document, observed);
}

/* Open to its estate behind netcfgd's own dropping input: said, until a rule
 * lets the port in (10.966). */
static void a_remote_the_firewall_shuts_out_is_said(void)
{
#define REMOTE_FIREWALL(remote, rules) \
	"{\"schema_version\":{\"major\":1,\"minor\":1},\"generated_by\":\"t\"," \
	"\"globals\":{\"remote\":{" remote "}},\"devices\":[],\"interfaces\":[]," \
	"\"networks\":[],\"firewall\":{\"input\":{\"policy\":\"drop\",\"rules\":[" rules "]}}}"
	/* The loopback's rule is in every firewall and lets nobody in. */
#define SHUT "{\"name\":\"loopback\",\"action\":\"accept\",\"interface\":\"lo\"}"
#define LET "{\"name\":\"estate\",\"action\":\"accept\",\"protocol\":\"udp\",\"ports\":[48090]}"
	static const struct {
		const char *text;
		const char *warned; /* NULL for nothing said of the port */
		const char *what;
	} cases[] = {
		{ REMOTE_FIREWALL("\"view\":true", SHUT), "to its estate",
		    "a machine open to its estate and shut by its own firewall is said" },
		{ REMOTE_FIREWALL("\"view\":true", LET), NULL, "  and not once a rule lets the port in" },
		/* Visitors come to the same port, alone or not (10.1049). */
		{ REMOTE_FIREWALL("\"visitors\":\"view\"", SHUT), "to visitors",
		    "one open to visitors alone and shut is said too" },
		{ REMOTE_FIREWALL("\"visitors\":\"view\"", LET), NULL, "  until a rule lets them in" },
		{ REMOTE_FIREWALL("\"visitors\":\"none\"", SHUT), NULL, "  and nothing where it takes none" },
	};
	size_t which;

	for (which = 0; which < sizeof(cases) / sizeof(cases[0]); which++) {
		const char      *text = cases[which].text;
		char             err[NCFG_ERROR_MAX] = "";
		ncfg_document_t *document = ncfg_document_read(text, strlen(text), err, sizeof(err));
		ncfg_observed_t *observed = planfix_observed("\"links\":[]");
		ncfg_plan_t     *plan = document && observed ?
		    ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;

		if (!plan) {
			printf("  %s\n", err);
		}
		check(plan && planfix_warned(plan, "accepting UDP 48090") == (cases[which].warned != NULL) &&
		        (!cases[which].warned || planfix_warned(plan, cases[which].warned)),
		    cases[which].what);
		planfix_release(plan, document, observed);
	}
}

int main(void)
{
	a_bridge_another_table_drops_is_said();
	a_remote_the_firewall_shuts_out_is_said();
	a_masquerade_whose_replies_are_dropped_is_said();
	no_replies_is_said_once();
	a_dhcpv6_client_and_ipv6_are_said();
	a_wireguard_listener_is_said();
	a_rule_for_replies_lets_no_request_in();
	printf("plan_input_test: %d checks, %d failed\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
