/*
 * plan_setting_test.c -- the `nat` setting and the `ipv6_token`.
 *
 * WHY THE TWO ARE ONE FILE
 *   They are the two per-interface settings that are neither an address nor an
 *   attribute of the link the kernel reports back in a dump, and each is one
 *   pass with no teardown half. What they share is the reason there is no
 *   teardown: netcfgd cannot tell a token it set from one an operator set by
 *   hand, and the NAT table is replaced whole rather than diffed, so an empty
 *   list *is* the removal. Both of those are cases here.
 *
 * THE PROPERTY BOTH PASSES HAVE TO KEEP
 *   **Applying a plan twice produces an empty second plan.** For the token
 *   that means comparing `::5` against the `0:0:0:0:0:0:0:5` the kernel may
 *   report as the same token rather than as two, which is 10.200's shape
 *   applied to something that is not an address the document installs. For NAT
 *   it means comparing two lists in one order, which is why the wanted list is
 *   sorted before it is compared and before it is sent.
 *
 *   Two JSON documents and nothing else: planning is pure, so nothing here
 *   opens a socket, reads a file or touches the machine's own network.
 */
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/nft.h"
#include "ncfg/observed.h"
#include "ncfg/plan.h"
#include "ncfg/sha256.h"

#include "planfix.h"

#include <stdio.h>
#include <stdlib.h>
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

/* ------------------------------------------------------------------------ *
 * Fixtures
 * ------------------------------------------------------------------------ */

#define DEVICE(name) "{\"name\":\"" name "\",\"kind\":{\"kind\":\"physical\"}}"

static ncfg_plan_t *plan_of(const char *devices, const char *interfaces, const char *observation,
    ncfg_document_t **document_out, ncfg_observed_t **observed_out)
{
	return planfix_plan(devices, interfaces, "", "", observation, document_out, observed_out);
}

/* The plan as the control socket sends it, so a case can assert a field a
 * struct walk would have to reach three unions deep for. */
static char *written(const ncfg_plan_t *plan)
{
	ncfg_buf_t buf;
	char       message[NCFG_ERROR_MAX];
	char      *text;

	ncfg_buf_init(&buf, 0);
	if (!ncfg_plan_write(plan, &buf, message, sizeof(message))) {
		printf("  could not write the plan: %s\n", message);
		ncfg_buf_free(&buf);
		return NULL;
	}
	text = ncfg_buf_take(&buf, NULL);
	ncfg_buf_free(&buf);
	return text;
}

static int wrote(const ncfg_plan_t *plan, const char *fragment)
{
	char *text = written(plan);
	int   found;

	if (!text) {
		return 0;
	}
	found = strstr(text, fragment) != NULL;
	if (!found) {
		printf("  the plan does not carry `%s`\n", fragment);
	}
	free(text);
	return found;
}

/* The same question asked the other way, and quiet about the answer it wants,
 * so a passing negative does not print a line saying the plan is right. */
static int lacks(const ncfg_plan_t *plan, const char *fragment)
{
	char *text = written(plan);
	int   absent;

	if (!text) {
		return 0;
	}
	absent = strstr(text, fragment) == NULL;
	if (!absent) {
		printf("  the plan carries `%s`, and should not\n", fragment);
	}
	free(text);
	return absent;
}

/* ------------------------------------------------------------------------ *
 * `nat`
 * ------------------------------------------------------------------------ */

/*
 * The whole diff, which is two sorted lists of names.
 *
 * Decision 0022 gives netcfgd one table and one thing to say with it, so there
 * is no per-rule reconciliation because there is no per-rule change. Sorted
 * because the comparison is against a list the observer produced, and a
 * comparison that depended on the order the operator wrote the blocks in would
 * replace the table on a document nobody edited.
 */
static void the_uplinks_are_a_sorted_list_replaced_whole(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("wan1") "," DEVICE("wan0"),
	    "{\"name\":\"wan1\",\"addressing\":[],\"nat\":true},"
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true,\"forwarding\":true}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "," PLANFIX_LINK("wan1", "") "]",
	    &document, &observed);

	check(plan && planfix_count(plan, "nftables.replace") == 1u,
	    "two interfaces asking for NAT are one action, not two");
	check(plan && wrote(plan, "\"uplinks\":[\"wan0\",\"wan1\"]"),
	    "and the uplinks are sorted, whatever order the document put them in");
	check(plan && planfix_for_field(plan, "nftables.replace", "nat") != NULL,
	    "and the reason names the setting rather than an interface");
	check(plan && planfix_action(plan, "nftables.replace") &&
	    planfix_action(plan, "nftables.replace")->has_inverse,
	    "and it carries the table as it stands, which is a real way back");
	check(plan && !planfix_warned(plan, "does not act on it"),
	    "and nothing warns that this build is holding the setting and not acting on it");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0") "," DEVICE("wan1"),
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true,\"forwarding\":true},"
	    "{\"name\":\"wan1\",\"addressing\":[],\"nat\":true}",
	    /* The link forwards already, so the sysctl pass has nothing to say
	     * either: an "empty" that one other pass was filling would prove
	     * nothing about this one. */
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") ","
	    PLANFIX_LINK("wan1", "") "],\"nat\":[\"wan0\",\"wan1\"]",
	    &document, &observed);
	check(plan && ncfg_plan_is_empty(plan),
	    "and a table already holding exactly those plans nothing on the second run");
	planfix_release(plan, document, observed);
}

/*
 * Port forwards ride the same op (0298): planned where the table's forwards
 * differ from the document's, the reason naming `port_forwards`; nothing
 * planned where the table holds them; and the two things a forward needs and
 * does not set -- forwarding on the interface it arrives on, and an accept in
 * a forward chain that drops by default -- said before the apply.
 */
#define WAN_FORWARDING \
	"{\"name\":\"wan0\",\"addressing\":[],\"nat\":true,\"forwarding\":true," \
	"\"port_forwards\":[{\"name\":\"web\",\"protocol\":\"tcp\",\"port\":443," \
	"\"to\":\"192.168.1.10\",\"to_port\":8443}]}"
#define WEB_INSTALLED \
	",\"port_forwards\":[{\"interface\":\"wan0\",\"name\":\"web\",\"digest\":\"0\"," \
	"\"protocol\":\"tcp\",\"port\":443,\"to\":\"192.168.1.10\",\"to_port\":8443}]"

static void port_forwards_ride_the_table(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("wan0"), WAN_FORWARDING,
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") "],\"nat\":[\"wan0\"]",
	    &document, &observed);

	check(plan && planfix_count(plan, "nftables.replace") == 1u &&
	    planfix_for_field(plan, "nftables.replace", "port_forwards") != NULL,
	    "a forward the table lacks replaces the table, the reason naming port_forwards");
	check(plan && wrote(plan, "\"port_forwards\":[{\"kind\":\"forward\",\"interface\":\"wan0\","
	                          "\"name\":\"web\","
	                          "\"protocol\":\"tcp\",\"port\":443,\"to\":\"192.168.1.10\","
	                          "\"to_port\":8443"),
	    "  carrying the forward whole");
	check(plan && planfix_for_field(plan, "nftables.replace", "port_forwards") &&
	    strstr(planfix_for_field(plan, "nftables.replace", "port_forwards")->reason.desired,
	        "wan0/web tcp 443 -> 192.168.1.10:8443") != NULL,
	    "  and saying what it forwards, in words");
	check(plan && !planfix_warned(plan, "does not have `forwarding = true`"),
	    "  with no forwarding warning where the interface forwards");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0"), WAN_FORWARDING,
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") "],\"nat\":[\"wan0\"]"
	    WEB_INSTALLED, &document, &observed);
	check(plan && ncfg_plan_is_empty(plan), "a table already holding the forward plans nothing");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0"),
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true,"
	    "\"port_forwards\":[{\"name\":\"web\",\"protocol\":\"tcp\",\"port\":443,"
	    "\"to\":\"192.168.1.10\"}]}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "],\"nat\":[\"wan0\"]", &document, &observed);
	check(plan && planfix_warned(plan, "`wan0` forwards ports but does not have `forwarding = true`"),
	    "a forward on an interface that does not forward is warned about");
	planfix_release(plan, document, observed);

	plan = planfix_plan(DEVICE("wan0"), WAN_FORWARDING, "",
	    ",\"firewall\":{\"input\":{\"policy\":\"accept\"},\"forward\":{\"policy\":\"drop\"},"
	    "\"output\":{\"policy\":\"accept\"}}",
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") "]", &document, &observed);
	check(plan && planfix_warned(plan, "the firewall's forward chain drops by default") &&
	    planfix_warned(plan, "accept \"web\" { protocol = \"tcp\"; port = [8443]; "
	                         "to = [\"192.168.1.10\"] }"),
	    "a forward chain dropping by default is warned about, naming the rule to add");
	planfix_release(plan, document, observed);

	plan = planfix_plan(DEVICE("wan0"), WAN_FORWARDING, "",
	    ",\"firewall\":{\"input\":{\"policy\":\"accept\"},\"forward\":{\"policy\":\"drop\","
	    "\"rules\":[{\"name\":\"web\",\"action\":\"accept\",\"protocol\":\"tcp\","
	    "\"ports\":[8443],\"to\":[\"192.168.1.10\"]}]},\"output\":{\"policy\":\"accept\"}}",
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") "]", &document, &observed);
	/* The forward's own warning by its own words: the masquerade's (10.620)
	 * shares the opening, and this fixture masquerades with no replies rule,
	 * so that one is right to stay. */
	check(plan && !planfix_warned(plan, "with no accept rule naming that address"),
	    "  and not once an accept rule names the host");
	planfix_release(plan, document, observed);

	/* One rule accepting translated connections covers every forward (0310),
	 * so it quiets the warning without naming any host. */
	plan = planfix_plan(DEVICE("wan0"), WAN_FORWARDING, "",
	    ",\"firewall\":{\"input\":{\"policy\":\"accept\"},\"forward\":{\"policy\":\"drop\","
	    "\"rules\":[{\"name\":\"mapped\",\"action\":\"accept\",\"protocol\":\"any\","
	    "\"translated\":true}]},\"output\":{\"policy\":\"accept\"}}",
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") "]", &document, &observed);
	check(plan && !planfix_warned(plan, "with no accept rule naming that address"),
	    "  nor once one accepts every translated connection");
	planfix_release(plan, document, observed);
}

/*
 * UPnP (0310): the holder's warning every time it is on, the forward chain's
 * when it drops and accepts nothing translated, and miniupnpd started on its
 * uplink after that interface's own actions.
 */
static ncfg_plan_t *upnp_plan(const char *firewall, ncfg_document_t **document_out,
    ncfg_observed_t **observed_out)
{
	static char *lan[] = { (char *)"lan0" };
	char         message[NCFG_ERROR_MAX];
	ncfg_upnp_t *upnp;

	*document_out = planfix_document(DEVICE("lan0") "," DEVICE("wan0"),
	    "{\"name\":\"lan0\",\"addressing\":[{\"source\":\"static\","
	    "\"address\":\"192.168.7.1/24\"}],\"forwarding\":true},"
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true,\"forwarding\":true}", "",
	    firewall);
	*observed_out = planfix_observed("\"links\":[" PLANFIX_LINK("lan0", "") ","
	    PLANFIX_LINK("wan0", "") "]");
	if (!*document_out || !*observed_out) {
		return NULL;
	}
	upnp = calloc(1u, sizeof(*upnp));
	if (!upnp) {
		return NULL;
	}
	/* Owned by the document from here, which frees it through its table:
	 * the strings are copied for that reason. */
	upnp->lan = calloc(1u, sizeof(*upnp->lan));
	upnp->lan[0] = strdup(lan[0]);
	upnp->lan_count = 1u;
	upnp->uplink = strdup("wan0");
	(*document_out)->globals.upnp = upnp;
	message[0] = '\0';
	return ncfg_plan_build(*document_out, *observed_out, NULL, message, sizeof(message));
}

static void upnp_is_planned_and_warned(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan;
	const ncfg_action_t *start = NULL;
	size_t               at;

	plan = upnp_plan(",\"firewall\":{\"input\":{\"policy\":\"accept\"},"
	    "\"forward\":{\"policy\":\"drop\"},\"output\":{\"policy\":\"accept\"}}",
	    &document, &observed);
	check(plan && planfix_warned(plan, "may open a port on this router without asking"),
	    "UPnP on is warned about every time, the holder's condition");
	check(plan && planfix_warned(plan, "accepts no translated connection") &&
	        planfix_warned(plan, "translated = true"),
	    "  and a forward chain that drops it all is told the rule to add");
	for (at = 0; plan && at < plan->action_count; at++) {
		if (plan->actions[at].op.kind == NCFG_OP_BACKEND_START &&
		    plan->actions[at].op.u.backend.kind == NCFG_BACKEND_UPNP) {
			start = &plan->actions[at];
		}
	}
	check(start && strcmp(start->op.u.backend.iface, "wan0") == 0 && start->depends_count > 0u,
	    "  miniupnpd is started on its uplink, after the interfaces' own actions");
	planfix_release(plan, document, observed);

	plan = upnp_plan(",\"firewall\":{\"input\":{\"policy\":\"accept\"},"
	    "\"forward\":{\"policy\":\"drop\",\"rules\":[{\"name\":\"mapped\","
	    "\"action\":\"accept\",\"protocol\":\"any\",\"translated\":true}]},"
	    "\"output\":{\"policy\":\"accept\"}}",
	    &document, &observed);
	check(plan && !planfix_warned(plan, "accepts no translated connection") &&
	        planfix_warned(plan, "may open a port on this router without asking"),
	    "  a translated accept quiets the firewall's warning and not the holder's");
	planfix_release(plan, document, observed);
}

/* mDNS between networks (10.1176): started, left alone, started again, stopped. */
static int mdns_ops(const char *firewall, const char *running, int wanted, int *starts, int *stops)
{
	char             message[NCFG_ERROR_MAX] = "";
	char             seen[512];
	ncfg_document_t *document = planfix_document(DEVICE("lan0") "," DEVICE("iot0"),
	    "{\"name\":\"lan0\",\"addressing\":[]},{\"name\":\"iot0\",\"addressing\":[]}", "", firewall);
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = NULL;
	size_t           at;
	int              warned;

	(void)snprintf(seen, sizeof(seen), "\"links\":[%s,%s]%s", PLANFIX_LINK("lan0", ""),
	    PLANFIX_LINK("iot0", ""), running);
	observed = planfix_observed(seen);
	if (document && observed && wanted) {
		document->globals.mdns_between = calloc(2u, sizeof(char *));
		document->globals.mdns_between[0] = strdup("lan0");
		document->globals.mdns_between[1] = strdup("iot0");
		document->globals.mdns_between_count = 2u;
	}
	*starts = *stops = 0;
	if (document && observed) {
		plan = ncfg_plan_build(document, observed, NULL, message, sizeof(message));
	}
	for (at = 0; plan && at < plan->action_count; at++) {
		const ncfg_op_t *op = &plan->actions[at].op;

		if ((op->kind == NCFG_OP_BACKEND_START || op->kind == NCFG_OP_BACKEND_STOP) &&
		    op->u.backend.kind == NCFG_BACKEND_MDNS) {
			*(op->kind == NCFG_OP_BACKEND_START ? starts : stops) += 1;
		}
	}
	warned = plan && planfix_warned(plan, "no rule accepting mDNS on lan0") &&
	    planfix_warned(plan, "no rule accepting mDNS on iot0");
	planfix_release(plan, document, observed);
	return warned;
}

/* A provider's television (10.1178) is planned as mDNS is; what differs is the firewall. */
static void iptv_is_planned(void)
{
	static const char *const firewalls[] = { "",
		",\"firewall\":{\"input\":{\"policy\":\"drop\"},\"forward\":{\"policy\":\"drop\"},"
		"\"output\":{\"policy\":\"accept\"}}" };
	size_t each;

	for (each = 0; each < 2u; each++) {
		char             message[NCFG_ERROR_MAX] = "";
		ncfg_document_t *document = planfix_document(DEVICE("lan0") "," DEVICE("tv0"),
		    "{\"name\":\"lan0\",\"addressing\":[]},{\"name\":\"tv0\",\"addressing\":[]}", "", firewalls[each]);
		ncfg_observed_t *observed = planfix_observed("\"links\":[" PLANFIX_LINK("lan0", "") ","
		    PLANFIX_LINK("tv0", "") "]");
		ncfg_plan_t     *plan = NULL;
		int              started = 0;
		size_t           at;

		if (document && observed) {
			document->globals.iptv = calloc(1u, sizeof(*document->globals.iptv));
			document->globals.iptv->uplink = strdup("tv0");
			document->globals.iptv->lan = calloc(1u, sizeof(char *));
			document->globals.iptv->lan[0] = strdup("lan0");
			document->globals.iptv->lan_count = 1u;
			plan = ncfg_plan_build(document, observed, NULL, message, sizeof(message));
		}
		for (at = 0; plan && at < plan->action_count; at++) {
			started += plan->actions[at].op.kind == NCFG_OP_BACKEND_START &&
			    plan->actions[at].op.u.backend.kind == NCFG_BACKEND_IPTV &&
			    strcmp(plan->actions[at].op.u.backend.iface, "tv0") == 0;
		}
		check(started == 1, each ? "  and so it is behind a firewall that drops"
		                         : "what carries television is started, by its uplink");
		check(plan && !!planfix_warned(plan, "no rule accepting IGMP on lan0") == (each == 1u) &&
		        !!planfix_warned(plan, "no rule accepting IGMP on tv0") == (each == 1u) &&
		        !!planfix_warned(plan, "accepting television from tv0") == (each == 1u),
		    each ? "    which is told its three rules" : "  and nothing is said of a firewall there is none of");
		planfix_release(plan, document, observed);
	}
}

/* A /64 shared (10.1179): started, and told what would keep the hosts from the internet. */
static void ipv6_relay_is_planned(void)
{
	static const struct {
		const char *uplink;
		int         forwards, translates, listens; /* what is warned of */
		const char *what;
	} cases[] = {
		{ "\"forwarding\":true,\"addressing\":[{\"source\":\"slaac\"}]", 0, 0, 0, "an uplink that does all it needs" },
		{ "\"addressing\":[{\"source\":\"slaac\"}]", 1, 0, 0, "one that forwards nothing" },
		{ "\"forwarding\":true,\"nat\":true,\"addressing\":[{\"source\":\"slaac\"}]", 0, 1, 0,
		    "one that translates IPv6 too" },
		{ "\"forwarding\":true,\"nat\":true,\"nat_family\":\"ipv4\",\"addressing\":[{\"source\":\"slaac\"}]", 0, 0, 0,
		    "  and IPv4 alone" },
		{ "\"forwarding\":true,\"addressing\":[]", 0, 0, 1, "one that does not listen to its router" },
	};
	size_t each;

	for (each = 0; each < sizeof(cases) / sizeof(cases[0]); each++) {
		char             message[NCFG_ERROR_MAX] = "";
		char             interfaces[512];
		ncfg_document_t *document;
		ncfg_observed_t *observed = planfix_observed("\"links\":[" PLANFIX_LINK("lan0", "") ","
		    PLANFIX_LINK("wan0", "") "]");
		ncfg_plan_t     *plan = NULL;
		int              started = 0;
		size_t           at;

		(void)snprintf(interfaces, sizeof(interfaces),
		    "{\"name\":\"lan0\",\"forwarding\":true,\"addressing\":[]},{\"name\":\"wan0\",%s}", cases[each].uplink);
		document = planfix_document(DEVICE("lan0") "," DEVICE("wan0"), interfaces, "", "");
		if (document && observed) {
			document->globals.ipv6_relay = calloc(1u, sizeof(*document->globals.ipv6_relay));
			document->globals.ipv6_relay->uplink = strdup("wan0");
			document->globals.ipv6_relay->lan = calloc(1u, sizeof(char *));
			document->globals.ipv6_relay->lan[0] = strdup("lan0");
			document->globals.ipv6_relay->lan_count = 1u;
			plan = ncfg_plan_build(document, observed, NULL, message, sizeof(message));
		}
		for (at = 0; plan && at < plan->action_count; at++) {
			started += plan->actions[at].op.kind == NCFG_OP_BACKEND_START &&
			    plan->actions[at].op.u.backend.kind == NCFG_BACKEND_IPV6_RELAY;
		}
		check(started == 1 && !!planfix_warned(plan, "passes no packet of theirs on") == cases[each].forwards &&
		        !!planfix_warned(plan, "Write `nat = \"ipv4\"`") == cases[each].translates &&
		        !!planfix_warned(plan, "is not told to listen to it") == cases[each].listens,
		    cases[each].what);
		planfix_release(plan, document, observed);
	}
}

/* 464XLAT (10.1181): its device before what translates by it. */
#define CLAT_FIREWALL(rule) ",\"firewall\":{\"input\":{\"policy\":\"accept\"},\"forward\":{\"policy\":" \
	"\"drop\",\"rules\":[" rule "]},\"output\":{\"policy\":\"accept\"}}"
static void clat_is_planned(void)
{
	static const struct {
		const char *uplink;
		const char *observed;
		int         starts, passes, addressed;
		const char *firewall;
		int         dropped;
		const char *what;
	} cases[] = {
		{ "\"forwarding\":true,\"addressing\":[{\"source\":\"slaac\"}]", "", 1, 0, 0, "", 0, "464xlat is started" },
		{ "\"addressing\":[{\"source\":\"slaac\"}]", "", 1, 1, 0, "", 0, "  over one that forwards nothing, with a word" },
		{ "\"forwarding\":true,\"addressing\":[{\"source\":\"dhcp4\"}]", "", 1, 0, 1, "", 0, "  as over one with no IPv6" },
		{ "\"forwarding\":true,\"addressing\":[{\"source\":\"slaac\"}]", "", 1, 0, 0, CLAT_FIREWALL(""), 1,
		    "  behind a firewall that would drop what it makes, with the rule to add" },
		{ "\"forwarding\":true,\"addressing\":[{\"source\":\"slaac\"}]", "", 1, 0, 0,
		    CLAT_FIREWALL("{\"name\":\"clat0\",\"action\":\"accept\",\"interface\":\"clat0\"}"), 0, "  and no word where that is there" },
		{ "\"forwarding\":true,\"addressing\":[{\"source\":\"slaac\"}]",
		    ",\"backends\":[{\"kind\":\"clat\",\"interface\":\"wan0\",\"running\":true,\"served\":\"wan0 clat0\"}]",
		    0, 0, 0, "", 0, "  and left alone where it runs" },
	};
	size_t each;

	for (each = 0; each < sizeof(cases) / sizeof(cases[0]); each++) {
		char             message[NCFG_ERROR_MAX] = "";
		char             interfaces[512];
		char             links[512];
		ncfg_document_t *document;
		ncfg_observed_t *observed;
		ncfg_plan_t     *plan = NULL;
		int              starts = 0;
		int              waits = 0;
		size_t           at;
		size_t           one;

		(void)snprintf(links, sizeof(links), "\"links\":[" PLANFIX_LINK("wan0", "") "]%s", cases[each].observed);
		observed = planfix_observed(links);
		(void)snprintf(interfaces, sizeof(interfaces),
		    "{\"name\":\"clat0\",\"addressing\":[]},{\"name\":\"wan0\",%s}", cases[each].uplink);
		document = planfix_document("{\"name\":\"clat0\",\"managed\":true,\"kind\":{\"kind\":\"tun\",\"mode\":\"tun\","
		    "\"clat_uplink\":\"wan0\"}}," DEVICE("wan0"), interfaces, "", cases[each].firewall);
		if (document && observed) {
			plan = ncfg_plan_build(document, observed, NULL, message, sizeof(message));
		}
		for (at = 0; plan && at < plan->action_count; at++) {
			if (plan->actions[at].op.kind == NCFG_OP_BACKEND_START &&
			    plan->actions[at].op.u.backend.kind == NCFG_BACKEND_CLAT) {
				starts++;
				for (one = 0; one < plan->actions[at].depends_count; one++) {
					waits |= plan->actions[plan->actions[at].depends_on[one]].op.kind == NCFG_OP_LINK_UP;
				}
			}
		}
		check(starts == cases[each].starts && waits == starts &&
		        !!planfix_warned(plan, "passes none on") == cases[each].passes &&
		        !!planfix_warned(plan, "has no IPv6 address") == cases[each].addressed &&
		        !!planfix_warned(plan, "accepting what comes out of clat0") == cases[each].dropped, cases[each].what);
		planfix_release(plan, document, observed);
	}
}

static void mdns_is_planned(void)
{
#define MDNS_RUNS(served) ",\"backends\":[{\"kind\":\"mdns\",\"interface\":\"lan0\"," \
	"\"running\":true,\"served\":\"" served "\"}]"
	int starts;
	int stops;
	int warned;

	warned = mdns_ops("", "", 1, &starts, &stops);
	check(!warned && starts == 1 && stops == 0, "carrying mDNS between two networks is started");
	(void)mdns_ops("", MDNS_RUNS("lan0 iot0"), 1, &starts, &stops);
	check(starts == 0 && stops == 0, "  and left alone where it runs between them");
	(void)mdns_ops("", MDNS_RUNS("lan0 wifi0"), 1, &starts, &stops);
	check(starts == 1 && stops == 1, "  started again where it runs between others");
	(void)mdns_ops("", MDNS_RUNS("lan0 iot0"), 0, &starts, &stops);
	check(starts == 0 && stops == 1, "  and stopped where nothing asks for it");
	warned = mdns_ops(",\"firewall\":{\"input\":{\"policy\":\"drop\"},\"forward\":"
	    "{\"policy\":\"accept\"},\"output\":{\"policy\":\"accept\"}}", "", 1, &starts, &stops);
	check(warned && starts == 1, "  an input chain that drops it all is told each rule to add");
}

/*
 * Hairpin (0299): reflected at every address the uplink has -- the document's
 * static one, and an observed lease on an uplink addressed by DHCP -- with a
 * return path from the network that holds the host; none with `hairpin =
 * false`; and a warning where no interface holds the host's network.
 */
#define LAN_HOLDING "{\"name\":\"lan0\",\"addressing\":[{\"source\":\"static\"," \
	"\"address\":\"192.168.1.1/24\"}],\"forwarding\":true}"
#define WEB_FORWARD(extra) \
	"\"port_forwards\":[{\"name\":\"web\",\"protocol\":\"tcp\",\"port\":443," \
	"\"to\":\"192.168.1.10\",\"to_port\":8443" extra "}]"

static void a_forward_is_reachable_from_inside(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("wan0") "," DEVICE("lan0"),
	    "{\"name\":\"wan0\",\"addressing\":[{\"source\":\"static\","
	    "\"address\":\"203.0.113.1/24\"}],\"forwarding\":true," WEB_FORWARD("") "},"
	    LAN_HOLDING,
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") ","
	    PLANFIX_LINK("lan0", ",\"forwarding\":true") "]", &document, &observed);

	check(plan && wrote(plan, "{\"kind\":\"reflect\",\"interface\":\"wan0\",\"name\":\"web\","
	                          "\"protocol\":\"tcp\",\"port\":443,\"to\":\"192.168.1.10\","
	                          "\"to_port\":8443,\"address\":\"203.0.113.1\""),
	    "a forward is reflected at its uplink's static address");
	check(plan && wrote(plan, "{\"kind\":\"hairpin\",\"interface\":\"wan0\",\"name\":\"web\","
	                          "\"protocol\":\"tcp\",\"port\":8443,\"to\":\"192.168.1.10\","
	                          "\"to_port\":8443,\"network\":\"192.168.1.0/24\",\"via\":\"lan0\""),
	    "  with a return path from the network that holds the host, out of its interface");
	check(plan && !planfix_warned(plan, "no return path"),
	    "  and no warning, since the network is known");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0") "," DEVICE("lan0"),
	    "{\"name\":\"wan0\",\"addressing\":[{\"source\":\"dhcp4\"}],\"forwarding\":true,"
	    WEB_FORWARD("") "}," LAN_HOLDING,
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") ","
	    PLANFIX_LINK("lan0", ",\"forwarding\":true") "],\"addresses\":[{\"interface\":\"wan0\","
	    "\"address\":\"198.51.100.7/24\",\"ownership\":\"ours\"}]", &document, &observed);
	check(plan && wrote(plan, "\"address\":\"198.51.100.7\""),
	    "an uplink addressed by DHCP is reflected at the lease observed on it");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0") "," DEVICE("lan0"),
	    "{\"name\":\"wan0\",\"addressing\":[{\"source\":\"static\","
	    "\"address\":\"203.0.113.1/24\"}],\"forwarding\":true,"
	    WEB_FORWARD(",\"hairpin\":false") "}," LAN_HOLDING,
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") ","
	    PLANFIX_LINK("lan0", ",\"forwarding\":true") "]", &document, &observed);
	check(plan && !wrote(plan, "\"kind\":\"reflect\"") && !wrote(plan, "\"kind\":\"hairpin\""),
	    "a forward with `hairpin = false` is neither reflected nor given a return path");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0"),
	    "{\"name\":\"wan0\",\"addressing\":[{\"source\":\"static\","
	    "\"address\":\"203.0.113.1/24\"}],\"forwarding\":true," WEB_FORWARD("") "}",
	    "\"links\":[" PLANFIX_LINK("wan0", ",\"forwarding\":true") "]", &document, &observed);
	check(plan && planfix_warned(plan, "no return path") && wrote(plan, "\"kind\":\"reflect\"") &&
	    !wrote(plan, "\"kind\":\"hairpin\""),
	    "with no interface holding the host's network it is reflected, warned, and given no return");
	planfix_release(plan, document, observed);
}

/*
 * The firewall rides the same op (10.592): the table is netcfgd's and is
 * replaced whole, so it is planned wherever NAT or the firewall differs, and a
 * machine already holding both plans nothing.
 */
#define FIREWALL_DOCUMENT \
	",\"firewall\":{\"input\":{\"policy\":\"drop\",\"rules\":[{\"name\":\"ssh\"," \
	"\"action\":\"accept\",\"protocol\":\"tcp\",\"ports\":[22]}]}," \
	"\"forward\":{\"policy\":\"drop\"},\"output\":{\"policy\":\"accept\"}}"

/* The installed `ssh` rule as the observer would report it, with the digest
 * the writer gives it -- computed rather than pasted, so this case does not go
 * stale when the digest's text does. `port` and `unread` vary per case. */
static void observed_firewall(char *out, size_t out_size, long port, const char *unread)
{
	int64_t              ports[1] = { 22 };
	ncfg_firewall_rule_t rule;
	ncfg_buf_t           text;
	char                 digest[NCFG_SHA256_HEX_SIZE];

	memset(&rule, 0, sizeof(rule));
	rule.name = (char *)"ssh";
	rule.action = NCFG_FIREWALL_ACCEPT;
	rule.protocol = NCFG_FIREWALL_PROTO_TCP;
	rule.ports = ports;
	rule.port_count = 1u;
	ncfg_buf_init(&text, 0);
	(void)ncfg_nft_firewall_rule_text("input", &rule, &text);
	ncfg_sha256_hex(text.data, text.length, digest);
	ncfg_buf_free(&text);
	(void)snprintf(out, out_size,
	    "\"links\":[],\"firewall\":{\"input\":\"drop\",\"forward\":\"drop\",\"output\":\"accept\","
	    "\"rules\":[{\"chain\":\"input\",\"name\":\"ssh\",\"digest\":\"%.16s\",\"action\":\"accept\","
	    "\"protocol\":\"tcp\",\"port\":%ld,\"packets\":9,\"bytes\":540}]%s%s%s}",
	    digest, port, unread ? ",\"unread\":[\"" : "", unread ? unread : "", unread ? "\"]" : "");
}

static void the_firewall_is_planned_with_the_table(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	char             seen[1024];
	ncfg_plan_t     *plan = planfix_plan("", "", "", FIREWALL_DOCUMENT, "\"links\":[]", &document,
	    &observed);

	check(plan && planfix_count(plan, "nftables.replace") == 1u,
	    "a firewall the machine does not hold is one table replacement");
	check(plan && planfix_for_field(plan, "nftables.replace", "firewall") != NULL,
	    "  whose reason names the firewall");
	check(plan && wrote(plan, "\"firewall\":{\"input\":{\"policy\":\"drop\",\"rules\":[{\"name\":\"ssh\""),
	    "  and the plan carries each rule by its identity");
	planfix_release(plan, document, observed);

	/* 10.1055: an address with no firewall yet is a machine reachable as its
	 * configuration says it must not be, so the table is the first thing. */
	plan = planfix_plan("{\"name\":\"d0\",\"kind\":{\"kind\":\"dummy\"}}",
	    "{\"name\":\"d0\",\"addressing\":[{\"source\":\"static\",\"address\":\"10.9.9.1/24\"}],"
	    "\"forwarding\":true}", "", FIREWALL_DOCUMENT, "\"links\":[]", &document, &observed);
	check(plan && plan->action_count > 1u && planfix_action(plan, "addr.add") &&
	    strcmp(ncfg_op_name(&plan->actions[0].op), "nftables.replace") == 0,
	    "the firewall is planned before any link, address or forwarding");
	planfix_release(plan, document, observed);

	/* 10.546: a firewall change with no confirm window says so, and one with a
	 * window, from the document's `confirm`, does not. */
	plan = planfix_plan("", "", "", FIREWALL_DOCUMENT, "\"links\":[]", &document, &observed);
	check(plan && planfix_warned(plan, "no confirm window armed"),
	    "a firewall change with no confirm window warns that it could cut this connection");
	planfix_release(plan, document, observed);
	{
		ncfg_document_t *armed = planfix_document("", "", "", FIREWALL_DOCUMENT);

		if (armed) {
			armed->globals.confirm_default.has = 1;
			armed->globals.confirm_default.value = 60;
			observed = planfix_observed("\"links\":[]");
			plan = observed ? ncfg_plan_build(armed, observed, NULL, NULL, 0) : NULL;
			check(plan && !planfix_warned(plan, "no confirm window armed"),
			    "  and one under the document's confirm window does not");
			planfix_release(plan, armed, observed);
		}
	}

	observed_firewall(seen, sizeof(seen), 22, NULL);
	plan = planfix_plan("", "", "", FIREWALL_DOCUMENT, seen, &document, &observed);
	check(plan && planfix_count(plan, "nftables.replace") == 0u,
	    "a machine already holding exactly that firewall plans nothing");
	planfix_release(plan, document, observed);

	observed_firewall(seen, sizeof(seen), 22, "a rule in chain `input` with no comment");
	plan = planfix_plan("", "", "", FIREWALL_DOCUMENT, seen, &document, &observed);
	check(plan && planfix_count(plan, "nftables.replace") == 1u,
	    "a rule netcfgd could not read in its table is replaced");
	planfix_release(plan, document, observed);

	/* The comment kept, the port changed: what the field-by-field comparison
	 * is for, since the identity alone would call this converged. */
	observed_firewall(seen, sizeof(seen), 2222, NULL);
	plan = planfix_plan("", "", "", FIREWALL_DOCUMENT, seen, &document, &observed);
	check(plan && planfix_count(plan, "nftables.replace") == 1u,
	    "a hand edit that kept the rule's comment is still a difference");
	planfix_release(plan, document, observed);

	observed_firewall(seen, sizeof(seen), 22, NULL);
	plan = planfix_plan("", "", "", "", seen, &document, &observed);
	check(plan && planfix_count(plan, "nftables.replace") == 1u &&
	    wrote(plan, "\"desired\":\"<none>\""),
	    "a document with no firewall plans the installed one away");
	check(plan && planfix_action(plan, "nftables.replace") &&
	    planfix_action(plan, "nftables.replace")->has_inverse &&
	    planfix_action(plan, "nftables.replace")->inverse.u.nftables.firewall &&
	    planfix_action(plan, "nftables.replace")->inverse.u.nftables.firewall->input.rule_count == 1u,
	    "  with an inverse that puts the installed firewall back, not an empty table");
	planfix_release(plan, document, observed);

	/* One written rule the kernel holds as two rows -- a port each -- is one
	 * rule on both sides of the reason. It counted kernel rows against written
	 * rules, so a machine that had gained a rule read "10 rule(s) (was 12)". */
	plan = planfix_plan("", "", "", FIREWALL_DOCUMENT,
	    "\"links\":[],\"firewall\":{\"input\":\"drop\",\"forward\":\"drop\",\"output\":\"accept\","
	    "\"rules\":[{\"chain\":\"input\",\"name\":\"ssh\",\"digest\":\"0000000000000000\","
	    "\"action\":\"accept\",\"protocol\":\"tcp\",\"port\":22,\"packets\":0,\"bytes\":0},"
	    "{\"chain\":\"input\",\"name\":\"ssh\",\"digest\":\"0000000000000000\","
	    "\"action\":\"accept\",\"protocol\":\"tcp\",\"port\":2222,\"packets\":0,\"bytes\":0}]}",
	    &document, &observed);
	check(plan && planfix_for_field(plan, "nftables.replace", "firewall") &&
	    strstr(planfix_for_field(plan, "nftables.replace", "firewall")->reason.observed,
	        "input drop, 1 rule(s)") != NULL,
	    "the firewall held counts written rules, not the kernel's rows");
	planfix_release(plan, document, observed);
}

/*
 * Taking `nat` out of the document is a `nftables.replace` with nothing in it.
 *
 * The removal has to be an action rather than an absence, because the table is
 * netcfgd's and nothing else will take it away -- a document that stopped
 * asking and planned nothing would leave a router translating for ever.
 */
static void a_document_that_stops_asking_removes_the_table(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("wan0"),
	    "{\"name\":\"wan0\",\"addressing\":[]}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "],\"nat\":[\"wan0\"]",
	    &document, &observed);

	check(plan && planfix_count(plan, "nftables.replace") == 1u,
	    "a document that no longer asks for NAT plans the table away");
	check(plan && wrote(plan, "\"observed\":\"wan0\"") && wrote(plan, "\"desired\":\"<none>\""),
	    "and the reason says what the table held and that nothing is wanted now");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0"), "{\"name\":\"wan0\",\"addressing\":[]}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "]", &document, &observed);
	check(plan && planfix_count(plan, "nftables.replace") == 0u,
	    "and a machine with no table and a document that wants none plans nothing");
	planfix_release(plan, document, observed);
}

/*
 * Two warnings, neither of them a refusal.
 *
 * A second source-NAT chain translates the same packets twice, which breaks
 * return paths in ways that look like packet loss -- and netcfgd will not
 * delete somebody else's table, because it cannot evaluate the filtering in
 * there. The operator is told and the operator decides.
 *
 * **Told whenever netcfgd has an opinion, including when the opinion is
 * "none"**: an operator who has just removed `nat` is exactly the person who
 * needs to know something else is still translating.
 */
static void a_second_table_translating_is_reported_and_not_deleted(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("wan0"),
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true,\"forwarding\":true}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "],\"nat_conflicts\":[\"fw\",\"docker\"]",
	    &document, &observed);

	check(plan && planfix_warned(plan, "`fw`, `docker`"),
	    "the tables that also translate are named, all of them");
	check(plan && planfix_warned(plan, "netcfgd will not delete another table"),
	    "and the warning says netcfgd will not remove one, and what to do instead");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0"), "{\"name\":\"wan0\",\"addressing\":[]}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "],\"nat\":[\"wan0\"],"
	    "\"nat_conflicts\":[\"fw\"]",
	    &document, &observed);
	check(plan && planfix_warned(plan, "`fw`"),
	    "an operator who has just removed `nat` is told what is still translating");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0"), "{\"name\":\"wan0\",\"addressing\":[]}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "],\"nat_conflicts\":[\"fw\"]",
	    &document, &observed);
	check(plan && !planfix_warned(plan, "`fw`"),
	    "and a machine netcfgd has no opinion about is not lectured about somebody "
	    "else's table");
	planfix_release(plan, document, observed);
}

/*
 * NAT with nothing forwarded translates packets the kernel already dropped.
 *
 * The two are set independently, and this is the mistake that produces a
 * router which quietly does nothing -- so the warning says which sides the
 * missing setting goes on. Both: IPv4 forwards by the setting of the
 * interface a packet arrives on, and the replies arrive on the uplink
 * (measured in namespaces, 2026-12-24: the LAN alone, and no reply came).
 */
static void nat_with_nothing_forwarded_is_a_router_that_does_nothing(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("wan0"),
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "]", &document, &observed);

	check(plan && planfix_warned(plan, "and the uplink, where the replies do"),
	    "`nat` with no interface forwarding is named, and so is where to set it");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0") "," DEVICE("lan0"),
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true},"
	    "{\"name\":\"lan0\",\"addressing\":[],\"forwarding\":true}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "," PLANFIX_LINK("lan0", "") "]",
	    &document, &observed);
	check(plan && !planfix_warned(plan, "no interface has `forwarding = true`"),
	    "a router that does forward somewhere is not told it forwards nowhere");
	check(plan && planfix_warned(plan, "`wan0` translates traffic but does not have"),
	    "but forwarding on the LAN alone is told the replies are dropped on the uplink");
	planfix_release(plan, document, observed);

	plan = plan_of(DEVICE("wan0") "," DEVICE("lan0"),
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true,\"forwarding\":true},"
	    "{\"name\":\"lan0\",\"addressing\":[],\"forwarding\":true}",
	    "\"links\":[" PLANFIX_LINK("wan0", "") "," PLANFIX_LINK("lan0", "") "]",
	    &document, &observed);
	check(plan && !planfix_warned(plan, "translates traffic but does not have"),
	    "and a router forwarding on both sides is told neither");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * `ipv6_token`
 * ------------------------------------------------------------------------ */

static void a_token_is_set_where_the_document_names_one(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("eth0"),
	    "{\"name\":\"eth0\",\"addressing\":[],\"ipv6_token\":\"::5\"}",
	    "\"links\":[" PLANFIX_LINK("eth0", "") "]", &document, &observed);

	check(plan && planfix_count(plan, "link.set_ipv6_token") == 1u,
	    "an interface naming a token gets one, the prefix still coming from the router");
	check(plan && wrote(plan, "\"token\":\"::5\"") && wrote(plan, "\"observed\":\"<absent>\""),
	    "and the reason says there was none before, which is not the same as a different one");
	check(plan && planfix_action(plan, "link.set_ipv6_token") &&
	    planfix_action(plan, "link.set_ipv6_token")->has_inverse,
	    "and the way back exists");
	check(plan && !planfix_warned(plan, "does not act on it"),
	    "and nothing warns that this build is holding the token and not acting on it");
	planfix_release(plan, document, observed);

	/* A token already there and a different one are different sentences, and
	 * the inverse of the second is the real previous value rather than a
	 * guess. */
	plan = plan_of(DEVICE("eth0"),
	    "{\"name\":\"eth0\",\"addressing\":[],\"ipv6_token\":\"::5\"}",
	    "\"links\":[" PLANFIX_LINK("eth0", ",\"ipv6_token\":\"::9\"") "]",
	    &document, &observed);
	check(plan && planfix_count(plan, "link.set_ipv6_token") == 1u &&
	    wrote(plan, "\"observed\":\"::9\""),
	    "a token that is the wrong one is replaced, and the reason names what was there");
	planfix_release(plan, document, observed);
}

/*
 * 10.200's shape, applied to a value that is not an address the document
 * installs.
 *
 * `::5` and `0:0:0:0:0:0:0:5` are one token, and the kernel reports its own
 * spelling of whatever was set. Compared as text this writes the token on
 * every reconcile for ever, against a kernel that already holds it -- and
 * every one of those writes succeeds, so nothing anywhere says so.
 */
static void a_token_spelled_two_ways_is_one_token(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("eth0"),
	    "{\"name\":\"eth0\",\"addressing\":[],\"ipv6_token\":\"::5\"}",
	    "\"links\":[" PLANFIX_LINK("eth0", ",\"ipv6_token\":\"0:0:0:0:0:0:0:5\"") "]",
	    &document, &observed);

	check(plan && planfix_count(plan, "link.set_ipv6_token") == 0u,
	    "a kernel reporting the long form of the token asked for plans nothing");
	check(plan && ncfg_plan_is_empty(plan),
	    "  so the second plan is empty, which is the property this is really about");
	planfix_release(plan, document, observed);
}

/*
 * A token nobody asked for is not removed, and that is a decision.
 *
 * Unlike an address it carries no ownership tag, and the kernel offers no way
 * to tell one netcfgd set from one an operator set by hand -- so clearing it
 * would be undoing somebody else's choice on the first run.
 */
static void a_token_the_document_does_not_mention_is_left_alone(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = plan_of(DEVICE("eth0"), "{\"name\":\"eth0\",\"addressing\":[]}",
	    "\"links\":[" PLANFIX_LINK("eth0", ",\"ipv6_token\":\"::9\"") "]",
	    &document, &observed);

	check(plan && planfix_count(plan, "link.set_ipv6_token") == 0u,
	    "a token the document says nothing about is not netcfgd's to clear");
	check(plan && lacks(plan, "link.set_ipv6_token"),
	    "  and there is no action of that kind in the plan at all");
	planfix_release(plan, document, observed);
}

/*
 * The token waits for the link it is set on, like every other link attribute.
 *
 * A device this plan is creating has nothing to set a token on until the
 * `link.create` has run, and a plan that said otherwise would be an action
 * that fails on the first apply and succeeds on the second.
 */
static void a_token_on_a_new_link_waits_for_the_link(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = plan_of(
	    "{\"name\":\"veth0\",\"kind\":{\"kind\":\"veth\",\"peer\":\"veth1\"}}",
	    "{\"name\":\"veth0\",\"addressing\":[],\"ipv6_token\":\"::5\"}",
	    "\"links\":[]", &document, &observed);
	const ncfg_action_t *create = plan ? planfix_action(plan, "link.create") : NULL;
	const ncfg_action_t *token = plan ? planfix_action(plan, "link.set_ipv6_token") : NULL;

	check(create && token, "a device being created still gets the token the document names");
	check(create && token && planfix_depends_on(token, create->id),
	    "and the token waits for the creation rather than racing it");
	planfix_release(plan, document, observed);
}

/*
 * Flow offload rides the same op (0319): the devices are the links of every
 * interface that forwards or translates, sorted; a table already holding that
 * flowtable plans nothing; and taking the key away plans its removal.
 */
static ncfg_plan_t *offload_plan(int wanted, const char *observation,
    ncfg_document_t **document, ncfg_observed_t **observed)
{
	char message[NCFG_ERROR_MAX];

	*document = planfix_document(DEVICE("wan0") "," DEVICE("lan0"),
	    "{\"name\":\"wan0\",\"addressing\":[],\"nat\":true},"
	    "{\"name\":\"lan0\",\"addressing\":[],\"forwarding\":true}", "", "");
	*observed = planfix_observed(observation);
	if (!*document || !*observed) {
		return NULL;
	}
	if (wanted) {
		(*document)->globals.flow_offload.has = 1;
		(*document)->globals.flow_offload.value = NCFG_FLOW_OFFLOAD_SOFTWARE;
	}
	return ncfg_plan_build(*document, *observed, NULL, message, sizeof(message));
}

#define OFFLOAD_LINKS \
	"\"links\":[" PLANFIX_LINK("wan0", "") "," PLANFIX_LINK("lan0", ",\"forwarding\":true") "]," \
	"\"nat\":[\"wan0\"]"

static void flow_offload_rides_the_table(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = offload_plan(1, OFFLOAD_LINKS, &document, &observed);

	check(plan && planfix_count(plan, "nftables.replace") == 1u,
	    "flow offload asked for is the table's replacement");
	check(plan && wrote(plan, "\"flow_offload\":\"software\"") &&
	        wrote(plan, "\"offload_devices\":[\"lan0\",\"wan0\"]"),
	    "  over every forwarding or translating link, sorted");
	check(plan && planfix_for_field(plan, "nftables.replace", "flow_offload") != NULL,
	    "  and the reason names `flow_offload`");
	planfix_release(plan, document, observed);

	plan = offload_plan(1, OFFLOAD_LINKS ",\"offload\":{\"hardware\":false,"
	    "\"devices\":[\"lan0\",\"wan0\"],\"rules\":5}", &document, &observed);
	check(plan && ncfg_plan_is_empty(plan), "a table already holding it plans nothing");
	planfix_release(plan, document, observed);

	plan = offload_plan(1, OFFLOAD_LINKS ",\"offload\":{\"hardware\":false,"
	    "\"devices\":[\"lan0\",\"wan0\"],\"rules\":2}", &document, &observed);
	check(plan && planfix_count(plan, "nftables.replace") == 1u,
	    "the two rules of a netcfgd before 10.1172 are a difference, written again");
	planfix_release(plan, document, observed);

	plan = offload_plan(0, OFFLOAD_LINKS ",\"offload\":{\"hardware\":false,"
	    "\"devices\":[\"lan0\",\"wan0\"],\"rules\":5}", &document, &observed);
	check(plan && planfix_count(plan, "nftables.replace") == 1u &&
	        !planfix_action(plan, "nftables.replace")->op.u.nftables.offload.has &&
	        planfix_action(plan, "nftables.replace")->inverse.u.nftables.offload.has,
	    "and the key taken away plans the flowtable's removal, with it as the way back");
	planfix_release(plan, document, observed);
}

/*
 * A configured interface that is missing because a VPI card's port runs the
 * other way (10.846). ml350g6-01 configures `ib0` while its ConnectX ports run
 * Ethernet as eth2 and eth3; the reverse is an Ethernet name on a port running
 * InfiniBand. And a missing name with no card ports gets only the bare warning.
 */
static void a_missing_interface_names_the_card_port_that_explains_it(void)
{
	static const char ethernet_ports[] =
	    "\"links\":[],\"ports\":["
	    "{\"device\":\"pci/0000:05:00.0\",\"index\":1,\"type\":\"eth\",\"interface\":\"eth2\"},"
	    "{\"device\":\"pci/0000:05:00.0\",\"index\":2,\"type\":\"eth\",\"interface\":\"eth3\"}]";
	static const char infiniband_port[] =
	    "\"links\":[],\"ports\":["
	    "{\"device\":\"pci/0000:05:00.0\",\"index\":2,\"type\":\"ib\",\"rdma\":\"mlx4_0\"}]";
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan;

	plan = planfix_plan(DEVICE("ib0"), "{\"name\":\"ib0\",\"addressing\":[]}", "", "",
	    ethernet_ports, &document, &observed);
	check(plan && planfix_warned(plan, "ports run as Ethernet (eth2, eth3)"),
	    "a missing ib0 names the card ports that run as Ethernet");
	planfix_release(plan, document, observed);

	plan = planfix_plan(DEVICE("eth3"), "{\"name\":\"eth3\",\"addressing\":[]}", "", "",
	    infiniband_port, &document, &observed);
	check(plan && planfix_warned(plan, "pci/0000:05:00.0 port 2 runs as InfiniBand"),
	    "a missing Ethernet name names the port that runs as InfiniBand");
	planfix_release(plan, document, observed);

	plan = planfix_plan(DEVICE("ib0"), "{\"name\":\"ib0\",\"addressing\":[]}", "", "",
	    "\"links\":[]", &document, &observed);
	check(plan && planfix_warned(plan, "no such device is present; nothing planned for it") &&
	    !planfix_warned(plan, "card ports") && !planfix_warned(plan, "InfiniBand"),
	    "and with no card ports the warning is the bare one");
	planfix_release(plan, document, observed);
}

int main(void)
{
	the_uplinks_are_a_sorted_list_replaced_whole();
	flow_offload_rides_the_table();
	a_missing_interface_names_the_card_port_that_explains_it();
	port_forwards_ride_the_table();
	upnp_is_planned_and_warned();
	mdns_is_planned();
	iptv_is_planned();
	ipv6_relay_is_planned();
	clat_is_planned();
	a_forward_is_reachable_from_inside();
	the_firewall_is_planned_with_the_table();
	a_document_that_stops_asking_removes_the_table();
	a_second_table_translating_is_reported_and_not_deleted();
	nat_with_nothing_forwarded_is_a_router_that_does_nothing();

	a_token_is_set_where_the_document_names_one();
	a_token_spelled_two_ways_is_one_token();
	a_token_the_document_does_not_mention_is_left_alone();
	a_token_on_a_new_link_waits_for_the_link();

	printf("\nplan settings: %d checks, %d failed\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
