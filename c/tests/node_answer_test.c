/*
 * node_answer_test.c -- what the daemon answers an operator of its estate
 * over fuzznet's remote hop (`src/main/daemon_node.c`, decision 0311,
 * doc/journal.md 10.685), asked without a node: the line as fuzznet would hand it,
 * the policy as this node's configuration would set it.
 *
 * What has to hold: the node's own `remote` block decides (each node is
 * configured in detail, the holder's word), so `view` closed is a denial
 * and open is the status; a contact is no operator; and the status comes in
 * pages that put back together are exactly what the control socket's status
 * says, however small the reply it has to fit.
 */
#include "../src/main/main_internal.h"

#include "ncfg/buf.h"
#include "ncfg/daemon.h"
#include "ncfg/node.h"
#include "ncfg/proto.h"
#include "ncfg_fuzznet.h"

#include <stdio.h>
#include <stdlib.h>
#include <pwd.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static size_t ask(const ncfg_main_policy_t *policy, const ncfg_observed_t *observed,
    int contact, const char *line, char *reply, size_t cap)
{
	size_t n = ncfg_main_node_remote(policy, observed, contact, line, strlen(line), reply, cap);

	if (n < cap) {
		reply[n] = '\0';
	}
	return n;
}

/* Every page of the status at a reply of `cap`, joined, into `out`; the
 * number of pages, or 0 where an answer was not a page. */
static const ncfg_buf_t *whole_status; /* what every page's digest must name */

static size_t pages(const ncfg_main_policy_t *policy, const ncfg_observed_t *observed,
    size_t cap, ncfg_buf_t *out)
{
	char   *reply = malloc(cap + 1u);
	size_t  from = 0;
	size_t  count = 0;
	size_t  total = 0;

	if (!reply) {
		return 0;
	}
	do {
		char               line[64];
		size_t             n;
		ncfg_status_page_t page;

		(void)snprintf(line, sizeof(line), "get status %zu", from);
		n = ask(policy, observed, 0, line, reply, cap);
		if (n == 0 || !ncfg_status_page_read(reply, n, &page) || page.from != from ||
		    page.digest != ncfg_status_page_digest(whole_status->data, whole_status->length) ||
		    ++count > 100000u) {
			free(reply);
			return 0;
		}
		ncfg_buf_add(out, page.bytes, page.count);
		total = page.total;
		from += page.count;
		if (page.count == 0 && from < total) {
			free(reply);
			return 0; /* no progress: a page too small to carry anything */
		}
	} while (from < total);
	free(reply);
	return count;
}

/* Who is put off when a login goes (10.958). */
static void only_somebody_whose_login_went_is_put_off(void)
{
	const ncfg_optint_t just = { 1, 2 };
	const ncfg_optint_t long_since = { 1, 301 };
	const ncfg_optint_t unsaid = { 0, 0 };

	check(!ncfg_main_login_gone(1, 1, long_since) && !ncfg_main_login_gone(1, 0, just),
	    "somebody with a login is left on");
	check(ncfg_main_login_gone(0, 1, just) && ncfg_main_login_gone(0, 1, unsaid),
	    "somebody whose login was here at the last look and is not now is put off");
	check(!ncfg_main_login_gone(0, 0, just) && !ncfg_main_login_gone(0, 0, unsaid),
	    "  and one this host may not have heard of yet is not");
	check(ncfg_main_login_gone(0, 0, long_since),
	    "  until it would have heard: a daemon started since the login went");
}

/* Where the estate finds this machine: told where nobody was, and moved only
 * where it was this daemon that told it. */
static void an_address_is_told_and_moved(void)
{
	check(ncfg_main_address_due("ok absent\n", "ok absent\n", "10.0.0.15"),
	    "a machine that joined and told nobody where it is tells them");
	check(!ncfg_main_address_due("ok host 10.0.0.15%2048090\n", "ok host 10.0.0.15\n", "10.0.0.15"),
	    "  once");
	check(ncfg_main_address_due("ok host 10.0.0.15%2048090\n", "ok host 10.0.0.15\n", "10.0.0.1"),
	    "  and again when it moves, to one that starts the same too");
	check(!ncfg_main_address_due("ok host 198.51.100.7%2048090\n", "ok host 10.0.0.15\n",
	          "10.0.0.15") &&
	        !ncfg_main_address_due("ok host 198.51.100.7%2048090\n", "ok absent\n", "10.0.0.15"),
	    "one set by hand, a router's outside address, is left");
	check(!ncfg_main_address_due("denied\n", "denied\n", "10.0.0.15") &&
	        !ncfg_main_address_due("", "", "10.0.0.15"),
	    "and a node that does not say is told nothing");
}

/* A fuzznet that holds one setting, or is silent from the ANSWERS'th question on. */
static char   setting_held[128];
static char   setting_asked[256];
static int    setting_answers;
static size_t setting_ask(const char *line, char *said, size_t said_cap)
{
	(void)snprintf(setting_asked, sizeof(setting_asked), "%s", line);
	if (setting_answers-- <= 0) {
		return 0;
	}
	if (strncmp(line, "get setting ", 12) == 0) {
		return setting_held[0] ? (size_t)snprintf(said, said_cap, "ok host %s\n", setting_held)
		                       : (size_t)snprintf(said, said_cap, "ok absent\n");
	}
	return (size_t)snprintf(said, said_cap, "%s\n",
	    strstr(line, "refused") ? "denied not yours" : "ok");
}

static void a_silent_node_is_asked_again(void)
{
	setting_held[0] = '\0';
	setting_answers = 0;
	check(!ncfg_main_node_setting(setting_ask, "local/permit/ask", 1, "local:eva=x") &&
	        strncmp(setting_asked, "get ", 4) == 0,
	    "a setting the node did not answer for is not settled, and nothing is written blind");
	setting_answers = 1;
	check(!ncfg_main_node_setting(setting_ask, "local/permit/ask", 1, "local:eva=x"),
	    "  nor one it read and did not answer the writing of");
	setting_answers = 0;
	check(!ncfg_main_node_setting(setting_ask, "local/permit/ask", 0, ""),
	    "  nor one to take away: silence is not `absent`, and the grant would stand");
	(void)snprintf(setting_held, sizeof(setting_held), "local:eva=x");
	setting_answers = 2;
	check(ncfg_main_node_setting(setting_ask, "local/permit/ask", 0, "") &&
	        strcmp(setting_asked, "remove setting host local/permit/ask") == 0,
	    "  which is taken away once it answers");
	setting_answers = 2;
	check(ncfg_main_node_setting(setting_ask, "local/permit/ask", 1, "local:eva=x") &&
	        setting_answers == 1,
	    "one in step is read and not written");
	setting_answers = 2;
	check(ncfg_main_node_setting(setting_ask, "refused", 1, "local:bo=x"),
	    "and the node's refusal is an answer: it is logged, not asked for ever");
}

/* What the hostup procedure asked fuzznet, for the cases below to read. */
static char hostup_asked[256];

static size_t hostup_ask(const char *line, char *said, size_t said_cap)
{
	(void)snprintf(hostup_asked, sizeof(hostup_asked), "%s", line);
	return (size_t)snprintf(said, said_cap, "ok\n");
}

/* The same, with an estate of two hosts whose keys share their first five
 * digits, as `list sibling` names them. */
#define HOST_A "3f73a764505e39ff93d760fc202859fd486893de39eeff82a3eb5a822a6d7d6d"
#define HOST_B "3f73b000000000000000000000000000000000000000000000000000000000b0"
static size_t estate_ask(const char *line, char *said, size_t said_cap)
{
	if (strncmp(line, "list sibling", 12) == 0) {
		return (size_t)snprintf(said, said_cap, "ok 2 0 " HOST_A ",10.0.0.15:48090,paired,3,"
		    "dl180g6-03 " HOST_B ",10.0.0.16:48090,paired,9,other\n");
	}
	return hostup_ask(line, said, said_cap);
}

/* fuzznet's page of a list, cut to what is carried once escaped again. */
static void a_list_is_cut_to_what_is_carried(void)
{
	char         page[4096];
	char         was[4096];
	size_t       length;
	size_t       n;
	unsigned     row;
	unsigned long from;
	unsigned long shown;
	int          more;

	(void)snprintf(page, sizeof(page), "ok 7 2 0 aa,x,note,1,0,all%%20well bb,x,note,1,0,so%%20so\n");
	(void)snprintf(was, sizeof(was), "%s", page);
	n = ncfg_main_list_fit(page, strlen(page), sizeof(page), 1020u, 1);
	check(n == strlen(was) && strcmp(page, was) == 0, "a list that fits is handed on as it is");

	length = (size_t)snprintf(page, sizeof(page), "ok 7 10 0");
	for (row = 0; row < 10u; row++) {
		length += (size_t)snprintf(page + length, sizeof(page) - length,
		    " %016x,netcfgd.drift,warning,1766340000000,0,a%%20b%%20c%%20d%%20e%%20f%%20g%%20%u", row, row);
	}
	n = ncfg_main_list_fit(page, length, sizeof(page), 1020u, 1);
	check(sscanf(page, "ok %lu %lu %d", &from, &shown, &more) == 3 && from == 7u && shown > 3u &&
	          shown < 10u && more == 1 && n == strlen(page) && ncfg_main_escaped_length(page, n) < 1020u,
	    "one that does not is cut, and says there is more");
	for (row = 0, n = 0; page[n]; n++) {
		row += page[n] == ' ';
	}
	check(row == 3u + (unsigned)shown && page[n - 1u] == (char)('0' + shown - 1u),
	    "  at the end of a row, as many as it says");

	length = (size_t)snprintf(page, sizeof(page), "ok 0 1 0 aa,x,note,1,0,");
	while (length < 900u) {
		length += (size_t)snprintf(page + length, sizeof(page) - length, "%%C3%%A5");
	}
	n = ncfg_main_list_fit(page, length, sizeof(page), 1020u, 1);
	check(strncmp(page, "ok 0 1 0 aa,x,note,1,0,%C3%A5", 29) == 0 && (n - 23u) % 3u == 0u && n < length &&
	          ncfg_main_escaped_length(page, n) < 1020u,
	    "a row too long by itself loses the end of its text, and no half of a byte");

	length = (size_t)snprintf(page, sizeof(page), "ok 40 15");
	for (row = 0; row < 15u; row++) {
		length += (size_t)snprintf(page + length, sizeof(page) - length, " %064x,contact", 0x5fu + row);
	}
	n = ncfg_main_list_fit(page, length, sizeof(page), 1020u, 0);
	check(strncmp(page, "ok 40 15 0000", 13) == 0 && n < length && n == strlen(page) &&
	          strcmp(page + n - 8u, ",contact") == 0 && ncfg_main_escaped_length(page, n) < 1020u,
	    "the hosts, whose head counts nothing, are cut at a row and the head let be");

	(void)snprintf(page, sizeof(page), "denied %.1200s", was);
	n = strlen(page);
	check(ncfg_main_list_fit(page, n, sizeof(page), 20u, 1) == n, "what is no list is left alone");
}

/*
 * A call that asks the node, where the node is another program's (10.1209): taken, done
 * from the tick, and its answer given once and to who asked.
 */
typedef struct {
	ncfg_main_later_t *later;
	unsigned           done;
	int                asks_again; /* from inside, as the face may hand on another */
	char               inner[128];
} later_rig_t;

static size_t later_done(void *context, const char *name, const ncfg_peer_t *peer, const char *args,
    size_t length, char *answer, size_t cap, size_t escaped_cap)
{
	later_rig_t *rig = context;

	(void)escaped_cap;
	rig->done++;
	if (rig->asks_again) {
		rig->asks_again = 0;
		rig->inner[ncfg_main_later_ask(rig->later, name, peer, args, length, rig->inner,
		    sizeof(rig->inner) - 1u, 0u, 3010u)] = '\0';
	}
	return (size_t)snprintf(answer, cap, "ok %s %.*s for %lu, %u", name, (int)length, args,
	    (unsigned long)peer->uid, rig->done);
}

static void a_call_is_answered_when_asked_again(void)
{
	static ncfg_main_later_t later;
	later_rig_t              rig;
	ncfg_peer_t              one;
	ncfg_peer_t              other;
	char                     said[128];
	char                     args[24];
	unsigned                 at;

#define ASK(peer_, args_, now_) \
	(memset(said, 0, sizeof(said)), (void)ncfg_main_later_ask(&later, "hostup", (peer_), (args_), \
	    strlen(args_), said, sizeof(said) - 1u, 0u, (now_)), said)

	memset(&rig, 0, sizeof(rig));
	rig.later = &later;
	memset(&one, 0, sizeof(one));
	one.uid = 1000u;
	one.groups_known = 1;
	one.group_count = 1u;
	one.groups[0] = 27u;
	other = one;
	other.groups[0] = 100u;

	check(strncmp(ASK(&one, "hold self 5 a", 1000u), "later ", 6u) == 0 && rig.done == 0u,
	    "a call that asks another's node is taken, and not done in it");
	check(strncmp(ASK(&one, "hold self 5 a", 1010u), "later ", 6u) == 0, "  asked again before the tick, the same");
	ncfg_main_later_run(&later, later_done, &rig, 1020u);
	check(rig.done == 1u, "  the tick does it, once for both");
	check(strncmp(ASK(&other, "hold self 5 a", 1030u), "later ", 6u) == 0,
	    "another with the user's number and not the groups is not given the answer");
	check(strcmp(ASK(&one, "hold self 5 a", 1040u), "ok hostup hold self 5 a for 1000, 1") == 0,
	    "  and who asked is");
	check(strncmp(ASK(&one, "hold self 5 a", 1050u), "later ", 6u) == 0,
	    "the same asked after that is another act, not the first one's answer");

	ncfg_main_later_run(&later, later_done, &rig, 1050u + NCFG_MAIN_LATER_KEPT_MS);
	check(rig.done == 1u, "what nobody has waited for is not done");

	ncfg_main_later_end(&later);
	rig.done = 0u;
	for (at = 0; at < NCFG_MAIN_LATER_MAX; at++) {
		(void)snprintf(args, sizeof(args), "get %u", at);
		(void)ASK(&one, args, 2000u);
	}
	check(strncmp(ASK(&one, "get more", 2000u), "busy ", 5u) == 0, "past the places there are, busy");
	ncfg_main_later_run(&later, later_done, &rig, 2010u);
	check(rig.done == NCFG_MAIN_LATER_MAX &&
	          strcmp(ASK(&one, "get 7", 2020u), "ok hostup get 7 for 1000, 8") == 0,
	    "  and every one that had a place is done");
	ncfg_main_later_end(&later);

	rig.done = 0u;
	rig.asks_again = 1;
	(void)ASK(&one, "list 0", 3000u);
	(void)ncfg_main_later_ask(&later, "hostup", &one, "list 0", 6u, said, 64u, 0u, 3000u);
	ncfg_main_later_run(&later, later_done, &rig, 3010u);
	check(strncmp(rig.inner, "later ", 6u) == 0 && rig.done == 2u,
	    "one handed on while another is done waits its turn");
	{
		char long_line[600];

		memset(long_line, 'a', sizeof(long_line));
		said[ncfg_main_later_ask(&later, "hostup", &one, long_line, sizeof(long_line), said,
		    sizeof(said) - 1u, 0u, 3020u)] = '\0';
		check(strncmp(said, "malformed ", 10u) == 0, "a line longer than any request is refused");
	}
	ncfg_main_later_end(&later);
#undef ASK
}

/*
 * fuzznet's holds for a local user (10.1022), judged by that user's grant
 * (0347): reading is `view`, holding this machine `laptop`, holding another
 * `laptop` with `estate`. As this test's own user, named in a grant.
 */
static void a_hold_is_judged_by_the_users_grant(void)
{
	ncfg_main_policy_t policy;
	ncfg_grant_t       grant;
	ncfg_peer_t        peer;
	struct passwd     *me = getpwuid(getuid());
	char               reply[512];
	char               expected[192];
	char               name[64];
	char               holder[64];

	if (getuid() == 0 || !me || !me->pw_name) {
		printf("%-70s skipped (needs an ordinary user)\n", "a hold is judged by the grant");
		return;
	}
	(void)snprintf(name, sizeof(name), "%s", me->pw_name);
	/* Whose a hold is: the name in the tag's alphabet, then the uid (10.1097). */
	{
		size_t at;

		for (at = 0; me->pw_name[at] && at < 32u; at++) {
			const char c = me->pw_name[at];

			holder[at] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a')
			           : ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) ? c : '-';
		}
		(void)snprintf(holder + at, sizeof(holder) - at, "-%lu", (unsigned long)getuid());
	}
	memset(&policy, 0, sizeof(policy));
	memset(&peer, 0, sizeof(peer));
	peer.uid = getuid();
	peer.gid = getgid();
	peer.groups_known = 1;
	grant.user = name;
	grant.tier = NCFG_GRANT_VIEW;
	grant.estate = 0;
	policy.control.users = &grant;
	policy.control.user_count = 1u;

	hostup_asked[0] = '\0';
	(void)ncfg_main_node_hostup(&policy, &peer, "get self", 8u, reply, sizeof(reply), hostup_ask);
	check(strcmp(hostup_asked, "get hostup self") == 0, "a user granted view reads a hold");
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_hostup(&policy, &peer, "hold self 60", 12u, reply, sizeof(reply),
	    hostup_ask);
	check(hostup_asked[0] == '\0' && strncmp(reply, "denied ", 7) == 0,
	    "  and may not hold this machine");

	/* The estate's alarms (10.1026): reading is `view`'s, marking one seen
	 * is not. */
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_alarms(&policy, &peer, "list", 4u, reply, sizeof(reply), hostup_ask);
	check(strcmp(hostup_asked, "list alarm 0") == 0, "a user granted view reads the alarms");
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_alarms(&policy, &peer, "seen 0123456789abcdef netcfgd.config", 36u,
	    reply, sizeof(reply), hostup_ask);
	check(hostup_asked[0] == '\0' && strncmp(reply, "denied ", 7) == 0,
	    "  and may not mark one seen");
	(void)ncfg_main_node_alarms(&policy, NULL, "list", 4u, reply, sizeof(reply), hostup_ask);
	check(strncmp(reply, "denied ", 7) == 0, "  and another host reads its own list");
	(void)ncfg_main_node_alarms(&policy, &peer, "seen 0123 x", 11u, reply, sizeof(reply),
	    hostup_ask);
	check(strncmp(reply, "malformed ", 10) == 0, "  a host not 16 digits is malformed");

	grant.tier = NCFG_GRANT_LAPTOP;
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_alarms(&policy, &peer, "seen 0123456789abcdef netcfgd.config", 36u,
	    reply, sizeof(reply), hostup_ask);
	check(strcmp(hostup_asked, "set alarm 0123456789abcdef netcfgd.config seen") == 0,
	    "granted laptop, a user marks one seen");
	(void)ncfg_main_node_hostup(&policy, &peer, "hold self 60 backup", 19u, reply,
	    sizeof(reply), hostup_ask);
	(void)snprintf(expected, sizeof(expected), "add hostup self %s_backup 60", holder);
	check(strcmp(hostup_asked, expected) == 0,
	    "granted laptop, a user holds this machine, named with their uid so no other name is them");
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_hostup(&policy, &peer, "hold nas 60", 11u, reply, sizeof(reply),
	    hostup_ask);
	check(hostup_asked[0] == '\0' && strstr(reply, "estate") != NULL,
	    "  and not another, without the estate");

	grant.estate = 1;
	(void)ncfg_main_node_hostup(&policy, &peer, "hold nas 60", 11u, reply, sizeof(reply),
	    hostup_ask);
	check(strncmp(hostup_asked, "add hostup nas ", 15) == 0,
	    "with the estate in the grant, another machine too");
	(void)ncfg_main_node_hostup(&policy, &peer, "release nas", 11u, reply, sizeof(reply),
	    hostup_ask);
	(void)snprintf(expected, sizeof(expected), "remove hostup nas %s_local", holder);
	check(strcmp(hostup_asked, expected) == 0, "  and lets its own hold go");
	(void)ncfg_main_node_hostup(&policy, &peer, "hold 3f73a7 60", 14u, reply, sizeof(reply),
	    estate_ask);
	(void)snprintf(expected, sizeof(expected), "add hostup %s %s_local 60", HOST_A, holder);
	check(strcmp(hostup_asked, expected) == 0,
	    "the start of a key is made whole among the estate's hosts");
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_hostup(&policy, &peer, "hold 3f73 60", 12u, reply, sizeof(reply),
	    estate_ask);
	check(hostup_asked[0] == '\0' && strncmp(reply, "error ", 6) == 0 &&
	        strstr(reply, "both") != NULL,
	    "  and one two hosts share is refused, not chosen between");
	(void)ncfg_main_node_hostup(&policy, &peer, "get beef12", 10u, reply, sizeof(reply),
	    estate_ask);
	check(strncmp(reply, "error ", 6) == 0 && strstr(reply, "no host") != NULL,
	    "  and one no host has is refused");
	(void)ncfg_main_node_hostup(&policy, &peer, "get 3f73a764505e39ff", 20u, reply,
	    sizeof(reply), estate_ask);
	check(strcmp(hostup_asked, "get hostup 3f73a764505e39ff") == 0,
	    "  while sixteen digits go to fuzznet as they are");
	check(strcmp(reply, "ok") == 0,
	    "  and fuzznet's answer comes back without its line end, as diskcfgd's does");
	{
		size_t n = ncfg_main_node_hostup(&policy, &peer, "get beef12", 10u, reply,
		    sizeof(reply), estate_ask);

		check(n == strlen(reply) && n > 0u && reply[n - 1u] != '\n',
		    "  and so does a refusal of netcfgd's own");
	}
	(void)ncfg_main_node_hostup(&policy, &peer, "on nas", 6u, reply, sizeof(reply), hostup_ask);
	check(strcmp(hostup_asked, "set hostup nas on") == 0,
	    "granted laptop and the estate, a user turns another machine on");
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_hostup(&policy, &peer, "off self", 8u, reply, sizeof(reply), hostup_ask);
	check(hostup_asked[0] == '\0' && strncmp(reply, "denied ", 7) == 0,
	    "  but turning one off is admin's");
	grant.tier = NCFG_GRANT_ADMIN;
	(void)ncfg_main_node_hostup(&policy, &peer, "off self", 8u, reply, sizeof(reply), hostup_ask);
	check(strcmp(hostup_asked, "set hostup self off") == 0, "granted admin, a user turns it off");
	hostup_asked[0] = '\0';
	(void)ncfg_main_node_hostup(&policy, &peer, "off self now", 12u, reply, sizeof(reply),
	    hostup_ask);
	check(hostup_asked[0] == '\0' && strncmp(reply, "malformed ", 10) == 0,
	    "  and `off` takes nothing past the machine");
	grant.tier = NCFG_GRANT_LAPTOP;

	hostup_asked[0] = '\0';
	(void)ncfg_main_node_hostup(&policy, NULL, "get self", 8u, reply, sizeof(reply), hostup_ask);
	check(hostup_asked[0] == '\0' && strncmp(reply, "denied ", 7) == 0,
	    "another host holds through its own node, not this procedure");
	(void)ncfg_main_node_hostup(&policy, &peer, "hold self 60 Bad!", 17u, reply, sizeof(reply),
	    hostup_ask);
	check(strncmp(reply, "malformed ", 10) == 0, "a why outside the tag's alphabet is refused");
}

/* A grant set from another host (10.1025): only an operator this machine's
 * `remote` block gives `admin`, never a caller here, and written as root's
 * helper writes it. The configuration is a mkdtemp tree, removed by name. */
static void a_grant_from_the_estate_needs_its_admin(void)
{
	static const uint8_t key[NCFG_NODE_KEY_LEN] = { 5 };
	ncfg_main_policy_t   policy;
	ncfg_peer_t          peer;
	char                 base[] = "/tmp/ncfg-grant-XXXXXX";
	char                 conf[64];
	char                 factory[64];
	char                 file[96];
	char                 reply[1200];
	char                 text[512];
	FILE                *f;
	size_t               n;
	int                  gone;

	if (!mkdtemp(base)) {
		check(0, "a scratch configuration is made");
		return;
	}
	(void)snprintf(conf, sizeof(conf), "%s/conf", base);
	(void)snprintf(factory, sizeof(factory), "%s/factory", base);
	(void)snprintf(file, sizeof(file), "%s/netcfgd.conf", conf);
	f = (mkdir(conf, 0700) == 0 && mkdir(factory, 0700) == 0) ? fopen(file, "w") : NULL;
	if (f) {
		(void)fputs("global {\n\thostname = \"far\"\n}\n", f);
		(void)fclose(f);
	}
	memset(&policy, 0, sizeof(policy));
	memset(&peer, 0, sizeof(peer));

	(void)ncfg_main_node_grant(&policy, key, conf, factory, "nobody view", 11u, reply,
	    sizeof(reply));
	check(strncmp(reply, "denied ", 7) == 0, "a grant from a host this one gives no admin is denied");
	(void)ncfg_main_node_grant(&policy, NULL, conf, factory, "nobody view", 11u, reply,
	    sizeof(reply));
	check(strncmp(reply, "denied ", 7) == 0, "  and from this machine, where root writes it");
	policy.remote.root = 1;
	(void)ncfg_main_node_grant(&policy, key, conf, factory, "No;body view", 12u, reply,
	    sizeof(reply));
	check(strncmp(reply, "malformed ", 10) == 0, "a user name outside the alphabet is malformed");
	(void)ncfg_main_node_grant(&policy, key, conf, factory, "nobody view root", 16u, reply,
	    sizeof(reply));
	check(strncmp(reply, "malformed ", 10) == 0, "  and so is a third word but `estate`");
	(void)ncfg_main_node_grant(&policy, key, conf, factory, "nobody laptop estate", 20u, reply,
	    sizeof(reply));
	check(strncmp(reply, "ok ", 3) == 0, "a host this one gives admin sets a grant");
	text[0] = '\0';
	f = fopen(file, "r");
	n = f ? fread(text, 1u, sizeof(text) - 1u, f) : 0u;
	text[n] = '\0';
	if (f) {
		(void)fclose(f);
	}
	check(strstr(text, "user \"nobody\"") && strstr(text, "laptop") && strstr(text, "estate") &&
	          strstr(text, "hostname = \"far\""),
	    "  in the global block, beside what was there");

	gone = unlink(file) == 0 && rmdir(conf) == 0 && rmdir(factory) == 0 && rmdir(base) == 0;
	check(gone, "the scratch configuration is gone, nothing beside it left");
}

/* A visitor, as fuzznet names one while their line runs (its sec 1835). */
static const char *as_visitor(void)
{
	return "login:alice";
}

/*
 * 10.1022: a fuzznet visitor runs as the node's own user, root here, so every
 * answer the node hands this daemon refuses one before anything else.
 */
static void a_visitor_is_refused_whatever_they_ask(void)
{
	char   reply[512];
	size_t n;

	check(ncfg_node_visitor() == NULL && ncfg_main_visitor_refused(reply, sizeof(reply)) == 0u,
	    "with the pinned fuzznet, nobody is a visitor, and nothing is refused for being one");
	ncfg_node_visitor_source = as_visitor;
	n = ncfg_main_visitor_refused(reply, sizeof(reply));
	check(n > 0u && strncmp(reply, "denied ", 7) == 0 && strstr(reply, "visitor") != NULL,
	    "  while a visitor is refused, and told why");
	ncfg_node_visitor_source = NULL;
	check(ncfg_main_visitor_refused(reply, sizeof(reply)) == 0u,
	    "  and with no source of visitors at all, nobody is one");
}

int main(void)
{
	ncfg_main_policy_t policy;
	ncfg_observed_t    observed;
	ncfg_buf_t         whole;
	ncfg_buf_t         joined;
	char               reply[4096];
	char               err[NCFG_ERROR_MAX];
	size_t             n;
	size_t             count;
	ncfg_status_page_t past;

	a_visitor_is_refused_whatever_they_ask();
	memset(&policy, 0, sizeof(policy));
	memset(&observed, 0, sizeof(observed));
	ncfg_buf_init(&whole, NCFG_PROTO_MAX_LINE);
	check(ncfg_daemon_status_encode(&observed, &whole, err, sizeof(err)) && whole.length > 20u,
	    "the control socket's status, to compare against");
	whole_status = &whole;
	a_silent_node_is_asked_again();
	an_address_is_told_and_moved();
	a_list_is_cut_to_what_is_carried();
	a_call_is_answered_when_asked_again();
	a_hold_is_judged_by_the_users_grant();
	a_grant_from_the_estate_needs_its_admin();

	n = ask(&policy, &observed, 0, "get status", reply, sizeof(reply));
	check(n > 0 && strncmp(reply, "denied ", 7) == 0 && strstr(reply, "`view`") != NULL,
	    "with the node's remote view tier closed, an operator is denied");

	policy.remote.view = 1;
	n = ask(&policy, &observed, 1, "get status", reply, sizeof(reply));
	check(n > 0 && strncmp(reply, "denied ", 7) == 0 && strstr(reply, "contact") != NULL,
	    "a contact is no operator, whatever the tier");

	n = ask(&policy, &observed, 0, "get status", reply, sizeof(reply));
	check(n > 0 && strncmp(reply, "ok ", 3) == 0,
	    "with it open, an operator of the estate gets the status");

	ncfg_buf_init(&joined, NCFG_PROTO_MAX_LINE);
	count = pages(&policy, &observed, sizeof(reply), &joined);
	check(count == 1u && joined.length == whole.length &&
	        memcmp(joined.data, whole.data, whole.length) == 0,
	    "  in one page where it fits, the socket's status byte for byte");
	ncfg_buf_free(&joined);

	ncfg_buf_init(&joined, NCFG_PROTO_MAX_LINE);
	count = pages(&policy, &observed, 40u, &joined);
	check(count > 3u && joined.length == whole.length &&
	        memcmp(joined.data, whole.data, whole.length) == 0,
	    "  and in many where the reply is small, put back together exactly");
	ncfg_buf_free(&joined);

	/* As a procedure (10.688): every page fits once escaped -- a small bound
	 * here, so there are many; node_serve.sh asks fuzznet's own -- and the
	 * pages still join to the socket's status. */
	count = 0;
	{
		size_t from = 0;
		size_t worst = 0;
		int    fine = 1;

		ncfg_buf_init(&joined, NCFG_PROTO_MAX_LINE);
		while (fine && from < whole.length) {
			char               offset[32];
			ncfg_status_page_t page;
			size_t             escaped = 0;
			size_t             at;

			(void)snprintf(offset, sizeof(offset), "%zu", from);
			n = ncfg_main_node_status(&policy, &observed, NULL, offset, strlen(offset), reply,
			    sizeof(reply) - 1u, 120u);
			reply[n] = '\0';
			for (at = 0; at < n; at++) {
				unsigned char b = (unsigned char)reply[at];

				escaped += b <= ' ' || b == '%' || b == ',' || b == 0x7fu ? 3u : 1u;
			}
			worst = escaped > worst ? escaped : worst;
			fine = n > 0 && escaped <= 120u && ++count < 100000u &&
			    ncfg_status_page_read(reply, n, &page) && page.from == from && page.count > 0;
			if (fine) {
				ncfg_buf_add(&joined, page.bytes, page.count);
				from += page.count;
			}
		}
		check(fine && joined.length == whole.length &&
		        memcmp(joined.data, whole.data, whole.length) == 0 &&
		        count > 3u && worst > 100u,
		    "as a procedure, each page fits its bound escaped, and they join");
		ncfg_buf_free(&joined);
	}

	/* The machine moves between two pages: the read goes on with what it
	 * began, or it would begin again for ever; the next read has the change. */
	{
		ncfg_observed_t    moved = observed;
		ncfg_status_page_t first;
		ncfg_status_page_t second;
		char               later[4096];
		char               offset[32];

		moved.hostname = (char *)"moved-in-the-middle";
		n = ncfg_main_node_status(&policy, &observed, NULL, "0", 1u, reply, 60u, 0u);
		check(n > 0 && ncfg_status_page_read(reply, n, &first) && first.count < first.total,
		    "a status too long for one page is begun");
		(void)snprintf(offset, sizeof(offset), "%zu", first.count);
		n = ncfg_main_node_status(&policy, &moved, NULL, offset, strlen(offset), later,
		    sizeof(later), 0u);
		check(n > 0 && ncfg_status_page_read(later, n, &second) &&
		        second.digest == first.digest && second.total == first.total &&
		        second.from + second.count == second.total &&
		        memcmp(second.bytes, whole.data + first.count, second.count) == 0,
		    "and its next page is of the same one, though the machine has changed");
		n = ncfg_main_node_status(&policy, &moved, NULL, offset, strlen(offset), later,
		    sizeof(later), 0u);
		check(n > 0 && ncfg_status_page_read(later, n, &second) && second.digest != first.digest,
		    "read to its end it is let go, and what follows is the machine as it is");
		n = ncfg_main_node_status(&policy, &observed, NULL, "0", 1u, reply, 60u, 0u);
		n = ncfg_main_node_status(&policy, &moved, NULL, "0", 1u, later, 60u, 0u);
		check(n > 0 && ncfg_status_page_read(later, n, &second) && second.digest != first.digest,
		    "and a first page never answers with what another read began");
	}

	n = ask(&policy, &observed, 0, "get status 99999999", reply, sizeof(reply));
	check(n > 0 && ncfg_status_page_read(reply, n, &past) && past.count == 0u &&
	        past.from == past.total,
	    "an offset past the end is an empty page, not an error");
	n = ask(&policy, &observed, 0, "get status -1", reply, sizeof(reply));
	check(n > 0 && strncmp(reply, "malformed ", 10) == 0, "a signed offset is malformed");
	n = ask(&policy, &observed, 0, "get statusx", reply, sizeof(reply));
	check(n == 0, "a verb that only begins like it is not answered here");
	n = ask(&policy, &observed, 0, "get sticker 1", reply, sizeof(reply));
	check(n == 0, "nor is another verb, which fuzznet then answers unsupported");
	n = ask(&policy, NULL, 0, "get status", reply, sizeof(reply));
	check(n > 0 && strncmp(reply, "error ", 6) == 0,
	    "a daemon with no observation says so rather than answering empty");

	/* fuzznet's grant from the observe tier (10.688). */
	{
		ncfg_principal_t who;
		char             grant[96];

		memset(&who, 0, sizeof(who));
		who.kind = NCFG_PRINCIPAL_GROUP;
		who.name = (char *)"netcfgd";
		check(ncfg_main_node_permit(&who, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "local:@netcfgd=x") == 0,
		    "observe = group:netcfgd grants that group fuzznet's call");
		who.kind = NCFG_PRINCIPAL_USER;
		who.name = (char *)"alice";
		check(ncfg_main_node_permit(&who, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "local:alice=x") == 0,
		    "  a user, that user");
		who.name = (char *)"al ice";
		check(ncfg_main_node_permit(&who, grant, sizeof(grant)) == -1 && grant[0] == '\0',
		    "  a name fuzznet's grant cannot carry is no grant, not a broken setting");
		who.kind = NCFG_PRINCIPAL_ROOT;
		who.name = NULL;
		check(ncfg_main_node_permit(&who, grant, sizeof(grant)) == 0,
		    "  root's needs none: fuzznet serves the node's own user");
		who.kind = NCFG_PRINCIPAL_ANY;
		check(ncfg_main_node_permit(&who, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "any=x") == 0,
		    "  and `any` is fuzznet's any=x, every local user's call");

		/* The estate's logins, from the root tier (10.954). */
		check(ncfg_main_node_permit_login(&who, grant, sizeof(grant)) == 0 && grant[0] == '\0',
		    "root = any gives nobody the logins: no fuzznet verb is everyone's");
		who.kind = NCFG_PRINCIPAL_GROUP;
		who.name = (char *)"netcfgd";
		check(ncfg_main_node_permit_login(&who, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "local:@netcfgd=rw") == 0,
		    "  root = group:netcfgd lets that group list and change them");
		who.name = (char *)"net cfgd";
		check(ncfg_main_node_permit_login(&who, grant, sizeof(grant)) == 0 && grant[0] == '\0',
		    "  a name no grant carries clears it, rather than keeping an earlier one");
		who.kind = NCFG_PRINCIPAL_ROOT;
		who.name = NULL;
		check(ncfg_main_node_permit_login(&who, grant, sizeof(grant)) == 0,
		    "  and root's needs none");
	}
	{
		/* `ask` admits a holder of any tier: each said once, root's left out. */
		ncfg_principal_t               group = { 0 };
		ncfg_principal_t               alice = { 0 };
		ncfg_principal_t               longer = { 0 };
		ncfg_principal_t               root = { 0 };
		ncfg_principal_t               any = { 0 };
		const ncfg_principal_t *const  usual[] = { &group, &group, &root };
		const ncfg_principal_t *const  three[] = { &group, &alice, &root };
		const ncfg_principal_t *const  prefix[] = { &longer, &group };
		const ncfg_principal_t *const  roots[] = { &root, &root, &root };
		const ncfg_principal_t *const  open[] = { &group, &any, &root };
		char                           grant[320];

		group.kind = NCFG_PRINCIPAL_GROUP;
		group.name = (char *)"netcfgd";
		alice.kind = NCFG_PRINCIPAL_USER;
		alice.name = (char *)"alice";
		longer.kind = NCFG_PRINCIPAL_GROUP;
		longer.name = (char *)"netcfgd2";
		root.kind = NCFG_PRINCIPAL_ROOT;
		any.kind = NCFG_PRINCIPAL_ANY;
		check(ncfg_main_node_permit_any_of(usual, 3u, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "local:@netcfgd=x") == 0,
		    "the usual tiers grant ask to the group once, and leave root out");
		check(ncfg_main_node_permit_any_of(three, 3u, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "local:@netcfgd=x local:alice=x") == 0,
		    "  two holders are two grants");
		check(ncfg_main_node_permit_any_of(prefix, 2u, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "local:@netcfgd2=x local:@netcfgd=x") == 0,
		    "  and a name that starts another is its own");
		check(ncfg_main_node_permit_any_of(roots, 3u, grant, sizeof(grant)) == 0,
		    "  every tier root's needs none");
		check(ncfg_main_node_permit_any_of(open, 3u, grant, sizeof(grant)) == 1 &&
		        strcmp(grant, "any=x") == 0,
		    "  and a tier open to anybody covers the rest, alone");
	}

	only_somebody_whose_login_went_is_put_off();

	ncfg_buf_free(&whole);
	if (failures) {
		printf("\nnode_answer_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("\nnode_answer_test: all checks passed\n");
	return 0;
}
