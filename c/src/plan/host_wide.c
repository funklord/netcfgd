/*
 * host_wide.c -- the two actions that configure the machine rather than an
 * interface: the DNS delivery and the hostname.
 *
 * WHY THESE TWO ARE ONE FILE
 *   They were the pair `ncfg_op_is_host_wide_config` named, and that list is
 *   deliberately a list rather than "names no interface" (0165): the three
 *   commit ops also name none and must never be swept into a drift pass. It
 *   has since gained the nftables table and the policy rules (0318), which are
 *   planned in their own files.
 *
 * THE SCOPE LIST IS A RULE, NOT A LOOP, AND IT IS NO LONGER HERE
 *   In the Rust the list is `netcfgd_model::dns::scopes`, called by the
 *   planner and by the executor, and the comment above it says why: the
 *   planner learned that a report contributes nameservers (0006 rule 4) and
 *   the executor went on building its scope list from the document alone, so
 *   the plan said `dns.apply` and the delivery wrote a `resolv.conf` with
 *   nothing in it. This file had the only caller and so spelled the rule, on
 *   the condition written here that the second caller would take this one
 *   rather than write a third. The daemon is that caller -- an executor's
 *   `dns_scopes` is the same list -- so the rule is `ncfg_dns_scopes_of` in
 *   `dns.h` now, beside `ncfg_dns_flatten`, and this pass asks it.
 *
 *   What stayed is the part that is about *plans*: whether a delivery is worth
 *   making, which scopes have departed, and the warning that says why nothing
 *   is being written. Those are decisions, and the daemon inherits none of
 *   them by asking the same question.
 *
 *   The scope list is **adopted by the plan** rather than freed here, because
 *   a `dns.apply` op borrows the policy in it and `plan.h`'s borrow rule says
 *   that must outlive the plan. See `ncfg_plan_adopt`.
 *
 * AND WHY AN EMPTY DELIVERY IS NOT WRITTEN
 *   A delivery with no servers anywhere overwrites a working `resolv.conf`
 *   with a file that resolves nothing, and the plan said `dns.apply` while the
 *   machine's DNS went away. Measured against a real resolver file, and the
 *   mode the first-run guide recommends is the one that does it (0066). So
 *   nothing is planned -- writing nothing preserves what is on disk, which is
 *   the one behaviour that leaves the machine fixable -- and a warning says
 *   why, because netcfgd knows the reason and an operator staring at an empty
 *   file does not.
 *
 *   **A warning and not a refusal.** A refusal makes `ncfg apply` exit
 *   non-zero because a decision is outstanding (0010); on any DHCP machine the
 *   servers are absent between starting the client and the lease landing, so
 *   refusing turns the ordinary first apply into a failed one.
 */
#include "plan_internal.h"

#include "ncfg/base.h"
#include "ncfg/value.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ------------------------------------------------------------------------ *
 * Comparing a policy against what was last delivered
 * ------------------------------------------------------------------------ */

/*
 * Whether this is the policy already in force.
 *
 * Rendered through the planner's own writer rather than walked field by field,
 * and that is the point: the writer is what a plan and the record under
 * `<run>/dns/` are both made of, so a member added to `ncfg_dns_policy_t` and
 * missed here is impossible rather than unlikely. A hand-written comparison is
 * the third list to keep in step with the struct and the writer, and the list
 * maintained by hand is the one this project has already got wrong twice.
 */
/*
 * Whether two author-ordered string lists say the same thing.
 *
 * Contents and not just the count: a search domain REPLACED rather than added
 * leaves the count alone, and a reason that fell through to "differs" there
 * would be the vacuous line this whole exercise is about, one case narrower.
 * Order matters because these lists are author-ordered -- `resolv.conf` tries
 * search domains in the order given, so two orderings are two behaviours.
 */
static int lists_match(char **left, size_t left_count, char **right, size_t right_count)
{
	size_t at;

	if (left_count != right_count) {
		return 0;
	}
	for (at = 0u; at < left_count; at++) {
		const char *a = left[at] ? left[at] : "";
		const char *b = right[at] ? right[at] : "";

		if (strcmp(a, b) != 0) {
			return 0;
		}
	}
	return 1;
}

/* A string list on one line, for a reason that has to name what changed. */
static const char *joined(ncfg_plan_t *plan, char **items, size_t count)
{
	char   line[256];
	size_t at;
	size_t used = 0u;

	if (count == 0u) {
		return "<none>";
	}
	line[0] = '\0';
	for (at = 0u; at < count && used + 1u < sizeof(line); at++) {
		int wrote = snprintf(line + used, sizeof(line) - used, "%s%s", used ? " " : "",
		    items[at] ? items[at] : "");

		if (wrote <= 0) {
			break;
		}
		used += (size_t)wrote;
		if (used >= sizeof(line)) {
			used = sizeof(line) - 1u;
			break;
		}
	}
	line[used] = '\0';
	return ncfg_plan_internf(plan, "%s", line);
}

/*
 * Which part of a resolver policy differs, named, with both values.
 *
 * **Why this is not `policy_matches` with an out-parameter.** That function
 * answers by rendering both policies to JSON and comparing the text, which is
 * the right way to decide whether to ACT -- it cannot miss a field somebody
 * adds to the struct later. It is the wrong way to say WHY: the answer is
 * "these two documents are not the same string".
 *
 * So the gate stays whole-policy and this walks the facets, and the two
 * disagreeing is a condition worth knowing about rather than a bug: if this
 * finds nothing while `policy_matches` said they differ, the difference is in
 * a field added to `ncfg_dns_policy_t` and not added here, and the reason says
 * exactly that instead of naming the wrong field.
 *
 * The order is the order an operator would look: what netcfgd is doing with
 * the resolver, then who it asks, then how names are completed.
 */
static const char *dns_difference(ncfg_plan_t *plan, const ncfg_dns_policy_t *want,
    const ncfg_dns_policy_t *have, const char **desired, const char **observed)
{
	*desired = "<absent>";
	*observed = "<absent>";
	if (!want) {
		return "dns";
	}
	if (!have) {
		*desired = ncfg_dns_mode_name(want->mode.mode);
		return "dns";
	}
	if (want->mode.mode != have->mode.mode) {
		*desired = ncfg_dns_mode_name(want->mode.mode);
		*observed = ncfg_dns_mode_name(have->mode.mode);
		return "dns.mode";
	}
	if (want->server_count != have->server_count) {
		*desired = ncfg_plan_internf(plan, "%zu", want->server_count);
		*observed = ncfg_plan_internf(plan, "%zu", have->server_count);
		return "dns.servers";
	}
	if (!lists_match(want->search, want->search_count, have->search, have->search_count)) {
		*desired = joined(plan, want->search, want->search_count);
		*observed = joined(plan, have->search, have->search_count);
		return "dns.search";
	}
	if (want->domain_count != have->domain_count) {
		*desired = ncfg_plan_internf(plan, "%zu", want->domain_count);
		*observed = ncfg_plan_internf(plan, "%zu", have->domain_count);
		return "dns.domains";
	}
	if (!lists_match(want->options, want->option_count, have->options, have->option_count)) {
		*desired = joined(plan, want->options, want->option_count);
		*observed = joined(plan, have->options, have->option_count);
		return "dns.options";
	}
	/*
	 * Everything this knows how to name agrees, and the caller only asks
	 * after the whole-policy compare said they differ. Say that, rather than
	 * repeating the mode and asserting that nothing changed -- which is what
	 * this function was written to stop: a `dns.apply` whose reason read
	 * `dns: write_resolv_conf (was write_resolv_conf)` was watched running on
	 * a real machine, and the search domain that had actually changed was
	 * named nowhere (doc/journal.md 10.381).
	 */
	*desired = "differs";
	*observed = "differs";
	return "dns";
}

static int policy_matches(const ncfg_dns_policy_t *left, const ncfg_dns_policy_t *right)
{
	ncfg_buf_t         first;
	ncfg_buf_t         second;
	ncfg_json_writer_t writer;
	const char        *a;
	const char        *b;
	int                same;

	if (!left || !right) {
		return left == right;
	}
	ncfg_buf_init(&first, 0);
	ncfg_buf_init(&second, 0);
	ncfg_json_write_init(&writer, &first);
	ncfg_plan_write_dns_policy(&writer, left);
	ncfg_json_write_init(&writer, &second);
	ncfg_plan_write_dns_policy(&writer, right);
	a = ncfg_buf_text(&first);
	b = ncfg_buf_text(&second);
	/*
	 * A buffer that failed hands out the empty string, so two failures would
	 * compare equal and the pass would plan nothing at all. Answering "they
	 * differ" is the safe direction: the worst case is a delivery that was
	 * already in force being written again, and the alternative is a machine
	 * whose resolver was never configured reporting nothing to do.
	 */
	same = !ncfg_buf_failed(&first) && !ncfg_buf_failed(&second) && strcmp(a, b) == 0;
	ncfg_buf_free(&first);
	ncfg_buf_free(&second);
	return same;
}

/* ------------------------------------------------------------------------ *
 * The pass
 * ------------------------------------------------------------------------ */

/* The scopes netcfgd delivered that the document no longer has, joined. */
static const char *departed_scopes(ncfg_builder_t *builder, const ncfg_dns_scope_t *scopes,
    size_t count, int *any)
{
	char   joined[NCFG_ERROR_MAX];
	size_t at = 0;
	size_t i;
	size_t j;

	joined[0] = '\0';
	*any = 0;
	for (i = 0; i < builder->observed->dns_count; i++) {
		const char *scope = builder->observed->dns[i].scope;
		int         still_there = 0;

		for (j = 0; j < count; j++) {
			if (scope && scopes[j].name && strcmp(scope, scopes[j].name) == 0) {
				still_there = 1;
				break;
			}
		}
		if (still_there || !scope) {
			continue;
		}
		*any = 1;
		at += (size_t)snprintf(joined + at, sizeof(joined) - at, "%s%s", at ? ", " : "",
		    scope);
		if (at >= sizeof(joined)) {
			break;
		}
	}
	return ncfg_plan_intern(builder->plan, joined);
}

/*
 * Whether every scope would deliver nothing, and the sentence that says why.
 *
 * `count != 0` first, and it is not defensive: "all of an empty list" is true,
 * so without it every document that manages no DNS at all -- which is the
 * default -- is told its resolver file would resolve nothing.
 */
static int delivers_nothing(const ncfg_dns_scope_t *scopes, size_t count)
{
	size_t i;

	if (count == 0u) {
		return 0;
	}
	for (i = 0; i < count; i++) {
		if (scopes[i].policy->server_count != 0u ||
		    scopes[i].policy->mode.mode == NCFG_DNS_MODE_NONE) {
			return 0;
		}
	}
	return 1;
}

static void warn_empty_delivery(ncfg_builder_t *builder)
{
	char   offered[NCFG_ERROR_MAX];
	size_t at = 0;
	size_t i;

	offered[0] = '\0';
	for (i = 0; i < builder->observed->report_count; i++) {
		const ncfg_observed_report_t *report = &builder->observed->reports[i];

		if (report->nameserver_count == 0u || !report->interface) {
			continue;
		}
		at += (size_t)snprintf(offered + at, sizeof(offered) - at, "%s%s", at ? ", " : "",
		    report->interface);
		if (at >= sizeof(offered)) {
			break;
		}
	}
	/* A lease on its way is the ordinary state of a machine that has just
	 * started, and nothing in the configuration is missing then. */
	for (i = 0; at == 0u && i < builder->desired->interface_count; i++) {
		const ncfg_interface_t *interface = &builder->desired->interfaces[i];

		if (interface->dns && interface->dns->server_count == 0u) {
			ncfg_plan_warnf(builder->plan, interface->name,
			    "no nameserver yet: %s is to bring one with its lease, and none has come. "
			    "The resolver file is left as it is until then", interface->name);
			return;
		}
	}
	if (at == 0u) {
		ncfg_plan_warn(builder->plan, NULL,
		    "the DNS delivery has no servers in it, so it would write a resolver file "
		    "that resolves nothing -- netcfgd is leaving the existing file alone "
		    "instead: nothing in the configuration names a nameserver");
		return;
	}
	ncfg_plan_warnf(builder->plan, NULL,
	    "the DNS delivery has no servers in it, so it would write a resolver file that "
	    "resolves nothing -- netcfgd is leaving the existing file alone instead: a lease on "
	    "%s offered nameservers and no interface asked for them -- add an empty `dns { }` "
	    "block to that interface to use what the network hands out",
	    offered);
}

/* `ncfg_plan_adopt`'s release, so that no function pointer has to be cast. */
static void release_scopes(void *scopes)
{
	ncfg_dns_scopes_free(scopes);
}

/*
 * A `dns { }` that nothing carries out. The empty block is "use the nameservers
 * this network hands out", and who writes them where is `global`'s to say: with
 * no mode there it came to nothing, and a laptop given its wifi by `ncfg wifi
 * add` was on the network with no name resolving and a plan of nothing to do
 * (project.md 10.970).
 */
static void warn_dns_with_no_mode(ncfg_builder_t *builder)
{
	size_t i;

	if (builder->desired->globals.dns.mode.mode != NCFG_DNS_MODE_NONE) {
		return;
	}
	for (i = 0; i < builder->desired->interface_count; i++) {
		const ncfg_interface_t *interface = &builder->desired->interfaces[i];

		if (interface->dns && interface->dns->mode.mode == NCFG_DNS_MODE_NONE) {
			ncfg_plan_warnf(builder->plan, interface->name,
			    "its `dns` block names or asks for nameservers, and nothing says who writes "
			    "them, so /etc/resolv.conf stays as it is: add `global { dns { mode = "
			    "\"write_resolv_conf\" } }`, or another mode");
			return;
		}
	}
}

void ncfg_plan_dns(ncfg_builder_t *builder)
{
	ncfg_dns_scopes_t      *owner;
	const ncfg_dns_scope_t *scopes;
	size_t                  count = 0;
	const char             *departed;
	ncfg_op_t               op;
	ncfg_op_t               inverse;
	ncfg_reason_t           reason;
	int                     any_departed = 0;
	size_t                  i;

	warn_dns_with_no_mode(builder);
	owner = ncfg_dns_scopes_of(builder->desired, builder->observed, NULL, 0);
	if (!owner) {
		builder->plan->failed = 1;
		return;
	}
	/*
	 * Adopted before anything is read out of it, and not at the end: every
	 * path below that returns early would otherwise have to remember to free
	 * it, which is the shape of leak this file already had once. From here the
	 * plan owns it, including where the adoption itself failed -- that frees
	 * it -- so the two returns below are the plan's business and not this
	 * function's.
	 */
	if (!ncfg_plan_adopt(builder->plan, owner, release_scopes)) {
		return;
	}
	scopes = ncfg_dns_scopes_items(owner, &count);
	departed = departed_scopes(builder, scopes, count, &any_departed);

	if (delivers_nothing(scopes, count)) {
		warn_empty_delivery(builder);
		/*
		 * **Only when there is nothing of netcfgd's to take back.** A scope
		 * that has left the document still has its nameservers in the file,
		 * and the empty write is exactly how they are withdrawn -- so
		 * returning here would strand them for ever. Neither "always write"
		 * nor "never write" is right, and what separates them is whether the
		 * file holds a delivery of netcfgd's that the document no longer asks
		 * for.
		 */
		if (!any_departed) {
			return;
		}
	}

	/*
	 * A scope netcfgd applied and the document no longer has. The loop below
	 * walks what is *desired*, so a scope that went away is never visited and
	 * its nameservers stay in the resolver file for ever, with `ncfg plan`
	 * saying `nothing to do` beside them. The file is written whole on any
	 * delivery, so one re-delivery is the whole of the repair -- and the
	 * action is named for the reader rather than for the executor, which
	 * delivers every scope on any `dns.apply` whatever this says.
	 *
	 * Only where a scope remains to deliver, and that is not a detail: with
	 * none left netcfgd manages no DNS at all, and rewriting the file from
	 * nothing is the empty `resolv.conf` the warning above exists to prevent.
	 */
	if (any_departed && count != 0u) {
		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_DNS_APPLY;
		op.u.dns.scope = scopes[0].name;
		op.u.dns.policy = scopes[0].policy;
		reason = ncfg_plan_reason_unwanted(scopes[0].name, "dns", departed);
		(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, NULL);
	}

	for (i = 0; i < count; i++) {
		const ncfg_dns_policy_t *previous = ncfg_observed_dns_for(builder->observed,
		    scopes[i].name);
		int                      global = strcmp(scopes[i].name,
		    NCFG_DNS_GLOBAL_SCOPE) == 0;

		if (policy_matches(previous, scopes[i].policy)) {
			continue;
		}
		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_DNS_APPLY;
		op.u.dns.scope = scopes[i].name;
		op.u.dns.policy = scopes[i].policy;
		{
			const char *desired;
			const char *observed;
			const char *field = dns_difference(builder->plan, scopes[i].policy,
			    previous, &desired, &observed);

			reason = ncfg_plan_reason_differs(global ? NULL : scopes[i].name, field,
			    desired, observed);
		}
		if (previous) {
			memset(&inverse, 0, sizeof(inverse));
			inverse.kind = NCFG_OP_DNS_APPLY;
			inverse.u.dns.scope = scopes[i].name;
			inverse.u.dns.policy = previous;
			(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
		} else {
			(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, NULL);
		}
	}
}

/* ------------------------------------------------------------------------ *
 * The hostname
 * ------------------------------------------------------------------------ */

/*
 * `global { regdom }`: the country this machine is held to.
 *
 * **Set only with no radio associated, and so never against an access
 * point** (doc/journal.md 10.585, measured). While a radio is associated the
 * kernel takes the access point's country over one set by hand -- E10 -- and
 * on going idle it returns to the one set here by itself -- E21. So a
 * difference while associated is the kernel doing what it should, and
 * setting the country then would fight the access point on every pass; a
 * difference while idle is a country nobody has set yet.
 *
 * **Through a radio's supplicant**, which is the executor `wifi.set_regdom`
 * has: `SET country`, which is a hint for the whole machine whichever radio
 * carries it. With no supplicant of netcfgd's running there is nothing to say
 * it through, and the plan says so rather than leaving it silently unset.
 *
 * The inverse is the country it replaced, `00` included -- which as a hint
 * puts the machine back on the world domain, the state it was found in.
 */
void ncfg_plan_regdom(ncfg_builder_t *builder)
{
	const char   *wanted = builder->desired->globals.regdom;
	const char   *current = builder->observed->regdom;
	const char   *radio = NULL;
	ncfg_op_t     op;
	ncfg_op_t     inverse;
	ncfg_reason_t reason;
	size_t        at;

	/* No country asked for, or no radio to hold to one -- the observation
	 * reads the domain only where there is a radio. */
	if (!wanted || !current || strcasecmp(current, wanted) == 0) {
		return;
	}
	for (at = 0; at < builder->observed->link_count; at++) {
		const ncfg_observed_link_t *link = &builder->observed->links[at];

		if (link->wireless && link->carrier) {
			return;
		}
	}
	for (at = 0; at < builder->observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &builder->observed->backends[at];

		if (backend->kind == NCFG_BACKEND_SUPPLICANT && backend->running &&
		    backend->interface) {
			radio = backend->interface;
			break;
		}
	}
	if (!radio) {
		ncfg_plan_warnf(builder->plan, NULL,
		    "`regdom = \"%s\"` is not set yet: the domain is %s, and it is set through a "
		    "radio's supplicant, which netcfgd is not running on any radio here", wanted,
		    current);
		return;
	}
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_WIFI_SET_REGDOM;
	op.u.regdom.device = radio;
	op.u.regdom.country = wanted;
	memset(&inverse, 0, sizeof(inverse));
	inverse.kind = NCFG_OP_WIFI_SET_REGDOM;
	inverse.u.regdom.device = radio;
	inverse.u.regdom.country = current;
	reason = ncfg_plan_reason_differs(NULL, "globals.regdom", wanted, current);
	(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
}

/*
 * The running hostname, where the document names one.
 *
 * Whole-host and one-directional: netcfgd sets the name when the config says
 * one and does nothing when it does not. There is deliberately no withdraw
 * direction, unlike every sysctl in this planner -- the value to put back
 * would be whatever the init system read out of `/etc/hostname` at boot, which
 * netcfgd does not know and must not guess.
 *
 * `hostname = "dhcp"` is refused with a sentence rather than obeyed. netcfgd
 * does not implement DHCP (0004), so the name a server offered is known only
 * to the client -- and a hostname is the machine's identity, which is the
 * class of thing 0049 already decided a remote server does not get to change
 * by connecting. The mechanism that does exist is the `lease` hook, which runs
 * with the client's environment.
 */
void ncfg_plan_hostname(ncfg_builder_t *builder)
{
	const ncfg_hostname_policy_t *policy = &builder->desired->globals.hostname_policy;
	const char                   *current = builder->observed->hostname;
	ncfg_op_t                     op;
	ncfg_op_t                     inverse;
	ncfg_reason_t                 reason;

	if (policy->kind == NCFG_HOSTNAME_POLICY_FROM_DHCP) {
		ncfg_plan_warn(builder->plan, NULL,
		    "`hostname = \"dhcp\"` is not applied: netcfgd delegates DHCP and never sees "
		    "the lease, so the name a server offered is the client's to act on -- run "
		    "`hostnamectl` or `hostname` from a `lease` hook if that is what you want");
		return;
	}
	if (policy->kind != NCFG_HOSTNAME_POLICY_STATIC || !policy->name) {
		return;
	}
	/* A hostname netcfgd cannot read is one it cannot tell whether it has
	 * already set, and writing it on every reconcile would be a plan that
	 * never converges. */
	if (!current) {
		ncfg_plan_warn(builder->plan, NULL,
		    "the hostname cannot be read, so it is not set -- a container without "
		    "/proc/sys");
		return;
	}
	if (strcmp(current, policy->name) == 0) {
		return;
	}

	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_HOSTNAME_SET;
	op.u.named.name = policy->name;
	memset(&inverse, 0, sizeof(inverse));
	inverse.kind = NCFG_OP_HOSTNAME_SET;
	/* The previous name is known, so the revert is the real thing rather than
	 * a guess -- which is what makes this the one direction that has one. */
	inverse.u.named.name = current;
	reason = ncfg_plan_reason_differs(NULL, "globals.hostname", policy->name, current);
	(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
}

/* The table as one text, a VLAN a line: what the plan's reason shows. */
static void table_text(ncfg_buf_t *out, char *const *vlans, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		ncfg_buf_addf(out, "%s%s", at ? "; " : "", vlans[at]);
	}
}

/* The same VLANs, each once, in any order. */
static int same_vlans(char *const *a, size_t a_count, char *const *b, size_t b_count)
{
	size_t i;
	size_t j;

	if (a_count != b_count) {
		return 0;
	}
	for (i = 0; i < a_count; i++) {
		for (j = 0; j < b_count && strcmp(a[i], b[j]) != 0; j++) {
		}
		if (j == b_count) {
			return 0;
		}
	}
	return 1;
}

/*
 * Each `swconfig` block's switch given its table (10.1094), where VLANs are
 * off, a VLAN the document names carries other ports, or the table netcfgd
 * last set is not this one -- which is every first time since the machine
 * started, so that a VLAN loaded at start and named by neither is cleared.
 * The inverse is what was observed: VLANs as they were, and the named VLANs'
 * ports; a VLAN only the start loaded is not put back by a revert, and the
 * next start loads it again.
 */
void ncfg_plan_swconfig(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	const ncfg_observed_t *observed = builder->observed;
	size_t                 at;

	for (at = 0; at < desired->swconfig_count; at++) {
		const ncfg_swconfig_t          *sw = &desired->swconfigs[at];
		const ncfg_observed_swconfig_t *seen = NULL;
		ncfg_buf_t                      want;
		ncfg_buf_t                      have;
		ncfg_op_t                       op;
		ncfg_op_t                       inverse;
		ncfg_reason_t                   reason;
		size_t                          other;

		for (other = 0; other < observed->swconfig_count && !seen; other++) {
			if (observed->swconfigs[other].name &&
			    strcmp(observed->swconfigs[other].name, sw->name) == 0) {
				seen = &observed->swconfigs[other];
			}
		}
		if (!seen || !seen->present) {
			ncfg_plan_warnf(builder->plan, NULL, "swconfig `%s`: the kernel has no switch by "
			    "this name, or it could not be read, so its VLANs are not set -- `swconfig list` "
			    "names the switches there are", sw->name);
			continue;
		}
		ncfg_buf_init(&want, 0);
		ncfg_buf_init(&have, 0);
		table_text(&want, sw->vlans, sw->vlan_count);
		if (seen->vlans_on && same_vlans(sw->vlans, sw->vlan_count, seen->vlans, seen->vlan_count) &&
		    seen->applied) {
			ncfg_buf_t applied;
			char      *line;
			char      *rest;
			char     **lines = NULL;
			size_t     count = 0;
			int        same;

			/* The record's lines, against the document's. */
			ncfg_buf_init(&applied, 0);
			ncfg_buf_add_text(&applied, seen->applied);
			for (line = strtok_r(applied.data, "\n", &rest); line; line = strtok_r(NULL, "\n", &rest)) {
				char **grown = realloc(lines, (count + 1u) * sizeof(*lines));

				if (!grown) {
					break;
				}
				lines = grown;
				lines[count++] = line;
			}
			same = same_vlans(sw->vlans, sw->vlan_count, lines, count);
			free(lines);
			ncfg_buf_free(&applied);
			if (same) {
				ncfg_buf_free(&want);
				ncfg_buf_free(&have);
				continue;
			}
		}
		ncfg_buf_addf(&have, "VLANs %s", seen->vlans_on ? "on" : "off");
		if (seen->vlan_count) {
			ncfg_buf_add_text(&have, ": ");
			table_text(&have, seen->vlans, seen->vlan_count);
		}
		if (!seen->applied) {
			ncfg_buf_add_text(&have, ", set by nothing of netcfgd's since the start");
		}
		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_SWCONFIG_SET;
		op.u.swconfig.name = sw->name;
		op.u.swconfig.vlans_on = 1;
		op.u.swconfig.vlans = (const char *const *)sw->vlans;
		op.u.swconfig.count = sw->vlan_count;
		memset(&inverse, 0, sizeof(inverse));
		inverse.kind = NCFG_OP_SWCONFIG_SET;
		inverse.u.swconfig.name = sw->name;
		inverse.u.swconfig.vlans_on = seen->vlans_on;
		inverse.u.swconfig.vlans = (const char *const *)seen->vlans;
		inverse.u.swconfig.count = seen->vlan_count;
		reason = ncfg_plan_reason_differs(NULL, "swconfig", ncfg_buf_text(&want), ncfg_buf_text(&have));
		(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
		ncfg_buf_free(&want);
		ncfg_buf_free(&have);
	}
}
