/*
 * tc.c -- the root qdisc, and the ingress redirect that turns arriving
 * traffic into something that can be shaped.
 *
 * WHY THIS IS IDEMPOTENT WITHOUT RECORDED STATE, AND WHERE IT IS NOT
 *   **Every interface always has a qdisc.** An interface netcfgd has never
 *   touched reports whatever `net.core.default_qdisc` gave it, so this is
 *   never "install where absent" -- it is always a comparison against
 *   something, which is what makes it converge on the first apply.
 *
 *   Recorded state is needed for exactly one question: whether netcfgd may
 *   *reset* one. A qdisc carries no owner, so an interface that was already
 *   running `cake` before netcfgd existed is not netcfgd's to put back to the
 *   default -- `qdisc_applied` is the record that says which ones are, and the
 *   same rule and the same record shape hold for the redirect.
 *
 * THE RATE IS PART OF THE COMPARISON, NOT AN AFTERTHOUGHT
 *   A `cake` already installed at the wrong bandwidth is the exact case where
 *   "the kind matches, nothing to do" shapes a line at somebody else's number.
 *
 * WHY THE REDIRECT RUNS AFTER THE QDISC
 *   So the `ifb` exists and is shaped before anything is pointed at it.
 *   Traffic redirected onto a device with no shaper is traffic that is not
 *   being shaped, which is worse than not redirecting it at all -- and the
 *   dependency is on the **target's** creation rather than on the interface's,
 *   because the `ifb` is the thing that has to be there.
 */
#include "plan_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/qdisc.h"

#include <stdio.h>
#include <string.h>

/* `cake at 20000000 bit/s`, or the bare kind where nothing is shaped, and
 * `, per host behind NAT` where cake looks hosts up. */
static const char *describe(ncfg_plan_t *plan, const char *kind, ncfg_optint_t rate, int nat)
{
	if (!kind) {
		return "<absent>";
	}
	if (!rate.has) {
		return nat ? ncfg_plan_internf(plan, "%s, per host behind NAT", kind) : kind;
	}
	return ncfg_plan_internf(plan, "%s at %lld bit/s%s", kind, (long long)rate.value,
	    nat ? ", per host behind NAT" : "");
}

/*
 * The document's htb tree as the observer would read it back (10.1008): the
 * root class at the link's rate, each class at 0x10 on by its sorted place
 * under its parent's minor, its ceiling as it takes effect, and the queue
 * under each leaf. Interned, or NULL where it cannot be written.
 */
static const char *wanted_tree(ncfg_plan_t *plan, const ncfg_qdisc_policy_t *policy)
{
	ncfg_qdisc_class_record_t classes[NCFG_QDISC_CLASS_MAX];
	ncfg_buf_t                text;
	const char               *interned = NULL;
	size_t                    at;

	if (!policy->bandwidth_bits.has || policy->class_count + 1u > NCFG_QDISC_CLASS_MAX) {
		return NULL;
	}
	memset(classes, 0, sizeof(classes));
	classes[0].minor = 1u;
	classes[0].rate_bits = (uint64_t)policy->bandwidth_bits.value;
	classes[0].ceil_bits = (uint64_t)policy->bandwidth_bits.value;
	for (at = 0; at < policy->class_count; at++) {
		const ncfg_qdisc_class_t *class = &policy->classes[at];
		ncfg_qdisc_class_record_t *one = &classes[at + 1u];
		const ncfg_qdisc_class_t *walk = class;
		size_t                    depth;
		size_t                    other;
		int                       inner = 0;

		one->minor = ncfg_qdisc_class_minor(policy, class->name);
		one->parent = class->parent ? ncfg_qdisc_class_minor(policy, class->parent) : 1u;
		one->rate_bits = (uint64_t)class->rate_bits;
		one->ceil_bits = (uint64_t)policy->bandwidth_bits.value;
		for (depth = 0; walk && depth <= policy->class_count; depth++) {
			if (walk->ceil_bits.has) {
				one->ceil_bits = (uint64_t)walk->ceil_bits.value;
				break;
			}
			walk = walk->parent ? &policy->classes[ncfg_qdisc_class_minor(policy,
			    walk->parent) - 0x10u] : NULL;
		}
		one->priority = class->priority.has ? (uint32_t)class->priority.value : 0u;
		for (other = 0; other < policy->class_count; other++) {
			inner = inner || (policy->classes[other].parent &&
			    strcmp(policy->classes[other].parent, class->name) == 0);
		}
		if (!inner) {
			const char *queue = ncfg_plan_qdisc_kind_word(class->queue);

			snprintf(one->leaf, sizeof(one->leaf), "%s", queue ? queue : "fq_codel");
		}
		if (one->minor == 0 || one->parent == 0) {
			return NULL;
		}
	}
	ncfg_buf_init(&text, 0);
	if (ncfg_qdisc_tree_text(classes, policy->class_count + 1u,
	        ncfg_qdisc_class_minor(policy, policy->default_class), &text, NULL, 0)) {
		interned = ncfg_plan_intern(plan, ncfg_buf_text(&text));
	}
	ncfg_buf_free(&text);
	return interned;
}

/* One `qdisc.set`, filled in. */
static void qdisc_op(ncfg_op_t *op, const char *iface, const char *kind, ncfg_optint_t rate,
    int ingress, int nat)
{
	memset(op, 0, sizeof(*op));
	op->kind = NCFG_OP_QDISC_SET;
	op->u.qdisc.iface = iface;
	op->u.qdisc.kind = kind;
	op->u.qdisc.bandwidth_bits = rate;
	op->u.qdisc.ingress = ingress;
	op->u.qdisc.nat = nat;
}

/* Whether the interface `name` is one netcfgd masquerades out of. */
static int masquerades(const ncfg_document_t *desired, const char *name)
{
	size_t at;

	for (at = 0; name && at < desired->interface_count; at++) {
		const ncfg_interface_t *interface = &desired->interfaces[at];

		if (strcmp(interface->name, name) == 0) {
			return interface->nat.has && interface->nat.value;
		}
	}
	return 0;
}

/*
 * **Whether this device's `cake` has to find hosts behind NAT.** cake is fair
 * between hosts by default, and on a link netcfgd masquerades out of every LAN
 * host is the one translated address by the time cake sees it -- so its
 * fairness between clients, which is what it is for on a router, is between
 * one client and nobody. `TCA_CAKE_NAT` makes it look each flow's host up in
 * conntrack. Derived, not asked for: it follows from `nat = true` the way the
 * masquerade does (0022), and on any other link it changes nothing worth a
 * key. The same for the `ifb` shaping such a link's ingress, which is how a
 * download is shared between clients.
 */
static int behind_nat(const ncfg_document_t *desired, const ncfg_device_t *device)
{
	size_t at;

	if (!device->qdisc || device->qdisc->kind != NCFG_QDISC_CAKE) {
		return 0;
	}
	if (masquerades(desired, device->name)) {
		return 1;
	}
	if (device->kind.kind != (int)NCFG_KIND_IFB) {
		return 0;
	}
	for (at = 0; at < desired->device_count; at++) {
		const ncfg_device_t *shaped = &desired->devices[at];

		if (shaped->ingress_redirect && strcmp(shaped->ingress_redirect, device->name) == 0 &&
		    masquerades(desired, shaped->name)) {
			return 1;
		}
	}
	return 0;
}

/*
 * The root qdisc on every device whose block names one.
 *
 * **Devices, not interfaces**: a qdisc shapes the egress of hardware, and the
 * `ifb` an ingress shaper needs carries no address and never will.
 */
void ncfg_plan_qdisc(ncfg_builder_t *builder)
{
	size_t at;

	for (at = 0; at < builder->desired->device_count; at++) {
		const ncfg_device_t        *device = &builder->desired->devices[at];
		const ncfg_observed_link_t *link =
		    ncfg_observed_link(builder->observed, device->name);
		const char                 *current = link ? link->qdisc : NULL;
		ncfg_optint_t               current_rate = { 0, 0 };
		int                         current_ingress = link && link->qdisc_ingress;
		int                         current_nat = link && link->qdisc_nat;
		int                         nat;
		int                         ours = ncfg_plan_names(
		    (const char *const *)builder->observed->qdisc_applied,
		    builder->observed->qdisc_applied_count, device->name);
		const char                 *wanted;
		ncfg_plan_ids_t             gate = { NULL, 0, 0 };
		ncfg_op_t                   op;
		ncfg_op_t                   inverse;
		ncfg_reason_t               reason;

		if (link) {
			current_rate = link->qdisc_bandwidth_bits;
		}
		if (!device->qdisc) {
			/*
			 * Stopped asking. Put the kernel default back, but only where
			 * netcfgd is what moved it.
			 *
			 * `current` has to be there because nothing else enforced the
			 * sentence above: an observation carrying no qdisc produced a
			 * reset that could change nothing, and an action that cannot
			 * change anything is not an action.
			 */
			if (!ours || !current) {
				continue;
			}
			memset(&op, 0, sizeof(op));
			op.kind = NCFG_OP_QDISC_RESET;
			op.u.iface.iface = device->name;
			qdisc_op(&inverse, device->name, current, current_rate, current_ingress,
			    current_nat);
			inverse.u.qdisc.tree = link ? link->qdisc_tree : NULL;
			reason = ncfg_plan_reason_unwanted(device->name, "qdisc", current);
			ncfg_builder_gate(builder, device->name, &gate);
			(void)ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count,
			    &inverse);
			ncfg_plan_ids_free(&gate);
			continue;
		}
		wanted = ncfg_plan_qdisc_kind_word(device->qdisc->kind);
		if (!wanted) {
			continue;
		}
		nat = behind_nat(builder->desired, device);
		/* **An htb tree is compared whole** (10.1008): its text against the
		 * one the observer read, which is NULL for any root but netcfgd's
		 * htb. The tree carries the link's rate, so no rate is compared
		 * beside it, and an htb is told to find no hosts behind NAT. */
		if (device->qdisc->kind == NCFG_QDISC_HTB) {
			const char   *tree = wanted_tree(builder->plan, device->qdisc);
			const char   *current_tree = link ? link->qdisc_tree : NULL;
			ncfg_optint_t none = { 0, 0 };

			if (!tree) {
				continue;
			}
			if (current && strcmp(current, wanted) == 0 && current_tree &&
			    strcmp(current_tree, tree) == 0) {
				continue;
			}
			qdisc_op(&op, device->name, wanted, none, 0, 0);
			op.u.qdisc.tree = tree;
			reason = ncfg_plan_reason_differs(device->name, "qdisc",
			    ncfg_plan_internf(builder->plan, "htb: %s", tree),
			    current_tree ? ncfg_plan_internf(builder->plan, "htb: %s", current_tree)
			                 : describe(builder->plan, current, current_rate, current_nat));
			ncfg_builder_gate(builder, device->name, &gate);
			if (current) {
				qdisc_op(&inverse, device->name, current, current_rate, current_ingress,
				    current_nat);
				inverse.u.qdisc.tree = current_tree;
				(void)ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count,
				    &inverse);
			} else {
				(void)ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count, NULL);
			}
			ncfg_plan_ids_free(&gate);
			continue;
		}
		if (current && strcmp(current, wanted) == 0 &&
		    current_rate.has == device->qdisc->bandwidth_bits.has &&
		    (!current_rate.has ||
		    current_rate.value == device->qdisc->bandwidth_bits.value) &&
		    current_ingress == device->qdisc->ingress && current_nat == nat) {
			continue;
		}
		qdisc_op(&op, device->name, wanted, device->qdisc->bandwidth_bits,
		    device->qdisc->ingress, nat);
		reason = ncfg_plan_reason_differs(device->name, "qdisc",
		    describe(builder->plan, wanted, device->qdisc->bandwidth_bits, nat),
		    describe(builder->plan, current, current_rate, current_nat));
		ncfg_builder_gate(builder, device->name, &gate);
		if (current) {
			qdisc_op(&inverse, device->name, current, current_rate, current_ingress,
			    current_nat);
			inverse.u.qdisc.tree = link ? link->qdisc_tree : NULL;
			(void)ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count,
			    &inverse);
		} else {
			(void)ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count, NULL);
		}
		ncfg_plan_ids_free(&gate);
	}
}

/* The ingress redirect on every device that asks for one. */
void ncfg_plan_ingress(ncfg_builder_t *builder)
{
	size_t at;

	for (at = 0; at < builder->desired->device_count; at++) {
		const ncfg_device_t        *device = &builder->desired->devices[at];
		const ncfg_observed_link_t *link =
		    ncfg_observed_link(builder->observed, device->name);
		const char                 *current = link ? link->ingress_redirect : NULL;
		int                         ours = ncfg_plan_names(
		    (const char *const *)builder->observed->ingress_applied,
		    builder->observed->ingress_applied_count, device->name);
		ncfg_plan_ids_t             gate = { NULL, 0, 0 };
		ncfg_op_t                   op;
		ncfg_op_t                   inverse;
		ncfg_reason_t               reason;

		if (device->ingress_redirect) {
			if (current && strcmp(current, device->ingress_redirect) == 0) {
				continue;
			}
			memset(&op, 0, sizeof(op));
			op.kind = NCFG_OP_INGRESS_REDIRECT;
			op.u.redirect.iface = device->name;
			op.u.redirect.target = device->ingress_redirect;
			memset(&inverse, 0, sizeof(inverse));
			inverse.kind = NCFG_OP_INGRESS_REDIRECT_CLEAR;
			inverse.u.iface.iface = device->name;
			reason = ncfg_plan_reason_differs(device->name, "ingress_redirect",
			    device->ingress_redirect, current ? current : "<absent>");
			/* The **target's** gate: the `ifb` has to exist before anything
			 * is pointed at it. */
			ncfg_builder_gate(builder, device->ingress_redirect, &gate);
			(void)ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count,
			    &inverse);
			ncfg_plan_ids_free(&gate);
			continue;
		}
		/* Same ownership rule as the qdisc: a redirect somebody else put
		 * there is not netcfgd's to take away. */
		if (!current || !ours) {
			continue;
		}
		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_INGRESS_REDIRECT_CLEAR;
		op.u.iface.iface = device->name;
		memset(&inverse, 0, sizeof(inverse));
		inverse.kind = NCFG_OP_INGRESS_REDIRECT;
		inverse.u.redirect.iface = device->name;
		inverse.u.redirect.target = current;
		reason = ncfg_plan_reason_unwanted(device->name, "ingress_redirect", current);
		(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
	}
}
