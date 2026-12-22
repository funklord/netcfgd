/*
 * build.c -- the builder, the one place a guard can stop an action, and the
 * order the passes run in.
 *
 * WHAT IS PORTED AND WHAT IS NOT
 *   **Not a count, and that is deliberate.** This said "the Rust planner is
 *   seven thousand lines and thirty passes; this is four of them", and it went
 *   on saying it while most of the rest landed -- so a reader was told a pass
 *   was missing that had been there for waves, which is the same way the block
 *   list in `daemon_main.c` rotted (doc/journal.md 10.223).
 *
 *   `warn_unported` below and each pass's own held-block warning are the list,
 *   and they cannot go stale for the reason the next paragraph gives: a pass
 *   landing takes its warning out in the same commit. `ncfg plan` prints them,
 *   which makes the answer something an operator reads off their own machine
 *   rather than something written down here about somebody else's.
 *
 *   **What is not read is a hazard rather than a gap, and `warn_unported` is
 *   what makes it one the operator can see.** The contract this module is written
 *   against says it in as many words: *a plan that omits something without
 *   saying so reports "nothing to do" about a config that asked for two
 *   things*. Decision 0061 is the same rule for a feature the Rust itself has
 *   not built yet; this is that rule turned on the port. Every block the
 *   document carries that no pass here reads gets a sentence naming the block
 *   and the interface it is on, so a plan from this build is never quieter
 *   than the configuration it was given.
 *
 *   When a pass lands, its arm comes out of `warn_unported` in the same
 *   commit. A warning that outlives the gap it describes is the other way this
 *   goes wrong.
 */
#include "plan_internal.h"

#include "ncfg/base.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------ *
 * The small lists
 * ------------------------------------------------------------------------ */

void ncfg_plan_ids_push(ncfg_plan_t *plan, ncfg_plan_ids_t *ids, uint32_t id)
{
	uint32_t *grown;
	size_t    wanted;

	if (ids->count == ids->capacity) {
		wanted = ids->capacity ? ids->capacity * 2u : 8u;
		grown = realloc(ids->ids, wanted * sizeof(*grown));
		if (!grown) {
			plan->failed = 1;
			return;
		}
		ids->ids = grown;
		ids->capacity = wanted;
	}
	ids->ids[ids->count++] = id;
}

void ncfg_plan_ids_extend(ncfg_plan_t *plan, ncfg_plan_ids_t *ids, const ncfg_plan_ids_t *from)
{
	size_t i;

	for (i = 0; i < from->count; i++) {
		ncfg_plan_ids_push(plan, ids, from->ids[i]);
	}
}

void ncfg_plan_ids_free(ncfg_plan_ids_t *ids)
{
	free(ids->ids);
	ids->ids = NULL;
	ids->count = 0;
	ids->capacity = 0;
}

int ncfg_plan_names(const char *const *list, size_t count, const char *name)
{
	size_t i;

	if (!name) {
		return 0;
	}
	for (i = 0; i < count; i++) {
		if (list[i] && strcmp(list[i], name) == 0) {
			return 1;
		}
	}
	return 0;
}

/* `document.h`'s, because the DNS scope rule and the daemon ask the same
 * question and a scan spelled once per asker is three NULL handlings. Kept as a
 * name here so the planner's callers read as the planner's. */
const ncfg_device_t *ncfg_plan_device(const ncfg_document_t *desired, const char *name)
{
	return ncfg_document_device(desired, name);
}

const ncfg_interface_t *ncfg_plan_interface(const ncfg_document_t *desired, const char *name)
{
	size_t i;

	for (i = 0; i < desired->interface_count; i++) {
		if (desired->interfaces[i].name && name &&
		    strcmp(desired->interfaces[i].name, name) == 0) {
			return &desired->interfaces[i];
		}
	}
	return NULL;
}

void ncfg_builder_mark(ncfg_builder_t *builder, ncfg_plan_mark_t **list, size_t *count,
    const char *name, uint32_t id)
{
	ncfg_plan_mark_t *grown = realloc(*list, (*count + 1u) * sizeof(**list));

	if (!grown) {
		builder->plan->failed = 1;
		return;
	}
	*list = grown;
	grown[*count].name = name;
	grown[*count].id = id;
	(*count)++;
}

void ncfg_builder_note_string(ncfg_builder_t *builder, const char ***list, size_t *count,
    const char *value)
{
	const char **grown = realloc(*list, (*count + 1u) * sizeof(**list));

	if (!grown) {
		builder->plan->failed = 1;
		return;
	}
	*list = grown;
	grown[*count] = value;
	(*count)++;
}

void ncfg_builder_gate(ncfg_builder_t *builder, const char *name, ncfg_plan_ids_t *out)
{
	size_t i;

	for (i = 0; i < builder->gate_count; i++) {
		if (builder->gates[i].name && name &&
		    strcmp(builder->gates[i].name, name) == 0) {
			ncfg_plan_ids_push(builder->plan, out, builder->gates[i].id);
		}
	}
}

uint32_t ncfg_builder_link_up(const ncfg_builder_t *builder, const char *name)
{
	size_t i;

	for (i = 0; i < builder->link_up_count; i++) {
		if (builder->link_up[i].name && name &&
		    strcmp(builder->link_up[i].name, name) == 0) {
			return builder->link_up[i].id;
		}
	}
	return NCFG_PLAN_NO_ACTION;
}

ncfg_reason_t ncfg_plan_reason_absent(const char *interface, const char *field,
    const char *desired)
{
	ncfg_reason_t reason = { interface, field, desired, "<absent>" };

	return reason;
}

ncfg_reason_t ncfg_plan_reason_differs(const char *interface, const char *field,
    const char *desired, const char *observed)
{
	ncfg_reason_t reason = { interface, field, desired, observed };

	return reason;
}

ncfg_reason_t ncfg_plan_reason_unwanted(const char *interface, const char *field,
    const char *observed)
{
	ncfg_reason_t reason = { interface, field, "<absent>", observed };

	return reason;
}

/* ------------------------------------------------------------------------ *
 * The guard
 * ------------------------------------------------------------------------ */

/*
 * Whether a guard forbids this action, recording the refusal if it does.
 *
 * Every action passes through here, so there is one place that decides and no
 * planner path can route around it -- the same reasoning that puts
 * `ncfg_ownership_may_remove` in one function. Decision 0010.
 */
/*
 * Whether a lock forbids this action (0290), recording the refusal if it does.
 *
 * **A different question from the guard below it.** A guard asks "may I
 * disrupt this interface" and is waived for one apply by
 * `--allow-disruption`; a lock asks "may I set this value" and has no
 * per-apply waiver at all -- the only route is removing the entry, which is a
 * second deliberate change to the document, and that is what stops a document
 * written elsewhere from stomping a locked value in one sweep.
 *
 * So the refusal's `override_with` names an edit rather than an invocation.
 * Naming a flag there would be a lie in the one field an operator acts on.
 *
 * **There is deliberately no "this lock refused nothing" report.** It was
 * written and removed: a plan contains only changes, so on a converged machine
 * no lock matches anything and the line would fire on every plan -- which is
 * the noise that teaches people to skip the line that matters. The real
 * hazard is narrower and still open: these keys are strings, so `mut:eth0`
 * locks nothing and reads like protection. Catching that wants the subject's
 * class checked against the classes that exist, not a count of what a plan
 * happened to touch.
 *
 * Every action passes through here for the same reason the guard does: one
 * place decides and no pass can route around it.
 */
static int locked(ncfg_builder_t *builder, const ncfg_op_t *op, const ncfg_reason_t *reason)
{
	char           subject[NCFG_OP_SUBJECT_MAX];
	ncfg_refusal_t refusal;
	size_t         at;

	if (!builder->desired || builder->desired->globals.locked_count == 0u) {
		return 0;
	}
	/* An op with no subject cannot be locked, which is the commit family and
	 * is deliberate: a lock over the window that rescues a locked-out machine
	 * would be a lock on the rescue. */
	if (!ncfg_op_subject(op, subject, sizeof(subject))) {
		return 0;
	}
	for (at = 0; at < builder->desired->globals.locked_count; at++) {
		const char *entry = builder->desired->globals.locked[at];

		if (!entry || strcmp(entry, subject) != 0) {
			continue;
		}
		memset(&refusal, 0, sizeof(refusal));
		refusal.interface = ncfg_op_interface(op);
		refusal.op = ncfg_op_name(op);
		refusal.guard = ncfg_plan_internf(builder->plan, "`%s` is locked", subject);
		refusal.reason = *reason;
		refusal.override_with = ncfg_plan_internf(builder->plan,
		    "remove `%s` from `global { locked = [...] }`", subject);
		ncfg_plan_refuse(builder->plan, &refusal);
		return 1;
	}
	return 0;
}

static int refused(ncfg_builder_t *builder, const ncfg_op_t *op, const ncfg_reason_t *reason)
{
	const char      *interface;
	ncfg_refusal_t   refusal;
	size_t           i;

	if (!ncfg_op_is_disruptive(op)) {
		return 0;
	}
	interface = ncfg_op_interface(op);
	if (!interface) {
		return 0;
	}
	if (builder->options && ncfg_plan_names(builder->options->allow_disruption,
	    builder->options->allow_disruption_count, interface)) {
		return 0;
	}
	for (i = 0; i < builder->guard_count; i++) {
		if (strcmp(builder->guards[i].interface, interface) != 0) {
			continue;
		}
		memset(&refusal, 0, sizeof(refusal));
		refusal.interface = interface;
		refusal.op = ncfg_op_name(op);
		refusal.guard = builder->guards[i].reason;
		refusal.reason = *reason;
		refusal.override_with = ncfg_plan_internf(builder->plan,
		    "ncfg apply --allow-disruption %s", interface);
		ncfg_plan_refuse(builder->plan, &refusal);
		return 1;
	}
	return 0;
}

uint32_t ncfg_builder_push(ncfg_builder_t *builder, const ncfg_op_t *op,
    const ncfg_reason_t *reason, const uint32_t *depends_on, size_t depends_count,
    const ncfg_op_t *inverse)
{
	const char *interface = ncfg_op_interface(op);

	/*
	 * `managed = false` means netcfgd never touches the device -- including
	 * not tearing down what it configured before the flag was set, which is
	 * what "no further operation" was decided to mean (0035). Dropped here
	 * rather than guarded at each pass that could emit one, because a pass
	 * added later would not know to ask.
	 *
	 * Silently, because the warning that explains it is emitted once per
	 * device up front. One warning naming the device beats three naming each
	 * action it did not take.
	 *
	 * **The one exemption is `on_unmanage = "clear"`, and only while the
	 * teardown is running.** That policy says the desired state is that
	 * netcfgd owns nothing on the device, so what it left behind has to come
	 * off -- and the forward passes must still be stopped, or the plan would
	 * add an address and remove it again in the same breath, for ever.
	 */
	if (interface &&
	    ncfg_plan_names(builder->unmanaged, builder->unmanaged_count, interface) &&
	    !(builder->tearing_down && ncfg_plan_clearing(builder, interface))) {
		return NCFG_PLAN_NO_ACTION;
	}
	/*
	 * **And the same for a device this plan declined to create**, for the
	 * reason the paragraph above gives: a pass added later would not know to
	 * ask. Where the creation pass declines a device it notes the name, and
	 * every action against that name afterwards is one that must fail.
	 *
	 * Found by the frozen witness, when a bond was still a kind the executor
	 * could not create: `k-bond` was not observed and collected a
	 * `bridge.vlan.add`, two sysctls, a `qdisc.set`, an `ingress.redirect` and
	 * a `dns.apply` -- eighteen actions against a device nothing would bring
	 * into existence, planned again on every reconcile. A bond is creatable
	 * now, so that document no longer reproduces it. Two arms in `plan/link.c`
	 * fill `declined` and only one of them can fire: a veth whose peer name is
	 * taken, and the executor probe, which has no kind left to refuse. Absent
	 * hardware and a `pppoe` are held back by `link_is_plannable` instead,
	 * which is a different mechanism reaching the same answer. The passes that emitted them are driven from the document
	 * rather than through `ncfg_plan_interface_contents`, which does ask, so
	 * each of them would have had to ask separately and one of them always
	 * forgets.
	 *
	 * Silently, like the one above and for the same reason: the creation pass
	 * has already said why, once, naming the device.
	 */
	if (interface && ncfg_plan_names(builder->declined, builder->declined_count, interface)) {
		return NCFG_PLAN_NO_ACTION;
	}
	/* Before the guard, because the two ask different questions and a locked
	 * value is not netcfgd's to set whether or not the action would disrupt
	 * anything. A guard would miss `mtu:eth0` on an interface nobody guarded,
	 * and would catch `link.up` on a guarded one, which a lock should not. */
	if (locked(builder, op, reason)) {
		return NCFG_PLAN_NO_ACTION;
	}
	if (refused(builder, op, reason)) {
		/* Nothing is emitted, so nothing downstream can depend on it. The
		 * refusal carries what would have happened. */
		return NCFG_PLAN_NO_ACTION;
	}
	return ncfg_plan_add(builder->plan, op, reason, depends_on, depends_count, inverse);
}

/* ------------------------------------------------------------------------ *
 * The confirm window
 * ------------------------------------------------------------------------ */

ncfg_optint_t ncfg_plan_confirm_window(const ncfg_document_t *desired,
    const ncfg_plan_options_t *options)
{
	ncfg_optint_t none = { 0, 0 };

	/*
	 * Zero is the caller saying *no* window despite the document's default,
	 * and is the only way to say it: a window of no seconds would arm and
	 * expire, which is two spellings of "no" where one of them reverts the
	 * change.
	 *
	 * **And a document saying `confirm = 0` means the same thing.** The guard
	 * covered only the caller's option, so `global { confirm = 0 }` fell
	 * through and armed a window of zero seconds -- the exact state that
	 * cannot be expressed, reachable by writing it in the file rather than
	 * passing it on the command line (0094).
	 */
	if (options && options->confirm_window.has) {
		return options->confirm_window.value > 0 ? options->confirm_window : none;
	}
	if (desired->globals.confirm_default.has && desired->globals.confirm_default.value > 0) {
		return desired->globals.confirm_default;
	}
	return none;
}

/* ------------------------------------------------------------------------ *
 * Warnings
 * ------------------------------------------------------------------------ */

static void warn_unmanaged(ncfg_builder_t *builder)
{
	size_t i;

	for (i = 0; i < builder->desired->device_count; i++) {
		const ncfg_device_t *device = &builder->desired->devices[i];

		if (device->managed || !ncfg_plan_interface(builder->desired, device->name)) {
			continue;
		}
		if (ncfg_plan_clearing(builder, device->name)) {
			/*
			 * The other policy, and a different sentence rather than the same
			 * one with a clause bolted on: what is left behind is the whole
			 * difference between them, and an operator reading "netcfgd will
			 * not touch it" about a device it is about to empty has been told
			 * the opposite of what the plan does.
			 */
			ncfg_plan_warnf(builder->plan, device->name,
			    "`%s` is `managed = false` with `on_unmanage = \"clear\"`: netcfgd "
			    "removes everything it owns on it -- addresses and routes carrying "
			    "its tag, backends it started, and the credentials those hold -- and "
			    "then leaves it alone. Anything it did not put there is left exactly "
			    "as it is. The plan above is what is left to remove; an empty one "
			    "means it is done",
			    device->name);
			continue;
		}
		/*
		 * Named specifically rather than as "left as it is", because three of
		 * the things left behind hold credentials: a WireGuard private key
		 * stays loaded in the kernel, a supplicant netcfgd started keeps the
		 * passphrases it was given, and a running hostapd keeps its generated
		 * configuration under /run. Withdrawing those on the way out is not
		 * implemented and is a decision rather than an oversight -- the flag
		 * means "stop operating", and taking a key out is an operation.
		 */
		ncfg_plan_warnf(builder->plan, device->name,
		    "`%s` is `managed = false`, so netcfgd will not touch it -- the `interface "
		    "%s` block is read and then not acted on. Whatever is already configured "
		    "stays exactly as it is, and that includes credentials: a WireGuard key "
		    "stays loaded, a supplicant netcfgd started keeps its passphrases, and a "
		    "running hostapd keeps its generated configuration",
		    device->name, device->name);
	}
}

/*
 * One sentence per block that nothing acts on, in either language.
 *
 * **There was a `warn_block` beside this one and it has gone, which is worth a
 * paragraph rather than a silent deletion.** It said "this build of the planner
 * does not act on it", which is a promise: it tells an operator that a later
 * release will, and that waiting is the right response. Every arm that made
 * that promise has now been kept -- `reported`, `nat` and `ipv6_token` were the
 * last three, and each is a pass -- so the function was left with no callers,
 * which is a warning at the full set and, worse, an invitation for the next arm
 * to reach for a sentence whose promise nobody has checked.
 *
 * A feature nothing has built is not a gap an upgrade will close, and telling
 * somebody to wait for something that is not coming is worse than saying
 * nothing: they keep the block, re-read the release notes, and are still
 * holding a configuration that means nothing. So a block gets this sentence
 * when nothing in the tree acts on it. It said "nothing acts on it in the Rust
 * either" while there were two implementations, each checked against the
 * other; 0317 retired the Rust and the sentence with it. A block that is a
 * real gap gets a sentence naming what is missing, in the arm itself, where a
 * reader can check it against the pass that will fill it.
 *
 * **Published in `plan_internal.h` rather than kept here**, because the wifi
 * passes draw the same distinction about the four halves of a `network` block
 * nothing reads, and the one thing that must not happen to this sentence is
 * for there to be two of it.
 */
void ncfg_plan_warn_unbuilt(ncfg_builder_t *builder, const char *interface, const char *block)
{
	ncfg_plan_warnf(builder->plan, interface,
	    "%s. Nothing in netcfgd acts on it, so there is nothing to wait for. The block "
	    "is kept so a configuration written now still means this when the code arrives",
	    block);
}

/*
 * Everything the document asks for that no pass here reads.
 *
 * The list is the body of this function, and each arm says for itself what it
 * is about -- the shape `warn_unapplied` in the Rust arrived at after its own
 * list went stale twice while a comment above it claimed to enumerate them.
 */
/*
 * A `device` block with no `interface` block plans nothing at all.
 *
 * **netcfgd plans by interface.** A `device` block on its own is policy about
 * hardware nobody has asked it to configure, so it is read, kept, and acted on
 * by nothing -- and the plan says `nothing to do` with no hint that a block was
 * ignored.
 *
 * The incident the Rust records for this is an operator with a `device` block
 * carrying `wifi { autoconnect = true }`, a `network` block carrying the
 * passphrase, and no `interface` block: the documented example was wrong, and
 * the product agreed with it in silence. Decision 0186.
 *
 * **A warning and not a refusal.** The configuration is legal and somebody may
 * be building one up a block at a time; what an inert block is owed is a
 * sentence, and the sentence names the line that would make it live.
 */
static void warn_inert_devices(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	size_t                 i;

	for (i = 0; i < desired->device_count; i++) {
		const ncfg_device_t *device = &desired->devices[i];

		if (ncfg_plan_interface(desired, device->name)) {
			continue;
		}
		/*
		 * **Not where netcfgd raises it** (10.841): a bridge's or bond's port,
		 * or the parent of something it raises. The router's guest bridge on
		 * a VLAN was told "nothing is planned" for both the VLAN and its port
		 * while the same plan created and raised them, and a LAN bridge's
		 * ports got the sentence too -- telling a person reading `ncfg plan`
		 * that the network they wrote does nothing. Only those: skipping every
		 * virtual kind as well silenced 0186's radio, which the first version
		 * of this did and `plan_wifi_test` caught.
		 */
		if (ncfg_plan_device_is_raised(desired, device)) {
			continue;
		}
		/*
		 * **Made, and left down** (10.943). A bridge, a dummy, a VLAN with
		 * no `interface` block is still created -- `ncfg_plan_link_creation`
		 * walks every device -- so "nothing is planned" sat under the plan's
		 * own `link.create`, and its remedy, `config = "dhcp"`, would hand a
		 * bridge meant to carry no address a DHCP client. What is true is
		 * that it is never raised, and `null` is the source that raises a
		 * link with no address.
		 */
		if (device->managed && device->kind.kind != NCFG_KIND_PHYSICAL &&
		    device->kind.kind != NCFG_KIND_PPPOE && device->kind.kind != NCFG_KIND_OPENVPN) {
			ncfg_plan_warnf(builder->plan, device->name,
			    "%s has a `device` block and no `interface` block, so it is created "
			    "and left down: netcfgd raises a link only where an `interface` "
			    "block asks. `interface %s { config = \"null\" }` raises it with "
			    "no address, and `config = \"dhcp\"` or an address gives it one",
			    device->name, device->name);
			continue;
		}
		ncfg_plan_warnf(builder->plan, device->name,
		    "%s has a `device` block and no `interface` block, so nothing is planned "
		    "for it: netcfgd plans by interface, and a `device` block on its own is "
		    "policy about hardware nobody has asked it to configure. `interface %s "
		    "{ config = \"dhcp\" }` is what makes it netcfgd's",
		    device->name, device->name);
	}
}

static void warn_unported(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	size_t                 i;
	size_t                 j;

	for (i = 0; i < desired->interface_count; i++) {
		const ncfg_interface_t *interface = &desired->interfaces[i];

		for (j = 0; j < interface->addressing_count; j++) {
			/* Cast for `address.c`'s reason: the field is an `int`
			 * carrying the enum, and `-Wswitch` checks a controlling
			 * expression of enumerated type and nothing else. The
			 * `default` that used to sit at the bottom of this switch
			 * suppressed nothing, because there was nothing to
			 * suppress. */
			switch ((ncfg_address_source_kind_t)interface->addressing[j].kind) {
			case NCFG_ADDRESS_SOURCE_STATIC:
			/* SLAAC plans no addressing action -- the kernel builds the
			 * address itself -- and the two sysctls that decide whether it
			 * listens at all are `sysctl.c`'s, planned per interface rather
			 * than per source. DHCP starts a client and `delegated` resolves
			 * against the observation; both are acted on in
			 * `ncfg_plan_source`. */
			case NCFG_ADDRESS_SOURCE_SLAAC:
			case NCFG_ADDRESS_SOURCE_DHCP4:
			case NCFG_ADDRESS_SOURCE_DHCP6:
			case NCFG_ADDRESS_SOURCE_DELEGATED:
			/* `reported` is acted on in `ncfg_plan_reported`, which also
			 * synthesises the routes a report implies; the two warnings it
			 * emits are about a report that has not arrived or says the link
			 * is down, which are facts about the machine rather than about
			 * this build. */
			case NCFG_ADDRESS_SOURCE_REPORTED:
				break;
			/* Applied since `autoip.h` landed: a client netcfgd supervises,
			 * planned as `backend.start` from `address.c` like the two DHCP
			 * sources. The arm came out of this list in the same commit as the
			 * pass that landed, which is 0263's rule for it. */
			case NCFG_ADDRESS_SOURCE_LINK_LOCAL:
				break;
			}
		}
		if (interface->probe) {
			ncfg_plan_warnf(builder->plan, interface->name,
			    "a `probe` block is run by the daemon rather than by the planner, "
			    "so no action in the plan above is about it -- and its answer is "
			    "acted on here: an interface with a `preference` whose probe says "
			    "it is reaching nothing does not get its routes, and loses the "
			    "ones it has");
		}
	}
	for (i = 0; i < desired->device_count; i++) {
		const ncfg_device_t *device = &desired->devices[i];

		if (device->modem) {
			/*
			 * **Both halves are here now, so this says what it does rather
			 * than what is missing.** The daemon's SIM selection reads the
			 * block and advances the source; a plan can be asked to cycle the
			 * link, which is `ncfg_plan_options_t::cycle`, and the cycle is
			 * what makes the `pre_up` hook fire on the new selection. The
			 * warning stays because no action in the plan is *about* the
			 * block itself -- an operator reading a plan for a modem machine
			 * should not have to wonder where their `modem` block went.
			 */
			ncfg_plan_warnf(builder->plan, device->name,
			    "a `modem` block is read by the daemon's SIM selection rather "
			    "than by the planner, so no action in the plan above is about it "
			    "directly. What a switch produces is here: the daemon advances "
			    "the source and asks for a cycle, and this plan carries the "
			    "`link.down` and `link.up` that make the `pre_up` hook act on "
			    "the new selection");
		}
	}
	if (desired->bluetooth_count != 0u) {
		/*
		 * **Not `warn_unbuilt`, and that is the whole of decision 0272.**
		 * That helper ends "the block is kept so a configuration written now
		 * still means this when the code arrives", which promises a pass that
		 * is coming. For bluetooth none is: netcfgd observes adapters and
		 * does not pair or connect, decided 2026-10-15 rather than deferred,
		 * so the sentence an operator gets has to say that instead of
		 * implying a debt.
		 *
		 * The block stays in the language because the adapter facts it labels
		 * are real and observed -- `ncfg_observe_bluetooth` names each
		 * adapter and resolves its rfkill switch -- and because `document.h`
		 * had already declined to carry pairing state, that being the key
		 * store's fact rather than netcfgd's. This warning is the other half
		 * of that sentence, said where a configuration meets it.
		 */
		ncfg_plan_warnf(builder->plan, NULL,
		    "a `bluetooth` block labels an adapter netcfgd observes, and nothing "
		    "here pairs a device, connects one, or brings a `pan` link up -- by "
		    "decision rather than for want of a pass, because pairing is the "
		    "adapter's key store to own and consent is nobody's to automate. "
		    "`bluetoothctl` is what connects a device; netcfgd reports what it "
		    "sees and leaves the radio alone");
	}
	/* A switch's VLANs (10.1094), read and set by the next pass; until it
	 * arrives, what OpenWrt's own file says is what loads at start (10.1093),
	 * and the sentence says where to write them meanwhile. */
	for (size_t at = 0; at < desired->swconfig_count; at++) {
		const ncfg_swconfig_t *sw = &desired->swconfigs[at];
		ncfg_buf_t             block;

		ncfg_buf_init(&block, 0);
		ncfg_buf_addf(&block, "swconfig `%s` asks for VLANs", sw->name);
		for (size_t vlan = 0; vlan < sw->vlan_count; vlan++) {
			ncfg_buf_addf(&block, "%s \"%s\"", vlan ? "," : "", sw->vlans[vlan]);
		}
		ncfg_buf_add_text(&block, "; until netcfgd sets a switch itself, its VLANs are the "
		    "`switch_vlan` sections of /etc/config/network, which netcfgd's start loads");
		ncfg_plan_warn_unbuilt(builder, NULL, ncfg_buf_text(&block));
		ncfg_buf_free(&block);
	}
}

/* ------------------------------------------------------------------------ *
 * The order the passes run in
 * ------------------------------------------------------------------------ */

static void prepare(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	size_t                 i;

	/*
	 * **A locked entry whose class does not exist locks nothing, and is said
	 * so once.** The keys are strings (0290), so `mut:eth0` reads like
	 * protection and matches no action ever.
	 *
	 * The class is the only half worth checking here. An interface that does
	 * not exist yet is a reasonable thing to lock in advance -- an operator
	 * protecting an MTU before the link is created -- so the scope is left
	 * alone; and a class this build does not know is either a typo or a
	 * document written for a newer netcfgd, which is a thing to say rather
	 * than to refuse.
	 *
	 * A warning rather than the removed "this lock refused nothing" note, and
	 * the difference is when it fires: that one fired on every converged
	 * plan, because a plan holds only changes. This one fires only on an
	 * entry that can never match.
	 */
	for (i = 0; i < desired->globals.locked_count; i++) {
		const char *entry = desired->globals.locked[i];
		const char *colon = entry ? strchr(entry, ':') : NULL;

		if (!entry) {
			continue;
		}
		if (!colon || colon == entry) {
			ncfg_plan_warnf(builder->plan, NULL,
			    "`locked` entry `%s` is not a subject key: they read "
			    "`class:scope`, as `ncfg plan --json` writes them on each "
			    "action -- so this locks nothing",
			    entry);
			continue;
		}
		if (!ncfg_op_subject_class_known(entry, (size_t)(colon - entry))) {
			ncfg_plan_warnf(builder->plan, NULL,
			    "`locked` entry `%s` names no kind of object this build knows, so "
			    "it locks nothing -- either the class is misspelled or this "
			    "document was written for a newer netcfgd",
			    entry);
		}
	}

	/*
	 * Collected before anything is planned, because a guard on one interface
	 * has to be known when an action against it is considered, whatever order
	 * the interfaces sort in.
	 */
	for (i = 0; i < desired->interface_count; i++) {
		const ncfg_interface_t *interface = &desired->interfaces[i];
		ncfg_plan_guard_t      *grown;

		if (!interface->guard || !interface->guard->reason) {
			continue;
		}
		grown = realloc(builder->guards,
		    (builder->guard_count + 1u) * sizeof(*builder->guards));
		if (!grown) {
			builder->plan->failed = 1;
			return;
		}
		builder->guards = grown;
		grown[builder->guard_count].interface = interface->name;
		grown[builder->guard_count].reason = interface->guard->reason;
		builder->guard_count++;
	}
	/*
	 * **And a link in use now** (10.1041): NFS over it, read by the
	 * observation each time it is asked. Guarded as a document's guard is,
	 * after them so a reason the operator wrote is the one quoted, and waived
	 * the same way, by `--allow-disruption` for one apply.
	 */
	for (i = 0; builder->observed && i < builder->observed->link_count; i++) {
		const ncfg_observed_link_t *link = &builder->observed->links[i];
		ncfg_plan_guard_t          *grown;
		const char                 *reason;
		const char                 *first = NULL;
		size_t                      counted = 0;
		size_t                      one;

		/* **Only the kinds the document lets count** (`global { in_use }`,
		 * 10.1042): each line opens with its kind's word. */
		for (one = 0; link->name && one < link->in_use_count; one++) {
			char   kind[16];
			size_t length = strcspn(link->in_use[one], " ");

			if (length >= sizeof(kind)) {
				continue;
			}
			memcpy(kind, link->in_use[one], length);
			kind[length] = '\0';
			if (ncfg_in_use_counts(desired, kind) && !(builder->options && builder->options->cut_sessions &&
			        (strcmp(kind, "ssh") == 0 || strcmp(kind, "estate") == 0))) {
				counted++;
				if (!first) {
					first = link->in_use[one];
				}
			}
		}
		if (!first) {
			continue;
		}
		grown = realloc(builder->guards,
		    (builder->guard_count + 1u) * sizeof(*builder->guards));
		if (!grown) {
			builder->plan->failed = 1;
			return;
		}
		builder->guards = grown;
		reason = ncfg_plan_internf(builder->plan, "in use: %s%s", first,
		    counted > 1u ? ", and more (`ncfg status`)" : "");
		grown[builder->guard_count].interface = ncfg_plan_internf(builder->plan, "%s", link->name);
		grown[builder->guard_count].reason = reason;
		if (!reason || !grown[builder->guard_count].interface) {
			builder->plan->failed = 1;
			return;
		}
		builder->guard_count++;
	}
	for (i = 0; i < desired->device_count; i++) {
		const ncfg_device_t *device = &desired->devices[i];

		if (!device->managed) {
			ncfg_builder_note_string(builder, &builder->unmanaged,
			    &builder->unmanaged_count, device->name);
		}
		/* Creating one end of a veth creates both, so a peer that has no
		 * `interface` block of its own -- or has one and is not present yet --
		 * is not absent hardware to be skipped. */
		if (device->kind.kind == NCFG_KIND_VETH && device->kind.veth.peer) {
			ncfg_builder_note_string(builder, &builder->appearing,
			    &builder->appearing_count, device->kind.veth.peer);
		}
	}
}

static void plan_commit_arm(ncfg_builder_t *builder)
{
	ncfg_optint_t window = ncfg_plan_confirm_window(builder->desired, builder->options);
	ncfg_op_t     op;
	ncfg_op_t     inverse;
	ncfg_reason_t reason;

	if (!window.has) {
		return;
	}
	/*
	 * Rule 8: the confirm window is armed first, and the revert is computed
	 * now rather than after a failure, when the network may already be
	 * unreachable.
	 */
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_COMMIT_ARM;
	op.u.commit_arm.window_seconds = window.value;
	memset(&reason, 0, sizeof(reason));
	reason.field = "globals.confirm_default";
	reason.desired = ncfg_plan_internf(builder->plan, "%llds", (long long)window.value);
	reason.observed = "<absent>";
	if (builder->options && builder->options->revert_to) {
		memset(&inverse, 0, sizeof(inverse));
		inverse.kind = NCFG_OP_COMMIT_REVERT;
		inverse.u.commit_revert.to_document_hash = builder->options->revert_to;
		(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
		return;
	}
	(void)ncfg_builder_push(builder, &op, &reason, NULL, 0, NULL);
}

ncfg_plan_t *ncfg_plan_build(const ncfg_document_t *desired, const ncfg_observed_t *observed,
    const ncfg_plan_options_t *options, char *err, size_t err_size)
{
	ncfg_builder_t  builder;
	ncfg_plan_t    *plan = ncfg_plan_new(err, err_size);
	ncfg_observed_t filtered;
	const char     *gone[NCFG_PLAN_RECREATE_MAX];
	size_t          gone_count = 0;
	int             filtered_in_use = 0;
	size_t          i;

	if (!plan) {
		return NULL;
	}
	/*
	 * **A library never segfaults on its arguments**, which is `base.h`'s rule
	 * and is why every other entry point here checks. This one did not, and
	 * the first pass over `observed->backend_count` is where a NULL
	 * observation landed -- a crash on the daemon's startup converge, which
	 * had never been observed because the C suite always hands this function
	 * something (doc/journal.md 10.296).
	 *
	 * Refused rather than treated as an empty observation. The Rust cannot
	 * reach this state at all -- its daemon holds an `Observed` by value and
	 * defaults it to an empty one -- but an empty observation and a machine
	 * nobody has read are different facts, and planning against the first when
	 * the truth is the second is a plan to create everything.
	 */
	if (!desired || !observed) {
		ncfg_error_set(err, err_size,
		    "a plan needs a configuration and an observation; %s missing",
		    !desired && !observed ? "both are" : !desired ? "the configuration is" :
		    "the observation is");
		ncfg_plan_free(plan);
		return NULL;
	}
	memset(&builder, 0, sizeof(builder));
	builder.plan = plan;
	builder.desired = desired;
	builder.observed = observed;
	builder.options = options;

	prepare(&builder);
	/*
	 * Before the warnings, because the sentence an operator reads about an
	 * unmanaged device depends on which of the two policies it carries, and
	 * before every pass, because `ncfg_builder_push` asks.
	 */
	ncfg_plan_clearing_collect(&builder);
	/*
	 * And before anything that plans a route: a set's choice cannot change
	 * inside one plan, and asking `ncfg_linkset_choose` per route would make
	 * planning cost scale with the number of routes an operator wrote.
	 */
	ncfg_plan_standby_collect(&builder);
	/*
	 * The two event hooks that fire on an observation rather than on a
	 * transition this plan makes. `carrier` is planned per interface inside
	 * the link pass, because where it goes depends on which way the cable
	 * went; `lease` has one place and it is here.
	 */
	ncfg_plan_lease_hooks(&builder);
	warn_unmanaged(&builder);
	warn_inert_devices(&builder);
	warn_unported(&builder);
	/* Beside the other two reports about the machine rather than about the
	 * document, and in the Rust's position among them. What it may *do* --
	 * restart one -- is the consented arm inside it. */
	ncfg_plan_wedged_backends(&builder);
	plan_commit_arm(&builder);

	/*
	 * Three passes over the lists rather than one. Rule 1 wants every link
	 * created before anything references it, and rule 2 wants every
	 * enslavement done before the master is addressed or brought up -- and a
	 * master may sort before its own members. Passing over the list three
	 * times is simpler and more obviously correct than back-patching edges.
	 *
	 * **Devices, not interfaces**, for the creation: what netcfgd creates is
	 * stated on the device, and driving creation from that list is what lets a
	 * device exist with nothing running over it -- an `ifb` carries no address
	 * and never will.
	 */
	/*
	 * 0059, and it runs before the creation pass because that is what makes
	 * the rest of this function need no changes: a link the kernel will not
	 * change is deleted here, and every pass below is then given an
	 * observation it is not in -- so it is planned for exactly as one that
	 * never existed. `ncfg_plan_recreation` has the argument.
	 */
	/*
	 * Before the recreation pass, because it asks about a tunnel that is
	 * *running* -- and a remake takes its backend out of the observation the
	 * passes below read. The question is about a backend, so it is asked
	 * where the other two backend questions are: beside
	 * `ncfg_plan_wedged_backends`, which runs above.
	 */
	for (i = 0; i < desired->device_count; i++) {
		ncfg_plan_stale_tunnel(&builder, &desired->devices[i]);
	}
	gone_count = ncfg_plan_recreation(&builder, gone, NCFG_PLAN_RECREATE_MAX);
	if (ncfg_plan_observed_without(observed, gone, gone_count, &filtered)) {
		builder.observed = &filtered;
		filtered_in_use = 1;
	}
	/*
	 * **The one nftables table before any link, address, route or forwarding
	 * switch**, so a machine is never reachable without the firewall its
	 * configuration states (project.md 10.1055). It ran near the end until
	 * 2026-12-17, so every boot had the addresses up first, and an atomic apply that
	 * stopped at a failed action left them up with no firewall at all.
	 *
	 * Nothing it writes needs a link: rules match interfaces by name. Only a
	 * flowtable does, and that names observed links alone -- which is why this
	 * is after the recreation pass, whose filtered observation leaves out the
	 * links deleted just above.
	 */
	ncfg_plan_replaces_back(&builder);
	ncfg_plan_nat(&builder);
	ncfg_plan_replaces_out(&builder);
	for (i = 0; i < desired->device_count; i++) {
		ncfg_plan_link_creation(&builder, &desired->devices[i]);
	}
	/*
	 * Before the attributes pass, and that is not tidiness: `link.up` is where
	 * the kernel decides whether to solicit a router at all, and it does not
	 * solicit on an interface whose advertisements it would ignore. Writing
	 * `accept_ra` afterwards leaves the interface waiting for the router's own
	 * unsolicited timer -- 14.2 seconds against a dnsmasq set to five, and
	 * minutes on a real network. Decision 0073.
	 */
	ncfg_plan_accept_ra(&builder);
	ncfg_plan_loopback(&builder);
	for (i = 0; i < desired->device_count; i++) {
		ncfg_plan_bridge_mtu_warn(&builder, &desired->devices[i]);
	}
	/* What a link is made on first: a VLAN's MTU may not pass its parent's. */
	for (i = 0; i < desired->device_count; i++) {
		if (!ncfg_plan_made_on(&desired->devices[i])) {
			ncfg_plan_link_attributes(&builder, &desired->devices[i]);
		}
	}
	for (i = 0; i < desired->device_count; i++) {
		if (ncfg_plan_made_on(&desired->devices[i])) {
			ncfg_plan_link_attributes(&builder, &desired->devices[i]);
		}
	}
	for (i = 0; i < desired->device_count; i++) {
		uint32_t enslaved;

		/*
		 * **Before the guard below, and that is the whole point of it being
		 * here.** A pppoe or openvpn device with no link is one
		 * `link_is_plannable` answers no about -- rightly, for everything that
		 * needs something to attach to -- and the one action that would bring
		 * the link into existence is the daemon this starts. `session.c` says
		 * why it is in this loop rather than the interface walk, and what
		 * planning it in both cost.
		 */
		ncfg_plan_session(&builder, &desired->devices[i]);
		/*
		 * **A device that will never exist gets no configuration either.**
		 * `link_is_plannable` already answers this for the addressing and
		 * routing passes: a link that is observed is plannable, and one that
		 * is absent by decision -- a `pppoe`, an `openvpn`, absent hardware,
		 * or a kind the creation pass declined because this build cannot
		 * create it -- is not.
		 *
		 * The passes below are driven from the *device* list rather than the
		 * interface list, deliberately: a bridge port or an `ifb` often has no
		 * `interface` block, and the Rust's equivalent reaches them only
		 * through one, which is a defect this port does not have (project.md
		 * 10.201). That is right, and it meant these passes were the only ones
		 * asking nothing about whether the device can exist. Measured against
		 * the frozen witness: `k-bond` is a bond, is not observed, and cannot
		 * be created by this build, and it still collected a `bridge.vlan.add`
		 * -- an action that must fail, planned again on every reconcile.
		 */
		if (!ncfg_plan_link_is_plannable(&builder, desired->devices[i].name)) {
			continue;
		}
		enslaved = ncfg_plan_master(&builder, desired->devices[i].name);

		ncfg_plan_device_up(&builder, &desired->devices[i], enslaved);
		/*
		 * What the `kind` says about itself, in this loop rather than the
		 * interface walk below: a WireGuard device's port and peers, a
		 * bridge's own settings and a port's VLANs are properties of the
		 * link, and half of the devices that have them -- a bridge port, an
		 * `ifb` -- will never have an `interface` block to be walked.
		 *
		 * After the enslavement, so a port's VLANs are set on a port that is
		 * already in its bridge: the kernel answers `EOPNOTSUPP` otherwise.
		 */
		ncfg_plan_wireguard(&builder, &desired->devices[i]);
		ncfg_plan_bridge(&builder, &desired->devices[i]);
		ncfg_plan_bond(&builder, &desired->devices[i]);
		ncfg_plan_macvlan(&builder, &desired->devices[i]);
		ncfg_plan_tunnel(&builder, &desired->devices[i]);
		ncfg_plan_vxlan(&builder, &desired->devices[i]);
		ncfg_plan_bridge_vlans(&builder, &desired->devices[i]);
	}
	/*
	 * **The radio's networks before anything addressed over them**, which is
	 * where this had to move and why.
	 *
	 * It ran after `nat`, near the end. So a plan that both handed a rotated
	 * passphrase to the supplicant and started a DHCP client put the client
	 * first -- and an apply stops at the first action that fails, so a DHCP
	 * client that would not start meant the supplicant never got the
	 * passphrase. `tests/live/wifi_journey.sh` measured exactly that: the C
	 * stopped at action 0 with `skip wifi.set_profiles`, the Rust had already
	 * done it at action 0 and stopped at action 1.
	 *
	 * An address is meaningless before association, so the Rust's order is the
	 * right one. It gets there by planning the supplicant's networks inside the
	 * interface's prerequisite, before `plan_source` reaches addressing.
	 *
	 * **Here rather than earlier, because the op is gated.**
	 * `ncfg_builder_gate` collects the ids of ops already pushed for that
	 * interface, so this has to run after the device loop above -- link
	 * creation and `device_up` -- or the profiles would be handed over before
	 * the link is up. After that loop and before this one is the only position
	 * that satisfies both.
	 */
	ncfg_plan_wifi(&builder);
	for (i = 0; i < desired->interface_count; i++) {
		ncfg_plan_interface_contents(&builder, &desired->interfaces[i]);
	}

	/*
	 * The host's own configuration, after everything that could change what it
	 * is derived from. The DNS scopes read a lease's nameservers, and the two
	 * remaining sysctls are per-interface settings that nothing above depends
	 * on -- `accept_ra` is the one that had to run early, and it did.
	 */
	ncfg_plan_dns(&builder);
	/*
	 * The driver, the traffic control and the wireless half, each over the
	 * whole document and none of them derived from anything above. The
	 * redirect follows the qdisc so the `ifb` it points at is shaped before
	 * anything arrives on it.
	 */
	ncfg_plan_offloads(&builder);
	ncfg_plan_link_modes(&builder);
	ncfg_plan_rings(&builder);
	ncfg_plan_wol(&builder);
	/* After the offloads and before the rules, which is the Rust's position
	 * for it. Nothing here depends on that order: a token is a property of one
	 * interface and is gated on its creation like every other link
	 * attribute. */
	ncfg_plan_ipv6_token(&builder);
	ncfg_plan_rules(&builder);
	ncfg_plan_qdisc(&builder);
	ncfg_plan_ingress(&builder);
	ncfg_plan_forwarding(&builder);
	ncfg_plan_privacy(&builder);
	ncfg_plan_hostname(&builder);
	ncfg_plan_regdom(&builder);
	/* After every interface, and the table long before: miniupnpd listens on addresses
	 * the interfaces' actions put there and maps into NAT that table does. */
	ncfg_plan_upnp(&builder);
	ncfg_plan_input_warnings(&builder);
	ncfg_plan_dns_record_warnings(&builder);
	ncfg_plan_block_list_warnings(&builder);
	/* `ncfg_plan_wifi` was here and is now above the interface loop -- see the
	 * comment there. `access_control` stays: a station list is hostapd's and
	 * nothing is addressed over it. */
	ncfg_plan_access_control(&builder);
	ncfg_plan_neighbours(&builder);
	ncfg_plan_steering(&builder);
	/*
	 * Last of the reports, and after every pass that could have taken a key
	 * away: `ncfg_plan_clearing` is what decides whether a device is being
	 * cleared, and a notice about a key a clearing device is about to destroy
	 * would be a hazard the operator has already dealt with.
	 */
	ncfg_plan_stranded_credentials(&builder);

	/*
	 * Teardown comes last, so a change to an address is make-before-break: the
	 * new address is in place before the old one goes. On a machine being
	 * reconfigured over the network that ordering is the difference between a
	 * brief overlap and a lockout.
	 *
	 * Bracketed, because this is the only window in which a device carrying
	 * `on_unmanage = "clear"` is out of the document and an action against it
	 * is let through. Both are true together or neither is: a filter with no
	 * exemption removes nothing, and an exemption with no filter leaves the
	 * teardown reading the device as wanted.
	 */
	ncfg_plan_clearing_begin(&builder);
	ncfg_plan_teardown(&builder);
	ncfg_plan_clearing_end(&builder);

	/* **A window over no change is no work.** A machine whose document sets
	 * `confirm` had its window listed as the one thing left to do, on every
	 * plan, and so never read `nothing to do`. One asked for by the caller
	 * stays: the watcher may have made the change it is meant to cover. */
	if (plan->action_count == 1u && plan->actions[0].op.kind == NCFG_OP_COMMIT_ARM &&
	    !(options && options->confirm_window.has)) {
		plan->action_count = 0; /* which depended on nothing, so holds no list */
	}

	ncfg_plan_standby_free(&builder);
	free(builder.guards);
	free(builder.gates);
	free(builder.enslavements);
	free(builder.link_up);
	free(builder.added);
	free(builder.declined);
	free(builder.stopped_early);
	free(builder.appearing);
	free(builder.unmanaged);
	/* Shallow: it borrowed every string from the caller's observation, which
	 * outlives this call. Never `ncfg_observed_free`. */
	if (filtered_in_use) {
		ncfg_plan_observed_release(&filtered);
	}

	if (plan->failed) {
		ncfg_error_set(err, err_size, "out of memory building the plan");
		ncfg_plan_free(plan);
		return NULL;
	}
	return plan;
}
