/*
 * apply.c -- the run loop, the revert, and the list of what this build can do.
 *
 * THE LOOP IS DELIBERATELY DULL
 *   It walks the plan front to back and hands each op to the seam. It does not
 *   sort, group, batch or parallelise, and the reason is that the order it is
 *   given is the whole product of the planner: `plan.h` says the action list
 *   is already a valid execution order, and three separate defects in this
 *   project were an ordering that had been got wrong rather than an action
 *   that had. An executor clever enough to reorder is an executor that can
 *   take them back.
 *
 * WHY THERE IS NO ROLLBACK ON FAILURE
 *   Section 4: execution stops at the first failure, everything after it is
 *   recorded as skipped, and the remainder is re-runnable. Unwinding here
 *   would be a second, implicit commit-confirm with different rules from the
 *   real one, and two mechanisms that both put a machine back produce
 *   behaviour nobody can predict from the outside. `ncfg_apply_revert` is the
 *   explicit one, and a caller asks for it.
 */
#include "ncfg/apply.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------------ *
 * What this build can carry out
 * ------------------------------------------------------------------------ */

/*
 * Whether a link of this kind can be created here, and why not.
 *
 * **What is refused is what no netlink message and no ioctl in this build can
 * make** -- a physical device, and the two that want a helper process. Nothing
 * is refused any more for wanting a number, which is what four of these arms
 * used to say.
 *
 * That reason was real while it lasted: a VLAN's ethertype, a bond's mode
 * number, a macvlan's mode number and a tunnel's kind word are the *model's*
 * numbering of a closed set, and `ops.h` says why they may not be written down
 * a second time here -- "two lists of four numbers in two places is how a mode
 * comes to mean one thing on the way out and another on the way back in". The
 * answer was never to keep the table in `src/apply/`; it was for `document.h`
 * to publish it, and it now publishes all four --
 * `ncfg_bond_mode_number`, `ncfg_macvlan_mode_number`, `ncfg_tunnel_kind_name`
 * and `ncfg_vlan_protocol_ethertype`. `ncfg_kernel_newlink_of` reads them and
 * keeps no list of its own, so the refusals are gone and the rule they were
 * protecting is intact.
 *
 * **This function and `ncfg_kernel_newlink_of` have to agree by kind**, which
 * is what 10.208 is about and is why the arms below are a switch over the same
 * tag that one is. What either may still refuse is a *device*: a vlan with no
 * parent, a veth whose peer is unnamed, a tun whose owner is nobody on this
 * machine. Those are refusals about a document rather than about this build,
 * and they belong where the field is read.
 */
static int creatable(const ncfg_interface_kind_t *kind, const char *name, char *err,
    size_t err_size)
{
	const char *word;

	if (!kind) {
		ncfg_error_set(err, err_size,
		    "link.create for %s carries no kind, so there is nothing to create it as",
		    name ? name : "an unnamed link");
		return 0;
	}
	word = ncfg_interface_kind_name(kind->kind);
	switch ((ncfg_interface_kind_tag_t)kind->kind) {
	case NCFG_KIND_BRIDGE:
	case NCFG_KIND_DUMMY:
	case NCFG_KIND_IFB:
	case NCFG_KIND_VETH:
	case NCFG_KIND_VRF:
	case NCFG_KIND_VXLAN:
	case NCFG_KIND_XFRM:
		return 1;
	case NCFG_KIND_RADIO:
	case NCFG_KIND_MESH_POINT:
		/* Yes, over nl80211: `kernel.c` takes the kind before it builds a
		 * netlink message and hands it to `ncfg_kernel_mesh_point_op`, as it
		 * hands a `tun` to `/dev/net/tun` (10.687). */
		return 1;
	case NCFG_KIND_TUN:
		/*
		 * **Yes again, and the wiring behind it is what makes that honest.** A
		 * `tun` is made through `/dev/net/tun` rather than by a netlink
		 * message, so `ncfg_kernel_newlink_of` refuses one and always will --
		 * there is no nest to build. `create_link` takes the kind before it
		 * builds anything and hands a tun to `ncfg_tun_create` instead, which
		 * is the call `tun.h` was written for and which nothing used to make.
		 *
		 * This case answered 0 for one wave and the reason mattered: this
		 * function's whole contract is to be *the* list of what this build can
		 * carry out, asked once before anything is done, so that a plan
		 * carrying something impossible is refused before the machine is
		 * touched rather than halfway through changing it. A yes here that
		 * became a no at execution put the refusal back in the middle of the
		 * plan, which is the failure the ordering exists to prevent -- so it
		 * said no while the executor would have. Both halves say yes now, and
		 * the planner follows by asking this question rather than keeping a
		 * list of its own.
		 */
		return 1;
	case NCFG_KIND_WIREGUARD:
		/*
		 * The link only, and that is a sequencing fact rather than a gap.
		 * Everything that makes it a tunnel -- the key, the peers, the allowed
		 * prefixes -- goes over generic netlink afterwards as
		 * `wg.set_device`/`wg.set_peers`, which `ncfg_kernel_wg_op` carries
		 * out. Said here rather than left implied, because a WireGuard device
		 * that exists and carries nothing is up, addressed and silently
		 * passing no traffic, which looks like a working interface -- so a
		 * creation that succeeded alone is not a configured tunnel.
		 */
		return 1;
	case NCFG_KIND_VLAN:
	case NCFG_KIND_BOND:
	case NCFG_KIND_MACVLAN:
	case NCFG_KIND_TUNNEL:
		/*
		 * **The four that were refused for wanting a number.** Each has its
		 * nest in `ncfg_kernel_newlink_of` now, built from the model's table
		 * rather than from one written here -- see the paragraph above.
		 *
		 * A bond is the one worth a second sentence, because its mode reaches
		 * the kernel by two routes and they are not interchangeable. Creation
		 * carries it, a bond with no members being the only state the kernel
		 * accepts a mode in; `link.set_bond` carries it only when the planner
		 * says the bond is still empty. Saying yes here is saying the
		 * creation half works, and it is the half that always may.
		 */
		return 1;
	case NCFG_KIND_PHYSICAL:
		ncfg_error_set(err, err_size,
		    "%s is a physical device: netcfgd configures one and cannot make one",
		    name ? name : "?");
		return 0;
	case NCFG_KIND_PPPOE:
	case NCFG_KIND_OPENVPN:
	case NCFG_KIND_OPENCONNECT:
		/*
		 * **Not a gap: there is nothing here for netlink to make.** The helper
		 * creates the device as it connects -- pppd's `ppp0` appears when the
		 * session comes up, openvpn's `tun0` when the tunnel does -- so the op
		 * that brings one of these into existence is `backend.start`, which
		 * both of them have. Neither planner emits `link.create` for either
		 * kind, which is why this arm is a sentence for a caller assembling a
		 * plan by hand rather than something an apply reaches.
		 *
		 * The refusal used to end "and no helper is started in this build",
		 * which was true of the session until its module landed and stayed
		 * written afterwards -- the shape `build.c` keeps warning about.
		 */
		ncfg_error_set(err, err_size,
		    "a %s interface (%s) is created by the helper that connects it rather than "
		    "by a netlink message: `backend.start` is what brings one up",
		    word ? word : "link", name ? name : "?");
		return 0;
	}
	ncfg_error_set(err, err_size, "link.create for %s names a kind this build does not know",
	    name ? name : "?");
	return 0;
}

/*
 * The one place that says what is executable, so that a refusal is a value.
 *
 * **No `default:` arm**, which is `action.c`'s rule and for its reason: a
 * wildcard is what let a kind be added twice in this project without an
 * answer, and `-Wswitch` is the only thing that can notice. Every op is listed,
 * so `-Wswitch` names an op added to the taxonomy rather than letting it fall
 * quietly into whichever half it was not meant to be in.
 *
 * **It warns; it does not stop the build, and the comments in this tree said
 * otherwise until 2026-10-15.** There is no `-Werror` in `c/Makefile`'s
 * `WARNINGS`: gcc prints `enumeration value ... not handled in switch`, make
 * exits 0, and the binary is produced over the previous one. This is the
 * canonical note, since the switches elsewhere that defer to "`apply.c`'s
 * rule" inherit it.
 *
 * `-Werror=switch` was measured -- 205 source and 97 test files compile clean
 * under it, so it would cost nothing today -- and declined by the copyright
 * holder in favour of the comments being accurate. The flag is worth less than
 * it looks: a `default:` suppresses `-Wswitch` even where the controlling
 * expression is cast, 107 of this tree's 114 bare switches carry one, and it
 * would have caught none of the defects in doc/journal.md 10.480. What the rule
 * above buys is a named omission in the build log, which is worth having and
 * is not a gate.
 */
/*
 * **The `ifb-` prefix is netcfgd's own, and this is the one place it is read
 * as a fact about why a device exists.**
 *
 * `lower.c` names an ingress shaper's device `ifb-<interface>` and nothing
 * else in this port creates an `ifb` at all, so a link op on such a name is
 * an op that exists to carry shaping. `render_device.c`'s `our_ifb_name`
 * already reads the prefix the same way.
 *
 * It is needed because the ops that follow the create carry a name and no
 * kind: `link.up ifb-wan0` is a `named` op like any other, and classifying
 * only the create would leave the plan stopping one action later for the same
 * missing module -- which is the failure 0292 measured, moved along by one.
 */
static int ifb_device(const char *name)
{
	return name != NULL && strncmp(name, "ifb-", 4u) == 0;
}

/* How long a failure said at `ERROR` is said more quietly, and how many are
 * remembered: more failures than that at once is not a laptop offline. */
#define REPEAT_SECONDS 600
#define REPEATS        32

typedef struct {
	uint64_t said; /* FNV-1a of op, interface and words */
	int64_t  when;
} repeat_t;

static repeat_t repeats[REPEATS];

static uint64_t fnv(uint64_t hash, const char *text)
{
	const unsigned char *at = (const unsigned char *)(text ? text : "");

	for (; *at; at++) {
		hash = (hash ^ *at) * 1099511628211u;
	}
	/* The terminator too, so that "ab" + "c" is not "a" + "bc". */
	return hash * 1099511628211u;
}

int ncfg_apply_failure_repeated(const char *op, const char *about, const char *error,
    int64_t now)
{
	uint64_t said = fnv(fnv(fnv(14695981039346656037u, op), about), error);
	size_t   oldest = 0;
	size_t   at;

	for (at = 0; at < REPEATS; at++) {
		if (repeats[at].when != 0 && repeats[at].said == said) {
			if (now - repeats[at].when < REPEAT_SECONDS) {
				return 1;
			}
			repeats[at].when = now;
			return 0;
		}
		if (repeats[at].when < repeats[oldest].when) {
			oldest = at;
		}
	}
	repeats[oldest].said = said;
	repeats[oldest].when = now;
	return 0;
}

void ncfg_apply_failures_forget(void)
{
	memset(repeats, 0, sizeof(repeats));
}

static int64_t monotonic_seconds(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return 0;
	}
	/* Never 0, which marks an empty slot. */
	return (int64_t)now.tv_sec + 1;
}

int ncfg_apply_optional(const ncfg_op_t *op)
{
	if (!op) {
		return 0;
	}
	switch ((ncfg_op_kind_t)op->kind) {
	/*
	 * **Queuing and translation: the interface works without them.** A
	 * kernel with no `sch_cake` carries traffic unshaped, and one with no
	 * `nft_chain_nat` carries the host's own traffic exactly as before -- so
	 * a plan that cannot do these should still address the interface and
	 * install its routes, which is what 0288 cares about. Each of these also
	 * has a capability sentence measured in `tests/hull/natcap/`, which is
	 * what makes a red row say something.
	 */
	case NCFG_OP_QDISC_SET:
	case NCFG_OP_QDISC_RESET:
	case NCFG_OP_INGRESS_REDIRECT:
	case NCFG_OP_INGRESS_REDIRECT_CLEAR:
	case NCFG_OP_NFTABLES_REPLACE:
	/* And the other firewall still in force beside netcfgd's is the stricter
	 * of the two winning, which is what the machine had. */
	case NCFG_OP_FIREWALL_REPLACES:
		return 1;
	/*
	 * **Offload tuning changes how fast, not whether.** A driver that
	 * refuses a feature refuses the whole request and nothing changes
	 * (`ncfg_kernel_hint`), which is a performance difference and never a
	 * reachability one.
	 */
	case NCFG_OP_LINK_SET_OFFLOADS:
	/* **A driver that will not force a mode leaves the link negotiating**,
	 * which is how it was: `EOPNOTSUPP` from most virtual devices, `EINVAL`
	 * from virtio-net asked to negotiate. The interface still works, so the
	 * rest of the plan goes on (0326's ladder is the caller that needs it to). */
	case NCFG_OP_LINK_SET_LINK_MODES:
	/* A ring size the driver will not take leaves the ring as it was. */
	case NCFG_OP_LINK_SET_RINGS:
	/* So does a wake-on-LAN mode: the machine stays as awake as it was. */
	case NCFG_OP_LINK_SET_WOL:
		return 1;
	/*
	 * The `ifb` device and its state, which exist only for ingress shaping.
	 * A create carries its kind; the rest carry a name, so both are read.
	 */
	case NCFG_OP_LINK_CREATE:
		return op->u.link_create.kind != NULL &&
		    op->u.link_create.kind->kind == NCFG_KIND_IFB;
	case NCFG_OP_LINK_DELETE:
	case NCFG_OP_LINK_UP:
	case NCFG_OP_LINK_DOWN:
		return ifb_device(op->u.named.name);
	default:
		/*
		 * **Required, which is where everything else stays until somebody
		 * decides otherwise.** Addresses, routes, links, policy rules,
		 * bridge vlans, sysctls, the backends and the wireless ops are all
		 * things an operator may be reaching netcfgd over. 0293 has the
		 * argument for the line being here rather than further out, and
		 * what it would take to move it.
		 */
		return 0;
	}
}

int ncfg_apply_supported(const ncfg_op_t *op, char *err, size_t err_size)
{
	if (!op) {
		ncfg_error_set(err, err_size, "there is no op to carry out");
		return 0;
	}
	/* No `name` held here any more: every refusal left in this function names
	 * its subject itself -- `creatable` names the device and the kind, and
	 * `ncfg_service_backend_supported` names the backend. An arm that needs
	 * `ncfg_op_name(op)` again takes it where it uses it. */
	switch ((ncfg_op_kind_t)op->kind) {
	case NCFG_OP_LINK_CREATE:
		return creatable(op->u.link_create.kind, op->u.link_create.name, err, err_size);
	case NCFG_OP_LINK_DELETE:
	case NCFG_OP_LINK_SET_MTU:
	case NCFG_OP_LINK_SET_MAC:
	case NCFG_OP_LINK_SET_MASTER:
	case NCFG_OP_LINK_UNSET_MASTER:
	case NCFG_OP_LINK_UP:
	case NCFG_OP_LINK_DOWN:
	case NCFG_OP_ADDR_ADD:
	case NCFG_OP_ADDR_DEL:
	case NCFG_OP_ROUTE_ADD:
	case NCFG_OP_ROUTE_DEL:
	case NCFG_OP_HOOK_RUN:
		return 1;
	/*
	 * The commit family is a marker in the plan rather than something the
	 * kernel does. The window lives with whoever opens it after the apply
	 * succeeds and owns the timer, so the executor's correct behaviour is to
	 * do nothing -- **not** to fail the very plan it is bracketing, which is
	 * what an unhandled op would do.
	 */
	case NCFG_OP_COMMIT_ARM:
	case NCFG_OP_COMMIT_CONFIRM:
	case NCFG_OP_COMMIT_REVERT:
	/* A switch's table, over swconfig's generic netlink (10.1094). */
	case NCFG_OP_SWCONFIG_SET:
	/* A managed switch, over SNMP (10.1117). */
	case NCFG_OP_MANAGED_SWITCH_SET:
	/* A controller's VLANs and WiFi networks, over its HTTPS (10.1114). */
	case NCFG_OP_UNIFI_SET:
	case NCFG_OP_UNIFI_DELETE:
		return 1;
	/*
	 * The service-side ops: a daemon started or stopped, a control socket
	 * written to, a file under `/proc`, a resolver configuration delivered.
	 * `service.h` is what carries them out, and the three backend ops ask it
	 * which *kinds* it can carry -- the same shape `creatable` has above, and
	 * for the same reason: three of the nine backends have a module under
	 * `src/backend/` and the rest do not.
	 */
	case NCFG_OP_BACKEND_START:
	case NCFG_OP_BACKEND_STOP:
	case NCFG_OP_BACKEND_RELOAD:
		return ncfg_service_backend_supported(op, err, err_size);
	case NCFG_OP_WIFI_SET_PROFILES:
	case NCFG_OP_WIFI_ASSOCIATE:
	case NCFG_OP_WIFI_DISASSOCIATE:
	case NCFG_OP_WIFI_SET_REGDOM:
	case NCFG_OP_ACCESS_CONTROL_ADD:
	case NCFG_OP_ACCESS_CONTROL_DEL:
	case NCFG_OP_NEIGHBOUR_ADD:
	case NCFG_OP_NEIGHBOUR_DEL:
	case NCFG_OP_STATION_STEER:
	case NCFG_OP_DNS_APPLY:
	case NCFG_OP_SYSCTL_SET_FORWARDING:
	case NCFG_OP_SYSCTL_SET_PRIVACY:
	case NCFG_OP_SYSCTL_SET_ACCEPT_RA:
	case NCFG_OP_HOSTNAME_SET:
	case NCFG_OP_FIREWALL_REPLACES:
		return 1;
	/*
	 * The rest of the kernel-side ops: the five kind blocks, the offloads,
	 * the bridge VLANs, the two WireGuard halves, the rules, traffic control
	 * and the one nftables table netcfgd owns. `src/apply/kernel_*.c` carries
	 * each of them out, and `kernel_internal.h` says what a builder may and
	 * may not do.
	 *
	 * **Three of them reach a protocol this executor's socket does not
	 * speak** -- WireGuard and the offloads are generic netlink, and the NAT
	 * table is `NETLINK_NETFILTER`. That is not a reason to refuse them: the
	 * arm opens the socket it needs and closes it again, which `kernel_genl.c`
	 * argues for at length. It is a reason the refusals that used to be here
	 * named a socket rather than a missing implementation, and both are gone.
	 */
	case NCFG_OP_LINK_SET_BOND:
	case NCFG_OP_LINK_SET_BRIDGE:
	case NCFG_OP_LINK_SET_MACVLAN:
	case NCFG_OP_LINK_SET_TUNNEL:
	case NCFG_OP_LINK_SET_VXLAN:
	case NCFG_OP_LINK_SET_IPV6_TOKEN:
	case NCFG_OP_LINK_SET_OFFLOADS:
	case NCFG_OP_LINK_SET_LINK_MODES:
	case NCFG_OP_LINK_SET_RINGS:
	case NCFG_OP_LINK_SET_WDS:
	case NCFG_OP_WIFI_SET_POWER_SAVE:
	case NCFG_OP_WIFI_JOIN:
	case NCFG_OP_WIFI_SCAN:
	case NCFG_OP_LINK_SET_ISOLATED:
	case NCFG_OP_LINK_SET_WOL:
	case NCFG_OP_BRIDGE_VLAN_ADD:
	case NCFG_OP_BRIDGE_VLAN_DEL:
	case NCFG_OP_WG_SET_DEVICE:
	case NCFG_OP_WG_SET_PEERS:
	case NCFG_OP_RULE_ADD:
	case NCFG_OP_RULE_DEL:
	case NCFG_OP_QDISC_SET:
	case NCFG_OP_QDISC_RESET:
	case NCFG_OP_INGRESS_REDIRECT:
	case NCFG_OP_INGRESS_REDIRECT_CLEAR:
	case NCFG_OP_NFTABLES_REPLACE:
		return 1;
	}
	ncfg_error_set(err, err_size, "an op this build does not know cannot be carried out");
	return 0;
}

/* ------------------------------------------------------------------------ *
 * Running a plan
 * ------------------------------------------------------------------------ */

/*
 * Both entry points, and `narrates` is the only difference between them.
 *
 * **The narration belongs to the caller and not to the engine**, which is
 * what the two names say. In the daemon that log IS how an operator sees what
 * happened, so there it stays on; `ncfg` prints the journal instead, every
 * action with its outcome and its error, so there the line is the same thing
 * said twice and said less well.
 */
/* Whether an action waits on one that did not happen, best-effort (10.796):
 * `blocked` is indexed by action id. */
static const uint32_t *waits_on_blocked(const ncfg_action_t *action, const unsigned char *blocked,
    size_t blocked_count)
{
	size_t at;

	for (at = 0; at < action->depends_count; at++) {
		if (action->depends_on[at] < blocked_count && blocked[action->depends_on[at]]) {
			return &action->depends_on[at];
		}
	}
	return NULL;
}

/*
 * An atomic apply's question before it starts (10.796): is every action's
 * prerequisite in place? The first that is not, by position, or the count of
 * actions when all are. Optional actions are not asked -- their failure never
 * stopped a plan, and 0293's reason for that holds for a missing prerequisite.
 */
static size_t first_unready(const ncfg_plan_t *plan, const ncfg_executor_t *executor,
    char *message, size_t message_size)
{
	size_t i;

	if (!executor->ready) {
		return plan->action_count;
	}
	for (i = 0; i < plan->action_count; i++) {
		message[0] = '\0';
		if (ncfg_apply_optional(&plan->actions[i].op)) {
			continue;
		}
		if (!executor->ready(executor->state, &plan->actions[i].op, message, message_size)) {
			return i;
		}
	}
	return plan->action_count;
}

/*
 * Best-effort's question before it starts (10.796): which actions exist only
 * for others that cannot run? An action is marked when it has a dependant and
 * every dependant is either missing a prerequisite or itself marked -- walked
 * from the end, since a dependant comes after what it depends on. An action
 * nothing depends on is never marked: it was planned for its own sake.
 */
static void mark_what_serves_only_the_unready(const ncfg_plan_t *plan,
    const ncfg_executor_t *executor, unsigned char *serves_nothing, size_t count)
{
	unsigned char *unready;
	size_t         i;
	size_t         j;

	if (!executor->ready || !count) {
		return;
	}
	unready = calloc(count, 1u);
	if (!unready) {
		return;
	}
	for (i = 0; i < plan->action_count; i++) {
		const ncfg_action_t *action = &plan->actions[i];
		char                 ignored[NCFG_ERROR_MAX];

		if (action->id < count && !ncfg_apply_optional(&action->op) &&
		    !executor->ready(executor->state, &action->op, ignored, sizeof(ignored))) {
			unready[action->id] = 1;
		}
	}
	for (i = plan->action_count; i-- > 0;) {
		const ncfg_action_t *action = &plan->actions[i];
		size_t               dependants = 0;
		size_t               cannot = 0;

		if (action->id >= count || unready[action->id]) {
			continue;
		}
		for (j = i + 1u; j < plan->action_count; j++) {
			const ncfg_action_t *later = &plan->actions[j];
			size_t               at;

			for (at = 0; at < later->depends_count; at++) {
				if (later->depends_on[at] != action->id) {
					continue;
				}
				dependants++;
				if (later->id < count && (unready[later->id] || serves_nothing[later->id])) {
					cannot++;
				}
				break;
			}
		}
		if (dependants > 0 && dependants == cannot) {
			serves_nothing[action->id] = 1;
		}
	}
	free(unready);
}

static int run_plan(const ncfg_plan_t *plan, const ncfg_executor_t *executor,
    ncfg_apply_mode_t mode, ncfg_journal_t *journal, int narrates, char *err, size_t err_size)
{
	int            stopped = 0;
	size_t         i;
	size_t         unready;
	unsigned char *blocked = NULL;
	unsigned char *serves_nothing = NULL;
	size_t         blocked_count = 0;
	char           missing[NCFG_ERROR_MAX];

	if (!plan || !executor || !executor->execute || !journal) {
		ncfg_error_set(err, err_size,
		    "applying needs a plan, an executor with an `execute`, and a journal");
		return 0;
	}
	ncfg_journal_init(journal);
	/*
	 * A plan that ran out of memory while it was being built describes less
	 * than the machine needs, and it is indistinguishable from a complete one
	 * by looking at it. Half a plan that looks whole is the one that gets
	 * applied, so this refuses rather than carrying out the part that fitted.
	 */
	if (ncfg_plan_failed(plan)) {
		ncfg_error_set(err, err_size,
		    "this plan did not finish being built, so it does not say everything "
		    "that would have to change; nothing was applied");
		return 0;
	}

	/*
	 * **Atomic: a missing prerequisite is a reason not to start** (0286,
	 * 10.796). Nothing runs; the action that wanted it is the failure, and
	 * every other is skipped.
	 */
	unready = plan->action_count;
	if (mode == NCFG_APPLY_ATOMIC) {
		unready = first_unready(plan, executor, missing, sizeof(missing));
	}
	if (mode == NCFG_APPLY_BEST_EFFORT) {
		for (i = 0; i < plan->action_count; i++) {
			if (plan->actions[i].id >= blocked_count) {
				blocked_count = (size_t)plan->actions[i].id + 1u;
			}
		}
		blocked = blocked_count ? calloc(blocked_count, 1u) : NULL;
		if (blocked_count && !blocked) {
			ncfg_error_set(err, err_size, "not enough memory to apply; nothing was applied");
			return 0;
		}
		serves_nothing = blocked_count ? calloc(blocked_count, 1u) : NULL;
		if (blocked_count && !serves_nothing) {
			free(blocked);
			ncfg_error_set(err, err_size, "not enough memory to apply; nothing was applied");
			return 0;
		}
		mark_what_serves_only_the_unready(plan, executor, serves_nothing, blocked_count);
	}

	for (i = 0; i < plan->action_count; i++) {
		const ncfg_action_t *action = &plan->actions[i];
		ncfg_record_t        record;
		char                 message[NCFG_ERROR_MAX];
		char                 why[NCFG_ERROR_MAX + 32];

		memset(&record, 0, sizeof(record));
		record.id = action->id;
		record.op = ncfg_op_name(&action->op);
		record.interface = ncfg_op_interface(&action->op);
		record.reason = action->reason;
		if (unready < plan->action_count) {
			if (i == unready) {
				(void)snprintf(why, sizeof(why), "not started: %s",
				    missing[0] ? missing : "a prerequisite is missing");
				record.outcome = NCFG_OUTCOME_FAILED;
				record.error = why;
				if (narrates) {
					ncfg_log_aboutf("apply", record.interface, NCFG_LOG_ERROR,
					    "%s cannot run: %s -- the plan is atomic, so nothing in it was "
					    "started", record.op, missing[0] ? missing : "a prerequisite is "
					    "missing");
				}
			} else {
				record.outcome = NCFG_OUTCOME_SKIPPED;
			}
			ncfg_journal_push(journal, &record);
			continue;
		}
		if (stopped) {
			record.outcome = NCFG_OUTCOME_SKIPPED;
			ncfg_journal_push(journal, &record);
			continue;
		}
		/*
		 * **Best-effort: what waits on something that did not happen is
		 * skipped, and nothing else is** (10.796).
		 */
		if (blocked) {
			const uint32_t *waits = waits_on_blocked(action, blocked, blocked_count);

			/* What exists only to make room for actions that cannot run --
			 * a supplicant stopped for an access point whose passphrase is
			 * not stored -- is not done either: done, it is the radio left
			 * with neither (10.783). */
			if (action->id < blocked_count && serves_nothing[action->id]) {
				(void)snprintf(why, sizeof(why),
				    "everything that waits on it cannot run, so it is not done either");
				record.outcome = NCFG_OUTCOME_SKIPPED;
				record.error = why;
				/* Not marked blocked: each dependant is unready or skipped by
				 * this same test, and the unready one should be reported for
				 * what it lacks rather than as waiting on this. */
				if (narrates) {
					ncfg_log_aboutf("apply", record.interface, NCFG_LOG_WARNING,
					    "%s is not done: everything that waits on it cannot run, and "
					    "doing it alone would take something down for nothing",
					    record.op);
				}
				ncfg_journal_push(journal, &record);
				continue;
			}

			if (waits) {
				(void)snprintf(why, sizeof(why), "waits on action %u, which did not happen",
				    (unsigned)*waits);
				record.outcome = NCFG_OUTCOME_SKIPPED;
				record.error = why;
				if (action->id < blocked_count) {
					blocked[action->id] = 1;
				}
				ncfg_journal_push(journal, &record);
				continue;
			}
			message[0] = '\0';
			if (executor->ready && !ncfg_apply_optional(&action->op) &&
			    !executor->ready(executor->state, &action->op, message, sizeof(message))) {
				(void)snprintf(why, sizeof(why), "not started: %s",
				    message[0] ? message : "a prerequisite is missing");
				record.outcome = NCFG_OUTCOME_UNMET;
				record.error = why;
				if (action->id < blocked_count) {
					blocked[action->id] = 1;
				}
				if (narrates) {
					ncfg_log_aboutf("apply", record.interface, NCFG_LOG_ERROR,
					    "%s cannot run: %s -- what depends on it waits, and the rest of the "
					    "plan continues", record.op, message[0] ? message : "a prerequisite "
					    "is missing");
				}
				ncfg_journal_push(journal, &record);
				continue;
			}
		}
		message[0] = '\0';
		if (executor->execute(executor->state, &action->op, message, sizeof(message))) {
			record.outcome = NCFG_OUTCOME_DONE;
			/*
			 * **What netcfgd did, at the moment it did it.**
			 *
			 * Measured before this was written: over six hours on the
			 * holder's machine the journal held 68 lines from
			 * wpa_supplicant, 49 from dhcpcd and 14 from netcfgd -- and
			 * not one of the 14 said what the daemon had changed. The two
			 * layers that decide and act, `plan/` and `apply/`, carried 17
			 * log calls across 48 files between them while the loop around
			 * them carried 73. A declarative reconciler whose reconcile
			 * leaves no record is one you can only diagnose by watching
			 * the things it drives.
			 *
			 * Inside the loop and not after it, because the ordering is
			 * the point: this lands between the supplicant's lines and
			 * dhcpcd's, on the one timeline `journalctl -u netcfgd`
			 * already gives, rather than in a block afterwards that has to
			 * be read back against them by timestamp.
			 *
			 * `INFO`, which costs nothing when converged: a pass that
			 * changes nothing builds no actions and so says nothing. The
			 * volume is the number of changes made, which is the number an
			 * operator wants to see.
			 */
			/*
			 * `message` is the render buffer and not a second one. It is
			 * dead on this branch -- `record.error` is set only where the
			 * execute failed -- and this daemon is gated on a measured RSS
			 * ceiling, so a 1024-byte frame per apply for a line that is
			 * about to be truncated to `NCFG_LOG_MAX` anyway is a cost
			 * with nothing bought. It holds 512 of the 1024
			 * `NCFG_DESCRIBE_MAX` allows, which is where a long line
			 * loses its tail; `sizeof` is passed so the cut is the
			 * buffer's and shows.
			 */
			{
				/*
				 * The interface, once. `ncfg_log_aboutf` puts it in
				 * the subsystem path -- which is what makes
				 * `NCFG_LOG_SUBSYSTEM=apply/wlp0s20f3` select one
				 * link -- and `ncfg_action_describe` puts it in the
				 * line, because its other two callers print no
				 * subsystem at all. Blanking it here is cheaper than
				 * a second renderer and keeps `ncfg apply`'s wording
				 * the same as the journal's.
				 */
				ncfg_reason_t said = record.reason;

				said.interface = NULL;
				if (narrates) {
					ncfg_log_aboutf("apply", record.interface,
					    NCFG_LOG_INFO, "%s",
					    ncfg_action_describe(record.op, &said, message,
					        sizeof(message)));
				}
			}
			message[0] = '\0';
		} else {
			/*
			 * **An optional action's failure is its own, and the plan goes
			 * on.** 0293, after 0292 measured what the alternative costs:
			 * ingress shaping on a kernel with no `ifb` failed at action 0
			 * and took the interface's address with it, seven actions
			 * skipped behind a feature nothing else depended on.
			 *
			 * `stopped` stays clear, so the next iteration runs rather
			 * than journaling a skip -- and an action that genuinely
			 * depended on this one fails on its own account, with the
			 * kernel's own reason, rather than being guessed at here.
			 */
			/* Best-effort carries on past any failure, as 0293 lets an
			 * optional action's; what depends on this one is skipped above
			 * when its turn comes. */
			int optional = ncfg_apply_optional(&action->op) || blocked != NULL;

			stopped = optional ? stopped : 1;
			record.outcome = optional ? NCFG_OUTCOME_UNMET : NCFG_OUTCOME_FAILED;
			if (blocked && action->id < blocked_count) {
				blocked[action->id] = 1;
			}
			/* An executor that failed without saying why is a defect in that
			 * executor, and a journal entry reading `"error":null` beside
			 * `"outcome":"failed"` is what makes it visible instead of
			 * reading as a failure nobody described. */
			record.error = message[0] ? message : "the executor failed and said nothing";
			/*
			 * At `ERROR`, carrying the executor's own words -- and saying
			 * what became of the rest of the plan, which is the part an
			 * operator cannot infer from a single failed line. Both arms say
			 * it, because "the rest continues" is as much news as "the rest
			 * is skipped" and the difference is the whole of this change.
			 */
			if (narrates) {
				ncfg_log_aboutf("apply", record.interface,
				    ncfg_apply_failure_repeated(record.op, record.interface,
				        record.error, monotonic_seconds())
				        ? NCFG_LOG_VERBOSE : NCFG_LOG_ERROR,
				    "%s failed: %s -- %s", record.op, record.error,
				    optional ? "this part of the configuration is not in "
				    "effect and the rest of the plan continues"
				    : "the rest of this plan is skipped");
			}
		}
		ncfg_journal_push(journal, &record);
	}

	free(blocked);
	free(serves_nothing);
	if (journal->failed) {
		ncfg_error_set(err, err_size,
		    "the plan ran, and the journal ran out of memory recording it; "
		    "what happened to the machine is not written down");
		return 0;
	}
	return 1;
}

int ncfg_apply(const ncfg_plan_t *plan, const ncfg_executor_t *executor,
    ncfg_journal_t *journal, char *err, size_t err_size)
{
	return run_plan(plan, executor, NCFG_APPLY_ATOMIC, journal, 1, err, err_size);
}

int ncfg_apply_silently(const ncfg_plan_t *plan, const ncfg_executor_t *executor,
    ncfg_journal_t *journal, char *err, size_t err_size)
{
	return run_plan(plan, executor, NCFG_APPLY_ATOMIC, journal, 0, err, err_size);
}

int ncfg_apply_as(const ncfg_plan_t *plan, const ncfg_executor_t *executor,
    ncfg_apply_mode_t mode, int narrates, ncfg_journal_t *journal, char *err,
    size_t err_size)
{
	return run_plan(plan, executor, mode, journal, narrates, err, err_size);
}

/* ------------------------------------------------------------------------ *
 * Putting it back
 * ------------------------------------------------------------------------ */

/* The action a record came from. Matched by id rather than by position: a
 * journal may be assembled from more than one apply, and a position that
 * happened to line up would be a coincidence this relied on. */
static const ncfg_action_t *action_with_id(const ncfg_plan_t *plan, uint32_t id)
{
	size_t i;

	for (i = 0; i < plan->action_count; i++) {
		if (plan->actions[i].id == id) {
			return &plan->actions[i];
		}
	}
	return NULL;
}

size_t ncfg_apply_revert(const ncfg_plan_t *plan, ncfg_journal_t *journal,
    const ncfg_executor_t *executor)
{
	size_t undone = 0;
	size_t i;

	if (!plan || !journal || !executor || !executor->execute) {
		return 0;
	}
	/*
	 * Newest first: the inverses undo in the reverse of the order they were
	 * applied, the way any stack of changes comes off. An address added after
	 * a link was brought up has to go before the link goes down, or the
	 * removal is aimed at something that is no longer there.
	 */
	for (i = journal->record_count; i-- > 0;) {
		ncfg_record_t       *record = &journal->records[i];
		const ncfg_action_t *action;
		char                 message[NCFG_ERROR_MAX];

		/* Only what reached the kernel. A failed or skipped action changed
		 * nothing, and its inverse would be netcfgd taking back a change it
		 * never made. A second revert finds `NCFG_OUTCOME_REVERTED` here and
		 * leaves it alone for the same reason. */
		if (record->outcome != NCFG_OUTCOME_DONE) {
			continue;
		}
		action = action_with_id(plan, record->id);
		/* No declared inverse contributes nothing. Those are the actions the
		 * plan's "cannot be undone" warning is about -- a hook is arbitrary
		 * shell -- and that warning was true before this and stays true. */
		if (!action || !action->has_inverse) {
			continue;
		}
		message[0] = '\0';
		if (executor->execute(executor->state, &action->inverse, message, sizeof(message))) {
			record->outcome = NCFG_OUTCOME_REVERTED;
			undone++;
		}
		/*
		 * A failed inverse is stepped over rather than stopping the revert:
		 * the remaining ones are for other actions and are still worth
		 * running, and stopping would leave a machine that is neither the new
		 * configuration nor the old one -- the one outcome a revert exists to
		 * prevent.
		 *
		 * **It leaves the record saying `done`, which is the honest answer**:
		 * that change is still in effect. So `ncfg_journal_done` after a
		 * revert counts exactly what did not come back, and names each one,
		 * which is more than the log line the Rust emits here can do.
		 */
	}
	return undone;
}
