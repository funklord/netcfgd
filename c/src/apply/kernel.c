/*
 * kernel.c -- the executor that talks to the kernel.
 *
 * **Nothing under `tests/` constructs one of these.** Every property this
 * module has -- the order, the stop at the first failure, the journal, the
 * revert -- is checked against a recorder through `ncfg_executor_t`, which is
 * what the seam exists for. This file is the other side of it, and it opens a
 * netlink socket and changes the machine the process is running on.
 *
 * WHAT IT DOES, AND HOW LITTLE OF IT THERE IS
 *   Exactly the ops this build's planner emits: links, addresses, routes,
 *   hooks and the commit markers. `ncfg_apply_supported` is the list and the
 *   refusals, in one place, so that "what can this carry out?" is a value a
 *   test can ask about rather than a shape of the code. Every op reaches that
 *   question before it reaches anything else here.
 *
 * WHY THE INDEX IS LOOKED UP RATHER THAN CACHED
 *   The Rust keeps a `(name, index)` map and has to clear it after every
 *   `link.create`, because the map is stale the moment a link appears. That is
 *   a cache whose invalidation is a rule somebody has to remember. `if_name
 *   toindex` is one syscall, a plan is tens of actions, and a lookup taken at
 *   the moment of use cannot be stale -- so the rule disappears rather than
 *   being written down. Divergence, and a deliberate one.
 */
#include "ncfg/apply.h"

#include "kernel_internal.h"
#include "service_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/log.h"
#include "ncfg/netlink.h"
#include "ncfg/ops.h"
#include "ncfg/secrets.h"
#include "ncfg/service.h"
#include "ncfg/supplicant.h"
#include "ncfg/value.h"
#include "ncfg/wire.h"

#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

struct ncfg_kernel {
	ncfg_netlink_t         socket;
	/* Borrowed from the document; see `ncfg_kernel_set_hooks`. */
	const ncfg_hook_ref_t *hooks;
	size_t                 hook_count;
	/* Where the fourteen ops that are not netlink get what they need.
	 * Borrowed; see `ncfg_kernel_set_service`. NULL refuses each of them by
	 * name rather than by dereferencing it. */
	const ncfg_service_t  *service;
	/* Borrowed from the caller; see `ncfg_kernel_set_document`. NULL refuses
	 * the six ops whose settings live in it, by name. */
	const ncfg_document_t *document;
	/* Where `file` secrets live. NULL means the machine's own directory, which
	 * is what `secrets.h` reads a NULL `secrets_dir` as. */
	const ncfg_secret_resolver_t *secrets;
	/* Borrowed; see `ncfg_kernel_set_endpoints`. */
	struct ncfg_wg_endpoints *endpoints;
};

/* How long a request waits for the kernel before it is a failure rather than a
 * hang. A daemon holding CAP_NET_ADMIN that is wedged on a lost message is
 * worse than one that reports an error. */
#define REQUEST_SECONDS 5

ncfg_kernel_t *ncfg_kernel_new(char *err, size_t err_size)
{
	ncfg_kernel_t *kernel = calloc(1u, sizeof(*kernel));

	if (!kernel) {
		ncfg_error_set(err, err_size, "there was not enough memory for an executor");
		return NULL;
	}
	ncfg_netlink_init(&kernel->socket);
	if (!ncfg_netlink_open(&kernel->socket, err, err_size)) {
		free(kernel);
		return NULL;
	}
	if (!ncfg_netlink_set_timeout(&kernel->socket, REQUEST_SECONDS, err, err_size)) {
		ncfg_netlink_close(&kernel->socket);
		free(kernel);
		return NULL;
	}
	return kernel;
}

void ncfg_kernel_free(ncfg_kernel_t *kernel)
{
	if (!kernel) {
		return;
	}
	ncfg_netlink_close(&kernel->socket);
	free(kernel);
}

void ncfg_kernel_set_hooks(ncfg_kernel_t *kernel, const ncfg_hook_ref_t *hooks, size_t count)
{
	if (kernel) {
		kernel->hooks = hooks;
		kernel->hook_count = count;
	}
}

void ncfg_kernel_set_document(ncfg_kernel_t *kernel, const ncfg_document_t *document)
{
	if (kernel) {
		kernel->document = document;
	}
}

void ncfg_kernel_set_secrets(ncfg_kernel_t *kernel, const ncfg_secret_resolver_t *resolver)
{
	if (kernel) {
		kernel->secrets = resolver;
	}
}

void ncfg_kernel_set_endpoints(ncfg_kernel_t *kernel, struct ncfg_wg_endpoints *endpoints)
{
	if (kernel) {
		kernel->endpoints = endpoints;
	}
}

/* ------------------------------------------------------------------------ *
 * Talking to the socket
 * ------------------------------------------------------------------------ */

/*
 * The kernel's index for a name.
 *
 * 0 is not a valid index, so it doubles as the failure, and the sentence names
 * the interface rather than the call: an operator reading "eth0 is not an
 * interface this kernel knows" needs no further translation.
 */
static uint32_t index_of(const char *name, char *err, size_t err_size)
{
	unsigned index;

	if (!name || name[0] == '\0') {
		ncfg_error_set(err, err_size, "an action names no interface to act on");
		return 0;
	}
	index = if_nametoindex(name);
	if (index == 0) {
		ncfg_error_set(err, err_size, "%s is not an interface this kernel knows", name);
		return 0;
	}
	return (uint32_t)index;
}

/* `ncfg_kernel_index_fn`'s shape over this file's own lookup. A wrapper rather
 * than a second `if_nametoindex`, so the sentence an operator reads about a
 * name that is not an interface is written in one place. */
static uint32_t resolve_index(void *context, const char *name, char *err, size_t err_size)
{
	(void)context;
	return index_of(name, err, err_size);
}

/*
 * Send one built message and wait for its acknowledgement.
 *
 * `ncfg_netlink_send_batch` rather than `ncfg_netlink_request`, because the
 * `ncfg_ops_*` builders produce the whole request -- header and all -- and the
 * request call builds its own. Waiting on the sequence number the builder was
 * given is what turns "sent" into "the kernel took it".
 *
 * **It takes the op kind so that a refusal can be explained.** This used to
 * send and report by itself, which made it a second send path that could not
 * reach `ncfg_kernel_hint` -- so the six ops that come through here got the
 * bare errno sentence however much netcfgd knew about their failure. Measured
 * 2026-10-25: a config asking for ingress shaping on a kernel with no `ifb`
 * died at `link.create` with "this kernel does not have what the request
 * needs; a module may not be loaded", while the hint naming `ifb` sat
 * unreachable one function away. The arm had a unit test and passed it, which
 * is what `evidence.md` means by a correct function that is not a working
 * feature; `tests/hull/natcap/` is what caught it.
 *
 * Delegating also hands these ops `ncfg_kernel_tolerates`, which today has no
 * arm for any of them -- checked rather than assumed, so this is a sentence
 * gained and no behaviour changed.
 */
static int send_built(ncfg_kernel_t *kernel, const ncfg_buf_t *message, uint32_t seq,
    int op_kind, const char *doing, char *err, size_t err_size)
{
	if (ncfg_buf_failed(message)) {
		/* Said here rather than left to the reporting send, which sees a
		 * failed buffer as an empty one: `buf.h`'s sticky failure hands out
		 * the empty string, and "there is no message" is a worse sentence
		 * than "could not build it". */
		ncfg_error_set(err, err_size, "could not build the message to %s", doing);
		return 0;
	}
	return ncfg_kernel_send_bytes(&kernel->socket, message->data, message->length, seq,
	    op_kind, doing, err, err_size);
}

/* ------------------------------------------------------------------------ *
 * Links
 * ------------------------------------------------------------------------ */

/*
 * Mark a link this executor has just created as netcfgd's.
 *
 * **Decision 0136, and the one mark that has nowhere else to live.** An
 * address and a route carry netcfgd's protocol number in the kernel (0002); a
 * link has no such field, so without an alternative name its ownership lives
 * only in `/run` -- and a restart deletes that. `ncfg_observe_link_ownership`
 * reads this prefix back and answers `ours`; with no mark and no record it
 * answers `unknown`, and an `unknown` link is one netcfgd may never take down
 * again.
 *
 * **Deliberately not a failure, which is the Rust's arrangement and its
 * reason.** Alternative names share the lookup namespace with real ones, so a
 * machine that already has an interface by the marked name refuses this with
 * `EEXIST`, and a kernel too old for `RTM_NEWLINKPROP` refuses it outright.
 * Neither is a reason to fail a link that was created perfectly well. What is
 * left is `link_ownership`'s additive half: **a recorded link with no marker is
 * still ours**, so an unmarked link falls back to the record this apply also
 * writes -- and the second line says exactly what that costs, because the loss
 * is invisible until a restart fails to reconcile the device.
 *
 * Said rather than swallowed, through `log.h`, which a library may call.
 */
static void mark_as_ours(ncfg_kernel_t *kernel, const char *name, int op_kind)
{
	ncfg_buf_t message;
	char       err[NCFG_ERROR_MAX];
	char       doing[NCFG_ERROR_MAX];
	uint32_t   index;
	uint32_t   seq;
	int        ok;

	err[0] = '\0';
	/* Looked up after the create rather than carried from it: `RTM_NEWLINK`
	 * with `CREATE | EXCL` is acknowledged, not answered with the new link, and
	 * a cache of names to indices is the staleness `kernel.c`'s header declines
	 * to keep. */
	index = index_of(name, err, sizeof(err));
	if (index != 0) {
		seq = ncfg_netlink_take_seq(&kernel->socket);
		ncfg_buf_init(&message, 0);
		ok = ncfg_kernel_build_altname(&message, seq, index, name, err, sizeof(err));
		if (ok) {
			(void)snprintf(doing, sizeof(doing), "mark %s as netcfgd's", name);
			ok = send_built(kernel, &message, seq, op_kind, doing, err, sizeof(err));
		}
		ncfg_buf_free(&message);
		if (ok) {
			return;
		}
	}
	ncfg_log_emitf("link", NCFG_LOG_WARNING,
	    "could not mark %s as netcfgd's with an alternative name: %s", name,
	    err[0] ? err : "it did not say why");
	/* Not a path: this executor is not told which run directory it is for, and
	 * naming the default one would be wrong on exactly the machine that set
	 * `NCFG_RUN_DIR`. */
	ncfg_log_emitf("link", NCFG_LOG_WARNING,
	    "  its ownership is recorded in owned.json instead, which a restart loses");
}

/*
 * The one link kind that is not a netlink message.
 *
 * A tun or a tap comes from a `TUNSETIFF` ioctl on `/dev/net/tun` and has no
 * `RTM_NEWLINK` at all -- `ncfg_kernel_newlink_of` says so and refuses one, so
 * this arm is taken before the message is built rather than after the builder
 * has declined. `tun.h` carries the ordering that makes the device survive the
 * call and `ncfg_kernel_tun_spec_of` carries the conversion; what is left here
 * is which of the two to call.
 *
 * **Marked exactly as every other created link is**, which is the divergence
 * doc/journal.md 10.204 reports against the Rust: its `Op::LinkCreate` returns
 * from the tun arm twenty lines above the block that adds `netcfgd:<name>` as
 * an alternative name, so the one link kind whose ownership most needs the
 * kernel's mark is the one kind that does not get it. `mark_as_ours` is the
 * same call the netlink path makes, after the device exists and never before.
 */
static int create_tun(ncfg_kernel_t *kernel, const ncfg_op_t *op, char *err, size_t err_size)
{
	ncfg_tun_spec_t spec;

	/* NULL for both files is the machine's own `/etc/passwd` and `/etc/group`,
	 * which is what an executor talking to a real kernel wants; the parameters
	 * exist so that `apply_kernel_test.c` can resolve a name against a fixture
	 * without a user having to exist on whoever's machine is building this. */
	if (!ncfg_kernel_tun_spec_of(op->u.link_create.kind, op->u.link_create.name, NULL, NULL,
	    &spec, err, err_size)) {
		return 0;
	}
	if (!ncfg_tun_create(NCFG_TUN_CLONE_DEVICE, &spec, err, err_size)) {
		return 0;
	}
	mark_as_ours(kernel, op->u.link_create.name, op->kind);
	return 1;
}

/* Whether `name` is a mac80211 interface, which sysfs says by giving it a
 * `phy80211`. */
static int wireless_link(const char *name)
{
	char path[128];
	int  wrote;

	if (!name || !name[0] || strchr(name, '/') != NULL) {
		return 0;
	}
	wrote = snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211", name);
	return wrote > 0 && (size_t)wrote < sizeof(path) && access(path, F_OK) == 0;
}

/*
 * A bond the kernel made under this create (10.1039).
 *
 * **Asking for a bond loads the bonding module, and the module makes a bond
 * of its own**: `max_bonds` defaults to 1, so `bond0` appears, round-robin,
 * inside the very request that asked for `bond0` -- which then fails EEXIST.
 * On funklapthai the plan went on to enslave the cable and the radio into it,
 * and a round-robin bond took the place of the active-backup one asked for,
 * refusing `primary` every five seconds after. So the name is adopted: its
 * mode and settings are set as the create would have set them. **Only while
 * it has no members**, which the kernel enforces for a mode -- a bond that
 * already has some is somebody's, and the refusal stands.
 */
static int adopt_bond(ncfg_kernel_t *kernel, const ncfg_op_t *op, char *err, size_t err_size)
{
	const char   *name = op->u.link_create.name;
	ncfg_buf_t    message;
	ncfg_optint_t primary = { 0, 0 };
	char          refused[NCFG_ERROR_MAX];
	char          doing[NCFG_ERROR_MAX];
	uint32_t      index;
	uint32_t      seq;
	int           built;

	(void)snprintf(refused, sizeof(refused), "%s", err);
	index = resolve_index(NULL, name, err, err_size);
	if (index == 0) {
		return 0;
	}
	if (op->u.link_create.kind->bond.primary) {
		char     quiet[NCFG_ERROR_MAX];
		uint32_t found = resolve_index(NULL, op->u.link_create.kind->bond.primary, quiet,
		    sizeof(quiet));

		primary.has = found != 0;
		primary.value = (int64_t)found;
	}
	seq = ncfg_netlink_take_seq(&kernel->socket);
	ncfg_buf_init(&message, 0);
	built = ncfg_kernel_build_bond(&message, seq, index, name, op->u.link_create.kind, 1, primary,
	    err, err_size);
	(void)snprintf(doing, sizeof(doing), "take on the %s the bonding module made", name);
	built = built && send_built(kernel, &message, seq, NCFG_OP_LINK_SET_BOND, doing, err,
	    err_size);
	ncfg_buf_free(&message);
	if (!built) {
		ncfg_error_set(err, err_size, "%s; and it could not be taken on as netcfgd's, so it "
		    "is somebody else's", refused);
		return 0;
	}
	ncfg_log_aboutf("apply", name, NCFG_LOG_INFO, "%s was already there, as the bonding "
	    "module makes one when it loads; taken on and set as configured", name);
	return 1;
}

static int create_link(ncfg_kernel_t *kernel, const ncfg_op_t *op, char *err, size_t err_size)
{
	ncfg_ops_newlink_t    link;
	ncfg_interface_kind_t resolved;
	ncfg_kernel_ends_t    ends;
	ncfg_buf_t            message;
	uint32_t              seq;
	int                   built;

	if (op->u.link_create.kind &&
	    op->u.link_create.kind->kind == (int)NCFG_KIND_TUN) {
		return create_tun(kernel, op, err, err_size);
	}
	/* A mesh point is made over nl80211 (10.687), and marked as netcfgd's
	 * the same way as anything else it creates, once the kernel has it. */
	if (op->u.link_create.kind &&
	    op->u.link_create.kind->kind == (int)NCFG_KIND_MESH_POINT) {
		if (!ncfg_kernel_mesh_point_op(op, NULL, err, err_size)) {
			return 0;
		}
		mark_as_ours(kernel, op->u.link_create.name, op->kind);
		return 1;
	}
	if (op->u.link_create.kind && op->u.link_create.kind->kind == (int)NCFG_KIND_RADIO) {
		if (!ncfg_kernel_radio_op(op, err, err_size)) {
			return 0;
		}
		mark_as_ours(kernel, op->u.link_create.name, op->kind);
		return 1;
	}
	/* `ncfg_kernel_newlink_of`, in `kernel_link.c`, and **not a conversion of
	 * this file's own**: the five `link.set_*` ops need the identical nest,
	 * and decision 0057 is about exactly that -- two encoders for one kind is
	 * how the create path and the correct-an-existing path come to disagree
	 * about what a setting is. This file used to hold a private one serving
	 * creation alone. */
	if (op->u.link_create.kind && !ncfg_kernel_tunnel_end(op->u.link_create.kind,
	    kernel->service ? kernel->service->run_dir : NULL, kernel->endpoints, 1, &resolved, &ends,
	    err, err_size)) {
		return 0;
	}
	if (!ncfg_kernel_newlink_of(op->u.link_create.kind ? &resolved : NULL, op->u.link_create.name,
	    resolve_index, NULL, &link, err, err_size)) {
		return 0;
	}
	seq = ncfg_netlink_take_seq(&kernel->socket);
	ncfg_buf_init(&message, 0);
	built = ncfg_ops_create_link(&message, seq, op->u.link_create.name, &link, err, err_size);
	if (built && link.kind == NCFG_OPS_LINK_BOND) {
		char doing[NCFG_ERROR_MAX];
		int  code = 0;

		(void)snprintf(doing, sizeof(doing), "create %s", op->u.link_create.name);
		built = ncfg_kernel_send_reporting(&kernel->socket, &message, seq, &code, doing, err,
		    err_size);
		if (!built && code == EEXIST) {
			built = adopt_bond(kernel, op, err, err_size);
		}
	} else if (built) {
		char doing[NCFG_ERROR_MAX];

		(void)snprintf(doing, sizeof(doing), "create %s", op->u.link_create.name);
		built = send_built(kernel, &message, seq, op->kind, doing, err, err_size);
	}
	ncfg_buf_free(&message);
	if (built) {
		/* After the acknowledgement and never before it: a mark on a link the
		 * kernel refused to create would be aimed at whatever else holds that
		 * name. */
		mark_as_ours(kernel, op->u.link_create.name, op->kind);
	}
	return built;
}

/*
 * The shape every other link op has: resolve the index, build, send.
 *
 * A function pointer rather than nine near-identical blocks, because the three
 * steps are the same three every time and the only thing that differs is the
 * builder -- and nine copies of a send is nine places for one of them to
 * forget to check the acknowledgement.
 */
typedef int (*link_builder_t)(ncfg_buf_t *out, uint32_t seq, uint32_t index,
    const ncfg_op_t *op, char *err, size_t err_size);

static int on_link(ncfg_kernel_t *kernel, const char *name, const ncfg_op_t *op,
    link_builder_t build, const char *doing, char *err, size_t err_size)
{
	ncfg_buf_t message;
	uint32_t   index = index_of(name, err, err_size);
	uint32_t   seq;
	int        ok;

	if (index == 0) {
		return 0;
	}
	seq = ncfg_netlink_take_seq(&kernel->socket);
	ncfg_buf_init(&message, 0);
	ok = build(&message, seq, index, op, err, err_size);
	if (ok) {
		ok = send_built(kernel, &message, seq, op->kind, doing, err, err_size);
	}
	ncfg_buf_free(&message);
	return ok;
}

static int build_delete(ncfg_buf_t *out, uint32_t seq, uint32_t index, const ncfg_op_t *op,
    char *err, size_t err_size)
{
	(void)op;
	return ncfg_ops_delete_link(out, seq, index, err, err_size);
}

static int build_up(ncfg_buf_t *out, uint32_t seq, uint32_t index, const ncfg_op_t *op,
    char *err, size_t err_size)
{
	return ncfg_ops_set_link_up(out, seq, index, op->kind == NCFG_OP_LINK_UP, err, err_size);
}

static int build_mtu(ncfg_buf_t *out, uint32_t seq, uint32_t index, const ncfg_op_t *op,
    char *err, size_t err_size)
{
	ncfg_optint_t mtu;
	uint32_t      narrowed;

	mtu.has = 1;
	mtu.value = op->u.set_mtu.mtu;
	/* Checked rather than cast, which is the port's rule wherever the model's
	 * `int64_t` meets a kernel field: `IFLA_MTU` is a `u32`, and truncating
	 * would set an MTU nobody asked for on an interface that was working. */
	if (!ncfg_ops_narrow(mtu, 0xffffffff, "mtu", &narrowed, err, err_size)) {
		return 0;
	}
	return ncfg_ops_set_link_mtu(out, seq, index, narrowed, err, err_size);
}

static int build_mac(ncfg_buf_t *out, uint32_t seq, uint32_t index, const ncfg_op_t *op,
    char *err, size_t err_size)
{
	uint8_t mac[6];

	if (!op->u.set_mac.mac) {
		ncfg_error_set(err, err_size, "link.set_mac on %s carries no address",
		    op->u.set_mac.name);
		return 0;
	}
	if (!ncfg_ops_parse_mac(op->u.set_mac.mac, mac, err, err_size)) {
		return 0;
	}
	return ncfg_ops_set_link_mac(out, seq, index, mac, err, err_size);
}

static int build_unset_master(ncfg_buf_t *out, uint32_t seq, uint32_t index,
    const ncfg_op_t *op, char *err, size_t err_size)
{
	(void)op;
	/* Zero is how the kernel is told "no master": there is no separate
	 * message for releasing one. */
	return ncfg_ops_set_link_master(out, seq, index, 0, err, err_size);
}

/* The master's index has to be resolved before the builder runs, and a
 * builder takes only the op -- so this one is written out rather than
 * squeezed through `on_link`. */
static int set_master(ncfg_kernel_t *kernel, const ncfg_op_t *op, char *err, size_t err_size)
{
	ncfg_buf_t message;
	uint32_t   index = index_of(op->u.set_master.name, err, err_size);
	uint32_t   master;
	uint32_t   seq;
	int        ok;

	if (index == 0) {
		return 0;
	}
	master = index_of(op->u.set_master.master, err, err_size);
	if (master == 0) {
		return 0;
	}
	seq = ncfg_netlink_take_seq(&kernel->socket);
	ncfg_buf_init(&message, 0);
	ok = ncfg_ops_set_link_master(&message, seq, index, master, err, err_size);
	if (ok) {
		char doing[NCFG_ERROR_MAX];

		(void)snprintf(doing, sizeof(doing), "enslave %s to %s", op->u.set_master.name,
		    op->u.set_master.master);
		ok = send_built(kernel, &message, seq, op->kind, doing, err, err_size);
	}
	ncfg_buf_free(&message);
	return ok;
}

/* A bridge port's isolation (10.912), on the port itself. */
static int set_isolated(ncfg_kernel_t *kernel, const ncfg_op_t *op, char *err,
    size_t err_size)
{
	ncfg_buf_t message;
	uint32_t   index = index_of(op->u.set_isolated.name, err, err_size);
	uint32_t   seq;
	int        ok;

	if (index == 0) {
		return 0;
	}
	seq = ncfg_netlink_take_seq(&kernel->socket);
	ncfg_buf_init(&message, 0);
	ok = ncfg_ops_set_port_isolated(&message, seq, index, op->u.set_isolated.on, err,
	    err_size);
	if (ok) {
		char doing[NCFG_ERROR_MAX];

		(void)snprintf(doing, sizeof(doing), "%s bridge port %s",
		    op->u.set_isolated.on ? "isolate" : "stop isolating", op->u.set_isolated.name);
		ok = send_built(kernel, &message, seq, op->kind, doing, err, err_size);
	}
	ncfg_buf_free(&message);
	return ok;
}

/* ------------------------------------------------------------------------ *
 * Addresses
 * ------------------------------------------------------------------------ */

static int address(ncfg_kernel_t *kernel, const char *iface, const char *cidr, int adding,
    int op_kind, char *err, size_t err_size)
{
	ncfg_address_t parsed;
	ncfg_wire_ip_t ip;
	ncfg_buf_t     message;
	char           doing[NCFG_ERROR_MAX];
	uint32_t       index;
	uint32_t       seq;
	int            ok;

	if (!cidr) {
		ncfg_error_set(err, err_size, "an address action on %s carries no address",
		    iface ? iface : "?");
		return 0;
	}
	if (!ncfg_address_parse(cidr, &parsed, err, err_size)) {
		return 0;
	}
	if (!parsed.has_prefix) {
		/* The kernel needs a prefix length and there is no sensible default:
		 * assuming /32 would put a host route where an operator wrote a
		 * network, and assuming the classful length is forty years out of
		 * date. */
		ncfg_error_set(err, err_size, "%s is not an address with a prefix length", cidr);
		return 0;
	}
	if (!ncfg_ops_ip_from_address(&parsed, &ip, err, err_size)) {
		return 0;
	}
	index = index_of(iface, err, err_size);
	if (index == 0) {
		return 0;
	}
	seq = ncfg_netlink_take_seq(&kernel->socket);
	ncfg_buf_init(&message, 0);
	if (adding) {
		ok = ncfg_ops_add_address(&message, seq, index, &ip, (uint8_t)parsed.prefix,
		    (uint8_t)NCFG_ROUTE_PROTO, err, err_size);
	} else {
		ok = ncfg_ops_del_address(&message, seq, index, &ip, (uint8_t)parsed.prefix, err,
		    err_size);
	}
	if (ok) {
		(void)snprintf(doing, sizeof(doing), "%s %s %s %s", adding ? "add" : "remove", cidr,
		    adding ? "to" : "from", iface);
		ok = send_built(kernel, &message, seq, op_kind, doing, err, err_size);
	}
	ncfg_buf_free(&message);
	return ok;
}

/* ------------------------------------------------------------------------ *
 * Routes
 * ------------------------------------------------------------------------ */

/*
 * The model's route as the wire layer wants it.
 *
 * `default` is the destination with no prefix at all, which is the one
 * spelling the model uses for it: an absent destination and a zero length are
 * what the kernel reads as "everything".
 */
static int route_of(const ncfg_route_t *route, uint32_t index, ncfg_ops_route_t *out,
    char *err, size_t err_size)
{
	memset(out, 0, sizeof(*out));
	out->index = index;
	out->metric = route->metric;
	out->table = route->table;
	out->proto = route->proto;
	out->onlink = route->onlink;
	if (route->destination && strcmp(route->destination, "default") != 0) {
		ncfg_address_t parsed;

		if (!ncfg_address_parse(route->destination, &parsed, err, err_size)) {
			return 0;
		}
		if (!ncfg_ops_ip_from_address(&parsed, &out->destination, err, err_size)) {
			return 0;
		}
		/* A destination written without a length is a host route, which is
		 * what `ip route add 10.0.0.5 via ...` means and what the model
		 * records when an operator writes it that way. */
		out->dst_len = parsed.has_prefix ? (uint8_t)parsed.prefix :
		    (uint8_t)(parsed.is_ipv6 ? 128 : 32);
	}
	if (route->via && !ncfg_wire_ip_parse(route->via, &out->gateway, err, err_size)) {
		return 0;
	}
	if (route->src && !ncfg_wire_ip_parse(route->src, &out->source, err, err_size)) {
		return 0;
	}
	return 1;
}

static int route(ncfg_kernel_t *kernel, const ncfg_op_t *op, int adding, char *err,
    size_t err_size)
{
	const ncfg_route_t *wanted = op->u.route.route;
	ncfg_ops_route_t    spec;
	ncfg_buf_t          message;
	char                doing[NCFG_ERROR_MAX];
	uint32_t            index;
	uint32_t            seq;
	int                 ok;

	if (!wanted) {
		ncfg_error_set(err, err_size, "a route action on %s carries no route",
		    op->u.route.iface ? op->u.route.iface : "?");
		return 0;
	}
	index = index_of(op->u.route.iface, err, err_size);
	if (index == 0) {
		return 0;
	}
	if (!route_of(wanted, index, &spec, err, err_size)) {
		return 0;
	}
	seq = ncfg_netlink_take_seq(&kernel->socket);
	ncfg_buf_init(&message, 0);
	ok = adding ? ncfg_ops_add_route(&message, seq, &spec, err, err_size) :
	    ncfg_ops_del_route(&message, seq, &spec, err, err_size);
	if (ok) {
		(void)snprintf(doing, sizeof(doing), "%s route %s on %s",
		    adding ? "add" : "remove",
		    wanted->destination ? wanted->destination : "default", op->u.route.iface);
		ok = send_built(kernel, &message, seq, op->kind, doing, err, err_size);
	}
	ncfg_buf_free(&message);
	return ok;
}

/* ------------------------------------------------------------------------ *
 * Hooks
 * ------------------------------------------------------------------------ */

static int run_hook(ncfg_kernel_t *kernel, const ncfg_op_t *op, char *err, size_t err_size)
{
	ncfg_hook_ref_t     reference;
	ncfg_hook_env_t     env;
	ncfg_hook_outcome_t outcome;
	size_t              i;

	memset(&reference, 0, sizeof(reference));
	reference.phase = op->u.hook.phase;
	reference.path = (char *)(uintptr_t)(const void *)op->u.hook.path;
	/* The hash is not on the op -- a plan goes to `/run` and over the socket,
	 * and a hash there would restate what the document says -- so it is looked
	 * up in the document the executor was given. Nothing found means nothing to
	 * check against, and `ncfg_hook_run` refuses rather than running whatever
	 * is on disk now. */
	for (i = 0; i < kernel->hook_count; i++) {
		if (kernel->hooks[i].path && op->u.hook.path &&
		    strcmp(kernel->hooks[i].path, op->u.hook.path) == 0) {
			reference.sha256 = kernel->hooks[i].sha256;
			break;
		}
	}

	memset(&env, 0, sizeof(env));
	env.iface = op->u.hook.iface;
	/*
	 * One field on the op, and the phase says which variable a script should
	 * see it in: a `lease` script reads `NCFG_ADDR` because the value is an
	 * address, and a `carrier` script reads `NCFG_REASON` because the value is
	 * `up` or `down`. Putting both variables on both phases would tell a
	 * script to look in a place its own phase never fills.
	 */
	if (op->u.hook.value) {
		if (op->u.hook.phase == NCFG_HOOK_PHASE_LEASE) {
			env.addr = op->u.hook.value;
		} else if (op->u.hook.phase == NCFG_HOOK_PHASE_CARRIER) {
			env.reason = op->u.hook.value;
		}
	}

	outcome = ncfg_hook_run(&reference, &env, err, err_size);
	if (outcome == NCFG_HOOK_VETOED) {
		/* Section 5.2's whole point: you can refuse a bring-up. The sentence
		 * is already in `err`. */
		return 0;
	}
	/*
	 * A `post_*` or event hook failing does not roll anything back. Failing the
	 * plan here would leave the rest of the machine unconfigured because a
	 * logging script exited 1.
	 *
	 * **The sentence is dropped on this path**, and that is the one thing this
	 * port loses relative to the Rust, which logs it. The seam answers 1 or 0
	 * and carries no third channel, and inventing one for a case nothing yet
	 * reads would be a second reporting path to keep in step with the journal.
	 */
	if (outcome == NCFG_HOOK_NOTED && err && err_size) {
		err[0] = '\0';
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * The dispatch
 * ------------------------------------------------------------------------ */

/*
 * The half of a create that the `RTM_NEWLINK` does not carry.
 *
 * **Two kinds are not configured by the message that creates them**, and for
 * opposite reasons:
 *
 *   * a **WireGuard** device cannot be -- its key, port, mark and peers go
 *     over generic netlink, and `RTM_NEWLINK` has nowhere to put them. A
 *     create that stopped at the link left a tunnel up, addressed and carrying
 *     nothing;
 *   * a **bridge** deliberately is not. The kernel would take `IFLA_INFO_DATA`
 *     there, and 0057 says not to use it: correcting an existing bridge has to
 *     be a separate `RTM_NEWLINK` anyway, and one path rather than two is what
 *     stops the two cases drifting apart. `kernel_link.c` says the same thing
 *     where it builds the bare link. This port took the first half of that
 *     decision and not the second, so every bridge it made came up on the
 *     kernel's defaults -- forward delay 15s, hello time 2s, priority 32768,
 *     STP off -- whatever the document said, and the apply reported `ok`.
 *
 * Every other kind rides along in the create message and is checked against
 * the Rust on a real kernel by `tests/live/c_link_settings.sh`; bond and vxlan
 * were confirmed identical when this was found.
 *
 * **There is no `link.set_bridge` in a plan that creates a bridge**, in either
 * implementation, for the same reason there is no `wg.set_device` in one that
 * creates a tunnel: a create carries its whole configuration, and the two
 * `link.set_*` ops exist to *correct* a device that is already there. So this
 * is where the settings have to be applied, and nowhere else was reaching it.
 *
 * A failure here is the create's failure, which is the Rust's behaviour: the
 * link is already there and is left there, the journal says which action
 * stopped, and a confirm window is the machinery for a change that went in
 * half-way. Inventing a rollback the plan did not ask for is not this arm's
 * to do.
 */
static int finish_create(const ncfg_kernel_world_t *world, const ncfg_op_t *create, char *err,
    size_t err_size)
{
	const ncfg_interface_kind_t *kind = create->u.link_create.kind;
	const char                  *name = create->u.link_create.name;
	ncfg_op_t                    op;

	if (!ncfg_kernel_wg_configure_new(world, name, kind, err, err_size)) {
		return 0;
	}
	if (!ncfg_kernel_xfrm_report_dir(world->run_dir, name, kind, NULL, err, err_size)) {
		return 0;
	}
	if (!kind || kind->kind != (int)NCFG_KIND_BRIDGE) {
		return 1;
	}
	/* The correcting arm, given the op it already knows how to carry out --
	 * it reads the settings out of the document being applied, which is where
	 * a `link.set_bridge` gets them from too. A second encoder here is
	 * exactly what 0057 is about. */
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_LINK_SET_BRIDGE;
	op.u.named.name = name;
	return ncfg_kernel_link_kind_op(world, &op, err, err_size);
}

static int execute(void *state, const ncfg_op_t *op, char *err, size_t err_size)
{
	ncfg_kernel_t      *kernel = state;
	ncfg_kernel_world_t world;

	if (!kernel || !op) {
		ncfg_error_set(err, err_size, "there is no executor or no op");
		return 0;
	}
	/* Asked first, and once. An op this build cannot carry out is refused with
	 * the sentence that names it rather than falling through to a `default`
	 * that would report success for work nobody did. */
	if (!ncfg_apply_supported(op, err, err_size)) {
		return 0;
	}
	memset(&world, 0, sizeof(world));
	world.socket = &kernel->socket;
	world.document = kernel->document;
	world.secrets = kernel->secrets;
	/* The service context's, because that is where `/run` is written down for
	 * this executor. NULL where none was installed, which means the WireGuard
	 * arm writes no record -- see `ncfg_kernel_world_t`. */
	world.run_dir = kernel->service ? kernel->service->run_dir : NULL;
	world.resolve = resolve_index;
	world.endpoints = kernel->endpoints;
	switch ((ncfg_op_kind_t)op->kind) {
	case NCFG_OP_LINK_CREATE:
		if (!create_link(kernel, op, err, err_size)) {
			return 0;
		}
		return finish_create(&world, op, err, err_size);
	case NCFG_OP_LINK_DELETE:
		/* **A mac80211 interface has no rtnetlink delete** (10.687), and the
		 * only one netcfgd deletes is a mesh point it made -- a link is only
		 * ever deleted here once ownership said it was netcfgd's. So a link
		 * with a `phy80211` goes to nl80211. */
		if (wireless_link(op->u.named.name)) {
			if (!ncfg_kernel_mesh_point_op(NULL, op->u.named.name, err, err_size)) {
				return 0;
			}
		} else if (!on_link(kernel, op->u.named.name, op, build_delete, "delete the link",
		    err, err_size)) {
			return 0;
		}
		/* **After the kernel took the link, and only then.** The two
		 * WireGuard records say "netcfgd configured this device"; their
		 * absence says it did not, and that absence is what the observer
		 * reads -- so a record left behind describes a device that has gone,
		 * and a record removed ahead of a delete that failed describes a live
		 * one as unconfigured. `kernel_internal.h` has the case that bites. */
		ncfg_kernel_wg_forget_records(world.run_dir, op->u.named.name);
		return 1;
	case NCFG_OP_LINK_UP:
		return on_link(kernel, op->u.named.name, op, build_up, "bring the link up", err,
		    err_size);
	case NCFG_OP_LINK_DOWN:
		return on_link(kernel, op->u.named.name, op, build_up, "take the link down", err,
		    err_size);
	case NCFG_OP_LINK_SET_MTU:
		return on_link(kernel, op->u.set_mtu.name, op, build_mtu, "set the mtu", err,
		    err_size);
	case NCFG_OP_LINK_SET_MAC:
		return on_link(kernel, op->u.set_mac.name, op, build_mac, "set the mac", err,
		    err_size);
	case NCFG_OP_LINK_UNSET_MASTER:
		return on_link(kernel, op->u.named.name, op, build_unset_master, "release the link",
		    err, err_size);
	case NCFG_OP_LINK_SET_MASTER:
		return set_master(kernel, op, err, err_size);
	case NCFG_OP_LINK_SET_ISOLATED:
		return set_isolated(kernel, op, err, err_size);
	case NCFG_OP_ADDR_ADD:
		return address(kernel, op->u.addr_add.iface, op->u.addr_add.addr, 1, op->kind,
		    err, err_size);
	case NCFG_OP_ADDR_DEL:
		if (kernel->service && op->u.addr_del.addr && !strchr(op->u.addr_del.addr, ':')) {
			ncfg_service_keep_secondaries(kernel->service->proc_root, op->u.addr_del.iface);
		}
		return address(kernel, op->u.addr_del.iface, op->u.addr_del.addr, 0, op->kind,
		    err, err_size);
	case NCFG_OP_ROUTE_ADD:
		return route(kernel, op, 1, err, err_size);
	case NCFG_OP_ROUTE_DEL:
		return route(kernel, op, 0, err, err_size);
	case NCFG_OP_HOOK_RUN:
		return run_hook(kernel, op, err, err_size);
	/* Markers. `ncfg_apply_supported` says why doing nothing is right. */
	case NCFG_OP_COMMIT_ARM:
	case NCFG_OP_COMMIT_CONFIRM:
	case NCFG_OP_COMMIT_REVERT:
		return 1;
	/*
	 * The fourteen that change a machine by other means. One arm each rather
	 * than a shared one, because `-Wswitch` only earns its keep if every op is
	 * written out -- and `ncfg_service_execute` is the same dispatch again, so
	 * a shared arm here would hide which of them this file believes it hands
	 * over. `service` may be NULL, which that call refuses by name.
	 */
	case NCFG_OP_BACKEND_START:
	case NCFG_OP_BACKEND_STOP:
	case NCFG_OP_BACKEND_RELOAD:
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
		return ncfg_service_execute(kernel->service, op, err, err_size);
	/*
	 * The eighteen that are netlink but not this file's. `kernel_internal.h`
	 * says why they are split off: what each of them gets wrong is the bytes,
	 * so each is a builder a test drives and an arm that sends what it built.
	 * One `world` for all of them, filled once below.
	 */
	case NCFG_OP_LINK_SET_BOND:
	case NCFG_OP_LINK_SET_BRIDGE:
	case NCFG_OP_LINK_SET_MACVLAN:
	case NCFG_OP_LINK_SET_TUNNEL:
	case NCFG_OP_LINK_SET_VXLAN:
		return ncfg_kernel_link_kind_op(&world, op, err, err_size);
	case NCFG_OP_SWCONFIG_SET:
		return ncfg_kernel_swconfig_op(&world, op, err, err_size);
	case NCFG_OP_MANAGED_SWITCH_SET:
		return ncfg_kernel_managed_switch_op(&world, op, err, err_size);
	case NCFG_OP_UNIFI_SET:
	case NCFG_OP_UNIFI_DELETE:
		return ncfg_kernel_unifi_op(&world, op, err, err_size);
	case NCFG_OP_LINK_SET_IPV6_TOKEN:
		return ncfg_kernel_token_op(&world, op, err, err_size);
	case NCFG_OP_BRIDGE_VLAN_ADD:
		return ncfg_kernel_bridge_vlan_op(&world, op, 1, err, err_size);
	case NCFG_OP_BRIDGE_VLAN_DEL:
		return ncfg_kernel_bridge_vlan_op(&world, op, 0, err, err_size);
	case NCFG_OP_WG_SET_DEVICE:
	case NCFG_OP_WG_SET_PEERS:
		return ncfg_kernel_wg_op(&world, op, err, err_size);
	case NCFG_OP_LINK_SET_OFFLOADS:
		return ncfg_kernel_offloads_op(&world, op, err, err_size);
	case NCFG_OP_LINK_SET_LINK_MODES:
		return ncfg_kernel_link_modes_op(&world, op, err, err_size);
	case NCFG_OP_LINK_SET_RINGS:
		return ncfg_kernel_rings_op(&world, op, err, err_size);
	case NCFG_OP_LINK_SET_WOL:
		return ncfg_kernel_wol_op(&world, op, err, err_size);
	case NCFG_OP_LINK_SET_WDS:
	case NCFG_OP_WIFI_SET_POWER_SAVE:
		return ncfg_kernel_wds_op(&world, op, err, err_size);
	case NCFG_OP_WIFI_JOIN:
	case NCFG_OP_WIFI_SCAN:
		return ncfg_kernel_join_op(&world, op, err, err_size);

	case NCFG_OP_RULE_ADD:
		return ncfg_kernel_rule_op(&world, op, 1, err, err_size);
	case NCFG_OP_RULE_DEL:
		return ncfg_kernel_rule_op(&world, op, 0, err, err_size);
	case NCFG_OP_QDISC_SET:
	case NCFG_OP_QDISC_RESET:
		return ncfg_kernel_qdisc_op(&world, op, err, err_size);
	case NCFG_OP_INGRESS_REDIRECT:
		return ncfg_kernel_ingress_op(&world, op, 1, err, err_size);
	case NCFG_OP_INGRESS_REDIRECT_CLEAR:
		return ncfg_kernel_ingress_op(&world, op, 0, err, err_size);
	case NCFG_OP_NFTABLES_REPLACE:
		return ncfg_kernel_nat_op(&world, op, err, err_size);
	}
	ncfg_error_set(err, err_size,
	    "%s passed the list of what this build executes and reached no arm; "
	    "that is a defect in the executor, not in the plan", ncfg_op_name(op));
	return 0;
}

/*
 * Whether an action's credentials are stored, asked before anything runs
 * (10.796). Only the ops that take a credential from the store, and each the
 * way the op itself resolves it, so a "ready" here is the op's own answer
 * given early: an access point's passphrase and roaming key as hostapd's
 * start reads them, a radio's networks through `ncfg_supplicant_settings`,
 * which resolves every credential and keeps none. A network named by a scan
 * rather than written has no name to check without one and is left to the op.
 * Nothing to ask with -- no service, document or resolver -- is ready: the op
 * then says what it lacks, as it always has.
 */
static int ready(void *state, const ncfg_op_t *op, char *err, size_t err_size)
{
	const ncfg_kernel_t   *kernel = state;
	const ncfg_service_t  *service = kernel ? kernel->service : NULL;
	const ncfg_document_t *document = service ? service->document : NULL;
	size_t                 at;

	/* The WireGuard arm's own document and resolver, as `execute` hands them
	 * to it -- not the service's, which a WireGuard op does not read. */
	if (kernel && (op->kind == NCFG_OP_WG_SET_DEVICE || op->kind == NCFG_OP_WG_SET_PEERS ||
	    op->kind == NCFG_OP_LINK_CREATE)) {
		return ncfg_kernel_wg_ready(op, kernel->document, kernel->secrets, err, err_size);
	}
	/*
	 * A tunnel's and a PPPoE session's credentials were resolved when this
	 * executor was opened, and one that could not be has no entry
	 * (`ncfg_service_session_t`); the start would refuse it by name when its
	 * turn came, after whatever went before it. The same refusal, asked first.
	 */
	if (service && op->kind == NCFG_OP_BACKEND_START && op->u.backend.iface &&
	    (op->u.backend.kind == NCFG_BACKEND_OPENVPN || op->u.backend.kind == NCFG_BACKEND_PPPOE ||
	    op->u.backend.kind == NCFG_BACKEND_OPENCONNECT)) {
		int openvpn = op->u.backend.kind != NCFG_BACKEND_PPPOE;
		size_t count = openvpn ? service->tunnel_count : service->session_count;

		for (at = 0; at < count; at++) {
			const char *iface = openvpn ? service->tunnels[at].iface : service->sessions[at].iface;

			if (iface && strcmp(iface, op->u.backend.iface) == 0) {
				return 1;
			}
		}
		ncfg_error_set(err, err_size, "the %s on %s has no credentials this executor could "
		    "read; the log says which secret", openvpn ? "VPN tunnel" : "pppoe session",
		    op->u.backend.iface);
		return 0;
	}
	if (!document || !service->secrets) {
		return 1;
	}
	if (op->kind == NCFG_OP_BACKEND_START && op->u.backend.kind == NCFG_BACKEND_ACCESS_POINT &&
	    op->u.backend.iface) {
		for (at = 0; at < document->access_point_count; at++) {
			const ncfg_access_point_t *point = &document->access_points[at];
			char                       why[NCFG_ERROR_MAX];
			ncfg_secret_t             *secret;

			if (!point->device || strcmp(point->device, op->u.backend.iface) != 0) {
				continue;
			}
			if (point->security.kind == NCFG_SECURITY_PSK ||
			    point->security.kind == NCFG_SECURITY_RADIUS) {
				why[0] = '\0';
				secret = ncfg_secret_resolve(service->secrets,
				    point->security.kind == NCFG_SECURITY_PSK ?
				        &point->security.psk.passphrase : &point->security.radius.secret,
				    NULL, why, sizeof(why));
				if (!secret) {
					ncfg_error_set(err, err_size, "access point `%s`: %s",
					    point->id ? point->id : "", why);
					return 0;
				}
				ncfg_secret_free(secret);
			}
			/* A `login`'s certificates, which FreeRADIUS is given before
			 * hostapd starts (10.954, 10.956). */
			if (point->security.kind == NCFG_SECURITY_LOGIN) {
				const ncfg_secret_ref_t *needed[] = { &point->security.radius.certificate,
					point->security.radius.client_ca };
				size_t                   one;

				for (one = 0; one < sizeof(needed) / sizeof(needed[0]) && needed[one]; one++) {
					why[0] = '\0';
					secret = ncfg_secret_resolve(service->secrets, needed[one], NULL, why,
					    sizeof(why));
					if (!secret) {
						ncfg_error_set(err, err_size, "access point `%s`: %s",
						    point->id ? point->id : "", why);
						return 0;
					}
					ncfg_secret_free(secret);
				}
			}
			if (point->roaming_key && point->fast_roaming) {
				why[0] = '\0';
				secret = ncfg_secret_resolve(service->secrets, point->roaming_key, NULL, why,
				    sizeof(why));
				if (!secret) {
					ncfg_error_set(err, err_size, "access point `%s`: %s",
					    point->id ? point->id : "", why);
					return 0;
				}
				ncfg_secret_free(secret);
			}
			/* Each of its own passwords too (10.935), before anything runs. */
			for (size_t key = 0; key < point->key_count; key++) {
				why[0] = '\0';
				secret = ncfg_secret_resolve(service->secrets, &point->keys[key].passphrase,
				    NULL, why, sizeof(why));
				if (!secret) {
					ncfg_error_set(err, err_size, "access point `%s` key `%s`: %s",
					    point->id ? point->id : "", point->keys[key].name, why);
					return 0;
				}
				ncfg_secret_free(secret);
			}
		}
		return 1;
	}
	if (op->kind == NCFG_OP_WIFI_SET_PROFILES) {
		/* A wired 802.1X port and a radio given to a mesh are configured
		 * from their own block and never read the networks, so asking about
		 * the networks would hold them back for nothing; their op says what
		 * it lacks, as it always has. */
		if (!op->u.set_profiles.device ||
		    ncfg_service_dot1x_on(document, op->u.set_profiles.device) ||
		    ncfg_document_mesh(document, op->u.set_profiles.device)) {
			return 1;
		}
		for (at = 0; at < document->network_count; at++) {
			const ncfg_wifi_network_t  *network = &document->networks[at];
			ncfg_supplicant_settings_t  settings;
			char                        why[NCFG_ERROR_MAX];

			if (!network->ssid.has) {
				continue;
			}
			memset(&settings, 0, sizeof(settings));
			why[0] = '\0';
			if (!ncfg_supplicant_settings(network, NULL, 0, service->secrets, &settings, why,
			    sizeof(why))) {
				ncfg_supplicant_settings_free(&settings);
				ncfg_error_set(err, err_size, "could not give `%s` to %s: %s",
				    network->id ? network->id : "?",
				    op->u.set_profiles.device ? op->u.set_profiles.device : "?", why);
				return 0;
			}
			ncfg_supplicant_settings_free(&settings);
		}
	}
	return 1;
}

void ncfg_kernel_set_service(ncfg_kernel_t *kernel, const ncfg_service_t *service)
{
	if (kernel) {
		kernel->service = service;
	}
}

void ncfg_kernel_executor(ncfg_kernel_t *kernel, ncfg_executor_t *out)
{
	if (!out) {
		return;
	}
	out->state = kernel;
	out->execute = execute;
	out->ready = ready;
}
