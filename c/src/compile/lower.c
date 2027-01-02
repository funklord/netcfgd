/*
 * lower.c -- turning what was written into what it means.
 *
 * The walk over the merged blocks, the three passes that can only run once
 * every block has been read, and the pipeline `ncfg_compile` is.
 *
 * **Every diagnostic here can point at the text that caused it**, which is why
 * the AST carries spans rather than being lowered as it is parsed. The three
 * end passes are the exception worth naming: a bridge's member, a linkset's
 * member and the device an ingress shaper needs may each be declared later in
 * the file, or in a drop-in that has not been reached yet, so they are checked
 * afterwards -- against the span of the block that mentioned them, never the
 * top of a file.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lower_internal.h"

#include "ncfg/base.h"
#include "ncfg/value.h"

/*
 * The longest interface name the kernel will take.
 *
 * `IFNAMSIZ` is 16 including the terminator, so 15 characters.
 */
#define IFNAMSIZ_MAX 15

/*
 * How far a linkset may reach through other linksets before this gives up.
 *
 * The cycle walk terminates on its own -- a name already on the path is the
 * cycle it is looking for -- so the depth is bounded by the number of distinct
 * sets. That is a bound on paper and not one on this stack: nothing limits how
 * many blocks a file may have, and a configuration is something an unprivileged
 * edit can produce on a daemon that re-reads its directory whenever anything in
 * it changes. Sixty-four is far past any real composition of link groups.
 */
#define LINKSET_CHAIN_MAX 64

/* Where a block was, for the checks that run after every block has been
 * read. Three passes need the same three fields, so they share one. */
typedef struct {
	char       *name;
	char       *other;
	ncfg_span_t span;
	const char *source;
} deferred_t;

static void deferred_free(deferred_t *list, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		free(list[i].name);
		free(list[i].other);
	}
	free(list);
}

/* ------------------------------------------------------------------------ *
 * The refusing hook sink
 * ------------------------------------------------------------------------ */

static int refuse_hook(void *state, int phase, const char *owner, const char *body,
    size_t body_length, ncfg_hook_ref_t *out, char *err, size_t err_size)
{
	(void)state;
	(void)phase;
	(void)owner;
	(void)body;
	(void)body_length;
	(void)out;
	ncfg_error_set(err, err_size, "this caller cannot accept hooks");
	return 0;
}

const ncfg_hook_sink_t *ncfg_hook_sink_refusing(void)
{
	static const ncfg_hook_sink_t sink = { refuse_hook, NULL };

	return &sink;
}

/* ------------------------------------------------------------------------ *
 * Looking things up in a half-built document
 * ------------------------------------------------------------------------ */

/*
 * Whether the document already declares something by this name.
 *
 * **Devices as well as interfaces.** 0155 pass 1a made `device` the block that
 * declares a link, so a check that read only `interfaces` could not see the
 * spelling an operator now reaches for.
 */
static int declares(const ncfg_document_t *document, const char *name)
{
	size_t i;

	for (i = 0; i < document->interface_count; i++) {
		if (strcmp(document->interfaces[i].name, name) == 0) {
			return 1;
		}
	}
	for (i = 0; i < document->device_count; i++) {
		if (strcmp(document->devices[i].name, name) == 0) {
			return 1;
		}
	}
	return 0;
}

static const ncfg_linkset_t *find_linkset(const ncfg_document_t *document, const char *name)
{
	size_t i;

	for (i = 0; i < document->linkset_count; i++) {
		if (strcmp(document->linksets[i].name, name) == 0) {
			return &document->linksets[i];
		}
	}
	return NULL;
}

/* Whether a linkset member names something this document describes. */
static int resolves(const ncfg_document_t *document, const char *name)
{
	size_t i;

	if (declares(document, name)) {
		return 1;
	}
	for (i = 0; i < document->network_count; i++) {
		if (strcmp(document->networks[i].id, name) == 0) {
			return 1;
		}
	}
	return find_linkset(document, name) != NULL;
}

/* A fresh device with the defaults an unwritten one gets. */
static ncfg_device_t *push_device(ncfg_lower_ctx_t *ctx, const char *name)
{
	ncfg_device_t *device = ncfg_push(ctx, &ctx->document->devices, &ctx->document->device_count,
	    sizeof(*ctx->document->devices));

	if (!device) {
		return NULL;
	}
	device->name = ncfg_dup(ctx, name);
	device->managed = 1;
	device->on_unmanage = NCFG_ON_UNMANAGE_LEAVE;
	device->kind.kind = NCFG_KIND_PHYSICAL;
	return device;
}

/* ------------------------------------------------------------------------ *
 * Membership
 * ------------------------------------------------------------------------ */

/*
 * Turn `bridge { members = ... }` into `master` on each member.
 *
 * Membership can be written from either end -- the master listing its members
 * or a member naming its master -- and the model holds only the second, since
 * that is the direction the kernel works in and the direction the planner
 * reads. Before this existed the `members` list was accepted and ignored: a
 * bridge would be created empty and the apply would report success, which is
 * the worst way for a feature to be missing.
 */
static void expand_members(ncfg_lower_ctx_t *ctx, const deferred_t *memberships, size_t count)
{
	ncfg_document_t *document = ctx->document;
	size_t           i;
	size_t           at;

	for (i = 0; i < count; i++) {
		const char    *member = memberships[i].name;
		const char    *master = memberships[i].other;
		ncfg_device_t *existing = NULL;

		ctx->source = memberships[i].source;
		if (strcmp(member, master) == 0) {
			ncfg_diag(ctx, memberships[i].span, "`%s` lists itself as a member", master);
			continue;
		}
		for (at = 0; at < document->device_count; at++) {
			if (strcmp(document->devices[at].name, member) == 0) {
				existing = &document->devices[at];
				break;
			}
		}
		if (existing) {
			if (!existing->master) {
				existing->master = ncfg_dup(ctx, master);
			} else if (strcmp(existing->master, master) != 0) {
				/* Said twice, differently. One of them is wrong and guessing
				 * which would put an interface in the wrong bridge. Said twice
				 * consistently is harmless, and common in a config assembled
				 * from drop-ins. */
				ncfg_diag(ctx, memberships[i].span,
				    "`%s` is listed as a member of `%s` but has `master = \"%s\"`: a device "
				    "has one master; remove one of the two", member, master,
				    existing->master);
			}
			continue;
		}
		/*
		 * A member with no `device` block of its own. Creating one is what
		 * makes `bridge { members = "eth0 eth1" }` work on its own, which is
		 * the shape design section 3.2 uses and the shape somebody converting
		 * from another tool will write.
		 *
		 * A device rather than an interface since 0155 pass 1b: a bridge port
		 * has no address of its own, so what a member needs is exactly the
		 * device half.
		 */
		{
			ncfg_device_t *fresh = push_device(ctx, member);

			if (fresh) {
				fresh->master = ncfg_dup(ctx, master);
			}
		}
	}
}

/* ------------------------------------------------------------------------ *
 * A laptop's cable and wifi, in one word (10.1040)
 * ------------------------------------------------------------------------ */

/*
 * WHY A WORD AND NOT A PROFILE OF BLOCKS
 *   The holder asked for the three ways a laptop uses its cable and its wifi
 *   as profiles that ship and cannot be deleted. A shipped profile cannot name
 *   this machine's interfaces -- the reason `offline` was the only one that
 *   shipped -- so it says one host-wide word and this expands it against the
 *   document, as `networking = "off"` is expanded: a radio is an interface
 *   whose device has a `wifi` block; a cable is any other plain interface
 *   taking an address by DHCP or SLAAC.
 *
 *   **Never on a machine that routes for others**, for 10.1038's reasons: a
 *   set withholds a LAN port's routes, a bond takes its address, and NAT stays
 *   on the interface it is set on. Refused here, so a profile chosen on a
 *   router is refused at selection with the reason.
 */

static ncfg_device_t *device_called(ncfg_document_t *document, const char *name)
{
	size_t at;

	for (at = 0; at < document->device_count; at++) {
		if (document->devices[at].name && strcmp(document->devices[at].name, name) == 0) {
			return &document->devices[at];
		}
	}
	return NULL;
}

static int takes_a_lease(const ncfg_interface_t *interface)
{
	size_t at;
	int    leased = 0;

	for (at = 0; at < interface->addressing_count; at++) {
		switch (interface->addressing[at].kind) {
		case NCFG_ADDRESS_SOURCE_DHCP4:
		case NCFG_ADDRESS_SOURCE_DHCP6:
		case NCFG_ADDRESS_SOURCE_SLAAC:
			leased = 1;
			break;
		case NCFG_ADDRESS_SOURCE_STATIC:
		case NCFG_ADDRESS_SOURCE_DELEGATED:
			return 0;
		default:
			break;
		}
	}
	return leased;
}

static int is_radio_of(ncfg_document_t *document, const ncfg_interface_t *interface)
{
	const ncfg_device_t *device = device_called(document, interface->name);

	return device && device->managed && device->wifi && !device->master;
}

static int is_cable_of(ncfg_document_t *document, const ncfg_interface_t *interface)
{
	const ncfg_device_t *device = device_called(document, interface->name);

	if (strcmp(interface->name, "lo") == 0 || !interface->enabled || is_radio_of(document,
	        interface)) {
		return 0;
	}
	if (device && (!device->managed || device->master || device->wifi ||
	        device->kind.kind != (int)NCFG_KIND_PHYSICAL)) {
		return 0;
	}
	return takes_a_lease(interface);
}

/* What makes this machine one that routes for others, or NULL. */
static const char *routes_for_others(const ncfg_document_t *document, const char **named)
{
	size_t at;

	*named = NULL;
	for (at = 0; at < document->interface_count; at++) {
		const ncfg_interface_t *interface = &document->interfaces[at];

		*named = interface->name;
		if (interface->forwarding.has && interface->forwarding.value) {
			return "forwards";
		}
		if ((interface->nat.has && interface->nat.value) || interface->nat_address) {
			return "translates addresses (nat)";
		}
		if (interface->dhcp_server) {
			return "serves DHCP";
		}
		if (interface->advertise) {
			return "sends router advertisements";
		}
		if (interface->port_forward_count > 0u) {
			return "forwards ports";
		}
	}
	for (at = 0; at < document->device_count; at++) {
		*named = document->devices[at].name;
		if (document->devices[at].kind.kind == (int)NCFG_KIND_BRIDGE) {
			return "is a bridge";
		}
		if (document->devices[at].kind.kind == (int)NCFG_KIND_BOND) {
			return "is a bond already";
		}
	}
	*named = NULL;
	if (document->globals.upnp) {
		return "answers UPnP";
	}
	if (document->access_point_count > 0u) {
		return "is an access point";
	}
	if (document->mesh_count > 0u) {
		return "is a mesh node";
	}
	return NULL;
}

static void drop_uplink_set(ncfg_document_t *document)
{
	size_t at;

	for (at = 0; at < document->linkset_count; at++) {
		ncfg_linkset_t *set = &document->linksets[at];

		if (!set->name || strcmp(set->name, NCFG_LINKSET_UPLINK) != 0) {
			continue;
		}
		ncfg_strings_free(set->members, set->member_count);
		free(set->name);
		memmove(set, set + 1, (document->linkset_count - at - 1u) * sizeof(*set));
		document->linkset_count--;
		return;
	}
}

/* Indices, cables by rank then name, radios by name. Not pointers: the
 * interface array grows below, and a pointer into it would not survive. */
static size_t collect(ncfg_document_t *document, int radios, size_t *out, size_t most)
{
	size_t count = 0;
	size_t at;

	for (at = 0; at < document->interface_count && count < most; at++) {
		const ncfg_interface_t *interface = &document->interfaces[at];

		if (radios ? is_radio_of(document, interface) : is_cable_of(document, interface)) {
			out[count++] = at;
		}
	}
	for (at = 1; at < count; at++) {
		size_t hold = out[at];
		size_t step = at;

		while (step > 0) {
			const ncfg_interface_t *left = &document->interfaces[out[step - 1u]];
			const ncfg_interface_t *right = &document->interfaces[hold];
			int64_t left_rank = left->preference.has ? left->preference.value : 0;
			int64_t right_rank = right->preference.has ? right->preference.value : 0;

			if ((radios || left_rank == right_rank) ? strcmp(left->name, right->name) <= 0
			    : left_rank < right_rank) {
				break;
			}
			out[step] = out[step - 1u];
			step--;
		}
		out[step] = hold;
	}
	return count;
}

static void expand_cable_and_wifi(ncfg_lower_ctx_t *ctx)
{
	ncfg_document_t *document = ctx->document;
	size_t           cables[16];
	size_t           radios[16];
	size_t           cable_count;
	size_t           radio_count;
	const char      *named;
	const char      *why;
	size_t           at;

	if (ctx->cable_and_wifi == NCFG_CABLE_AND_WIFI_UNSAID) {
		return;
	}
	ctx->source = ctx->cable_and_wifi_source;
	if (ctx->cable_and_wifi == NCFG_CABLE_AND_WIFI_ANY) {
		/* Both up and the metrics deciding is what a machine with no set
		 * does; the word takes away the set activation may have written. */
		drop_uplink_set(document);
		return;
	}
	why = routes_for_others(document, &named);
	if (why) {
		ncfg_diag(ctx, ctx->cable_and_wifi_span, "this machine routes for others -- %s%s%s -- "
		    "so `cable_and_wifi` cannot be used here: a set would withhold the routes of the "
		    "links it did not choose and a bond would take their addresses, while NAT stays on "
		    "the interface it is set on", named ? named : "", named ? " " : "", why);
		return;
	}
	cable_count = collect(document, 0, cables, sizeof(cables) / sizeof(cables[0]));
	radio_count = collect(document, 1, radios, sizeof(radios) / sizeof(radios[0]));
	if (cable_count == 0u || radio_count == 0u) {
		ncfg_diag(ctx, ctx->cable_and_wifi_span, "`cable_and_wifi` needs a cable and a radio this "
		    "machine takes an address on by DHCP, and it has %s: `ncfg wifi add` takes a radio "
		    "on, and `ncfg draft write` writes a cable", cable_count == 0u ?
		    (radio_count == 0u ? "neither" : "no cable") : "no radio");
		return;
	}
	drop_uplink_set(document);

	if (ctx->cable_and_wifi == NCFG_CABLE_AND_WIFI_SWITCH) {
		ncfg_linkset_t *set;

		for (at = 0; at < radio_count; at++) {
			ncfg_interface_t *radio = &document->interfaces[radios[at]];

			if (!radio->preference.has) {
				radio->preference.has = 1;
				radio->preference.value = NCFG_RADIO_PREFERENCE;
			}
		}
		set = ncfg_push(ctx, &document->linksets, &document->linkset_count, sizeof(*set));
		if (!set) {
			return;
		}
		set->name = ncfg_dup(ctx, NCFG_LINKSET_UPLINK);
		for (at = 0; at < cable_count + radio_count; at++) {
			size_t index = at < cable_count ? cables[at] : radios[at - cable_count];

			(void)ncfg_push_string(ctx, &set->members, &set->member_count,
			    document->interfaces[index].name);
		}
		return;
	}

	/* The bond. Its address is the first cable's, moved rather than copied,
	 * and every member takes none of its own. */
	{
		ncfg_interface_t  bond_interface;
		ncfg_interface_t *slot;
		ncfg_device_t    *bond;
		char             *members[32];
		size_t            member_count = 0;

		if (device_called(document, "bond0")) {
			ncfg_diag(ctx, ctx->cable_and_wifi_span, "`cable_and_wifi = \"bond\"` makes "
			    "`bond0`, and this machine already has a device by that name");
			return;
		}
		for (at = 0; at < document->interface_count; at++) {
			if (strcmp(document->interfaces[at].name, "bond0") == 0) {
				ncfg_diag(ctx, ctx->cable_and_wifi_span, "`cable_and_wifi = \"bond\"` "
				    "makes `bond0`, and an `interface bond0` is already written");
				return;
			}
		}
		memset(&bond_interface, 0, sizeof(bond_interface));
		bond_interface.name = ncfg_dup(ctx, "bond0");
		bond_interface.enabled = 1;
		{
			ncfg_interface_t *first = &document->interfaces[cables[0]];

			bond_interface.addressing = first->addressing;
			bond_interface.addressing_count = first->addressing_count;
			bond_interface.dns = first->dns;
			first->addressing = NULL;
			first->addressing_count = 0;
			first->dns = NULL;
		}
		for (at = 0; at < cable_count + radio_count; at++) {
			size_t index = at < cable_count ? cables[at] : radios[at - cable_count];

			ncfg_interface_drop_addressing(&document->interfaces[index]);
			members[member_count++] = ncfg_dup(ctx, document->interfaces[index].name);
		}
		slot = ncfg_push(ctx, &document->interfaces, &document->interface_count,
		    sizeof(*slot));
		if (slot) {
			*slot = bond_interface;
		} else {
			free(bond_interface.name);
			ncfg_interface_drop_addressing(&bond_interface);
		}
		/* The members' devices first and the bond's last: pushing a device can
		 * move the array, and a pointer to the bond taken before would not
		 * survive a member's device being made after it. */
		for (at = 0; at < member_count; at++) {
			ncfg_device_t *member = device_called(document, members[at]);

			if (!member) {
				member = push_device(ctx, members[at]);
			}
			if (member && !member->master) {
				member->master = ncfg_dup(ctx, "bond0");
			}
		}
		bond = push_device(ctx, "bond0");
		if (!bond) {
			for (at = 0; at < member_count; at++) {
				free(members[at]);
			}
			return;
		}
		/* Declared, so the renderer writes it: the word is consumed, and a
		 * rendering that left the bond out would recompile to another
		 * machine. */
		bond->declared = 1;
		bond->kind.kind = NCFG_KIND_BOND;
		bond->kind.bond.mode = NCFG_BOND_MODE_ACTIVE_BACKUP;
		bond->kind.bond.miimon.has = 1;
		bond->kind.bond.miimon.value = 100;
		bond->kind.bond.primary = ncfg_dup(ctx, members[0]);
		for (at = 0; at < member_count; at++) {
			(void)ncfg_push_string_owned(ctx, &bond->kind.bond.members,
			    &bond->kind.bond.member_count, members[at]);
		}
	}
}

/* ------------------------------------------------------------------------ *
 * Ingress shaping
 * ------------------------------------------------------------------------ */

/*
 * Turn `ingress_bandwidth` into an `ifb` device plus a redirect.
 *
 * The kernel cannot queue traffic on the way in, because by the time it can be
 * classified it has already arrived. The standard answer -- and the only one
 * -- is to redirect it onto an intermediate device, where it becomes egress
 * and can be shaped like anything else.
 *
 * Synthesised here rather than built at apply time so that the whole thing is
 * in the document: `ncfg plan` names the device it will create, teardown goes
 * through the ordinary link machinery, and nothing in the executor has to know
 * that an `ifb` is special.
 */
static void expand_ingress_shapers(ncfg_lower_ctx_t *ctx, const deferred_t *shapers, size_t count)
{
	ncfg_document_t *document = ctx->document;
	size_t           i;
	size_t           at;

	for (i = 0; i < count; i++) {
		const char *name = shapers[i].name;
		char        device[IFNAMSIZ_MAX + 8];
		int64_t     rate = 0;
		int         found = 0;

		ctx->source = shapers[i].source;
		(void)snprintf(device, sizeof(device), "ifb-%s", name);
		if (strlen(device) > (size_t)IFNAMSIZ_MAX) {
			ncfg_diag(ctx, shapers[i].span,
			    "`%s` is too long a name to shape arriving traffic on: ingress shaping needs "
			    "a device called `%s`, and the kernel allows %d characters; rename the "
			    "interface to %d or fewer", name, device, IFNAMSIZ_MAX,
			    IFNAMSIZ_MAX - (int)strlen("ifb-"));
			continue;
		}
		/*
		 * A name collision means the operator already has something called
		 * `ifb-something`. Refused rather than merged: netcfgd would otherwise
		 * take over a device somebody else declared.
		 *
		 * **Devices as well as interfaces**, and the device half was missing.
		 * The collision was still caught, by the generic duplicate-device
		 * check, which tells them "duplicate device entry: ifb-e0" about a
		 * device they wrote exactly once and says nothing about the ingress
		 * shaping that needs the name. The whole point of this check is the
		 * sentence, so a check that fires only for the retired spelling is a
		 * sentence nobody gets.
		 */
		if (declares(document, device)) {
			ncfg_diag(ctx, shapers[i].span,
			    "`%s` is declared, and ingress shaping on `%s` needs to create a device of "
			    "that name", device, name);
			continue;
		}
		for (at = 0; at < document->device_count; at++) {
			ncfg_device_t *shaped = &document->devices[at];

			if (strcmp(shaped->name, name) != 0) {
				continue;
			}
			free(shaped->ingress_redirect);
			shaped->ingress_redirect = ncfg_dup(ctx, device);
			if (shaped->qdisc && shaped->qdisc->ingress_bandwidth_bits.has) {
				rate = shaped->qdisc->ingress_bandwidth_bits.value;
				shaped->qdisc->ingress_bandwidth_bits.has = 0;
				shaped->qdisc->ingress_bandwidth_bits.value = 0;
				found = 1;
			}
			break;
		}
		if (!found) {
			continue;
		}
		/*
		 * **A device with no interface, which is the state 0155 predicted.**
		 * An `ifb` carries no address and never will: it exists to have
		 * traffic redirected onto it so the egress qdisc can shape what
		 * arrived. Before pass 1b it had to be an interface because that was
		 * the only type that could say `kind`, and it carried eleven fields of
		 * absence to say so.
		 */
		{
			ncfg_device_t *ifb = push_device(ctx, device);

			if (!ifb) {
				continue;
			}
			ifb->kind.kind = NCFG_KIND_IFB;
			ifb->qdisc = calloc(1, sizeof(*ifb->qdisc));
			if (!ifb->qdisc) {
				ncfg_lower_oom(ctx);
				continue;
			}
			ifb->qdisc->kind = NCFG_QDISC_CAKE;
			ifb->qdisc->bandwidth_bits.has = 1;
			ifb->qdisc->bandwidth_bits.value = rate;
			ifb->qdisc->ingress = 1;
		}
	}

	/*
	 * **Every interface names hardware, so every interface gets a device.** An
	 * operator who wrote only `interface eth0 { config = "dhcp" }` has said
	 * nothing about the adapter, and the honest reading of that is a physical
	 * device with defaults -- not the absence of one. Without this the device
	 * walks skip such an interface entirely, and the walks are where creation,
	 * enslavement and the "no such device" warning live since 0155 pass 1b.
	 *
	 * Synthesised rather than required, because requiring a `device` block for
	 * every interface would make the common configuration twice as long to say
	 * the same thing.
	 */
	for (i = 0; i < document->interface_count; i++) {
		const char *name = document->interfaces[i].name;
		int         named = 0;

		for (at = 0; at < document->device_count; at++) {
			if (strcmp(document->devices[at].name, name) == 0) {
				named = 1;
				break;
			}
		}
		if (!named) {
			(void)push_device(ctx, name);
		}
	}
}

/* ------------------------------------------------------------------------ *
 * Linksets
 * ------------------------------------------------------------------------ */

/*
 * The chain by which a set reaches itself, or 0 where it does not.
 *
 * Depth-first with the path carried, so the diagnostic can print the way round:
 * "uplink -> office -> uplink" is a fix somebody can act on and "there is a
 * cycle" is not.
 */
static int linkset_cycle(const ncfg_document_t *document, const char *name,
    const char **path, size_t depth, ncfg_buf_t *chain)
{
	const ncfg_linkset_t *set;
	size_t                at;
	size_t                i;

	for (at = 0; at < depth; at++) {
		if (strcmp(path[at], name) != 0) {
			continue;
		}
		for (i = at; i < depth; i++) {
			ncfg_buf_add_text(chain, path[i]);
			ncfg_buf_add_text(chain, " -> ");
		}
		ncfg_buf_add_text(chain, name);
		return 1;
	}
	set = find_linkset(document, name);
	if (!set || depth >= LINKSET_CHAIN_MAX) {
		return 0;
	}
	path[depth] = name;
	for (i = 0; i < set->member_count; i++) {
		if (linkset_cycle(document, set->members[i], path, depth + 1u, chain)) {
			return 1;
		}
	}
	return 0;
}

/*
 * The linkset checks that need the whole document.
 *
 * Three things, none of which can be seen from one block: a member that
 * resolves to nothing, a set that shares a name with a link, and a set that
 * contains itself through a chain of other sets.
 */
/*
 * UPnP maps ports on an uplink that translates, and listens on interfaces the
 * document configures (0310). Both refused rather than planned: a mapping on
 * an uplink with no NAT is a forward to a private address nobody outside can
 * reach, and a listener on an interface netcfgd does not configure has no
 * address to listen on.
 */
/*
 * **A mesh point and an access point on one radio share its channel**
 * (10.687). A `mesh_point` device lets a `mesh` block and an `access_point`
 * use one radio -- the mesh on the second interface, the access point on the
 * parent -- but a radio is on one channel at a time, so the two must name the
 * same one: the mesh's is required, and an access point left to choose would
 * be one the mesh could never come up beside. After every block is read,
 * because the device, the mesh and the access point may come in any order.
 */
static void check_shared_radio(ncfg_lower_ctx_t *ctx, const deferred_t *meshes, size_t count)
{
	const ncfg_document_t *document = ctx->document;
	size_t                 at;

	for (at = 0; at < count; at++) {
		const ncfg_mesh_t   *mesh = NULL;
		const ncfg_device_t *point;
		size_t               one;

		for (one = 0; one < document->mesh_count; one++) {
			if (strcmp(document->meshes[one].id, meshes[at].name) == 0) {
				mesh = &document->meshes[one];
			}
		}
		point = mesh && mesh->device ? ncfg_document_device(document, mesh->device) : NULL;
		if (!point || point->kind.kind != NCFG_KIND_MESH_POINT ||
		    !point->kind.mesh_point.parent) {
			continue;
		}
		ctx->source = meshes[at].source;
		for (one = 0; one < document->access_point_count; one++) {
			const ncfg_access_point_t *access_point = &document->access_points[one];

			if (!access_point->device ||
			    strcmp(access_point->device, point->kind.mesh_point.parent) != 0) {
				continue;
			}
			if (!access_point->channel.has) {
				ncfg_diag(ctx, meshes[at].span,
				    "mesh `%s` is on %s, a mesh point on %s, and access point `%s` is on "
				    "%s with no channel: one radio is on one channel, so give the access "
				    "point the mesh's, channel = %lld",
				    mesh->id, mesh->device, access_point->device, access_point->id,
				    access_point->device, (long long)mesh->channel.value);
			} else if (mesh->channel.has &&
			    access_point->channel.value != mesh->channel.value) {
				ncfg_diag(ctx, meshes[at].span,
				    "mesh `%s` is on channel %lld and access point `%s` on %lld, on one "
				    "radio (%s): a radio is on one channel at a time, so they must name "
				    "the same one",
				    mesh->id, (long long)mesh->channel.value, access_point->id,
				    (long long)access_point->channel.value, access_point->device);
			}
		}
	}
}

/*
 * Each bridge a RADIUS VLAN names is one this document declares (10.949).
 * hostapd creates a bridge it is told of and does not find, so a misspelled
 * name would be a segment nobody addresses or puts in a zone, with stations
 * in it -- refused here, where the name was written.
 */
static void check_vlan_bridges(ncfg_lower_ctx_t *ctx, const deferred_t *points, size_t count)
{
	size_t at;

	for (at = 0; at < count; at++) {
		const ncfg_access_point_t *point = NULL;
		size_t                     one;

		for (one = 0; one < ctx->document->access_point_count; one++) {
			if (ctx->document->access_points[one].id &&
			    strcmp(ctx->document->access_points[one].id, points[at].name) == 0) {
				point = &ctx->document->access_points[one];
			}
		}
		if (!point) {
			continue;
		}
		ctx->source = points[at].source;
		for (one = 0; one < point->security.radius.vlan_count; one++) {
			const ncfg_radius_vlan_t *vlan = &point->security.radius.vlans[one];
			size_t                    device;
			int                       bridge = 0;

			for (device = 0; device < ctx->document->device_count; device++) {
				bridge = bridge || (ctx->document->devices[device].name &&
				    strcmp(ctx->document->devices[device].name, vlan->bridge) == 0 &&
				    ctx->document->devices[device].kind.kind == NCFG_KIND_BRIDGE);
			}
			if (!bridge) {
				ncfg_diag(ctx, points[at].span,
				    "access point `%s` puts VLAN %lld's stations in `%s`, which this "
				    "configuration does not declare as a bridge: add `device %s { bridge "
				    "{ } }` and an `interface %s` block for its addressing and zone",
				    point->id, (long long)vlan->id, vlan->bridge, vlan->bridge,
				    vlan->bridge);
			}
		}
	}
}

/*
 * Two `login` access points on radios whose names give one FreeRADIUS port
 * (ncfg_login_port, 10.954): the second could not listen, and its stations
 * would be asked about at the first's. A thousand ports make it rare, and
 * the refusal says which names to change.
 */
static void check_login_ports(ncfg_lower_ctx_t *ctx, const deferred_t *points, size_t count)
{
	size_t at;
	size_t one;

	for (at = 0; at < count; at++) {
		const ncfg_access_point_t *point = NULL;

		for (one = 0; one < ctx->document->access_point_count; one++) {
			if (ctx->document->access_points[one].id &&
			    strcmp(ctx->document->access_points[one].id, points[at].name) == 0) {
				point = &ctx->document->access_points[one];
			}
		}
		if (!point || !point->device) {
			continue;
		}
		for (one = 0; one < ctx->document->access_point_count; one++) {
			const ncfg_access_point_t *other = &ctx->document->access_points[one];

			if (other == point || other->security.kind != NCFG_SECURITY_LOGIN ||
			    !other->device || strcmp(other->device, point->device) == 0 ||
			    strcmp(other->device, point->device) > 0 ||
			    ncfg_login_port(other->device) != ncfg_login_port(point->device)) {
				continue;
			}
			ctx->source = points[at].source;
			ncfg_diag(ctx, points[at].span,
			    "access points `%s` and `%s` both take logins, and their radios `%s` and "
			    "`%s` give FreeRADIUS the same port, %u: rename one radio",
			    other->id, point->id, other->device, point->device,
			    ncfg_login_port(point->device));
		}
	}
}

static void check_upnp(ncfg_lower_ctx_t *ctx)
{
	const ncfg_upnp_t *upnp = ctx->document->globals.upnp;
	size_t             at;

	if (!upnp || !upnp->uplink) {
		return;
	}
	ctx->source = ctx->between_source[0];
	for (at = 0; at < ctx->document->interface_count; at++) {
		const ncfg_interface_t *interface = &ctx->document->interfaces[at];

		if (interface->name && strcmp(interface->name, upnp->uplink) == 0) {
			if (!interface->nat.has || !interface->nat.value) {
				ncfg_diag(ctx, ctx->between_span[0],
				    "`upnp` maps ports on `%s`, which does not translate: add `nat = "
				    "true` to `interface %s`, or name the uplink that has it",
				    upnp->uplink, upnp->uplink);
			}
			break;
		}
	}
	if (at == ctx->document->interface_count) {
		ncfg_diag(ctx, ctx->between_span[0],
		    "`upnp` maps ports on `%s`, which has no `interface` block; the uplink is "
		    "the interface with `nat = true`", upnp->uplink);
	}
	for (at = 0; at < upnp->lan_count; at++) {
		size_t one;

		for (one = 0; one < ctx->document->interface_count; one++) {
			const char *name = ctx->document->interfaces[one].name;

			if (name && strcmp(name, upnp->lan[at]) == 0) {
				break;
			}
		}
		if (one == ctx->document->interface_count) {
			ncfg_diag(ctx, ctx->between_span[0],
			    "`upnp` listens on `%s`, which has no `interface` block, so it has no "
			    "address to listen on", upnp->lan[at]);
		} else if (strcmp(upnp->lan[at], upnp->uplink) == 0) {
			ncfg_diag(ctx, ctx->between_span[0],
			    "`upnp` listens on its own uplink `%s`, which would let anybody on the "
			    "internet open ports on this router", upnp->uplink);
		}
	}
}

static int has_interface(const ncfg_document_t *document, const char *name)
{
	size_t at;

	for (at = 0; at < document->interface_count; at++) {
		if (document->interfaces[at].name && strcmp(document->interfaces[at].name, name) == 0) {
			return 1;
		}
	}
	return 0;
}

/*
 * What is settled for every customer of a provider that has IPv6 only, so that
 * nobody has to write it: the router's end is 192.0.0.2/29, and IPv4's way out is
 * by it (RFC 6333 for DS-Lite, 10.1180; RFC 7335 for 464XLAT, 10.1181). Only where
 * the interface says nothing itself. An address shared by ports (10.1210) is the
 * provider's to say and comes later, so there it is the translation and the way out. 464XLAT translates that one address and no
 * other, so everybody else's is made it, where `nat` is not said.
 */
static void address_over_ipv6(ncfg_lower_ctx_t *ctx)
{
	ncfg_document_t *document = ctx->document;
	size_t           at;
	size_t           one;

	for (at = 0; at < document->device_count; at++) {
		const ncfg_device_t   *device = &document->devices[at];
		ncfg_interface_t      *interface = NULL;
		ncfg_address_source_t *address;
		ncfg_route_t          *route;
		const int              clat = device->kind.kind == NCFG_KIND_TUN && device->kind.tun.clat_uplink;
		const int              shared = device->kind.kind == NCFG_KIND_TUNNEL && device->kind.tunnel.shared;

		if (!clat && !shared && (device->kind.kind != NCFG_KIND_TUNNEL || !device->kind.tunnel.ds_lite)) {
			continue;
		}
		for (one = 0; one < document->interface_count && !interface; one++) {
			if (strcmp(document->interfaces[one].name, device->name) == 0) {
				interface = &document->interfaces[one];
			}
		}
		if (!interface) {
			interface = ncfg_push(ctx, &document->interfaces, &document->interface_count,
			    sizeof(*interface));
			if (!interface) {
				return;
			}
			interface->name = ncfg_dup(ctx, device->name);
			interface->enabled = 1;
		}
		/* What it makes of a packet goes on to the uplink as one passing through. */
		if ((clat || shared) && !interface->forwarding.has) {
			interface->forwarding.has = 1;
			interface->forwarding.value = 1;
		}
		if (clat && !interface->nat.has && !interface->nat_address) {
			interface->nat.has = 1;
			interface->nat.value = 1;
			interface->nat_family = ncfg_dup(ctx, "ipv4");
		}
		/* Its address and the ports of it are the provider's to say, and come with the
		 * lease: the planner puts both in (10.1210). */
		if (shared) {
			if (interface->nat_address || interface->nat_family) {
				ctx->source = ctx->shared_source;
				ncfg_diag(ctx, ctx->shared_span, "`%s` translates to the address and ports its provider "
				    "gives, so `nat_address` and a family for `nat` have nothing to say there",
				    device->name);
			}
			if (!interface->nat.has) {
				interface->nat.has = 1;
				interface->nat.value = 1;
			}
			if (interface->route_count == 0) {
				route = ncfg_push(ctx, &interface->routes, &interface->route_count, sizeof(*route));
				if (route) {
					route->destination = ncfg_dup(ctx, "default");
				}
			}
			continue;
		}
		if (interface->addressing_count || interface->route_count) {
			continue;
		}
		address = ncfg_push(ctx, &interface->addressing, &interface->addressing_count,
		    sizeof(*address));
		route = ncfg_push(ctx, &interface->routes, &interface->route_count, sizeof(*route));
		if (!address || !route) {
			return;
		}
		address->kind = NCFG_ADDRESS_SOURCE_STATIC;
		address->static_address.address = ncfg_dup(ctx, "192.0.0.2/29");
		route->destination = ncfg_dup(ctx, "default");
	}
}

/* `iptv` (10.1178) and `ipv6_relay` (10.1179) name interfaces of this machine's, each once. */
static void check_between(ncfg_lower_ctx_t *ctx, const char *key, const ncfg_upnp_t *is, size_t which)
{
	const ncfg_span_t span = ctx->between_span[which];
	size_t            at;
	size_t            one;

	if (!is || !is->uplink) {
		return;
	}
	ctx->source = ctx->between_source[which];
	if (is->lan_count >= NCFG_CARRIER_LINKS_MAX) {
		ncfg_diag(ctx, span, "`%s` names at most %u networks", key, NCFG_CARRIER_LINKS_MAX - 1u);
	}
	if (!has_interface(ctx->document, is->uplink)) {
		ncfg_diag(ctx, span, "the uplink of `%s`, `%s`, has no `interface` block", key, is->uplink);
	}
	for (at = 0; at < is->lan_count; at++) {
		if (!has_interface(ctx->document, is->lan[at])) {
			ncfg_diag(ctx, span, "`%s` names `%s`, which has no `interface` block", key, is->lan[at]);
		} else if (strcmp(is->lan[at], is->uplink) == 0) {
			ncfg_diag(ctx, span, "`%s` goes from `%s` to itself", key, is->uplink);
		}
		for (one = 0; one < at; one++) {
			if (strcmp(is->lan[one], is->lan[at]) == 0) {
				ncfg_diag(ctx, span, "`%s` names `%s` twice", key, is->lan[at]);
			}
		}
	}
}

/* `mdns_between` (10.1176) names networks of this machine's, two or more, and none that
 * leads to the internet. */
static void check_mdns(ncfg_lower_ctx_t *ctx)
{
	const ncfg_globals_t *globals = &ctx->document->globals;
	size_t                at;
	size_t                one;

	if (globals->mdns_between_count == 0u) {
		return;
	}
	ctx->source = ctx->mdns_source;
	if (globals->mdns_between_count < 2u || globals->mdns_between_count > NCFG_CARRIER_LINKS_MAX) {
		ncfg_diag(ctx, ctx->mdns_span, "`mdns_between` carries mDNS between networks, so it names two "
		    "interfaces or more, and at most %u: `mdns_between = [\"lan0\", \"iot0\"]`", NCFG_CARRIER_LINKS_MAX);
	}
	for (at = 0; at < globals->mdns_between_count; at++) {
		const char             *name = globals->mdns_between[at];
		const ncfg_interface_t *interface = NULL;

		for (one = 0; one < at; one++) {
			if (strcmp(globals->mdns_between[one], name) == 0) {
				ncfg_diag(ctx, ctx->mdns_span, "`mdns_between` names `%s` twice", name);
			}
		}
		for (one = 0; one < ctx->document->interface_count; one++) {
			if (ctx->document->interfaces[one].name &&
			    strcmp(ctx->document->interfaces[one].name, name) == 0) {
				interface = &ctx->document->interfaces[one];
			}
		}
		if (!interface) {
			ncfg_diag(ctx, ctx->mdns_span, "`mdns_between` names `%s`, which has no `interface` block",
			    name);
		} else if (interface->nat.has && interface->nat.value) {
			ncfg_diag(ctx, ctx->mdns_span, "`mdns_between` names `%s`, which has `nat = true` and so leads "
			    "out: what your devices call themselves would be said there", name);
		}
	}
}

/* `away_from` (10.1186) is for a tunnel netcfgd raises itself; an IPsec one is
 * strongSwan's to bring up, and taking anything else down strands the machine. */
static void check_away(ncfg_lower_ctx_t *ctx)
{
	size_t at;

	for (at = 0; at < ctx->document->interface_count; at++) {
		const ncfg_interface_t *interface = &ctx->document->interfaces[at];
		const ncfg_device_t    *device = ncfg_document_device(ctx->document, interface->name);

		if (interface->away_from_count == 0u || (device &&
		    (device->kind.kind == (int)NCFG_KIND_WIREGUARD ||
		    device->kind.kind == (int)NCFG_KIND_OPENVPN ||
		    device->kind.kind == (int)NCFG_KIND_OPENCONNECT))) {
			continue;
		}
		ctx->source = ctx->away_source;
		ncfg_diag(ctx, ctx->away_span, "`away_from` takes `%s` down at the places it names, and only a "
		    "WireGuard, OpenVPN or openconnect tunnel is taken down so: `%s` is none of them", interface->name,
		    interface->name);
	}
}

/* A workplace's VPN gives its addresses to whoever asks for what is reported, and to no
 * other source: connected and useless is the quietest way for it to fail. */
static void check_openconnect(ncfg_lower_ctx_t *ctx)
{
	size_t at;
	size_t source;

	for (at = 0; at < ctx->document->interface_count; at++) {
		const ncfg_interface_t *interface = &ctx->document->interfaces[at];
		const ncfg_device_t    *device = ncfg_document_device(ctx->document, interface->name);
		int                     reported = 0;

		if (!device || device->kind.kind != (int)NCFG_KIND_OPENCONNECT) {
			continue;
		}
		for (source = 0; source < interface->addressing_count; source++) {
			reported = reported || interface->addressing[source].kind == NCFG_ADDRESS_SOURCE_REPORTED;
		}
		if (!reported) {
			ctx->source = ctx->vpn_source;
			ncfg_diag(ctx, ctx->vpn_span, "`%s` is an openconnect VPN, whose server gives it its "
			    "address: `interface %s` needs `config = \"reported\"`", interface->name, interface->name);
		}
	}
}

static void check_linksets(ncfg_lower_ctx_t *ctx, const deferred_t *spans, size_t count)
{
	const ncfg_document_t *document = ctx->document;
	size_t                 i;
	size_t                 at;

	for (i = 0; i < count; i++) {
		const char           *name = spans[i].name;
		const ncfg_linkset_t *set = find_linkset(document, name);
		const char           *path[LINKSET_CHAIN_MAX];
		ncfg_buf_t            chain;

		ctx->source = spans[i].source;
		if (!set) {
			continue;
		}
		/* **A set with no members is refused.** It can choose nothing, so it
		 * is either a block somebody started and did not finish or one whose
		 * members were removed elsewhere -- and as `uplink` it would answer
		 * "disconnected" for ever with nothing saying why. */
		if (set->member_count == 0) {
			ncfg_diag(ctx, spans[i].span,
			    "`%s` has no members: a linkset chooses between links, so it needs some",
			    name);
		}
		/* A set called `eth0` beside an interface called `eth0` cannot be
		 * referred to: every reference is by name, and a member naming that
		 * would mean two things at once. */
		if (declares(document, name)) {
			ncfg_diag(ctx, spans[i].span,
			    "`%s` is already the name of a link on this machine: a linkset is referred "
			    "to by name, so it needs one of its own", name);
		} else {
			for (at = 0; at < document->network_count; at++) {
				if (strcmp(document->networks[at].id, name) != 0) {
					continue;
				}
				ncfg_diag(ctx, spans[i].span,
				    "`%s` is already the name of a link on this machine: a linkset is "
				    "referred to by name, so it needs one of its own", name);
				break;
			}
		}
		for (at = 0; at < set->member_count; at++) {
			if (resolves(document, set->members[at])) {
				continue;
			}
			ncfg_diag(ctx, spans[i].span,
			    "`%s` lists `%s`, which this configuration does not describe: a member is an "
			    "interface, a device, a `network` block or another linkset, by name", name,
			    set->members[at]);
		}

		ncfg_buf_init(&chain, 0);
		if (linkset_cycle(document, name, path, 0, &chain) && !ncfg_buf_failed(&chain)) {
			ncfg_diag(ctx, spans[i].span,
			    "`%s` contains itself: %s: a linkset may contain another, but not one that "
			    "contains it back", name, ncfg_buf_text(&chain));
		}
		ncfg_buf_free(&chain);
	}
}

/*
 * Put each host list an access point names into its station list (10.591).
 *
 * **Into `stations`, so nothing downstream learns lists exist**: the planner,
 * hostapd's list file and `ap_stations` read that one field. The names stay
 * in `lists` for `ncfg profile save`. Repeats are the canonical pass's to
 * drop. A name no `host_list` declares is refused rather than read as empty,
 * because on an allow list an empty list shuts every station out and on a
 * deny list it lets in what the operator meant to keep out.
 */
static void resolve_host_lists(ncfg_lower_ctx_t *ctx, const deferred_t *referrers,
    size_t count)
{
	ncfg_document_t *document = ctx->document;
	size_t           i;

	for (i = 0; i < count; i++) {
		ncfg_access_control_t *acl = NULL;
		size_t                 at;

		ctx->source = referrers[i].source;
		for (at = 0; at < document->access_point_count; at++) {
			if (strcmp(document->access_points[at].id, referrers[i].name) == 0) {
				acl = document->access_points[at].access_control;
			}
		}
		if (!acl) {
			continue;
		}
		for (at = 0; at < acl->list_count; at++) {
			const ncfg_host_list_t *list = NULL;
			size_t                  find;
			size_t                  mac;

			for (find = 0; find < document->host_list_count; find++) {
				if (strcmp(document->host_lists[find].name, acl->lists[at]) == 0) {
					list = &document->host_lists[find];
				}
			}
			if (!list) {
				ncfg_diag(ctx, referrers[i].span,
				    "access point `%s` names host list `%s`, which no `host_list` block "
				    "declares", referrers[i].name, acl->lists[at]);
				continue;
			}
			for (mac = 0; mac < list->mac_count; mac++) {
				/* A prefix on either side (10.674): a deny list's expands
				 * against the stations associated, an allow list's against
				 * the ones fuzznet's records say were ever seen. */
				if (!ncfg_station_is_prefix(list->mac[mac])) {
					(void)ncfg_push_string(ctx, &acl->stations, &acl->station_count,
					    list->mac[mac]);
				} else {
					(void)ncfg_push_string(ctx, &acl->prefixes, &acl->prefix_count,
					    list->mac[mac]);
				}
			}
		}
	}
}

/*
 * The same for the firewall's `mac` (10.592): each list a rule names, into its
 * `mac`, repeats dropped; the canonical pass sorts the set.
 * nftables matches a prefix as a mask, so a list's prefixes are kept as they
 * are on every action. A name nothing declares is refused, for the access
 * point's reason with the stakes higher.
 */
static void resolve_firewall_host_lists(ncfg_lower_ctx_t *ctx, ncfg_span_t span,
    const char *source)
{
	ncfg_firewall_t          *firewall = ctx->document->firewall;
	size_t                    c;

	if (!firewall) {
		return;
	}
	ctx->source = source;
	/* Every chain, the two of 0346 where present, and the firewall's own
	 * (10.1011). */
	for (c = 0; c < ncfg_firewall_chain_total(firewall); c++) {
		ncfg_firewall_chain_t *chain = ncfg_firewall_chain_of(firewall, c);
		size_t                 r;

		if (!chain) {
			continue;
		}

		for (r = 0; r < chain->rule_count; r++) {
			ncfg_firewall_rule_t *rule = &chain->rules[r];
			size_t                at;

			for (at = 0; at < rule->mac_list_count; at++) {
				const ncfg_host_list_t *list = NULL;
				size_t                  find;
				size_t                  mac;

				for (find = 0; find < ctx->document->host_list_count; find++) {
					if (strcmp(ctx->document->host_lists[find].name,
					        rule->mac_lists[at]) == 0) {
						list = &ctx->document->host_lists[find];
					}
				}
				if (!list) {
					ncfg_diag(ctx, span,
					    "firewall rule `%s/%s` names host list `%s`, which no "
					    "`host_list` block declares",
					    chain->name ? chain->name : ncfg_firewall_chain_word(c), rule->name,
					    rule->mac_lists[at]);
					continue;
				}
				for (mac = 0; mac < list->mac_count; mac++) {
					if (!ncfg_has_string(rule->mac, rule->mac_count, list->mac[mac])) {
						(void)ncfg_push_string(ctx, &rule->mac, &rule->mac_count,
						    list->mac[mac]);
					}
				}
			}
		}
	}
}

/* ------------------------------------------------------------------------ *
 * The walk
 * ------------------------------------------------------------------------ */

/*
 * Give each forward that names a reservation the reservation's address
 * (10.618).
 *
 * **Any interface's reservation**, because the forward is on the uplink and
 * the host is on the LAN: the two are never the same block. Exactly one must
 * match. None is refused rather than left without a target, since a forward to
 * nowhere is the configuration failing silently; two -- the same name reserved
 * on two networks -- is refused because either answer would be a guess.
 */
/*
 * Each block list a DHCP server names must be declared (0305). Refused rather
 * than read as empty, for the access point's reason: a LAN whose operator
 * believes it is filtered and is not is the failure, and it is silent.
 */
static void resolve_block_lists(ncfg_lower_ctx_t *ctx, const deferred_t *blockers,
    size_t count)
{
	ncfg_document_t *document = ctx->document;
	size_t           i;

	for (i = 0; i < count; i++) {
		const ncfg_dhcp_server_t *server = NULL;
		size_t                    at;

		ctx->source = blockers[i].source;
		for (at = 0; at < document->interface_count; at++) {
			if (strcmp(document->interfaces[at].name, blockers[i].name) == 0) {
				server = document->interfaces[at].dhcp_server;
			}
		}
		for (at = 0; server && at < server->block_count; at++) {
			size_t find;
			int    found = 0;

			for (find = 0; find < document->block_list_count; find++) {
				found = found || strcmp(document->block_lists[find].name, server->block[at]) == 0;
			}
			if (!found) {
				ncfg_diag(ctx, blockers[i].span,
				    "the DHCP server on `%s` blocks list `%s`, which no `block_list` block "
				    "declares", blockers[i].name, server->block[at]);
			}
		}
	}
}

static void resolve_forward_hosts(ncfg_lower_ctx_t *ctx, const deferred_t *forwarders,
    size_t count)
{
	ncfg_document_t *document = ctx->document;
	size_t           i;

	for (i = 0; i < count; i++) {
		ncfg_interface_t *interface = NULL;
		size_t            at;

		ctx->source = forwarders[i].source;
		for (at = 0; at < document->interface_count; at++) {
			if (strcmp(document->interfaces[at].name, forwarders[i].name) == 0) {
				interface = &document->interfaces[at];
			}
		}
		for (at = 0; interface && at < interface->port_forward_count; at++) {
			ncfg_port_forward_t    *forward = &interface->port_forwards[at];
			const ncfg_dhcp_host_t *found = NULL;
			const char             *where = NULL;
			const char             *also = NULL;
			size_t                  other;
			size_t                  host;

			if (!forward->to_host) {
				continue;
			}
			for (other = 0; other < document->interface_count; other++) {
				const ncfg_dhcp_server_t *server = document->interfaces[other].dhcp_server;

				for (host = 0; server && host < server->host_count; host++) {
					if (strcmp(server->hosts[host].name, forward->to_host) != 0) {
						continue;
					}
					if (found) {
						also = document->interfaces[other].name;
					} else {
						found = &server->hosts[host];
						where = document->interfaces[other].name;
					}
				}
			}
			if (!found) {
				ncfg_diag(ctx, forwarders[i].span,
				    "port_forward `%s` on `%s` goes to `%s`, which is neither an IPv4 "
				    "address nor a reservation any `dhcp_server` declares",
				    forward->name, interface->name, forward->to_host);
				continue;
			}
			if (also) {
				ncfg_diag(ctx, forwarders[i].span,
				    "port_forward `%s` on `%s` goes to `%s`, which is reserved on both `%s` "
				    "and `%s`: name the address instead", forward->name, interface->name,
				    forward->to_host, where, also);
				continue;
			}
			free(forward->to);
			forward->to = ncfg_dup(ctx, found->address);
		}
	}
}

static int remember(ncfg_lower_ctx_t *ctx, deferred_t **list, size_t *count, const char *name,
    const char *other, ncfg_span_t span, const char *source)
{
	deferred_t *slot = ncfg_push(ctx, list, count, sizeof(*slot));

	if (!slot) {
		return 0;
	}
	slot->name = ncfg_dup(ctx, name);
	slot->other = other ? ncfg_dup(ctx, other) : NULL;
	slot->span = span;
	slot->source = source;
	return 1;
}

/*
 * `switch NAME { up = BOOL }`: an interface held up or down apart from its
 * block (0329).
 *
 * **Why a block of its own rather than a key.** `enabled` already says it, and
 * a drop-in cannot change one key of an `interface`: a second block must say
 * `override` and replaces the first wholesale (merge.c, section 3). A person
 * turning a VPN off from the window would have to restate the operator's whole
 * block to do it. A `switch` is a block nobody else writes, so `ncfg tunnel
 * down` holds it in a drop-in of its own -- as `ncfg wifi activate` holds a
 * `device` block -- and removing the file gives the operator's word back.
 *
 * It takes one key, `up`, and lowers to nothing of its own: the interface's
 * `enabled` is what it sets, so the planner, the document and every client
 * read one field as before.
 */
static int lower_switch(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged, int *up)
{
	const ncfg_ast_block_t *block = merged->block;
	int                     said = 0;
	size_t                  i;
	char                   *name;

	*up = 1;
	/* Checked as a link's name, since it names one, and not kept: the label
	 * itself is what `remember` copies. */
	name = ncfg_require_interface_label(ctx, block);
	if (!name) {
		return 0;
	}
	free(name);
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t *item = merged->items[i].item;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `switch`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		if (strcmp(item->as.assignment.key, "up") != 0) {
			ncfg_diag(ctx, item->as.assignment.span,
			    "unknown switch key `%s`: a switch holds `up`, true or false",
			    item->as.assignment.key);
			continue;
		}
		if (ncfg_as_bool(ctx, item->as.assignment.value, up)) {
			said = 1;
		}
	}
	if (!said) {
		ncfg_diag(ctx, block->span,
		    "switch `%s` says nothing: it needs `up = true` or `up = false`",
		    block->label ? block->label : "");
		return 0;
	}
	return 1;
}

/*
 * Each switch onto the interface it names, once every interface is read --
 * so a drop-in read before the file holding the interface still finds it.
 * Naming no interface is refused: a switch that quietly did nothing is the
 * VPN somebody believes is off.
 */
static void apply_switches(ncfg_lower_ctx_t *ctx, const deferred_t *switches, size_t count)
{
	size_t at;
	size_t i;

	for (at = 0; at < count; at++) {
		ncfg_interface_t *found = NULL;

		for (i = 0; i < ctx->document->interface_count; i++) {
			if (strcmp(ctx->document->interfaces[i].name, switches[at].name) == 0) {
				found = &ctx->document->interfaces[i];
				break;
			}
		}
		ctx->source = switches[at].source;
		if (!found) {
			ncfg_diag(ctx, switches[at].span,
			    "switch `%s` names no interface: a switch holds an `interface` block up "
			    "or down, and there is no `interface %s`",
			    switches[at].name, switches[at].name);
			continue;
		}
		found->enabled = strcmp(switches[at].other, "up") == 0;
		ncfg_record(ctx, switches[at].source, switches[at].span, "interface.%s.enabled",
		    switches[at].name);
	}
}

ncfg_document_t *ncfg_lower(const ncfg_merged_t *merged, const ncfg_hook_sink_t *hooks,
    ncfg_lower_diags_t *diags, char *err, size_t err_size)
{
	return ncfg_lower_with_provenance(merged, hooks, NULL, diags, err, err_size);
}


/*
 * A radio given to a mesh does nothing else (10.588).
 *
 * Asked as each `mesh` and `access_point` is lowered, against the blocks
 * already in the document, so the diagnostic points at the block that made
 * the conflict. A second mesh on one radio, or an access point beside one,
 * would have a radio asked to be in two modes at once, and whichever the
 * planner reached first would win while the other planned nothing.
 */
static void check_mesh_radio(ncfg_lower_ctx_t *ctx, ncfg_span_t span, const char *device,
    const char *what, const char *id)
{
	const ncfg_document_t *document = ctx->document;
	size_t                 at;

	if (!device) {
		return;
	}
	for (at = 0; at < document->mesh_count; at++) {
		if (document->meshes[at].device && strcmp(document->meshes[at].device, device) == 0) {
			ncfg_diag(ctx, span,
			    "%s `%s` is on %s, which is given to mesh `%s`; a radio given to a mesh "
			    "does nothing else -- use another radio", what, id, device,
			    document->meshes[at].id);
			return;
		}
	}
	if (strcmp(what, "mesh") != 0) {
		return;
	}
	for (at = 0; at < document->access_point_count; at++) {
		if (document->access_points[at].device &&
		    strcmp(document->access_points[at].device, device) == 0) {
			ncfg_diag(ctx, span,
			    "mesh `%s` is on %s, which runs access point `%s`; a radio given to a mesh "
			    "does nothing else -- use another radio", id, device,
			    document->access_points[at].id);
			return;
		}
	}
}

ncfg_document_t *ncfg_lower_with_provenance(const ncfg_merged_t *merged,
    const ncfg_hook_sink_t *hooks, ncfg_provenance_t *provenance, ncfg_lower_diags_t *diags,
    char *err, size_t err_size)
{
	ncfg_lower_ctx_t ctx;
	/* `(member, master, where the master's block is)`, so a conflict points at
	 * the line that declared the membership rather than at the top of a
	 * file. */
	deferred_t      *memberships = NULL;
	size_t           membership_count = 0;
	/* Each interface asking to shape arriving traffic. Collected here rather
	 * than found later because the expansion can fail -- on a name too long
	 * for the kernel -- and a diagnostic pointing at the top of the file would
	 * be useless. */
	deferred_t      *shapers = NULL;
	size_t           shaper_count = 0;
	/* Each linkset, for the checks that can only run once every block has been
	 * read. */
	deferred_t      *linksets = NULL;
	size_t           linkset_count = 0;
	deferred_t      *mesh_spans = NULL;
	size_t           mesh_span_count = 0;
	/* Each access point whose RADIUS server may send a VLAN (10.949), for
	 * the bridges they name, which are devices read anywhere in the file. */
	deferred_t      *vlan_points = NULL;
	size_t           vlan_point_count = 0;
	deferred_t      *login_points = NULL;
	size_t           login_point_count = 0;
	/* Each access point naming a host list, resolved once every list has been
	 * read (10.591). */
	deferred_t      *referrers = NULL;
	size_t           referrer_count = 0;
	/* Each interface with a forward naming a reservation, resolved once every
	 * interface has been read (10.618). */
	deferred_t      *forwarders = NULL;
	deferred_t      *blockers = NULL;
	size_t           blocker_count = 0;
	size_t           forwarder_count = 0;
	/* Each `switch`, applied once every interface has been read (0329). */
	deferred_t      *switches = NULL;
	size_t           switch_count = 0;
	/* Where the firewall block was, for a host list one of its rules names
	 * and nothing declares. */
	ncfg_span_t      firewall_span;
	const char      *firewall_source = NULL;
	size_t           i;

	memset(&ctx, 0, sizeof(ctx));
	memset(&firewall_span, 0, sizeof(firewall_span));
	ctx.diags = diags;
	ctx.hooks = hooks ? hooks : ncfg_hook_sink_refusing();
	ctx.provenance = provenance;
	ctx.document = ncfg_document_new(err, err_size);
	if (!ctx.document) {
		ncfg_provenance_free(provenance);
		return NULL;
	}

	for (i = 0; i < merged->assignment_count; i++) {
		ctx.source = merged->assignments[i].source;
		ncfg_lower_global_key(&ctx, merged->assignments[i].assignment);
	}

	for (i = 0; i < merged->block_count; i++) {
		const ncfg_merged_block_t *block = &merged->blocks[i];
		const char                *head = block->block->head;

		ctx.source = block->source;
		if (strcmp(head, "global") == 0) {
			ncfg_lower_global_block(&ctx, block);
		} else if (strcmp(head, "preset") == 0) {
			/* Lowered once every block is read, by `ncfg_lower_presets`. */
			continue;
		} else if (strcmp(head, "zone") == 0) {
			ncfg_zone_t zone;
			size_t      at;
			int         repeated = 0;

			if (!ctx.zones_seen) {
				ctx.zones_seen = 1;
				ctx.zones_span = block->block->span;
				ctx.zones_source = block->source;
			}
			if (!ncfg_lower_zone(&ctx, block, &zone)) {
				continue;
			}
			for (at = 0; at < ctx.document->zone_count; at++) {
				repeated = repeated || strcmp(ctx.document->zones[at].name, zone.name) == 0;
			}
			if (repeated) {
				ncfg_diag(&ctx, block->block->span, "zone `%s` is declared twice", zone.name);
				ncfg_strings_free(zone.reach, zone.reach_count);
				ncfg_strings_free(zone.hosts, zone.host_count);
				ncfg_strings_free(zone.clients, zone.client_count);
				free(zone.client_limit);
				free(zone.name);
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "zone.%s", zone.name);
			{
				ncfg_zone_t *slot = ncfg_push(&ctx, &ctx.document->zones,
				    &ctx.document->zone_count, sizeof(*slot));

				if (slot) {
					*slot = zone;
				} else {
					ncfg_strings_free(zone.reach, zone.reach_count);
					ncfg_strings_free(zone.hosts, zone.host_count);
					ncfg_strings_free(zone.clients, zone.client_count);
					free(zone.client_limit);
					free(zone.name);
				}
			}
		} else if (strcmp(head, "swconfig") == 0) {
			ncfg_swconfig_t sw;

			/* One switch twice is refused before here, by the merge, as
			 * any block written twice without `override` is. */
			if (!ncfg_lower_swconfig(&ctx, block, &sw)) {
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "swconfig.%s", sw.name);
			{
				ncfg_swconfig_t *slot = ncfg_push(&ctx, &ctx.document->swconfigs,
				    &ctx.document->swconfig_count, sizeof(*slot));

				if (slot) {
					*slot = sw;
				} else {
					ncfg_strings_free(sw.vlans, sw.vlan_count);
					free(sw.name);
				}
			}
		} else if (strcmp(head, "managed_switch") == 0) {
			ncfg_managed_switch_t sw;

			/* One switch twice is refused before here, by the merge. */
			if (!ncfg_lower_managed_switch(&ctx, block, &sw)) {
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "managed_switch.%s", sw.name);
			{
				ncfg_managed_switch_t *slot = ncfg_push(&ctx, &ctx.document->managed_switches,
				    &ctx.document->managed_switch_count, sizeof(*slot));

				if (slot) {
					*slot = sw;
				} else {
					ncfg_managed_switch_free(&sw);
				}
			}
		} else if (strcmp(head, "unifi") == 0) {
			ncfg_unifi_t unifi;

			/* One controller twice is refused by the merge, as any block
			 * written twice without `override` is. */
			if (!ncfg_lower_unifi(&ctx, block, &unifi)) {
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "unifi.%s", unifi.name);
			{
				ncfg_unifi_t *slot = ncfg_push(&ctx, &ctx.document->unifis,
				    &ctx.document->unifi_count, sizeof(*slot));

				if (slot) {
					*slot = unifi;
				} else {
					ncfg_unifi_free(&unifi);
				}
			}
		} else if (strcmp(head, "firewall") == 0) {
			firewall_span = block->block->span;
			firewall_source = block->source;
			ncfg_lower_firewall(&ctx, block);
		} else if (strcmp(head, "device") == 0) {
			ncfg_device_t device;

			if (!ncfg_lower_device(&ctx, block, &device)) {
				continue;
			}
			/* Membership and ingress shaping are read off the device now: both
			 * follow from `kind` and `qdisc`, which 0155 pass 1b moved
			 * here. */
			{
				char *const *members = NULL;
				size_t       member_count = 0;
				size_t       at;

				if (device.kind.kind == NCFG_KIND_BRIDGE) {
					members = device.kind.bridge.members;
					member_count = device.kind.bridge.member_count;
				} else if (device.kind.kind == NCFG_KIND_BOND) {
					members = device.kind.bond.members;
					member_count = device.kind.bond.member_count;
				}
				for (at = 0; at < member_count; at++) {
					(void)remember(&ctx, &memberships, &membership_count, members[at],
					    device.name, block->block->span, block->source);
				}
			}
			if (device.qdisc && device.qdisc->ingress_bandwidth_bits.has) {
				(void)remember(&ctx, &shapers, &shaper_count, device.name, NULL,
				    block->block->span, block->source);
			}
			{
				ncfg_device_t *slot = ncfg_push(&ctx, &ctx.document->devices,
				    &ctx.document->device_count, sizeof(*slot));

				if (slot) {
					/* Written, as against the three `push_device` sites
					 * below, which invent one. `document.h` says why the
					 * renderer cannot tell them apart otherwise. */
					device.declared = 1;
					*slot = device;
				}
			}
		} else if (strcmp(head, "bluetooth") == 0) {
			ncfg_bluetooth_device_t device;

			if (!ncfg_lower_bluetooth(&ctx, block, &device)) {
				continue;
			}
			{
				ncfg_bluetooth_device_t *slot = ncfg_push(&ctx, &ctx.document->bluetooth,
				    &ctx.document->bluetooth_count, sizeof(*slot));

				if (slot) {
					*slot = device;
				}
			}
		} else if (strcmp(head, "interface") == 0) {
			ncfg_interface_t interface;

			if (!ncfg_lower_interface(&ctx, block, &interface)) {
				continue;
			}
			/* `block->source` rather than `ctx.source`, which the walk over the
			 * block's items has just moved: see `ncfg_record`. */
			ncfg_record(&ctx, block->source, block->block->span, "interfaces[%s]",
			    interface.name);
			/* Its own index: `i` is the loop over blocks this sits in, and
			 * reusing it restarted that loop forever. */
			for (size_t named = 0; named < interface.port_forward_count; named++) {
				if (interface.port_forwards[named].to_host) {
					(void)remember(&ctx, &forwarders, &forwarder_count, interface.name,
					    NULL, block->block->span, block->source);
					break;
				}
			}
			if (interface.dhcp_server && interface.dhcp_server->block_count) {
				(void)remember(&ctx, &blockers, &blocker_count, interface.name, NULL,
				    block->block->span, block->source);
			}
			{
				ncfg_interface_t *slot = ncfg_push(&ctx, &ctx.document->interfaces,
				    &ctx.document->interface_count, sizeof(*slot));

				if (slot) {
					*slot = interface;
				}
			}
		} else if (strcmp(head, "rule") == 0) {
			ncfg_routing_rule_t rule;

			if (!ncfg_lower_rule(&ctx, block, &rule)) {
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "rule.%s", rule.id);
			{
				ncfg_routing_rule_t *slot = ncfg_push(&ctx, &ctx.document->rules,
				    &ctx.document->rule_count, sizeof(*slot));

				if (slot) {
					*slot = rule;
				}
			}
		} else if (strcmp(head, "access_point") == 0) {
			ncfg_access_point_t access_point;

			if (!ncfg_lower_access_point(&ctx, block, &access_point)) {
				continue;
			}
			if (access_point.access_control && access_point.access_control->list_count) {
				(void)remember(&ctx, &referrers, &referrer_count, access_point.id, NULL,
				    block->block->span, block->source);
			}
			if (access_point.security.kind == NCFG_SECURITY_LOGIN) {
				(void)remember(&ctx, &login_points, &login_point_count, access_point.id,
				    NULL, block->block->span, block->source);
			}
			if (ncfg_security_is_enterprise(&access_point.security) &&
			    access_point.security.radius.vlan_count) {
				(void)remember(&ctx, &vlan_points, &vlan_point_count, access_point.id, NULL,
				    block->block->span, block->source);
			}
			check_mesh_radio(&ctx, block->block->span, access_point.device, "access point",
			    access_point.id);
			ncfg_record(&ctx, block->source, block->block->span, "access_point.%s",
			    access_point.id);
			{
				ncfg_access_point_t *slot = ncfg_push(&ctx, &ctx.document->access_points,
				    &ctx.document->access_point_count, sizeof(*slot));

				if (slot) {
					*slot = access_point;
				}
			}
		} else if (strcmp(head, "mesh") == 0) {
			ncfg_mesh_t mesh;

			if (!ncfg_lower_mesh(&ctx, block, &mesh)) {
				continue;
			}
			check_mesh_radio(&ctx, block->block->span, mesh.device, "mesh", mesh.id);
			(void)remember(&ctx, &mesh_spans, &mesh_span_count, mesh.id, NULL,
			    block->block->span, block->source);
			ncfg_record(&ctx, block->source, block->block->span, "mesh.%s", mesh.id);
			{
				ncfg_mesh_t *slot = ncfg_push(&ctx, &ctx.document->meshes,
				    &ctx.document->mesh_count, sizeof(*slot));

				if (slot) {
					*slot = mesh;
				}
			}
		} else if (strcmp(head, "network") == 0) {
			ncfg_wifi_network_t network;

			if (!ncfg_lower_network(&ctx, block, &network)) {
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "network.%s", network.id);
			{
				ncfg_wifi_network_t *slot = ncfg_push(&ctx, &ctx.document->networks,
				    &ctx.document->network_count, sizeof(*slot));

				if (slot) {
					*slot = network;
				}
			}
		} else if (strcmp(head, "dns_record") == 0) {
			ncfg_dns_record_t  record;
			ncfg_dns_record_t *slot;
			size_t             at;
			int                repeated = 0;

			if (!ncfg_lower_dns_record(&ctx, block, &record)) {
				continue;
			}
			for (at = 0; at < ctx.document->dns_record_count; at++) {
				repeated = repeated || strcmp(ctx.document->dns_records[at].name, record.name) == 0;
			}
			if (repeated) {
				/* The merge joins blocks of one label, so this is two
				 * spellings of one name the merge saw as different. */
				ncfg_diag(&ctx, block->block->span, "dns_record `%s` is declared twice",
				    record.name);
				ncfg_dns_record_free(&record);
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "dns_record.%s", record.name);
			slot = ncfg_push(&ctx, &ctx.document->dns_records, &ctx.document->dns_record_count,
			    sizeof(*slot));
			if (slot) {
				*slot = record;
			} else {
				ncfg_dns_record_free(&record);
			}
		} else if (strcmp(head, "block_list") == 0) {
			ncfg_block_list_t  list;
			ncfg_block_list_t *slot;
			size_t             at;
			int                repeated = 0;

			if (!ncfg_lower_block_list(&ctx, block, &list)) {
				continue;
			}
			for (at = 0; at < ctx.document->block_list_count; at++) {
				repeated = repeated || strcmp(ctx.document->block_lists[at].name, list.name) == 0;
			}
			if (repeated) {
				ncfg_diag(&ctx, block->block->span, "block_list `%s` is declared twice",
				    list.name);
				ncfg_block_list_free(&list);
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "block_list.%s", list.name);
			slot = ncfg_push(&ctx, &ctx.document->block_lists, &ctx.document->block_list_count,
			    sizeof(*slot));
			if (slot) {
				*slot = list;
			} else {
				ncfg_block_list_free(&list);
			}
		} else if (strcmp(head, "host_list") == 0) {
			ncfg_host_list_t list;
			size_t           at;
			int              repeated = 0;

			if (!ncfg_lower_host_list(&ctx, block, &list)) {
				continue;
			}
			for (at = 0; at < ctx.document->host_list_count; at++) {
				if (strcmp(ctx.document->host_lists[at].name, list.name) == 0) {
					repeated = 1;
				}
			}
			if (repeated) {
				/* The merge joins blocks of one label, so this is two
				 * spellings of one name the merge saw as different. */
				ncfg_diag(&ctx, block->block->span, "host list `%s` is declared twice",
				    list.name);
				ncfg_strings_free(list.mac, list.mac_count);
				free(list.name);
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "host_list.%s", list.name);
			{
				ncfg_host_list_t *slot = ncfg_push(&ctx, &ctx.document->host_lists,
				    &ctx.document->host_list_count, sizeof(*slot));

				if (slot) {
					*slot = list;
				} else {
					ncfg_strings_free(list.mac, list.mac_count);
					free(list.name);
				}
			}
		} else if (strcmp(head, "linkset") == 0) {
			ncfg_linkset_t set;

			if (!ncfg_lower_linkset(&ctx, block, &set)) {
				continue;
			}
			ncfg_record(&ctx, block->source, block->block->span, "linkset.%s", set.name);
			/* Checked after the loop rather than here: a member may name a
			 * block that has not been read yet, and refusing a forward
			 * reference would make the answer depend on which drop-in the
			 * loader happened to open first. */
			(void)remember(&ctx, &linksets, &linkset_count, set.name, NULL,
			    block->block->span, block->source);
			{
				ncfg_linkset_t *slot = ncfg_push(&ctx, &ctx.document->linksets,
				    &ctx.document->linkset_count, sizeof(*slot));

				if (slot) {
					*slot = set;
				} else {
					ncfg_strings_free(set.members, set.member_count);
					free(set.name);
				}
			}
		} else if (strcmp(head, "switch") == 0) {
			int up;

			if (lower_switch(&ctx, block, &up)) {
				(void)remember(&ctx, &switches, &switch_count, block->block->label,
				    up ? "up" : "down", block->block->span, block->source);
			}
		} else {
			ncfg_diag(&ctx, block->block->span,
			    "unknown top-level block `%s`: the top-level blocks are interface, network, "
			    "device, rule, linkset, access_point, mesh, host_list, dns_record, "
			    "block_list, firewall, preset, zone, translation, switch, swconfig, managed_switch, "
			    "unifi and global",
			    head);
		}
	}

	expand_members(&ctx, memberships, membership_count);
	expand_cable_and_wifi(&ctx);
	expand_ingress_shapers(&ctx, shapers, shaper_count);
	address_over_ipv6(&ctx);
	check_linksets(&ctx, linksets, linkset_count);
	resolve_host_lists(&ctx, referrers, referrer_count);
	/* An isolated port is a bridge's (10.912): the kernel keeps isolation
	 * as a bridge port's setting and has none for a bond's or a lone link. */
	for (i = 0; i < ctx.document->device_count; i++) {
		const ncfg_device_t *device = &ctx.document->devices[i];
		const ncfg_device_t *master = NULL;
		size_t               at;

		if (!device->isolated) {
			continue;
		}
		for (at = 0; device->master && at < ctx.document->device_count; at++) {
			if (strcmp(ctx.document->devices[at].name, device->master) == 0) {
				master = &ctx.document->devices[at];
			}
		}
		if (!master || master->kind.kind != (int)NCFG_KIND_BRIDGE) {
			const ncfg_merged_block_t *written = &merged->blocks[0];

			for (at = 0; at < merged->block_count; at++) {
				const ncfg_ast_block_t *block = merged->blocks[at].block;

				if (strcmp(block->head, "device") == 0 && block->label &&
				    strcmp(block->label, device->name) == 0) {
					written = &merged->blocks[at];
				}
			}
			ctx.source = written->source;
			ncfg_diag(&ctx, written->block->span,
			    "device `%s` is `isolated`, which is a bridge port's setting, and %s",
			    device->name, !device->master ? "it is a port of nothing"
			                                  : "its master is not a bridge this "
			                                    "configuration describes");
		}
	}
	/* The presets first: their rules name host lists as written rules do. */
	/* Zones before presets: 0339's order puts a zone's compiled rules after
	 * the written ones and before any preset's (10.927). */
	ncfg_lower_zones(&ctx);
	ncfg_lower_presets(&ctx, merged);
	resolve_firewall_host_lists(&ctx, firewall_span, firewall_source);
	ctx.source = firewall_source;
	ncfg_lower_firewall_host_addresses(&ctx, firewall_span);
	ncfg_lower_firewall_classes(&ctx, firewall_span);
	resolve_forward_hosts(&ctx, forwarders, forwarder_count);
	resolve_block_lists(&ctx, blockers, blocker_count);
	apply_switches(&ctx, switches, switch_count);
	check_upnp(&ctx);
	check_mdns(&ctx);
	check_away(&ctx);
	check_openconnect(&ctx);
	check_between(&ctx, "iptv", ctx.document->globals.iptv, 1);
	check_between(&ctx, "ipv6_relay", ctx.document->globals.ipv6_relay, 2);
	check_shared_radio(&ctx, mesh_spans, mesh_span_count);
	check_vlan_bridges(&ctx, vlan_points, vlan_point_count);
	check_login_ports(&ctx, login_points, login_point_count);

	deferred_free(memberships, membership_count);
	deferred_free(shapers, shaper_count);
	deferred_free(linksets, linkset_count);
	deferred_free(mesh_spans, mesh_span_count);
	deferred_free(vlan_points, vlan_point_count);
	deferred_free(login_points, login_point_count);
	deferred_free(referrers, referrer_count);
	deferred_free(forwarders, forwarder_count);
	deferred_free(blockers, blocker_count);
	deferred_free(switches, switch_count);

	/*
	 * A table for a document nobody gets is a table of paths into nothing, so
	 * either failure empties it. It is the caller's own structure and it is
	 * left usable rather than merely emptied -- `ncfg_provenance_free` is
	 * `base.h`'s one-free-per-aggregate, and freeing one never filled in is
	 * nothing.
	 */
	if (ctx.failed) {
		ncfg_document_free(ctx.document);
		ncfg_provenance_free(provenance);
		ncfg_error_set(err, err_size, "out of memory compiling the configuration");
		return NULL;
	}
	if (ncfg_diags_any(&ctx)) {
		ncfg_document_free(ctx.document);
		ncfg_provenance_free(provenance);
		ncfg_error_set(err, err_size, "%s",
		    (diags && diags->count) ? diags->at[0].message : "the configuration was refused");
		return NULL;
	}
	return ctx.document;
}

/* ------------------------------------------------------------------------ *
 * The pipeline
 * ------------------------------------------------------------------------ */

ncfg_document_t *ncfg_compile(const ncfg_source_t *sources, size_t count,
    const ncfg_hook_sink_t *hooks, ncfg_lower_diags_t *diags, char *err, size_t err_size)
{
	return ncfg_compile_with_provenance(sources, count, hooks, NULL, diags, err, err_size);
}

ncfg_document_t *ncfg_compile_with_provenance(const ncfg_source_t *sources, size_t count,
    const ncfg_hook_sink_t *hooks, ncfg_provenance_t *provenance, ncfg_lower_diags_t *diags,
    char *err, size_t err_size)
{
	ncfg_lower_diags_t  local = { 0 };
	ncfg_lower_diags_t *kept = diags ? diags : &local;
	ncfg_merged_t      *merged = NULL;
	ncfg_document_t    *document;
	size_t              i;

	if (!ncfg_merge(sources, count, &merged, kept, err, err_size)) {
		ncfg_provenance_free(provenance);
		ncfg_lower_diags_free(&local);
		return NULL;
	}
	document = ncfg_lower_with_provenance(merged, hooks, provenance, kept, err, err_size);
	ncfg_merged_free(merged);
	if (!document) {
		ncfg_lower_diags_free(&local);
		return NULL;
	}
	/*
	 * Ordered by path with the first record for a path kept, which is what
	 * makes two compiles of one configuration produce one `provenance.json` --
	 * the whole reason the positions are a side table rather than fields of
	 * the document. Canonicalising the table before the document, as the Rust
	 * does, because the two are independent: the document's own walk sorts
	 * interfaces, routes and members, and touches neither an addressing list
	 * nor anything a key is built from.
	 */
	if (provenance && !ncfg_provenance_canonicalize(provenance, err, err_size)) {
		ncfg_provenance_free(provenance);
		ncfg_document_free(document);
		ncfg_lower_diags_free(&local);
		return NULL;
	}

	/*
	 * A host-wide "no networking" is applied here rather than by the planner,
	 * so that `ncfg show` and `ncfg plan` say what netcfgd actually wants. A
	 * planner rule would leave the document describing a configuration that
	 * something downstream quietly ignores, which is the shape of every
	 * "netcfgd says it is configured and the machine is not" report.
	 *
	 * It exists because a profile cannot say "every interface on this machine,
	 * down": the language has no wildcard, so it would have to name them, and
	 * the names differ per machine. One host-wide key says it once.
	 */
	if (document->globals.networking == NCFG_NETWORKING_OFF) {
		for (i = 0; i < document->interface_count; i++) {
			document->interfaces[i].enabled = 0;
		}
	}

	/*
	 * Canonicalise before validating so that a diagnostic about, say, a
	 * duplicate interface names the same entry every time regardless of which
	 * drop-in file introduced it.
	 */
	ncfg_document_canonicalize(document);
	if (!ncfg_document_validate(document, err, err_size)) {
		ncfg_lower_ctx_t ctx;
		ncfg_span_t      start;

		/* The document's own sentence, carried as a diagnostic so that one
		 * caller sees one kind of failure. It has no line to point at: the
		 * invariants it checks are about the document as a whole, and the
		 * first line of the first file is the least misleading place to say
		 * so. */
		memset(&ctx, 0, sizeof(ctx));
		memset(&start, 0, sizeof(start));
		start.line = 1;
		start.column = 1;
		ctx.diags = kept;
		ctx.source = count ? sources[0].name : NULL;
		ncfg_diag(&ctx, start, "%s", err);
		ncfg_document_free(document);
		ncfg_provenance_free(provenance);
		ncfg_lower_diags_free(&local);
		return NULL;
	}
	ncfg_lower_diags_free(&local);
	return document;
}
