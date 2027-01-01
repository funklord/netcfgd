/*
 * radio.c -- the supplicant a wireless radio needs before it can join
 * anything, and whether a running one is still asked for.
 *
 * WHY THIS IS A PREREQUISITE AND NOT AN ADDRESSING ACTION
 *   `dot1x.c`'s reason, unchanged: a radio that has not associated carries
 *   nothing, so a DHCP client started first spends its whole backoff sequence
 *   talking to a network it has not joined and then reports a failure whose
 *   real cause is two steps earlier. Decision 0008 puts wired 802.1X and wifi
 *   on the same supplicant, so this is the same op as `dot1x.c`'s and the same
 *   place in the order.
 *
 * WHY IT IS THE LAST PREREQUISITE, AND WHY THAT IS NOT AN ORDERING OF
 * CONVENIENCE
 *   The Rust plans all of them from one function and returns at the first that
 *   applies, which is what makes "one prerequisite per interface" true rather
 *   than a hope. This port has three of its five arms, and this is the last of
 *   them for the reason the Rust gives at each:
 *
 *     * **`dot1x` first**, because an interface carrying that block has said
 *       what its supplicant is for, and starting a second one for the radio
 *       would be two `backend.start` actions for one process.
 *     * **the access point before this one**, because a radio running hostapd
 *       does not also join networks with the same interface -- one radio does
 *       both only with a second virtual interface on the phy, which netcfgd
 *       does not create.
 *
 *   So the guard below is not a tidy-up: without it a radio with an
 *   `access_point` block gets a supplicant *and* a hostapd on one phy, and
 *   nothing downstream would notice, because each pass would be doing exactly
 *   what it was asked.
 *
 * WHAT MAKES AN INTERFACE A RADIO
 *   **Two facts from two places, and neither is enough alone.**
 *
 *   The `device` block supplies the first -- `managed`, and a `wifi { }`
 *   section saying there is radio policy here at all. It cannot supply the
 *   second, because that section is not a statement that the interface *is* a
 *   radio: `portal_check` lives in it and is meaningful on anything, and
 *   `tests/live/portal.sh` puts exactly that on a dummy interface.
 *
 *   The kernel supplies the second, through `ncfg_observed_link_t::wireless`,
 *   which `observed.h` says is carried for this question and no other. The
 *   Rust records what dropping it cost: netcfgd tried to start a supplicant on
 *   a dummy, and only the live suite caught it, the mistake being invisible to
 *   every unit test that had no kernel in it.
 *
 * WHY THE TEARDOWN'S RULE LIVES HERE TOO
 *   `dot1x.c`'s and `access_point.c`'s arrangement, for their reason: the
 *   conditions that start a backend and the conditions that keep one have to
 *   stay the same, and a rule in two files is one that eventually disagrees
 *   with itself. Wrong in the permissive direction leaves a supplicant nobody
 *   owns; wrong in the other direction is netcfgd starting one and killing it
 *   on every reconcile, for ever.
 *
 *   `ncfg_plan_supplicant_wanted` is the whole rule and is in `dot1x.c`,
 *   because one process serves both blocks and cannot be half wanted. This is
 *   its radio half, and the two callers are that function and the pass below
 *   -- which is what the "same conditions" sentence above means here: not two
 *   rules kept in step, one rule asked twice.
 */
#include "plan_internal.h"

#include "ncfg/base.h"
#include "ncfg/station.h"

#include <stdio.h>
#include <string.h>

int ncfg_plan_radio_supplicant_wanted(const ncfg_document_t *desired,
    const ncfg_observed_t *observed, const char *name)
{
	const ncfg_device_t        *device = ncfg_plan_device(desired, name);
	const ncfg_observed_link_t *link;

	/*
	 * **A mesh is a supplicant's job** (10.588), so a radio given to one wants
	 * a supplicant whether or not a `device` block gives it a `wifi` one --
	 * the mesh block is what says the radio is used. `managed = false` still
	 * means it, as everywhere.
	 */
	if (ncfg_document_mesh(desired, name)) {
		if (device && !device->managed) {
			return 0;
		}
		/* A mesh point this plan creates is wanted before it exists
		 * (10.687): the supplicant waits on its creation, as everything on an
		 * interface does, and asking the observation would answer "not a
		 * radio" until the apply after the one that made it. */
		if (device && device->kind.kind == NCFG_KIND_MESH_POINT) {
			return 1;
		}
		link = ncfg_observed_link(observed, name);
		return link && link->wireless;
	}
	if (!device || !device->managed || !device->wifi) {
		return 0;
	}
	/* netcfgd joins it itself (0348), and a supplicant beside it would too. */
	if (device->wifi->backend == NCFG_WIFI_BACKEND_NETCFGD) {
		return 0;
	}
	/*
	 * A radio that has been given an access point is not a station, so a
	 * supplicant left over from before the `access_point` block was written is
	 * unwanted -- and one is not started for a radio that is about to run
	 * hostapd. Both directions of that are this line: without it the two
	 * backends would each be started by the pass that wants it and stopped by
	 * the pass that does not.
	 */
	if (ncfg_plan_access_point_wanted(desired, name)) {
		return 0;
	}
	/* Wanted before it exists, as a mesh point is above (10.748). */
	if (device->kind.kind == NCFG_KIND_RADIO) {
		return 1;
	}
	link = ncfg_observed_link(observed, name);
	return link && link->wireless;
}

void ncfg_plan_radio_supplicant(ncfg_builder_t *builder, const ncfg_interface_t *interface,
    const ncfg_plan_ids_t *base, ncfg_plan_ids_t *out)
{
	/* One prerequisite per interface, and this is the last of them. See the
	 * header: the `dot1x` supplicant is the same process under another name,
	 * and the access point's arm is inside the rule below. */
	if (interface->dot1x) {
		return;
	}
	if (!ncfg_plan_radio_supplicant_wanted(builder->desired, builder->observed,
	    interface->name)) {
		return;
	}
	/*
	 * Through the same function the DHCP client and the access point are
	 * started by, which carries 0079's restart limit and rule 3's wait for
	 * `link.up` without a second copy of either. **The field is the `device`
	 * block's `wifi`, not the interface's**, because that is where somebody
	 * would go to turn this off -- or the `mesh` block, for a radio given to
	 * one (10.588).
	 */
	ncfg_plan_backend(builder, interface->name, NCFG_BACKEND_SUPPLICANT,
	    ncfg_document_mesh(builder->desired, interface->name) ? "mesh" : "wifi", base, out);
}

/*
 * netcfgd's own station (0348, its first step): a radio whose `wifi` block says
 * `backend = "netcfgd"` joins, over nl80211, the open network of the lowest metric
 * that the configuration lets join by itself, and nothing else.
 */
static int own_station(const ncfg_document_t *desired, const ncfg_observed_t *observed,
    const char *name)
{
	const ncfg_device_t        *device = ncfg_plan_device(desired, name);
	const ncfg_observed_link_t *link;

	if (!device || !device->managed || !device->wifi ||
	    device->wifi->backend != NCFG_WIFI_BACKEND_NETCFGD ||
	    ncfg_document_mesh(desired, name) || ncfg_plan_access_point_wanted(desired, name)) {
		return 0;
	}
	if (device->kind.kind == NCFG_KIND_RADIO) {
		return 1;
	}
	link = ncfg_observed_link(observed, name);
	return link && link->wireless;
}

/* Whether LINK has heard SSID lately. */
static int heard_by(const ncfg_observed_link_t *link, const ncfg_ssid_t *ssid)
{
	char   hex[2u * NCFG_SSID_MAX_LEN + 1u];
	size_t at;

	if (!link) {
		return 0;
	}
	for (at = 0; at < ssid->length; at++) {
		(void)snprintf(hex + 2u * at, sizeof(hex) - 2u * at, "%02x", ssid->bytes[at]);
	}
	hex[2u * ssid->length] = '\0';
	for (at = 0; at < link->heard_count; at++) {
		if (strcmp(link->heard[at], hex) == 0) {
			return 1;
		}
	}
	return 0;
}

static void ssid_hex(const ncfg_ssid_t *ssid, char *out, size_t out_size)
{
	size_t at;

	out[0] = '\0';
	for (at = 0; at < ssid->length && 2u * at + 2u < out_size; at++) {
		(void)snprintf(out + 2u * at, out_size - 2u * at, "%02x", ssid->bytes[at]);
	}
}

/* Whether A goes before B: a metric before none, and the lower one. */
static int metric_before(const ncfg_wifi_network_t *a, const ncfg_wifi_network_t *b)
{
	return a->metric.has && (!b->metric.has || a->metric.value < b->metric.value);
}

/* The open network a radio would join: heard, or hidden, the lowest metric. */
static const ncfg_wifi_network_t *open_choice(const ncfg_document_t *desired, const ncfg_observed_link_t *link)
{
	const ncfg_wifi_network_t *chosen = NULL;
	size_t                     at;

	for (at = 0; at < desired->network_count; at++) {
		const ncfg_wifi_network_t *network = &desired->networks[at];

		if (!network->ssid.has || !network->autoconnect || network->security.kind != NCFG_SECURITY_OPEN ||
		    (!network->hidden && !heard_by(link, &network->ssid))) {
			continue;
		}
		if (!chosen || metric_before(network, chosen)) {
			chosen = network;
		}
	}
	return chosen;
}

/*
 * Whether the radio is held by netcfgd's own station, a process (10.1091): a network
 * with a passphrase to hold, and no open one heard that goes before it. The pass below
 * and the teardown both ask this.
 */
int ncfg_plan_station_wanted(const ncfg_document_t *desired, const ncfg_observed_t *observed, const char *name)
{
	const ncfg_wifi_network_t *held = ncfg_station_network(desired);
	const ncfg_wifi_network_t *open;

	if (!held || !own_station(desired, observed, name)) {
		return 0;
	}
	open = open_choice(desired, ncfg_observed_link(observed, name));
	return !open || !metric_before(open, held);
}

static const ncfg_observed_backend_t *station_of(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; observed && at < observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &observed->backends[at];

		if (backend->kind == NCFG_BACKEND_STATION && backend->running && backend->interface &&
		    strcmp(backend->interface, name) == 0) {
			return backend;
		}
	}
	return NULL;
}

/*
 * The station's half: started, after the radio has left an open network it was put in,
 * or started again where it holds another network or an old passphrase. What it does
 * once it runs is its own: it looks, joins and joins again.
 */
static void plan_station(ncfg_builder_t *builder, const ncfg_interface_t *interface,
    const ncfg_observed_link_t *link, const ncfg_plan_ids_t *base, ncfg_plan_ids_t *out)
{
	const ncfg_wifi_network_t     *held = ncfg_station_network(builder->desired);
	const ncfg_observed_backend_t *running = station_of(builder->observed, interface->name);
	ncfg_plan_ids_t                gate = { NULL, 0, 0 };
	ncfg_reason_t                  reason;
	ncfg_op_t                      op;
	ncfg_op_t                      inverse;
	char                           was[2u * NCFG_SSID_MAX_LEN + 1u];
	uint32_t                       id;

	if (running && running->said && strncmp(running->said, "ended ", 6) == 0) {
		/* What it said of its last try, for whoever reads the plan or the window's
		 * banner: keys not agreed is most often another passphrase, which it cannot
		 * mend by trying again. */
		ncfg_plan_warnf(builder->plan, interface->name, strncmp(running->said, "ended no-keys: 802.1X", 21) == 0
		        ? "%s was not let into `%s` by 802.1X, and netcfgd's station tries again by itself: %s"
		        : strncmp(running->said, "ended no-keys", 13) == 0
		        ? "%s could not agree keys with `%s`, most often because the passphrase is another: %s"
		        : "%s is not in `%s` yet, and netcfgd's station tries again by itself: %s",
		    interface->name, held->id, strchr(running->said, ':') ? strchr(running->said, ':') + 2 : running->said);
	}
	if (running) {
		const int other = running->networks_match.has && !running->networks_match.value;
		const int stale = running->secret_matches.has && !running->secret_matches.value;

		if (other || stale) {
			ncfg_op_t stop;
			ncfg_op_t start;

			memset(&stop, 0, sizeof(stop));
			stop.kind = NCFG_OP_BACKEND_STOP;
			stop.u.backend.kind = NCFG_BACKEND_STATION;
			stop.u.backend.iface = interface->name;
			start = stop;
			start.kind = NCFG_OP_BACKEND_START;
			reason = ncfg_plan_reason_differs(interface->name, other ? "wifi.network" : "wifi.passphrase",
			    held->id, other ? "another network" : "an older passphrase");
			id = ncfg_builder_push(builder, &stop, &reason, NULL, 0, &start);
			if (id != NCFG_PLAN_NO_ACTION) {
				id = ncfg_builder_push(builder, &start, &reason, &id, 1u, &stop);
				if (id != NCFG_PLAN_NO_ACTION) {
					ncfg_plan_ids_push(builder->plan, out, id);
				}
			}
		}
		return;
	}
	ncfg_plan_ids_extend(builder->plan, &gate, base);
	/* Put in an open network by netcfgd's own join: left first, as one radio is in one. */
	if (link && link->joined.has) {
		ssid_hex(&link->joined, was, sizeof(was));
		memset(&op, 0, sizeof(op));
		op.kind = NCFG_OP_WIFI_JOIN;
		op.u.wifi_join.name = interface->name;
		inverse = op;
		inverse.u.wifi_join.network = was;
		inverse.u.wifi_join.ssid = was;
		reason = ncfg_plan_reason_differs(interface->name, "wifi.network", held->id, was);
		id = ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count, &inverse);
		if (id != NCFG_PLAN_NO_ACTION) {
			ncfg_plan_ids_push(builder->plan, &gate, id);
		}
	}
	ncfg_plan_backend(builder, interface->name, NCFG_BACKEND_STATION, "wifi.network", &gate, out);
	ncfg_plan_ids_free(&gate);
}

/*
 * The networks with security a radio netcfgd joins itself does not hold, said whether its
 * station runs or not: every one the station holds (10.1091), WPA3's among them since
 * 10.1099, and not its first alone, which named a second WPA2 network left out. An 802.1X
 * one also says why (10.1105), in a warning of its own: most often what wpa_supplicant
 * does and the station does not.
 */
static void say_left_out(ncfg_builder_t *builder, const ncfg_interface_t *interface)
{
	const ncfg_document_t     *desired = builder->desired;
	const ncfg_wifi_network_t *held[NCFG_STATION_NETWORKS_MAX];
	const size_t               count = ncfg_station_networks(desired, held, NCFG_STATION_NETWORKS_MAX);
	char                       left_out[256] = "";
	size_t                     left_count = 0;
	size_t                     at;

	for (at = 0; at < desired->network_count; at++) {
		const ncfg_wifi_network_t *network = &desired->networks[at];
		char                       why[NCFG_ERROR_MAX] = "";
		size_t                     one;

		if (!network->ssid.has || !network->autoconnect || network->security.kind == NCFG_SECURITY_OPEN) {
			continue;
		}
		for (one = 0; one < count && held[one] != network; one++) {
		}
		if (one < count) {
			continue;
		}
		if (network->security.kind == NCFG_SECURITY_EAP &&
		    !ncfg_station_eap_fits(&network->security.eap, why, sizeof(why))) {
			ncfg_plan_warnf(builder->plan, interface->name, "%s: the 802.1X network `%s` %s", interface->name,
			    network->id, why);
		}
		if (strlen(left_out) + strlen(network->id) + 4u < sizeof(left_out)) {
			(void)snprintf(left_out + strlen(left_out), sizeof(left_out) - strlen(left_out), "%s`%s`",
			    left_out[0] ? ", " : "", network->id);
		}
		left_count++;
	}
	if (left_out[0]) {
		ncfg_plan_warnf(builder->plan, interface->name,
		    "%s is joined by netcfgd itself, which joins open networks, OWE's, those with a WPA2 "
		    "or WPA3 passphrase, and 802.1X's by PEAP, TTLS or EAP-TLS against a CA for now (decision "
		    "0348): %s %s left out. `backend = \"wpa_supplicant\"` joins those", interface->name,
		    left_out, left_count > 1u ? "are" : "is");
	}
}

void ncfg_plan_radio_station(ncfg_builder_t *builder, const ncfg_interface_t *interface,
    const ncfg_plan_ids_t *base, ncfg_plan_ids_t *out)
{
	const ncfg_document_t      *desired = builder->desired;
	const ncfg_wifi_network_t  *chosen = NULL;
	const ncfg_observed_link_t *link;
	ncfg_op_t                   op;
	ncfg_op_t                   inverse;
	ncfg_reason_t               reason;
	ncfg_plan_ids_t             gate = { NULL, 0, 0 };
	char                        hex[2u * NCFG_SSID_MAX_LEN + 1u];
	char                        was[2u * NCFG_SSID_MAX_LEN + 1u];
	size_t                      at;
	uint32_t                    id;
	int                         stays = 0;

	if (interface->dot1x || !own_station(desired, builder->observed, interface->name)) {
		return;
	}
	say_left_out(builder, interface);
	link = ncfg_observed_link(builder->observed, interface->name);
	if (ncfg_plan_station_wanted(desired, builder->observed, interface->name)) {
		plan_station(builder, interface, link, base, out);
		return;
	}
	/* The station is going, by the teardown: nothing else joins under it meanwhile. */
	if (station_of(builder->observed, interface->name)) {
		return;
	}
	for (at = 0; at < desired->network_count; at++) {
		const ncfg_wifi_network_t *network = &desired->networks[at];

		if (!network->ssid.has || !network->autoconnect) {
			continue;
		}
		if (network->security.kind != NCFG_SECURITY_OPEN) {
			continue; /* the station's, or said to be left out */
		}
		if (link && link->joined.has && link->joined.length == network->ssid.length &&
		    memcmp(link->joined.bytes, network->ssid.bytes, network->ssid.length) == 0) {
			stays = 1;
		}
		/* Heard, or one that keeps its name to itself, which no look can hear. */
		if (!network->hidden && !heard_by(link, &network->ssid)) {
			continue;
		}
		if (!chosen || (network->metric.has &&
		                   (!chosen->metric.has || network->metric.value < chosen->metric.value))) {
			chosen = network;
		}
	}
	if (chosen && link && link->joined.has && link->joined.length == chosen->ssid.length &&
	    memcmp(link->joined.bytes, chosen->ssid.bytes, chosen->ssid.length) == 0) {
		return;
	}
	/* Nothing it may join is heard: a look, and the join at the pass after. The
	 * network it is in stays, as it may only have gone unheard for a moment. */
	if (!chosen && (stays || !(link && link->joined.has))) {
		if (!stays) {
			memset(&op, 0, sizeof(op));
			op.kind = NCFG_OP_WIFI_SCAN;
			op.u.wifi_join.name = interface->name;
			reason = ncfg_plan_reason_absent(interface->name, "wifi.heard", "an open network");
			gate.count = 0;
			ncfg_plan_ids_extend(builder->plan, &gate, base);
			id = ncfg_builder_link_up(builder, interface->name);
			if (id != NCFG_PLAN_NO_ACTION) {
				ncfg_plan_ids_push(builder->plan, &gate, id);
			}
			(void)ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count, NULL);
			ncfg_plan_ids_free(&gate);
		}
		return;
	}
	ncfg_plan_ids_extend(builder->plan, &gate, base);
	/* Nothing joins on a radio that is down. */
	id = ncfg_builder_link_up(builder, interface->name);
	if (id != NCFG_PLAN_NO_ACTION) {
		ncfg_plan_ids_push(builder->plan, &gate, id);
	}
	memset(&op, 0, sizeof(op));
	op.kind = NCFG_OP_WIFI_JOIN;
	op.u.wifi_join.name = interface->name;
	/* Joined elsewhere: left first, as the kernel joins a station that is in none. */
	if (link && link->joined.has) {
		ssid_hex(&link->joined, was, sizeof(was));
		inverse = op;
		inverse.u.wifi_join.network = was;
		inverse.u.wifi_join.ssid = was;
		reason = chosen ? ncfg_plan_reason_differs(interface->name, "wifi.network", chosen->id, was)
		                : ncfg_plan_reason_unwanted(interface->name, "wifi.network", was);
		id = ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count, &inverse);
		if (id != NCFG_PLAN_NO_ACTION) {
			ncfg_plan_ids_push(builder->plan, &gate, id);
		}
	}
	if (chosen) {
		ssid_hex(&chosen->ssid, hex, sizeof(hex));
		op.u.wifi_join.network = chosen->id;
		op.u.wifi_join.ssid = hex;
		inverse = op;
		inverse.u.wifi_join.network = NULL;
		inverse.u.wifi_join.ssid = NULL;
		reason = ncfg_plan_reason_absent(interface->name, "wifi.network", chosen->id);
		id = ncfg_builder_push(builder, &op, &reason, gate.ids, gate.count, &inverse);
		if (id != NCFG_PLAN_NO_ACTION) {
			ncfg_plan_ids_push(builder->plan, out, id);
		}
	}
	ncfg_plan_ids_free(&gate);
}

/*
 * A radio joining networks cannot be a bridge port, and netcfgd sets the
 * master anyway (0202).
 *
 * **Two opposite arrangements that both put a radio in a bridge**, and the
 * whole of the difference is which end holds the associations. An
 * `access_point` bridged into a LAN is the ordinary way to put wireless
 * clients on the wired subnet, and is fine. A *station* cannot be: it
 * associates in 802.11's three-address mode, so a frame the bridge forwards
 * from another port reaches the access point sourced from an address that
 * never associated, and is dropped.
 *
 * What makes it worth a sentence rather than a refusal is that everything
 * looks right. `link.set_master` succeeds, `bridge link` shows the port, and
 * nothing crosses. netcfgd sets the master because the document asked for it
 * -- refusing would be a guess at what the operator meant -- and says what
 * will happen instead.
 *
 * The condition is `ncfg_plan_radio_supplicant_wanted`'s, asked rather than
 * restated: managed, carrying a `wifi { }` block, wireless in the kernel's
 * own view, and not the serving end of an `access_point`. The last is what
 * keeps this off the bridged access point next door to it.
 */
static void warn_bridged_station(ncfg_builder_t *builder)
{
	size_t i;
	size_t at;

	for (i = 0; i < builder->desired->device_count; i++) {
		const ncfg_device_t *device = &builder->desired->devices[i];

		if (device->kind.kind != NCFG_KIND_BRIDGE) {
			continue;
		}
		for (at = 0; at < device->kind.bridge.member_count; at++) {
			const char *member = device->kind.bridge.members[at];

			/* A mesh point is not a three-address station: 802.11s carries a
			 * bridged frame's own addresses, so a mesh radio in a bridge is
			 * the backhaul working as meant rather than this warning's case. */
			/* Nor for a radio in four-address mode, which is the cure this
			 * warning names: `wds = true` in its `wifi` block (10.587). */
			const ncfg_device_t *radio = member ? ncfg_plan_device(builder->desired,
			    member) : NULL;

			if (!member || !ncfg_plan_radio_supplicant_wanted(builder->desired,
			                   builder->observed, member) ||
			    ncfg_document_mesh(builder->desired, member) ||
			    (radio && radio->wifi && radio->wifi->wds)) {
				continue;
			}
			ncfg_plan_warnf(builder->plan, member,
			    "`%s` is a radio joining networks and a member of the `%s` bridge, "
			    "which cannot work: a station associates in 802.11's three-address "
			    "mode, so a frame the bridge forwards from another port reaches the "
			    "access point sourced from an address that never associated, and is "
			    "dropped. netcfgd sets the master anyway, so the bridge will look "
			    "configured and carry nothing across the wifi. Four-address mode "
			    "(WDS) is what bridges a station and both ends must agree on it -- "
			    "`wds = true` in this radio's `wifi` block, and on the access point; "
			    "otherwise route or NAT between the two. Bridging an `access_point` "
			    "radio is the other case and is fine",
			    member, device->name);
		}
	}
}

/*
 * Say when a radio the document wants to use is switched off.
 *
 * **The gap this closes is not a missing feature, it is a missing sentence.**
 * A blocked radio looks exactly like a network that will not associate: the
 * supplicant starts, the scan comes back empty, nothing fails, and the
 * operator has no way to tell that the hardware is off -- which on a laptop is
 * one keystroke away at all times.
 *
 * **Nothing is refused and nothing is unblocked.** A supplicant on a blocked
 * radio costs nothing and is right the moment the switch comes back, and the
 * block is somebody's deliberate act; 0062 is why netcfgd undoes one only when
 * somebody asks it to (`ncfg wifi on`, 10.1196).
 *
 * **Over the document's interfaces rather than its devices**, which is the
 * Rust's walk and is the wider of the two: an `rfkill` switch belongs to the
 * phy, and an interface asking for addressing on a blocked radio is exactly
 * the arrangement that produces the silence above. A walk over devices would
 * miss an interface whose device block is absent.
 *
 * **The clause is spelled here and not taken from `ncfg_rfkill_remedy`**,
 * which is a departure from that function's own rule that one wording serves
 * every caller. It writes a whole sentence for `status` and `explain` -- "the
 * radio is switched off at phy0 ..." -- and this one is a clause inside a
 * longer sentence that names the interface first and says what netcfgd does
 * next. The Rust keeps the same two wordings for the same two shapes. What
 * must not drift is the *remedy*, and both spellings of it are checked by
 * `tests/live/rfkill.sh` against the same two phrases.
 */
static void warn_blocked_radios(ncfg_builder_t *builder)
{
	size_t i;

	for (i = 0; i < builder->desired->interface_count; i++) {
		const ncfg_interface_t     *interface = &builder->desired->interfaces[i];
		const ncfg_observed_link_t *link;
		const char                 *remedy;
		const char                 *at;

		if (!interface->name) {
			continue;
		}
		link = ncfg_observed_link(builder->observed, interface->name);
		if (!link || !link->rfkill || !ncfg_rfkill_blocked(link->rfkill)) {
			continue;
		}
		remedy = link->rfkill->hard
		    ? "a hardware switch, which nothing in software can clear -- the button or "
		      "slider on the machine"
		    : "a soft block, which `ncfg wifi on` clears";
		at = link->rfkill->switch_ ? link->rfkill->switch_ : "an unnamed switch";
		ncfg_plan_warnf(builder->plan, interface->name,
		    "the radio for %s is switched off at %s: %s. netcfgd configures it anyway, "
		    "and it will associate when the switch comes back",
		    interface->name, at, remedy);
	}
}

/*
 * A radio the document declares and states no `interface` block for.
 *
 * **This is what the blanket sentence that used to stand in `wifi.c` narrowed
 * to.** That one said the supplicant serving a radio was not started by this
 * build at all, which the pass above makes untrue; what survives is the one
 * arrangement in which nothing still happens, and it is silent otherwise.
 *
 * A supplicant is started as an interface's prerequisite and an interface that
 * is not in the document is never walked, so a `device` block with a `wifi`
 * section and no `interface` block produces no supplicant, no `link.up` and no
 * explanation -- which is the failure a warning pass exists to prevent,
 * arrived at by deleting a warning. `access_point.c` says the same thing about
 * hostapd for the same reason, and a radio in both states is left to that one
 * rather than told twice about one missing block.
 *
 * Said only where the kernel agrees the interface is a radio, which is what
 * keeps this quiet: a `wifi { portal_check = ... }` on a dummy is the
 * arrangement `tests/live/portal.sh` uses and is not asking for a supplicant.
 */
void ncfg_plan_radio_warn(ncfg_builder_t *builder)
{
	size_t i;

	for (i = 0; i < builder->desired->device_count; i++) {
		const ncfg_device_t        *device = &builder->desired->devices[i];
		const ncfg_observed_link_t *link;

		if (!device->managed || !device->wifi) {
			continue;
		}
		if (device->wifi->backend == NCFG_WIFI_BACKEND_IWD) {
			ncfg_plan_warnf(builder->plan, device->name,
			    "`%s` asks for iwd, which netcfgd does not drive: it keeps a list of networks "
			    "of its own, where netcfgd's configuration is meant to be the only one "
			    "(decision 0014). It joins nothing until `backend = \"wpa_supplicant\"`, or no "
			    "`backend` at all", device->name);
		}
		if (ncfg_plan_interface(builder->desired, device->name)) {
			continue;
		}
		if (ncfg_plan_access_point_wanted(builder->desired, device->name)) {
			continue;
		}
		link = ncfg_observed_link(builder->observed, device->name);
		if (!link || !link->wireless) {
			continue;
		}
		/* A bridge's port is raised as one (10.944); the supplicant is still
		 * started from the `interface` block alone. */
		if (device->master) {
			ncfg_plan_warnf(builder->plan, device->name,
			    "`%s` is a radio with no `interface` block: it is raised as a port of "
			    "%s, and nothing starts the supplicant that would join the configured "
			    "networks on it. Adding `interface %s { }` is enough",
			    device->name, device->master, device->name);
			continue;
		}
		ncfg_plan_warnf(builder->plan, device->name,
		    "`%s` is a radio with no `interface` block, so nothing brings it up and "
		    "nothing starts the supplicant that would join the configured networks on "
		    "it. Adding `interface %s { }` is enough",
		    device->name, device->name);
	}
	warn_bridged_station(builder);
	warn_blocked_radios(builder);
}
