/*
 * access_point.c -- the hostapd a radio runs: started as the interface's
 * prerequisite, restarted when what it was started with stops matching the
 * document, and stopped when no block asks for it any more.
 *
 * WHY THIS IS A PREREQUISITE AND NOT A LATE PASS
 *   `dot1x.c`'s shape, and the Rust plans the two from one function for that
 *   reason: an 802.1X port that has not authenticated, a radio that is not
 *   running its access point, a radio that has not associated and a PPP
 *   interface that does not exist are four spellings of "there is nothing here
 *   to address yet", and all four belong in the same place in the order.
 *
 *   Here the cost of getting it backwards is the interface's own addresses.
 *   hostapd puts the radio into AP mode through nl80211, which is a mode
 *   change on a link the kernel will only take while it is down -- so an
 *   address added first is an address that may not be there afterwards, and
 *   the plan would have reported it applied. `plan.h` says the action list is
 *   itself a valid execution order, so "before the addressing" has to mean
 *   *earlier in the list*, which is what makes the call site the thing that
 *   decides it: `ncfg_plan_interface_contents` emits this between `link.up`
 *   and the addressing, and `build.c`'s sequence -- which runs after the whole
 *   interface walk -- could not.
 *
 * WHY THE TEARDOWN'S RULE LIVES HERE TOO
 *   `dot1x.c`'s reason, unchanged: the conditions that start a backend and the
 *   conditions that keep one have to stay the same, and a rule in two files is
 *   one that eventually disagrees with itself. Wrong in the permissive
 *   direction leaves an access point nobody owns; wrong in the other direction
 *   is netcfgd starting hostapd and killing it on every reconcile, for ever.
 *
 *   The start has one condition the teardown does not, and it is deliberate.
 *   An interface carrying a `dot1x` block takes the supplicant arm and no
 *   other -- the Rust returns at the first prerequisite it finds -- so an
 *   interface that somehow carries both never starts an access point. The
 *   teardown does not repeat that: it is the permissive direction, and an
 *   access point this build declined to start is not one to stop.
 *
 * WHY A RESTART AND NOT A RELOAD
 *   There is no reload to plan. hostapd reads its file once, at startup
 *   (0026), and `backend_ops.c` refuses `backend.reload` for every kind but
 *   the router advertisement daemon in as many words -- "an access point's
 *   would be a restart" -- because a reload that stops and starts hides a
 *   deauthenticated LAN behind a gentle word. So the plan says stop and start,
 *   and the warning beside it says what that costs.
 *
 * WHAT IS COMPARED, AND WHY IT IS NOT THE FILE
 *   hostapd reports almost nothing back: `GET_CONFIG` gives the SSID and the
 *   ciphers and says nothing about the channel, the band or the regulatory
 *   domain. So the only account of what a running access point is offering is
 *   netcfgd's own record of what it started -- `started_with`, in the model's
 *   vocabulary rather than hostapd's -- and every comparison below is the
 *   document against that record.
 *
 *   **Each one compares the value that would be written, never the value as
 *   the document states it.** An absent `channel` is `channel=0` in the file,
 *   an absent `band` is whatever the channel implies, and a `regdom` is
 *   uppercased on the way out. Comparing any of those as written is true on
 *   every pass, and a plan that restarts an access point on every reconcile is
 *   a permanent deauthentication loop for a document nobody has touched --
 *   which the Rust records having shipped, twice, from both directions (0222).
 *   That is why `ncfg_access_point_effective_band` and `ncfg_security_key_mgmt`
 *   are called rather than reimplemented: one rule with two implementations is
 *   the same loop with a longer fuse.
 */
#include "plan_internal.h"

#include "ncfg/base.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ------------------------------------------------------------------------ *
 * The prerequisite, and whether a running one is still asked for
 * ------------------------------------------------------------------------ */

int ncfg_plan_access_point_wanted(const ncfg_document_t *desired, const char *name)
{
	size_t i;

	if (!name) {
		return 0;
	}
	/*
	 * The document still naming an access point on this device. **Not "this
	 * device is a radio"**: a radio whose `access_point` block was deleted is
	 * exactly the case that has to stop hostapd, and the radio is still a
	 * radio.
	 */
	for (i = 0; i < desired->access_point_count; i++) {
		if (desired->access_points[i].device &&
		    strcmp(desired->access_points[i].device, name) == 0) {
			return 1;
		}
	}
	return 0;
}

void ncfg_plan_access_point(ncfg_builder_t *builder, const ncfg_interface_t *interface,
    const ncfg_plan_ids_t *base, ncfg_plan_ids_t *out)
{
	/* One prerequisite per interface, the supplicant first. See the header. */
	if (interface->dot1x) {
		return;
	}
	if (!ncfg_plan_access_point_wanted(builder->desired, interface->name)) {
		return;
	}
	/*
	 * **Not on a radio this plan is making** (10.754). What hostapd is started
	 * with depends on what the radio can do, read from the observation, and a
	 * device that does not exist yet has none: it came up with no 802.11n and so
	 * no WMM, and the next reconcile, reading the radio, restarted it to add them.
	 * Every boot of a router restarted its access point once, under whoever had
	 * joined. That next reconcile starts it instead, once and as it should be.
	 */
	{
		const ncfg_device_t *device = ncfg_plan_device(builder->desired, interface->name);

		if (device && device->kind.kind == NCFG_KIND_RADIO &&
		    !ncfg_observed_link(builder->observed, interface->name)) {
			ncfg_plan_warnf(builder->plan, interface->name,
			    "the access point on `%s` starts once the radio exists: what it "
			    "can do is read from it, so the apply after this one starts it",
			    interface->name);
			return;
		}
	}
	/*
	 * **Not on a radio that is switched off** (10.792), for 10.791's reason.
	 * hostapd cannot beacon on a blocked radio: it failed with "Could not
	 * connect to kernel driver", nine times in forty seconds in a hull guest,
	 * each failure stopping the rest of the plan and none naming the switch.
	 * `warn_blocked_radios` already says the radio is off and where; the next
	 * observation after the unblock plans the start. Nothing is stopped for
	 * it either: taking a supplicant down for an access point that cannot
	 * come up is the radio left with neither (10.783's shape).
	 */
	{
		const ncfg_observed_link_t *radio =
		    ncfg_observed_link(builder->observed, interface->name);

		if (radio && radio->rfkill && ncfg_rfkill_blocked(radio->rfkill)) {
			return;
		}
	}
	/*
	 * Through the same function a DHCP client is started by, which is what
	 * carries 0079's restart limit and rule 3's wait for `link.up` here
	 * without a second copy of either. A radio hostapd is already running on
	 * is left alone: the identity comparison below is what notices a running
	 * one holding something else, and it is the *only* thing that may, because
	 * an access point cannot be handed anything while it runs.
	 */
	/*
	 * **A radio changing role stops its supplicant first** (10.687). A radio
	 * that was a station or a mesh point has wpa_supplicant on it, which the
	 * access point makes unwanted; stopped by teardown, it would stop after
	 * hostapd started, and a supplicant leaving puts the interface back in
	 * station mode under hostapd -- measured in hull-mesh, `wlan0` left
	 * `managed` by a plan that had started its access point. So it is stopped
	 * here, and the access point waits on it.
	 */
	{
		const ncfg_observed_backend_t *running = NULL;
		ncfg_plan_ids_t                gated = { NULL, 0, 0 };
		size_t                         at;

		for (at = 0; at < builder->observed->backend_count; at++) {
			const ncfg_observed_backend_t *one = &builder->observed->backends[at];

			if (one->running && one->kind == NCFG_BACKEND_SUPPLICANT && one->interface &&
			    strcmp(one->interface, interface->name) == 0) {
				running = one;
			}
		}
		ncfg_plan_ids_extend(builder->plan, &gated, base);
		/* After the bridges its RADIUS VLANs go to are made (10.949):
		 * hostapd adds each VLAN's interface to one as a station arrives in
		 * it, and makes a bridge itself where it finds none -- one nothing
		 * here would address or put in a zone. */
		for (at = 0; at < builder->desired->access_point_count; at++) {
			const ncfg_access_point_t *point = &builder->desired->access_points[at];
			size_t                     vlan;

			if (!point->device || strcmp(point->device, interface->name) != 0 ||
			    !ncfg_security_is_enterprise(&point->security)) {
				continue;
			}
			for (vlan = 0; vlan < point->security.radius.vlan_count; vlan++) {
				ncfg_builder_gate(builder, point->security.radius.vlans[vlan].bridge, &gated);
			}
		}
		if (running && !ncfg_plan_supplicant_wanted(builder->desired, builder->observed,
		        interface->name)) {
			ncfg_op_t     op;
			ncfg_op_t     inverse;
			ncfg_reason_t reason;
			uint32_t      id;

			memset(&op, 0, sizeof(op));
			op.kind = NCFG_OP_BACKEND_STOP;
			op.u.backend.kind = NCFG_BACKEND_SUPPLICANT;
			op.u.backend.iface = running->interface;
			memset(&inverse, 0, sizeof(inverse));
			inverse.kind = NCFG_OP_BACKEND_START;
			inverse.u.backend.kind = NCFG_BACKEND_SUPPLICANT;
			inverse.u.backend.iface = running->interface;
			reason = ncfg_plan_reason_unwanted(running->interface, "wifi/dot1x",
			    ncfg_backend_kind_name(NCFG_BACKEND_SUPPLICANT));
			id = ncfg_builder_push(builder, &op, &reason, base ? base->ids : NULL,
			    base ? base->count : 0u, &inverse);
			ncfg_plan_ids_push(builder->plan, &gated, id);
			ncfg_builder_note_string(builder, &builder->stopped_early,
			    &builder->stopped_early_count, running->interface);
		}
		ncfg_plan_backend(builder, interface->name, NCFG_BACKEND_ACCESS_POINT, "access_point",
		    &gated, out);
		ncfg_plan_ids_free(&gated);
	}
}

/*
 * An access point on a device the document does not declare an interface for.
 *
 * **This is what the blanket sentence that used to stand here narrowed to.**
 * That one said no access point was started, configured or restarted at all,
 * and this file makes it untrue; what survives is the one arrangement in which
 * nothing still happens, and it is silent otherwise. hostapd is started as an
 * interface's prerequisite and an interface that is not in the document is
 * never passed over, so an `access_point` naming a device with no `interface`
 * block produces an empty plan and no explanation -- which is the failure a
 * warning pass exists to prevent, arrived at by deleting a warning.
 */
/*
 * A radio carrying more than one access point, where only the first runs.
 *
 * **One BSS per radio is what this build does.** Both halves at once needs a
 * second virtual interface on the phy, which netcfgd does not create -- so the
 * second `access_point` block naming a device is read, kept, and never
 * started, and the plan that starts the first looks exactly like a plan that
 * did everything asked of it.
 *
 * Said once, by the block that *is* started, and naming the ones that are not:
 * a sentence per ignored block would tell an operator with three of them the
 * same thing three times without ever saying which one won.
 */
static void warn_second_access_point(ncfg_builder_t *builder,
    const ncfg_access_point_t *point)
{
	ncfg_buf_t ignored;
	size_t     count = 0;
	size_t     i;

	if (!point->device) {
		return;
	}
	ncfg_buf_init(&ignored, 0);
	for (i = 0; i < builder->desired->access_point_count; i++) {
		const ncfg_access_point_t *other = &builder->desired->access_points[i];

		if (!other->device || strcmp(other->device, point->device) != 0) {
			continue;
		}
		/* The first block on this device is the one that runs, and anything
		 * before this one in the list means this is not it. */
		if (other == point) {
			break;
		}
		ncfg_buf_free(&ignored);
		return;
	}
	for (i = 0; i < builder->desired->access_point_count; i++) {
		const ncfg_access_point_t *other = &builder->desired->access_points[i];

		if (other == point || !other->device ||
		    strcmp(other->device, point->device) != 0) {
			continue;
		}
		ncfg_buf_addf(&ignored, "%s%s", count ? "`, `" : "", other->id);
		count++;
	}
	if (count != 0u) {
		ncfg_plan_warnf(builder->plan, point->device,
		    "`%s` has more than one access point and this build runs one BSS per "
		    "radio, so `%s` is started and `%s` %s not",
		    point->device, point->id, ncfg_buf_text(&ignored),
		    count == 1u ? "is" : "are");
	}
	ncfg_buf_free(&ignored);
}

/*
 * Whether this device's address comes from somewhere other than its own
 * `interface` block.
 *
 * A bridged access point is the ordinary way to put wireless clients on the
 * wired subnet: the address belongs to the bridge and the radio has none, and
 * it is working correctly. The Rust's own comment records that the warning
 * below fired on exactly that arrangement when it was first written, calling
 * the right answer broken -- "a true statement about one interface offered as
 * a verdict on the whole" (0202).
 *
 * Both spellings, because a document may name members from the bridge or a
 * master from the member and the two mean the same thing.
 */
static int address_is_somewhere_else(const ncfg_document_t *desired, const char *device)
{
	size_t i;
	size_t at;

	for (i = 0; i < desired->device_count; i++) {
		const ncfg_device_t *other = &desired->devices[i];

		if (other->name && strcmp(other->name, device) == 0 && other->master) {
			return 1;
		}
		if (other->kind.kind != NCFG_KIND_BRIDGE) {
			continue;
		}
		for (at = 0; at < other->kind.bridge.member_count; at++) {
			const char *member = other->kind.bridge.members[at];

			if (member && strcmp(member, device) == 0) {
				return 1;
			}
		}
	}
	return 0;
}

/*
 * An access point on an interface with no address.
 *
 * **hostapd running is not an access point working.** The warning above says
 * `interface wlan0 { }` is enough, and it is -- enough to bring the radio up
 * and start hostapd. Following it exactly gives a beaconing SSID a station
 * can associate with and then nothing on this end to talk to. So an address
 * here is necessary and not sufficient, and the sentence says both halves --
 * the second being a `dhcp_server` to give the stations theirs, since 0297
 * (it said "netcfgd serves no DHCP" until then).
 *
 * Only where there IS an `interface` block: with none, the warning above is
 * the one to read, and two warnings about the same missing thing is one of
 * them being noise.
 */
static void warn_no_address(ncfg_builder_t *builder, const ncfg_access_point_t *point)
{
	const ncfg_interface_t *interface = ncfg_plan_interface(builder->desired, point->device);

	if (!interface || interface->addressing_count > 0u) {
		return;
	}
	if (address_is_somewhere_else(builder->desired, point->device)) {
		return;
	}
	ncfg_plan_warnf(builder->plan, point->device,
	    "access point `%s` runs on `%s`, which has no address: a station can associate "
	    "and then has nothing here to talk to. Give the interface an address, and a DHCP "
	    "server to hand the stations theirs -- `interface %s { config = "
	    "\"192.168.4.1/24\"  dhcp_server { dns = [\"...\"] } }` -- or put the radio in a "
	    "bridge whose interface has them",
	    point->id, point->device, point->device);
}

/*
 * An `allow` list with nothing in it.
 *
 * A legitimate thing to write -- it is how an access point is closed without
 * taking it down -- and an easy thing to arrive at by deleting the last
 * station from a list. It compiles either way, because a compile diagnostic
 * is a failure and this is not one, so the difference between the two is said
 * here rather than refused there.
 */
static void warn_empty_allow(ncfg_builder_t *builder, const ncfg_access_point_t *point)
{
	if (!point->access_control || point->access_control->policy != NCFG_ACL_POLICY_ALLOW ||
	    point->access_control->station_count > 0u) {
		return;
	}
	ncfg_plan_warnf(builder->plan, point->device,
	    "access point `%s` has an empty `allow` list, so no station can associate with "
	    "it at all. Remove the `access_control` block to let everyone in",
	    point->id);
}

/* Whether the radio has 802.11n, as the observation read it (10.596): the
 * same answer the executor is handed, so the file and this comparison agree.
 * -1 where it was not answered, which compares with nothing. */
static int radio_has_ht(const ncfg_builder_t *builder, const char *device)
{
	const ncfg_observed_link_t *link = ncfg_observed_link(builder->observed, device);

	return link && link->high_throughput.has ? link->high_throughput.value != 0 : -1;
}

/* The channel plan the access point is given on this radio (10.597,
 * 10.598), by the renderer's own rule and the radio's answer. 20 MHz and no
 * 802.11ac where the radio has no HT or was not answered, which the callers
 * have already kept apart. */
static void radio_plan(const ncfg_builder_t *builder, const ncfg_access_point_t *point,
    const char *device, ncfg_channel_plan_t *plan, const char **why)
{
	const ncfg_observed_link_t *link = ncfg_observed_link(builder->observed, device);
	ncfg_radio_widths_t         widths;
	size_t                      at;

	memset(&widths, 0, sizeof(widths));
	if (link && link->high_throughput.has && link->high_throughput.value) {
		for (at = 0; at < link->forty_mhz_count; at++) {
			widths.forty_mhz_24 |= strcmp(link->forty_mhz[at], "2.4") == 0;
			widths.forty_mhz_5 |= strcmp(link->forty_mhz[at], "5") == 0;
		}
		/* 802.11ac where the radio has it, unless this machine's hostapd was
		 * found built without it -- the line would stop it starting. */
		widths.vht_5 = link->very_high_throughput &&
		    !ncfg_observed_hostapd_lacks(builder->observed, "vht_oper_chwidth");
		widths.vht160_5 = widths.vht_5 && link->hundred_sixty_mhz;
		/* 802.11ax only where the hostapd that runs it has it, or the line
		 * stops it starting (10.600). */
		if (builder->observed->hostapd_has_he.has && builder->observed->hostapd_has_he.value) {
			for (at = 0; at < link->high_efficiency_count; at++) {
				widths.he_24 |= strcmp(link->high_efficiency[at], "2.4") == 0;
				widths.he_5 |= strcmp(link->high_efficiency[at], "5") == 0;
				widths.he_6 |= strcmp(link->high_efficiency[at], "6") == 0;
			}
			widths.he160_6 = widths.he_6 && link->hundred_sixty_mhz_6;
		}
	}
	ncfg_access_point_channel_plan(point, &widths, plan, why);
}

/*
 * A `width` that cannot be given, said rather than run narrower in silence
 * (10.597, 10.598): the reason is the rule's own sentence. Only where the
 * radio's answer was read, since "not known" is not a reason to say no.
 */
/* Whether `regdom` is `country`, in either case. */
static int regdom_is(const char *regdom, const char *country)
{
	return regdom && strcasecmp(regdom, country) == 0;
}

/*
 * What keeps an access point off 6 GHz (10.959), said before hostapd meets it:
 * a radio or a hostapd without 802.11ax there, no country, and a country whose
 * rules allow none.
 */
static void warn_six(ncfg_builder_t *builder, const ncfg_access_point_t *point)
{
	const ncfg_observed_link_t *link = ncfg_observed_link(builder->observed, point->device);
	const ncfg_device_t        *device = ncfg_plan_device(builder->desired, point->device);
	ncfg_channel_plan_t         plan;
	const char                 *why = NULL;

	if (link && link->high_throughput.has) {
		radio_plan(builder, point, point->device, &plan, &why);
		if (why) {
			ncfg_plan_warnf(builder->plan, point->device, plan.width > 20 ?
			    "access point `%s` on 6 GHz runs narrower than its `width`: %s" :
			    "access point `%s` is on 6 GHz: %s, so hostapd may not start there", point->id,
			    why);
		}
	}
	if (!point->regdom && !(device && device->wifi && device->wifi->regdom)) {
		ncfg_plan_warnf(builder->plan, point->device,
		    "access point `%s` is on 6 GHz and names no country: nowhere is 6 GHz allowed "
		    "without one, so hostapd will not start unless something else has set it. Add "
		    "`regdom = \"SE\"`, for yours", point->id);
	} else if (regdom_is(point->regdom ? point->regdom : device->wifi->regdom, "US")) {
		/* Measured (doc/journal.md 10.585): the database marks the whole band
		 * as one to listen on first, and hostapd refuses every channel. */
		ncfg_plan_warnf(builder->plan, point->device,
		    "access point `%s` is on 6 GHz in the US, where Linux's regulatory database "
		    "lets no access point start on that band: hostapd will refuse the channel",
		    point->id);
	}
}

static void warn_width(ncfg_builder_t *builder, const ncfg_access_point_t *point)
{
	const ncfg_observed_link_t *link;
	ncfg_channel_plan_t         plan;
	const char                 *why = NULL;

	if (point->device && point->band && strcmp(point->band, "6") == 0) {
		warn_six(builder, point);
		return;
	}
	if (!point->device || !point->width.has || point->width.value <= 20) {
		return;
	}
	link = ncfg_observed_link(builder->observed, point->device);
	if (!link || !link->high_throughput.has) {
		return;
	}
	if (!link->high_throughput.value) {
		plan.width = 20;
		why = "the radio has no 802.11n";
	} else {
		radio_plan(builder, point, point->device, &plan, &why);
		if (plan.width == 160 && !(point->channel.has &&
		        ncfg_channel_needs_radar_detection(point->channel.value))) {
			/* Said where the channel's own warning would not be: 160 MHz
			 * takes in radar channels from 36 too (measured, 10.599). */
			ncfg_plan_warnf(builder->plan, point->device,
			    "access point `%s` runs at 160 MHz, which takes in channels shared with "
			    "radar: the radio has to listen before it may beacon, so the access point "
			    "will be silent for a minute or so after it starts, and radar can move it. "
			    "`width = 80` needs no such wait", point->id);
		}
		if (plan.width >= point->width.value) {
			return;
		}
		why = why ? why : "that width cannot be given here";
	}
	ncfg_plan_warnf(builder->plan, point->device,
	    "access point `%s` asks for `width = %lld` and runs at %d MHz: %s", point->id,
	    (long long)point->width.value, plan.width, why);
}

/*
 * A feature the document asks of an access point that this machine's hostapd
 * was built without (10.600). hostapd does not skip a line it cannot parse:
 * it refuses the whole file and does not start, so the access point would be
 * stopped by the restart and never come back. A keyword missing from the
 * binary is certain -- the parser matches keys as strings -- so this is said
 * whenever it is so, and the plan goes on: what to do is the operator's.
 */
static void warn_hostapd_build(ncfg_builder_t *builder, const ncfg_access_point_t *point)
{
	static const struct {
		const char *key;
		const char *feature;
		const char *instead;
	} needs[] = {
		{ "sae_password", "WPA3 (SAE)",
		    "set `proto = \"wpa2\"` in its `wifi` block, or install a hostapd with SAE" },
		{ "mobility_domain", "802.11r, for `fast_roaming`",
		    "remove `fast_roaming`, or install a hostapd with 802.11r" },
		{ "bss_transition", "802.11v, which fast roaming and neighbour reports advertise",
		    "remove `fast_roaming` and `neighbour_reports`, or install a hostapd with 802.11v" },
		{ "rrm_neighbor_report", "802.11k, for `neighbour_reports`",
		    "remove `neighbour_reports`, or install a hostapd with 802.11k" },
		{ "wds_sta", "four-address stations, for `wds`",
		    "remove `wds`, or install a hostapd built with it" },
		{ "wps_state", "Wi-Fi Protected Setup, for `join_button`",
		    "remove `join_button`, or install a hostapd built with WPS" },
		{ "auth_server_addr", "a RADIUS client, for a `radius` block (10.947)",
		    "use `psk` or `owe`, or install a hostapd with RADIUS" }
	};
	const char *key_mgmt = ncfg_access_point_key_mgmt(point);
	size_t      at;

	if (!point->device || !builder->observed->hostapd_lacks_count) {
		return;
	}
	for (at = 0; at < sizeof(needs) / sizeof(needs[0]); at++) {
		int wanted;

		switch (at) {
		case 0:
			wanted = key_mgmt && strstr(key_mgmt, "SAE") != NULL;
			break;
		case 1:
			wanted = point->fast_roaming;
			break;
		case 2:
			wanted = point->fast_roaming || point->neighbour_reports;
			break;
		case 3:
			wanted = point->neighbour_reports;
			break;
		case 4:
			wanted = point->wds;
			break;
		case 5:
			wanted = point->join_button;
			break;
		default:
			wanted = ncfg_security_is_enterprise(&point->security);
			break;
		}
		if (wanted && ncfg_observed_hostapd_lacks(builder->observed, needs[at].key)) {
			ncfg_plan_warnf(builder->plan, point->device,
			    "access point `%s` needs hostapd's `%s` (%s), and this machine's hostapd "
			    "was built without it, so it would refuse its configuration and not start: "
			    "%s", point->id, needs[at].key, needs[at].feature, needs[at].instead);
		}
	}
}

void ncfg_plan_access_point_warn(ncfg_builder_t *builder)
{
	size_t i;

	/*
	 * **A repeater has nothing to join without a bridge.** hostapd gives each
	 * four-address station an interface of its own and puts it in the bridge
	 * the radio is in; a radio in none leaves those interfaces in nothing,
	 * which was measured as a repeater that associates and carries no frame.
	 */
	for (i = 0; i < builder->desired->access_point_count; i++) {
		const ncfg_access_point_t *point = &builder->desired->access_points[i];
		const ncfg_device_t       *device;

		if (!point->wds || !point->device) {
			continue;
		}
		device = ncfg_plan_device(builder->desired, point->device);
		if (device && device->master) {
			continue;
		}
		ncfg_plan_warnf(builder->plan, point->device,
		    "access point `%s` takes four-address stations (`wds = true`) and `%s` is in "
		    "no bridge, so the interface hostapd makes for each one joins nothing and a "
		    "repeater associates and carries nothing. Put `%s` in the LAN's bridge",
		    point->id, point->device, point->device);
	}

	/*
	 * **Nor does FT-SAE's key exchange, or FT-EAP's.** hostapd hands such a station's keys
	 * to the next access point over the bridge it is in, as Ethernet frames
	 * of its own (RRB); a radio in none sends them to its own stations and no
	 * other access point hears, so its roam is never a fast one.
	 */
	for (i = 0; i < builder->desired->access_point_count; i++) {
		const ncfg_access_point_t *point = &builder->desired->access_points[i];
		const ncfg_device_t       *device;
		const char                *key_mgmt = ncfg_access_point_key_mgmt(point);
		const int                  logins = ncfg_access_point_roams_logins(point);

		if (!point->device || !key_mgmt || (!logins && !strstr(key_mgmt, "FT-SAE"))) {
			continue;
		}
		device = ncfg_plan_device(builder->desired, point->device);
		if (device && device->master) {
			continue;
		}
		ncfg_plan_warnf(builder->plan, point->device,
		    "access point `%s` roams %s clients fast (`roaming_key`) and `%s` is in no "
		    "bridge, so the keys it hands the other access points go nowhere they listen "
		    "and %s. Put `%s` in the LAN's bridge", point->id, logins ? "its" : "WPA3",
		    point->device, logins ? "every roam is a login" : "a WPA3 roam is a full handshake",
		    point->device);
	}

	for (i = 0; i < builder->desired->access_point_count; i++) {
		const ncfg_access_point_t *point = &builder->desired->access_points[i];

		const ncfg_device_t *radio;

		if (!point->device || ncfg_plan_interface(builder->desired, point->device)) {
			continue;
		}
		/* **A bridge's port is raised as one** (10.944), so "nothing brings
		 * the radio up" was false of the LAN's radios -- the shape every
		 * router has -- while hostapd, which starts from the `interface`
		 * block alone, really is not started. Say only what is true. */
		radio = ncfg_plan_device(builder->desired, point->device);
		if (radio && radio->managed && radio->master) {
			ncfg_plan_warnf(builder->plan, point->device,
			    "access point `%s` runs on `%s`, which has no `interface` block: it is "
			    "raised as a port of %s, and nothing starts hostapd on it. Adding "
			    "`interface %s { }` is enough",
			    point->id, point->device, radio->master, point->device);
			continue;
		}
		ncfg_plan_warnf(builder->plan, point->device,
		    "access point `%s` runs on `%s`, which has no `interface` block, so nothing "
		    "brings the radio up and nothing starts hostapd on it. Adding "
		    "`interface %s { }` is enough",
		    point->id, point->device, point->device);
	}
	for (i = 0; i < builder->desired->access_point_count; i++) {
		const ncfg_access_point_t *point = &builder->desired->access_points[i];

		/*
		 * **A silent access point that is working correctly.** A DFS channel
		 * has to be listened on before the radio may beacon, so hostapd comes
		 * up, says nothing for a minute or so, and only then appears in a
		 * scan. Every part of netcfgd reports success meanwhile, which is
		 * exactly when somebody starts looking for the fault.
		 */
		if (point->channel.has &&
		    !(point->band && strcmp(point->band, "6") == 0) &&
		    ncfg_channel_needs_radar_detection(point->channel.value)) {
			ncfg_plan_warnf(builder->plan, point->device,
			    "access point `%s` is on channel %lld, which is shared with radar "
			    "in most regulatory domains: the radio has to listen on it before "
			    "it may beacon, so the access point will be silent for a minute or "
			    "so after this apply returns -- longer on some channels. Channels "
			    "36 to 48 and 149 upwards need no such wait",
			    point->id, (long long)point->channel.value);
		}
		warn_no_address(builder, point);
		warn_empty_allow(builder, point);
		warn_second_access_point(builder, point);
		warn_width(builder, point);
		warn_hostapd_build(builder, point);
	}
}

/* ------------------------------------------------------------------------ *
 * The restart
 * ------------------------------------------------------------------------ */

/*
 * The stop and the start, as one pair with one reason.
 *
 * Answers whether the restart was planned at all. A guard can refuse the stop
 * and an unmanaged device drops it, and emitting the start on its own would
 * bring the access point up a *second* time rather than back up.
 */
static int restart(ncfg_builder_t *builder, const char *device, const ncfg_reason_t *reason)
{
	ncfg_op_t stop;
	ncfg_op_t start;
	uint32_t  id;

	memset(&stop, 0, sizeof(stop));
	stop.kind = NCFG_OP_BACKEND_STOP;
	stop.u.backend.kind = NCFG_BACKEND_ACCESS_POINT;
	stop.u.backend.iface = device;
	memset(&start, 0, sizeof(start));
	start.kind = NCFG_OP_BACKEND_START;
	start.u.backend.kind = NCFG_BACKEND_ACCESS_POINT;
	start.u.backend.iface = device;

	id = ncfg_builder_push(builder, &stop, reason, NULL, 0, &start);
	if (id == NCFG_PLAN_NO_ACTION) {
		return 0;
	}
	(void)ncfg_builder_push(builder, &start, reason, &id, 1u, &stop);
	return 1;
}

/* An SSID as the document writes it: lowercase hex, because 802.11 places no
 * encoding requirement on one and a name that is not text still has to reach a
 * reason line. `document.h` has the whole of the reason. */
static void ssid_hex(const ncfg_ssid_t *ssid, char *out, size_t out_size)
{
	static const char digits[] = "0123456789abcdef";
	size_t            at;

	for (at = 0u; at < ssid->length && (at * 2u) + 2u < out_size; at++) {
		out[at * 2u] = digits[ssid->bytes[at] >> 4];
		out[(at * 2u) + 1u] = digits[ssid->bytes[at] & 0x0fu];
	}
	out[at * 2u] = '\0';
}

/* A channel as the operator would read it back, never a bare `0`: absent and
 * zero are one statement to hostapd and two different things to say. */
static void channel_text(const ncfg_optint_t *channel, char *out, size_t out_size)
{
	if (!channel->has) {
		(void)snprintf(out, out_size, "<absent>");
		return;
	}
	(void)snprintf(out, out_size, "%lld", (long long)channel->value);
}

/*
 * The RADIUS server an access point asks, as `ADDRESS port PORT`, or
 * `<absent>` (10.947). The document's side spells the default port, as the
 * renderer writes it: a file saying 1812 and a document saying nothing are
 * the same server, and comparing them as written would restart for ever.
 */
static void radius_wanted_text(const ncfg_access_point_t *point, char *out, size_t out_size)
{
	/* A `login`'s is the FreeRADIUS beside it, on its radio's port (10.954). */
	if (point->security.kind == NCFG_SECURITY_LOGIN && point->device) {
		(void)snprintf(out, out_size, "127.0.0.1 port %u", ncfg_login_port(point->device));
		return;
	}
	if (point->security.kind != NCFG_SECURITY_RADIUS || !point->security.radius.server) {
		(void)snprintf(out, out_size, "<absent>");
		return;
	}
	(void)snprintf(out, out_size, "%s port %lld", point->security.radius.server,
	    (long long)(point->security.radius.port.has ? point->security.radius.port.value :
	        NCFG_RADIUS_PORT));
}

static void radius_started_text(const ncfg_observed_access_point_t *started, char *out,
    size_t out_size)
{
	if (!started->radius_server) {
		(void)snprintf(out, out_size, "<absent>");
		return;
	}
	(void)snprintf(out, out_size, "%s port %lld", started->radius_server,
	    (long long)(started->radius_port.has ? started->radius_port.value : NCFG_RADIUS_PORT));
}

/* Whether the radio sits in a bridge other than the one the document puts it
 * in, or in one where the document puts it in none (10.951). */
static int bridge_moved(const ncfg_builder_t *builder, const char *device)
{
	const ncfg_device_t        *radio = ncfg_plan_device(builder->desired, device);
	const ncfg_observed_link_t *link = ncfg_observed_link(builder->observed, device);
	const char                 *wanted = radio ? radio->master : NULL;

	if (!link || !link->master) {
		return 0;
	}
	return !wanted || strcmp(wanted, link->master) != 0;
}

/* Whether the VLANs file an access point was started with differs from the
 * one the document would write (10.949). No file and no VLANs are one. An
 * allocation that fails says nothing differs, as a restart on that ground
 * would be one nothing asked for. */
static int vlans_differ(const ncfg_access_point_t *point,
    const ncfg_observed_access_point_t *started)
{
	char *wanted = ncfg_access_point_vlans_text(point);
	int   differ;

	if (!wanted) {
		return 0;
	}
	differ = strcmp(wanted, started->radius_vlans ? started->radius_vlans : "") != 0;
	free(wanted);
	return differ;
}

/* The regulatory domain as the renderer writes it, which is upper case. */
static void regdom_text(const char *regdom, char *out, size_t out_size)
{
	size_t at;

	if (!regdom) {
		(void)snprintf(out, out_size, "<absent>");
		return;
	}
	for (at = 0u; regdom[at] != '\0' && at + 1u < out_size; at++) {
		char letter = regdom[at];

		if (letter >= 'a' && letter <= 'z') {
			letter = (char)(letter - ('a' - 'A'));
		}
		out[at] = letter;
	}
	out[at] = '\0';
}

/* Two optional strings, where absent equals absent. */
static int same_text(const char *left, const char *right)
{
	if (!left || !right) {
		return left == right;
	}
	return strcmp(left, right) == 0;
}

/* The width a hostapd was started with, out of what its file said. */
static int started_width(const ncfg_observed_access_point_t *started)
{
	if (started->hundred_sixty_mhz) {
		return 160;
	}
	return started->eighty_mhz ? 80 : (started->forty_mhz ? 40 : 20);
}

int ncfg_plan_access_point_restart_identity(ncfg_builder_t *builder,
    const ncfg_access_point_t *point, const ncfg_observed_backend_t *running)
{
	const ncfg_observed_access_point_t *started = running->started_with;
	const char                         *device = point->device;
	const char                         *field;
	char                                desired[NCFG_SSID_MAX_LEN * 2u + 1u];
	char                                observed[NCFG_SSID_MAX_LEN * 2u + 1u];
	char                                domain[NCFG_MOBILITY_DOMAIN_TEXT_MAX];
	char                                radius_wanted[NCFG_SSID_MAX_LEN * 2u + 1u];
	char                                radius_started[NCFG_SSID_MAX_LEN * 2u + 1u];
	ncfg_channel_plan_t                 wanted;
	ncfg_optint_t                       wanted_channel;
	ncfg_reason_t                       reason;

	ncfg_access_point_mobility_domain(point, domain);
	radio_plan(builder, point, device, &wanted, NULL);
	if (!started) {
		/*
		 * **Said rather than passed over, because the silence is the whole
		 * hazard.** With no record there is nothing to compare the document
		 * against, so an edited identity plans nothing and hostapd goes on
		 * offering what it was started with -- which looks exactly like a
		 * converged machine. The station lists are the one part of the block
		 * that can still be converged, because they are read back out of the
		 * running process rather than out of a record.
		 */
		ncfg_plan_warnf(builder->plan, device,
		    "netcfgd has no record of what the access point running on %s was started "
		    "with, so an edited `ssid`, `band`, `channel`, `security`, `hidden`, "
		    "`isolate_stations`, `join_button`, `regdom`, bridge, RADIUS server or fast roaming is not noticed and hostapd goes "
		    "on offering what it has: its station lists are the only part of the block that converges without "
		    "being restarted",
		    device);
		return 0;
	}
	radius_wanted_text(point, radius_wanted, sizeof(radius_wanted));
	radius_started_text(started, radius_started, sizeof(radius_started));

	if (started->ssid.length != point->ssid.length ||
	    memcmp(started->ssid.bytes, point->ssid.bytes, point->ssid.length) != 0) {
		field = "access_point.ssid";
		ssid_hex(&point->ssid, desired, sizeof(desired));
		ssid_hex(&started->ssid, observed, sizeof(observed));
	} else if (ncfg_access_point_channel(point) !=
	    (started->channel.has ? started->channel.value : 0)) {
		/*
		 * **The number this build would write, against the number in the file
		 * it wrote.** An absent `channel` is hostapd's `channel=0` -- "survey
		 * and choose" -- so absent and `0` are one statement and compare
		 * equal, while absent against `36` is an operator who deleted the line
		 * to get automatic selection back and must not be left pinned to 36.
		 * The Rust shipped both halves of this wrong in turn (0222): comparing
		 * `None` against `Some(0)` restarted for ever, and the guard that
		 * silenced it silenced the real edit with it.
		 */
		field = "access_point.channel";
		wanted_channel.has = 1;
		wanted_channel.value = ncfg_access_point_channel(point);
		channel_text(wanted_channel.value ? &wanted_channel : &point->channel, desired,
		    sizeof(desired));
		channel_text(&started->channel, observed, sizeof(observed));
	} else if (!same_text(ncfg_access_point_effective_band(point->band, &point->channel),
	    started->band)) {
		/*
		 * Derived before comparing, for the reason the channel is. An absent
		 * `band` means "work it out from the channel" and the file records
		 * what was worked out, so comparing the two as written restarts an
		 * access point that never changed -- and guarding on the document
		 * having stated one leaves an operator who deleted `band = "5"` on 5
		 * GHz for ever with nothing in the plan to say so.
		 *
		 * **Rendered as the effective band as well, which the Rust does not
		 * do**: it compares the derived value and then prints the stated one,
		 * so deleting `band = "5"` produces a reason with an empty desired
		 * field. project.md records it.
		 */
		field = "access_point.band";
		(void)snprintf(desired, sizeof(desired), "%s",
		    ncfg_access_point_effective_band(point->band, &point->channel) ?
		    ncfg_access_point_effective_band(point->band, &point->channel) : "<absent>");
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->band ? started->band : "<absent>");
	} else if (!same_text(ncfg_access_point_key_mgmt(point), started->key_mgmt)) {
		/*
		 * **The generation, which nothing else notices changing.** hostapd
		 * reads its file once, so an access point started as WPA2 goes on
		 * offering WPA2 however the document is edited -- and the secret
		 * comparison below says nothing about it, because changing `proto`
		 * with the same passphrase changes no secret. A document that says
		 * WPA3 against a radio running WPA2 is the one disagreement here that
		 * costs more than a restart.
		 */
		/* Through the access point's own rule, since fast roaming adds FT-PSK
		 * to what the security alone would spell -- and an access point
		 * turning it on or off is this arm too. */
		field = "access_point.wifi.proto";
		(void)snprintf(desired, sizeof(desired), "%s",
		    ncfg_access_point_key_mgmt(point) ? ncfg_access_point_key_mgmt(point) : "open");
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->key_mgmt ? started->key_mgmt : "open");
	} else if (point->fast_roaming && !same_text(domain, started->mobility_domain)) {
		/* The domain moving under an unchanged key management: an explicit
		 * `mobility_domain` edited, or the SSID it is derived from. hostapd
		 * would go on advertising the old one, splitting this access point from
		 * the rest of its network with nothing else here noticing. */
		field = "access_point.mobility_domain";
		(void)snprintf(desired, sizeof(desired), "%s", domain);
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->mobility_domain ? started->mobility_domain : "<absent>");
	} else if ((started->wds != 0) != (point->wds != 0)) {
		/* hostapd reads `wds_sta` once, so a repeater turned on or off is a
		 * restart; absent in the file is "off", as `hidden`'s is. */
		field = "access_point.wds";
		(void)snprintf(desired, sizeof(desired), "%s", point->wds ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s", started->wds ? "true" : "false");
	} else if ((started->neighbour_reports != 0) != (point->neighbour_reports != 0)) {
		/* `rrm_neighbor_report` is read once too (10.595). */
		field = "access_point.neighbour_reports";
		(void)snprintf(desired, sizeof(desired), "%s",
		    point->neighbour_reports ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->neighbour_reports ? "true" : "false");
	} else if ((started->isolate_stations != 0) != (point->isolate_stations != 0)) {
		/* `ap_isolate` is read once as well (10.648). */
		field = "access_point.isolate_stations";
		(void)snprintf(desired, sizeof(desired), "%s",
		    point->isolate_stations ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->isolate_stations ? "true" : "false");
	} else if ((started->join_button != 0) != (point->join_button != 0)) {
		/* `wps_state` is read once as well (10.1183). */
		field = "access_point.join_button";
		(void)snprintf(desired, sizeof(desired), "%s", point->join_button ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s", started->join_button ? "true" : "false");
	} else if (!wanted.op_class && radio_has_ht(builder, device) >= 0 &&
	    (started->high_throughput != 0) != (radio_has_ht(builder, device) != 0)) {
		/* `ieee80211n` is read once, and is the radio's answer rather than the
		 * document's (10.596): an access point started before this build
		 * wrote it is restarted once to take its HT rates. Not on 6 GHz,
		 * which has none and is written none (10.959). */
		field = "access_point.ieee80211n";
		(void)snprintf(desired, sizeof(desired), "%s",
		    radio_has_ht(builder, device) ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->high_throughput ? "true" : "false");
	} else if (radio_has_ht(builder, device) > 0 && started_width(started) != wanted.width) {
		/* `ht_capab` and `vht_oper_chwidth` are read once as well (10.597,
		 * 10.598). Compared only where the radio's answer was read, for
		 * `ieee80211n`'s reason. */
		field = "access_point.width";
		(void)snprintf(desired, sizeof(desired), "%d", wanted.width);
		(void)snprintf(observed, sizeof(observed), "%d", started_width(started));
	} else if (radio_has_ht(builder, device) > 0 &&
	    (started->high_efficiency != 0) != (wanted.he != 0)) {
		/* `ieee80211ax` is read once (10.600). */
		field = "access_point.ieee80211ax";
		(void)snprintf(desired, sizeof(desired), "%s", wanted.he ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->high_efficiency ? "true" : "false");
	} else if (radio_has_ht(builder, device) > 0 &&
	    (started->very_high_throughput != 0) != (wanted.vht != 0)) {
		field = "access_point.ieee80211ac";
		(void)snprintf(desired, sizeof(desired), "%s", wanted.vht ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->very_high_throughput ? "true" : "false");
	} else if ((started->hidden != 0) != (point->hidden != 0)) {
		/* `ignore_broadcast_ssid` is written only when asked, so its absence
		 * is "not hidden" rather than "not known" and needs no guard. */
		field = "access_point.hidden";
		(void)snprintf(desired, sizeof(desired), "%s", point->hidden ? "true" : "false");
		(void)snprintf(observed, sizeof(observed), "%s", started->hidden ? "true" : "false");
	} else if ((point->regdom || started->regdom) &&
	    !(point->regdom && started->regdom && strcasecmp(point->regdom, started->regdom) == 0)) {
		/* Compared case-insensitively and printed upper case, which is what
		 * the renderer writes: a document saying `se` against a file saying
		 * `SE` is the same access point, and comparing them as written is the
		 * channel arm's defect reached from another direction. */
		field = "access_point.regdom";
		regdom_text(point->regdom, desired, sizeof(desired));
		regdom_text(started->regdom, observed, sizeof(observed));
	} else if (bridge_moved(builder, device)) {
		/* The radio's bridge, which hostapd puts it in once, at start
		 * (`bridge=`), and which the planner leaves to it (10.951): a
		 * document moving the radio to another bridge, or out of one, is
		 * a restart, or the radio stays where it was with every plan
		 * saying nothing. A radio in no bridge is left alone -- hostapd
		 * failing to bridge it is not fixed by starting it again. */
		const ncfg_device_t     *radio = ncfg_plan_device(builder->desired, device);
		const ncfg_observed_link_t *link = ncfg_observed_link(builder->observed, device);

		field = "access_point.bridge";
		(void)snprintf(desired, sizeof(desired), "%s",
		    radio && radio->master ? radio->master : "<absent>");
		(void)snprintf(observed, sizeof(observed), "%s",
		    link && link->master ? link->master : "<absent>");
	} else if (vlans_differ(point, started)) {
		/* The VLANs file, read once too (10.949): a VLAN moved to another
		 * bridge, added or removed, keeps its old home until a restart. */
		field = "access_point.wifi.radius.vlan";
		(void)snprintf(desired, sizeof(desired), "%zu VLAN(s)",
		    ncfg_security_is_enterprise(&point->security) ? point->security.radius.vlan_count : 0u);
		(void)snprintf(observed, sizeof(observed), "%s",
		    started->radius_vlans ? "a different list" : "none");
	} else if (strcmp(radius_wanted, radius_started) != 0) {
		/* The RADIUS server, read once (10.947): pointed elsewhere, hostapd
		 * goes on asking the old one, and neither the key management nor
		 * the secret has changed to say so. */
		field = "access_point.wifi.radius";
		(void)snprintf(desired, sizeof(desired), "%s", radius_wanted);
		(void)snprintf(observed, sizeof(observed), "%s", radius_started);
	} else if (running->secret_matches.has && !running->secret_matches.value) {
		/*
		 * The value is not here and must not be. What the observation carries
		 * is the answer, computed where both halves were already in hand
		 * (0052) -- so the reason names the field and says which way it went,
		 * and nothing in this plan can print a passphrase.
		 */
		/* The roaming key is compared beside the passphrase and answered in
		 * the same boolean, so the reason names both where there are two. */
		/* And the field is the kind's own: a RADIUS network's shared
		 * secret, or a login's certificate (10.954), not a passphrase. */
		field = point->security.kind == NCFG_SECURITY_LOGIN ?
		        (point->security.radius.client_ca ?
		            "access_point.wifi.login.certificate or client_ca" :
		            "access_point.wifi.login.certificate") :
		    point->security.kind == NCFG_SECURITY_RADIUS ? (ncfg_access_point_roams_logins(point) ?
		        "access_point.wifi.radius.secret or roaming_key" : "access_point.wifi.radius.secret") :
		    point->roaming_key && point->fast_roaming ?
		        "access_point.wifi.psk or roaming_key" : "access_point.wifi.psk";
		(void)snprintf(desired, sizeof(desired), "the secret store's");
		(void)snprintf(observed, sizeof(observed), "what the access point was started with");
	} else {
		return 0;
	}

	ncfg_plan_warnf(builder->plan, device,
	    "%s changed, which hostapd only reads at startup, so the access point on %s is "
	    "restarted -- every station associated with it is deauthenticated and reconnects",
	    field, device);
	reason = ncfg_plan_reason_differs(device, field, desired, observed);
	return restart(builder, device, &reason);
}

void ncfg_plan_access_point_restart_policy(ncfg_builder_t *builder, const char *device,
    const ncfg_observed_policy_t *live, const ncfg_access_control_t *wanted)
{
	const char   *desired = wanted ? ncfg_plan_acl_policy_word(wanted->policy) : "<absent>";
	const char   *observed = live->kind == NCFG_OBSERVED_POLICY_SET ?
	    ncfg_plan_acl_policy_word(live->policy) : "<absent>";
	ncfg_reason_t reason;

	/*
	 * The one change to an `access_control` block that cannot be made in
	 * place, and it is unavoidable for a different reason from the identity
	 * above. `macaddr_acl` *is* settable over the control socket -- but
	 * nothing disassociates on the change and nothing reports it back, so
	 * netcfgd would be converging a value it could never confirm, and the
	 * failure mode is an open network reported as a closed one.
	 */
	ncfg_plan_warnf(builder->plan, device,
	    "the access control policy on %s changed, which hostapd only reads at startup, so "
	    "the access point is restarted -- every station associated with it is "
	    "deauthenticated and reconnects. Changing the stations in a list does not cost "
	    "this",
	    device);
	reason = ncfg_plan_reason_differs(device, "access_point.access_control.policy", desired,
	    observed);
	(void)restart(builder, device, &reason);
}
