/*
 * plan_radio_test.c -- the supplicant a wireless radio needs: started, not
 * started twice, and stopped.
 *
 * WHAT THESE ARE FOR
 *   **A machine whose wifi is an ordinary WPA network cannot come up without
 *   this pass**, which is why the gap it closes was worth a wave of its own:
 *   the planner started a supplicant for a wired 802.1X port and for nothing
 *   else, so a laptop with one radio and a `network` block got a `link.up`, no
 *   supplicant and no explanation.
 *
 *   The cases here are mostly about the *other* direction, because that is
 *   where the cost is. A supplicant started beside a hostapd on one phy, or a
 *   second one started beside the `dot1x` one, is two processes fighting over
 *   a radio; and a rule that starts one while the teardown does not want it is
 *   netcfgd starting a supplicant and killing it on every reconcile, for ever
 *   -- which is what the Rust's idempotence gate caught the day
 *   `supplicant_wanted` did not know a kind existed. So every start case has
 *   its teardown case beside it, and both are asked of one rule.
 *
 * WHAT A FIXTURE IS
 *   `planfix.h`'s: two JSON documents and nothing else. Nothing here touches a
 *   radio, talks to a supplicant, opens a socket or writes a file -- a plan is
 *   a pure function of a document and an observation, which is what lets this
 *   suite run on a workstation whose network must not be disturbed.
 */
/* The rule itself, which is not in the planner's public face: two of its
 * conditions produce the same plan whether or not it knows about them, and a
 * check that cannot see a condition is not a check on it. */
#include "../src/plan/plan_internal.h"
#include "planfix.h"
#include "ncfg/station.h"

#include <stdio.h>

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

/* A plan that should have nothing in it, printing what it had if it does. */
static int quiet(const ncfg_plan_t *plan)
{
	char names[512];

	if (plan && ncfg_plan_is_empty(plan)) {
		return 1;
	}
	if (plan) {
		planfix_names(plan, names, sizeof(names));
		printf("  expected nothing to do; the plan is [%s]\n", names);
	}
	return 0;
}

/* A device the document says is a radio, and one it says nothing about. */
#define RADIO_DEVICE "{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},\"wifi\":{}}"
#define UNMANAGED_RADIO_DEVICE \
	"{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},\"managed\":false,\"wifi\":{}}"
#define PLAIN_DEVICE "{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"}}"

#define INTERFACE "{\"name\":\"wlan0\",\"addressing\":[]}"
#define ADDRESSED_INTERFACE \
	"{\"name\":\"wlan0\",\"addressing\":[{\"source\":\"static\"," \
	"\"address\":\"192.168.4.2/24\"}]}"
#define DOT1X_INTERFACE \
	"{\"name\":\"wlan0\",\"addressing\":[],\"dot1x\":{\"method\":\"peap\"," \
	"\"identity\":\"dave\",\"password\":{\"provider\":\"file\",\"name\":\"dot1x\"}}}"

/*
 * The kernel's answer, which is the half a `device` block cannot supply: a
 * `wifi { }` section is not a statement that the interface is a radio, and
 * `tests/live/portal.sh` puts one on a dummy.
 */
#define RADIO_LINK PLANFIX_LINK("wlan0", ",\"wireless\":true")
#define WIRED_LINK PLANFIX_LINK("wlan0", "")
/* A radio the kernel has and has not brought up, so `link.up` is planned and
 * something can be shown to wait for it. */
#define DOWN_RADIO_LINK \
	"{\"name\":\"wlan0\",\"index\":2,\"mtu\":1500,\"up\":false,\"carrier\":true," \
	"\"ownership\":\"unknown\",\"wireless\":true}"

#define ACCESS_POINT \
	",\"access_points\":[{\"id\":\"home\",\"ssid\":\"686f6d65\",\"device\":\"wlan0\"," \
	"\"security\":{\"type\":\"open\"}}]"

#define SUPPLICANT_RUNNING \
	"\"backends\":[{\"kind\":\"supplicant\",\"interface\":\"wlan0\",\"running\":true}]"

/* ------------------------------------------------------------------------ *
 * The start
 * ------------------------------------------------------------------------ */

/* 10.792: an access point on a radio that is switched off is not started --
 * hostapd failed on it every pass, stopping the plan -- and is once the switch
 * is back. */
static void an_access_point_on_a_radio_switched_off_waits_for_it(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(PLAIN_DEVICE, ADDRESSED_INTERFACE, "", ACCESS_POINT,
	    "\"links\":[{\"name\":\"wlan0\",\"index\":2,\"mtu\":1500,\"up\":false,"
	    "\"carrier\":false,\"ownership\":\"unknown\",\"wireless\":true,"
	    "\"rfkill\":{\"switch\":\"phy0\",\"soft\":true,\"hard\":false}}]",
	    &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;

	check(plan && !start, "an access point on a radio switched off is not started");
	check(plan && planfix_warned(plan, "switched off"), "  and the plan says the radio is off");
	planfix_release(plan, document, observed);

	plan = planfix_plan(PLAIN_DEVICE, ADDRESSED_INTERFACE, "", ACCESS_POINT,
	    "\"links\":[" DOWN_RADIO_LINK "]", &document, &observed);
	start = plan ? planfix_action(plan, "backend.start") : NULL;
	check(start && start->op.u.backend.kind == NCFG_BACKEND_ACCESS_POINT,
	    "  and is, once the switch is back");
	planfix_release(plan, document, observed);
}

static void a_radio_the_machine_has_gets_a_supplicant(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO_DEVICE, INTERFACE, "", "",
	    "\"links\":[" DOWN_RADIO_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;
	const ncfg_action_t *up = plan ? planfix_action(plan, "link.up") : NULL;

	check(start != NULL, "a managed radio the kernel reports starts a supplicant");
	check(start && start->op.u.backend.kind == NCFG_BACKEND_SUPPLICANT,
	    "as a supplicant rather than some other backend");
	/* The `device` block's `wifi`, not the interface's: that is where somebody
	 * would go to turn this off. */
	check(start && start->reason.field && strcmp(start->reason.field, "wifi") == 0,
	    "and the reason names the `wifi` block an operator would go and edit");
	check(start && start->reason.desired &&
	    strcmp(start->reason.desired, "supplicant") == 0,
	    "and says what is absent in the model's word for it");
	/* Rule 3: there is no interface for a supplicant to attach to before
	 * `link.up`, which is the same wait a DHCP client takes. */
	check(start && up && planfix_depends_on(start, up->id),
	    "and it waits for `link.up`, there being nothing to attach to before that");
	check(start && start->has_inverse && start->inverse.kind == NCFG_OP_BACKEND_STOP,
	    "and it can be undone, which is what commit-confirm reverts with");
	planfix_release(plan, document, observed);
}

/*
 * A radio given to a mesh gets a supplicant without a `wifi` block (10.588):
 * the `mesh` block is what says the radio is used, and the reason names it.
 * `managed = false` still means it.
 */
#define MESH \
	",\"meshes\":[{\"id\":\"backhaul\",\"mesh_id\":\"6261636b6861756c\"," \
	"\"device\":\"wlan0\",\"security\":{\"type\":\"open\"},\"channel\":1}]"

static void a_radio_given_to_a_mesh_gets_a_supplicant(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(PLAIN_DEVICE, INTERFACE, "", MESH,
	    "\"links\":[" DOWN_RADIO_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;

	check(start && start->op.u.backend.kind == NCFG_BACKEND_SUPPLICANT,
	    "a radio given to a mesh starts a supplicant with no `wifi` block");
	check(start && start->reason.field && strcmp(start->reason.field, "mesh") == 0,
	    "  and the reason names the `mesh` block, which is what to edit");
	planfix_release(plan, document, observed);

	plan = planfix_plan(UNMANAGED_RADIO_DEVICE, INTERFACE, "", MESH,
	    "\"links\":[" DOWN_RADIO_LINK "]", &document, &observed);
	check(plan && !planfix_action(plan, "backend.start"),
	    "while an unmanaged radio starts nothing, a mesh or not");
	planfix_release(plan, document, observed);
}

/*
 * A repeater: a radio in a bridge, in four-address mode (10.587 item 4).
 *
 * The mode is set before the radio is enslaved -- the kernel will not bridge a
 * three-address station -- and the warning that a bridged station cannot work
 * is not given for one that has the cure. A radio already in the mode plans
 * nothing for it.
 */
#define WDS_RADIO \
	"{\"name\":\"br0\",\"kind\":{\"kind\":\"bridge\",\"members\":[\"wlan0\"]," \
	"\"stp\":false}},{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"}," \
	"\"master\":\"br0\",\"wifi\":{\"wds\":true}}"
#define BRIDGE_AND_RADIO \
	"{\"name\":\"br0\",\"addressing\":[]},{\"name\":\"wlan0\",\"addressing\":[]}"

static void a_repeater_radio_is_four_address_before_it_is_bridged(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(WDS_RADIO, BRIDGE_AND_RADIO, "", "",
	    "\"links\":[" RADIO_LINK "]", &document, &observed);
	const ncfg_action_t *wds = plan ? planfix_action(plan, "link.set_wds") : NULL;
	const ncfg_action_t *master = plan ? planfix_action(plan, "link.set_master") : NULL;

	check(wds && wds->op.u.set_wds.on, "a repeater's radio is put in four-address mode");
	check(wds && master && planfix_depends_on(master, wds->id),
	    "  before it is bridged, which the kernel refuses a three-address station");
	check(plan && !planfix_warned(plan, "three-address"),
	    "  and is not warned that a bridged station cannot work");
	planfix_release(plan, document, observed);

	plan = planfix_plan(WDS_RADIO, BRIDGE_AND_RADIO, "", "",
	    "\"links\":[" PLANFIX_LINK("wlan0", ",\"wireless\":true,\"wds\":true") "]",
	    &document, &observed);
	check(plan && !planfix_action(plan, "link.set_wds"),
	    "a radio already in four-address mode plans nothing for it");
	planfix_release(plan, document, observed);
}

/* 10.1184: a radio's power saving is what the document says, where it says. */
#define PS_RADIO(how) \
	"{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},\"wifi\":{\"powersave\":\"" how "\"}}"
#define PS_LINK(is) "\"links\":[" PLANFIX_LINK("wlan0", ",\"wireless\":true" is) "]"

static void a_radio_saves_power_as_the_document_says(void)
{
	static const struct {
		const char *radio;
		const char *links;
		int         acts;
		int         on;
		int         warns;
		const char *what;
	} cases[] = {
		{ PS_RADIO("off"), PS_LINK(",\"power_save\":true"), 1, 0, 0, "`off` turns it off" },
		{ PS_RADIO("on"), PS_LINK(",\"power_save\":false"), 1, 1, 0, "`on` turns it on" },
		{ PS_RADIO("off"), PS_LINK(",\"power_save\":false"), 0, 0, 0, "one that is off already is left" },
		{ PS_RADIO("default"), PS_LINK(",\"power_save\":true"), 0, 0, 0,
		  "`default` is the driver's own, whatever it is" },
		{ PS_RADIO("off"), PS_LINK(""), 0, 0, 1, "a radio that does not say is warned about" },
	};
	size_t at;

	for (at = 0; at < sizeof(cases) / sizeof(cases[0]); at++) {
		ncfg_document_t     *document;
		ncfg_observed_t     *observed;
		ncfg_plan_t         *plan = planfix_plan(cases[at].radio,
		            "{\"name\":\"wlan0\",\"addressing\":[]}", "", "", cases[at].links, &document,
		            &observed);
		const ncfg_action_t *set = plan ? planfix_action(plan, "wifi.set_power_save") : NULL;

		check(plan && (set != NULL) == cases[at].acts &&
		        (!set || (set->op.u.set_wds.on != 0) == cases[at].on) &&
		        planfix_warned(plan, "`powersave` on wlan0 is left") == cases[at].warns,
		    cases[at].what);
		planfix_release(plan, document, observed);
	}
}

/*
 * The addressing waits on it, which is the whole reason this is a prerequisite
 * and not an addressing action: a radio that has not associated carries
 * nothing, so a client started first spends its backoff talking to a network
 * this machine has not joined and then reports a failure whose cause is two
 * steps earlier.
 */
static void the_addressing_waits_for_the_supplicant(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO_DEVICE, ADDRESSED_INTERFACE, "", "",
	    "\"links\":[" DOWN_RADIO_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;
	const ncfg_action_t *address = plan ? planfix_action(plan, "addr.add") : NULL;

	check(start && address, "a radio with an address plans both the supplicant and the "
	    "address");
	check(start && address && planfix_depends_on(address, start->id),
	    "and the address waits for the supplicant rather than for a radio that has "
	    "joined nothing");
	/* `plan.h` says the action list is itself a valid execution order, so
	 * "before the addressing" has to mean earlier in the list as well. */
	check(start && address && start->id < address->id,
	    "and comes first in the list, which is itself a valid execution order");
	planfix_release(plan, document, observed);
}

static void a_supplicant_already_running_is_not_started_again(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO_DEVICE, INTERFACE, "", "",
	    "\"links\":[" RADIO_LINK "]," SUPPLICANT_RUNNING, &document, &observed);

	check(quiet(plan), "applying a radio's configuration twice plans nothing the second time");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * What is not a radio
 * ------------------------------------------------------------------------ */

/*
 * **Two facts from two places, and the document cannot supply the second.** A
 * `wifi { }` section carries `portal_check`, which is meaningful on anything,
 * so taking the block as a claim that the interface is a radio makes netcfgd
 * start a supplicant on a dummy -- which is what the Rust's live suite caught
 * and no unit test of its could.
 */
static void a_wifi_block_on_something_that_is_not_a_radio_starts_nothing(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO_DEVICE, INTERFACE, "", "",
	    "\"links\":[" WIRED_LINK "]", &document, &observed);

	check(plan && !planfix_action(plan, "backend.start"),
	    "a `wifi` block on an interface the kernel does not call wireless starts nothing");
	planfix_release(plan, document, observed);
}

static void an_unmanaged_radio_starts_nothing(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(UNMANAGED_RADIO_DEVICE, INTERFACE, "", "",
	    "\"links\":[" RADIO_LINK "]", &document, &observed);

	check(plan && !planfix_action(plan, "backend.start"),
	    "and neither does a radio the document says netcfgd does not manage");
	planfix_release(plan, document, observed);
}

/*
 * **The `managed` condition, asked of the rule directly, because the plan
 * cannot show it.** `ncfg_builder_push` drops every action on an unmanaged
 * device and the clearing filter takes one out of the document altogether, so
 * the check above answers the same whether or not this rule knows the word --
 * measured by deleting the condition and watching nothing go red. The rule is
 * where the answer belongs, being what the pass and the teardown both ask, so
 * it is checked where a mistake in it can be seen.
 *
 * The managed radio beside it is the control: without it this would pass
 * against a rule that answered no to everything.
 */
static void the_rule_answers_for_a_radio_the_document_does_not_manage(void)
{
	ncfg_document_t *unmanaged = planfix_document(UNMANAGED_RADIO_DEVICE, INTERFACE, "", "");
	ncfg_document_t *managed = planfix_document(RADIO_DEVICE, INTERFACE, "", "");
	ncfg_observed_t *observed = planfix_observed("\"links\":[" RADIO_LINK "]");

	check(unmanaged && observed &&
	    !ncfg_plan_radio_supplicant_wanted(unmanaged, observed, "wlan0"),
	    "the rule answers no for a radio the document says netcfgd does not manage");
	check(managed && observed &&
	    ncfg_plan_radio_supplicant_wanted(managed, observed, "wlan0"),
	    "and yes for the same radio managed, so the answer is about `managed`");
	/* The teardown's, which is the same rule reached from the other side: one
	 * process serves both blocks and cannot be half wanted. */
	check(unmanaged && observed &&
	    !ncfg_plan_supplicant_wanted(unmanaged, observed, "wlan0"),
	    "and the teardown's rule is the same rule, so it answers the same way");
	ncfg_document_free(unmanaged);
	ncfg_document_free(managed);
	ncfg_observed_free(observed);
}

/* ------------------------------------------------------------------------ *
 * One prerequisite per interface
 * ------------------------------------------------------------------------ */

/*
 * **A radio running an access point does not also join networks with the same
 * interface.** One radio does both only with a second virtual interface on the
 * phy, which netcfgd does not create -- so the two would be two processes
 * fighting over one device, and each pass would be doing exactly what it was
 * asked.
 */
static void a_radio_running_an_access_point_gets_hostapd_and_not_a_supplicant(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO_DEVICE, INTERFACE, "", ACCESS_POINT,
	    "\"links\":[" RADIO_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;

	check(start && start->op.u.backend.kind == NCFG_BACKEND_ACCESS_POINT,
	    "a radio with an `access_point` block starts hostapd");
	check(plan && planfix_count(plan, "backend.start") == 1u,
	    "and exactly one backend, the supplicant being what a radio that joins needs");
	planfix_release(plan, document, observed);
}

/*
 * And the arm above it. An interface carrying a `dot1x` block has said what
 * its supplicant is for; asking again because the device is also a radio is
 * two `backend.start` actions for one process, and the second would report
 * `wpa_supplicant` already running on every apply.
 */
static void a_radio_that_authenticates_gets_one_supplicant_and_not_two(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO_DEVICE, DOT1X_INTERFACE, "", "",
	    "\"links\":[" RADIO_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;

	check(plan && planfix_count(plan, "backend.start") == 1u,
	    "a radio with a `dot1x` block starts one supplicant and not two");
	check(start && start->reason.field && strcmp(start->reason.field, "dot1x") == 0,
	    "and the block it names is the one that decided, which is `dot1x`");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * The teardown, which is the same rule
 * ------------------------------------------------------------------------ */

static void the_rule_that_keeps_a_radios_supplicant_is_the_rule_that_starts_one(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	const ncfg_action_t *stop;
	ncfg_plan_t         *plan;

	/*
	 * The `wifi` block deleted, so nothing would start one: the permissive
	 * direction here leaves a supplicant nobody owns.
	 */
	plan = planfix_plan(PLAIN_DEVICE, INTERFACE, "", "",
	    "\"links\":[" RADIO_LINK "]," SUPPLICANT_RUNNING, &document, &observed);
	stop = plan ? planfix_for_field(plan, "backend.stop", "wifi/dot1x") : NULL;
	check(stop != NULL, "a supplicant on a device whose `wifi` block went is stopped");
	/* `planfix_for_field` above is what asserts the field, which names both
	 * blocks because one process cannot be half wanted. */
	check(stop && stop->op.u.backend.kind == NCFG_BACKEND_SUPPLICANT,
	    "and it is the supplicant that is stopped and not something else on the radio");
	planfix_release(plan, document, observed);

	/*
	 * And the kernel's half of the same rule, which is the direction that
	 * matters: a supplicant this build would not start is one it must not
	 * keep, or the two answers disagree and the disagreement is a plan that
	 * starts something and stops it on alternate reconciles.
	 */
	plan = planfix_plan(RADIO_DEVICE, INTERFACE, "", "",
	    "\"links\":[" WIRED_LINK "]," SUPPLICANT_RUNNING, &document, &observed);
	check(plan && planfix_action(plan, "backend.stop") != NULL,
	    "and so is one on an interface the kernel does not call wireless");
	planfix_release(plan, document, observed);

	/* The access point's arm, from the teardown's side: a radio that has been
	 * given an access point is not a station, so a supplicant left over from
	 * before the block was written is unwanted. */
	plan = planfix_plan(RADIO_DEVICE, INTERFACE, "", ACCESS_POINT,
	    "\"links\":[" RADIO_LINK "]," SUPPLICANT_RUNNING, &document, &observed);
	check(plan && planfix_action(plan, "backend.stop") != NULL,
	    "and so is one on a radio that now runs an access point instead");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * What is left of the warning
 * ------------------------------------------------------------------------ */

/*
 * **The blanket sentence is gone and one arrangement is left.** It said the
 * supplicant serving a radio was not started by this build of the planner,
 * which plans no backend actions at all; the pass above makes the first half
 * untrue and `dot1x.c`, `advertise.c` and `access_point.c` had already made
 * the second.
 *
 * What survives is the radio a `device` block declares and no `interface`
 * block names: the prerequisite is planned from the interface walk, so such a
 * radio gets no supplicant, no `link.up` and -- without this -- no explanation
 * either.
 *
 * **The tail of the sentence is what is asserted**, not a fragment near the
 * front: `ncfg_plan_warnf` formats into `NCFG_ERROR_MAX` and a warning that
 * did not fit is cut, so a check that reads only the opening words cannot
 * fail whatever happens to the rest.
 */
static void a_radio_with_no_interface_block_is_said_rather_than_passed_over(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO_DEVICE, "", "", "",
	    "\"links\":[" RADIO_LINK "]", &document, &observed);

	check(plan && planfix_warned(plan, "`wlan0` is a radio with no `interface` block"),
	    "a radio the document declares and states no `interface` block for is said");
	check(plan && planfix_warned(plan, "Adding `interface wlan0 { }` is enough"),
	    "and the sentence arrives whole, which is what the remedy is in");
	check(plan && !planfix_warned(plan, "is not started by this build of the planner"),
	    "and the blanket sentence it narrowed from is gone");
	planfix_release(plan, document, observed);
}

static void the_radio_this_build_does_start_one_for_is_not_warned_about(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO_DEVICE, INTERFACE, "", "",
	    "\"links\":[" RADIO_LINK "]", &document, &observed);

	/* **This radio's sentence, not any sentence with those words in it.**
	 * `warn_inert_devices` says "has a `device` block and no `interface`
	 * block" about every device without one, radio or not, and it is right to
	 * -- so a check on the shorter phrase stopped discriminating the moment
	 * that pass landed, and failed here for a warning that belongs. What this
	 * case is about is the supplicant. */
	check(plan && !planfix_warned(plan, "is a radio with no `interface` block"),
	    "a radio with an `interface` block is not told about a block it has");
	planfix_release(plan, document, observed);

	/* And the arrangement that is not asking for a supplicant at all: a
	 * `wifi { portal_check = ... }` on something that is not a radio is what
	 * `tests/live/portal.sh` writes, and a sentence about every one of those
	 * is noise rather than news. */
	plan = planfix_plan(RADIO_DEVICE, "", "", "", "\"links\":[" WIRED_LINK "]",
	    &document, &observed);
	check(plan && !planfix_warned(plan, "is a radio with no `interface` block"),
	    "and neither is a `wifi` block on something the kernel does not call wireless");
	planfix_release(plan, document, observed);

	/* A radio with an access point and no interface block is one missing
	 * block, and `access_point.c` already says so in its own words. */
	plan = planfix_plan(RADIO_DEVICE, "", "", ACCESS_POINT, "\"links\":[" RADIO_LINK "]",
	    &document, &observed);
	check(plan && planfix_warned(plan, "which has no `interface` block"),
	    "a radio with an access point and no `interface` block is told once");
	check(plan && !planfix_warned(plan, "is a radio with no `interface` block"),
	    "and not twice about the one block it is missing");
	planfix_release(plan, document, observed);
}

/*
 * A choice the language takes and netcfgd cannot carry out is said by the
 * plan, and no action that must fail is planned for it, which would stop the
 * rest of the apply.
 */
static void what_netcfgd_does_not_run_is_said_before_it_is_tried(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(
	    "{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},"
	    "\"wifi\":{\"backend\":\"iwd\"}}", INTERFACE, "", "", "\"links\":[" RADIO_LINK "]", &document,
	    &observed);

	check(plan && planfix_warned(plan, "asks for iwd, which netcfgd does not drive"),
	    "a radio given to iwd is said to join nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(PLAIN_DEVICE,
	    "{\"name\":\"wlan0\",\"addressing\":[],\"advertise\":{\"prefixes\":[],"
	    "\"static_prefixes\":[\"fd00:7::/64\"],\"backend\":\"odhcpd\"}}", "", "",
	    "\"links\":[" WIRED_LINK "]", &document, &observed);
	check(plan && planfix_warned(plan, "names `odhcpd` to advertise it") &&
	    !planfix_action(plan, "backend.start"),
	    "  and odhcpd is said to be nothing netcfgd starts, and is not planned");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * netcfgd's own station (0348)
 * ------------------------------------------------------------------------ */

#define OWN_RADIO \
	"{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},\"wifi\":{\"backend\":\"netcfgd\"}}"
/* "Cafe" and "Hall", open, "Home" with a passphrase after both, and "Lab", WPA3 alone. */
#define OPEN_NETWORKS \
	"{\"id\":\"Cafe\",\"ssid\":\"43616665\",\"security\":{\"type\":\"open\"},\"metric\":20}," \
	"{\"id\":\"Hall\",\"ssid\":\"48616c6c\",\"security\":{\"type\":\"open\"},\"metric\":10},"
/* A network the station does not join: 802.1X. Until 10.1099 this was a WPA3 one, and
 * until 10.1102 one of OWE's. */
#define LAB_NETWORK \
	"{\"id\":\"Lab\",\"ssid\":\"4c6162\",\"security\":{\"type\":\"eap\",\"method\":\"peap\"," \
	"\"identity\":\"someone\"},\"metric\":40}"
#define WPA3_NETWORK \
	"{\"id\":\"Loft\",\"ssid\":\"4c6f6674\",\"security\":{\"type\":\"psk\",\"proto\":\"wpa3\"," \
	"\"passphrase\":{\"provider\":\"file\",\"name\":\"loft\"}},\"metric\":30}"
#define HOME_NETWORK(metric) \
	"{\"id\":\"Home\",\"ssid\":\"486f6d65\",\"security\":{\"type\":\"psk\"," \
	"\"passphrase\":{\"provider\":\"file\",\"name\":\"home\"}},\"metric\":" metric "},"
#define OWN_NETWORKS OPEN_NETWORKS HOME_NETWORK("30") LAB_NETWORK
/* Home first: what netcfgd's own station holds. */
#define HOME_FIRST OPEN_NETWORKS HOME_NETWORK("1") LAB_NETWORK
#define JOINED(ssid) \
	"{\"name\":\"wlan0\",\"index\":2,\"mtu\":1500,\"up\":true,\"carrier\":true," \
	"\"ownership\":\"unknown\",\"wireless\":true,\"joined\":\"" ssid "\"," \
	"\"heard\":[\"43616665\",\"48616c6c\"]}"
/* Up and in no network, hearing what is given. */
#define HEARING(heard) \
	"{\"name\":\"wlan0\",\"index\":2,\"mtu\":1500,\"up\":true,\"carrier\":false," \
	"\"ownership\":\"unknown\",\"wireless\":true,\"heard\":[" heard "]}"

static void a_radio_netcfgd_joins_itself_joins_the_open_network_first(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(OWN_RADIO, INTERFACE, OWN_NETWORKS, "",
	    "\"links\":[" HEARING("\"43616665\",\"48616c6c\"") "]", &document, &observed);
	const ncfg_action_t *join = plan ? planfix_action(plan, "wifi.join") : NULL;
	const ncfg_action_t *up;

	check(plan && !planfix_action(plan, "backend.start"),
	    "a radio netcfgd joins itself gets no supplicant");
	check(join && join->op.u.wifi_join.network && strcmp(join->op.u.wifi_join.network, "Hall") == 0 &&
	        strcmp(join->op.u.wifi_join.ssid, "48616c6c") == 0,
	    "  and joins the open network of the lowest metric");
	check(join && join->has_inverse && !join->inverse.u.wifi_join.network,
	    "  and leaving it is what undoes that");
	check(plan && planfix_warned(plan, "`Lab` is left out") && !planfix_warned(plan, "`Home`"),
	    "  and a network of 802.1X is said to be left out, and the WPA2 one not");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, OWN_NETWORKS, "",
	    "\"links\":[" HEARING("\"43616665\"") "]", &document, &observed);
	join = plan ? planfix_action(plan, "wifi.join") : NULL;
	check(join && strcmp(join->op.u.wifi_join.network, "Cafe") == 0,
	    "with the first one not heard, the next is joined");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, OPEN_NETWORKS LAB_NETWORK, "",
	    "\"links\":[" DOWN_RADIO_LINK "]", &document, &observed);
	join = plan ? planfix_action(plan, "wifi.scan") : NULL;
	up = plan ? planfix_action(plan, "link.up") : NULL;
	check(join && !planfix_action(plan, "wifi.join"),
	    "with none of them heard, it looks rather than joins");
	check(join && up && planfix_depends_on(join, up->id), "  once the radio is up");
	check(plan && !planfix_warned(plan, "cannot be undone"),
	    "  and a look is not said to be past undoing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE,
	    "{\"id\":\"Attic\",\"ssid\":\"4174746963\",\"hidden\":true,"
	    "\"security\":{\"type\":\"open\"}}", "",
	    "\"links\":[" HEARING("") "]", &document, &observed);
	join = plan ? planfix_action(plan, "wifi.join") : NULL;
	check(join && strcmp(join->op.u.wifi_join.network, "Attic") == 0,
	    "a hidden network, which no look hears, is joined all the same");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, OWN_NETWORKS, "",
	    "\"links\":[" JOINED("48616c6c") "]", &document, &observed);
	check(plan && !planfix_action(plan, "wifi.join") && !planfix_action(plan, "wifi.scan"),
	    "joined to it, nothing is to do");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, OWN_NETWORKS, "",
	    "\"links\":[" JOINED("43616665") "]", &document, &observed);
	check(plan && planfix_count(plan, "wifi.join") == 2u,
	    "joined to another, it is left and the right one joined");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, "", "", "\"links\":[" JOINED("43616665") "]",
	    &document, &observed);
	join = plan ? planfix_action(plan, "wifi.join") : NULL;
	check(join && !join->op.u.wifi_join.network && planfix_count(plan, "wifi.join") == 1u,
	    "with no open network named, the one joined is left");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO_DEVICE, INTERFACE, OWN_NETWORKS, "",
	    "\"links\":[" DOWN_RADIO_LINK "]", &document, &observed);
	check(plan && !planfix_action(plan, "wifi.join") && planfix_action(plan, "backend.start"),
	    "a radio left to wpa_supplicant is joined by it, as before");
	planfix_release(plan, document, observed);
}

#define STATION_RUNNING(extra) \
	"\"backends\":[{\"kind\":\"station\",\"interface\":\"wlan0\",\"running\":true" extra "}]"

/* 10.1091: a network with a passphrase is held by netcfgd's own station, a process. */
static void a_network_with_a_passphrase_is_held_by_the_station(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_FIRST, "",
	    "\"links\":[" HEARING("\"43616665\",\"48616c6c\"") "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;
	const ncfg_action_t *leave;

	check(start && start->op.u.backend.kind == NCFG_BACKEND_STATION && !planfix_action(plan, "wifi.join") &&
	        !planfix_action(plan, "wifi.scan"),
	    "a network with a WPA2 passphrase before the open ones starts netcfgd's station, and joins nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_FIRST, "", "\"links\":[" DOWN_RADIO_LINK "]", &document,
	    &observed);
	start = plan ? planfix_action(plan, "backend.start") : NULL;
	check(start && planfix_action(plan, "link.up") && planfix_depends_on(start, planfix_action(plan, "link.up")->id) &&
	        !planfix_action(plan, "wifi.scan"),
	    "  once the radio is up, and with no look of its own: the station looks");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_FIRST, "", "\"links\":[" JOINED("43616665") "]", &document,
	    &observed);
	start = plan ? planfix_action(plan, "backend.start") : NULL;
	leave = plan ? planfix_action(plan, "wifi.join") : NULL;
	check(start && leave && !leave->op.u.wifi_join.network && planfix_depends_on(start, leave->id),
	    "in an open network, the radio leaves it before the station starts");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_FIRST, "",
	    "\"links\":[" JOINED("486f6d65") "]," STATION_RUNNING(""), &document, &observed);
	check(quiet(plan), "a station running and joined has nothing to do");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_FIRST, "",
	    "\"links\":[" HEARING("") "]," STATION_RUNNING(",\"networks_match\":false"), &document, &observed);
	check(plan && planfix_action(plan, "backend.stop") && planfix_action(plan, "backend.start") &&
	        planfix_depends_on(planfix_action(plan, "backend.start"), planfix_action(plan, "backend.stop")->id),
	    "one holding another network is started again");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_FIRST, "",
	    "\"links\":[" JOINED("486f6d65") "]," STATION_RUNNING(",\"secret_matches\":false"), &document, &observed);
	check(plan && planfix_count(plan, "backend.stop") == 1u && planfix_count(plan, "backend.start") == 1u,
	    "and one with an older passphrase too");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_FIRST, "",
	    "\"links\":[" HEARING("") "]," STATION_RUNNING(",\"said\":\"ended no-keys: no keys were agreed\""),
	    &document, &observed);
	check(plan && planfix_warned(plan, "most often because the passphrase is another") &&
	        !planfix_action(plan, "backend.stop"),
	    "keys it could not agree are said, as another passphrase most often, and it is let try again");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, OWN_NETWORKS, "",
	    "\"links\":[" JOINED("486f6d65") "]," STATION_RUNNING(""), &document, &observed);
	check(plan && planfix_action(plan, "backend.stop") && !planfix_action(plan, "wifi.join"),
	    "an open network heard before it stops the station, and is joined at the pass after");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE,
	    "{\"id\":\"Barn\",\"ssid\":\"4261726e\",\"security\":{\"type\":\"psk\","
	    "\"passphrase\":{\"provider\":\"file\",\"name\":\"barn\"}}}," HOME_NETWORK("20")
	    "{\"id\":\"Work\",\"ssid\":\"576f726b\",\"security\":{\"type\":\"psk\","
	    "\"passphrase\":{\"provider\":\"file\",\"name\":\"work\"}},\"metric\":5}," LAB_NETWORK, "",
	    "\"links\":[" HEARING("") "]", &document, &observed);
	{
		const ncfg_wifi_network_t *order[NCFG_STATION_NETWORKS_MAX];
		const size_t               count = document ? ncfg_station_networks(document, order, NCFG_STATION_NETWORKS_MAX) : 0;

		check(count == 3u && strcmp(order[0]->id, "Work") == 0 && strcmp(order[1]->id, "Home") == 0 &&
		          strcmp(order[2]->id, "Barn") == 0,
		    "several WPA2 networks are tried by metric, one with none last, and one of 802.1X left out");
	}
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_NETWORK("20") WPA3_NETWORK, "",
	    "\"links\":[" HEARING("") "]", &document, &observed);
	{
		const ncfg_wifi_network_t *order[NCFG_STATION_NETWORKS_MAX];
		const size_t               count = document ? ncfg_station_networks(document, order, NCFG_STATION_NETWORKS_MAX) : 0;

		check(count == 2u && strcmp(order[0]->id, "Home") == 0 && strcmp(order[1]->id, "Loft") == 0 &&
		        plan && !planfix_warned(plan, "left out"),
		    "a WPA3 network is the station's too (10.1099), by its metric, and nothing is said left out");
	}
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO_DEVICE, INTERFACE, HOME_FIRST, "", "\"links\":[" DOWN_RADIO_LINK "]", &document,
	    &observed);
	start = plan ? planfix_action(plan, "backend.start") : NULL;
	check(start && start->op.u.backend.kind == NCFG_BACKEND_SUPPLICANT,
	    "a radio left to wpa_supplicant still gets wpa_supplicant for it");
	planfix_release(plan, document, observed);
}

/* 802.1X networks the station can hold (10.1105), and those it leaves to wpa_supplicant. */
#define CORP_EAP(extra) \
	"{\"id\":\"Corp\",\"ssid\":\"436f7270\",\"security\":{\"type\":\"eap\",\"method\":\"ttls\"," \
	"\"identity\":\"alice\",\"password\":{\"provider\":\"file\",\"name\":\"corp\"}," \
	"\"ca_cert\":{\"path\":\"/etc/ssl/corp-ca.pem\"}" extra "},\"metric\":5}"

static void an_8021x_network_is_held_by_the_station_where_it_can_be(void)
{
	ncfg_document_t           *document;
	ncfg_observed_t           *observed;
	const ncfg_wifi_network_t *order[NCFG_STATION_NETWORKS_MAX];
	ncfg_eap_config_t          eap;
	ncfg_secret_ref_t          password = { NCFG_SECRET_PROVIDER_ESTATE, (char *)"corp" };
	char                       why[NCFG_ERROR_MAX] = "";
	size_t                     count;
	ncfg_plan_t               *plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_NETWORK("20") CORP_EAP(""), "",
	    "\"links\":[" HEARING("") "]", &document, &observed);

	count = document ? ncfg_station_networks(document, order, NCFG_STATION_NETWORKS_MAX) : 0;
	check(count == 2u && strcmp(order[0]->id, "Corp") == 0 && strcmp(order[1]->id, "Home") == 0 &&
	        plan && planfix_action(plan, "backend.start") && !planfix_warned(plan, "left out"),
	    "a TTLS network with a CA is the station's, by its metric, and nothing is said left out");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_NETWORK("20") CORP_EAP(",\"phase2\":\"auth=MSCHAPV2\""), "",
	    "\"links\":[" HEARING("") "]", &document, &observed);
	count = document ? ncfg_station_networks(document, order, NCFG_STATION_NETWORKS_MAX) : 0;
	check(count == 1u && plan && planfix_warned(plan, "802.1X network `Corp` asks for phase2 `auth=MSCHAPV2` inside TTLS") &&
	        planfix_warned(plan, "wpa_supplicant does it"),
	    "  one asking another phase2 than its method implies is left out, saying wpa_supplicant does it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_NETWORK("20") CORP_EAP(",\"phase2\":\"PAP\""), "",
	    "\"links\":[" HEARING("") "]", &document, &observed);
	count = document ? ncfg_station_networks(document, order, NCFG_STATION_NETWORKS_MAX) : 0;
	check(count == 2u, "  and one naming the phase2 it implies is not");
	planfix_release(plan, document, observed);

	plan = planfix_plan(OWN_RADIO, INTERFACE, HOME_NETWORK("20") LAB_NETWORK, "",
	    "\"links\":[" HEARING("") "]", &document, &observed);
	check(plan && planfix_warned(plan, "802.1X network `Lab` names no CA certificate"),
	    "  one with no CA to check its server by is left out, and said so");
	planfix_release(plan, document, observed);

	memset(&eap, 0, sizeof(eap));
	eap.method = NCFG_EAP_METHOD_PWD;
	eap.identity = (char *)"alice";
	check(!ncfg_station_eap_fits(&eap, why, sizeof(why)) && strstr(why, "EAP-PWD") &&
	        strstr(why, "wpa_supplicant does it"),
	    "  EAP-PWD is left to wpa_supplicant, and said");
	eap.method = NCFG_EAP_METHOD_PEAP;
	eap.password = &password;
	eap.ca_cert.has = 1;
	eap.ca_cert.kind = NCFG_CERT_SOURCE_PATH;
	eap.ca_cert.path = (char *)"/etc/ssl/ca.pem";
	check(!ncfg_station_eap_fits(&eap, why, sizeof(why)) && strstr(why, "estate"),
	    "  as is a password kept as an estate's secret, which the station cannot read");
	password.provider = NCFG_SECRET_PROVIDER_FILE;
	check(ncfg_station_eap_fits(&eap, why, sizeof(why)), "  and a PEAP one with a CA and a password is the station's");
	eap.method = NCFG_EAP_METHOD_TLS;
	check(!ncfg_station_eap_fits(&eap, why, sizeof(why)) && strstr(why, "client certificate"),
	    "  EAP-TLS without its certificate is not");

	plan = planfix_plan(OWN_RADIO, INTERFACE, CORP_EAP(""), "",
	    "\"links\":[" HEARING("") "]," STATION_RUNNING(",\"said\":\"ended no-keys: 802.1X refused: the "
	    "authenticator refused\""), &document, &observed);
	check(plan && planfix_warned(plan, "was not let into `Corp` by 802.1X") &&
	        !planfix_warned(plan, "passphrase is another"),
	    "  and 802.1X refusing it is said as that, not as another passphrase");
	planfix_release(plan, document, observed);
}

int main(void)
{
	an_8021x_network_is_held_by_the_station_where_it_can_be();
	a_network_with_a_passphrase_is_held_by_the_station();
	a_radio_netcfgd_joins_itself_joins_the_open_network_first();
	what_netcfgd_does_not_run_is_said_before_it_is_tried();
	an_access_point_on_a_radio_switched_off_waits_for_it();
	a_radio_the_machine_has_gets_a_supplicant();
	a_radio_given_to_a_mesh_gets_a_supplicant();
	a_repeater_radio_is_four_address_before_it_is_bridged();
	a_radio_saves_power_as_the_document_says();
	the_addressing_waits_for_the_supplicant();
	a_supplicant_already_running_is_not_started_again();
	a_wifi_block_on_something_that_is_not_a_radio_starts_nothing();
	an_unmanaged_radio_starts_nothing();
	the_rule_answers_for_a_radio_the_document_does_not_manage();
	a_radio_running_an_access_point_gets_hostapd_and_not_a_supplicant();
	a_radio_that_authenticates_gets_one_supplicant_and_not_two();
	the_rule_that_keeps_a_radios_supplicant_is_the_rule_that_starts_one();
	a_radio_with_no_interface_block_is_said_rather_than_passed_over();
	the_radio_this_build_does_start_one_for_is_not_warned_about();

	printf("plan radio: %d checks, %d failed\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
