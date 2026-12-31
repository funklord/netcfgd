/*
 * plan_access_point_test.c -- the hostapd a radio runs: started, restarted and
 * stopped.
 *
 * WHAT THESE ARE FOR
 *   **Nearly every check here is about a plan that must be empty.** An access
 *   point is the one backend netcfgd cannot hand anything to while it runs, so
 *   every disagreement between the document and what hostapd was started with
 *   is a stop and a start -- and a comparison that is wrong in the permissive
 *   direction is therefore not a missed edit but a permanent deauthentication
 *   loop, on a radio nobody has touched, at whatever rate the daemon
 *   reconciles. The Rust shipped that twice, from both directions, and 0222
 *   records both.
 *
 *   So the cases that pin this down are the pairs: an absent `channel` against
 *   the `channel=0` the renderer writes plans nothing, while an absent
 *   `channel` against `36` restarts; an absent `band` with channel 36 against
 *   a file saying `5` plans nothing, while a deleted `band = "5"` restarts.
 *   Each half without the other is a hole this file exists to keep shut.
 *
 * WHAT A FIXTURE IS
 *   `planfix.h`'s: two JSON documents and nothing else. Nothing here starts
 *   hostapd, touches a radio or writes a file -- a plan is a pure function of
 *   a document and an observation, which is what lets this suite run on a
 *   workstation whose network must not be disturbed.
 */
#include "ncfg/hostapd.h"

#include "planfix.h"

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

#define RADIO "{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"}}"
#define RADIO_INTERFACE "{\"name\":\"wlan0\",\"addressing\":[]}"
#define ADDRESSED_RADIO \
	"{\"name\":\"wlan0\",\"addressing\":[{\"source\":\"static\"," \
	"\"address\":\"192.168.4.1/24\"}]}"

/* A radio the kernel has and has not brought up, so that `link.up` is planned
 * and something can be shown to wait for it. */
#define DOWN_LINK \
	"{\"name\":\"wlan0\",\"index\":2,\"mtu\":1500,\"up\":false,\"carrier\":true," \
	"\"ownership\":\"unknown\",\"wireless\":true}"
#define UP_LINK PLANFIX_LINK("wlan0", ",\"wireless\":true")

#define POINT(body) \
	",\"access_points\":[{\"id\":\"home\",\"ssid\":\"686f6d65\",\"device\":\"wlan0\"" \
	body "}]"
#define OPEN_POINT POINT(",\"security\":{\"type\":\"open\"}")

/* A running hostapd, with whatever netcfgd recorded about it. */
#define RUNNING(body) \
	"\"backends\":[{\"kind\":\"access_point\",\"interface\":\"wlan0\"," \
	"\"running\":true" body "}]"
/* What it was started with, in the model's vocabulary rather than hostapd's. */
#define STARTED_WITH(body) ",\"started_with\":{\"ssid\":\"686f6d65\"" body "}"
/*
 * The rest of what `OPEN_POINT` would have been started as, **as the renderer
 * writes it rather than as the document spells it**. An absent `channel` is
 * `channel=0`, and an access point naming neither a band nor a channel comes
 * up on 2.4 GHz -- every radio has it, and automatic channel selection can
 * then choose within it. A fixture that left these out would be a converged
 * machine that restarts, which is the loop this file is mostly about.
 */
#define AS_WRITTEN ",\"channel\":0,\"band\":\"2.4\""

/* ------------------------------------------------------------------------ *
 * The start
 * ------------------------------------------------------------------------ */

static void a_radio_the_document_gives_an_access_point_starts_hostapd(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" DOWN_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;
	const ncfg_action_t *up = plan ? planfix_action(plan, "link.up") : NULL;

	check(start != NULL, "an `access_point` block starts hostapd on the device it names");
	check(start && start->op.u.backend.kind == NCFG_BACKEND_ACCESS_POINT,
	    "as an access point rather than some other backend");
	check(start && start->reason.field && strcmp(start->reason.field, "access_point") == 0,
	    "and the reason names the block an operator would go and edit");
	/* Rule 3: a radio that is down has no interface for hostapd to attach to. */
	check(start && up && planfix_depends_on(start, up->id),
	    "and it waits for `link.up`, there being no interface to attach to before that");
	check(start && start->has_inverse &&
	    start->inverse.kind == NCFG_OP_BACKEND_STOP,
	    "and it can be undone, which is what commit-confirm reverts with");
	planfix_release(plan, document, observed);
}

/*
 * A radio OpenWrt has no interface on yet (10.748, 10.754). Started in the plan that
 * makes it, hostapd has no radio to read and comes up without 802.11n, and the
 * reconcile after restarts it, under whoever had just joined.
 */
#define MADE_RADIO "{\"name\":\"wlan0\",\"kind\":{\"kind\":\"radio\",\"phy\":\"phy0\"}}"

static void an_access_point_waits_for_a_radio_this_plan_makes(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(MADE_RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[]", &document, &observed);

	check(plan && planfix_action(plan, "link.create") != NULL,
	    "a radio with no interface is made");
	check(plan && planfix_action(plan, "backend.start") == NULL,
	    "and its access point is not started in the plan that makes it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(MADE_RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" DOWN_LINK "]", &document, &observed);
	check(plan && planfix_action(plan, "backend.start") != NULL,
	    "the plan after, with the radio there to read, starts it");
	planfix_release(plan, document, observed);
}

/*
 * The whole reason the call site is `ncfg_plan_interface_contents` and not
 * `build.c`'s sequence. `plan.h` says the action list is itself a valid
 * execution order, so "the access point comes before the addressing" has to
 * mean *earlier in the list* -- and hostapd puts the radio into AP mode, which
 * the kernel takes only on a link that is down, so an address added first is
 * one that may not be there afterwards.
 */
static void the_addressing_waits_for_the_access_point(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, ADDRESSED_RADIO, "", OPEN_POINT,
	    "\"links\":[" DOWN_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;
	const ncfg_action_t *address = plan ? planfix_action(plan, "addr.add") : NULL;

	check(start && address, "a radio with an access point and an address plans both");
	check(start && address && planfix_depends_on(address, start->id),
	    "and the address waits for the access point, which takes the radio down to "
	    "change mode");
	check(start && address && start->id < address->id,
	    "and comes first in the list, which is itself the execution order");
	planfix_release(plan, document, observed);
}

static void hostapd_that_is_already_running_is_not_started_again(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);

	check(quiet(plan), "applying an `access_point` block twice plans nothing the second time");
	planfix_release(plan, document, observed);
}

/*
 * One prerequisite per interface, and the supplicant is first. An interface
 * carrying a `dot1x` block takes that arm and no other, which is the Rust
 * returning at the first prerequisite it finds.
 */
static void a_port_that_authenticates_takes_the_supplicant_and_not_hostapd(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO,
	    "{\"name\":\"wlan0\",\"addressing\":[],\"dot1x\":{\"method\":\"peap\","
	    "\"identity\":\"dave\",\"password\":{\"provider\":\"file\",\"name\":\"d\"}}}", "",
	    OPEN_POINT, "\"links\":[" DOWN_LINK "]", &document, &observed);
	const ncfg_action_t *start = plan ? planfix_for_field(plan, "backend.start", "dot1x") : NULL;

	check(start != NULL, "an interface with a `dot1x` block starts its supplicant");
	check(plan && !planfix_for_field(plan, "backend.start", "access_point"),
	    "and not also an access point, one interface taking one prerequisite");
	planfix_release(plan, document, observed);
}

/*
 * hostapd is started as an interface's prerequisite, and an interface that is
 * not in the document is never passed over. This is the one arrangement in
 * which nothing happens, and it is what the blanket sentence about access
 * points narrowed to.
 */
static void an_access_point_on_a_device_with_no_interface_block_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, "", "", OPEN_POINT,
	    "\"links\":[" DOWN_LINK "]", &document, &observed);

	check(plan && !planfix_action(plan, "backend.start"),
	    "an access point on a device with no `interface` block starts nothing");
	check(plan && planfix_warned(plan, "which has no `interface` block"),
	    "and the plan says so, naming what to add rather than going quiet");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" DOWN_LINK "]", &document, &observed);
	check(plan && !planfix_warned(plan, "which has no `interface` block"),
	    "while the ordinary arrangement is not told about a problem it does not have");
	check(plan && !planfix_warned(plan, "does not act on"),
	    "and no longer hears that nothing starts, configures or restarts hostapd");
	planfix_release(plan, document, observed);

	/* 10.944: a radio in the LAN's bridge is raised as its port, so the
	 * sentence says that and keeps only the half that is true. */
	plan = planfix_plan("{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},"
	    "\"master\":\"br0\"},"
	    "{\"name\":\"br0\",\"kind\":{\"kind\":\"bridge\",\"members\":[\"wlan0\"]}}",
	    "", "", OPEN_POINT, "\"links\":[" DOWN_LINK "]", &document, &observed);
	check(plan && !planfix_action(plan, "backend.start"),
	    "a bridged radio with no `interface` block starts no hostapd either");
	check(plan && planfix_warned(plan, "it is raised as a port of br0, and nothing starts "
	    "hostapd on it"),
	    "  and is told it is raised as the bridge's port, and that hostapd is not started");
	check(plan && !planfix_warned(plan, "so nothing brings the radio up"),
	    "  and not that nothing raises it");
	planfix_release(plan, document, observed);
}

/* 0079: a daemon that dies as fast as netcfgd starts it produced 181 starts in
 * twelve seconds. netcfgd tries, and then stops trying and says so. */
static void an_access_point_that_will_not_stay_up_stops_being_started(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "],\"backend_restarts\":[[\"access_point\",\"wlan0\",5]]",
	    &document, &observed);

	check(plan && !planfix_action(plan, "backend.start"),
	    "an access point started five times that did not stay up is not started again");
	check(plan && planfix_warned(plan, "not starting it again"),
	    "and the plan says so rather than going quiet about a radio with no beacon");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * The teardown
 * ------------------------------------------------------------------------ */

/*
 * **The rule that keeps an access point is the rule that starts one.** Wrong
 * in the permissive direction leaves a hostapd nobody owns; wrong in the other
 * direction is netcfgd starting one and killing it on every reconcile.
 */
static void hostapd_the_document_stopped_naming_is_stopped(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", "",
	    "\"links\":[" UP_LINK "]," RUNNING(""), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop != NULL, "an access point whose `access_point` block went is stopped");
	check(stop && stop->reason.field && strcmp(stop->reason.field, "access_point") == 0,
	    "and the reason names that block rather than the backend's own name");
	check(stop && stop->op.u.backend.kind == NCFG_BACKEND_ACCESS_POINT,
	    "and it is the access point that is stopped");
	planfix_release(plan, document, observed);
}

/* **Not \"this device is a radio\"**: a radio whose `access_point` block was
 * deleted is exactly the case that has to stop hostapd, and it is still a
 * radio. So the question is asked of the block and not of the hardware. */
static void hostapd_the_document_still_names_is_left_alone(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);

	check(plan && !planfix_action(plan, "backend.stop"),
	    "an access point the document still names is not stopped");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * The restart, and the loops it must not become
 * ------------------------------------------------------------------------ */

/* The stop and the start of one restart, or NULLs. */
static void restart_pair(const ncfg_plan_t *plan, const ncfg_action_t **stop_out,
    const ncfg_action_t **start_out)
{
	*stop_out = plan ? planfix_action(plan, "backend.stop") : NULL;
	*start_out = plan ? planfix_action(plan, "backend.start") : NULL;
}

static void an_edited_ssid_restarts_the_access_point(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"}"),
	    "\"links\":[" UP_LINK "]," RUNNING(",\"started_with\":{\"ssid\":\"6f6c64\"" AS_WRITTEN "}"),
	    &document, &observed);
	const ncfg_action_t *stop;
	const ncfg_action_t *start;

	restart_pair(plan, &stop, &start);
	check(stop && start, "an access point whose ssid was edited is stopped and started");
	check(stop && start && planfix_depends_on(start, stop->id),
	    "and the start waits for the stop, a restart being a pair rather than two actions");
	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.ssid") == 0,
	    "and the reason names the field that moved");
	check(stop && stop->reason.desired && strcmp(stop->reason.desired, "686f6d65") == 0 &&
	    stop->reason.observed && strcmp(stop->reason.observed, "6f6c64") == 0,
	    "in hex, an ssid being 0 to 32 arbitrary octets rather than text");
	check(plan && planfix_warned(plan, "deauthenticated and reconnects"),
	    "and the plan says what a restart costs, which hostapd having no reload makes "
	    "unavoidable");
	planfix_release(plan, document, observed);
}

/*
 * **The number this build would write, against the number in the file it
 * wrote.** An absent `channel` is hostapd's `channel=0` -- survey and choose
 * -- so the two are one statement. Comparing them as the document spells them
 * restarted an access point on every reconcile, for ever (0222).
 */
static void an_absent_channel_and_the_zero_it_writes_are_one_statement(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)),
	    &document, &observed);

	check(quiet(plan),
	    "an access point naming no channel, running `channel=0`, plans nothing");
	planfix_release(plan, document, observed);
}

/*
 * The other half, and the hole the first fix for the loop above opened. An
 * operator who deletes `channel = 36` to get automatic selection back must not
 * be left pinned to 36 with nothing in the plan to say the edit did not take.
 */
static void a_deleted_channel_is_still_an_edit(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(",\"channel\":36,\"band\":\"5\"")),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop != NULL, "an access point pinned to 36 whose `channel` line went is restarted");
	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.channel") == 0 &&
	    stop->reason.desired && strcmp(stop->reason.desired, "<absent>") == 0,
	    "and the reason says the channel is absent rather than printing a bare `0`");
	planfix_release(plan, document, observed);
}

/*
 * A band is derived before it is compared, for the channel's reason: an absent
 * `band` means "work it out from the channel", and the file records what was
 * worked out.
 */
static void a_band_worked_out_from_the_channel_is_not_a_change(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"channel\":36"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(",\"channel\":36,\"band\":\"5\"")),
	    &document, &observed);

	check(quiet(plan),
	    "an access point on channel 36 naming no band, running 5 GHz, plans nothing");
	planfix_release(plan, document, observed);
}

/*
 * And the hole the guard against that loop opened, which is the same shape as
 * the channel's. An access point with `band = "5"` and no channel whose `band`
 * line is then deleted means 2.4 GHz from that moment -- every radio has it,
 * and it is what an undeclared band with no channel to infer from resolves to.
 */
static void a_deleted_band_is_still_an_edit_and_names_the_band_it_moves_to(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(",\"channel\":0,\"band\":\"5\"")),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.band") == 0,
	    "an access point whose `band = \"5\"` line went is restarted");
	/* The Rust compares the derived band and then prints the *stated* one, so
	 * this reason is empty there. project.md records it. */
	check(stop && stop->reason.desired && strcmp(stop->reason.desired, "2.4") == 0,
	    "and the reason names the band it is moving to rather than an empty field");
	planfix_release(plan, document, observed);
}

/*
 * **The generation, which nothing else notices changing.** hostapd reads its
 * file once, so an access point started as WPA2 goes on offering WPA2 however
 * the document is edited -- and the secret comparison says nothing about it,
 * because changing `proto` with the same passphrase changes no secret.
 */
static void an_edited_generation_restarts_the_access_point(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"file\","
	    "\"name\":\"home\"},\"proto\":\"wpa3\"}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"key_mgmt\":\"WPA-PSK\"")), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.wifi.proto") == 0,
	    "a document that says WPA3 against a radio running WPA2 restarts it");
	check(stop && stop->reason.desired && strcmp(stop->reason.desired, "SAE") == 0,
	    "and names the generation as the renderer spells it, from the one function "
	    "that spells it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"file\","
	    "\"name\":\"home\"},\"proto\":\"wpa2\"}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"key_mgmt\":\"WPA-PSK\"")), &document, &observed);
	check(quiet(plan), "and a document that agrees with it plans nothing");
	planfix_release(plan, document, observed);
}

/* Compared case-insensitively and printed upper case, which is what the
 * renderer writes: `se` against a file saying `SE` is the same access point. */
static void two_spellings_of_one_regulatory_domain_are_one_domain(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"regdom\":\"se\""),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"regdom\":\"SE\"")), &document, &observed);
	const ncfg_action_t *stop;

	check(quiet(plan), "a document saying `se` and a file saying `SE` plan nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"regdom\":\"us\""),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"regdom\":\"SE\"")), &document, &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.regdom") == 0,
	    "while a domain that really moved restarts the access point");
	check(stop && stop->reason.desired && strcmp(stop->reason.desired, "US") == 0,
	    "and is printed upper case, which is the `country_code` that will be written");
	planfix_release(plan, document, observed);
}

/*
 * Fast roaming is part of what an access point was started as. Turning it on
 * changes the key management, which the generation arm already compares --
 * through the access point's own rule, since FT-PSK is not the security's.
 * Its domain moving does not change the key management, so it has an arm of
 * its own. `4ea1` is SHA-256 over `home`, computed outside this program.
 */
#define FT_POINT(extra) POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":" \
	"{\"provider\":\"file\",\"name\":\"home\"},\"proto\":\"wpa2\"},\"fast_roaming\":true" extra)

static void fast_roaming_is_part_of_what_an_access_point_was_started_as(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan;
	const ncfg_action_t *stop;

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FT_POINT(""),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"key_mgmt\":\"WPA-PSK FT-PSK\",\"mobility_domain\":\"4ea1\"")), &document,
	    &observed);
	check(quiet(plan), "an access point running the fast roaming it is asked for plans nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FT_POINT(""),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"key_mgmt\":\"WPA-PSK\"")), &document, &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.wifi.proto") == 0 &&
	    stop->reason.desired && strcmp(stop->reason.desired, "WPA-PSK FT-PSK") == 0,
	    "turning it on restarts the access point, naming the key management it will run");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    FT_POINT(",\"mobility_domain\":\"4f2a\""),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"key_mgmt\":\"WPA-PSK FT-PSK\",\"mobility_domain\":\"4ea1\"")), &document,
	    &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.mobility_domain") == 0 &&
	    stop->reason.desired && strcmp(stop->reason.desired, "4f2a") == 0,
	    "and a domain that moved restarts it too, which nothing else would notice");
	planfix_release(plan, document, observed);
}

/* WPA3 fast roaming under a `roaming_key`: the key management it adds is a
 * restart, a radio in no bridge is told its keys go nowhere, and a key the
 * store has rotated restarts it under a reason that names the key. */
#define FT_SAE_POINT POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":" \
	"{\"provider\":\"file\",\"name\":\"home\"},\"proto\":\"wpa3\"},\"fast_roaming\":true," \
	"\"roaming_key\":{\"provider\":\"file\",\"name\":\"roam\"}")

static void wpa3_fast_roaming_restarts_and_needs_a_bridge(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FT_SAE_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ",\"key_mgmt\":\"SAE\"")),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.desired && strcmp(stop->reason.desired, "SAE FT-SAE") == 0,
	    "a roaming key on WPA3 restarts the access point to offer FT-SAE");
	check(plan && planfix_warned(plan, "go nowhere they listen"),
	    "  and one whose radio is in no bridge is told its keys reach no other");
	planfix_release(plan, document, observed);

	/* The control: a radio in a bridge sends its keys where the others
	 * listen, and is not warned -- or the check above would pass for a
	 * warning that fires whatever the radio is in. */
	/* `master` as the compiler writes it from the bridge's members: a
	 * document read as JSON carries it rather than deriving it. */
	plan = planfix_plan("{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},"
	    "\"master\":\"br0\"},"
	    "{\"name\":\"br0\",\"kind\":{\"kind\":\"bridge\",\"members\":[\"wlan0\"]}}",
	    RADIO_INTERFACE, "", FT_SAE_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ",\"key_mgmt\":\"SAE\"")),
	    &document, &observed);
	check(plan && !planfix_warned(plan, "go nowhere they listen"),
	    "  while one whose radio is in a bridge is not");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FT_SAE_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ",\"key_mgmt\":"
	    "\"SAE FT-SAE\",\"mobility_domain\":\"4ea1\"") ",\"secret_matches\":false"),
	    &document, &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.wifi.psk or roaming_key") == 0,
	    "a secret that moved restarts it, naming the roaming key beside the passphrase");
	planfix_release(plan, document, observed);
}

/* A repeater turned on is a restart, and one with nothing to join says so. */
static void an_access_point_taking_repeaters_restarts_and_needs_a_bridge(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"wds\":true"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field && strcmp(stop->reason.field, "access_point.wds") == 0,
	    "an access point running without four-address stations is restarted to take them");
	check(plan && planfix_warned(plan, "joins nothing"),
	    "  and one whose radio is in no bridge is told the repeater will carry nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"wds\":true"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ",\"wds\":true")),
	    &document, &observed);
	check(plan && !planfix_action(plan, "backend.stop"),
	    "while one already taking them is left alone");
	planfix_release(plan, document, observed);
}

static void a_hidden_network_that_stopped_being_hidden_restarts(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"hidden\":true")), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.hidden") == 0,
	    "an access point that was started hidden and no longer is is restarted");
	planfix_release(plan, document, observed);
}

/*
 * The value is not here and must not be. What the observation carries is the
 * *answer*, computed where both halves were already in hand (0052) -- so the
 * reason names the field and nothing in the plan can print a passphrase.
 */
static void an_edited_passphrase_restarts_without_the_passphrase_reaching_the_plan(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"file\","
	    "\"name\":\"home\"},\"proto\":\"wpa2\"}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"key_mgmt\":\"WPA-PSK\"") ",\"secret_matches\":false"), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.wifi.psk") == 0,
	    "an access point holding a secret the store no longer has is restarted");
	check(plan && !planfix_mentions(plan, "home\","),
	    "and nothing anywhere in the plan is the secret or its file");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"file\","
	    "\"name\":\"home\"},\"proto\":\"wpa2\"}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN ","
	    "\"key_mgmt\":\"WPA-PSK\"") ",\"secret_matches\":true"), &document, &observed);
	check(quiet(plan), "and one still holding the store's plans nothing");
	planfix_release(plan, document, observed);
}

/*
 * With no record there is nothing to compare the document against, so an
 * edited identity plans nothing and hostapd goes on offering what it has --
 * which looks exactly like a converged machine. Said rather than passed over.
 */
static void an_access_point_netcfgd_has_no_record_for_is_said_rather_than_guessed_at(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(""), &document, &observed);

	check(plan && planfix_warned(plan, "has no record of what the access point running"),
	    "an access point netcfgd has no record of starting is reported");
	check(plan && !planfix_action(plan, "backend.stop"),
	    "and is not restarted on a guess about what it might be running");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * The restart and the station lists
 * ------------------------------------------------------------------------ */

/*
 * `macaddr_acl` cannot be changed over the control socket, so converging the
 * lists without a restart would enforce the new list under the old default: a
 * document changed from `deny` to `allow` would leave every unlisted station
 * accepted, reported as applied.
 */
static void a_policy_that_moved_restarts_rather_than_being_half_applied(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"allow\","
	    "\"stations\":[\"aa:bb:cc:dd:ee:01\"]}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)
	    ",\"access_control\":{\"policy\":{\"set\":\"deny\"},\"denied\":[],\"accepted\":[]}"),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.access_control.policy") == 0,
	    "an access control policy the document moved restarts the access point");
	check(stop && stop->reason.desired && strcmp(stop->reason.desired, "allow") == 0 &&
	    stop->reason.observed && strcmp(stop->reason.observed, "deny") == 0,
	    "and the reason names both policies in the words the document uses");
	check(plan && !planfix_action(plan, "access_control.add"),
	    "and no station is enforced under the default the restart is replacing");
	planfix_release(plan, document, observed);
}

/* Whether a plan carries this access control op for this station. */
static int acl_op_for(const ncfg_plan_t *plan, const char *name, const char *station)
{
	size_t i;

	for (i = 0; plan && i < plan->action_count; i++) {
		const ncfg_op_t *op = &plan->actions[i].op;

		if (strcmp(ncfg_op_name(op), name) == 0 && op->u.access_control.station &&
		    strcmp(op->u.access_control.station, station) == 0) {
			return 1;
		}
	}
	return 0;
}

/*
 * An OUI prefix on a deny list, expanded against what was seen (10.591).
 *
 * hostapd drops a mask without a word -- measured -- so the planner turns
 * `aa:bb:cc:*` into the stations it has seen with that prefix. Four stations
 * carry the four cases: one associated and matching, which is denied; one
 * associated and not matching, which is left alone; one already on hostapd's
 * deny list and matching, which stays although it is no longer associated --
 * the half that stops a kicked station being released to come straight back;
 * and one held and matching nothing, which is removed as before.
 */
static void a_prefix_on_a_deny_list_is_the_stations_seen_with_it(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"deny\","
	    "\"stations\":[],\"prefixes\":[\"aa:bb:cc:*\"]}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)
	    ",\"access_control\":{\"policy\":{\"set\":\"deny\"},"
	    "\"denied\":[\"aa:bb:cc:00:00:02\",\"11:22:33:00:00:09\"],\"accepted\":[],"
	    "\"associated\":[\"aa:bb:cc:00:00:01\",\"de:ad:be:00:00:01\"]}"),
	    &document, &observed);

	check(plan && acl_op_for(plan, "access_control.add", "aa:bb:cc:00:00:01"),
	    "an associated station a deny prefix covers is denied");
	check(plan && !acl_op_for(plan, "access_control.add", "de:ad:be:00:00:01"),
	    "and one it does not cover is left alone");
	check(plan && !acl_op_for(plan, "access_control.del", "aa:bb:cc:00:00:02"),
	    "and one already denied that it covers stays, though it is no longer associated");
	check(plan && acl_op_for(plan, "access_control.del", "11:22:33:00:00:09"),
	    "while one held that nothing covers is removed, as before");
	check(plan && planfix_count(plan, "access_control.add") == 1u &&
	    planfix_count(plan, "access_control.del") == 1u,
	    "and that is the whole of the change");
	check(plan && !planfix_action(plan, "backend.stop"),
	    "without restarting the access point");
	planfix_release(plan, document, observed);
}

/*
 * An OUI prefix on an allow list, expanded against the stations fuzznet's
 * records say were ever seen (10.674) -- the only source an allow list has,
 * since a station it refuses never associates. Four cases: a seen station the
 * prefix covers is allowed; a seen one it does not cover is not; one hostapd
 * already accepts that it covers stays although no record names it now (a
 * failed reading, or one retention let go, never shuts a station out); and
 * the document's own station is held as it was.
 */
static void a_prefix_on_an_allow_list_is_the_stations_ever_seen_with_it(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	const char      *running =
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)
	    ",\"access_control\":{\"policy\":{\"set\":\"allow\"},\"denied\":[],"
	    "\"accepted\":[\"02:00:00:00:00:01\",\"aa:bb:cc:00:00:05\"],\"associated\":[]}");
	char             with_seen[4096];
	ncfg_plan_t     *plan;

	(void)snprintf(with_seen, sizeof(with_seen),
	    "%s,\"seen_stations\":[\"aa:bb:cc:00:00:07\",\"de:ad:be:00:00:01\"]", running);
	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"allow\","
	    "\"stations\":[\"02:00:00:00:00:01\"],\"prefixes\":[\"aa:bb:cc:*\"]}"),
	    with_seen, &document, &observed);
	check(plan && acl_op_for(plan, "access_control.add", "aa:bb:cc:00:00:07"),
	    "a station ever seen that an allow prefix covers is allowed");
	check(plan && !acl_op_for(plan, "access_control.add", "de:ad:be:00:00:01"),
	    "and one seen that it does not cover is not");
	check(plan && !acl_op_for(plan, "access_control.del", "aa:bb:cc:00:00:05"),
	    "and one already allowed that it covers stays, though no record names it now");
	check(plan && planfix_count(plan, "access_control.add") == 1u &&
	    planfix_count(plan, "access_control.del") == 0u && !planfix_action(plan, "backend.stop"),
	    "and that is the whole of the change, without a restart");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"allow\","
	    "\"stations\":[\"02:00:00:00:00:01\"],\"prefixes\":[\"aa:bb:cc:*\"]}"),
	    running, &document, &observed);
	check(plan && planfix_count(plan, "access_control.add") == 0u &&
	    planfix_count(plan, "access_control.del") == 0u,
	    "with no records read, nobody is added and nobody taken away");
	planfix_release(plan, document, observed);
}

/*
 * Before the station lists, because a restart makes them moot: the access
 * point comes back with the whole configuration rebuilt, and converging a list
 * on a hostapd that is about to be replaced is work that fails or is undone.
 */
static void a_restarted_access_point_has_its_station_lists_left_alone(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"deny\","
	    "\"stations\":[\"aa:bb:cc:dd:ee:01\"]}"),
	    "\"links\":[" UP_LINK "]," RUNNING(",\"started_with\":{\"ssid\":\"6f6c64\"" AS_WRITTEN "}"
	    ",\"access_control\":{\"policy\":{\"set\":\"deny\"},\"denied\":[],\"accepted\":[]}"),
	    &document, &observed);

	check(plan && planfix_action(plan, "backend.stop"),
	    "an access point whose ssid moved is restarted although its lists differ too");
	check(plan && !planfix_action(plan, "access_control.add"),
	    "and nothing is added to the lists of a hostapd that is about to be replaced");
	planfix_release(plan, document, observed);
}

/*
 * One radio is one BSS in this build, and the one that runs is the first by
 * id. Without this the *second* access point on a radio compares its own
 * identity against what the first started with, finds a difference that is not
 * one, and restarts for ever.
 */
static void only_the_first_access_point_on_a_radio_is_restarted(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    ",\"access_points\":[{\"id\":\"a-first\",\"ssid\":\"686f6d65\",\"device\":\"wlan0\","
	    "\"security\":{\"type\":\"open\"}},"
	    "{\"id\":\"b-second\",\"ssid\":\"6f7468\",\"device\":\"wlan0\","
	    "\"security\":{\"type\":\"open\"}}]",
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)),
	    &document, &observed);

	check(quiet(plan),
	    "the second access point on a radio does not restart the first's hostapd");
	/*
	 * **And it is said.** The block is read, kept and never started -- both
	 * halves at once needs a second virtual interface on the phy, which
	 * netcfgd does not create -- so a plan that quietly starts the first looks
	 * exactly like a plan that did everything asked of it.
	 *
	 * Said once, by the block that runs, naming the ones that do not: three
	 * blocks on one radio told three times would never say which one won.
	 */
	check(plan && planfix_warned(plan, "has more than one access point"),
	    "  and the one that will not run is said, rather than silently dropped");
	check(plan && planfix_warned(plan, "so `a-first` is started and `b-second` is not"),
	    "  naming which one runs and which does not");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    ",\"access_points\":[{\"id\":\"a-first\",\"ssid\":\"686f6d65\","
	    "\"device\":\"wlan0\",\"security\":{\"type\":\"open\"}}]",
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)),
	    &document, &observed);
	check(plan && !planfix_warned(plan, "has more than one access point"),
	    "and one access point on a radio is the ordinary arrangement, so nothing is said");
	planfix_release(plan, document, observed);
}

/*
 * A DFS channel, where hostapd comes up and says nothing for a while.
 *
 * The radio has to listen before it may beacon, so everything netcfgd reports
 * says the access point is running while a scan finds nothing -- which is
 * exactly when somebody goes looking for a fault that is not there.
 */
static void an_access_point_that_has_to_listen_first_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    ",\"access_points\":[{\"id\":\"home\",\"ssid\":\"686f6d65\","
	    "\"device\":\"wlan0\",\"security\":{\"type\":\"open\"},\"channel\":52}]",
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);

	check(plan && planfix_warned(plan, "shared with radar"),
	    "an access point on a DFS channel is said to be silent at first");
	check(plan && planfix_warned(plan, "Channels 36 to 48 and 149 upwards need no such wait"),
	    "  and told which channels do not wait");
	planfix_release(plan, document, observed);

	/* The bounds, from both ends of both ranges and one channel outside each.
	 * A range written as `>= 52 && <= 64` is one typo away from `> 52`, and a
	 * single sample in the middle cannot tell. */
	{
		static const int inside[] = { 52, 64, 100, 144 };
		static const int outside[] = { 48, 65, 99, 149 };
		size_t           at;
		unsigned         said = 0;
		unsigned         quiet_count = 0;

		for (at = 0; at < sizeof(inside) / sizeof(inside[0]); at++) {
			said += ncfg_channel_needs_radar_detection(inside[at]) ? 1u : 0u;
		}
		for (at = 0; at < sizeof(outside) / sizeof(outside[0]); at++) {
			quiet_count +=
			    ncfg_channel_needs_radar_detection(outside[at]) ? 0u : 1u;
		}
		check(said == 4u, "  the two DFS ranges include both of their ends");
		check(quiet_count == 4u, "  and the channels either side of them are not DFS");
	}

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    ",\"access_points\":[{\"id\":\"home\",\"ssid\":\"686f6d65\","
	    "\"device\":\"wlan0\",\"security\":{\"type\":\"open\"},\"channel\":36}]",
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	check(plan && !planfix_warned(plan, "shared with radar"),
	    "and one that beacons straight away is not");
	planfix_release(plan, document, observed);

	/* An absent channel is hostapd surveying and choosing, which this cannot
	 * answer for and must not warn about. */
	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    ",\"access_points\":[{\"id\":\"home\",\"ssid\":\"686f6d65\","
	    "\"device\":\"wlan0\",\"security\":{\"type\":\"open\"}}]",
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	check(plan && !planfix_warned(plan, "shared with radar"),
	    "and an access point with no channel at all is hostapd's to choose, so nothing "
	    "is said");
	planfix_release(plan, document, observed);
}

/*
 * hostapd running is not an access point working.
 *
 * `an_access_point_on_a_device_with_no_interface_block_is_said` covers the
 * warning that tells an operator `interface wlan0 { }` is enough -- and it is,
 * enough to bring the radio up and start hostapd. Following it exactly plans
 * `link.up` and `backend.start` and no address, so the SSID beacons, a station
 * associates, and there is nothing on this end to talk to. netcfgd serves no
 * DHCP either, which is why the sentence has two halves.
 *
 * **The control is the addressed radio and it comes first**: a warning that
 * fired on every access point would tell nobody anything, and this one was
 * measured firing on a correct bridged arrangement when the Rust first wrote
 * it (0202).
 */
static void an_access_point_with_no_address_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, ADDRESSED_RADIO, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);

	check(plan && !planfix_warned(plan, "nothing here to talk to"),
	    "an access point whose interface has an address is not warned about");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	check(plan && planfix_warned(plan, "nothing here to talk to"),
	    "one with an empty `addressing` list is");
	check(plan && planfix_warned(plan, "a DHCP server to hand the stations theirs") &&
	    planfix_warned(plan, "dhcp_server {"),
	    "  and is told the half an address alone does not fix");
	planfix_release(plan, document, observed);

	/*
	 * **The bridged access point, which is the case that made this warning
	 * wrong once.** Its address belongs to the bridge, so the radio having
	 * none is the correct arrangement rather than the fault. Both spellings
	 * are checked, because a document may name members from the bridge or a
	 * master from the member and they mean the same thing.
	 */
	plan = planfix_plan(RADIO ",{\"name\":\"br0\",\"kind\":{\"kind\":\"bridge\","
	    "\"members\":[\"wlan0\"]}}",
	    RADIO_INTERFACE ",{\"name\":\"br0\",\"addressing\":[{\"source\":\"static\","
	    "\"address\":\"192.168.4.1/24\"}]}",
	    "", OPEN_POINT, "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)),
	    &document, &observed);
	check(plan && !planfix_warned(plan, "nothing here to talk to"),
	    "and a bridged access point is not, because the address is the bridge's");
	planfix_release(plan, document, observed);

	plan = planfix_plan("{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},"
	    "\"master\":\"br0\"},{\"name\":\"br0\",\"kind\":{\"kind\":\"bridge\"}}",
	    RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	check(plan && !planfix_warned(plan, "nothing here to talk to"),
	    "and neither is one whose own block names the master");
	planfix_release(plan, document, observed);
}

/*
 * An `allow` list with nothing in it.
 *
 * A legitimate thing to write -- it is how an access point is closed without
 * taking it down -- and an easy thing to arrive at by deleting the last
 * station from a list. It compiles either way, so the difference between the
 * two is said rather than refused.
 *
 * The control is the same block with a station in it, and a `deny` list with
 * none: an empty `deny` is "nobody is barred", which is what an access point
 * with no `access_control` block already means.
 */
static void an_empty_allow_list_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, ADDRESSED_RADIO, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"allow\","
	          "\"stations\":[]}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);

	check(plan && planfix_warned(plan, "empty `allow` list"),
	    "an empty allow list is said to shut everybody out");
	check(plan && planfix_warned(plan, "Remove the `access_control` block"),
	    "  and told what to do about it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, ADDRESSED_RADIO, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"allow\","
	          "\"stations\":[\"aa:bb:cc:dd:ee:ff\"]}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	check(plan && !planfix_warned(plan, "empty `allow` list"),
	    "and one with a station in it is not");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, ADDRESSED_RADIO, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"access_control\":{\"policy\":\"deny\","
	          "\"stations\":[]}"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	check(plan && !planfix_warned(plan, "empty `allow` list"),
	    "and an empty `deny` list bars nobody, which is not the same thing");
	planfix_release(plan, document, observed);
}

/*
 * A radio joining networks cannot be a bridge port (0202).
 *
 * **Two opposite arrangements that both put a radio in a bridge**, and the
 * whole of the difference is which end holds the associations. The serving end
 * is fine and is the ordinary way to put wireless clients on the wired subnet;
 * the joining end cannot work, because a station associates in 802.11's
 * three-address mode.
 *
 * So the control is the same bridge with an `access_point` on the member, and
 * it is the case the condition is actually about: a test that only showed the
 * warning firing would pass on a build that warned about every radio in every
 * bridge.
 */
static void a_station_radio_in_a_bridge_is_said(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan;

#define BRIDGED_RADIO \
	"{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},\"managed\":true," \
	"\"wifi\":{}},{\"name\":\"br0\",\"kind\":{\"kind\":\"bridge\"," \
	"\"members\":[\"wlan0\"]}}"

	plan = planfix_plan(BRIDGED_RADIO, RADIO_INTERFACE, "", "",
	    "\"links\":[" UP_LINK "]", &document, &observed);
	check(plan && planfix_warned(plan, "is a radio joining networks"),
	    "a station radio in a bridge is warned about");
	check(plan && planfix_warned(plan, "Four-address mode"),
	    "  and told what does bridge one");
	planfix_release(plan, document, observed);

	plan = planfix_plan(BRIDGED_RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	check(plan && !planfix_warned(plan, "is a radio joining networks"),
	    "and the serving end of the same bridge is not, because it is not a station");
	planfix_release(plan, document, observed);

	/* And an interface the kernel says is not wireless, which is the other
	 * half of the two-facts-from-two-places rule: a `wifi { }` block is not a
	 * statement that the interface IS a radio. */
	plan = planfix_plan(BRIDGED_RADIO, RADIO_INTERFACE, "", "",
	    "\"links\":[" PLANFIX_LINK("wlan0", "") "]", &document, &observed);
	check(plan && !planfix_warned(plan, "is a radio joining networks"),
	    "and a bridge member the kernel does not call wireless is not warned about");
	planfix_release(plan, document, observed);
#undef BRIDGED_RADIO
}

/* ------------------------------------------------------------------------ *
 * Neighbour reports (10.595)
 * ------------------------------------------------------------------------ */

/* Two radios, each an access point of one network, and both reporting. */
#define TWO_RADIOS \
	RADIO ",{\"name\":\"wlan1\",\"kind\":{\"kind\":\"physical\"}}"
#define TWO_RADIO_INTERFACES RADIO_INTERFACE ",{\"name\":\"wlan1\",\"addressing\":[]}"
#define REPORTING_POINTS(declared) \
	",\"access_points\":[{\"id\":\"home\",\"ssid\":\"686f6d65\",\"device\":\"wlan0\"," \
	"\"security\":{\"type\":\"open\"},\"neighbour_reports\":true" declared "}," \
	"{\"id\":\"home-b\",\"ssid\":\"686f6d65\",\"device\":\"wlan1\"," \
	"\"security\":{\"type\":\"open\"},\"neighbour_reports\":true}]"
#define RADIO_LINKS \
	"\"links\":[{\"name\":\"wlan0\",\"index\":2,\"mtu\":1500,\"up\":true,\"carrier\":true," \
	"\"ownership\":\"unknown\",\"wireless\":true,\"mac\":\"02:00:00:00:01:00\"}," \
	"{\"name\":\"wlan1\",\"index\":3,\"mtu\":1500,\"up\":true,\"carrier\":true," \
	"\"ownership\":\"unknown\",\"wireless\":true,\"mac\":\"02:00:00:00:02:00\"}]"
/* Each element as hostapd wrote it for itself -- the first one measured. */
#define OWN_A "{\"bssid\":\"02:00:00:00:01:00\",\"ssid\":\"686f6d65\"," \
	"\"nr\":\"0200000001008f000000510b060603000000\"}"
#define OWN_B "{\"bssid\":\"02:00:00:00:02:00\",\"ssid\":\"686f6d65\"," \
	"\"nr\":\"0200000002008f000000510b060603000000\"}"
#define REPORTING(interface, neighbours) \
	"{\"kind\":\"access_point\",\"interface\":\"" interface "\",\"running\":true" \
	STARTED_WITH(AS_WRITTEN ",\"neighbour_reports\":true") \
	",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[]," \
	"\"neighbours\":[" neighbours "]}}"

/* Whether a plan carries this neighbour op for this access point and BSSID,
 * and with this element where one is named. */
static int neighbour_op_for(const ncfg_plan_t *plan, const char *name, const char *device,
    const char *bssid, const char *nr)
{
	size_t i;

	for (i = 0; plan && i < plan->action_count; i++) {
		const ncfg_op_t *op = &plan->actions[i].op;

		if (strcmp(ncfg_op_name(op), name) == 0 &&
		    strcmp(op->u.neighbour.iface, device) == 0 &&
		    strcmp(op->u.neighbour.bssid, bssid) == 0 &&
		    (!nr || strcmp(op->u.neighbour.nr, nr) == 0)) {
			return 1;
		}
	}
	return 0;
}

/*
 * Each access point is told about the other, in the element the other's own
 * hostapd wrote; a declared neighbour is built from this one's own element
 * with its BSSID, class and channel; and an entry nothing names any more is
 * removed. The own entries are never touched.
 */
static void access_points_of_one_network_report_each_other(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(TWO_RADIOS, TWO_RADIO_INTERFACES, "",
	    REPORTING_POINTS(",\"neighbours\":[{\"bssid\":\"02:00:00:00:09:00\",\"channel\":36}]"),
	    RADIO_LINKS ",\"backends\":["
	    REPORTING("wlan0", OWN_A ",{\"bssid\":\"02:00:00:00:07:00\",\"ssid\":\"686f6d65\","
	        "\"nr\":\"0200000007008f000000510b06\"}") ","
	    REPORTING("wlan1", OWN_B) "]",
	    &document, &observed);

	check(plan && neighbour_op_for(plan, "neighbour.add", "wlan0", "02:00:00:00:02:00",
	    "0200000002008f000000510b060603000000"),
	    "an access point is told about its sibling, in the sibling's own element");
	check(plan && neighbour_op_for(plan, "neighbour.add", "wlan1", "02:00:00:00:01:00",
	    "0200000001008f000000510b060603000000"),
	    "and the sibling about it");
	check(plan && neighbour_op_for(plan, "neighbour.add", "wlan0", "02:00:00:00:09:00",
	    "0200000009008f000000732406"),
	    "a declared neighbour takes its BSSID, class 115 and channel 36 into this one's element");
	check(plan && neighbour_op_for(plan, "neighbour.del", "wlan0", "02:00:00:00:07:00", NULL),
	    "an entry nothing names any more is removed");
	check(plan && planfix_count(plan, "neighbour.add") == 3u &&
	    planfix_count(plan, "neighbour.del") == 1u,
	    "and the own entries are left alone");
	check(plan && !planfix_action(plan, "backend.stop"),
	    "and nothing restarts for any of it");
	planfix_release(plan, document, observed);
}

/* The list as planned, held: nothing more to do. */
static void a_neighbour_list_held_as_wanted_is_converged(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(TWO_RADIOS, TWO_RADIO_INTERFACES, "",
	    REPORTING_POINTS(""),
	    RADIO_LINKS ",\"backends\":[" REPORTING("wlan0", OWN_A "," OWN_B) ","
	    REPORTING("wlan1", OWN_B "," OWN_A) "]",
	    &document, &observed);

	check(plan && plan->action_count == 0u, "a neighbour list held as wanted plans nothing");
	planfix_release(plan, document, observed);
}

/*
 * Keeping the stations apart is part of what hostapd was started as (10.648):
 * `ap_isolate` is read once, so turning it on restarts the access point, and
 * one started with it plans nothing more -- the control.
 */
static void isolating_stations_is_part_of_what_an_access_point_was_started_as(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"isolate_stations\":true"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.isolate_stations") == 0,
	    "keeping the stations apart restarts the access point, and says why");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"isolate_stations\":true"),
	    "\"links\":[" UP_LINK "],"
	    RUNNING(STARTED_WITH(AS_WRITTEN ",\"isolate_stations\":true")), &document, &observed);
	check(plan && !planfix_action(plan, "backend.stop"),
	    "control: one started with its stations apart is not restarted");
	planfix_release(plan, document, observed);

	/* And the join button, by hostapd's `wps_state` (10.1183). */
	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"join_button\":true"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.join_button") == 0,
	    "a join button turned on restarts the access point, and says why");
	planfix_release(plan, document, observed);
}

/*
 * The RADIUS server is part of what hostapd was started as (10.947): read
 * once, so pointing the document elsewhere restarts the access point, while
 * the same server -- its default port written out in the file and left out
 * of the document -- plans nothing, the control.
 */
#define RADIUS_POINT(server) \
	POINT(",\"security\":{\"type\":\"radius\",\"server\":\"" server "\"," \
	    "\"secret\":{\"name\":\"office-radius\"}}")
#define RADIUS_STARTED(server) \
	AS_WRITTEN ",\"key_mgmt\":\"WPA-EAP WPA-EAP-SHA256\",\"radius_server\":\"" server "\"," \
	"\"radius_port\":1812"

static void the_radius_server_is_part_of_what_an_access_point_was_started_as(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", RADIUS_POINT("192.0.2.5"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(RADIUS_STARTED("192.0.2.9"))),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.wifi.radius") == 0,
	    "pointing an access point at another RADIUS server restarts it, and says why");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", RADIUS_POINT("192.0.2.5"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(RADIUS_STARTED("192.0.2.5"))),
	    &document, &observed);
	check(plan && !planfix_action(plan, "backend.stop"),
	    "control: one started asking the same server, on the default port, is not restarted");
	planfix_release(plan, document, observed);
}

/*
 * The VLANs a RADIUS server may send (10.950): the file mapping each to its
 * bridge is read once, so a VLAN moved to another bridge restarts the access
 * point, and the same file -- the control -- does not. And hostapd starts
 * after the bridges are made, since it makes one itself where it finds none.
 */
#define STAFF_BRIDGE ",{\"name\":\"br-staff\",\"kind\":{\"kind\":\"bridge\",\"members\":[]}}"
#define VLAN_POINT \
	POINT(",\"security\":{\"type\":\"radius\",\"server\":\"192.0.2.5\"," \
	    "\"secret\":{\"name\":\"office-radius\"},\"vlans\":[{\"id\":10,\"bridge\":\"br-staff\"}]}")
#define VLAN_STARTED(file) \
	RADIUS_STARTED("192.0.2.5") ",\"radius_vlans\":\"" file "\""
#define STAFF_LINK PLANFIX_LINK("br-staff", "")

static void the_radius_vlans_are_part_of_what_an_access_point_was_started_as(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO STAFF_BRIDGE, RADIO_INTERFACE, "", VLAN_POINT,
	    "\"links\":[" UP_LINK "," STAFF_LINK "]," RUNNING(STARTED_WITH(
	        VLAN_STARTED("10 wlan0.10 br-old\\n"))), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.wifi.radius.vlan") == 0,
	    "a RADIUS VLAN moved to another bridge restarts the access point, and says why");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO STAFF_BRIDGE, RADIO_INTERFACE, "", VLAN_POINT,
	    "\"links\":[" UP_LINK "," STAFF_LINK "]," RUNNING(STARTED_WITH(
	        VLAN_STARTED("10 wlan0.10 br-staff\\n"))), &document, &observed);
	check(plan && !planfix_action(plan, "backend.stop"),
	    "control: one started with the same VLANs is not restarted");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO STAFF_BRIDGE, RADIO_INTERFACE, "", VLAN_POINT,
	    "\"links\":[" UP_LINK "]", &document, &observed);
	{
		const ncfg_action_t *made = plan ? planfix_action(plan, "link.create") : NULL;
		const ncfg_action_t *start = plan ? planfix_action(plan, "backend.start") : NULL;

		check(made && start && planfix_depends_on(start, made->id),
		    "and it starts only once the bridge a VLAN goes to is made");
	}
	planfix_release(plan, document, observed);
}

/*
 * A radio moved to another bridge (10.951). hostapd adds the radio to the
 * bridge it is told (`bridge=`) once, at start, and the planner leaves the
 * enslaving to it -- so a document moving the radio has to restart hostapd,
 * or the radio stays in the old bridge with every plan saying nothing.
 */
#define TWO_BRIDGES \
	",{\"name\":\"br0\",\"kind\":{\"kind\":\"bridge\",\"members\":[]}}" \
	",{\"name\":\"br1\",\"kind\":{\"kind\":\"bridge\",\"members\":[\"wlan0\"]}}"
#define BRIDGED_RADIO "{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"},\"master\":\"br1\"}"

static void a_radio_moved_to_another_bridge_restarts_its_access_point(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(BRIDGED_RADIO TWO_BRIDGES, RADIO_INTERFACE, "",
	    OPEN_POINT,
	    "\"links\":[" PLANFIX_LINK("wlan0", ",\"wireless\":true,\"master\":\"br0\"") ","
	    PLANFIX_LINK("br0", "") "," PLANFIX_LINK("br1", "") "]," RUNNING(STARTED_WITH(AS_WRITTEN)),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field && strcmp(stop->reason.field, "access_point.bridge") == 0,
	    "an access point whose radio the document moves to another bridge is restarted");
	planfix_release(plan, document, observed);

	plan = planfix_plan(BRIDGED_RADIO TWO_BRIDGES, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" PLANFIX_LINK("wlan0", ",\"wireless\":true,\"master\":\"br1\"") ","
	    PLANFIX_LINK("br0", "") "," PLANFIX_LINK("br1", "") "]," RUNNING(STARTED_WITH(AS_WRITTEN)),
	    &document, &observed);
	check(plan && !planfix_action(plan, "backend.stop"),
	    "control: one whose radio is in the bridge the document names is not");
	planfix_release(plan, document, observed);
}

/* Turning reports on is part of what hostapd was started as. */
static void neighbour_reports_are_part_of_what_an_access_point_was_started_as(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"neighbour_reports\":true"),
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.neighbour_reports") == 0,
	    "turning neighbour reports on restarts the access point, and says why");
	check(plan && !planfix_action(plan, "neighbour.add"),
	    "and no list is converged on the hostapd being replaced");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * Steering (10.595 item 2)
 * ------------------------------------------------------------------------ */

/* wlan1's own entry as a 5 GHz radio would hold it: class 115, channel 36. */
#define OWN_B5 "{\"bssid\":\"02:00:00:00:02:00\",\"ssid\":\"686f6d65\"," \
	"\"nr\":\"0200000002008f000000732406\"}"
/* The same radio at 80 MHz, which reports itself in class 128 (0x80). */
#define OWN_B80 "{\"bssid\":\"02:00:00:00:02:00\",\"ssid\":\"686f6d65\"," \
	"\"nr\":\"0200000002008f000000802409\"}"
#define STEERING_POINTS \
	",\"access_points\":[{\"id\":\"home\",\"ssid\":\"686f6d65\",\"device\":\"wlan0\"," \
	"\"security\":{\"type\":\"open\"},\"neighbour_reports\":true," \
	"\"steering\":{\"signal\":-75,\"band\":true}}," \
	"{\"id\":\"home-5\",\"ssid\":\"686f6d65\",\"device\":\"wlan1\",\"channel\":36," \
	"\"band\":\"5\",\"security\":{\"type\":\"open\"},\"neighbour_reports\":true}]"
#define STATION(address, signal, connected) \
	"{\"address\":\"" address "\",\"signal\":" signal ",\"connected\":" connected "}"
#define STEERED(address, ago, imminent) \
	"{\"station\":\"" address "\",\"ago\":" ago ",\"imminent\":" imminent "}"

/* The steer this plan carries for a station, or NULL. */
static const ncfg_op_t *steer_for(const ncfg_plan_t *plan, const char *station)
{
	size_t i;

	for (i = 0; plan && i < plan->action_count; i++) {
		const ncfg_op_t *op = &plan->actions[i].op;

		if (op->kind == NCFG_OP_STATION_STEER && strcmp(op->u.steer.station, station) == 0) {
			return op;
		}
	}
	return NULL;
}

/*
 * Six stations on a 2.4 GHz access point whose machine also runs the network
 * on 5 GHz. A strong one is moved to 5 GHz with disassociation imminent; a
 * weak one is asked to go where it likes and is not disconnected; one that
 * has just arrived is left to settle; one moved within the hour is not moved
 * again, nor one asked within five minutes -- while one asked longer ago than
 * that is asked again. A seventh, silent for 45 s, is left alone.
 */
static void stations_are_steered_by_band_and_by_signal(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(TWO_RADIOS, TWO_RADIO_INTERFACES, "", STEERING_POINTS,
	    RADIO_LINKS ",\"backends\":["
	    "{\"kind\":\"access_point\",\"interface\":\"wlan0\",\"running\":true"
	    STARTED_WITH(AS_WRITTEN ",\"neighbour_reports\":true")
	    ",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[],"
	    "\"neighbours\":[" OWN_A "," OWN_B5 "],\"steerable\":["
	    STATION("aa:00:00:00:00:01", "-40", "300") ","
	    STATION("aa:00:00:00:00:02", "-85", "300") ","
	    STATION("aa:00:00:00:00:03", "-40", "10") ","
	    STATION("aa:00:00:00:00:04", "-40", "300") ","
	    STATION("aa:00:00:00:00:05", "-85", "300") ","
	    STATION("aa:00:00:00:00:06", "-85", "300") ","
	    "{\"address\":\"aa:00:00:00:00:07\",\"signal\":-40,\"connected\":300,"
	    "\"inactive\":45000}],\"steered\":["
	    STEERED("aa:00:00:00:00:04", "100", "true") ","
	    STEERED("aa:00:00:00:00:05", "100", "false") ","
	    STEERED("aa:00:00:00:00:06", "400", "false") "]}},"
	    "{\"kind\":\"access_point\",\"interface\":\"wlan1\",\"running\":true"
	    STARTED_WITH(",\"channel\":36,\"band\":\"5\",\"neighbour_reports\":true")
	    ",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[],"
	    "\"neighbours\":[" OWN_B5 "," OWN_A "]}}]",
	    &document, &observed);
	const ncfg_op_t *strong = steer_for(plan, "aa:00:00:00:00:01");
	const ncfg_op_t *weak = steer_for(plan, "aa:00:00:00:00:02");

	check(strong && strong->u.steer.imminent && strong->u.steer.target &&
	    strcmp(strong->u.steer.target, "02:00:00:00:02:00") == 0 &&
	    strcmp(strong->u.steer.iface, "wlan0") == 0,
	    "a strong station on 2.4 GHz is moved to this machine's 5 GHz access point");
	check(strong && ncfg_op_is_disruptive(strong),
	    "  which disconnects it if it will not go, and is said to");
	check(weak && !weak->u.steer.imminent && !weak->u.steer.target,
	    "a weak one is asked to move to a neighbour of its choosing");
	check(weak && !ncfg_op_is_disruptive(weak), "  which disconnects nobody");
	check(plan && !steer_for(plan, "aa:00:00:00:00:03"),
	    "one that has just arrived is left to settle");
	check(plan && !steer_for(plan, "aa:00:00:00:00:04"),
	    "one moved within the hour is not moved again");
	check(plan && !steer_for(plan, "aa:00:00:00:00:05"),
	    "one asked within five minutes is not asked again");
	check(plan && steer_for(plan, "aa:00:00:00:00:06"),
	    "  and one asked longer ago than that is");
	check(plan && !steer_for(plan, "aa:00:00:00:00:07"),
	    "and one hostapd has not heard from in 45 s -- gone, or asleep -- is not steered");
	check(plan && planfix_count(plan, "station.steer") == 3u &&
	    planfix_count(plan, "neighbour.add") == 0u && !planfix_action(plan, "backend.stop"),
	    "and that is the whole plan");
	planfix_release(plan, document, observed);
}

/*
 * A station list hostapd stopped answering partway through is said to be
 * short. The steer for the station it did list is still planned, and the plan
 * warns that others may be missing -- where before a busy hostapd read as an
 * access point with nobody to move, and `make hull-steer` once failed on an
 * empty plan with nothing to say why (10.647). **The control** is the same
 * observation read whole, which warns nothing.
 */
static void a_station_list_cut_short_is_said_to_be(void)
{
	static const char *const unread[] = { "", ",\"associated_unread\":true" };
	size_t                   at;

	for (at = 0; at < 2u; at++) {
		ncfg_document_t *document;
		ncfg_observed_t *observed;
		char             backends[2048];
		ncfg_plan_t     *plan;

		(void)snprintf(backends, sizeof(backends),
		    RADIO_LINKS ",\"backends\":["
		    "{\"kind\":\"access_point\",\"interface\":\"wlan0\",\"running\":true"
		    STARTED_WITH(AS_WRITTEN ",\"neighbour_reports\":true")
		    ",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[]%s,"
		    "\"neighbours\":[" OWN_A "," OWN_B5 "],\"steerable\":["
		    STATION("aa:00:00:00:00:01", "-40", "300") "]}},"
		    "{\"kind\":\"access_point\",\"interface\":\"wlan1\",\"running\":true"
		    STARTED_WITH(",\"channel\":36,\"band\":\"5\",\"neighbour_reports\":true")
		    ",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[],"
		    "\"neighbours\":[" OWN_B5 "," OWN_A "]}}]",
		    unread[at]);
		plan = planfix_plan(TWO_RADIOS, TWO_RADIO_INTERFACES, "", STEERING_POINTS, backends,
		    &document, &observed);
		check(plan && steer_for(plan, "aa:00:00:00:00:01"),
		    at ? "a short list still steers the station it did list"
		       : "control: the whole list steers its station");
		if (at) {
			check(plan && planfix_warned(plan, "stopped answering partway through its stations"),
			    "  and the plan says the list was cut short");
			check(plan && planfix_warned(plan, "considers only the 1 it listed"),
			    "  naming how many it did list");
		} else {
			check(plan && !planfix_warned(plan, "stopped answering"),
			    "  and warns nothing about it");
		}
		planfix_release(plan, document, observed);
	}
}

/* An access point without steering moves nobody, however weak. */
static void an_access_point_without_steering_moves_nobody(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(TWO_RADIOS, TWO_RADIO_INTERFACES, "",
	    REPORTING_POINTS(""),
	    RADIO_LINKS ",\"backends\":["
	    "{\"kind\":\"access_point\",\"interface\":\"wlan0\",\"running\":true"
	    STARTED_WITH(AS_WRITTEN ",\"neighbour_reports\":true")
	    ",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[],"
	    "\"neighbours\":[" OWN_A "," OWN_B "],\"steerable\":["
	    STATION("aa:00:00:00:00:02", "-90", "300") "]}}," REPORTING("wlan1", OWN_B "," OWN_A) "]",
	    &document, &observed);

	check(plan && plan->action_count == 0u, "an access point without steering moves nobody");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * 802.11n (10.596)
 * ------------------------------------------------------------------------ */

#define HT_LINK(answer) PLANFIX_LINK("wlan0", ",\"wireless\":true" answer)

/*
 * The radio's answer decides `ieee80211n`, so a hostapd started without it on
 * a radio that has it -- every one started before this build -- restarts once
 * to take its HT rates, and then plans nothing. A radio not known to have it
 * restarts nothing either way: a read that failed once must not take HT away
 * and give it back.
 */
static void an_access_point_on_a_radio_with_802_11n_takes_it_once(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" HT_LINK(",\"high_throughput\":true") "]," RUNNING(STARTED_WITH(AS_WRITTEN)),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && stop->reason.field &&
	    strcmp(stop->reason.field, "access_point.ieee80211n") == 0 &&
	    strcmp(stop->reason.desired, "true") == 0 && strcmp(stop->reason.observed, "false") == 0,
	    "an access point started without 802.11n on a radio that has it restarts for it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" HT_LINK(",\"high_throughput\":true") "],"
	    RUNNING(STARTED_WITH(AS_WRITTEN ",\"high_throughput\":true")), &document, &observed);
	check(plan && plan->action_count == 0u, "  and once it has it, plans nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" HT_LINK("") "]," RUNNING(STARTED_WITH(AS_WRITTEN ",\"high_throughput\":true")),
	    &document, &observed);
	check(plan && plan->action_count == 0u,
	    "a radio whose answer was not read restarts nothing, whatever hostapd has");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", OPEN_POINT,
	    "\"links\":[" HT_LINK(",\"high_throughput\":false") "],"
	    RUNNING(STARTED_WITH(AS_WRITTEN ",\"high_throughput\":true")), &document, &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && strcmp(stop->reason.field, "access_point.ieee80211n") == 0,
	    "while one that answers it has none restarts without it");
	planfix_release(plan, document, observed);
}

#define FIVE_POINT(extra) POINT(",\"security\":{\"type\":\"open\"},\"band\":\"5\",\"channel\":36" extra)
#define FIVE_STARTED(extra) STARTED_WITH(",\"channel\":36,\"band\":\"5\",\"high_throughput\":true" extra)
#define FORTY_LINK(bands) HT_LINK(",\"high_throughput\":true,\"forty_mhz\":[" bands "]")

/*
 * 40 MHz is part of what hostapd was started as (10.597): on 5 GHz, a radio
 * that can do it in that band and a hostapd started without it restarts
 * once, and one started with it plans nothing. A `width = 40` that cannot be
 * given is said.
 */
static void forty_megahertz_is_part_of_what_an_access_point_was_started_as(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"links\":[" FORTY_LINK("\"5\"") "]," RUNNING(FIVE_STARTED("")), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && strcmp(stop->reason.field, "access_point.width") == 0 &&
	    strcmp(stop->reason.desired, "40") == 0 && strcmp(stop->reason.observed, "20") == 0,
	    "a 5 GHz access point started at 20 MHz on a radio that can do 40 restarts for it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"links\":[" FORTY_LINK("\"5\"") "]," RUNNING(FIVE_STARTED(",\"forty_mhz\":true")),
	    &document, &observed);
	check(plan && plan->action_count == 0u, "  and once it has it, plans nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"links\":[" FORTY_LINK("\"2.4\"") "]," RUNNING(FIVE_STARTED("")), &document, &observed);
	check(plan && plan->action_count == 0u,
	    "a radio that can do 40 MHz only on 2.4 GHz leaves a 5 GHz one at 20");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"width\":40"),
	    "\"links\":[" FORTY_LINK("\"2.4\"") "],"
	    RUNNING(STARTED_WITH(AS_WRITTEN ",\"high_throughput\":true")), &document, &observed);
	check(plan && planfix_warned(plan, "asks for `width = 40` and runs at 20 MHz") &&
	    planfix_warned(plan, "needs a `channel`"),
	    "a `width = 40` on 2.4 GHz with no channel is said to run at 20, and why");
	planfix_release(plan, document, observed);
}

#define VHT_LINK HT_LINK(",\"high_throughput\":true,\"forty_mhz\":[\"5\"],\"very_high_throughput\":true")

/*
 * 6 GHz (10.959): what hostapd was started with there is what the document
 * says, or it restarts for ever -- it is written no 802.11n, which every other
 * access point on such a radio has -- and what keeps one off the band is said.
 */
#define SIX_LINK HT_LINK(",\"high_throughput\":true,\"forty_mhz\":[\"5\"]," \
	"\"high_efficiency\":[\"5\",\"6\"]")
#define SIX_POINT(extra) POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"file\"," \
	"\"name\":\"home\"},\"proto\":\"wpa2_wpa3\"},\"band\":\"6\"" extra)
#define SIX_STARTED(extra) STARTED_WITH(",\"channel\":5,\"band\":\"6\",\"key_mgmt\":\"SAE\"," \
	"\"high_efficiency\":true" extra)
#define HAS_HE ",\"hostapd_has_he\":true"

static void six_gigahertz_settles_and_says_what_stands_against_it(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    SIX_POINT(",\"regdom\":\"CA\""), "\"links\":[" SIX_LINK "],"
	    RUNNING(SIX_STARTED(",\"eighty_mhz\":true,\"regdom\":\"CA\"")) HAS_HE, &document, &observed);
	const ncfg_action_t *stop;

	check(plan && plan->action_count == 0u && !planfix_warned(plan, "is on 6 GHz"),
	    "a 6 GHz access point running as written plans nothing, and nothing is said");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", SIX_POINT(",\"regdom\":\"CA\",\"width\":160"),
	    "\"links\":[" SIX_LINK "],"
	    RUNNING(SIX_STARTED(",\"eighty_mhz\":true,\"regdom\":\"CA\"")) HAS_HE, &document, &observed);
	check(plan && plan->action_count == 0u && planfix_warned(plan, "narrower than its `width`"),
	    "  one asking for 160 MHz of a radio without it stays at 80, and is told");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", SIX_POINT(",\"regdom\":\"CA\",\"width\":40"),
	    "\"links\":[" SIX_LINK "],"
	    RUNNING(SIX_STARTED(",\"eighty_mhz\":true,\"regdom\":\"CA\"")) HAS_HE, &document, &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && strcmp(stop->reason.field, "access_point.width") == 0,
	    "  and a changed width restarts it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", SIX_POINT(""), "\"links\":["
	    FORTY_LINK("\"5\"") "]" HAS_HE, &document, &observed);
	check(plan && planfix_warned(plan, "cannot run an access point on 6 GHz") &&
	        planfix_warned(plan, "names no country"),
	    "a radio without 6 GHz is said before hostapd meets it, and so is no country");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", SIX_POINT(",\"regdom\":\"us\""),
	    "\"links\":[" SIX_LINK "]" HAS_HE, &document, &observed);
	check(plan && planfix_warned(plan, "in the US"), "  and the US, which allows none there");
	planfix_release(plan, document, observed);
}

/*
 * 802.11ac and 80 MHz are part of what hostapd was started as (10.598): a 5
 * GHz access point on a VHT radio, started at 40 MHz without it, restarts
 * once for the width; started at 80 without 802.11ac recorded -- a file no
 * build writes, but a record somebody edited -- restarts for that.
 */
static void eighty_megahertz_is_part_of_what_an_access_point_was_started_as(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"links\":[" VHT_LINK "]," RUNNING(FIVE_STARTED(",\"forty_mhz\":true")),
	    &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && strcmp(stop->reason.field, "access_point.width") == 0 &&
	    strcmp(stop->reason.desired, "80") == 0 && strcmp(stop->reason.observed, "40") == 0,
	    "a 5 GHz access point at 40 MHz on an 802.11ac radio restarts for 80");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"links\":[" VHT_LINK "],"
	    RUNNING(FIVE_STARTED(",\"forty_mhz\":true,\"eighty_mhz\":true,"
	    "\"very_high_throughput\":true")), &document, &observed);
	check(plan && plan->action_count == 0u, "  and once it has both, plans nothing");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"links\":[" VHT_LINK "],"
	    RUNNING(FIVE_STARTED(",\"forty_mhz\":true,\"eighty_mhz\":true")), &document, &observed);
	stop = plan ? planfix_action(plan, "backend.stop") : NULL;
	check(stop && strcmp(stop->reason.field, "access_point.ieee80211ac") == 0,
	    "one at 80 MHz without 802.11ac recorded restarts for 802.11ac");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"open\"},\"band\":\"5\",\"channel\":36,\"width\":80"),
	    "\"links\":[" FORTY_LINK("\"5\"") "],"
	    RUNNING(FIVE_STARTED(",\"forty_mhz\":true")), &document, &observed);
	check(plan && planfix_warned(plan, "asks for `width = 80` and runs at 40 MHz") &&
	    planfix_warned(plan, "no 802.11ac"),
	    "a `width = 80` on a radio without 802.11ac is said to run at 40, and why");
	planfix_release(plan, document, observed);
}

/* A 5 GHz sibling at 80 MHz is still 5 GHz to band steering (10.598). */
static void a_sibling_at_80_mhz_is_still_a_5_ghz_target(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(TWO_RADIOS, TWO_RADIO_INTERFACES, "", STEERING_POINTS,
	    RADIO_LINKS ",\"backends\":["
	    "{\"kind\":\"access_point\",\"interface\":\"wlan0\",\"running\":true"
	    STARTED_WITH(AS_WRITTEN ",\"neighbour_reports\":true")
	    ",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[],"
	    "\"neighbours\":[" OWN_A "," OWN_B80 "],\"steerable\":["
	    STATION("aa:00:00:00:00:01", "-40", "300") "]}},"
	    "{\"kind\":\"access_point\",\"interface\":\"wlan1\",\"running\":true"
	    STARTED_WITH(",\"channel\":36,\"band\":\"5\",\"neighbour_reports\":true")
	    ",\"access_control\":{\"policy\":\"unset\",\"denied\":[],\"accepted\":[],"
	    "\"neighbours\":[" OWN_B80 "," OWN_A "]}}]",
	    &document, &observed);
	const ncfg_op_t *strong = steer_for(plan, "aa:00:00:00:00:01");

	check(strong && strong->u.steer.imminent && strong->u.steer.target &&
	    strcmp(strong->u.steer.target, "02:00:00:00:02:00") == 0,
	    "a 5 GHz sibling reporting itself at 80 MHz, class 128, is still the band target");
	planfix_release(plan, document, observed);
}

#define VHT160_LINK HT_LINK(",\"high_throughput\":true,\"forty_mhz\":[\"5\"]," \
	"\"very_high_throughput\":true,\"hundred_sixty_mhz\":true")

/*
 * 160 MHz is part of what hostapd was started as (10.599), and asking for it
 * on 36 is said to cost the minute of radar listening its block takes in --
 * which channel 36's own warning would not say.
 */
static void a_hundred_sixty_mhz_access_point_restarts_and_says_it_waits(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(",\"width\":160"),
	    "\"links\":[" VHT160_LINK "],"
	    RUNNING(FIVE_STARTED(",\"forty_mhz\":true,\"eighty_mhz\":true,"
	    "\"very_high_throughput\":true")), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && strcmp(stop->reason.field, "access_point.width") == 0 &&
	    strcmp(stop->reason.desired, "160") == 0 && strcmp(stop->reason.observed, "80") == 0,
	    "`width = 160` on an access point running 80 restarts it for 160");
	check(plan && planfix_warned(plan, "runs at 160 MHz, which takes in channels shared with radar"),
	    "  and says it will be silent for a minute after it starts");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(",\"width\":160"),
	    "\"links\":[" VHT160_LINK "],"
	    RUNNING(FIVE_STARTED(",\"forty_mhz\":true,\"hundred_sixty_mhz\":true,"
	    "\"very_high_throughput\":true")), &document, &observed);
	check(plan && plan->action_count == 0u, "  and once it runs 160, plans nothing");
	planfix_release(plan, document, observed);
}

#define HE_LINK HT_LINK(",\"high_throughput\":true,\"forty_mhz\":[\"5\"]," \
	"\"very_high_throughput\":true,\"high_efficiency\":[\"5\"]")
#define AT_80 FIVE_STARTED(",\"forty_mhz\":true,\"eighty_mhz\":true,\"very_high_throughput\":true")

/*
 * 802.11ax (10.600) is part of what hostapd was started as, and is wanted
 * only where the hostapd this machine runs was built with it: a radio with
 * HE and a hostapd without it -- or one nobody asked about -- plans nothing,
 * since the line would stop that hostapd starting.
 */
static void eleven_ax_is_wanted_only_where_hostapd_has_it(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"hostapd_has_he\":true,\"links\":[" HE_LINK "]," RUNNING(AT_80), &document, &observed);
	const ncfg_action_t *stop = plan ? planfix_action(plan, "backend.stop") : NULL;

	check(stop && strcmp(stop->reason.field, "access_point.ieee80211ax") == 0,
	    "an access point on an 802.11ax radio, with a hostapd that has it, restarts for it");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"hostapd_has_he\":false,\"links\":[" HE_LINK "]," RUNNING(AT_80), &document, &observed);
	check(plan && plan->action_count == 0u,
	    "  while with a hostapd built without it, nothing is planned");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"links\":[" HE_LINK "]," RUNNING(AT_80), &document, &observed);
	check(plan && plan->action_count == 0u, "  and nor with one nobody asked about");
	planfix_release(plan, document, observed);
}

/*
 * What this machine's hostapd was built without (10.600): a feature the
 * document asks for that needs a missing keyword is said before the restart
 * that would leave the access point down; 802.11ac is withheld, as 802.11ax
 * is, where its keyword is missing.
 */
static void a_feature_hostapd_lacks_is_said_and_802_11ac_withheld(void)
{
	ncfg_document_t *document;
	ncfg_observed_t *observed;
	ncfg_plan_t     *plan = planfix_plan(RADIO, RADIO_INTERFACE, "",
	    POINT(",\"security\":{\"type\":\"psk\",\"passphrase\":"
	    "{\"provider\":\"file\",\"name\":\"home\"}},\"fast_roaming\":true"),
	    "\"hostapd_has_he\":false,\"hostapd_lacks\":[\"sae_password\",\"mobility_domain\"],"
	    "\"links\":[" UP_LINK "]," RUNNING(STARTED_WITH(AS_WRITTEN)), &document, &observed);

	check(plan && planfix_warned(plan, "needs hostapd's `mobility_domain` (802.11r"),
	    "fast roaming on a hostapd without 802.11r is said, naming the keyword");
	check(plan && planfix_warned(plan, "needs hostapd's `sae_password` (WPA3") &&
	    planfix_warned(plan, "proto = \"wpa2\""),
	    "  and the default WPA3 on one without SAE, with the way out");
	check(plan && !planfix_warned(plan, "`bss_transition`"),
	    "  and nothing it was not found without");
	planfix_release(plan, document, observed);

	plan = planfix_plan(RADIO, RADIO_INTERFACE, "", FIVE_POINT(""),
	    "\"hostapd_has_he\":false,\"hostapd_lacks\":[\"vht_oper_chwidth\",\"he_oper_chwidth\"],"
	    "\"links\":[" VHT_LINK "]," RUNNING(FIVE_STARTED(",\"forty_mhz\":true")),
	    &document, &observed);
	check(plan && plan->action_count == 0u,
	    "an 802.11ac radio whose hostapd lacks it stays at 40 MHz without it");
	planfix_release(plan, document, observed);
}

int main(void)
{
	a_radio_the_document_gives_an_access_point_starts_hostapd();
	an_access_point_waits_for_a_radio_this_plan_makes();
	the_addressing_waits_for_the_access_point();
	hostapd_that_is_already_running_is_not_started_again();
	a_port_that_authenticates_takes_the_supplicant_and_not_hostapd();
	an_access_point_on_a_device_with_no_interface_block_is_said();
	an_access_point_that_will_not_stay_up_stops_being_started();
	hostapd_the_document_stopped_naming_is_stopped();
	hostapd_the_document_still_names_is_left_alone();
	an_edited_ssid_restarts_the_access_point();
	an_absent_channel_and_the_zero_it_writes_are_one_statement();
	a_deleted_channel_is_still_an_edit();
	a_band_worked_out_from_the_channel_is_not_a_change();
	a_deleted_band_is_still_an_edit_and_names_the_band_it_moves_to();
	an_edited_generation_restarts_the_access_point();
	two_spellings_of_one_regulatory_domain_are_one_domain();
	a_hidden_network_that_stopped_being_hidden_restarts();
	fast_roaming_is_part_of_what_an_access_point_was_started_as();
	an_access_point_taking_repeaters_restarts_and_needs_a_bridge();
	wpa3_fast_roaming_restarts_and_needs_a_bridge();
	an_edited_passphrase_restarts_without_the_passphrase_reaching_the_plan();
	an_access_point_netcfgd_has_no_record_for_is_said_rather_than_guessed_at();
	a_policy_that_moved_restarts_rather_than_being_half_applied();
	a_restarted_access_point_has_its_station_lists_left_alone();
	a_prefix_on_a_deny_list_is_the_stations_seen_with_it();
	a_prefix_on_an_allow_list_is_the_stations_ever_seen_with_it();
	only_the_first_access_point_on_a_radio_is_restarted();
	an_access_point_that_has_to_listen_first_is_said();
	an_access_point_with_no_address_is_said();
	an_empty_allow_list_is_said();
	a_station_radio_in_a_bridge_is_said();
	access_points_of_one_network_report_each_other();
	a_neighbour_list_held_as_wanted_is_converged();
	neighbour_reports_are_part_of_what_an_access_point_was_started_as();
	isolating_stations_is_part_of_what_an_access_point_was_started_as();
	the_radius_server_is_part_of_what_an_access_point_was_started_as();
	the_radius_vlans_are_part_of_what_an_access_point_was_started_as();
	a_radio_moved_to_another_bridge_restarts_its_access_point();
	stations_are_steered_by_band_and_by_signal();
	a_station_list_cut_short_is_said_to_be();
	a_sibling_at_80_mhz_is_still_a_5_ghz_target();
	an_access_point_without_steering_moves_nobody();
	an_access_point_on_a_radio_with_802_11n_takes_it_once();
	forty_megahertz_is_part_of_what_an_access_point_was_started_as();
	eighty_megahertz_is_part_of_what_an_access_point_was_started_as();
	six_gigahertz_settles_and_says_what_stands_against_it();
	a_hundred_sixty_mhz_access_point_restarts_and_says_it_waits();
	eleven_ax_is_wanted_only_where_hostapd_has_it();
	a_feature_hostapd_lacks_is_said_and_802_11ac_withheld();

	printf("plan access point: %d checks, %d failed\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
