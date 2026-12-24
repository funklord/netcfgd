/*
 * unifi.c -- each `unifi` block's controller given the VLANs and WiFi
 * networks the block names (project.md 10.1114).
 *
 * WHAT IS PLANNED
 *   For each VLAN and WiFi network of the block: made where the controller
 *   has none of that name, changed where a member the block manages differs.
 *   For each object netcfgd's record says it made and the block no longer
 *   names: taken away. Nothing else -- an object somebody made in the
 *   controller's pages is left alone whatever it is called, and one the
 *   block names that netcfgd did not make is changed but never taken away,
 *   which the plan says.
 *
 * IN AN ORDER THE CONTROLLER TAKES
 *   A WiFi network on a VLAN made in the same plan waits for it; a VLAN taken
 *   away waits for the WiFi networks on it being taken away first, since the
 *   controller refuses to remove a network something still uses.
 *
 * WHAT A REVERT CAN PUT BACK
 *   A change's inverse is what was observed, as netcfgd's own `fields`, so a
 *   confirm window that lapses puts a network back as it was. A passphrase
 *   is the exception: netcfgd never holds the controller's, so a change of
 *   one has no inverse, and neither does taking away a WiFi network that had
 *   one -- and the plan says each time that it cannot be undone.
 */
#include "plan_internal.h"

#include "ncfg/base.h"
#include "ncfg/json_write.h"
#include "ncfg/unifi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const ncfg_observed_unifi_t *observed_block(const ncfg_observed_t *observed,
    const char *name)
{
	size_t at;

	for (at = 0; observed && at < observed->unifi_count; at++) {
		if (observed->unifis[at].name && strcmp(observed->unifis[at].name, name) == 0) {
			return &observed->unifis[at];
		}
	}
	return NULL;
}

static const ncfg_observed_unifi_vlan_t *observed_vlan(const ncfg_observed_unifi_t *seen,
    const char *name)
{
	size_t at;

	for (at = 0; at < seen->vlan_count; at++) {
		if (seen->vlans[at].name && strcmp(seen->vlans[at].name, name) == 0) {
			return &seen->vlans[at];
		}
	}
	return NULL;
}

static const ncfg_observed_unifi_access_point_t *observed_point(const ncfg_observed_unifi_t *seen,
    const char *name)
{
	size_t at;

	for (at = 0; at < seen->access_point_count; at++) {
		if (seen->access_points[at].name && strcmp(seen->access_points[at].name, name) == 0) {
			return &seen->access_points[at];
		}
	}
	return NULL;
}

static int owned(const ncfg_observed_unifi_t *seen, const char *kind, const char *name)
{
	const size_t length = strlen(kind);
	size_t       at;

	for (at = 0; at < seen->owned_count; at++) {
		if (strncmp(seen->owned[at], kind, length) == 0 && seen->owned[at][length] == ' ' &&
		    strcmp(seen->owned[at] + length + 1u, name) == 0) {
			return 1;
		}
	}
	return 0;
}

/* The word the block's security is observed as. */
static const char *desired_security(const ncfg_security_t *security)
{
	return security->kind == NCFG_SECURITY_OWE ? "OWE" : ncfg_unifi_security_word(security);
}

/* A VLAN as it was, for an inverse; interned in the plan. */
static const char *vlan_fields(ncfg_plan_t *plan, const ncfg_observed_unifi_vlan_t *vlan)
{
	ncfg_buf_t         text;
	ncfg_json_writer_t writer;
	const char        *interned;

	ncfg_buf_init(&text, 0);
	ncfg_json_write_init(&writer, &text);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_int(&writer, "id", vlan->vlan_id);
	ncfg_json_write_member_bool(&writer, "enabled", vlan->enabled);
	ncfg_json_write_object_end(&writer);
	interned = ncfg_json_write_done(&writer) ? ncfg_plan_intern(plan, ncfg_buf_text(&text)) : NULL;
	ncfg_buf_free(&text);
	return interned;
}

/* A WiFi network as it was, for an inverse: no passphrase, ever. */
static const char *point_fields(ncfg_plan_t *plan, const ncfg_observed_unifi_access_point_t *point)
{
	ncfg_buf_t         text;
	ncfg_json_writer_t writer;
	const char        *interned;
	size_t             at;

	ncfg_buf_init(&text, 0);
	ncfg_json_write_init(&writer, &text);
	ncfg_json_write_object_begin(&writer);
	ncfg_json_write_member_bool(&writer, "enabled", point->enabled);
	ncfg_json_write_member_bool(&writer, "hidden", point->hidden);
	ncfg_json_write_member_bool(&writer, "steering", point->steering);
	ncfg_json_write_member_bool(&writer, "isolate_stations", point->isolate_stations);
	ncfg_json_write_member_bool(&writer, "fast_roaming", point->fast_roaming);
	if (point->vlan) {
		ncfg_json_write_member_string(&writer, "vlan", point->vlan);
	}
	ncfg_json_write_key(&writer, "bands");
	ncfg_json_write_array_begin(&writer);
	for (at = 0; at < point->band_count; at++) {
		ncfg_json_write_string(&writer, point->bands[at]);
	}
	ncfg_json_write_array_end(&writer);
	ncfg_json_write_member_string(&writer, "security", point->security ? point->security : "");
	ncfg_json_write_object_end(&writer);
	interned = ncfg_json_write_done(&writer) ? ncfg_plan_intern(plan, ncfg_buf_text(&text)) : NULL;
	ncfg_buf_free(&text);
	return interned;
}

static void op_for(ncfg_op_t *op, int kind, const char *controller, const char *object,
    const char *name, const char *fields)
{
	memset(op, 0, sizeof(*op));
	op->kind = kind;
	op->u.unifi.controller = controller;
	op->u.unifi.object = object;
	op->u.unifi.name = name;
	op->u.unifi.fields = fields;
}

/* One switch the block chose, against the controller's: said where it
 * differs, as "key: want/have". */
static void compare_choice(ncfg_buf_t *want, ncfg_buf_t *have, const char *key,
    ncfg_optbool_t chosen, int seen)
{
	if (chosen.has && (chosen.value != 0) != (seen != 0)) {
		ncfg_buf_addf(want, "%s%s %s", want->length ? ", " : "", key, chosen.value ? "on" : "off");
		ncfg_buf_addf(have, "%s%s %s", have->length ? ", " : "", key, seen ? "on" : "off");
	}
}

static int same_bands(const ncfg_unifi_access_point_t *point,
    const ncfg_observed_unifi_access_point_t *seen)
{
	size_t at;

	if (point->band_count != seen->band_count) {
		return 0;
	}
	for (at = 0; at < point->band_count; at++) {
		if (strcmp(point->bands[at], seen->bands[at]) != 0) {
			return 0;
		}
	}
	return 1;
}

static void bands_text(ncfg_buf_t *out, char *const *bands, size_t count)
{
	size_t at;

	ncfg_buf_add_text(out, out->length ? ", bands " : "bands ");
	for (at = 0; at < count; at++) {
		ncfg_buf_addf(out, "%s%s", at ? "+" : "", bands[at]);
	}
	if (count == 0u) {
		ncfg_buf_add_text(out, "none");
	}
}

/* A VLAN the plan holds back, which a WiFi network on it waits for in vain. */
#define HELD_BACK ((uint32_t)0xfffffffeu)

static void plan_vlans(ncfg_builder_t *builder, const ncfg_unifi_t *block,
    const ncfg_observed_unifi_t *seen, uint32_t *made)
{
	size_t at;
	size_t other;

	for (at = 0; at < block->vlan_count; at++) {
		const ncfg_unifi_vlan_t          *vlan = &block->vlans[at];
		const ncfg_observed_unifi_vlan_t *was = observed_vlan(seen, vlan->name);
		ncfg_op_t                         op;
		ncfg_op_t                         inverse;
		ncfg_reason_t                     reason;
		char                              want[96];
		char                              have[96];
		char                              field[300];

		made[at] = NCFG_PLAN_NO_ACTION;
		/* One VLAN, one network: the controller refuses a second
		 * (api.network.validation.vlan-id-conflict, measured on 10.6.109),
		 * so the plan says so and does not ask, rather than failing half
		 * way through an apply. */
		for (other = 0; other < seen->vlan_count && made[at] != HELD_BACK; other++) {
			if (seen->vlans[other].vlan_id == vlan->id && seen->vlans[other].name &&
			    strcmp(seen->vlans[other].name, vlan->name) != 0) {
				ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: VLAN %lld is the controller's "
				    "network `%s`, and a VLAN is one network's, so vlan `%s` is not set -- give "
				    "one of them another VLAN", block->name, (long long)vlan->id,
				    seen->vlans[other].name, vlan->name);
				made[at] = HELD_BACK;
			}
		}
		if (made[at] == HELD_BACK) {
			continue;
		}
		(void)snprintf(field, sizeof(field), "unifi %s vlan %s", block->name, vlan->name);
		(void)snprintf(want, sizeof(want), "VLAN %lld%s", (long long)vlan->id,
		    vlan->enabled.has && !vlan->enabled.value ? ", off" : "");
		if (!was) {
			op_for(&op, NCFG_OP_UNIFI_SET, block->name, "vlan", vlan->name, NULL);
			op_for(&inverse, NCFG_OP_UNIFI_DELETE, block->name, "vlan", vlan->name, NULL);
			reason = ncfg_plan_reason_absent(NULL, field, want);
			made[at] = ncfg_builder_push(builder, &op, &reason, NULL, 0, &inverse);
			continue;
		}
		if (was->vlan_id == vlan->id &&
		    (!vlan->enabled.has || (vlan->enabled.value != 0) == (was->enabled != 0))) {
			continue;
		}
		if (!owned(seen, "vlan", vlan->name)) {
			ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: network `%s` was not made by "
			    "netcfgd; it is changed as the block says, and never taken away", block->name,
			    vlan->name);
		}
		(void)snprintf(have, sizeof(have), "VLAN %lld%s", (long long)was->vlan_id,
		    was->enabled ? "" : ", off");
		op_for(&op, NCFG_OP_UNIFI_SET, block->name, "vlan", vlan->name, NULL);
		op_for(&inverse, NCFG_OP_UNIFI_SET, block->name, "vlan", vlan->name,
		    vlan_fields(builder->plan, was));
		reason = ncfg_plan_reason_differs(NULL, field, want, have);
		(void)ncfg_builder_push(builder, &op, &reason, NULL, 0,
		    inverse.u.unifi.fields ? &inverse : NULL);
	}
}

static void plan_points(ncfg_builder_t *builder, const ncfg_unifi_t *block,
    const ncfg_observed_unifi_t *seen, const uint32_t *made)
{
	size_t at;

	for (at = 0; at < block->access_point_count; at++) {
		const ncfg_unifi_access_point_t          *point = &block->access_points[at];
		const ncfg_observed_unifi_access_point_t *was = observed_point(seen, point->name);
		const char                               *word = desired_security(&point->security);
		ncfg_op_t                                 op;
		ncfg_op_t                                 inverse;
		ncfg_reason_t                             reason;
		ncfg_buf_t                                want;
		ncfg_buf_t                                have;
		uint32_t                                  after = NCFG_PLAN_NO_ACTION;
		size_t                                    which;
		int                                       passphrase_differs;
		char                                      field[300];

		for (which = 0; point->vlan && which < block->vlan_count; which++) {
			if (strcmp(block->vlans[which].name, point->vlan) == 0) {
				after = made[which];
			}
		}
		if (after == HELD_BACK && !(was && was->vlan && strcmp(was->vlan, point->vlan) == 0)) {
			ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: WiFi network `%s` is on vlan `%s`, "
			    "which is not set, so it is not set either", block->name, point->name,
			    point->vlan);
			continue;
		}
		if (after == HELD_BACK) {
			after = NCFG_PLAN_NO_ACTION;
		}
		(void)snprintf(field, sizeof(field), "unifi %s access_point %s", block->name,
		    point->name);
		ncfg_buf_init(&want, 0);
		ncfg_buf_init(&have, 0);
		if (!was) {
			ncfg_buf_addf(&want, "%s on %s", word ? word : "?", point->vlan ? point->vlan
			                                                                : "the native network");
			op_for(&op, NCFG_OP_UNIFI_SET, block->name, "access_point", point->name, NULL);
			op_for(&inverse, NCFG_OP_UNIFI_DELETE, block->name, "access_point", point->name, NULL);
			reason = ncfg_plan_reason_absent(NULL, field, ncfg_buf_text(&want));
			(void)ncfg_builder_push(builder, &op, &reason, after == NCFG_PLAN_NO_ACTION ? NULL : &after,
			    after == NCFG_PLAN_NO_ACTION ? 0u : 1u, &inverse);
			ncfg_buf_free(&want);
			ncfg_buf_free(&have);
			continue;
		}
		if (!was->security || !word || strcmp(was->security, word) != 0) {
			ncfg_buf_addf(&want, "security %s", word ? word : "?");
			ncfg_buf_addf(&have, "security %s", was->security ? was->security : "unknown");
		}
		if ((point->vlan == NULL) != (was->vlan == NULL) ||
		    (point->vlan && strcmp(point->vlan, was->vlan) != 0)) {
			ncfg_buf_addf(&want, "%son %s", want.length ? ", " : "",
			    point->vlan ? point->vlan : "the native network");
			ncfg_buf_addf(&have, "%son %s", have.length ? ", " : "",
			    was->vlan ? was->vlan : "the native network");
		}
		if (point->band_count && !same_bands(point, was)) {
			bands_text(&want, point->bands, point->band_count);
			bands_text(&have, was->bands, was->band_count);
		}
		compare_choice(&want, &have, "enabled", point->enabled, was->enabled);
		compare_choice(&want, &have, "hidden", point->hidden, was->hidden);
		compare_choice(&want, &have, "steering", point->steering, was->steering);
		compare_choice(&want, &have, "isolate_stations", point->isolate_stations,
		    was->isolate_stations);
		if (point->security.kind == NCFG_SECURITY_PSK) {
			compare_choice(&want, &have, "fast_roaming", point->fast_roaming, was->fast_roaming);
		}
		passphrase_differs = point->security.kind == NCFG_SECURITY_PSK &&
		    was->passphrase_matches == 0;
		if (passphrase_differs) {
			ncfg_buf_addf(&want, "%sthe store's passphrase", want.length ? ", " : "");
			ncfg_buf_addf(&have, "%sanother passphrase", have.length ? ", " : "");
		}
		if (point->security.kind == NCFG_SECURITY_PSK && was->passphrase_matches < 0 &&
		    was->security && strcmp(was->security, word) == 0) {
			ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: access point `%s`'s passphrase "
			    "could not be compared with the store's, so a changed one is not set",
			    block->name, point->name);
		}
		if (want.length == 0u) {
			ncfg_buf_free(&want);
			ncfg_buf_free(&have);
			continue;
		}
		if (!owned(seen, "access_point", point->name)) {
			ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: WiFi network `%s` was not made by "
			    "netcfgd; it is changed as the block says, and never taken away", block->name,
			    point->name);
		}
		op_for(&op, NCFG_OP_UNIFI_SET, block->name, "access_point", point->name, NULL);
		op_for(&inverse, NCFG_OP_UNIFI_SET, block->name, "access_point", point->name,
		    point_fields(builder->plan, was));
		if (passphrase_differs || (was->security && strcmp(was->security, word) != 0 &&
		                              strstr(was->security, "PERSONAL"))) {
			ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: WiFi network `%s`'s passphrase "
			    "changes, and a revert cannot put the old one back: netcfgd never holds it",
			    block->name, point->name);
		}
		reason = ncfg_plan_reason_differs(NULL, field, ncfg_buf_text(&want), ncfg_buf_text(&have));
		(void)ncfg_builder_push(builder, &op, &reason, after == NCFG_PLAN_NO_ACTION ? NULL : &after,
		    after == NCFG_PLAN_NO_ACTION ? 0u : 1u,
		    passphrase_differs || !inverse.u.unifi.fields ? NULL : &inverse);
		ncfg_buf_free(&want);
		ncfg_buf_free(&have);
	}
}

/* What the record says netcfgd made and the block no longer names: the
 * WiFi networks first, then the VLANs, each of which waits for them. */
static void plan_removals(ncfg_builder_t *builder, const ncfg_unifi_t *block,
    const ncfg_observed_unifi_t *seen)
{
	uint32_t *gone = calloc(seen->owned_count + 1u, sizeof(*gone));
	size_t    gone_count = 0;
	size_t    at;
	int       pass;

	if (!gone) {
		builder->plan->failed = 1;
		return;
	}
	for (pass = 0; pass < 2; pass++) {
		const char *kind = pass == 0 ? "access_point" : "vlan";
		const size_t length = strlen(kind);

		for (at = 0; at < seen->owned_count; at++) {
			const char   *entry = seen->owned[at];
			const char   *name;
			ncfg_op_t     op;
			ncfg_op_t     inverse;
			ncfg_reason_t reason;
			char          field[300];
			int           named = 0;
			int           reversible = 0;
			size_t        which;
			uint32_t      id;

			if (strncmp(entry, kind, length) != 0 || entry[length] != ' ') {
				continue;
			}
			name = entry + length + 1u;
			if (pass == 0) {
				const ncfg_observed_unifi_access_point_t *was = observed_point(seen, name);

				for (which = 0; which < block->access_point_count; which++) {
					named = named || strcmp(block->access_points[which].name, name) == 0;
				}
				if (named || !was) {
					continue;
				}
				op_for(&inverse, NCFG_OP_UNIFI_SET, block->name, kind, name,
				    point_fields(builder->plan, was));
				reversible = was->security && (strcmp(was->security, "OPEN") == 0 ||
				                                  strcmp(was->security, "OWE") == 0);
				if (!reversible) {
					ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: WiFi network `%s` is taken "
					    "away, and a revert cannot make it again: its passphrase is the "
					    "controller's", block->name, name);
				}
			} else {
				const ncfg_observed_unifi_vlan_t *was = observed_vlan(seen, name);

				for (which = 0; which < block->vlan_count; which++) {
					named = named || strcmp(block->vlans[which].name, name) == 0;
				}
				if (named || !was) {
					continue;
				}
				op_for(&inverse, NCFG_OP_UNIFI_SET, block->name, kind, name,
				    vlan_fields(builder->plan, was));
				reversible = inverse.u.unifi.fields != NULL;
			}
			(void)snprintf(field, sizeof(field), "unifi %s %s %s", block->name, kind, name);
			op_for(&op, NCFG_OP_UNIFI_DELETE, block->name, kind, name, NULL);
			reason = ncfg_plan_reason_unwanted(NULL, field, "made by netcfgd, named no longer");
			id = ncfg_builder_push(builder, &op, &reason, pass == 1 ? gone : NULL,
			    pass == 1 ? gone_count : 0u, reversible ? &inverse : NULL);
			if (pass == 0 && id != NCFG_PLAN_NO_ACTION) {
				gone[gone_count++] = id;
			}
		}
	}
	free(gone);
}

void ncfg_plan_unifi(ncfg_builder_t *builder)
{
	const ncfg_document_t *desired = builder->desired;
	size_t                 at;

	for (at = 0; desired && at < desired->unifi_count; at++) {
		const ncfg_unifi_t          *block = &desired->unifis[at];
		const ncfg_observed_unifi_t *seen = observed_block(builder->observed, block->name);
		uint32_t                    *made;

		if (!seen || !seen->reached) {
			ncfg_plan_warnf(builder->plan, NULL, "unifi `%s`: %s, so nothing is planned for it",
			    block->name, seen && seen->problem ? seen->problem
			                                       : "the controller was not asked");
			continue;
		}
		made = calloc(block->vlan_count + 1u, sizeof(*made));
		if (!made) {
			builder->plan->failed = 1;
			return;
		}
		plan_vlans(builder, block, seen, made);
		plan_points(builder, block, seen, made);
		plan_removals(builder, block, seen);
		free(made);
	}
}
