/*
 * uplink.c -- the `uplink` set a laptop wants: the cable while one is in,
 * the wifi when not.
 *
 * WHAT IT IS FOR
 *   Every laptop wants the same group, and writing it by hand meant knowing
 *   0248, the drop-in names and the ranking rule. This writes it from what the
 *   document already says: the links this machine takes an address on as a
 *   client, cables first. Switching is by carrier -- the link state netcfgd
 *   already observes -- and nothing else: no probe is written, because a
 *   guess at whether a plugged-in cable "works" is a policy somebody chooses,
 *   not a default (the holder, 2026-12-14).
 *
 * WHERE IT REFUSES, AND WHY THE REFUSAL IS THE WHOLE MACHINE
 *   The set withholds the routes of every member it did not choose, and
 *   `uplink` is what the connectivity verdict reads. On a machine that routes
 *   for others both are harmful when they come from a default nobody wrote:
 *   a LAN port in the set loses the routes to the subnets behind it, and NAT
 *   is an interface's setting, so a router that failed over to its wifi would
 *   send its LAN's traffic out untranslated. So a machine that forwards,
 *   translates, serves DHCP or router advertisements, maps ports, answers
 *   UPnP, is an access point or a mesh node, or bridges or bonds links, gets
 *   no set from here; a router's failover is written by hand, in the links
 *   tab, by somebody who has also decided where NAT goes.
 *
 *   **Members are client links only**: an interface block on a plain wired
 *   card or a radio, taking its address by DHCP or SLAAC. A static address is
 *   left out even on a laptop, because it is the shape of a LAN port.
 *
 * THE RANKING, AND THE RADIO FILE IT MAY REWRITE
 *   0248 ranks by `preference`, absent reading as 0, the strongest. The cable
 *   a draft writes has `preference = 100`, and until 0.86 the radio block
 *   activation wrote had none -- so a set of the two would have chosen the
 *   wifi with the cable plugged in. Activation now writes 3000. A radio file
 *   still exactly as an older activation wrote it is rewritten to the current
 *   text, which differs only by that line; one somebody edited is not touched,
 *   and the refusal names the line to add.
 */
#include "ncfg/daemon.h"

#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/document.h"
#include "ncfg/linkset.h"
#include "ncfg/log.h"
#include "ncfg/observed.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	const ncfg_interface_t *interface;
	int64_t                 rank;
	int                     refresh; /* its radio file is an older activation's */
} member_t;

static int64_t rank_of(const ncfg_interface_t *interface)
{
	return interface->preference.has ? interface->preference.value : 0;
}

/* Whether the interface takes its address from the network as a client. */
static int is_client(const ncfg_interface_t *interface)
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

/* What makes this machine one that routes for others, or NULL. */
static const char *serves_others(const ncfg_document_t *document, const ncfg_observed_t *observed,
    char *named, size_t named_size)
{
	size_t at;

	named[0] = '\0';
	for (at = 0; at < document->interface_count; at++) {
		const ncfg_interface_t *interface = &document->interfaces[at];
		const char             *why = NULL;

		if (interface->forwarding.has && interface->forwarding.value) {
			why = "forwards";
		} else if ((interface->nat.has && interface->nat.value) || interface->nat_address) {
			why = "translates addresses (nat)";
		} else if (interface->dhcp_server) {
			why = "serves DHCP";
		} else if (interface->advertise) {
			why = "sends router advertisements";
		} else if (interface->port_forward_count > 0u) {
			why = "forwards ports";
		}
		if (why) {
			(void)snprintf(named, named_size, "%s", interface->name);
			return why;
		}
	}
	if (document->globals.upnp) {
		return "answers UPnP";
	}
	if (document->access_point_count > 0u) {
		return "is an access point";
	}
	if (document->mesh_count > 0u) {
		return "is a mesh node";
	}
	for (at = 0; observed && at < observed->link_count; at++) {
		int category = ncfg_link_category_of(&observed->links[at], document);

		if (category == NCFG_LINK_CATEGORY_BRIDGE || category == NCFG_LINK_CATEGORY_BOND) {
			(void)snprintf(named, named_size, "%s", observed->links[at].name);
			return category == NCFG_LINK_CATEGORY_BRIDGE ? "is a bridge" : "is a bond";
		}
	}
	return NULL;
}

static int read_file(const char *path, char *out, size_t out_size)
{
	FILE  *file = fopen(path, "re");
	size_t got;

	if (!file) {
		return 0;
	}
	got = fread(out, 1, out_size - 1u, file);
	out[got] = '\0';
	got = feof(file) ? got : 0;
	(void)fclose(file);
	return got > 0;
}

/* Whether the radio's drop-in is exactly what activation writes, or what it wrote
 * before it gave a preference where `older`. */
static int is_activation(const char *config_dir, const char *interface, int older)
{
	char       path[512];
	char       text[4096];
	ncfg_buf_t was;
	char       name[NCFG_WIFI_DROP_IN_MAX];
	char       err[NCFG_ERROR_MAX];
	int        same;

	if (!config_dir || !ncfg_wifi_radio_drop_in(interface, name, sizeof(name), err, sizeof(err))) {
		return 0;
	}
	(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, name);
	if (!read_file(path, text, sizeof(text))) {
		return 0;
	}
	ncfg_buf_init(&was, 0);
	same = (older ? ncfg_wifi_radio_blocks_before_preference(interface, &was, err, sizeof(err))
	              : ncfg_wifi_radio_blocks(interface, &was, err, sizeof(err))) &&
	    strcmp(ncfg_buf_text(&was), text) == 0;
	ncfg_buf_free(&was);
	return same;
}

int ncfg_uplink_radio_is_as_written(const char *config_dir, const char *interface)
{
	return is_activation(config_dir, interface, 0) || is_activation(config_dir, interface, 1);
}

void ncfg_uplink_block(const char *const *members, size_t count, ncfg_buf_t *out)
{
	size_t at;

	ncfg_buf_add_text(out,
	    "# Written by netcfgd: the way out of this machine. The cable while one is\n"
	    "# plugged in, the wifi when not -- chosen by carrier, which netcfgd watches,\n"
	    "# and nothing guessed. The ranking is each interface's `preference`, lowest\n"
	    "# first. Ordinary configuration: edit it, or delete it to go back to\n"
	    "# metrics alone.\n\nlinkset \"" NCFG_LINKSET_UPLINK "\" {\n\tmembers = [");
	for (at = 0; at < count; at++) {
		ncfg_buf_addf(out, "%s\"%s\"", at > 0 ? ", " : "", members[at]);
	}
	ncfg_buf_add_text(out, "]\n}\n");
}

/* Cables first, each kind by rank, a stable insertion so ties keep the
 * document's (name) order. */
static void order(member_t *members, size_t count)
{
	size_t at;

	for (at = 1; at < count; at++) {
		member_t hold = members[at];
		size_t   step = at;

		while (step > 0 && members[step - 1u].rank > hold.rank) {
			members[step] = members[step - 1u];
			step--;
		}
		members[step] = hold;
	}
}

void ncfg_uplink_free(ncfg_uplink_t *uplink)
{
	size_t at;

	if (!uplink) {
		return;
	}
	free(uplink->block);
	for (at = 0; at < uplink->refresh_count; at++) {
		free(uplink->refresh[at]);
	}
	free(uplink->refresh);
	memset(uplink, 0, sizeof(*uplink));
}

int ncfg_uplink_compose(const char *config_dir, const ncfg_document_t *document,
    const ncfg_observed_t *observed, ncfg_uplink_t *out, char *err, size_t err_size)
{
	member_t   cables[16];
	member_t   radios[16];
	const char *names[32];
	size_t     cable_count = 0;
	size_t     radio_count = 0;
	char       named[64];
	const char *why;
	int64_t    worst_cable = 0;
	ncfg_buf_t text;
	size_t     at;

	memset(out, 0, sizeof(*out));
	if (!document) {
		ncfg_error_set(err, err_size, "the configuration does not compile, so there is "
		    "nothing to write an uplink group into");
		return 0;
	}
	if (ncfg_linkset_find(document, NCFG_LINKSET_UPLINK)) {
		ncfg_error_set(err, err_size, "this machine already has an `uplink` group; the "
		    "links tab, or `ncfg explain`, shows what it is using");
		return 0;
	}
	why = serves_others(document, observed, named, sizeof(named));
	if (why) {
		ncfg_error_set(err, err_size, "this machine routes for others -- %s%s%s -- so an "
		    "uplink group is not written for it: the set would withhold the routes of the "
		    "links it did not choose, and NAT stays on the interface it is set on. Write a "
		    "router's failover by hand, in the links tab, beside where its NAT goes",
		    named[0] ? named : "", named[0] ? " " : "", why);
		return 0;
	}
	for (at = 0; at < document->interface_count; at++) {
		const ncfg_interface_t     *interface = &document->interfaces[at];
		const ncfg_observed_link_t *link = ncfg_observed_link(observed, interface->name);
		int                         category;
		member_t                    member;

		if (!link || link->master || !interface->enabled || !is_client(interface)) {
			continue;
		}
		category = ncfg_link_category_of(link, document);
		member.interface = interface;
		member.rank = rank_of(interface);
		member.refresh = 0;
		if (category == NCFG_LINK_CATEGORY_ETHERNET && !link->wireless &&
		    cable_count < sizeof(cables) / sizeof(cables[0])) {
			cables[cable_count++] = member;
		} else if (category == NCFG_LINK_CATEGORY_WIFI &&
		    radio_count < sizeof(radios) / sizeof(radios[0])) {
			if (!interface->preference.has && is_activation(config_dir, interface->name, 1)) {
				member.rank = NCFG_WIFI_RADIO_PREFERENCE;
				member.refresh = 1;
			}
			radios[radio_count++] = member;
		}
	}
	if (cable_count == 0u || radio_count == 0u) {
		ncfg_error_set(err, err_size, "an uplink group needs a cable and a radio this machine "
		    "takes an address on by DHCP, and it has %s: `ncfg wifi add` takes a radio on, "
		    "and `ncfg draft write` writes a cable", cable_count == 0u ?
		    (radio_count == 0u ? "neither" : "no cable") : "no radio");
		return 0;
	}
	order(cables, cable_count);
	order(radios, radio_count);
	worst_cable = cables[cable_count - 1u].rank;
	for (at = 0; at < radio_count; at++) {
		if (radios[at].rank > worst_cable) {
			continue;
		}
		ncfg_error_set(err, err_size, "`%s` would rank above the cable: its `preference` is "
		    "%lld and %s's is %lld, and lower wins (0248). Add `preference = %d` to `interface "
		    "%s`, then ask again", radios[at].interface->name, (long long)radios[at].rank,
		    cables[cable_count - 1u].interface->name, (long long)worst_cable,
		    NCFG_WIFI_RADIO_PREFERENCE, radios[at].interface->name);
		return 0;
	}

	ncfg_buf_init(&text, 0);
	for (at = 0; at < cable_count + radio_count; at++) {
		names[at] = (at < cable_count ? &cables[at] : &radios[at - cable_count])->interface->name;
	}
	ncfg_uplink_block(names, cable_count + radio_count, &text);
	out->refresh = calloc(radio_count, sizeof(*out->refresh));
	for (at = 0; out->refresh && at < radio_count; at++) {
		if (radios[at].refresh) {
			out->refresh[out->refresh_count] = strdup(radios[at].interface->name);
			if (!out->refresh[out->refresh_count]) {
				break;
			}
			out->refresh_count++;
		}
	}
	out->block = ncfg_buf_take(&text, NULL);
	ncfg_buf_free(&text);
	if (!out->block || !out->refresh || at < radio_count) {
		ncfg_uplink_free(out);
		ncfg_error_set(err, err_size, "out of memory writing the uplink group");
		return 0;
	}
	return 1;
}

int ncfg_uplink_write(const char *config_dir, const char *factory_dir,
    const ncfg_uplink_t *uplink, int *denied, char *err, size_t err_size)
{
	size_t at;

	/* The radios first: a set installed before them would rank the wifi
	 * above the cable for as long as it took to write the next file. */
	for (at = 0; at < uplink->refresh_count; at++) {
		char       name[NCFG_WIFI_DROP_IN_MAX];
		ncfg_buf_t blocks;
		int        ok;

		ncfg_buf_init(&blocks, 0);
		ok = ncfg_wifi_radio_drop_in(uplink->refresh[at], name, sizeof(name), err, err_size) &&
		    ncfg_wifi_radio_blocks(uplink->refresh[at], &blocks, err, err_size) &&
		    ncfg_config_install_drop_in(config_dir, factory_dir, name, ncfg_buf_text(&blocks), 1,
		        NULL, denied, err, err_size);
		ncfg_buf_free(&blocks);
		if (!ok) {
			return 0;
		}
	}
	return ncfg_config_install_drop_in(config_dir, factory_dir, NCFG_UPLINK_DROP_IN,
	    uplink->block, 0, NULL, denied, err, err_size);
}

int ncfg_uplink_make(ncfg_daemon_state_t *state, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_uplink_t uplink;
	char          why[NCFG_ERROR_MAX];
	int           ok;

	if (!state || !out) {
		ncfg_error_set(err, err_size, "there is no state to write an uplink group in");
		return 0;
	}
	if (!ncfg_uplink_compose(state->paths.config, state->desired, state->observed, &uplink, err,
	        err_size)) {
		ncfg_log_emitf("config", NCFG_LOG_INFO, "asked for the `uplink` group, and wrote none: %s",
		    err);
		return 0;
	}
	ok = ncfg_uplink_write(state->paths.config, state->paths.factory, &uplink, NULL, err,
	    err_size);
	if (ok) {
		ncfg_log_emitf("config", NCFG_LOG_INFO, "wrote the `uplink` group, as asked; %zu "
		    "radio file(s) rewritten with their preference", uplink.refresh_count);
	} else {
		ncfg_log_emitf("config", NCFG_LOG_WARNING, "could not write the `uplink` group: %s", err);
	}
	ncfg_uplink_free(&uplink);
	if (!ok) {
		return 0;
	}
	/* As activation does: the install proved the whole configuration
	 * compiles, so a reload that fails is a race with another writer. */
	(void)ncfg_daemon_state_reload(state, why, sizeof(why));
	return ncfg_daemon_ok_encode(out, err, err_size);
}
