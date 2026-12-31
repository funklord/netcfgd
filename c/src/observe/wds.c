/*
 * wds.c -- whether each station radio is in four-address (WDS) mode, in the
 * same generic netlink round as the regulatory domain and the card ports.
 *
 * Asked only where the observation has a radio, for `regdom.c`'s reason: a
 * wired machine has nothing to ask about. One `GET_INTERFACE` dump answers for
 * every radio. A kernel that will not say leaves every `wds` false with a
 * note, and the rest of the observation stands.
 */
#include "ncfg/observe.h"

#include "observe_internal.h"

#include "ncfg/genl.h"
#include "ncfg/log.h"
#include "ncfg/wds.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/nl80211.h>

/* What station radio INDEX has heard, into LINK; nothing where it was not answered. */
#define HEARD_MAX 64u

static void ask_heard(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    uint32_t index, ncfg_observed_link_t *link)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	char                 why[NCFG_ERROR_MAX];
	size_t               at;
	size_t               was;

	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!ncfg_wds_heard_request(&message, family, index, 0, why, sizeof(why)) ||
	    !observe_genl_ask(genl, &message, &reply, why, sizeof(why))) {
		ncfg_buf_free(&message);
		ncfg_log_emitf("observe", NCFG_LOG_DEBUG, "what %s has heard could not be read: %s",
		    link->name, why);
		return;
	}
	ncfg_buf_free(&message);
	link->heard = calloc(HEARD_MAX, sizeof(*link->heard));
	for (at = 0; link->heard && at < reply.count && link->heard_count < HEARD_MAX; at++) {
		uint8_t ssid[32];
		size_t  length;
		char    hex[65];
		size_t  byte;

		if (!ncfg_wds_heard_parse(reply.items[at].bytes, reply.items[at].length, ssid, &length,
		        why, sizeof(why)) || length == 0u) {
			continue;
		}
		for (byte = 0; byte < length; byte++) {
			(void)snprintf(hex + 2u * byte, sizeof(hex) - 2u * byte, "%02x", ssid[byte]);
		}
		for (was = 0; was < link->heard_count && strcmp(link->heard[was], hex) != 0; was++) {
		}
		if (was == link->heard_count) {
			link->heard[link->heard_count] = strdup(hex);
			link->heard_count += link->heard[link->heard_count] != NULL;
		}
	}
	ncfg_netlink_reply_free(&reply);
	if (link->heard && link->heard_count == 0u) {
		free(link->heard);
		link->heard = NULL;
	}
}

/* Whether station radio INDEX saves power, into LINK; nothing where its driver does not say. */
static void ask_power_save(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family,
    uint32_t index, ncfg_observed_link_t *link)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	char                 why[NCFG_ERROR_MAX] = "";
	int                  on = 0;

	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (ncfg_wds_power_save_request(&message, family, index, 0, why, sizeof(why)) &&
	    observe_genl_ask(genl, &message, &reply, why, sizeof(why)) && reply.count > 0u &&
	    ncfg_wds_power_save_parse(reply.items[0].bytes, reply.items[0].length, &on, why,
	        sizeof(why))) {
		link->power_save.has = 1;
		link->power_save.value = on;
	} else {
		ncfg_log_emitf("observe", NCFG_LOG_DEBUG, "whether %s saves power could not be read: %s",
		    link->name, why[0] ? why : "no answer");
	}
	ncfg_buf_free(&message);
	ncfg_netlink_reply_free(&reply);
}

int ncfg_observe_wds_from(const ncfg_observe_kernel_t *genl, ncfg_observed_t *observed,
    char *err, size_t err_size)
{
	ncfg_genl_family_t   family;
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	char                 why[NCFG_ERROR_MAX];
	size_t               at;
	size_t               link;
	int                  radios = 0;
	int                  ok;

	if (!observed) {
		ncfg_error_set(err, err_size, "there is no observation to read four-address mode into");
		return 0;
	}
	for (link = 0; link < observed->link_count; link++) {
		observed->links[link].wds = 0;
		observed->links[link].power_save.has = 0;
		memset(&observed->links[link].joined, 0, sizeof(observed->links[link].joined));
		radios |= observed->links[link].wireless;
	}
	if (!genl || !genl->exchange || !radios) {
		return 1;
	}
	why[0] = '\0';
	if (!observe_genl_family(genl, NL80211_GENL_NAME, &family, why, sizeof(why))) {
		ncfg_genl_family_free(&family);
		return 1;
	}
	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	ok = ncfg_wds_interfaces_request(&message, &family, 0, why, sizeof(why)) &&
	    observe_genl_ask(genl, &message, &reply, why, sizeof(why));
	ncfg_buf_free(&message);
	if (!ok) {
		ncfg_genl_family_free(&family);
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "the radios' four-address mode could not be read: %s", why);
		return 1;
	}
	for (at = 0; at < reply.count; at++) {
		ncfg_wds_interface_t radio;

		if (!ncfg_wds_interface_parse(reply.items[at].bytes, reply.items[at].length, &radio,
		    why, sizeof(why))) {
			continue;
		}
		for (link = 0; link < observed->link_count; link++) {
			ncfg_observed_link_t *found = &observed->links[link];

			if (!found->name || strcmp(found->name, radio.name) != 0) {
				continue;
			}
			found->wds = radio.has_four_address && radio.four_address;
			if (radio.has_iftype && radio.iftype == NL80211_IFTYPE_STATION && !found->heard) {
				ask_heard(genl, &family, radio.index, found);
			}
			if (radio.has_iftype && radio.iftype == NL80211_IFTYPE_STATION) {
				ask_power_save(genl, &family, radio.index, found);
			}
			if (radio.ssid_length) {
				found->joined.has = 1;
				memcpy(found->joined.bytes, radio.ssid, radio.ssid_length);
				found->joined.length = radio.ssid_length;
			}
		}
	}
	ncfg_netlink_reply_free(&reply);
	ncfg_genl_family_free(&family);
	return 1;
}
