/*
 * wiphy.c -- what each radio can do: an access point (project.md 10.1163), and
 * whether it has 802.11n (HT), in the same generic netlink round as
 * four-address mode (doc/journal.md 10.596).
 *
 * Two dumps: `GET_INTERFACE` says which radio each interface is on, and a
 * split `GET_WIPHY` says what each radio can do. Asked only where the
 * observation has a radio, for `regdom.c`'s reason. A kernel that will not say
 * leaves every `high_throughput` unanswered with a note: an access point not
 * yet started then runs at 802.11a/g rates, as every one did before this, one
 * already running is left as it is, and the rest of the observation stands.
 */
#include "ncfg/observe.h"

#include "observe_internal.h"

#include "ncfg/genl.h"
#include "ncfg/log.h"
#include "ncfg/wds.h"
#include "ncfg/wiphy.h"

#include <stdlib.h>
#include <string.h>

#include <linux/nl80211.h>

/* Radios a machine has, at most, for the per-radio answer; one beyond is
 * read as having no HT, which is the cautious direction. */
#define WIPHY_MAX 32u

static int dump(const ncfg_observe_kernel_t *genl, const ncfg_genl_family_t *family, int radios,
    ncfg_netlink_reply_t *reply, char *why, size_t why_size)
{
	ncfg_buf_t message;
	int        ok;

	memset(reply, 0, sizeof(*reply));
	ncfg_buf_init(&message, 0);
	ok = (radios ? ncfg_wiphy_request(&message, family, 0, why, why_size)
	             : ncfg_wds_interfaces_request(&message, family, 0, why, why_size)) &&
	    observe_genl_ask(genl, &message, reply, why, why_size);
	ncfg_buf_free(&message);
	return ok;
}

/* A list of the two band words, for whichever of the two is set, replacing
 * what `list` held. 0 only for memory. */
static int bands(char ***list, size_t *list_count, int in_24, int in_5, int in_6)
{
	size_t count = (size_t)(in_24 != 0) + (size_t)(in_5 != 0) + (size_t)(in_6 != 0);
	size_t at;

	for (at = 0; at < *list_count; at++) {
		free((*list)[at]);
	}
	free(*list);
	*list = NULL;
	*list_count = 0;
	if (!count) {
		return 1;
	}
	*list = calloc(count, sizeof(**list));
	if (!*list) {
		return 0;
	}
	if (in_24) {
		(*list)[*list_count] = strdup("2.4");
		if (!(*list)[(*list_count)++]) {
			return 0;
		}
	}
	if (in_5) {
		(*list)[*list_count] = strdup("5");
		if (!(*list)[(*list_count)++]) {
			return 0;
		}
	}
	if (in_6) {
		(*list)[*list_count] = strdup("6");
		if (!(*list)[(*list_count)++]) {
			return 0;
		}
	}
	return 1;
}

/* The bands a radio can do 40 MHz in, and those it has 802.11ax in, as the
 * words a document spells them. 0 only for memory. */
static int forty(ncfg_observed_link_t *link, int in_24, int in_5)
{
	return bands(&link->forty_mhz, &link->forty_mhz_count, in_24, in_5, 0);
}

static int efficient(ncfg_observed_link_t *link, int in_24, int in_5, int in_6)
{
	return bands(&link->high_efficiency, &link->high_efficiency_count, in_24, in_5, in_6);
}

int ncfg_observe_high_throughput_from(const ncfg_observe_kernel_t *genl,
    ncfg_observed_t *observed, char *err, size_t err_size)
{
	ncfg_genl_family_t   family;
	ncfg_netlink_reply_t interfaces;
	ncfg_netlink_reply_t phys;
	char                 why[NCFG_ERROR_MAX];
	unsigned char        has_modes[WIPHY_MAX];
	unsigned char        access_point[WIPHY_MAX];
	unsigned char        has_ht[WIPHY_MAX];
	unsigned char        forty_24[WIPHY_MAX];
	unsigned char        forty_5[WIPHY_MAX];
	unsigned char        vht_5[WIPHY_MAX];
	unsigned char        vht160_5[WIPHY_MAX];
	unsigned char        he_24[WIPHY_MAX];
	unsigned char        he_5[WIPHY_MAX];
	unsigned char        he_6[WIPHY_MAX];
	unsigned char        he160_6[WIPHY_MAX];
	size_t               at;
	size_t               link;
	int                  radios = 0;

	if (!observed) {
		ncfg_error_set(err, err_size, "there is no observation to read 802.11n into");
		return 0;
	}
	for (link = 0; link < observed->link_count; link++) {
		observed->links[link].access_point.has = 0;
		observed->links[link].access_point.value = 0;
		observed->links[link].high_throughput.has = 0;
		observed->links[link].high_throughput.value = 0;
		observed->links[link].very_high_throughput = 0;
		observed->links[link].hundred_sixty_mhz = 0;
		observed->links[link].hundred_sixty_mhz_6 = 0;
		(void)forty(&observed->links[link], 0, 0);
		(void)efficient(&observed->links[link], 0, 0, 0);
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
	if (!dump(genl, &family, 1, &phys, why, sizeof(why))) {
		ncfg_genl_family_free(&family);
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "whether the radios have 802.11n could not be read: %s", why);
		return 1;
	}
	if (!dump(genl, &family, 0, &interfaces, why, sizeof(why))) {
		ncfg_netlink_reply_free(&phys);
		ncfg_genl_family_free(&family);
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "which radio each interface is on could not be read: %s", why);
		return 1;
	}
	ncfg_genl_family_free(&family);
	memset(has_modes, 0, sizeof(has_modes));
	memset(access_point, 0, sizeof(access_point));
	memset(has_ht, 0, sizeof(has_ht));
	memset(forty_24, 0, sizeof(forty_24));
	memset(forty_5, 0, sizeof(forty_5));
	memset(vht_5, 0, sizeof(vht_5));
	memset(vht160_5, 0, sizeof(vht160_5));
	memset(he_24, 0, sizeof(he_24));
	memset(he_5, 0, sizeof(he_5));
	memset(he_6, 0, sizeof(he_6));
	memset(he160_6, 0, sizeof(he160_6));
	for (at = 0; at < phys.count; at++) {
		ncfg_wiphy_t part;

		if (ncfg_wiphy_parse(phys.items[at].bytes, phys.items[at].length, &part, why,
		        sizeof(why)) && part.index < WIPHY_MAX) {
			has_modes[part.index] |= (unsigned char)part.has_modes;
			access_point[part.index] |= (unsigned char)part.access_point;
			has_ht[part.index] |= (unsigned char)part.high_throughput;
			forty_24[part.index] |= (unsigned char)part.forty_mhz_24;
			forty_5[part.index] |= (unsigned char)part.forty_mhz_5;
			vht_5[part.index] |= (unsigned char)part.vht_5;
			vht160_5[part.index] |= (unsigned char)part.vht160_5;
			he_24[part.index] |= (unsigned char)part.he_24;
			he_5[part.index] |= (unsigned char)part.he_5;
			he_6[part.index] |= (unsigned char)part.he_6;
			he160_6[part.index] |= (unsigned char)part.he160_6;
		}
	}
	/* Answered for every interface the kernel placed on a radio, yes or no;
	 * one it did not place stays unanswered. */
	for (at = 0; at < interfaces.count; at++) {
		ncfg_wds_interface_t radio;

		if (!ncfg_wds_interface_parse(interfaces.items[at].bytes,
		        interfaces.items[at].length, &radio, why, sizeof(why)) ||
		    !radio.has_wiphy || radio.wiphy >= WIPHY_MAX) {
			continue;
		}
		for (link = 0; link < observed->link_count; link++) {
			if (observed->links[link].name &&
			    strcmp(observed->links[link].name, radio.name) == 0 &&
			    !observed->links[link].high_throughput.has) {
				observed->links[link].access_point.has = has_modes[radio.wiphy];
				observed->links[link].access_point.value = access_point[radio.wiphy];
				observed->links[link].high_throughput.has = 1;
				observed->links[link].high_throughput.value = has_ht[radio.wiphy];
				observed->links[link].very_high_throughput = vht_5[radio.wiphy];
				observed->links[link].hundred_sixty_mhz = vht160_5[radio.wiphy];
				observed->links[link].hundred_sixty_mhz_6 = he160_6[radio.wiphy];
				if (!forty(&observed->links[link], forty_24[radio.wiphy],
				        forty_5[radio.wiphy]) ||
				    !efficient(&observed->links[link], he_24[radio.wiphy], he_5[radio.wiphy],
				        he_6[radio.wiphy])) {
					ncfg_netlink_reply_free(&interfaces);
					ncfg_netlink_reply_free(&phys);
					ncfg_error_set(err, err_size, "out of memory recording %s's widths",
					    radio.name);
					return 0;
				}
			}
		}
	}
	ncfg_netlink_reply_free(&interfaces);
	ncfg_netlink_reply_free(&phys);
	return 1;
}
