/*
 * ncfg_radio.c -- which radio of several a screen with room for one shows; see ncfg_radio.h.
 */
#include "ncfg_radio.h"

#include <string.h>

/*
 * Kind first, name second, and never name only: the kernel's word is a fact
 * where it exists, and the `wl` prefix is a convention that happens to hold on
 * every machine anybody has run this on -- the same reason `eth0` is not proof
 * of an ethernet.
 *
 * This said exactly that and then wrote an *or*, which reaches the name even
 * when the kernel has spoken. An empty kind is a real NIC, as the parser above
 * says; a non-empty one is the kernel naming a virtual device, so `bridge` or
 * `vlan` is an answer rather than a gap to fall through. A VLAN on a radio is
 * called `wlan0.10` and was reported wireless by the name alone.
 */
int ncfg_link_is_wireless(const char *kind, const char *name)
{
	if (kind && *kind) {
		return !strcmp(kind, "wlan");
	}
	return name && !strncmp(name, "wl", 2);
}

/* What counts for a radio, each outweighing all below it. */
#define WAY_OUT 8
#define JOINED 4
#define SWITCHED_ON 2
#define OFFERS_NOTHING 1

static int has_text(const ncfg_json_doc_t *doc, uint32_t object, const char *name)
{
	size_t      length = 0;
	const char *text = ncfg_json_string(doc, ncfg_json_member(doc, object, name), &length);

	return text && length > 0;
}

static int is_radio(const ncfg_json_doc_t *doc, uint32_t link)
{
	const uint32_t said = ncfg_json_member(doc, link, "wireless");
	char           kind[64];
	char           name[64];

	if (!has_text(doc, link, "name")) {
		return 0;
	}
	if (said != NCFG_JSON_NONE) {
		return ncfg_json_bool(doc, said, 0);
	}
	(void)ncfg_json_copy_member(doc, link, "kind", kind, sizeof(kind));
	(void)ncfg_json_copy_member(doc, link, "name", name, sizeof(name));
	return ncfg_link_is_wireless(kind, name);
}

/* Whether an entry of `list` about the link called `name` is what `wanted` asks. */
static int any_about(const ncfg_json_doc_t *doc, uint32_t list, const char *name,
    int (*wanted)(const ncfg_json_doc_t *doc, uint32_t entry))
{
	const uint32_t count = ncfg_json_count(doc, list);
	uint32_t       at;

	for (at = 0; at < count; at++) {
		const uint32_t entry = ncfg_json_at(doc, list, at);

		if (ncfg_json_string_equals(doc, ncfg_json_member(doc, entry, "interface"), name) &&
		    wanted(doc, entry)) {
			return 1;
		}
	}
	return 0;
}

/* Table 254 only: a default route in another is a policy's, not this machine's way out. */
static int leads_out(const ncfg_json_doc_t *doc, uint32_t route)
{
	return ncfg_json_string_equals(doc, ncfg_json_member(doc, route, "destination"), "default") &&
	    ncfg_json_int(doc, ncfg_json_member(doc, route, "table"), 0) == 254;
}

static int is_access_point(const ncfg_json_doc_t *doc, uint32_t backend)
{
	return ncfg_json_string_equals(doc, ncfg_json_member(doc, backend, "kind"), "access_point") &&
	    ncfg_json_bool(doc, ncfg_json_member(doc, backend, "running"), 0);
}

static int weight_of(const ncfg_json_doc_t *doc, uint32_t status, uint32_t link, int offering)
{
	const uint32_t off = ncfg_json_member(doc, link, "rfkill");
	char           name[64];
	int            offers;
	int            weight = 0;

	(void)ncfg_json_copy_member(doc, link, "name", name, sizeof(name));
	offers = any_about(doc, ncfg_json_member(doc, status, "backends"), name, is_access_point);
	if (offering) {
		return offers ? 1 : -1;
	}
	if (any_about(doc, ncfg_json_member(doc, status, "routes"), name, leads_out)) {
		weight += WAY_OUT;
	}
	if (has_text(doc, link, "network")) {
		weight += JOINED;
	}
	if (!ncfg_json_bool(doc, ncfg_json_member(doc, off, "soft"), 0) &&
	    !ncfg_json_bool(doc, ncfg_json_member(doc, off, "hard"), 0)) {
		weight += SWITCHED_ON;
	}
	return weight + (offers ? 0 : OFFERS_NOTHING);
}

static int32_t heaviest(const ncfg_json_doc_t *doc, uint32_t status, int offering)
{
	const uint32_t links = ncfg_json_member(doc, status, "links");
	const uint32_t count = ncfg_json_count(doc, links);
	int32_t        found = -1;
	int            best = -1;
	uint32_t       at;

	for (at = 0; at < count; at++) {
		const uint32_t link = ncfg_json_at(doc, links, at);
		const int      weight = is_radio(doc, link) ? weight_of(doc, status, link, offering) : -1;

		if (weight > best) {
			best = weight;
			found = (int32_t)at;
		}
	}
	return found;
}

int32_t ncfg_radio_main(const ncfg_json_doc_t *doc, uint32_t status)
{
	return heaviest(doc, status, 0);
}

int32_t ncfg_radio_offering(const ncfg_json_doc_t *doc, uint32_t status)
{
	return heaviest(doc, status, 1);
}
