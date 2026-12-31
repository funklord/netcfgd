/*
 * share.c -- "share the internet over wifi", written out.
 *
 * WHAT IT IS FOR
 *   0201: an access point is not a hotspot. A phone that joins one still needs
 *   an address, a resolver and a way out, which are five blocks in four files
 *   and as many dialogs, and a guest network two more. Every home wants the
 *   same ones, so they are composed here from what the machine already is: the
 *   access point, an address on a network nothing here uses, the DHCP server,
 *   forwarding and NAT to the link the machine itself goes out by, and for
 *   guests the zones and the firewall's rules. Ordinary blocks in the files the
 *   clients keep, so each can be edited by its own dialog afterwards.
 *
 * WHAT IT CHANGES THAT IS THERE ALREADY
 *   The uplink's own block gets the keys it lacks, put in after its opening
 *   brace with every other byte left alone, and so does the firewall where
 *   there is one. A block written by hand is not a client's to change (design
 *   9.4), and one that says the opposite -- `nat = false` -- is somebody's
 *   choice: both are refused, naming the lines to add.
 *
 * WHAT GUESTS ARE KEPT FROM
 *   Everything but the internet. A zone grants and does not withhold (10.927),
 *   and behind a home router the way to the internet *is* the way to the LAN:
 *   the uplink's own network is where the printer and the NAS are. So the
 *   rules refuse private addresses whatever link they are behind, any link but
 *   the uplink, anything beginning toward the guests, and on this machine
 *   itself all but its DHCP and DNS. `isolate_stations` is the half a firewall
 *   cannot do.
 *
 * WHERE IT REFUSES
 *   A radio that cannot run an access point, and the radio the machine itself
 *   goes out by: netcfgd runs one thing on a radio, and taking that one would
 *   leave nothing to share. A radio activated and not the way out is a laptop's
 *   on a cable, and is taken over where its file is still as netcfgd wrote it.
 */
#include "ncfg/daemon.h"

#include "ncfg/ast.h"
#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/document.h"
#include "ncfg/linkset.h"
#include "ncfg/log.h"
#include "ncfg/observed.h"
#include "ncfg/parse.h"
#include "ncfg/secrets.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The links a machine can go out by at once that this looks after. */
#define UPLINKS_MAX 8u

/* What the guests are kept from by address: every private and link-local range
 * of both families, which is where a LAN is whichever link leads to it. */
static const char private_ranges[] = "[\"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\", "
    "\"169.254.0.0/16\", \"100.64.0.0/10\", \"fc00::/7\", \"fe80::/10\"]";

typedef struct {
	const char             *config_dir;
	const ncfg_document_t  *document;
	const ncfg_observed_t  *observed;
	const ncfg_interface_t *uplinks[UPLINKS_MAX];
	size_t                  uplink_count;
	char                    id[NCFG_SHARE_ID_MAX];
	int                     guests;
} share_t;

void ncfg_share_free(ncfg_share_t *share)
{
	size_t at;

	if (!share) {
		return;
	}
	for (at = 0; at < share->count; at++) {
		free(share->changes[at].text);
	}
	memset(share, 0, sizeof(*share));
}

/* One file of the change, its text the change's to free; NULL takes it away. */
static int put(ncfg_share_t *out, const char *prefix, const char *name, char *text, int gone,
    char *err, size_t err_size)
{
	ncfg_share_change_t *change = &out->changes[out->count];
	int                  length;

	if (out->count >= NCFG_SHARE_CHANGES_MAX || (!text && !gone)) {
		free(text);
		ncfg_error_set(err, err_size, gone || text ? "this change is of more files than one can be"
		    : "out of memory writing the shared wifi");
		return 0;
	}
	change->text = text;
	out->count++;
	length = snprintf(change->name, sizeof(change->name), "%s%s", prefix, name);
	if (length < 0 || (size_t)length >= sizeof(change->name)) {
		ncfg_error_set(err, err_size, "`%s` is too long a name for a file of its own", name);
		return 0;
	}
	return 1;
}

static int put_buffer(ncfg_share_t *out, const char *prefix, const char *name, ncfg_buf_t *text,
    char *err, size_t err_size)
{
	char *taken = ncfg_buf_failed(text) ? NULL : ncfg_buf_take(text, NULL);

	ncfg_buf_free(text);
	return put(out, prefix, name, taken, 0, err, err_size);
}

/* The drop-in's text, the caller's; NULL where there is none. */
static char *drop_in_text(const share_t *share, const char *prefix, const char *name)
{
	char  file[NCFG_SHARE_NAME_MAX];
	char  ignored[NCFG_ERROR_MAX];
	char *path;
	char *text = NULL;
	FILE *from;

	(void)snprintf(file, sizeof(file), "%s%s", prefix, name);
	path = ncfg_config_drop_in_path(share->config_dir, file, ignored, sizeof(ignored));
	from = path ? fopen(path, "re") : NULL;
	if (from) {
		size_t got;

		text = malloc((size_t)NCFG_CONFIG_FILE_MAX + 1u);
		got = text ? fread(text, 1, (size_t)NCFG_CONFIG_FILE_MAX, from) : 0;
		if (text) {
			text[got] = '\0';
		}
		(void)fclose(from);
	}
	free(path);
	return text;
}

static const ncfg_interface_t *interface_named(const ncfg_document_t *document, const char *name)
{
	size_t at;

	for (at = 0; at < document->interface_count; at++) {
		if (strcmp(document->interfaces[at].name, name) == 0) {
			return &document->interfaces[at];
		}
	}
	return NULL;
}

/* ------------------------------------------------------------- editing a block */

static const ncfg_ast_block_t *block_of(const ncfg_ast_items_t *items, const char *head,
    const char *label)
{
	size_t at;

	for (at = 0; at < items->count; at++) {
		const ncfg_ast_block_t *block = &items->at[at]->as.block;

		if (items->at[at]->kind == NCFG_AST_ITEM_BLOCK && strcmp(block->head, head) == 0 &&
		    (!label || (block->label && strcmp(block->label, label) == 0))) {
			return block;
		}
	}
	return NULL;
}

/* Just past the brace a block opens with, comments and quotes stepped over. */
static size_t past_brace(const char *text, size_t at)
{
	for (; text[at]; at++) {
		if (text[at] == '#') {
			while (text[at] && text[at] != '\n') {
				at++;
			}
			if (!text[at]) {
				break;
			}
		} else if (text[at] == '"') {
			for (at++; text[at] && text[at] != '"'; at++) {
				if (text[at] == '\\' && text[at + 1u]) {
					at++;
				}
			}
			if (!text[at]) {
				break;
			}
		} else if (text[at] == '{') {
			return at + 1u;
		}
	}
	return 0;
}

/*
 * TEXT with LINES put first in the block HEAD LABEL, or in its block INNER; the
 * rest byte for byte as it was. NULL where there is no such block or no memory.
 */
static char *with_lines(const char *text, const char *head, const char *label, const char *inner,
    const char *lines)
{
	ncfg_ast_file_t        *file = NULL;
	const ncfg_ast_block_t *block;
	char                    ignored[NCFG_ERROR_MAX];
	size_t                  at = 0;
	ncfg_buf_t              out;
	char                   *made = NULL;

	if (!ncfg_parse(text, strlen(text), &file, NULL, ignored, sizeof(ignored))) {
		return NULL;
	}
	block = block_of(&file->items, head, label);
	if (block && inner) {
		block = block_of(&block->items, inner, NULL);
	}
	if (block) {
		at = past_brace(text, block->span.offset);
	}
	ncfg_ast_file_free(file);
	if (!at) {
		return NULL;
	}
	ncfg_buf_init(&out, 0);
	ncfg_buf_add(&out, text, at);
	ncfg_buf_addf(&out, "\n%.*s", (int)(strlen(lines) - 1u), lines);
	if (text[at] != '\n') {
		ncfg_buf_add_char(&out, '\n');
	}
	ncfg_buf_add_text(&out, text + at);
	if (!ncfg_buf_failed(&out)) {
		made = ncfg_buf_take(&out, NULL);
	}
	ncfg_buf_free(&out);
	return made;
}

/* -------------------------------------------------------------- the machine */

/* The interface the default route of least metric is on. */
static const char *way_out(const ncfg_observed_t *observed)
{
	const char *found = NULL;
	int64_t     best = 0;
	size_t      at;

	for (at = 0; observed && at < observed->route_count; at++) {
		const ncfg_observed_route_t *route = &observed->routes[at];
		const int64_t                metric = route->metric.has ? route->metric.value : 0;

		/* IPv4's: it is what the shared network is given and translated. */
		if (!route->interface || strcmp(route->destination, "default") != 0 ||
		    (route->via && strchr(route->via, ':')) ||
		    (route->family.has && route->family.value != NCFG_RULE_FAMILY_INET) ||
		    (route->table.has && route->table.value != NCFG_ROUTE_MAIN_TABLE)) {
			continue;
		}
		if (!found || metric < best) {
			found = route->interface;
			best = metric;
		}
	}
	return found;
}

static int is_uplink(const share_t *share, const char *interface)
{
	size_t at;

	for (at = 0; at < share->uplink_count; at++) {
		if (strcmp(share->uplinks[at]->name, interface) == 0) {
			return 1;
		}
	}
	return 0;
}

/* Why this radio cannot carry the shared network, or 1. */
static int radio_is_free(const share_t *share, const char *out_by, const char *radio, char *err,
    size_t err_size)
{
	const ncfg_observed_link_t *link = ncfg_observed_link(share->observed, radio);
	size_t                      at;

	if (!link || !link->wireless) {
		ncfg_error_set(err, err_size, "`%s` is not a radio on this machine. `ncfg wifi radios` "
		    "lists the ones there are", radio);
		return 0;
	}
	if (link->access_point.has && !link->access_point.value) {
		ncfg_error_set(err, err_size, "the radio `%s` can join a wifi network and cannot run one: its "
		    "driver offers no access point. Another radio, a USB one say, may", radio);
		return 0;
	}
	if (strcmp(radio, out_by) == 0) {
		ncfg_error_set(err, err_size, "`%s` is how this machine itself reaches the internet, and "
		    "netcfgd runs one thing on a radio: running a network on it would end the "
		    "connection there is to share. Connect this machine by a cable or a phone, or "
		    "plug in a second radio", radio);
		return 0;
	}
	for (at = 0; at < share->document->access_point_count; at++) {
		if (strcmp(share->document->access_points[at].device, radio) == 0) {
			ncfg_error_set(err, err_size, "`%s` runs the access point \"%s\" already, and a radio runs "
			    "one: change that one, or take it away first", radio,
			    share->document->access_points[at].id);
			return 0;
		}
	}
	if (ncfg_document_mesh(share->document, radio) || link->master) {
		ncfg_error_set(err, err_size, "`%s` is %s, so it cannot run a network of its own", radio,
		    link->master ? "part of a bridge or a bond" : "a node of a mesh");
		return 0;
	}
	return 1;
}

/* An IPv4 network as written, `ADDRESS/PREFIX` or an address alone. */
static int network4(const char *text, uint32_t *address, uint32_t *mask)
{
	char           host[INET_ADDRSTRLEN];
	const char    *slash = text ? strchr(text, '/') : NULL;
	const size_t   length = slash ? (size_t)(slash - text) : text ? strlen(text) : 0;
	const long     prefix = slash ? strtol(slash + 1, NULL, 10) : 32;
	struct in_addr parsed;

	if (!length || length >= sizeof(host) || prefix < 0 || prefix > 32) {
		return 0;
	}
	memcpy(host, text, length);
	host[length] = '\0';
	if (inet_pton(AF_INET, host, &parsed) != 1) {
		return 0;
	}
	*mask = prefix ? 0xffffffffu << (32 - prefix) : 0;
	*address = ntohl(parsed.s_addr) & *mask;
	return 1;
}

/* Whether the /24 at NET overlaps this one; a default route is no network. */
static int meets(uint32_t net, const char *written)
{
	uint32_t address, mask;

	if (!network4(written, &address, &mask) || !mask) {
		return 0;
	}
	mask &= 0xffffff00u;
	return (net & mask) == (address & mask);
}

static int is_taken(const share_t *share, uint32_t net)
{
	const ncfg_observed_t *seen = share->observed;
	const ncfg_document_t *document = share->document;
	size_t                 at, each;

	for (at = 0; at < seen->address_count; at++) {
		if (meets(net, seen->addresses[at].address)) {
			return 1;
		}
	}
	for (at = 0; at < seen->route_count; at++) {
		if (meets(net, seen->routes[at].destination)) {
			return 1;
		}
	}
	/* And what is configured and not up now: a VPN, a port with no cable. */
	for (at = 0; at < document->interface_count; at++) {
		const ncfg_interface_t *interface = &document->interfaces[at];

		for (each = 0; each < interface->addressing_count; each++) {
			if (interface->addressing[each].kind == NCFG_ADDRESS_SOURCE_STATIC &&
			    meets(net, interface->addressing[each].static_address.address)) {
				return 1;
			}
		}
		for (each = 0; each < interface->route_count; each++) {
			if (meets(net, interface->routes[each].destination)) {
				return 1;
			}
		}
	}
	return 0;
}

/* A /24 nothing here uses, as "A.B.C". Not the networks home routers come with,
 * which this machine may be carried to: .0, .1, .2, .8 and so on. */
static int free_network(const share_t *share, char *out, size_t out_size)
{
	uint32_t third;

	for (third = 60; third < 250u * 2u; third++) {
		const uint32_t net = third < 250u ? 0xc0a80000u | third << 8 : 0x0a3c0000u | (third - 250u) << 8;

		if (!is_taken(share, net)) {
			(void)snprintf(out, out_size, "%u.%u.%u", net >> 24, net >> 16 & 0xffu, net >> 8 & 0xffu);
			return 1;
		}
	}
	return 0;
}

/* ---------------------------------------------------------------- the blocks */

/* The keys the uplink's block lacks, put into the file that has it. */
static int open_uplink(const share_t *share, const ncfg_interface_t *uplink, ncfg_share_t *out,
    char *err, size_t err_size)
{
	static const char *const prefixes[] = { "interface-", "radio-" };
	char                     lines[160] = "";
	char                     said[160];
	size_t                   length = 0;
	size_t                   at;

	if ((uplink->forwarding.has && !uplink->forwarding.value) ||
	    (uplink->nat.has && !uplink->nat.value)) {
		ncfg_error_set(err, err_size, "`interface %s` says `%s = false`, and sharing the internet "
		    "needs it: take that line out first", uplink->name,
		    uplink->nat.has && !uplink->nat.value ? "nat" : "forwarding");
		return 0;
	}
	if (!uplink->forwarding.has) {
		length += (size_t)snprintf(lines + length, sizeof(lines) - length, "\tforwarding = true\n");
	}
	if (!uplink->nat.has && !uplink->nat_address) {
		length += (size_t)snprintf(lines + length, sizeof(lines) - length, "\tnat = \"ipv4\"\n");
	}
	if (share->guests && !uplink->zone) {
		length += (size_t)snprintf(lines + length, sizeof(lines) - length, "\tzone = \"internet\"\n");
	}
	if (!length) {
		return 1;
	}
	for (at = 0; at < sizeof(prefixes) / sizeof(prefixes[0]); at++) {
		char *text = drop_in_text(share, prefixes[at], uplink->name);
		char *made = text ? with_lines(text, "interface", uplink->name, NULL, lines) : NULL;

		free(text);
		if (made) {
			return put(out, prefixes[at], uplink->name, made, 0, err, err_size);
		}
	}
	/* On one line, since the sentence is one. */
	(void)snprintf(said, sizeof(said), "%s", lines + 1);
	for (at = 0; said[at]; at++) {
		if (said[at] == '\n' || said[at] == '\t') {
			said[at] = said[at] == '\n' && said[at + 1u] ? ';' : ' ';
		}
	}
	ncfg_error_set(err, err_size, "`interface %s`, this machine's way to the internet, is written by "
	    "hand, and netcfgd does not change such a block. Add to it: %s-- then ask again",
	    uplink->name, said);
	return 0;
}

/* The zones, where they are not there: `guest` reaches the uplink's. */
static int write_zones(const share_t *share, ncfg_share_t *out, char *err, size_t err_size)
{
	const char *zones[UPLINKS_MAX];
	size_t      zone_count = 0;
	const ncfg_zone_t *guest = NULL;
	int         has_internet = 0;
	int         wants_internet = 0;
	ncfg_buf_t  text;
	size_t      at, each;

	for (at = 0; at < share->uplink_count; at++) {
		const char *zone = share->uplinks[at]->zone ? share->uplinks[at]->zone : "internet";
		int         there = 0;

		wants_internet |= strcmp(zone, "internet") == 0;
		for (each = 0; each < zone_count; each++) {
			there |= strcmp(zones[each], zone) == 0;
		}
		if (!there) {
			zones[zone_count++] = zone;
		}
	}
	for (at = 0; at < share->document->zone_count; at++) {
		const ncfg_zone_t *zone = &share->document->zones[at];

		guest = strcmp(zone->name, "guest") == 0 ? zone : guest;
		has_internet |= strcmp(zone->name, "internet") == 0;
	}
	if (wants_internet && !has_internet) {
		ncfg_buf_init(&text, 0);
		ncfg_buf_add_text(&text, "# Written by netcfgd: the links that lead to the internet.\n\n"
		    "zone \"internet\" { }\n");
		if (!put_buffer(out, "zone-", "internet", &text, err, err_size)) {
			return 0;
		}
	}
	for (each = 0; guest && each < zone_count; each++) {
		int reached = 0;

		for (at = 0; at < guest->reach_count; at++) {
			reached |= strcmp(guest->reach[at], zones[each]) == 0;
		}
		if (!reached) {
			ncfg_error_set(err, err_size, "there is a zone \"guest\" already, and it does not reach "
			    "\"%s\", where the internet is: add that to its `reach`, then ask again",
			    zones[each]);
			return 0;
		}
	}
	if (guest) {
		return 1;
	}
	ncfg_buf_init(&text, 0);
	ncfg_buf_add_text(&text, "# Written by netcfgd: guests, who are let out to the internet. What they\n"
	    "# are kept from is in the firewall.\n\nzone \"guest\" {\n\treach = [");
	for (each = 0; each < zone_count; each++) {
		ncfg_buf_addf(&text, "%s\"%s\"", each ? ", " : "", zones[each]);
	}
	ncfg_buf_add_text(&text, "]\n}\n");
	return put_buffer(out, "zone-", "guest", &text, err, err_size);
}

/* The rules the shared network needs first in each chain. */
static void rules(const share_t *share, const char *radio, ncfg_buf_t *input, ncfg_buf_t *forward)
{
	size_t at;

	ncfg_buf_addf(input, "\t\taccept \"%s-asks\" {\n\t\t\tinterface = \"%s\"\n\t\t\tprotocol = \"udp\"\n"
	    "\t\t\tport = [53, 67]\n\t\t}\n\t\taccept \"%s-asks-tcp\" {\n\t\t\tinterface = \"%s\"\n"
	    "\t\t\tprotocol = \"tcp\"\n\t\t\tport = 53\n\t\t}\n", share->id, radio, share->id, radio);
	if (!share->guests) {
		for (at = 0; at < share->uplink_count; at++) {
			const char *name = share->uplinks[at]->name;

			ncfg_buf_addf(forward, "\t\taccept \"%s-out-%s\" {\n\t\t\tinterface = \"%s\"\n"
			    "\t\t\tout_interface = \"%s\"\n\t\t}\n\t\taccept \"%s-back-%s\" {\n"
			    "\t\t\tinterface = \"%s\"\n\t\t\tout_interface = \"%s\"\n"
			    "\t\t\tstate = [\"established\", \"related\"]\n\t\t}\n", share->id, name, radio, name,
			    share->id, name, name, radio);
		}
		return;
	}
	ncfg_buf_addf(input, "\t\t# Guests ask this machine for an address and a name, and nothing else.\n"
	    "\t\tdrop \"%s-no-more\" {\n\t\t\tinterface = \"%s\"\n\t\t\tstate = [\"new\", \"invalid\"]\n\t\t}\n",
	    share->id, radio);
	ncfg_buf_addf(forward, "\t\t# Guests reach the internet: no private address whatever link it is\n"
	    "\t\t# behind, no other link, and nobody begins toward them. The zones accept.\n"
	    "\t\tdrop \"%s-private\" {\n\t\t\tinterface = \"%s\"\n\t\t\tto = %s\n\t\t}\n"
	    "\t\tdrop \"%s-elsewhere\" {\n\t\t\tinterface = \"%s\"\n\t\t\tnot_out_interface = [", share->id,
	    radio, private_ranges, share->id, radio);
	for (at = 0; at < share->uplink_count; at++) {
		ncfg_buf_addf(forward, "%s\"%s\"", at ? ", " : "", share->uplinks[at]->name);
	}
	ncfg_buf_addf(forward, "]\n\t\t}\n\t\tdrop \"%s-toward\" {\n\t\t\tout_interface = \"%s\"\n"
	    "\t\t\tstate = [\"new\", \"invalid\"]\n\t\t}\n", share->id, radio);
}

/*
 * The firewall: the rules put before what is there; where there is none, one for
 * guests alone that accepts everything else, as the machine did without it.
 */
static int write_firewall(const share_t *share, const char *radio, ncfg_share_t *out, char *err,
    size_t err_size)
{
	const ncfg_firewall_t *there = share->document->firewall;
	ncfg_buf_t             input, forward, whole;
	char                  *text = NULL;
	char                  *half = NULL;
	char                  *made = NULL;
	int                    ok = 0;

	if (!there && !share->guests) {
		return 1;
	}
	ncfg_buf_init(&input, 0);
	ncfg_buf_init(&forward, 0);
	rules(share, radio, &input, &forward);
	if (ncfg_buf_failed(&input) || ncfg_buf_failed(&forward)) {
		ncfg_error_set(err, err_size, "out of memory writing the firewall's rules");
	} else if (!there) {
		ncfg_buf_init(&whole, 0);
		ncfg_buf_addf(&whole, "# Written by netcfgd for the guest wifi \"%s\". Everything not named here is\n"
		    "# accepted, as it was with no firewall.\n\nfirewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
		    "%s\t}\n\tforward {\n\t\tpolicy = \"accept\"\n%s\t}\n\toutput {\n\t\tpolicy = \"accept\"\n"
		    "\t}\n}\n", share->id, ncfg_buf_text(&input), ncfg_buf_text(&forward));
		ok = put_buffer(out, "", "firewall", &whole, err, err_size);
	} else {
		text = drop_in_text(share, "", "firewall");
		half = text ? with_lines(text, "firewall", NULL, "input", ncfg_buf_text(&input)) : NULL;
		made = half ? with_lines(half, "firewall", NULL, "forward", ncfg_buf_text(&forward)) : NULL;
		if (made) {
			ok = put(out, "", "firewall", made, 0, err, err_size);
		} else {
			ncfg_error_set(err, err_size, "the firewall is written by hand, and netcfgd does not change "
			    "such a block. %s", share->guests
			        ? "Keeping guests to the internet needs rules in its `input` and `forward`"
			        : "Sharing needs it to accept DHCP and DNS from the radio, and to forward "
			          "between the radio and the way out");
		}
	}
	free(text);
	free(half);
	ncfg_buf_free(&input);
	ncfg_buf_free(&forward);
	return ok;
}

/* A radio that was activated and is not the way out: the client's file goes, and
 * the radio leaves the `uplink` group, whose strongest it would now be, an
 * address of its own having no preference (0248). */
static int take_over(const share_t *share, const char *radio, ncfg_share_t *out, char *err,
    size_t err_size)
{
	const ncfg_linkset_t *uplink = ncfg_linkset_find(share->document, NCFG_LINKSET_UPLINK);
	const char           *members[UPLINKS_MAX * 2u];
	size_t                member_count = 0;
	size_t                at, each;
	int                   ours = 0;

	if (interface_named(share->document, radio) &&
	    !ncfg_uplink_radio_is_as_written(share->config_dir, radio)) {
		ncfg_error_set(err, err_size, "`%s` has an `interface` block that somebody wrote or changed, "
		    "and this would replace it: take that block away first, or give another radio", radio);
		return 0;
	}
	for (at = 0; at < share->document->linkset_count; at++) {
		const ncfg_linkset_t *set = &share->document->linksets[at];
		int                   in = 0;

		for (each = 0; each < set->member_count; each++) {
			in |= strcmp(set->members[each], radio) == 0;
		}
		if (in && set != uplink) {
			ncfg_error_set(err, err_size, "`%s` is in the group of links \"%s\": take it out of that "
			    "first", radio, set->name);
			return 0;
		}
		ours |= in;
	}
	if (ours) {
		ncfg_buf_t was, now;
		char      *text = drop_in_text(share, "", NCFG_UPLINK_DROP_IN);
		int        same;

		ncfg_buf_init(&was, 0);
		ncfg_uplink_block((const char *const *)uplink->members, uplink->member_count, &was);
		same = text && !ncfg_buf_failed(&was) && strcmp(text, ncfg_buf_text(&was)) == 0 &&
		    uplink->member_count <= sizeof(members) / sizeof(members[0]);
		ncfg_buf_free(&was);
		free(text);
		if (!same) {
			ncfg_error_set(err, err_size, "`%s` is in the `uplink` group, which somebody wrote or "
			    "changed: take it out of that first", radio);
			return 0;
		}
		for (each = 0; each < uplink->member_count; each++) {
			if (strcmp(uplink->members[each], radio) != 0) {
				members[member_count++] = uplink->members[each];
			}
		}
		/* A group of one says nothing the link itself does not. */
		if (member_count < 2u) {
			if (!put(out, "", NCFG_UPLINK_DROP_IN, NULL, 1, err, err_size)) {
				return 0;
			}
		} else {
			ncfg_buf_init(&now, 0);
			ncfg_uplink_block(members, member_count, &now);
			if (!put_buffer(out, "", NCFG_UPLINK_DROP_IN, &now, err, err_size)) {
				return 0;
			}
		}
	}
	return !interface_named(share->document, radio) ||
	    put(out, "radio-", radio, NULL, 1, err, err_size);
}

/* ---------------------------------------------------------------- composing */

/* A file's name out of the network's. */
static void id_of(const char *ssid, char *out, size_t out_size)
{
	size_t length = 0;

	for (; *ssid && length + 1u < out_size; ssid++) {
		const int plain = (*ssid >= 'a' && *ssid <= 'z') || (*ssid >= 'A' && *ssid <= 'Z') ||
		    (*ssid >= '0' && *ssid <= '9');

		if (plain) {
			out[length++] = *ssid;
		} else if (length && out[length - 1u] != '-') {
			out[length++] = '-';
		}
	}
	while (length && out[length - 1u] == '-') {
		length--;
	}
	out[length] = '\0';
	if (!length) {
		(void)snprintf(out, out_size, "wifi");
	}
}

/* The links to go out by: the one in use, and with it the `uplink` group's
 * others, so that sharing goes on when the group changes to one of them. */
static int find_uplinks(share_t *share, const char *out_by, const char *radio, char *err,
    size_t err_size)
{
	const ncfg_linkset_t   *set = ncfg_linkset_find(share->document, NCFG_LINKSET_UPLINK);
	const ncfg_interface_t *first = interface_named(share->document, out_by);
	int                     in = 0;
	size_t                  at;

	if (!first) {
		ncfg_error_set(err, err_size, "this machine reaches the internet by `%s`, which netcfgd has no "
		    "`interface` block for, so it cannot be told to share it: `ncfg draft write` writes "
		    "one", out_by);
		return 0;
	}
	share->uplinks[share->uplink_count++] = first;
	for (at = 0; set && at < set->member_count; at++) {
		in |= strcmp(set->members[at], out_by) == 0;
	}
	for (at = 0; in && at < set->member_count && share->uplink_count < UPLINKS_MAX; at++) {
		const ncfg_interface_t *other = interface_named(share->document, set->members[at]);

		if (other && strcmp(other->name, radio) != 0 && !is_uplink(share, other->name)) {
			share->uplinks[share->uplink_count++] = other;
		}
	}
	return 1;
}

int ncfg_share_compose(const char *config_dir, const ncfg_document_t *document,
    const ncfg_observed_t *observed, const ncfg_share_ask_t *ask, ncfg_share_t *out, char *err,
    size_t err_size)
{
	share_t     share;
	const char *out_by;
	const char *radio = ask->interface;
	const size_t ssid_length = strlen(ask->ssid);
	const size_t passphrase_length = strlen(ask->passphrase);
	char        network[16];
	ncfg_buf_t  text;
	size_t      at;

	memset(out, 0, sizeof(*out));
	if (!document || !observed) {
		ncfg_error_set(err, err_size, "the configuration does not compile or the machine has not been "
		    "looked at, so there is nothing to share from");
		return 0;
	}
	if (ssid_length == 0u || ssid_length > NCFG_SSID_MAX_LEN) {
		ncfg_error_set(err, err_size, "a wifi network's name is 1 to 32 bytes");
		return 0;
	}
	for (at = 0; at < passphrase_length; at++) {
		if (ask->passphrase[at] < 0x20 || ask->passphrase[at] > 0x7e) {
			break;
		}
	}
	if (passphrase_length < 8u || passphrase_length > 63u || at < passphrase_length) {
		ncfg_error_set(err, err_size, "a wifi password is 8 to 63 letters, digits and signs of ASCII");
		return 0;
	}
	memset(&share, 0, sizeof(share));
	share.config_dir = config_dir;
	share.document = document;
	share.observed = observed;
	share.guests = ask->guests;
	id_of(ask->ssid, share.id, sizeof(share.id));
	for (at = 0; at < document->access_point_count; at++) {
		if (strcmp(document->access_points[at].id, share.id) == 0) {
			ncfg_error_set(err, err_size, "there is an access point \"%s\" already", share.id);
			return 0;
		}
	}
	out_by = way_out(observed);
	if (!out_by) {
		ncfg_error_set(err, err_size, "this machine has no way to the internet to share: there is no "
		    "IPv4 default route. Connect it first");
		return 0;
	}
	if (radio) {
		if (!radio_is_free(&share, out_by, radio, err, err_size)) {
			return 0;
		}
	} else {
		char first[NCFG_ERROR_MAX] = "";

		for (at = 0; !radio && at < observed->link_count; at++) {
			if (!observed->links[at].wireless) {
				continue;
			}
			if (radio_is_free(&share, out_by, observed->links[at].name, err, err_size)) {
				radio = observed->links[at].name;
			} else if (!first[0]) {
				(void)snprintf(first, sizeof(first), "%s", err);
			}
		}
		if (!radio) {
			ncfg_error_set(err, err_size, "%s", first[0] ? first : "this machine has no radio to share "
			    "the internet with");
			return 0;
		}
	}
	(void)snprintf(out->interface, sizeof(out->interface), "%s", radio);
	(void)snprintf(out->id, sizeof(out->id), "%s", share.id);
	if (!find_uplinks(&share, out_by, radio, err, err_size)) {
		return 0;
	}
	if (!free_network(&share, network, sizeof(network))) {
		ncfg_error_set(err, err_size, "every network this would choose from is in use here");
		return 0;
	}
	/* In an order each file of which compiles on the ones before it. */
	if (!take_over(&share, radio, out, err, err_size) ||
	    (share.guests && !write_zones(&share, out, err, err_size)) ||
	    !write_firewall(&share, radio, out, err, err_size)) {
		ncfg_share_free(out);
		return 0;
	}
	for (at = 0; at < share.uplink_count; at++) {
		if (!open_uplink(&share, share.uplinks[at], out, err, err_size)) {
			ncfg_share_free(out);
			return 0;
		}
	}
	ncfg_buf_init(&text, 0);
	ncfg_buf_addf(&text, "# Written by netcfgd: the network of the wifi \"%s\", which shares this machine's\n"
	    "# internet. Ordinary configuration: edit it, or take the wifi away with it.\n\n"
	    "interface %s {\n\tconfig = \"%s.1/24\"\n\tforwarding = true\n%s\tdhcp_server {\n"
	    "\t\tdns_forward = true\n\t}\n}\n", share.id, radio, network,
	    share.guests ? "\tzone = \"guest\"\n" : "");
	if (!put_buffer(out, "interface-", radio, &text, err, err_size)) {
		ncfg_share_free(out);
		return 0;
	}
	ncfg_buf_init(&text, 0);
	ncfg_buf_addf(&text, "# Written by netcfgd: a wifi network that shares this machine's internet%s.\n"
	    "# Ordinary configuration: edit it, or delete it to end it.\n\naccess_point \"%s\" {\n"
	    "\tdevice = \"%s\"\n\tssid = \"", share.guests ? " with\n# guests" : "", share.id, radio);
	for (at = 0; at < ssid_length; at++) {
		ncfg_buf_addf(&text, "%02x", (unsigned)(unsigned char)ask->ssid[at]);
	}
	ncfg_buf_addf(&text, "\"\n%s\twifi {\n\t\tpsk = \"@secret:ap-%s\"\n\t}\n}\n",
	    share.guests ? "\tisolate_stations = true\n" : "", share.id);
	if (!put_buffer(out, "access-point-", share.id, &text, err, err_size)) {
		ncfg_share_free(out);
		return 0;
	}
	return 1;
}

int ncfg_share_make(ncfg_daemon_state_t *state, const ncfg_share_ask_t *ask, char *err,
    size_t err_size)
{
	ncfg_share_t      share;
	ncfg_guard_look_t before;
	char              secret[NCFG_SHARE_NAME_MAX];
	char             *folded = NULL;
	size_t            at;
	int               ok;

	if (!ncfg_share_compose(state->paths.config, state->desired, state->observed, ask, &share, err,
	        err_size)) {
		ncfg_log_emitf("config", NCFG_LOG_INFO, "asked to share the internet over wifi%s, and wrote "
		    "nothing: %s", ask->guests ? " with guests" : "", err);
		return 0;
	}
	/* Once for them all: a fold leaves no profile chosen for the rest. */
	if (!ncfg_profile_fold_for_write(state->paths.config, state->paths.factory,
	        share.changes[0].name, &folded, err, err_size)) {
		ncfg_share_free(&share);
		return 0;
	}
	(void)snprintf(secret, sizeof(secret), "ap-%s", share.id);
	ncfg_guard_look(state, &before);
	for (at = 0, ok = 1; ok && at < share.count; at++) {
		const ncfg_share_change_t *change = &share.changes[at];

		ok = change->text
		    ? ncfg_config_install_drop_in(state->paths.config, state->paths.factory, change->name,
		          change->text, 1, NULL, NULL, err, err_size)
		    : ncfg_config_remove_drop_in(state->paths.config, state->paths.factory, change->name,
		          NULL, NULL, err, err_size);
		if (!ok) {
			ncfg_log_emitf("config", NCFG_LOG_WARNING, "sharing the internet over wifi stopped at "
			    "`%s`, and what was written before it is put back: %s", change->name, err);
		}
	}
	/* Last, so that a change refused leaves the store as it was. */
	ok = ok && ncfg_secret_store_put(state->paths.config, secret, ask->passphrase, 1, NULL, err,
	    err_size);
	if (ok) {
		ncfg_log_emitf("config", NCFG_LOG_INFO, "wrote the wifi \"%s\" on %s, which shares the "
		    "internet%s, as %zu file(s)", share.id, share.interface,
		    ask->guests ? " with guests" : "", share.count);
		ncfg_guard_look_free(&before);
	} else {
		char ignored[NCFG_ERROR_MAX];

		ncfg_guard_take_back(state, &before);
		ncfg_profile_put_back(state->paths.config, folded, ignored, sizeof(ignored));
	}
	free(folded);
	ncfg_share_free(&share);
	return ok;
}
