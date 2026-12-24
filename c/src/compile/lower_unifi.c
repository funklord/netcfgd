/*
 * lower_unifi.c -- a `unifi` block: a UniFi Network controller this host
 * configures, and the VLANs and WiFi networks it is to carry (project.md
 * 10.1114).
 *
 *     unifi "office" {
 *         url         = "https://192.168.1.1"
 *         api_key     = "@secret:unifi-office"
 *         certificate = "sha256:3b1f...c0"
 *         site        = "default"
 *         vlan "staff" { id = 10 }
 *         access_point "Office" {
 *             vlan         = "staff"
 *             bands        = ["2.4", "5"]
 *             fast_roaming = true
 *             wifi { psk = "@secret:office" }
 *         }
 *     }
 *
 * THE WORDS ARE NETCFGD'S, NOT THE CONTROLLER'S
 *   A UniFi "network" is a VLAN, and `network` is already this language's
 *   word for a WiFi network a station joins -- so the block is `vlan`, as a
 *   VLAN device is. A UniFi "WiFi broadcast" is what an access point offers,
 *   so it is `access_point`, with an access point's keys where the concept
 *   is one: the label is the SSID, which is also the controller's name for
 *   it, and `hidden`, `fast_roaming`, `isolate_stations` and `wifi {}` mean
 *   what they mean on an `access_point` block of this host's own.
 *
 * NOTHING IS SENT TO A CONTROLLER THAT HAS NOT BEEN RECOGNISED
 *   A controller presents a certificate it signed itself, so `certificate`,
 *   the SHA-256 of that certificate, is required: there is no "trust it the
 *   first time" and no unverified fallback, because the API key is in the
 *   first request. `ncfg unifi fingerprint URL` prints the value to paste.
 */
#include "lower_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* The VLANs the controller gives a network of its own: 1 is its default. */
#define VLAN_LOW  2
#define VLAN_HIGH 4009

/* "sha256:" and 64 hex digits. */
#define PIN_PREFIX "sha256:"
#define PIN_HEX    64u

/*
 * `https://HOST` or `https://HOST:PORT`, HOST a name or an address, an IPv6
 * one in brackets. No path, no user and no query: the API's paths are this
 * program's, and a `user@` in the URL would be a second place a credential
 * could be written down.
 */
int ncfg_unifi_url_valid(const char *url, const char **why)
{
	const char *host;
	const char *end;
	const char *at;

	if (strncmp(url, "https://", 8) != 0) {
		*why = "it is not https://, and the API key is in every request";
		return 0;
	}
	host = url + 8;
	if (*host == '[') {
		end = strchr(host, ']');
		if (!end || end == host + 1) {
			*why = "an IPv6 address is written in brackets, as https://[fd00::1]";
			return 0;
		}
		for (at = host + 1; at < end; at++) {
			if (!isxdigit((unsigned char)*at) && *at != ':' && *at != '.') {
				*why = "the bracketed part is not an IPv6 address";
				return 0;
			}
		}
		end++;
	} else {
		for (end = host; *end && *end != ':'; end++) {
			const unsigned char c = (unsigned char)*end;

			if (!isalnum(c) && c != '-' && c != '.') {
				*why = c == '/' ? "it has a path, and the API's paths are netcfgd's"
				     : c == '@' ? "it names a user, and the key is `api_key`'s"
				                : "its host is not a name or an address";
				return 0;
			}
		}
		if (end == host) {
			*why = "it names no host";
			return 0;
		}
	}
	if (*end == ':') {
		char         *stop = NULL;
		unsigned long port;

		if (!isdigit((unsigned char)end[1])) {
			*why = "its port is not a number";
			return 0;
		}
		port = strtoul(end + 1, &stop, 10);
		if (!stop || *stop != '\0' || port == 0u || port > 65535u) {
			*why = *stop == '/' ? "it has a path, and the API's paths are netcfgd's"
			                    : "its port is not 1 to 65535";
			return 0;
		}
		return 1;
	}
	if (*end != '\0') {
		*why = "it has something after the host that is not a port";
		return 0;
	}
	return 1;
}

/*
 * The pin, canonical: "sha256:" and lowercase hex, as `ncfg unifi
 * fingerprint` prints it. Colons between the bytes and capitals are taken,
 * since that is how a browser shows a certificate's fingerprint.
 */
static char *pin_canonical(ncfg_lower_ctx_t *ctx, const char *text, ncfg_span_t span)
{
	char        hex[PIN_HEX + 1u];
	char        out[sizeof(PIN_PREFIX) + PIN_HEX];
	const char *at = text;
	size_t      count = 0;

	if (strncasecmp(at, PIN_PREFIX, sizeof(PIN_PREFIX) - 1u) == 0) {
		at += sizeof(PIN_PREFIX) - 1u;
	} else {
		ncfg_diag(ctx, span, "`certificate` is \"sha256:\" and the certificate's SHA-256 in "
		    "hex, as `ncfg unifi fingerprint https://...` prints it");
		return NULL;
	}
	for (; *at; at++) {
		if (*at == ':') {
			continue;
		}
		if (!isxdigit((unsigned char)*at) || count == PIN_HEX) {
			count = PIN_HEX + 1u;
			break;
		}
		hex[count++] = (char)tolower((unsigned char)*at);
	}
	if (count != PIN_HEX) {
		ncfg_diag(ctx, span, "`certificate` is \"sha256:\" and 64 hex digits, the SHA-256 of "
		    "the controller's certificate; `ncfg unifi fingerprint https://...` prints it");
		return NULL;
	}
	hex[PIN_HEX] = '\0';
	snprintf(out, sizeof(out), "%s%s", PIN_PREFIX, hex);
	return ncfg_dup(ctx, out);
}

/* A name the controller is to know an object by, and the record keeps a
 * line of: no control byte, since a tab or a newline in it would make the
 * line two objects. */
static int name_plain(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block, const char *name)
{
	size_t at;

	for (at = 0; name[at]; at++) {
		if ((unsigned char)name[at] < 0x20u || (unsigned char)name[at] == 0x7fu) {
			ncfg_diag(ctx, block->span, "`%s` has a control character in it, which no name on a "
			    "UniFi controller has", name);
			return 0;
		}
	}
	if (at == 0u) {
		ncfg_diag(ctx, block->span, "a unifi %s needs a name", block->head);
		return 0;
	}
	return 1;
}

static void optbool(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_optbool_t *out)
{
	int flag;

	if (ncfg_as_bool(ctx, assignment->value, &flag)) {
		out->has = 1;
		out->value = flag;
	}
}

static void vlan_free(ncfg_unifi_vlan_t *vlan)
{
	free(vlan->name);
	memset(vlan, 0, sizeof(*vlan));
}

static void access_point_free(ncfg_unifi_access_point_t *point)
{
	free(point->name);
	free(point->vlan);
	ncfg_strings_free(point->bands, point->band_count);
	ncfg_security_free(&point->security);
	memset(point, 0, sizeof(*point));
}

static int lower_vlan(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block, ncfg_unifi_vlan_t *out)
{
	ncfg_unifi_vlan_t vlan;
	int               id_seen = 0;
	size_t            at;

	memset(&vlan, 0, sizeof(vlan));
	vlan.name = ncfg_require_label(ctx, block);
	if (!vlan.name) {
		return 0;
	}
	if (!name_plain(ctx, block, vlan.name)) {
		free(vlan.name);
		return 0;
	}
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "unknown block `%s` in a unifi vlan: it holds "
			    "`id` and `enabled`", item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "id") == 0) {
			int64_t id;

			if (!ncfg_as_i64(ctx, assignment->value, &id)) {
				continue;
			}
			if (id < VLAN_LOW || id > VLAN_HIGH) {
				ncfg_diag(ctx, assignment->span, "VLAN %lld is outside the %d to %d a UniFi "
				    "controller gives a network of its own; 1 is its default network",
				    (long long)id, VLAN_LOW, VLAN_HIGH);
				continue;
			}
			vlan.id = id;
			id_seen = 1;
		} else if (strcmp(assignment->key, "enabled") == 0) {
			optbool(ctx, assignment, &vlan.enabled);
		} else {
			ncfg_diag(ctx, assignment->span, "unknown key `%s` in a unifi vlan: it holds `id` "
			    "and `enabled`", assignment->key);
		}
	}
	if (!id_seen) {
		ncfg_diag(ctx, block->span, "unifi vlan `%s` has no `id`: the VLAN it is, 2 to 4009",
		    vlan.name);
		vlan_free(&vlan);
		return 0;
	}
	*out = vlan;
	return 1;
}

static void lower_bands(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    ncfg_unifi_access_point_t *point)
{
	ncfg_words_t words;
	size_t       at;

	memset(&words, 0, sizeof(words));
	if (!ncfg_as_lines(ctx, assignment->value, &words)) {
		return;
	}
	ncfg_strings_free(point->bands, point->band_count);
	point->bands = NULL;
	point->band_count = 0;
	for (at = 0; at < words.count; at++) {
		if (!ncfg_is_band(words.at[at].text)) {
			ncfg_diag(ctx, words.at[at].span, "`%s` is not a band: one of 2.4, 5, 6",
			    words.at[at].text);
			continue;
		}
		(void)ncfg_push_string_owned(ctx, &point->bands, &point->band_count,
		    ncfg_dup(ctx, words.at[at].text));
	}
	if (words.count == 0u) {
		ncfg_diag(ctx, assignment->span, "`bands` names no band; leave it out to keep the "
		    "controller's");
	}
	ncfg_words_free(&words);
}

static int lower_access_point(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_unifi_access_point_t *out)
{
	ncfg_unifi_access_point_t point;
	ncfg_ssid_t               ssid;
	const char               *why = NULL;
	int                       security_seen = 0;
	size_t                    at;

	memset(&point, 0, sizeof(point));
	point.name = ncfg_require_label(ctx, block);
	if (!point.name) {
		return 0;
	}
	if (!name_plain(ctx, block, point.name)) {
		free(point.name);
		return 0;
	}
	memset(&ssid, 0, sizeof(ssid));
	if (!ncfg_ssid_from_bytes(block->label, block->label_length, &ssid, &why)) {
		ncfg_diag(ctx, block->span, "`%s` cannot be a network name: %s", block->label, why);
		free(point.name);
		return 0;
	}
	point.security.kind = NCFG_SECURITY_OPEN;
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;
		const char                  *key;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_security_t security;

			if (strcmp(item->as.block.head, "wifi") != 0) {
				ncfg_diag(ctx, item->as.block.span, "unknown block `%s` in a unifi "
				    "access_point: it holds a `wifi` block, as an access point does",
				    item->as.block.head);
				continue;
			}
			security_seen = 1;
			if (!ncfg_lower_wifi_block(ctx, &item->as.block, NULL, &security)) {
				continue;
			}
			if (security.kind != NCFG_SECURITY_OPEN && security.kind != NCFG_SECURITY_OWE &&
			    security.kind != NCFG_SECURITY_PSK) {
				ncfg_diag(ctx, item->as.block.span, "a unifi access_point is open, `owe` or a "
				    "`psk`: its logins by 802.1X are the controller's RADIUS profiles, which "
				    "netcfgd does not set");
				ncfg_security_free(&security);
				continue;
			}
			ncfg_security_free(&point.security);
			point.security = security;
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		key = assignment->key;
		if (strcmp(key, "vlan") == 0) {
			free(point.vlan);
			point.vlan = ncfg_as_string(ctx, assignment->value);
		} else if (strcmp(key, "bands") == 0) {
			lower_bands(ctx, assignment, &point);
		} else if (strcmp(key, "band") == 0) {
			ncfg_diag(ctx, assignment->span, "a unifi access_point broadcasts on several "
			    "bands: `bands = [\"2.4\", \"5\"]`");
		} else if (strcmp(key, "enabled") == 0) {
			optbool(ctx, assignment, &point.enabled);
		} else if (strcmp(key, "hidden") == 0) {
			optbool(ctx, assignment, &point.hidden);
		} else if (strcmp(key, "fast_roaming") == 0) {
			optbool(ctx, assignment, &point.fast_roaming);
		} else if (strcmp(key, "steering") == 0) {
			optbool(ctx, assignment, &point.steering);
		} else if (strcmp(key, "isolate_stations") == 0) {
			optbool(ctx, assignment, &point.isolate_stations);
		} else {
			ncfg_diag(ctx, assignment->span, "unknown key `%s` in a unifi access_point: it "
			    "holds vlan, bands, enabled, hidden, fast_roaming, steering, isolate_stations "
			    "and a `wifi` block", key);
		}
	}
	if (!security_seen) {
		/* Stated rather than implied, as a `network`'s is: a typo in the
		 * block's name would otherwise put an open network on every access
		 * point the controller has. */
		ncfg_diag(ctx, block->span, "unifi access_point `%s` says no security: add "
		    "`wifi { psk = \"@secret:NAME\" }`, or `wifi { open = true }` if that is meant",
		    point.name);
		access_point_free(&point);
		return 0;
	}
	*out = point;
	return 1;
}

int ncfg_lower_unifi(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged, ncfg_unifi_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	ncfg_unifi_t            unifi;
	int                     key_seen = 0;
	size_t                  i;
	size_t                  at;
	size_t                  other;

	memset(&unifi, 0, sizeof(unifi));
	unifi.name = ncfg_require_label(ctx, block);
	if (!unifi.name) {
		return 0;
	}
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t       *item = merged->items[i].item;
		const ncfg_ast_assignment_t *assignment;
		const char                  *key;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			const char *head = item->as.block.head;

			if (strcmp(head, "vlan") == 0) {
				ncfg_unifi_vlan_t  vlan;
				ncfg_unifi_vlan_t *slot;

				if (!lower_vlan(ctx, &item->as.block, &vlan)) {
					continue;
				}
				slot = ncfg_push(ctx, &unifi.vlans, &unifi.vlan_count, sizeof(*slot));
				if (slot) {
					*slot = vlan;
				} else {
					vlan_free(&vlan);
				}
			} else if (strcmp(head, "access_point") == 0) {
				ncfg_unifi_access_point_t  point;
				ncfg_unifi_access_point_t *slot;

				if (!lower_access_point(ctx, &item->as.block, &point)) {
					continue;
				}
				slot = ncfg_push(ctx, &unifi.access_points, &unifi.access_point_count,
				    sizeof(*slot));
				if (slot) {
					*slot = point;
				} else {
					access_point_free(&point);
				}
			} else {
				ncfg_diag(ctx, item->as.block.span, "unknown block `%s` in a unifi block: it "
				    "holds `vlan` and `access_point` blocks", head);
			}
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		key = assignment->key;
		if (strcmp(key, "url") == 0) {
			char       *url = ncfg_as_string(ctx, assignment->value);
			const char *why = NULL;

			if (!url) {
				continue;
			}
			if (!ncfg_unifi_url_valid(url, &why)) {
				ncfg_diag(ctx, assignment->span, "`%s` is not a controller's address: %s", url,
				    why);
				free(url);
				continue;
			}
			free(unifi.url);
			unifi.url = url;
		} else if (strcmp(key, "api_key") == 0) {
			ncfg_secret_ref_t secret;

			memset(&secret, 0, sizeof(secret));
			if (!ncfg_as_secret(ctx, assignment->value, &secret)) {
				continue;
			}
			free(unifi.api_key.name);
			unifi.api_key = secret;
			key_seen = 1;
		} else if (strcmp(key, "certificate") == 0) {
			char *text = ncfg_as_string(ctx, assignment->value);
			char *pin;

			if (!text) {
				continue;
			}
			pin = pin_canonical(ctx, text, assignment->span);
			free(text);
			if (pin) {
				free(unifi.certificate);
				unifi.certificate = pin;
			}
		} else if (strcmp(key, "site") == 0) {
			char *site = ncfg_as_string(ctx, assignment->value);

			if (site && site[0] == '\0') {
				ncfg_diag(ctx, assignment->span, "`site` is empty; leave it out for the "
				    "controller's \"default\"");
				free(site);
				continue;
			}
			if (site) {
				free(unifi.site);
				unifi.site = site;
			}
		} else {
			ncfg_diag(ctx, assignment->span, "unknown unifi key `%s`: a unifi block holds url, "
			    "api_key, certificate, site, and `vlan` and `access_point` blocks", key);
		}
	}
	if (!unifi.url || !key_seen || !unifi.certificate) {
		ncfg_diag(ctx, block->span, "unifi `%s` needs %s: a controller is reached at `url`, "
		    "with the key `api_key` names, and recognised by `certificate`", unifi.name,
		    !unifi.url ? "a `url`" : !key_seen ? "an `api_key`" : "a `certificate`");
		ncfg_unifi_free(&unifi);
		return 0;
	}
	if (!unifi.site) {
		unifi.site = ncfg_dup(ctx, NCFG_UNIFI_SITE_DEFAULT);
	}
	/* Names are how objects are matched on the controller, so one twice is
	 * two blocks claiming one object; and an access point's `vlan` names a
	 * `vlan` of this block, as the controller names a network by its id. */
	for (at = 0; at < unifi.vlan_count; at++) {
		for (other = 0; other < at; other++) {
			if (strcmp(unifi.vlans[at].name, unifi.vlans[other].name) == 0) {
				ncfg_diag(ctx, block->span, "unifi `%s` has vlan `%s` twice", unifi.name,
				    unifi.vlans[at].name);
			} else if (unifi.vlans[at].id == unifi.vlans[other].id) {
				ncfg_diag(ctx, block->span, "unifi `%s` gives VLAN %lld to both `%s` and `%s`",
				    unifi.name, (long long)unifi.vlans[at].id, unifi.vlans[other].name,
				    unifi.vlans[at].name);
			}
		}
	}
	for (at = 0; at < unifi.access_point_count; at++) {
		const ncfg_unifi_access_point_t *point = &unifi.access_points[at];
		int                              found = point->vlan == NULL;

		for (other = 0; other < at; other++) {
			if (strcmp(point->name, unifi.access_points[other].name) == 0) {
				ncfg_diag(ctx, block->span, "unifi `%s` has access_point `%s` twice",
				    unifi.name, point->name);
			}
		}
		for (other = 0; !found && other < unifi.vlan_count; other++) {
			found = strcmp(point->vlan, unifi.vlans[other].name) == 0;
		}
		if (!found) {
			ncfg_diag(ctx, block->span, "unifi access_point `%s` names vlan `%s`, which unifi "
			    "`%s` has no `vlan` block for", point->name, point->vlan, unifi.name);
		}
	}
	*out = unifi;
	return 1;
}
