/*
 * lower_network.c -- `network` and `access_point`, and the security both
 * share.
 *
 * A `network` block is a place, not a piece of hardware: it applies to
 * whichever radio is in range of it, which is why it is not bound to a device.
 * An `access_point` is the opposite -- one specific radio doing one specific
 * thing -- and it is bound to one. They are in one file because the `wifi`
 * block inside each is the same block, parsed by the same code, and two
 * readers would eventually accept different spellings of one passphrase.
 */
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <string.h>

#include "lower_internal.h"

#include "ncfg/base.h"
#include "ncfg/value.h"

/*
 * What an operator writes when the network's name is not theirs to state.
 *
 * `ssid = "@bssid"`: the SSID is whatever the access points listed in `bssid`
 * are advertising, read off a scan before the supplicant is configured. The
 * `@` is the DSL's existing mark for a value resolved elsewhere, as in
 * `@secret:NAME`.
 */
const char *const ncfg_ssid_from_bssid = "@bssid";

/* ------------------------------------------------------------------------ *
 * The wifi keys
 * ------------------------------------------------------------------------ */

static void cert_source_free(ncfg_cert_source_t *source)
{
	free(source->path);
	free(source->stored.name);
	memset(source, 0, sizeof(*source));
}

void ncfg_wifi_keys_free(ncfg_wifi_keys_t *keys)
{
	free(keys->psk.name);
	free(keys->identity);
	free(keys->anonymous_identity);
	free(keys->password.name);
	cert_source_free(&keys->ca_cert);
	cert_source_free(&keys->client_cert);
	cert_source_free(&keys->private_key);
	free(keys->phase2);
	free(keys->domain_suffix_match);
	ncfg_radius_free(&keys->radius);
	memset(keys, 0, sizeof(*keys));
}

void ncfg_lower_wifi_key(ncfg_lower_ctx_t *ctx, ncfg_wifi_keys_t *keys,
    ncfg_wifi_network_t *network, const ncfg_ast_assignment_t *assignment)
{
	const char *key = assignment->key;
	int         flag;

	if (strcmp(key, "psk") == 0) {
		if (ncfg_as_secret(ctx, assignment->value, &keys->psk)) {
			keys->has_psk = 1;
		}
		return;
	}
	if (strcmp(key, "password") == 0) {
		if (ncfg_as_secret(ctx, assignment->value, &keys->password)) {
			keys->has_password = 1;
		}
		return;
	}
	if (strcmp(key, "private_key") == 0) {
		(void)ncfg_as_cert_source(ctx, assignment->value, &keys->private_key);
		return;
	}
	if (strcmp(key, "ca_cert") == 0) {
		(void)ncfg_as_cert_source(ctx, assignment->value, &keys->ca_cert);
		return;
	}
	if (strcmp(key, "client_cert") == 0) {
		(void)ncfg_as_cert_source(ctx, assignment->value, &keys->client_cert);
		return;
	}
	if (strcmp(key, "open") == 0) {
		keys->open = ncfg_as_bool(ctx, assignment->value, &flag) ? flag : 0;
		return;
	}
	if (strcmp(key, "owe") == 0) {
		keys->owe = ncfg_as_bool(ctx, assignment->value, &flag) ? flag : 0;
		return;
	}
	if (strcmp(key, "identity") == 0) {
		free(keys->identity);
		keys->identity = ncfg_as_string(ctx, assignment->value);
		return;
	}
	if (strcmp(key, "anonymous_identity") == 0) {
		free(keys->anonymous_identity);
		keys->anonymous_identity = ncfg_as_string(ctx, assignment->value);
		return;
	}
	if (strcmp(key, "phase2") == 0) {
		/*
		 * **Kept as written, and warned about rather than refused.** A
		 * `phase2` that pins no inner method is inert at the supplicant, not
		 * invalid -- and netcfgd's own example told operators to write the
		 * inert form, so refusing it here would take the wifi off every
		 * machine that copied it, on upgrade, to fix a protection that was
		 * never there. `netcfgd-plan` says so on every plan instead (0218).
		 */
		free(keys->phase2);
		keys->phase2 = ncfg_as_string(ctx, assignment->value);
		return;
	}
	if (strcmp(key, "domain_suffix_match") == 0) {
		free(keys->domain_suffix_match);
		keys->domain_suffix_match = ncfg_as_string(ctx, assignment->value);
		return;
	}
	if (strcmp(key, "priority") == 0) {
		/*
		 * Retired by 0154, and named rather than left to "unknown wifi key".
		 * An operator who wrote `priority` had a working configuration, and
		 * the replacement runs the OTHER WAY UP -- so the one thing they must
		 * not do is copy the number across.
		 */
		ncfg_diag(ctx, assignment->span,
		    "`priority` has been replaced by `metric`, which goes beside `metered` rather "
		    "than inside `wifi` -- and ranks the other way up, lower winning. It now decides "
		    "both which network to join and how its routes rank against every other link, so "
		    "a high `priority` becomes a low `metric`");
		return;
	}
	if (strcmp(key, "autoconnect") == 0) {
		if (ncfg_as_bool(ctx, assignment->value, &flag) && network) {
			network->autoconnect = flag;
		}
		return;
	}
	if (strcmp(key, "proto") == 0) {
		char *name = ncfg_as_string(ctx, assignment->value);

		if (!name) {
			return;
		}
		if (strcmp(name, "wpa2") == 0) {
			keys->proto = NCFG_PSK_PROTO_WPA2;
		} else if (strcmp(name, "wpa3") == 0) {
			keys->proto = NCFG_PSK_PROTO_WPA3;
		} else if (strcmp(name, "wpa2+wpa3") == 0 || strcmp(name, "wpa2wpa3") == 0) {
			keys->proto = NCFG_PSK_PROTO_WPA2_WPA3;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a WPA generation: one of wpa2, wpa3, wpa2+wpa3", name);
		}
		free(name);
		return;
	}
	if (strcmp(key, "eap") == 0) {
		char *name = ncfg_as_string(ctx, assignment->value);

		if (!name) {
			return;
		}
		if (strcmp(name, "peap") == 0) {
			keys->eap = NCFG_EAP_METHOD_PEAP;
			keys->has_eap = 1;
		} else if (strcmp(name, "ttls") == 0) {
			keys->eap = NCFG_EAP_METHOD_TTLS;
			keys->has_eap = 1;
		} else if (strcmp(name, "tls") == 0) {
			keys->eap = NCFG_EAP_METHOD_TLS;
			keys->has_eap = 1;
		} else if (strcmp(name, "pwd") == 0) {
			keys->eap = NCFG_EAP_METHOD_PWD;
			keys->has_eap = 1;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not an EAP method: one of peap, ttls, tls, pwd", name);
		}
		free(name);
		return;
	}
	ncfg_diag(ctx, assignment->span, "unknown wifi key `%s`", key);
}

/*
 * One `key = value` inside an interface's `dot1x` block.
 *
 * The same keys as a wifi network's EAP, minus the ones that only mean
 * something on a radio. Sharing the key reader rather than duplicating the
 * parsing means the two cannot drift into accepting different spellings of the
 * same thing.
 */
void ncfg_lower_dot1x_key(ncfg_lower_ctx_t *ctx, ncfg_wifi_keys_t *keys,
    const ncfg_ast_assignment_t *assignment)
{
	const char *key = assignment->key;

	if (strcmp(key, "psk") == 0 || strcmp(key, "open") == 0 || strcmp(key, "owe") == 0 ||
	    strcmp(key, "proto") == 0 || strcmp(key, "priority") == 0 ||
	    strcmp(key, "autoconnect") == 0) {
		ncfg_diag(ctx, assignment->span,
		    "`%s` means nothing on a wired port: `dot1x` is EAP only: eap, identity, "
		    "password, ca_cert, client_cert, private_key, phase2, domain_suffix_match", key);
		return;
	}
	ncfg_lower_wifi_key(ctx, keys, NULL, assignment);
}

int ncfg_build_security(ncfg_lower_ctx_t *ctx, ncfg_wifi_keys_t *keys,
    const ncfg_ast_block_t *block, ncfg_security_t *out)
{
	memset(out, 0, sizeof(*out));
	if (keys->has_psk) {
		out->kind = NCFG_SECURITY_PSK;
		out->psk.passphrase = keys->psk;
		out->psk.proto = keys->proto;
		memset(&keys->psk, 0, sizeof(keys->psk));
		keys->has_psk = 0;
		ncfg_wifi_keys_free(keys);
		return 1;
	}
	if (keys->has_eap) {
		if (!keys->identity) {
			ncfg_diag(ctx, block->span, "an EAP network needs an `identity`");
			return 0;
		}
		out->kind = NCFG_SECURITY_EAP;
		out->eap.method = keys->eap;
		out->eap.identity = keys->identity;
		out->eap.anonymous_identity = keys->anonymous_identity;
		if (keys->has_password) {
			out->eap.password = calloc(1, sizeof(*out->eap.password));
			if (!out->eap.password) {
				ncfg_lower_oom(ctx);
				return 0;
			}
			*out->eap.password = keys->password;
			memset(&keys->password, 0, sizeof(keys->password));
			keys->has_password = 0;
		}
		out->eap.ca_cert = keys->ca_cert;
		out->eap.client_cert = keys->client_cert;
		out->eap.private_key = keys->private_key;
		out->eap.phase2 = keys->phase2;
		out->eap.domain_suffix_match = keys->domain_suffix_match;
		keys->identity = NULL;
		keys->anonymous_identity = NULL;
		memset(&keys->ca_cert, 0, sizeof(keys->ca_cert));
		memset(&keys->client_cert, 0, sizeof(keys->client_cert));
		memset(&keys->private_key, 0, sizeof(keys->private_key));
		keys->phase2 = NULL;
		keys->domain_suffix_match = NULL;
		/*
		 * No `ca_cert` check here, and that is a correction rather than an
		 * omission. There used to be one, with a comment saying "not an error,
		 * because plenty of real deployments pin nothing" -- above a
		 * diagnostic, which is the only severity this compiler has. So the
		 * network did not compile, which is exactly what 0017 rejected:
		 * netcfgd refusing a deployment other tools configure fine is how it
		 * gets replaced by one of them. It is a plan warning now (0087).
		 */
		ncfg_wifi_keys_free(keys);
		return 1;
	}
	if (keys->has_login) {
		out->kind = NCFG_SECURITY_LOGIN;
		out->radius = keys->radius;
		memset(&keys->radius, 0, sizeof(keys->radius));
		keys->has_login = 0;
		ncfg_wifi_keys_free(keys);
		return 1;
	}
	if (keys->has_radius) {
		out->kind = NCFG_SECURITY_RADIUS;
		out->radius = keys->radius;
		memset(&keys->radius, 0, sizeof(keys->radius));
		keys->has_radius = 0;
		ncfg_wifi_keys_free(keys);
		return 1;
	}
	if (keys->owe) {
		out->kind = NCFG_SECURITY_OWE;
		ncfg_wifi_keys_free(keys);
		return 1;
	}
	out->kind = NCFG_SECURITY_OPEN;
	ncfg_wifi_keys_free(keys);
	return 1;
}

/*
 * A network's `roam { }` block: when to look for a better access point.
 *
 * Three numbers and no module name. The operator says how weak is weak and how
 * often to look; which bgscan module renders that is the supplicant backend's
 * business, the way every other backend detail is.
 *
 * The defaults are `wpa_supplicant`'s own documented example rounded to the
 * number an operator would recognise: -70 dBm is where a link is usually
 * described as poor, 30 seconds is often enough to catch a walk down a
 * corridor, and 300 is quiet enough not to cost airtime while sitting still.
 */
static void lower_roam(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_roam_policy_t *roam)
{
	size_t at;

	/* Nothing filled in: a value is recorded where it was written, and the
	 * defaults are `ncfg_roam_*`'s (10.769). */

	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;
		int64_t                      value;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `roam`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "signal") == 0) {
			if (!ncfg_as_i64(ctx, assignment->value, &value)) {
				continue;
			}
			/* A positive dBm would be a signal stronger than the transmitter,
			 * and wpa_supplicant would scan for ever. */
			if (ncfg_roam_signal_in_range(value)) {
				roam->signal.has = 1;
				roam->signal.value = value;
			} else {
				ncfg_diag(ctx, assignment->span,
				    "`%lld` is not a signal strength: dBm, negative, and between %d and "
				    "%d; -70 is a weak link", (long long)value, NCFG_ROAM_SIGNAL_MIN,
				    NCFG_ROAM_SIGNAL_MAX);
			}
		} else if (strcmp(assignment->key, "interval") == 0) {
			if (ncfg_as_u32(ctx, assignment->value, &value)) {
				roam->interval.has = 1;
				roam->interval.value = value;
			}
		} else if (strcmp(assignment->key, "slow_interval") == 0) {
			if (ncfg_as_u32(ctx, assignment->value, &value)) {
				roam->slow_interval.has = 1;
				roam->slow_interval.value = value;
			}
		} else {
			ncfg_diag(ctx, assignment->span,
			    "unknown roam key `%s`: signal, interval and slow_interval",
			    assignment->key);
		}
	}

	/* Looking *less* often when the signal is bad than when it is good is the
	 * policy inverted, and it reads as a plausible pair of numbers. */
	if (!ncfg_roam_intervals_ordered(ncfg_roam_interval(roam), ncfg_roam_slow_interval(roam))) {
		ncfg_diag(ctx, block->span,
		    "`interval` is how often to look while the signal is weak, so it cannot be longer "
		    "than `slow_interval`: the usual pair is a short interval and a long one: 30 and "
		    "300");
	}
}

static int vlan_order(const void *left, const void *right)
{
	int64_t a = ((const ncfg_radius_vlan_t *)left)->id;
	int64_t b = ((const ncfg_radius_vlan_t *)right)->id;

	return a < b ? -1 : a > b;
}

/*
 * `vlan "10" { bridge = "br-staff" }` inside `radius` (10.949): a VLAN the
 * server may put a station in, and the bridge its traffic goes to. The label
 * is the VLAN's number, 1 to 4094; the bridge is checked against the devices
 * once every block is read. 0, having said why, for one refused.
 */
static int lower_radius_vlan(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_radius_config_t *radius)
{
	ncfg_radius_vlan_t  vlan;
	ncfg_radius_vlan_t *grown;
	const char         *label = block->label;
	size_t              at;
	int64_t             id = 0;

	memset(&vlan, 0, sizeof(vlan));
	for (at = 0; label && label[at]; at++) {
		if (!isdigit((unsigned char)label[at]) || at >= 4u) {
			id = -1;
			break;
		}
		id = id * 10 + (label[at] - '0');
	}
	if (!label || !label[0] || id < 1 || id > NCFG_RADIUS_VLAN_MAX) {
		ncfg_diag(ctx, block->span,
		    "a `vlan` is named by its number, 1 to %d, as the RADIUS server sends it: "
		    "`vlan \"10\" { bridge = \"br-staff\" }`", NCFG_RADIUS_VLAN_MAX);
		return 0;
	}
	for (at = 0; at < radius->vlan_count; at++) {
		if (radius->vlans[at].id == id) {
			ncfg_diag(ctx, block->span, "VLAN %lld is named twice: one bridge each",
			    (long long)id);
			return 0;
		}
	}
	vlan.id = id;
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t *item = block->items.at[at];

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `vlan`",
			    item->as.block.head);
			free(vlan.bridge);
			return 0;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		if (strcmp(item->as.assignment.key, "bridge") == 0) {
			free(vlan.bridge);
			vlan.bridge = ncfg_as_interface_name(ctx, item->as.assignment.value);
			if (!vlan.bridge) {
				return 0;
			}
		} else {
			ncfg_diag(ctx, item->as.assignment.span,
			    "unknown vlan key `%s`: a `vlan` has a `bridge`", item->as.assignment.key);
			free(vlan.bridge);
			return 0;
		}
	}
	if (!vlan.bridge) {
		ncfg_diag(ctx, block->span,
		    "VLAN %lld needs the bridge its stations go to: `bridge = \"br-staff\"`, a bridge "
		    "this configuration declares", (long long)id);
		return 0;
	}
	grown = realloc(radius->vlans, (radius->vlan_count + 1u) * sizeof(*grown));
	if (!grown) {
		free(vlan.bridge);
		ncfg_lower_oom(ctx);
		return 0;
	}
	radius->vlans = grown;
	radius->vlans[radius->vlan_count++] = vlan;
	return 1;
}

/*
 * An access point's `radius { server = "192.0.2.5"; secret = "@secret:NAME" }`
 * (10.947): the server its stations' logins are checked by. `server` is an
 * address and not a name because hostapd takes no name, and the spelling is
 * the canonical one so that a running access point compares equal to its
 * document. Into `keys`, with `has_radius` set only when the block is whole.
 */
static void lower_radius(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_wifi_keys_t *keys)
{
	ncfg_radius_config_t radius;
	size_t               at;
	int                  broken = 0;

	memset(&radius, 0, sizeof(radius));
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;

		if (item->kind == NCFG_AST_ITEM_BLOCK &&
		    strcmp(item->as.block.head, "vlan") == 0) {
			broken |= !lower_radius_vlan(ctx, &item->as.block, &radius);
			continue;
		}
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `radius`",
			    item->as.block.head);
			broken = 1;
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "server") == 0) {
			char           *text = ncfg_as_string(ctx, assignment->value);
			ncfg_address_t  address;
			char            canonical[NCFG_ADDRESS_MAX];
			char            why[128];

			if (!text) {
				broken = 1;
				continue;
			}
			if (!ncfg_address_parse(text, &address, why, sizeof(why)) || address.has_prefix ||
			    !ncfg_address_canonical(text, canonical, sizeof(canonical), why,
			        sizeof(why))) {
				ncfg_diag(ctx, assignment->span,
				    "`server = \"%s\"` is not an address: hostapd reaches a RADIUS server "
				    "by address alone, such as \"192.0.2.5\" or \"2001:db8::5\"", text);
				free(text);
				broken = 1;
				continue;
			}
			free(text);
			free(radius.server);
			radius.server = ncfg_dup(ctx, canonical);
		} else if (strcmp(assignment->key, "port") == 0) {
			int64_t port;

			if (!ncfg_as_i64(ctx, assignment->value, &port)) {
				broken = 1;
				continue;
			}
			if (port < 1 || port > 65535) {
				ncfg_diag(ctx, assignment->span,
				    "`port = %lld` is not a port: 1 to 65535, and 1812 when left out",
				    (long long)port);
				broken = 1;
				continue;
			}
			radius.port.has = 1;
			radius.port.value = port;
		} else if (strcmp(assignment->key, "secret") == 0) {
			ncfg_secret_ref_t secret;

			memset(&secret, 0, sizeof(secret));
			if (!ncfg_as_secret(ctx, assignment->value, &secret)) {
				broken = 1;
				continue;
			}
			free(radius.secret.name);
			radius.secret = secret;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "unknown radius key `%s`: a `radius` block has server, port, secret and "
			    "`vlan` blocks",
			    assignment->key);
			broken = 1;
		}
	}
	if (!broken && (!radius.server || !radius.secret.name)) {
		ncfg_diag(ctx, block->span,
		    "a `radius` block needs %s: `server = \"192.0.2.5\"` and `secret = "
		    "\"@secret:NAME\"`, the secret the server knows this access point by",
		    !radius.server && !radius.secret.name ? "a server and a secret" :
		    !radius.server ? "a server" : "a secret");
		broken = 1;
	}
	if (!broken && keys->radius_named) {
		ncfg_diag(ctx, block->span,
		    "a second `radius` block: an access point asks one server, so put it in the "
		    "first");
		broken = 1;
	}
	/* Named either way, so that a broken block is not refused a second
	 * time as a `wifi` block naming no security. */
	keys->radius_named = 1;
	if (broken) {
		ncfg_radius_free(&radius);
		return;
	}
	if (radius.vlan_count > 1u) {
		qsort(radius.vlans, radius.vlan_count, sizeof(*radius.vlans), vlan_order);
	}
	/* A `login` block before it is refused beside it, by the count of
	 * kinds. The two share `keys->radius`, so what it left there is freed
	 * rather than written over, which leaked its names (10.1132). */
	ncfg_radius_free(&keys->radius);
	keys->has_login = 0;
	keys->radius = radius;
	keys->has_radius = 1;
}

/*
 * An access point's `login { certificate = "@secret:NAME"; vlan "N" { ... } }`
 * (10.954): each station logs in by 802.1X, FreeRADIUS on this host ends the
 * TLS with `certificate`, and fuzznet's estate logins decide. No server, port
 * or secret, which are netcfgd's own on loopback.
 */
static void lower_login(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_wifi_keys_t *keys)
{
	ncfg_radius_config_t login;
	size_t               at;
	int                  broken = 0;

	memset(&login, 0, sizeof(login));
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;

		if (item->kind == NCFG_AST_ITEM_BLOCK &&
		    strcmp(item->as.block.head, "vlan") == 0) {
			broken |= !lower_radius_vlan(ctx, &item->as.block, &login);
			continue;
		}
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `login`",
			    item->as.block.head);
			broken = 1;
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "certificate") == 0) {
			ncfg_secret_ref_t certificate;

			memset(&certificate, 0, sizeof(certificate));
			if (!ncfg_as_secret(ctx, assignment->value, &certificate)) {
				broken = 1;
				continue;
			}
			free(login.certificate.name);
			login.certificate = certificate;
		} else if (strcmp(assignment->key, "client_ca") == 0) {
			ncfg_secret_ref_t *ca = calloc(1, sizeof(*ca));

			if (!ca || !ncfg_as_secret(ctx, assignment->value, ca)) {
				if (!ca) {
					ncfg_lower_oom(ctx);
				}
				free(ca);
				broken = 1;
				continue;
			}
			if (login.client_ca) {
				free(login.client_ca->name);
				free(login.client_ca);
			}
			login.client_ca = ca;
		} else if (strcmp(assignment->key, "server") == 0 ||
		    strcmp(assignment->key, "port") == 0 || strcmp(assignment->key, "secret") == 0) {
			ncfg_diag(ctx, assignment->span,
			    "a `login` block has no `%s`: its RADIUS server is the FreeRADIUS netcfgd "
			    "runs on this host. A server elsewhere is a `radius` block",
			    assignment->key);
			broken = 1;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "unknown login key `%s`: a `login` block has certificate, client_ca "
			    "and `vlan` blocks",
			    assignment->key);
			broken = 1;
		}
	}
	if (!broken && !login.certificate.name) {
		ncfg_diag(ctx, block->span,
		    "a `login` block needs `certificate = \"@secret:NAME\"`: the private key and "
		    "certificate chain, in one PEM, that stations check this access point by");
		broken = 1;
	}
	if (!broken && keys->login_named) {
		ncfg_diag(ctx, block->span, "a second `login` block: put its VLANs in the first");
		broken = 1;
	}
	keys->login_named = 1;
	if (broken) {
		ncfg_radius_free(&login);
		return;
	}
	if (login.vlan_count > 1u) {
		qsort(login.vlans, login.vlan_count, sizeof(*login.vlans), vlan_order);
	}
	/* And a `radius` block's before it, the same way. */
	ncfg_radius_free(&keys->radius);
	keys->has_radius = 0;
	keys->radius = login;
	keys->has_login = 1;
}

int ncfg_lower_wifi_block(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_wifi_network_t *network, ncfg_security_t *out)
{
	ncfg_wifi_keys_t keys;
	size_t           at;
	int              chosen;

	memset(&keys, 0, sizeof(keys));
	keys.proto = NCFG_PSK_PROTO_WPA2_WPA3;
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t *item = block->items.at[at];

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			if (strcmp(item->as.block.head, "roam") == 0) {
				ncfg_roam_policy_t roam;

				memset(&roam, 0, sizeof(roam));
				lower_roam(ctx, &item->as.block, &roam);
				if (!network) {
					continue;
				}
				if (!network->roam) {
					network->roam = calloc(1, sizeof(*network->roam));
				}
				if (!network->roam) {
					ncfg_lower_oom(ctx);
					continue;
				}
				*network->roam = roam;
			} else if (strcmp(item->as.block.head, "radius") == 0 && !network) {
				lower_radius(ctx, &item->as.block, &keys);
			} else if (strcmp(item->as.block.head, "login") == 0 && !network) {
				lower_login(ctx, &item->as.block, &keys);
			} else if (strcmp(item->as.block.head, "radius") == 0 ||
			    strcmp(item->as.block.head, "login") == 0) {
				ncfg_diag(ctx, item->as.block.span,
				    "`%s` belongs to an `access_point`: it says what checks the logins "
				    "of the stations it serves. A network joined with a login says `eap` "
				    "and `identity`", item->as.block.head);
			} else {
				ncfg_diag(ctx, item->as.block.span,
				    "`%s` is not valid inside a network `wifi` block", item->as.block.head);
			}
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		ncfg_lower_wifi_key(ctx, &keys, network, &item->as.assignment);
	}

	/* Exactly one kind of security. Two would mean guessing which the operator
	 * meant, and the wrong guess is a network that either will not join or
	 * joins with less protection than was asked for. */
	chosen = (keys.has_psk ? 1 : 0) + (keys.has_eap ? 1 : 0) + (keys.open ? 1 : 0) +
	    (keys.owe ? 1 : 0) + (keys.radius_named ? 1 : 0) + (keys.login_named ? 1 : 0);
	if (chosen > 1) {
		ncfg_diag(ctx, block->span,
		    "a network has one kind of security: exactly one of psk, eap, open, owe or, on "
		    "an access point, radius or login");
		ncfg_wifi_keys_free(&keys);
		return 0;
	}
	/*
	 * **And exactly one means at least one.** The guard above counts only the
	 * upper bound, so a `wifi` block that names no security at all fell
	 * through to open -- and the guard that refuses a network with no `wifi`
	 * block is keyed on the block being *present*, so three spellings walked
	 * past both:
	 *
	 *     network "Cafe" { wifi { } }
	 *     network "Cafe" { wifi { open = false } }
	 *     network "Cafe" { wifi { owe = false } }
	 *
	 * Measured: all three compile to `security: open`. The middle one is the
	 * reason this is a refusal rather than a warning -- an operator who writes
	 * the word `false` against `open` has said the opposite of what they got,
	 * and the machine then associates in the clear with anything broadcasting
	 * that name.
	 */
	if (chosen == 0) {
		ncfg_diag(ctx, block->span,
		    "this `wifi` block names no security, so it would be an open network: add "
		    "`psk = \"@secret:NAME\"`, or `open = true` if that is meant; `open = false` says "
		    "which kind it is not, not which it is");
		ncfg_wifi_keys_free(&keys);
		return 0;
	}
	/* A `radius` block refused above has said why already. */
	if ((keys.radius_named && !keys.has_radius) || (keys.login_named && !keys.has_login)) {
		ncfg_wifi_keys_free(&keys);
		return 0;
	}
	if (!ncfg_build_security(ctx, &keys, block, out)) {
		ncfg_wifi_keys_free(&keys);
		return 0;
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * network
 * ------------------------------------------------------------------------ */

static void lower_network_key(ncfg_lower_ctx_t *ctx, ncfg_wifi_network_t *network,
    const ncfg_ast_assignment_t *assignment)
{
	const char *key = assignment->key;
	int         flag;

	if (strcmp(key, "config") == 0) {
		/* No owner: nothing keys a `network` block's addressing, and a path
		 * under `interfaces[...]` would name an interface this list is not
		 * on. */
		ncfg_lower_config(ctx, assignment->value, &network->addressing,
		    &network->addressing_count, NULL);
		return;
	}
	if (strcmp(key, "routes") == 0) {
		ncfg_words_t lines;
		size_t       i;

		if (!ncfg_as_lines(ctx, assignment->value, &lines)) {
			ncfg_words_free(&lines);
			return;
		}
		for (i = 0; i < lines.count; i++) {
			ncfg_route_t route;

			if (!ncfg_lower_route(ctx, &lines.at[i], &route)) {
				continue;
			}
			{
				ncfg_route_t *slot = ncfg_push(ctx, &network->routes, &network->route_count,
				    sizeof(*slot));

				if (!slot) {
					free(route.destination);
					free(route.via);
					free(route.src);
					break;
				}
				*slot = route;
			}
		}
		ncfg_words_free(&lines);
		return;
	}
	if (strcmp(key, "hidden") == 0) {
		if (ncfg_as_bool(ctx, assignment->value, &flag)) {
			network->hidden = flag;
		}
		return;
	}
	if (strcmp(key, "metered") == 0) {
		if (ncfg_as_bool(ctx, assignment->value, &flag)) {
			network->metered = flag;
		}
		return;
	}
	if (strcmp(key, "metric") == 0) {
		/* Beside `metered` rather than inside `wifi`, because it is not about
		 * the radio: it says how this network ranks against every other link
		 * on the machine, including wired ones. */
		ncfg_as_u32_opt(ctx, assignment->value, &network->metric);
		return;
	}
	if (strcmp(key, "ssid") == 0) {
		/* The escape hatch for a name that is not text, given as hex. The
		 * label stays the id, so the network still has one readable handle. */
		char       *text = ncfg_as_string(ctx, assignment->value);
		const char *why = NULL;

		if (!text) {
			return;
		}
		if (strcmp(text, ncfg_ssid_from_bssid) == 0) {
			/* "I do not know what it is called; ask the access points."
			 * Required rather than inferred from `bssid` alone -- a network's
			 * label is its SSID by default, and quietly changing what that
			 * means for anything carrying a `bssid` would silently re-point
			 * configurations that work today. */
			network->ssid.has = 0;
			network->ssid.length = 0;
		} else if (!ncfg_ssid_from_hex(text, &network->ssid, &why)) {
			ncfg_diag(ctx, assignment->span, "`%s` is not a usable ssid: %s", text, why);
		}
		free(text);
		return;
	}
	if (strcmp(key, "bssid") == 0) {
		/*
		 * One or several. A single access point is a pin and a list is a
		 * choice among them, and both are ordinary ways to describe a site --
		 * so the key takes either rather than making an operator with two
		 * access points write a different key.
		 *
		 * A bare string is one address and is **not** split on whitespace,
		 * unlike every other list-shaped key here. That is deliberate: the
		 * count is what tells a pin from a choice, and a string that split
		 * would make `bssid = "aa:bb:cc:dd:ee:ff"` mean something different
		 * from what it says the moment a stray space got into it.
		 */
		size_t i;

		if (assignment->value->kind == NCFG_AST_LIST) {
			for (i = 0; i < network->bssid_count; i++) {
				free(network->bssid[i]);
			}
			free(network->bssid);
			network->bssid = NULL;
			network->bssid_count = 0;
			for (i = 0; i < assignment->value->entries.count; i++) {
				char *text = ncfg_as_string(ctx, assignment->value->entries.at[i]);

				(void)ncfg_push_string_owned(ctx, &network->bssid, &network->bssid_count,
				    text);
			}
			return;
		}
		{
			char *text = ncfg_as_string(ctx, assignment->value);

			if (!text) {
				return;
			}
			for (i = 0; i < network->bssid_count; i++) {
				free(network->bssid[i]);
			}
			free(network->bssid);
			network->bssid = NULL;
			network->bssid_count = 0;
			(void)ncfg_push_string_owned(ctx, &network->bssid, &network->bssid_count, text);
		}
		return;
	}
	ncfg_diag(ctx, assignment->span, "unknown network key `%s`", key);
}

/*
 * How a network says which access points it means, checked once the whole
 * block is known.
 *
 * Both of these compare a network key (`bssid`) with a `wifi` one (`roam`) or
 * with the label, so neither can be checked inside the inner block: a document
 * that wrote `wifi { }` first would be checked before the pin was read, and the
 * contradiction would be caught or missed depending on which of two lines
 * somebody typed first.
 */
static int network_names_itself(ncfg_lower_ctx_t *ctx, const ncfg_wifi_network_t *network,
    const ncfg_ast_block_t *block)
{
	/* A pin has nowhere to roam. A *list* does -- roaming among a named set is
	 * exactly what an operator who listed their site's access points wants. */
	if (network->roam && network->bssid_count == 1u) {
		ncfg_diag(ctx, block->span,
		    "`%s` is pinned to one access point and also asked to roam between them: drop "
		    "`bssid` to roam anywhere, list more than one to roam among them, or drop `roam` "
		    "to stay pinned", network->id);
		return 0;
	}
	/*
	 * A name read off a scan needs somewhere to read it from. With neither a
	 * name nor an access point the network identifies nothing at all -- and
	 * `wpa_supplicant`'s wildcard, which matches any SSID, is documented as
	 * working for plaintext access points only, because WPA derives its key
	 * from the passphrase *and* the name.
	 */
	if (!network->ssid.has && network->bssid_count == 0) {
		ncfg_diag(ctx, block->span,
		    "`%s` asks for its name to come from its access points and lists none: add "
		    "`bssid = \"aa:bb:cc:dd:ee:ff\"`, or a list of them", network->id);
		return 0;
	}
	return 1;
}

static void network_free(ncfg_wifi_network_t *network)
{
	free(network->id);
	ncfg_strings_free(network->bssid, network->bssid_count);
	free(network->roam);
	ncfg_security_free(&network->security);
	ncfg_address_sources_free(network->addressing, network->addressing_count);
	ncfg_routes_free(network->routes, network->route_count);
	ncfg_dns_policy_free(network->dns);
	free(network->dns);
	ncfg_hooks_free(network->hooks, network->hook_count);
	memset(network, 0, sizeof(*network));
}

int ncfg_lower_network(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_wifi_network_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	ncfg_wifi_network_t     network;
	const char             *why = NULL;
	int                     security_seen = 0;
	size_t                  i;

	memset(&network, 0, sizeof(network));
	network.id = ncfg_require_label(ctx, block);
	if (!network.id) {
		return 0;
	}
	network.autoconnect = 1;
	network.security.kind = NCFG_SECURITY_OPEN;

	/*
	 * **A network with no name is one nothing can join.** An SSID may be
	 * empty -- a hidden access point beacons a zero-length one, so an
	 * *observation* has to be able to hold it -- but an operator cannot
	 * configure a network by that name, and `network "" { }` compiled into a
	 * document with an unjoinable entry in it. The rule belongs here, where
	 * the difference between what may be seen and what may be written down is
	 * the difference between the two paths.
	 */
	if (block->label_length == 0) {
		ncfg_diag(ctx, block->span,
		    "a `network` block needs a name: the label is the SSID; a hidden network is "
		    "`hidden = true` beside its own name, not an empty one");
		network_free(&network);
		return 0;
	}
	/* The label is the SSID as written, and it is also the id. That is not a
	 * shortcut: an SSID is what the operator recognises, and giving a network
	 * a separate handle would mean two names for one thing in every
	 * diagnostic. */
	if (!ncfg_ssid_from_bytes(block->label, block->label_length, &network.ssid, &why)) {
		ncfg_diag(ctx, block->span, "`%s` cannot be a network name: %s", block->label, why);
		network_free(&network);
		return 0;
	}

	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t *item = merged->items[i].item;

		ctx->source = merged->items[i].source;
		switch (item->kind) {
		case NCFG_AST_ITEM_ASSIGNMENT:
			lower_network_key(ctx, &network, &item->as.assignment);
			break;
		case NCFG_AST_ITEM_BLOCK: {
			const ncfg_ast_block_t *inner = &item->as.block;

			if (strcmp(inner->head, "wifi") == 0) {
				ncfg_security_t security;

				security_seen = 1;
				if (ncfg_lower_wifi_block(ctx, inner, &network, &security)) {
					ncfg_security_free(&network.security);
					network.security = security;
				}
			} else if (strcmp(inner->head, "dns") == 0) {
				size_t at;

				if (!network.dns) {
					network.dns = calloc(1, sizeof(*network.dns));
				}
				if (!network.dns) {
					ncfg_lower_oom(ctx);
					break;
				}
				for (at = 0; at < inner->items.count; at++) {
					if (inner->items.at[at]->kind == NCFG_AST_ITEM_ASSIGNMENT) {
						ncfg_lower_dns_key(ctx, network.dns,
						    &inner->items.at[at]->as.assignment);
					}
				}
			} else {
				ncfg_diag(ctx, inner->span, "`%s` is not valid inside `network`", inner->head);
			}
			break;
		}
		case NCFG_AST_ITEM_HOOK:
			ncfg_lower_hook(ctx, &item->as.hook, network.id, &network.hooks,
			    &network.hook_count);
			break;
		case NCFG_AST_ITEM_INCLUDE:
			ncfg_diag(ctx, item->as.include.span,
			    "include was not resolved before compiling");
			break;
		default:
			break;
		}
	}

	if (!network_names_itself(ctx, &network, block)) {
		goto refused;
	}
	/* An open network is a real thing, but it is almost never what somebody
	 * meant to write, and joining one silently is how a laptop ends up
	 * associating with anything calling itself the same name. */
	if (!security_seen) {
		ncfg_diag(ctx, block->span,
		    "`%s` has no `wifi` block, so it is an open network: add "
		    "`psk = \"@secret:NAME\"`, or `wifi { open = true }` if that is meant",
		    network.id);
		goto refused;
	}
	*out = network;
	return 1;

refused:
	network_free(&network);
	return 0;
}

/* ------------------------------------------------------------------------ *
 * access_point
 * ------------------------------------------------------------------------ */

/*
 * An `access_control` block: which stations an access point talks to.
 *
 * The two lists are alternatives rather than filters that combine, because
 * hostapd reads one or the other and never both (`macaddr_acl`). Writing both
 * is refused here rather than resolved by precedence: a precedence rule would
 * mean an operator's deny list quietly did nothing.
 */
static int lower_access_control(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_access_control_t *out)
{
	int         policy = -1;
	size_t      at;

	memset(out, 0, sizeof(*out));
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;
		ncfg_words_t                 words;
		size_t                       i;
		int                          chosen;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `access_control`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "deny") == 0) {
			chosen = NCFG_ACL_POLICY_DENY;
		} else if (strcmp(assignment->key, "allow") == 0) {
			chosen = NCFG_ACL_POLICY_ALLOW;
		} else {
			ncfg_diag(ctx, assignment->span, "unknown access_control key `%s`",
			    assignment->key);
			continue;
		}
		if (policy >= 0 && policy != chosen) {
			ncfg_diag(ctx, assignment->span,
			    "an access point has one station list, not both an allow and a deny: hostapd "
			    "reads either the accept list or the deny list, never both; say which one "
			    "this access point means");
			goto refused;
		}
		policy = chosen;

		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			continue;
		}
		for (i = 0; i < words.count; i++) {
			char  why[NCFG_ERROR_MAX];
			char *station;

			/* A list by name (10.591), resolved once every block is read:
			 * the list may be declared later, or in another drop-in. */
			if (strncmp(words.at[i].text, NCFG_HOST_LIST_PREFIX,
			        strlen(NCFG_HOST_LIST_PREFIX)) == 0) {
				const char *name = words.at[i].text + strlen(NCFG_HOST_LIST_PREFIX);

				if (!ncfg_is_host_list_name(name)) {
					ncfg_diag(ctx, words.at[i].span,
					    "`%s` does not name a host list: after `%s` comes the list's "
					    "name, letters, digits, `-`, `_` and `.`", words.at[i].text,
					    NCFG_HOST_LIST_PREFIX);
					continue;
				}
				(void)ncfg_push_string(ctx, &out->lists, &out->list_count, name);
				continue;
			}
			if (ncfg_station_is_prefix(words.at[i].text)) {
				char prefix[NCFG_STATION_PREFIX_SIZE];

				if (!ncfg_station_prefix_normalize(words.at[i].text, prefix, sizeof(prefix),
				        why, sizeof(why))) {
					ncfg_diag(ctx, words.at[i].span, "%s", why);
					continue;
				}
				(void)ncfg_push_string(ctx, &out->written, &out->written_count, prefix);
				(void)ncfg_push_string(ctx, &out->prefixes, &out->prefix_count, prefix);
				continue;
			}
			station = ncfg_normalize_station(ctx, words.at[i].text, why, sizeof(why));
			if (!station) {
				ncfg_diag(ctx, words.at[i].span, "%s", why);
				continue;
			}
			(void)ncfg_push_string(ctx, &out->written, &out->written_count, station);
			(void)ncfg_push_string_owned(ctx, &out->stations, &out->station_count, station);
		}
		ncfg_words_free(&words);
	}

	/* What was written is kept only beside a list: without one it is the
	 * stations again, and a document naming no list stays what it was. */
	if (out->list_count == 0) {
		ncfg_strings_free(out->written, out->written_count);
		out->written = NULL;
		out->written_count = 0;
	}

	/*
	 * An empty deny list is what every access point without this block already
	 * has, so it means nothing and is accepted in silence. An empty *allow*
	 * list means no station may associate at all, which is a strange thing to
	 * write by accident and a legitimate thing to write on purpose -- so it
	 * compiles, and the planner warns about it.
	 */
	if (policy < 0) {
		goto refused;
	}
	out->policy = policy;
	return 1;

refused:
	ncfg_strings_free(out->stations, out->station_count);
	ncfg_strings_free(out->prefixes, out->prefix_count);
	ncfg_strings_free(out->lists, out->list_count);
	ncfg_strings_free(out->written, out->written_count);
	memset(out, 0, sizeof(*out));
	return 0;
}

/*
 * A host list's name: what follows `@host_list:` in a reference, and the
 * block's label. Kept to the characters an interface or a secret name uses,
 * so a reference cannot be mistaken for anything else in a list of words.
 */
int ncfg_is_host_list_name(const char *name)
{
	size_t at;

	if (!name || !*name || strlen(name) > NCFG_HOST_LIST_NAME_MAX) {
		return 0;
	}
	for (at = 0; name[at]; at++) {
		const char c = name[at];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		    c == '-' || c == '_' || c == '.')) {
			return 0;
		}
	}
	return 1;
}

/*
 * A `host_list` block: a named set of hosts other blocks refer to (10.591).
 *
 *     host_list "office" { mac = ["aa:bb:cc:dd:ee:ff", ...] }
 *
 * Exact addresses, and OUI prefixes `aa:bb:cc:*`. A list is a set, so the order and the repeats are
 * the canonical pass's to remove, and an empty one is accepted: it is a list
 * somebody is about to fill, and the access point naming it says what that
 * means for it.
 */
/*
 * `dns_record "nas.home.lan" { address = ["192.168.1.10"] }` (0303): a name
 * the router's forwarders answer. Lowered beside the host list as the other
 * router-wide list of names; what the record may say is
 * `ncfg_dns_record_check`'s, which the renderer and the backend call too.
 */
int ncfg_lower_dns_record(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_dns_record_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	const char             *why = NULL;
	size_t                  i;

	memset(out, 0, sizeof(*out));
	out->name = ncfg_require_label(ctx, block);
	if (!out->name) {
		return 0;
	}
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t       *item = merged->items[i].item;
		const ncfg_ast_assignment_t *assignment;
		const char                  *key;
		char                       **text = NULL;
		ncfg_optint_t               *number = NULL;
		char                      ***list = NULL;
		size_t                      *count = NULL;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `dns_record`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		key = assignment->key;
		if (strcmp(key, "address") == 0) {
			list = &out->address;
			count = &out->address_count;
		} else if (strcmp(key, "forward") == 0) {
			list = &out->forward;
			count = &out->forward_count;
		} else if (strcmp(key, "cname") == 0) {
			text = &out->cname;
		} else if (strcmp(key, "mx") == 0) {
			text = &out->mx;
		} else if (strcmp(key, "txt") == 0) {
			text = &out->txt;
		} else if (strcmp(key, "srv") == 0) {
			text = &out->srv;
		} else if (strcmp(key, "preference") == 0) {
			number = &out->preference;
		} else if (strcmp(key, "port") == 0) {
			number = &out->port;
		} else if (strcmp(key, "priority") == 0) {
			number = &out->priority;
		} else if (strcmp(key, "weight") == 0) {
			number = &out->weight;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "unknown dns_record key `%s`: address, cname, mx and preference, txt, srv "
			    "with port, priority and weight, and forward", key);
			continue;
		}
		if (text) {
			char *value = ncfg_as_string(ctx, assignment->value);

			if (value) {
				free(*text);
				*text = value;
			}
		} else if (number) {
			int64_t value;

			if (ncfg_as_i64(ctx, assignment->value, &value)) {
				if (value < 0 || value > 65535) {
					ncfg_diag(ctx, assignment->span, "`%s = %lld` is not 0 to 65535", key,
					    (long long)value);
					continue;
				}
				number->has = 1;
				number->value = value;
			}
		} else {
			ncfg_words_t words;
			size_t       at;

			if (!ncfg_as_words(ctx, assignment->value, &words)) {
				ncfg_words_free(&words);
				continue;
			}
			for (at = 0; at < words.count; at++) {
				char **grown = realloc(*list, (*count + 1u) * sizeof(*grown));

				if (!grown) {
					ncfg_lower_oom(ctx);
					break;
				}
				*list = grown;
				(*list)[*count] = strdup(words.at[at].text);
				if (!(*list)[(*count)++]) {
					ncfg_lower_oom(ctx);
				}
			}
			ncfg_words_free(&words);
		}
	}
	ctx->source = merged->source;
	if (!ncfg_dns_record_check(out, &why)) {
		ncfg_diag(ctx, block->span, "dns_record `%s`: %s", out->name,
		    why ? why : "it cannot be served");
		ncfg_dns_record_free(out);
		return 0;
	}
	return 1;
}

/*
 * `block_list "ads" { file = [...]  domain = [...]  allow = [...] }` (0305):
 * names the router's forwarders refuse. Lowered beside the DNS records as the
 * other router-wide list of names; what it may hold is
 * `ncfg_block_list_check`'s. A file is named here and read at apply time,
 * never now: the document holds the configuration, and the file is its
 * contents by reference.
 */
int ncfg_lower_block_list(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_block_list_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	const char             *why = NULL;
	size_t                  i;

	memset(out, 0, sizeof(*out));
	out->name = ncfg_require_label(ctx, block);
	if (!out->name) {
		return 0;
	}
	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t       *item = merged->items[i].item;
		const ncfg_ast_assignment_t *assignment;
		char                      ***list;
		size_t                      *count;
		ncfg_words_t                 words;
		size_t                       at;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `block_list`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "domain") == 0) {
			list = &out->domain;
			count = &out->domain_count;
		} else if (strcmp(assignment->key, "file") == 0) {
			list = &out->file;
			count = &out->file_count;
		} else if (strcmp(assignment->key, "allow") == 0) {
			list = &out->allow;
			count = &out->allow_count;
		} else if (strcmp(assignment->key, "url") == 0) {
			list = &out->url;
			count = &out->url_count;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "unknown block_list key `%s`: domain, file, url and allow", assignment->key);
			continue;
		}
		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			continue;
		}
		for (at = 0; at < words.count; at++) {
			if (!ncfg_push_string(ctx, list, count, words.at[at].text)) {
				break;
			}
		}
		ncfg_words_free(&words);
	}
	ctx->source = merged->source;
	if (!ncfg_block_list_check(out, &why)) {
		ncfg_diag(ctx, block->span, "block_list `%s`: %s", out->name,
		    why ? why : "it cannot be applied");
		ncfg_block_list_free(out);
		return 0;
	}
	return 1;
}

int ncfg_lower_host_list(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_host_list_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	size_t                  i;

	memset(out, 0, sizeof(*out));
	out->name = ncfg_require_label(ctx, block);
	if (!out->name) {
		return 0;
	}
	if (!ncfg_is_host_list_name(out->name)) {
		ncfg_diag(ctx, block->span,
		    "`%s` cannot name a host list: use letters, digits, `-`, `_` and `.`, up to %d",
		    out->name, NCFG_HOST_LIST_NAME_MAX);
		free(out->name);
		out->name = NULL;
		return 0;
	}

	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t       *item = merged->items[i].item;
		const ncfg_ast_assignment_t *assignment;
		ncfg_words_t                 words;
		size_t                       at;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `host_list`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		/* The hosts' addresses (10.1005), each in the kernel's spelling. */
		if (strcmp(assignment->key, "address") == 0) {
			if (!ncfg_as_words(ctx, assignment->value, &words)) {
				ncfg_words_free(&words);
				continue;
			}
			for (at = 0; at < words.count; at++) {
				char why[NCFG_ERROR_MAX];
				char normal[NCFG_ADDRESS_MAX];

				if (!ncfg_address_canonical(words.at[at].text, normal, sizeof(normal), why,
				        sizeof(why))) {
					ncfg_diag(ctx, words.at[at].span, "`%s` is not an address or a network: %s",
					    words.at[at].text, why);
					continue;
				}
				if (!ncfg_has_string(out->addresses, out->address_count, normal)) {
					(void)ncfg_push_string(ctx, &out->addresses, &out->address_count, normal);
				}
			}
			ncfg_words_free(&words);
			continue;
		}
		/* Files of more addresses (10.1017), and the digest each is pinned to. */
		if (strcmp(assignment->key, "file") == 0 || strcmp(assignment->key, "sha256") == 0) {
			const int pin = assignment->key[0] == 's';

			if (!ncfg_as_words(ctx, assignment->value, &words)) {
				ncfg_words_free(&words);
				continue;
			}
			for (at = 0; at < words.count; at++) {
				const char *text = words.at[at].text;

				if (pin ? !ncfg_host_list_sha256_valid(text) : text[0] != '/') {
					ncfg_diag(ctx, words.at[at].span, pin
					    ? "`%s` is not a sha256: 64 lowercase hex digits, or \"\" for a "
					      "file not pinned"
					    : "`%s` is not an absolute path", text);
					continue;
				}
				(void)ncfg_push_string(ctx, pin ? &out->file_sha256 : &out->file,
				    pin ? &out->file_sha256_count : &out->file_count, text);
			}
			ncfg_words_free(&words);
			continue;
		}
		if (strcmp(assignment->key, "mac") != 0) {
			ncfg_diag(ctx, assignment->span,
			    "unknown host_list key `%s`: a host list holds `mac` addresses, `address` "
			    "networks and the `file`s more are read from, each pinned by `sha256`",
			    assignment->key);
			continue;
		}
		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			continue;
		}
		for (at = 0; at < words.count; at++) {
			char  why[NCFG_ERROR_MAX];
			char *mac;

			if (ncfg_station_is_prefix(words.at[at].text)) {
				char prefix[NCFG_STATION_PREFIX_SIZE];

				if (!ncfg_station_prefix_normalize(words.at[at].text, prefix, sizeof(prefix),
				        why, sizeof(why))) {
					ncfg_diag(ctx, words.at[at].span, "%s", why);
					continue;
				}
				(void)ncfg_push_string(ctx, &out->mac, &out->mac_count, prefix);
				continue;
			}
			mac = ncfg_normalize_station(ctx, words.at[at].text, why, sizeof(why));
			if (!mac) {
				ncfg_diag(ctx, words.at[at].span, "%s", why);
				continue;
			}
			(void)ncfg_push_string_owned(ctx, &out->mac, &out->mac_count, mac);
		}
		ncfg_words_free(&words);
	}
	ctx->source = merged->source;
	if (out->file_sha256_count > out->file_count) {
		ncfg_diag(ctx, block->span,
		    "host_list `%s` pins %zu files by `sha256` and reads %zu: each digest is the "
		    "file at its position", out->name, out->file_sha256_count, out->file_count);
	}
	return 1;
}

/*
 * The channel and the band, which only mean anything together.
 *
 * Each key is already checked alone: `band` is one of a closed set, and
 * `channel` is a number. The pair was checked nowhere until 0222, so
 * `band = "2.4"` with `channel = 36` compiled, planned, and failed at
 * `ncfg apply` with the interface already up. It also kept the example gate
 * blind, because that gate compiles each block and a render-time refusal is
 * invisible to it.
 */
static int check_channel_in_band(ncfg_lower_ctx_t *ctx, const ncfg_access_point_t *access_point,
    ncfg_span_t channel_span)
{
	const char *band;

	if (!access_point->channel.has) {
		return 1;
	}
	/*
	 * The model's, not a copy. These two were private statics here until the
	 * rule moved: the compiler needed it, could not include a backend header
	 * to get it, and so grew its own -- which is exactly the second
	 * implementation `hostapd.h` had a paragraph warning against, arriving
	 * from the direction that paragraph was not watching.
	 */
	band = ncfg_access_point_effective_band(access_point->band, &access_point->channel);
	if (!band) {
		/* A band this build cannot render, which `ncfg_lower_band` accepted on
		 * purpose so that the renderer can say so in its own words. */
		return 1;
	}
	if (ncfg_channel_in_band(band, access_point->channel.value)) {
		return 1;
	}
	ncfg_diag(ctx, channel_span, "channel %lld is not in the %s GHz band: %s",
	    (long long)access_point->channel.value, band,
	    access_point->band
	        ? "2.4 GHz is channels 1-14, 5 GHz is 36-177 and 6 GHz is 1, 5, 9 and so on to "
	          "233; without `band` the number says which of the first two"
	        : "2.4 GHz is channels 1-14 and 5 GHz is 36-177");
	return 0;
}

/* Whether a band the model worked out has 80 and 160 MHz, which is every one
 * but 2.4; NULL is not a band, and not this check's to judge. */
static int is_wide(const char *band)
{
	return !band || strcmp(band, "2.4") != 0;
}

/* Every list an access control block holds. */
static void access_control_lists_free(ncfg_access_control_t *acl)
{
	ncfg_strings_free(acl->stations, acl->station_count);
	ncfg_strings_free(acl->prefixes, acl->prefix_count);
	ncfg_strings_free(acl->lists, acl->list_count);
	ncfg_strings_free(acl->written, acl->written_count);
	memset(acl, 0, sizeof(*acl));
}

static void access_point_free(ncfg_access_point_t *access_point)
{
	free(access_point->id);
	free(access_point->device);
	free(access_point->band);
	free(access_point->regdom);
	free(access_point->mobility_domain);
	if (access_point->roaming_key) {
		free(access_point->roaming_key->name);
		free(access_point->roaming_key);
	}
	for (size_t key = 0; key < access_point->key_count; key++) {
		free(access_point->keys[key].name);
		free(access_point->keys[key].passphrase.name);
		free(access_point->keys[key].zone);
	}
	free(access_point->keys);
	ncfg_security_free(&access_point->security);
	if (access_point->access_control) {
		access_control_lists_free(access_point->access_control);
		free(access_point->access_control);
	}
	{
		size_t at;

		for (at = 0; at < access_point->neighbour_count; at++) {
			free(access_point->neighbours[at].bssid);
		}
		free(access_point->neighbours);
	}
	free(access_point->steering);
	memset(access_point, 0, sizeof(*access_point));
}

int ncfg_can_roam_fast(const ncfg_access_point_t *point)
{
	if (point->security.kind == NCFG_SECURITY_RADIUS) {
		return point->roaming_key != NULL;
	}
	return point->security.kind == NCFG_SECURITY_PSK &&
	    ((point->security.psk.proto != NCFG_PSK_PROTO_WPA3 &&
	         !(point->band && strcmp(point->band, "6") == 0)) || point->roaming_key);
}

int ncfg_roaming_key_serves(const ncfg_access_point_t *point)
{
	return ncfg_access_point_roams_logins(point) || (point->fast_roaming &&
	    point->security.kind == NCFG_SECURITY_PSK &&
	    point->security.psk.proto != NCFG_PSK_PROTO_WPA2);
}

int ncfg_is_mobility_domain(const char *text)
{
	size_t at;

	if (strlen(text) != 4u) {
		return 0;
	}
	for (at = 0u; at < 4u; at++) {
		if (!isxdigit((unsigned char)text[at])) {
			return 0;
		}
	}
	return 1;
}

/*
 * Where the button can work (10.1183). What it hands over is a WPA2 passphrase: hostapd turns
 * it off where the network has none, or hides its name, and says so in its log alone.
 */
static int check_join_button(ncfg_lower_ctx_t *ctx, const ncfg_access_point_t *point,
    ncfg_span_t span)
{
	const char *key_mgmt = ncfg_access_point_key_mgmt(point);

	if (point->security.kind != NCFG_SECURITY_PSK || !key_mgmt || !strstr(key_mgmt, "WPA-PSK")) {
		ncfg_diag(ctx, span,
		    "access point `%s` lets a device join by its button, which hands over a WPA2 "
		    "passphrase, and it takes none: give its `wifi` block a `psk`, not `proto = "
		    "\"wpa3\"` and not on 6 GHz, or remove `join_button`", point->id);
		return 0;
	}
	if (point->hidden) {
		ncfg_diag(ctx, span,
		    "access point `%s` lets a device join by its button and hides its name, so the "
		    "device would not find it: remove `hidden` or `join_button`", point->id);
		return 0;
	}
	return 1;
}

/*
 * Fast roaming only where it can be offered, refused by name everywhere else.
 *
 * **FT-PSK needs nothing shared**, because each access point derives the keys
 * from the passphrase by itself (hostapd's `ft_psk_generate_local`): two
 * machines running one network need only the configuration. WPA3's SAE has no
 * such derivation -- its keys come out of each association, so another access
 * point has to be handed them over the LAN, under a `roaming_key` they share
 * (FT-SAE). Without one, transition mode roams its WPA2 clients fast and an
 * SAE client associates as it always did, and WPA3 alone is refused: it would
 * be fast roaming offered to nobody. An open or OWE network has no passphrase
 * to derive from.
 *
 * **A `radius` network's keys come out of each login**, so they are handed over under a
 * `roaming_key` as well (FT-EAP, 10.1211). A `login` network's is refused: its server is on
 * this machine, so a login per access point costs little, and a key handed on would let
 * somebody back in whose login has been taken away.
 *
 * A `roaming_key` where it carries nothing is refused for the reason a stray
 * mobility domain is: without fast roaming, or on WPA2 alone, where FT-PSK
 * needs no key, it is a setting that would do nothing.
 *
 * A mobility domain without fast roaming is refused rather than ignored: it is
 * a number somebody copied from another vendor's access point to make roaming
 * work, and silently doing nothing with it is the one answer that leaves them
 * wondering why it does not.
 */
static int check_fast_roaming(ncfg_lower_ctx_t *ctx, const ncfg_access_point_t *point,
    ncfg_span_t roaming_span, ncfg_span_t domain_span, ncfg_span_t key_span)
{
	if (point->roaming_key && !ncfg_roaming_key_serves(point)) {
		ncfg_diag(ctx, key_span,
		    "access point `%s` names a `roaming_key` it would not use: the key carries "
		    "WPA3 clients' keys between access points for fast roaming, so it needs "
		    "`fast_roaming = true` and a `proto` with WPA3 in it, or `radius` -- WPA2 clients "
		    "roam fast without one", point->id);
		return 0;
	}
	if (point->mobility_domain && !point->fast_roaming) {
		ncfg_diag(ctx, domain_span,
		    "access point `%s` names a mobility domain without `fast_roaming = true`; the "
		    "domain is what fast roaming advertises and means nothing on its own",
		    point->id);
		return 0;
	}
	if (!point->fast_roaming) {
		return 1;
	}
	if (point->security.kind == NCFG_SECURITY_LOGIN) {
		ncfg_diag(ctx, roaming_span,
		    "access point `%s` asks for fast roaming on a network with a `login`: each access "
		    "point checks a login itself, in a moment, and one handed on between them would "
		    "still work after it was taken away. Remove `fast_roaming`", point->id);
		return 0;
	}
	if (point->security.kind != NCFG_SECURITY_PSK && point->security.kind != NCFG_SECURITY_RADIUS) {
		ncfg_diag(ctx, roaming_span,
		    "access point `%s` asks for fast roaming on a network with no passphrase; it "
		    "is built for `psk` networks, where each access point derives the roaming "
		    "keys from the passphrase, and for `radius` ones", point->id);
		return 0;
	}
	if (!ncfg_can_roam_fast(point) && point->security.kind == NCFG_SECURITY_RADIUS) {
		ncfg_diag(ctx, roaming_span,
		    "access point `%s` asks for fast roaming on a `radius` network with no "
		    "`roaming_key`: the keys come out of each login, so the access points hand them to "
		    "each other over the LAN under a key they share. Add `roaming_key = "
		    "\"@secret:NAME\"`, the same on every access point of the network", point->id);
		return 0;
	}
	if (!ncfg_can_roam_fast(point)) {
		ncfg_diag(ctx, roaming_span,
		    "access point `%s` asks for fast roaming on WPA3 alone, which 6 GHz is, with no "
		    "`roaming_key`: SAE's keys come out of each association, so the access points "
		    "hand them to each other over the LAN under a key they share. Add "
		    "`roaming_key = \"@secret:NAME\"`, the same on every access point of the "
		    "network", point->id);
		return 0;
	}
	return 1;
}

/*
 * `steering { signal = -75  band = true }` (10.595 item 2). A block that
 * turns neither on would be steering that does nothing, so it is refused, as
 * is a second one.
 */
static int key_order(const void *left, const void *right)
{
	return strcmp(((const ncfg_access_point_key_t *)left)->name,
	    ((const ncfg_access_point_key_t *)right)->name);
}

/*
 * One `key "NAME" { passphrase = "@secret:..."; zone = "Z" }` (10.935): a
 * password of the access point's own, by a name hostapd reports per station.
 * The name is a slot's alphabet, since it goes into hostapd's file as
 * `keyid=` and back out of its replies; the zone is checked once the zones
 * are lowered.
 */
static void lower_access_point_key(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_access_point_t *access_point)
{
	ncfg_access_point_key_t key;
	ncfg_access_point_key_t *slot;
	size_t                   at;
	int                      have_passphrase = 0;

	memset(&key, 0, sizeof(key));
	if (!block->label || !ncfg_firewall_slot_name_valid(block->label)) {
		ncfg_diag(ctx, block->span,
		    "a key's name is a letter, then letters, digits, - and _, %u at most: `key "
		    "\"kids\" { ... }`", (unsigned)NCFG_FIREWALL_SLOT_NAME_MAX);
		return;
	}
	for (at = 0; at < access_point->key_count; at++) {
		if (strcmp(access_point->keys[at].name, block->label) == 0) {
			ncfg_diag(ctx, block->span, "access point `%s` has two keys named `%s`",
			    access_point->id, block->label);
			return;
		}
	}
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `key`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "passphrase") == 0) {
			ncfg_secret_ref_t secret;

			memset(&secret, 0, sizeof(secret));
			if (ncfg_as_secret(ctx, assignment->value, &secret)) {
				free(key.passphrase.name);
				key.passphrase = secret;
				have_passphrase = 1;
			}
		} else if (strcmp(assignment->key, "zone") == 0) {
			char *text = ncfg_as_string(ctx, assignment->value);

			if (text) {
				free(key.zone);
				key.zone = text;
			}
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a key's: one of passphrase, zone", assignment->key);
		}
	}
	if (!have_passphrase) {
		ncfg_diag(ctx, block->span,
		    "key `%s` has no passphrase: `passphrase = \"@secret:NAME\"`", block->label);
		free(key.zone);
		return;
	}
	key.name = ncfg_dup(ctx, block->label);
	slot = ncfg_push(ctx, &access_point->keys, &access_point->key_count, sizeof(*slot));
	if (!key.name || !slot) {
		free(key.name);
		free(key.passphrase.name);
		free(key.zone);
		return;
	}
	*slot = key;
}

static void lower_steering(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_access_point_t *access_point)
{
	ncfg_steering_t steering;
	size_t          at;
	int             flag;
	int64_t         value;

	memset(&steering, 0, sizeof(steering));
	if (access_point->steering) {
		ncfg_diag(ctx, block->span, "access point `%s` has a second `steering` block",
		    access_point->id);
		return;
	}
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t       *item = block->items.at[at];
		const ncfg_ast_assignment_t *assignment;

		if (item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `steering`",
			    item->as.block.head);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "signal") == 0) {
			if (!ncfg_as_i64(ctx, assignment->value, &value)) {
				continue;
			}
			if (ncfg_roam_signal_in_range(value)) {
				steering.signal.has = 1;
				steering.signal.value = value;
			} else {
				ncfg_diag(ctx, assignment->span,
				    "`%lld` is not a signal strength: dBm, negative, and between %d and "
				    "%d; -75 is a station about to lose its link", (long long)value,
				    NCFG_ROAM_SIGNAL_MIN, NCFG_ROAM_SIGNAL_MAX);
			}
		} else if (strcmp(assignment->key, "band") == 0) {
			if (ncfg_as_bool(ctx, assignment->value, &flag)) {
				steering.band = flag;
			}
		} else {
			ncfg_diag(ctx, assignment->span, "unknown steering key `%s`: signal and band",
			    assignment->key);
		}
	}
	if (!steering.signal.has && !steering.band) {
		ncfg_diag(ctx, block->span,
		    "access point `%s` has a `steering` block that moves nobody: set `signal = -75`, "
		    "`band = true`, or both", access_point->id);
		return;
	}
	access_point->steering = malloc(sizeof(*access_point->steering));
	if (!access_point->steering) {
		ncfg_lower_oom(ctx);
		return;
	}
	*access_point->steering = steering;
}

/*
 * `neighbour "aa:bb:cc:dd:ee:ff" { channel = 36 }`: an access point of the same
 * network on another machine (10.595). The channel decides the operating class
 * a neighbour report carries, so it is required; a second block for one BSSID
 * is refused rather than merged.
 */
static void lower_neighbour(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_access_point_t *access_point)
{
	char              bssid[NCFG_STATION_ADDRESS_SIZE];
	char              why[NCFG_ERROR_MAX];
	ncfg_neighbour_t  one;
	ncfg_neighbour_t *grown;
	size_t            at;

	memset(&one, 0, sizeof(one));
	if (!block->label ||
	    !ncfg_station_address_normalize(block->label, bssid, sizeof(bssid), why, sizeof(why))) {
		ncfg_diag(ctx, block->span, "a `neighbour` is named by its BSSID: %s",
		    block->label ? why : "this one has no label");
		return;
	}
	for (at = 0; at < block->items.count; at++) {
		const ncfg_ast_item_t *item = block->items.at[at];

		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT &&
		    strcmp(item->as.assignment.key, "channel") == 0) {
			ncfg_as_narrow_opt(ctx, item->as.assignment.value, 255, &one.channel);
		} else if (item->kind == NCFG_AST_ITEM_ASSIGNMENT || item->kind == NCFG_AST_ITEM_BLOCK) {
			ncfg_diag(ctx, item->kind == NCFG_AST_ITEM_BLOCK ? item->as.block.span
			                                                 : item->as.assignment.span,
			    "a `neighbour` takes `channel` and nothing else");
		}
	}
	if (!one.channel.has) {
		ncfg_diag(ctx, block->span,
		    "neighbour `%s` needs its `channel`: a neighbour report says where to look", bssid);
		return;
	}
	if (ncfg_neighbour_class(one.channel.value) == 0) {
		ncfg_diag(ctx, block->span,
		    "neighbour `%s` is on channel %lld, which is not a 2.4 or 5 GHz channel a "
		    "neighbour report can name", bssid, (long long)one.channel.value);
		return;
	}
	for (at = 0; at < access_point->neighbour_count; at++) {
		if (strcmp(access_point->neighbours[at].bssid, bssid) == 0) {
			ncfg_diag(ctx, block->span, "neighbour `%s` is declared twice", bssid);
			return;
		}
	}
	one.bssid = ncfg_dup(ctx, bssid);
	grown = one.bssid ? realloc(access_point->neighbours,
	    (access_point->neighbour_count + 1u) * sizeof(*grown)) : NULL;
	if (!grown) {
		free(one.bssid);
		ncfg_lower_oom(ctx);
		return;
	}
	access_point->neighbours = grown;
	access_point->neighbours[access_point->neighbour_count++] = one;
}

int ncfg_lower_access_point(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_access_point_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	ncfg_access_point_t     access_point;
	ncfg_span_t             channel_span = block->span;
	ncfg_span_t             roaming_span = block->span;
	ncfg_span_t             button_span = block->span;
	ncfg_span_t             domain_span = block->span;
	ncfg_span_t             key_span = block->span;
	ncfg_span_t             neighbour_span = block->span;
	ncfg_span_t             steering_span = block->span;
	ncfg_span_t             keys_span = block->span;
	ncfg_span_t             width_span = block->span;
	const char             *why = NULL;
	int                     security_seen = 0;
	size_t                  i;

	memset(&access_point, 0, sizeof(access_point));
	access_point.id = ncfg_require_label(ctx, block);
	if (!access_point.id) {
		return 0;
	}
	if (!ncfg_ssid_from_bytes(block->label, block->label_length, &access_point.ssid, &why)) {
		ncfg_diag(ctx, block->span, "`%s` cannot be a network name: %s", block->label, why);
		access_point_free(&access_point);
		return 0;
	}
	access_point.security.kind = NCFG_SECURITY_OPEN;

	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t *item = merged->items[i].item;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT) {
			const ncfg_ast_assignment_t *assignment = &item->as.assignment;
			const char                  *key = assignment->key;
			int                          flag;

			if (strcmp(key, "device") == 0) {
				free(access_point.device);
				access_point.device = ncfg_as_interface_name(ctx, assignment->value);
			} else if (strcmp(key, "channel") == 0) {
				channel_span = assignment->span;
				ncfg_as_narrow_opt(ctx, assignment->value, 65535, &access_point.channel);
			} else if (strcmp(key, "band") == 0) {
				ncfg_lower_band(ctx, &access_point.band, assignment);
			} else if (strcmp(key, "regdom") == 0) {
				ncfg_lower_regdom(ctx, &access_point.regdom, assignment);
			} else if (strcmp(key, "hidden") == 0) {
				/* Not a security measure and not documented as one: it stops
				 * the network appearing in a list and makes every client that
				 * knows it broadcast the name while probing. */
				if (ncfg_as_bool(ctx, assignment->value, &flag)) {
					access_point.hidden = flag;
				}
			} else if (strcmp(key, "wds") == 0) {
				if (ncfg_as_bool(ctx, assignment->value, &flag)) {
					access_point.wds = flag;
				}
			} else if (strcmp(key, "width") == 0) {
				int64_t width;

				if (ncfg_as_i64(ctx, assignment->value, &width)) {
					if (width == 20 || width == 40 || width == 80 || width == 160) {
						access_point.width.has = 1;
						access_point.width.value = width;
						width_span = assignment->span;
					} else {
						ncfg_diag(ctx, assignment->span,
						    "`width = %lld` is not a channel width this build gives an "
						    "access point: 20, 40, 80 or 160 (MHz)", (long long)width);
					}
				}
			} else if (strcmp(key, "neighbour_reports") == 0) {
				if (ncfg_as_bool(ctx, assignment->value, &flag)) {
					access_point.neighbour_reports = flag;
				}
			} else if (strcmp(key, "isolate_stations") == 0) {
				if (ncfg_as_bool(ctx, assignment->value, &flag)) {
					access_point.isolate_stations = flag;
				}
			} else if (strcmp(key, "join_button") == 0) {
				button_span = assignment->span;
				if (ncfg_as_bool(ctx, assignment->value, &flag)) {
					access_point.join_button = flag;
				}
			} else if (strcmp(key, "roaming_key") == 0) {
				ncfg_secret_ref_t secret;

				key_span = assignment->span;
				memset(&secret, 0, sizeof(secret));
				if (!ncfg_as_secret(ctx, assignment->value, &secret)) {
					continue;
				}
				if (!access_point.roaming_key) {
					access_point.roaming_key = calloc(1, sizeof(*access_point.roaming_key));
					if (!access_point.roaming_key) {
						ncfg_lower_oom(ctx);
						free(secret.name);
						continue;
					}
				}
				free(access_point.roaming_key->name);
				*access_point.roaming_key = secret;
			} else if (strcmp(key, "fast_roaming") == 0) {
				roaming_span = assignment->span;
				if (ncfg_as_bool(ctx, assignment->value, &flag)) {
					access_point.fast_roaming = flag;
				}
			} else if (strcmp(key, "mobility_domain") == 0) {
				char *text = ncfg_as_string(ctx, assignment->value);

				domain_span = assignment->span;
				if (!text) {
					continue;
				}
				if (!ncfg_is_mobility_domain(text)) {
					ncfg_diag(ctx, assignment->span,
					    "`%s` is not a mobility domain: it is four hex digits, such as "
					    "`4f2a`, and every access point of the network names the same one",
					    text);
					free(text);
					continue;
				}
				free(access_point.mobility_domain);
				access_point.mobility_domain = text;
			} else if (strcmp(key, "ssid") == 0) {
				char *text = ncfg_as_string(ctx, assignment->value);

				if (!text) {
					continue;
				}
				if (!ncfg_ssid_from_hex(text, &access_point.ssid, &why)) {
					ncfg_diag(ctx, assignment->span, "`%s` is not a usable ssid: %s", text,
					    why);
				}
				free(text);
			} else {
				ncfg_diag(ctx, assignment->span, "unknown access_point key `%s`", key);
			}
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_BLOCK) {
			continue;
		}
		if (strcmp(item->as.block.head, "wifi") == 0) {
			ncfg_security_t security;

			/* An access point's security is the same shape as a station's, so
			 * it is parsed by the same code -- with no network behind it,
			 * since the keys that only mean something to a client have nowhere
			 * to go here. */
			security_seen = 1;
			if (ncfg_lower_wifi_block(ctx, &item->as.block, NULL, &security)) {
				ncfg_security_free(&access_point.security);
				access_point.security = security;
			}
		} else if (strcmp(item->as.block.head, "neighbour") == 0) {
			neighbour_span = item->as.block.span;
			lower_neighbour(ctx, &item->as.block, &access_point);
		} else if (strcmp(item->as.block.head, "key") == 0) {
			keys_span = item->as.block.span;
			lower_access_point_key(ctx, &item->as.block, &access_point);
		} else if (strcmp(item->as.block.head, "steering") == 0) {
			steering_span = item->as.block.span;
			lower_steering(ctx, &item->as.block, &access_point);
		} else if (strcmp(item->as.block.head, "access_control") == 0) {
			ncfg_access_control_t acl;

			if (!lower_access_control(ctx, &item->as.block, &acl)) {
				continue;
			}
			/* A second block replacing the first would be the deny list
			 * that quietly does nothing, which one block's two lists are
			 * refused for. */
			if (access_point.access_control) {
				ncfg_diag(ctx, item->as.block.span,
				    "access point `%s` has a second `access_control` block: put its "
				    "stations in the first", access_point.id);
				access_control_lists_free(&acl);
				continue;
			}
			access_point.access_control = calloc(1, sizeof(*access_point.access_control));
			if (!access_point.access_control) {
				ncfg_lower_oom(ctx);
				access_control_lists_free(&acl);
				continue;
			}
			*access_point.access_control = acl;
		} else {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `access_point`",
			    item->as.block.head);
		}
	}

	/* A declared neighbour is given to hostapd only through its neighbour
	 * reports, so a list with them off is a list that does nothing. */
	if (access_point.neighbour_count && !access_point.neighbour_reports) {
		ncfg_diag(ctx, neighbour_span,
		    "access point `%s` declares neighbours with `neighbour_reports` off, so no "
		    "station would be told about them: set `neighbour_reports = true`",
		    access_point.id);
		access_point_free(&access_point);
		return 0;
	}
	if (!access_point.device) {
		ncfg_diag(ctx, block->span,
		    "access point `%s` does not say which radio runs it: add `device = \"wlan0\"`; "
		    "unlike a `network`, an access point is one radio", access_point.id);
		goto refused;
	}
	if (!security_seen) {
		ncfg_diag(ctx, block->span,
		    "access point `%s` has no `wifi` block, so it would be open: add "
		    "`wifi { psk = \"@secret:NAME\" }`, or `wifi { open = true }`", access_point.id);
		goto refused;
	}
	/* The targets are the neighbour list: with no reports there is nowhere a
	 * station can be told to go. */
	if (access_point.steering && !access_point.neighbour_reports) {
		ncfg_diag(ctx, steering_span,
		    "access point `%s` steers stations with `neighbour_reports` off, so there is "
		    "nowhere to send them: set `neighbour_reports = true`", access_point.id);
		goto refused;
	}
	if (!check_channel_in_band(ctx, &access_point, channel_span)) {
		goto refused;
	}
	if (access_point.join_button && !check_join_button(ctx, &access_point, button_span)) {
		goto refused;
	}
	if (access_point.band && strcmp(access_point.band, "6") == 0 &&
	    (access_point.security.kind == NCFG_SECURITY_OPEN ||
	        (access_point.security.kind == NCFG_SECURITY_PSK &&
	            access_point.security.psk.proto == NCFG_PSK_PROTO_WPA2))) {
		ncfg_diag(ctx, block->span,
		    "access point `%s` is on 6 GHz, which has no open network and no WPA2: give its "
		    "`wifi` block a `psk`, which is WPA3 there, or `owe = true`, or a `login` or "
		    "`radius` block", access_point.id);
		goto refused;
	}
	/* 80 and 160 MHz exist only above 2.4 GHz (10.598, 10.599); the band is known here, from
	 * `band` or the channel, or it is 2.4 by default. */
	if (access_point.width.has && access_point.width.value >= 80 &&
	    !is_wide(ncfg_access_point_effective_band(access_point.band, &access_point.channel))) {
		ncfg_diag(ctx, width_span,
		    "access point `%s` asks for `width = %lld` on 2.4 GHz, and %lld MHz is a 5 GHz "
		    "width: set `band = \"5\"`, or a 5 GHz `channel`, or a narrower width",
		    access_point.id, (long long)access_point.width.value,
		    (long long)access_point.width.value);
		goto refused;
	}
	if (!check_fast_roaming(ctx, &access_point, roaming_span, domain_span, key_span)) {
		goto refused;
	}
	/* 10.949: hostapd names each VLAN's interface `<radio>.<id>`, and a
	 * kernel name is 15 bytes; one that would not fit is refused here
	 * rather than failing the start. */
	if (ncfg_security_is_enterprise(&access_point.security) && access_point.device) {
		const ncfg_radius_config_t *radius = &access_point.security.radius;

		for (i = 0; i < radius->vlan_count; i++) {
			char name[64];

			if ((size_t)snprintf(name, sizeof(name), "%s.%lld", access_point.device,
			        (long long)radius->vlans[i].id) > 15u) {
				ncfg_diag(ctx, block->span,
				    "access point `%s` puts VLAN %lld on `%s`, a name longer than the "
				    "kernel's 15 bytes: name the radio more shortly",
				    access_point.id, (long long)radius->vlans[i].id, name);
				goto refused;
			}
		}
	}
	/* Per-key passwords are WPA2's (10.935): hostapd's key file is read for
	 * WPA-PSK only, and a station offered SAE beside it would try SAE first,
	 * with the network's one password, and fail with its own. */
	if (access_point.key_count && (access_point.security.kind != NCFG_SECURITY_PSK ||
	        access_point.security.psk.proto != NCFG_PSK_PROTO_WPA2)) {
		ncfg_diag(ctx, keys_span,
		    "access point `%s` has keys of its own, which are WPA2's: give its `wifi` "
		    "block `psk = ...` and `proto = \"wpa2\"`. A station offered WPA3 beside them "
		    "would try SAE with the network's password and fail with its own key",
		    access_point.id);
		goto refused;
	}
	if (access_point.key_count > 1u) {
		qsort(access_point.keys, access_point.key_count, sizeof(*access_point.keys),
		    key_order);
	}
	*out = access_point;
	return 1;

refused:
	access_point_free(&access_point);
	return 0;
}

static void mesh_free(ncfg_mesh_t *mesh)
{
	free(mesh->id);
	free(mesh->device);
	free(mesh->band);
	ncfg_security_free(&mesh->security);
	memset(mesh, 0, sizeof(*mesh));
}

/*
 * A `mesh` block: an 802.11s mesh one radio joins (10.588).
 *
 * Shaped like `access_point`, deliberately -- a device, a channel, a band, and
 * the same `wifi` block parsed by the same code -- because it is the same kind
 * of thing: what one radio offers rather than a network any radio may join.
 * What differs is refused here by name rather than accepted and ignored:
 *
 *   * **the channel is required**, since mesh points meet on the channel they
 *     were given and do not search for one another;
 *   * **security is SAE or none**: 802.11s authenticates peers with SAE alone,
 *     so a WPA2-only `psk`, OWE and EAP have no meaning in a mesh.
 */
int ncfg_lower_mesh(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged, ncfg_mesh_t *out)
{
	const ncfg_ast_block_t *block = merged->block;
	ncfg_mesh_t             mesh;
	ncfg_span_t             channel_span = block->span;
	const char             *why = NULL;
	const char             *band;
	int                     security_seen = 0;
	size_t                  i;

	memset(&mesh, 0, sizeof(mesh));
	mesh.id = ncfg_require_label(ctx, block);
	if (!mesh.id) {
		return 0;
	}
	if (!ncfg_ssid_from_bytes(block->label, block->label_length, &mesh.mesh_id, &why)) {
		ncfg_diag(ctx, block->span, "`%s` cannot be a mesh ID: %s", block->label, why);
		mesh_free(&mesh);
		return 0;
	}
	mesh.security.kind = NCFG_SECURITY_OPEN;

	for (i = 0; i < merged->item_count; i++) {
		const ncfg_ast_item_t *item = merged->items[i].item;

		ctx->source = merged->items[i].source;
		if (item->kind == NCFG_AST_ITEM_ASSIGNMENT) {
			const ncfg_ast_assignment_t *assignment = &item->as.assignment;
			const char                  *key = assignment->key;

			if (strcmp(key, "device") == 0) {
				free(mesh.device);
				mesh.device = ncfg_as_interface_name(ctx, assignment->value);
			} else if (strcmp(key, "channel") == 0) {
				channel_span = assignment->span;
				ncfg_as_narrow_opt(ctx, assignment->value, 65535, &mesh.channel);
			} else if (strcmp(key, "band") == 0) {
				ncfg_lower_band(ctx, &mesh.band, assignment);
			} else {
				ncfg_diag(ctx, assignment->span, "unknown mesh key `%s`", key);
			}
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_BLOCK) {
			continue;
		}
		if (strcmp(item->as.block.head, "wifi") == 0) {
			ncfg_security_t security;

			security_seen = 1;
			if (ncfg_lower_wifi_block(ctx, &item->as.block, NULL, &security)) {
				ncfg_security_free(&mesh.security);
				mesh.security = security;
			}
		} else {
			ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `mesh`",
			    item->as.block.head);
		}
	}

	if (!mesh.device) {
		ncfg_diag(ctx, block->span,
		    "mesh `%s` does not say which radio joins it: add `device = \"wlan1\"`; the "
		    "radio is given to the mesh and does nothing else", mesh.id);
		goto refused;
	}
	if (!mesh.channel.has) {
		ncfg_diag(ctx, block->span,
		    "mesh `%s` has no `channel`: every node of a mesh is told the same one, because "
		    "mesh points meet on it rather than searching for each other", mesh.id);
		goto refused;
	}
	if (!security_seen) {
		ncfg_diag(ctx, block->span,
		    "mesh `%s` has no `wifi` block, so it would be open: add "
		    "`wifi { psk = \"@secret:NAME\" }`, or `wifi { open = true }`", mesh.id);
		goto refused;
	}
	if (mesh.security.kind == NCFG_SECURITY_PSK &&
	    mesh.security.psk.proto == NCFG_PSK_PROTO_WPA2) {
		ncfg_diag(ctx, block->span,
		    "mesh `%s` asks for WPA2, and a mesh authenticates its peers with SAE alone: "
		    "drop `proto` and the passphrase is used as the SAE password", mesh.id);
		goto refused;
	}
	if (mesh.security.kind != NCFG_SECURITY_PSK && mesh.security.kind != NCFG_SECURITY_OPEN) {
		ncfg_diag(ctx, block->span,
		    "mesh `%s` asks for security a mesh does not have: 802.11s offers SAE (`psk`) "
		    "or nothing (`open = true`)", mesh.id);
		goto refused;
	}
	/* Said as what it is: a mesh's `psk` is a SAE password, so the document
	 * records WPA3 rather than the transition mode a station's `psk` defaults
	 * to, which no mesh peer would negotiate. */
	if (mesh.security.kind == NCFG_SECURITY_PSK) {
		mesh.security.psk.proto = NCFG_PSK_PROTO_WPA3;
	}
	if (mesh.band && strcmp(mesh.band, "6") == 0) {
		ncfg_diag(ctx, channel_span, "mesh `%s` is on 6 GHz, where netcfgd runs access points "
		    "and no mesh: use 2.4 or 5", mesh.id);
		goto refused;
	}
	band = ncfg_access_point_effective_band(mesh.band, &mesh.channel);
	if (band && !ncfg_channel_in_band(band, mesh.channel.value)) {
		ncfg_diag(ctx, channel_span, "channel %lld is not in the %s GHz band",
		    (long long)mesh.channel.value, band);
		goto refused;
	}
	*out = mesh;
	return 1;

refused:
	mesh_free(&mesh);
	return 0;
}
