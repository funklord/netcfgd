/*
 * render_link.c -- interfaces and wireless networks, as configuration text.
 *
 * The two are one file because they share three things and must go on sharing
 * them. A `network` block takes the same `config`, `routes` and `dns` keys an
 * interface does -- that is how a machine says "on this SSID, use this static
 * address and this resolver" -- and the parser shares `WifiKeys` between a
 * wired port's `dot1x` and a network's EAP, so the eight keys are one function
 * here for the same reason.
 *
 * **The network side used to render none of the first three**, and that is the
 * defect this arrangement exists to prevent rather than a tidiness argument: a
 * profile that lost them brought the machine back on DHCP against the wrong
 * nameserver, which looks like a working network right up until something
 * internal fails to resolve. Writing a second copy is how the two would come
 * to disagree about what `slaac` spells.
 */
#include "lower_internal.h"
#include "render_private.h"

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/value.h"

#include <stdio.h>
#include <string.h>

/* The same words on both sides, from `netcfgd-model/src/security.rs`. */
static const char *const eap_method_words[] = { "peap", "ttls", "tls", "pwd" };

/*
 * **`wpa2+wpa3`, and not the document's `wpa2_wpa3`.** The parser reads
 * `wpa2`, `wpa3`, `wpa2+wpa3` and `wpa2wpa3`; the underscored spelling the
 * JSON uses is not one of them, so writing it produces a profile the compiler
 * refuses. `wpa2+wpa3` of the two accepted spellings because it is the one the
 * example file and the diagnostics use.
 *
 * Losing this key is the one wifi field whose loss *weakens* a network rather
 * than merely changing it: the default is WPA2 and WPA3 together, so a
 * `proto = "wpa3"` network that came back without it would accept WPA2 again
 * -- a downgrade the operator had deliberately excluded.
 *
 * **The third entry cannot be reached from `ncfg_render` today, and is written
 * out anyway.** The permissive generation is the model's default, and a value
 * equal to the default is not written, so the arm that would emit
 * `wpa2+wpa3` is dead while that stays true. `render_test.c` says the same
 * thing where it tests this, because a gap named is worth more than a case
 * that looks like it covers one. The word is here rather than left blank
 * because the day somebody hardens that default -- WPA3 only, which is the
 * plausible change -- the arm goes live, and a table filled in that day would
 * be filled in from the document's spelling.
 */
static const char *const psk_proto_words[] = { "wpa2", "wpa3", "wpa2+wpa3" };

/* ------------------------------------------------------------------------ *
 * Addressing, shared by an interface and by a wireless network
 * ------------------------------------------------------------------------ */

/*
 * `dhcp6` and `slaac` carry settings the language expresses as modifiers after
 * the word; `dhcp` carries none (0339 removed the lease fields nothing read).
 *
 * The modifiers are written. `slaac privacy` is
 * worth the distinction on its own: losing it puts a machine back on stable
 * addresses, which is a privacy property the operator chose and which nothing
 * downstream would report.
 *
 * ~~The Rust this ports wrote the bare word and dropped every one of them in
 * silence.~~ **Measured 2026-10-09 and no longer true**, by saving a profile
 * from both programs over a configuration carrying `slaac privacy
 * prefer_temporary`, a static address with `peer` and both lifetimes, and
 * `dhcp6 pd pd_length 56`: the two profiles agree on every modifier. The claim
 * was a reason to write this function and had become a claim about another
 * implementation that nobody re-took.
 *
 * **One divergence survives and it is presentational.** This writes `dhcp6 pd
 * pd_length 56` and the Rust writes `dhcp6 pd_length 56`; both compile to the
 * same document, `pd_length` implying `pd`, and writing `pd` out is this
 * module's own choice rather than a correction. 10.441 has the measurement.
 */
static void render_lease_modifiers(const ncfg_address_source_t *source, ncfg_buf_t *slot)
{
	if (source->kind == NCFG_ADDRESS_SOURCE_DHCP6) {
		const ncfg_dhcp6_t *lease = &source->dhcp6;

		if (lease->prefix_delegation) {
			/* `pd` alone asks for whatever the ISP offers; the other two say
			 * what to ask for, and each implies `pd` -- so `pd` is written
			 * first whichever of them is set. */
			ncfg_buf_add_text(slot, " pd");
			if (lease->prefix_delegation->hint) {
				ncfg_buf_addf(slot, " pd_hint %s", lease->prefix_delegation->hint);
			}
			if (lease->prefix_delegation->length.has) {
				ncfg_buf_addf(slot, " pd_length %lld",
				    (long long)lease->prefix_delegation->length.value);
			}
		}
		return;
	}
	if (source->kind == NCFG_ADDRESS_SOURCE_SLAAC &&
	    source->slaac.privacy == NCFG_SLAAC_PRIVACY_PREFER_TEMPORARY) {
		ncfg_buf_add_text(slot, " privacy prefer_temporary");
	}
}

/*
 * One statically configured address, with whatever modifiers it carries.
 *
 * `ncfg_static_t` holds four things and all four are written here, which is
 * what makes this complete rather than a sample: the compiler refuses every
 * modifier it cannot keep -- `netmask` is folded into the prefix, and `scope`,
 * `label`, `nodad` and the rest are named as unsupported rather than dropped --
 * so a compiled address can carry an address, a peer and the two lifetimes and
 * nothing else.
 *
 * **A lifetime of `forever` is the absence of one**, because `set_lifetime`
 * stores it as unset. So writing nothing where `has` is clear is not a gap: it
 * is the same statement in fewer words, and the round trip holds because the
 * document being compared against holds an unset field too.
 *
 * The whole value is built and then quoted once rather than written between two
 * literal quote characters. A peer is not checked as an address -- it is kept as
 * the token the author wrote -- so it is the one part here that could carry a
 * character the text has to escape, and escaping is what `ncfg_render_quote`
 * is for.
 */
/*
 * **The model's parser decides, not a shape written here.** A static address
 * is `NCFG_F_STR` in the field tables, so a document read from JSON holds text
 * that is not an address; `lower_address.c` refuses it on the way in and this
 * wrote it back out. Measured: an `address` of `not-an-address` rendered and
 * then failed its own round trip. `ncfg_address_canonical` takes CIDR and bare
 * alike and refuses garbage and an out-of-range prefix, which is the same test
 * the compiler applies.
 */
static void render_static_address(const ncfg_static_t *address, const char *scope,
    const char *name, ncfg_buf_t *slot, ncfg_unrenderable_t *missing)
{
	ncfg_buf_t value;
	char       canonical[NCFG_ADDRESS_MAX];

	if (!ncfg_address_canonical(address->address ? address->address : "", canonical,
	    sizeof(canonical), NULL, 0)) {
		ncfg_render_refuse(missing, scope, name, "an address `%s`, which is not one",
		    address->address ? address->address : "");
		return;
	}
	if (address->peer && !ncfg_address_canonical(address->peer, canonical,
	    sizeof(canonical), NULL, 0)) {
		ncfg_render_refuse(missing, scope, name, "a `peer` address `%s`, which is not one",
		    address->peer);
		return;
	}
	ncfg_buf_init(&value, 0);
	ncfg_buf_add_text(&value, address->address ? address->address : "");
	if (address->peer) {
		ncfg_buf_addf(&value, " peer %s", address->peer);
	}
	/* The parser reads these in any order; this is the table's own, which is
	 * also the order `ip addr` documents them in. */
	if (address->preferred_lifetime.has) {
		ncfg_buf_addf(&value, " preferred_lft %lld",
		    (long long)address->preferred_lifetime.value);
	}
	if (address->valid_lifetime.has) {
		ncfg_buf_addf(&value, " valid_lft %lld",
		    (long long)address->valid_lifetime.value);
	}
	ncfg_render_quote(slot, ncfg_buf_text(&value));
	ncfg_buf_free(&value);
}

/*
 * `@pd:wan0`, `@pd:wan0/2` and `@pd:wan0=::5/64` -- an address built from a
 * prefix the ISP delegates.
 *
 * The counterpart of `advertise`: that block tells the hosts behind this machine
 * what their prefix is, and this is how the machine gives itself an address out
 * of the same delegation. A router has both, so refusing either one was enough
 * to stop it saving a profile.
 *
 * **The suffix defaults to `::1/64` and is left unwritten when it is that**,
 * which is this file's rule for every default -- and it is safe here only
 * because the default is a constant in `delegated_source` rather than something
 * derived from the prefix.

 */
static void render_delegated(const ncfg_delegated_t *delegated, ncfg_buf_t *slot)
{
	static const char *const default_suffix = "::1/64";
	ncfg_buf_t               value;

	ncfg_buf_init(&value, 0);
	ncfg_buf_addf(&value, "@pd:%s",
	    delegated->prefix.source ? delegated->prefix.source : "");
	if (delegated->prefix.subnet != 0) {
		ncfg_buf_addf(&value, "/%lld", (long long)delegated->prefix.subnet);
	}
	if (delegated->suffix && strcmp(delegated->suffix, default_suffix) != 0) {
		ncfg_buf_addf(&value, "=%s", delegated->suffix);
	}
	ncfg_render_quote(slot, ncfg_buf_text(&value));
	ncfg_buf_free(&value);
}

static void render_addressing(const ncfg_address_source_t *sources, size_t count,
    const char *scope, const char *name, ncfg_buf_t *body, ncfg_unrenderable_t *missing)
{
	ncfg_render_list_t config;
	size_t             i;

	ncfg_render_list_init(&config);
	for (i = 0; i < count; i++) {
		const ncfg_address_source_t *source = &sources[i];
		const char                  *word;
		ncfg_buf_t                  *slot;

		switch (source->kind) {
		case NCFG_ADDRESS_SOURCE_STATIC:
			render_static_address(&source->static_address, scope, name,
			    ncfg_render_list_next(&config), missing);
			continue;
		case NCFG_ADDRESS_SOURCE_DHCP4:
			word = "dhcp";
			break;
		case NCFG_ADDRESS_SOURCE_DHCP6:
			word = "dhcp6";
			break;
		case NCFG_ADDRESS_SOURCE_SLAAC:
			word = "slaac";
			break;
		case NCFG_ADDRESS_SOURCE_LINK_LOCAL:
			word = "link_local";
			break;
		case NCFG_ADDRESS_SOURCE_REPORTED:
			/* `reported` takes no modifiers -- `no_modifiers` refuses every
			 * one -- so the word is the whole source. */
			word = "reported";
			break;
		case NCFG_ADDRESS_SOURCE_DELEGATED:
			render_delegated(&source->delegated, ncfg_render_list_next(&config));
			continue;
		default:
			ncfg_render_refuse(missing, scope, name, "%s addressing",
			    ncfg_render_word_or_gap(
			        ncfg_address_source_kind_name(source->kind)));
			continue;
		}
		slot = ncfg_render_list_next(&config);
		ncfg_buf_add_char(slot, '"');
		ncfg_buf_add_text(slot, word);
		render_lease_modifiers(source, slot);
		ncfg_buf_add_char(slot, '"');
	}
	ncfg_render_list_emit(body, "\t", "config", &config, 0);
	ncfg_render_list_free(&config);
}

/* ------------------------------------------------------------------------ *
 * Routes, shared for the reason addressing is
 * ------------------------------------------------------------------------ */

static void render_routes(const ncfg_route_t *routes, size_t count, const char *scope,
    const char *name, ncfg_buf_t *body, ncfg_unrenderable_t *missing)
{
	ncfg_render_list_t phrases;
	size_t             i;

	ncfg_render_list_init(&phrases);
	for (i = 0; i < count; i++) {
		const ncfg_route_t *route = &routes[i];
		ncfg_buf_t          phrase;
		char                network[NCFG_ADDRESS_MAX];

		/*
		 * **`default`, or a network, and nothing else**, which is what
		 * `lower_address.c` takes. The member is a plain string, so a document
		 * read from JSON holds a destination with host bits set or no prefix at
		 * all, and the renderer wrote it back; `ncfg_address_network_of` is the
		 * model's own masking, used by both sides, and its comment says what one
		 * unmasked destination costs a plan.
		 */
		if (!route->destination || (strcmp(route->destination, "default") != 0
		    && ncfg_address_network_of(route->destination, network, sizeof(network))
		    <= 0)) {
			ncfg_render_refuse(missing, scope, name, "a route to `%s`, which is neither"
			    " `default` nor a network", route->destination ? route->destination : "");
			continue;
		}
		/*
		 * **A route phrase is word-split, so `via` and `src` must each be one
		 * word that is an address.** `ncfg_is_bare_address` is the lowering's own
		 * test, reachable because the renderer is this module's own. A `via` of
		 * `192.0.2.1 metric 9` otherwise renders a route carrying a metric the
		 * document never had -- silently, since the words parse.
		 */
		if ((route->via && !ncfg_is_bare_address(route->via))
		    || (route->src && !ncfg_is_bare_address(route->src))) {
			ncfg_render_refuse(missing, scope, name, "a route to `%s` whose `via` or `src` is"
			    " not a single address", route->destination);
			continue;
		}
		ncfg_buf_init(&phrase, 0);
		ncfg_buf_add_text(&phrase, route->destination);
		if (route->via) {
			ncfg_buf_addf(&phrase, " via %s", route->via);
		}
		/* Was dropped in silence. A preferred source decides which address a
		 * machine with several is seen as coming from, so losing it moves
		 * traffic to a different identity rather than breaking it -- the kind
		 * of change nothing notices until a firewall somewhere else does. */
		if (route->src) {
			ncfg_buf_addf(&phrase, " src %s", route->src);
		}
		if (route->metric.has) {
			ncfg_buf_addf(&phrase, " metric %lld", (long long)route->metric.value);
		}
		if (route->table.has) {
			ncfg_buf_addf(&phrase, " table %lld", (long long)route->table.value);
		}
		/* Also dropped in silence, and not merely descriptive: it exempts the
		 * route from the ordering rule that installs addresses before routes,
		 * so a route that needs it fails to install without it. */
		if (route->onlink) {
			ncfg_buf_add_text(&phrase, " onlink");
		}
		ncfg_render_quote(ncfg_render_list_next(&phrases), ncfg_buf_text(&phrase));
		ncfg_buf_free(&phrase);
	}
	ncfg_render_list_emit(body, "\t", "routes", &phrases, 0);
	ncfg_render_list_free(&phrases);
}

/* ------------------------------------------------------------------------ *
 * 802.1X, shared by a wired port and a wireless network
 * ------------------------------------------------------------------------ */

/*
 * A certificate or key as the document names it.
 *
 * The two sources read back differently and the parser tells them apart by the
 * `@secret:` prefix alone, so a stored one must go through the secret spelling
 * and a path must not: a path that happened to begin with `@secret:` would
 * come back as stored content, and stored content written bare would come back
 * as a filename that does not exist. Neither is a compile error, which is why
 * the round trip rather than the parser is what catches it.
 */
static void quote_cert_source(ncfg_buf_t *out, const ncfg_cert_source_t *source)
{
	if (source->kind == NCFG_CERT_SOURCE_STORED) {
		ncfg_render_quote_secret(out, &source->stored);
	} else {
		ncfg_render_quote(out, source->path);
	}
}

/*
 * The keys of an 802.1X configuration, inside an open `wifi` or `dot1x` block.
 *
 * Every value is quoted rather than written bare. An identity is
 * `you@example.ac.uk` and a certificate is a path, and neither is guaranteed to
 * be a word the lexer reads back as itself.
 *
 * `identity` is unconditional because the model requires it -- no method
 * authenticates without one. The rest are written only when set, so a PEAP
 * network does not acquire empty `ca_cert` and `client_cert` lines that say
 * nothing and invite an answer.
 */
static void render_eap(const ncfg_eap_config_t *eap, ncfg_buf_t *body)
{
	static const char *const keys[] = { "ca_cert", "client_cert", "private_key" };
	const ncfg_cert_source_t *sources[3];
	/* Paired, as above. */
	_Static_assert(NCFG_COUNT_OF(keys) == NCFG_COUNT_OF(sources),
	    "a sources per keys");
	const char               *method;
	size_t                    i;

	method = ncfg_render_word(eap_method_words, NCFG_COUNT_OF(eap_method_words), eap->method);
	ncfg_buf_addf(body, "\t\teap = \"%s\"\n", ncfg_render_word_or_gap(method));
	ncfg_buf_add_text(body, "\t\tidentity = ");
	ncfg_render_quote(body, eap->identity);
	ncfg_buf_add_char(body, '\n');
	if (eap->anonymous_identity) {
		ncfg_buf_add_text(body, "\t\tanonymous_identity = ");
		ncfg_render_quote(body, eap->anonymous_identity);
		ncfg_buf_add_char(body, '\n');
	}
	if (eap->password) {
		ncfg_buf_add_text(body, "\t\tpassword = ");
		ncfg_render_quote_secret(body, eap->password);
		ncfg_buf_add_char(body, '\n');
	}
	/*
	 * **Why it is written at all, and it weakens a network to lose it.**
	 * `ca_cert` alone answers "who signed this", not "who is this": it accepts
	 * any certificate the pinned issuer signed, which is nearly worthless when
	 * that issuer is a public CA -- and a commercial certificate on a RADIUS
	 * server is ordinary (0206). The lowering reads the key on both a `dot1x`
	 * block and a network's `wifi`, so there is nothing to decide and nothing
	 * stopping it being written.
	 *
	 * ~~Dropped in silence by the Rust this ports.~~ **Re-taken 2026-10-09 and
	 * no longer true**: saving a profile from both programs over a `wifi` block
	 * carrying `domain_suffix_match` produces byte-identical profiles. The
	 * reason to write it is the paragraph above and does not need the other
	 * implementation to be wrong.
	 */
	if (eap->domain_suffix_match) {
		ncfg_buf_add_text(body, "\t\tdomain_suffix_match = ");
		ncfg_render_quote(body, eap->domain_suffix_match);
		ncfg_buf_add_char(body, '\n');
	}
	sources[0] = &eap->ca_cert;
	sources[1] = &eap->client_cert;
	sources[2] = &eap->private_key;
	for (i = 0; i < NCFG_COUNT_OF(keys); i++) {
		if (!sources[i]->has) {
			continue;
		}
		ncfg_buf_addf(body, "\t\t%s = ", keys[i]);
		quote_cert_source(body, sources[i]);
		ncfg_buf_add_char(body, '\n');
	}
	if (eap->phase2) {
		ncfg_buf_add_text(body, "\t\tphase2 = ");
		ncfg_render_quote(body, eap->phase2);
		ncfg_buf_add_char(body, '\n');
	}
}

/* ------------------------------------------------------------------------ *
 * Interfaces
 * ------------------------------------------------------------------------ */

/*
 * How the link is judged to be working, as its own block.
 *
 * **Each tuning value is written where it was given, whatever it equals**,
 * and left out where it was not (10.767). This was the module's convention of
 * omitting a value equal to the parser's default, which could not tell
 * `down_after = 3` written from 3 inherited, so a profile saved from a probe
 * that chose today's default came back following whatever the default later
 * became. The model now says which it was. `command` is unconditional because
 * a probe without one is not a probe: the parser refuses the block outright,
 * so a rendered profile that left it out would be one that no longer
 * compiles.
 */
static void render_probe(const ncfg_probe_policy_t *probe, const char *scope,
    const char *name, ncfg_buf_t *body, ncfg_unrenderable_t *missing)
{
	/*
	 * **`least` is the lowering's own floor, not a second opinion.**
	 * `lower_interface.c` refuses `interval` below 1 ("has to be at least 1
	 * second") and `up_after` and `down_after` below 1 ("consecutive-result
	 * counts; zero would switch on no result"), while the document's range for
	 * all three is `R_U32`, low zero -- so a document read from JSON can hold a
	 * zero the language will not take back. Measured: a probe with
	 * `interval` 0 read, rendered `interval = 0`, and failed its own round trip
	 * on the lowerer's words. `timeout` and `hold_down` have no floor there and
	 * none here.
	 */
	static const struct {
		const char *key;
		int64_t     least;
	} numbers[] = { { "interval", 1 }, { "timeout", 0 }, { "down_after", 1 },
		{ "up_after", 1 }, { "hold_down", 0 } };
	ncfg_optint_t      values[5];
	/* Paired, as above. */
	_Static_assert(NCFG_COUNT_OF(numbers) == NCFG_COUNT_OF(values),
	    "a values per numbers");
	ncfg_render_list_t args;
	size_t             i;

	/* `lower_interface.c` requires the command to be absolute -- a probe runs as
	 * root, so where it is from is not a thing to leave to a search path -- and
	 * the member is `NCFG_F_STR`, which says nothing about that. */
	if (!probe->command || probe->command[0] != '/') {
		ncfg_render_refuse(missing, scope, name, "a probe command `%s`, which is not an"
		    " absolute path", probe->command ? probe->command : "");
		return;
	}
	ncfg_buf_add_text(body, "\tprobe {\n");
	ncfg_buf_add_text(body, "\t\tcommand = ");
	ncfg_render_quote(body, probe->command);
	ncfg_buf_add_char(body, '\n');
	ncfg_render_list_init(&args);
	for (i = 0; i < probe->arg_count; i++) {
		ncfg_render_quote(ncfg_render_list_next(&args), probe->args[i]);
	}
	ncfg_render_list_emit(body, "\t\t", "args", &args, 0);
	ncfg_render_list_free(&args);

	values[0] = probe->interval;
	values[1] = probe->timeout;
	values[2] = probe->down_after;
	values[3] = probe->up_after;
	values[4] = probe->hold_down;
	for (i = 0; i < NCFG_COUNT_OF(numbers); i++) {
		if (!values[i].has) {
			continue;
		}
		if (values[i].value < numbers[i].least) {
			ncfg_render_refuse(missing, scope, name, "a probe `%s` of %lld, which is"
			    " below the %lld the language takes", numbers[i].key,
			    (long long)values[i].value, (long long)numbers[i].least);
			continue;
		}
		ncfg_buf_addf(body, "\t\t%s = %lld\n", numbers[i].key, (long long)values[i].value);
	}
	/*
	 * **The one field of nine this wrote nothing for**, and the only one whose
	 * default is `true`, which is why it was the one missed: every other key
	 * here is written when it differs from a fallback of zero or a number, and
	 * a boolean that is on by default needs the opposite test.
	 *
	 * `doc/netcfgd.conf.example` is where it surfaced -- its `wwan0` probe sets
	 * `require_lease = false`, and the example's own prose says why: a cellular
	 * link gets no DHCP lease, so requiring one "would hold a working link down
	 * for ever". A profile saved from such a machine came back requiring a
	 * lease, which is the probe's precondition inverted and nothing downstream
	 * would report it.
	 *
	 * Written where it was given, either way, for the reason the numbers are:
	 * absence means "on, unless the default moves" and `true` means on.
	 */
	if (probe->require_lease.has) {
		ncfg_buf_addf(body, "\t\trequire_lease = %s\n",
		    probe->require_lease.value ? "true" : "false");
	}
	ncfg_buf_add_text(body, "\t}\n");
}

/*
 * The interface keys that are neither addressing nor topology.
 *
 * Grouped into a function because `ncfg_render_interface` has a line limit,
 * which is the same reason its siblings are functions -- not because these
 * belong together as an idea.
 */
static void render_interface_keys(const ncfg_interface_t *interface, ncfg_buf_t *body,
    ncfg_unrenderable_t *missing)
{
	if (interface->preference.has) {
		ncfg_buf_addf(body, "\tpreference = %lld\n", (long long)interface->preference.value);
	}
	if (interface->data_limit.has) {
		static const struct {
			const char *unit;
			int64_t     size;
		} units[] = { { "TB", 1000000000000 }, { "GB", 1000000000 }, { "MB", 1000000 }, { "kB", 1000 },
			{ "B", 1 } };
		size_t at = 0;

		while (interface->data_limit.value % units[at].size != 0) {
			at++;
		}
		ncfg_buf_addf(body, "\tdata_limit = \"%lld%s\"\n",
		    (long long)(interface->data_limit.value / units[at].size), units[at].unit);
	}
	if (interface->data_limit_day.has) {
		ncfg_buf_addf(body, "\tdata_limit_day = %lld\n", (long long)interface->data_limit_day.value);
	}
	if (interface->away_from_count != 0u) {
		ncfg_render_list_t places;
		size_t             at;

		ncfg_render_list_init(&places);
		for (at = 0; at < interface->away_from_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&places), interface->away_from[at]);
		}
		ncfg_render_list_emit(body, "\t", "away_from", &places, 0);
		ncfg_render_list_free(&places);
	}
	if (interface->ipv6_token) {
		ncfg_buf_add_text(body, "\tipv6_token = ");
		ncfg_render_quote(body, interface->ipv6_token);
		ncfg_buf_add_char(body, '\n');
	}
	if (interface->zone) {
		ncfg_buf_add_text(body, "\tzone = ");
		ncfg_render_quote(body, interface->zone);
		ncfg_buf_add_text(body, "\n");
	}
	if (interface->clamp_mss) {
		ncfg_buf_add_text(body, "\tclamp_mss = true\n");
	}
	if (interface->nat_family && (strcmp(interface->nat_family, "ipv4") != 0 ||
	        !interface->nat.has || !interface->nat.value ||
	        (interface->nat_address && strchr(interface->nat_address, ':')))) {
		ncfg_render_refuse(missing, "interface", interface->name,
		    "a `nat_family` that is not IPv4's, beside a `nat` that is on");
	} else if (interface->nat_family) {
		ncfg_buf_add_text(body, "\tnat = \"ipv4\"\n");
	} else if (interface->nat.has) {
		ncfg_buf_addf(body, "\tnat = %s\n", interface->nat.value ? "true" : "false");
	}
	if (interface->nat_address) {
		ncfg_address_t address;

		/* One address and nothing else, as the lowering takes it (10.1007). */
		if (!ncfg_address_parse(interface->nat_address, &address, NULL, 0) ||
		    address.has_prefix) {
			ncfg_render_refuse(missing, "interface", interface->name,
			    "a `nat_address` that is not one address");
		} else {
			ncfg_buf_add_text(body, "\tnat_address = ");
			ncfg_render_quote(body, interface->nat_address);
			ncfg_buf_add_text(body, "\n");
		}
	}
	if (interface->dot1x) {
		/* The same eight keys a wireless network's EAP uses, which is why the
		 * parser shares `WifiKeys` between them -- so this shares `render_eap`
		 * for the same reason, and the two cannot drift into spelling one
		 * thing two ways. The nesting depth is a network's `wifi` block's, so
		 * `render_eap`'s indentation is already right. */
		ncfg_buf_add_text(body, "\tdot1x {\n");
		render_eap(interface->dot1x, body);
		ncfg_buf_add_text(body, "\t}\n");
	}
	if (interface->probe) {
		render_probe(interface->probe, "interface", interface->name, body, missing);
	}
}

/*
 * What an interface tells the hosts behind it.
 *
 * **In the enum's order, which is not the order the parser's own diagnostic
 * lists**: the enum is auto, odhcpd, radvd, uradvd and the message says
 * "auto, radvd, uradvd, odhcpd". A table written from the message would name the wrong daemon
 * for every policy that sets one, and a document naming the wrong daemon
 * compiles -- so nothing downstream would report it.
 */
static const char *const ra_backend_words[] = { "auto", "odhcpd", "radvd", "uradvd" };

/*
 * `advertise { }`, which was refused whole.
 *
 * **An empty prefix list is refused rather than written**, because a document
 * needs one: `lower_advertise` rejects a block without `prefixes`, so writing
 * `advertise { }` would produce a profile that does not compile. A refusal says
 * that; a written block would make it the operator's problem to discover.
 *
 * `dns` defaults to **true**, so it is written only when it is off. The other
 * two flags default to false and are written only when on. Getting that
 * backwards is a silent change of meaning rather than a parse error.
 */
static void render_advertise(const ncfg_ra_policy_t *policy, const char *name, ncfg_buf_t *body,
    ncfg_unrenderable_t *missing)
{
	ncfg_render_list_t prefixes;
	size_t             i;

	if (policy->prefix_count == 0 && policy->static_prefix_count == 0) {
		ncfg_render_refuse(missing, "interface", name, "an advertise block with no prefix");
		return;
	}

	ncfg_render_list_init(&prefixes);
	for (i = 0; i < policy->prefix_count; i++) {
		const ncfg_prefix_ref_t *prefix = &policy->prefixes[i];
		ncfg_buf_t               reference;

		ncfg_buf_init(&reference, 0);
		ncfg_buf_addf(&reference, "@pd:%s", prefix->source ? prefix->source : "");
		if (prefix->subnet != 0) {
			ncfg_buf_addf(&reference, "/%lld", (long long)prefix->subnet);
		}
		ncfg_render_quote(ncfg_render_list_next(&prefixes), ncfg_buf_text(&reference));
		ncfg_buf_free(&reference);
	}
	/* The prefixes the file knows (0304), as written. */
	for (i = 0; i < policy->static_prefix_count; i++) {
		ncfg_render_quote(ncfg_render_list_next(&prefixes), policy->static_prefixes[i]);
	}
	if (prefixes.count == 0) {
		ncfg_render_list_free(&prefixes);
		return;
	}

	ncfg_buf_add_text(body, "\tadvertise {\n");
	if (policy->backend.kind != NCFG_RA_BACKEND_AUTO) {
		ncfg_buf_addf(body, "\t\tbackend = \"%s\"\n",
		    ncfg_render_word_or_gap(ncfg_render_word(ra_backend_words,
		        NCFG_COUNT_OF(ra_backend_words), policy->backend.kind)));
	}
	ncfg_render_list_emit(body, "\t", "\tprefixes", &prefixes, 1);
	if (policy->managed) {
		ncfg_buf_add_text(body, "\t\tmanaged = true\n");
	}
	if (policy->other_config) {
		ncfg_buf_add_text(body, "\t\tother_config = true\n");
	}
	if (!policy->dns) {
		ncfg_buf_add_text(body, "\t\tdns = false\n");
	}
	if (policy->lifetime.has) {
		ncfg_buf_addf(body, "\t\tlifetime = %lld\n", (long long)policy->lifetime.value);
	}
	ncfg_buf_add_text(body, "\t}\n");
	ncfg_render_list_free(&prefixes);
}

/*
 * A DHCP server (0297), refused by name where the document holds one the
 * language would not: no static IPv4 address to serve from, a range outside
 * it, a lease dnsmasq does not take, a server that is not an IPv4 address.
 */
static void render_dhcp_server(const ncfg_interface_t *interface, ncfg_buf_t *body,
    ncfg_unrenderable_t *missing)
{
	const ncfg_dhcp_server_t *server = interface->dhcp_server;
	const char               *why = NULL;
	size_t                    at;

	if (!ncfg_dhcp_server_range(interface, NULL, NULL, NULL, &why)) {
		ncfg_render_refuse(missing, "interface", interface->name, "a DHCP server: %s",
		    why ? why : "its range cannot be worked out");
		return;
	}
	if (server->lease.has && (server->lease.value < NCFG_DHCP_SERVER_LEASE_MIN ||
	        server->lease.value > 4294967295LL)) {
		ncfg_render_refuse(missing, "interface", interface->name, "a DHCP lease of %lld s",
		    (long long)server->lease.value);
		return;
	}
	for (at = 0; at < server->dns_count; at++) {
		ncfg_address_t address;

		if (!server->dns[at] || !ncfg_address_parse(server->dns[at], &address, NULL, 0) ||
		    address.is_ipv6 || address.has_prefix || strchr(server->dns[at], '"')) {
			ncfg_render_refuse(missing, "interface", interface->name,
			    "a DHCP server offering `%s` as a DNS server",
			    server->dns[at] ? server->dns[at] : "");
			return;
		}
	}
	ncfg_buf_add_text(body, "\tdhcp_server {\n");
	/* A relay (0303); the range check above refused it beside anything it
	 * cannot carry. */
	if (server->relay_count) {
		ncfg_buf_add_text(body, "\t\trelay = [");
		for (at = 0; at < server->relay_count; at++) {
			ncfg_buf_addf(body, "%s\"%s\"", at ? ", " : "", server->relay[at]);
		}
		ncfg_buf_add_text(body, "]\n");
	}
	if (server->range_start && server->range_end) {
		ncfg_buf_addf(body, "\t\trange = \"%s-%s\"\n", server->range_start, server->range_end);
	}
	if (server->lease.has) {
		ncfg_buf_addf(body, "\t\tlease = %lld\n", (long long)server->lease.value);
	}
	if (server->range6_start && server->range6_end) {
		ncfg_buf_addf(body, "\t\trange6 = \"%s-%s\"\n", server->range6_start,
		    server->range6_end);
	}
	if (server->dns_count) {
		ncfg_buf_add_text(body, "\t\tdns = [");
		for (at = 0; at < server->dns_count; at++) {
			ncfg_buf_addf(body, "%s\"%s\"", at ? ", " : "", server->dns[at]);
		}
		ncfg_buf_add_text(body, "]\n");
	}
	if (server->dns_forward) {
		ncfg_buf_add_text(body, "\t\tdns_forward = true\n");
	}
	if (server->dns_intercept) {
		ncfg_buf_add_text(body, "\t\tdns_intercept = true\n");
	}
	if (server->block_count) {
		ncfg_buf_add_text(body, "\t\tblock = [");
		for (at = 0; at < server->block_count; at++) {
			ncfg_buf_addf(body, "%s\"%s\"", at ? ", " : "", server->block[at]);
		}
		ncfg_buf_add_text(body, "]\n");
	}
	/* The standard options (0303). The range check above checked each shape,
	 * a quote and a backslash among what it refuses, so each is written as
	 * it is. */
	{
		const struct {
			const char *key;
			const char *value;
		} texts[] = {
			{ "gateway", server->gateway },
			{ "domain", server->domain },
			{ "boot_file", server->boot_file },
			{ "boot_server", server->boot_server },
			{ "tftp_server", server->tftp_server },
			{ "wpad", server->wpad },
		};

		for (at = 0; at < sizeof(texts) / sizeof(texts[0]); at++) {
			if (texts[at].value) {
				ncfg_buf_addf(body, "\t\t%s = \"%s\"\n", texts[at].key, texts[at].value);
			}
		}
	}
	/* The custom options (0303), each checked with the range: a text cannot
	 * hold a quote or a backslash, so it is written as it is. */
	for (at = 0; at < server->option_count; at++) {
		static const char *const kinds[] = { "ip", "text", "u8", "u16", "u32", "bool", "hex" };
		const ncfg_dhcp_option_t *option = &server->options[at];
		size_t                    one;

		ncfg_buf_addf(body, "\t\toption \"%s\" { code = %lld; %s = ", option->name,
		    (long long)option->code, kinds[option->kind]);
		if (option->kind == NCFG_DHCP_OPTION_IP) {
			ncfg_buf_add_char(body, '[');
			for (one = 0; one < option->ip_count; one++) {
				ncfg_buf_addf(body, "%s\"%s\"", one ? ", " : "", option->ip[one]);
			}
			ncfg_buf_add_char(body, ']');
		} else if (option->kind == NCFG_DHCP_OPTION_TEXT || option->kind == NCFG_DHCP_OPTION_HEX) {
			ncfg_buf_addf(body, "\"%s\"", option->text);
		} else if (option->kind == NCFG_DHCP_OPTION_BOOL) {
			ncfg_buf_add_text(body, option->number.value ? "true" : "false");
		} else {
			ncfg_buf_addf(body, "%lld", (long long)option->number.value);
		}
		ncfg_buf_add_text(body, " }\n");
	}
	if (server->ntp_count) {
		ncfg_buf_add_text(body, "\t\tntp = [");
		for (at = 0; at < server->ntp_count; at++) {
			ncfg_buf_addf(body, "%s\"%s\"", at ? ", " : "", server->ntp[at]);
		}
		ncfg_buf_add_text(body, "]\n");
	}
	/* Their shapes were checked with the range above, so a quote cannot be
	 * in any of the three. */
	for (at = 0; at < server->host_count; at++) {
		ncfg_buf_addf(body, "\t\thost \"%s\" { mac = \"%s\"; address = \"%s\" }\n",
		    server->hosts[at].name, server->hosts[at].mac, server->hosts[at].address);
	}
	ncfg_buf_add_text(body, "\t}\n");
}

/* Whether a forward holds only what the language takes back (0298,
 * 10.1006): a document read from a profile or a state file did not come from
 * compiling, so the lowering's checks are asked again here rather than a
 * block written that the next compile refuses. */
static int forward_writable(const ncfg_port_forward_t *forward)
{
	ncfg_address_t address;
	size_t         at;

	if (!forward->name || forward->name[0] == '\0' ||
	    strlen(forward->name) > NCFG_PORT_FORWARD_NAME_MAX) {
		return 0;
	}
	for (at = 0; forward->name[at] != '\0'; at++) {
		const char one = forward->name[at];

		if (!((one >= 'a' && one <= 'z') || (one >= 'A' && one <= 'Z') ||
		        (one >= '0' && one <= '9') || one == '-' || one == '_' || one == '.')) {
			return 0;
		}
	}
	if (forward->port < 1 || forward->port > 65535 ||
	    (forward->port_last != 0 &&
	        (forward->port_last <= forward->port || forward->port_last > 65535)) ||
	    (forward->to_port.has && (forward->to_port.value < 1 || forward->to_port.value > 65535))) {
		return 0;
	}
	if (forward->to_host) {
		return strspn(forward->to_host, "0123456789.") != strlen(forward->to_host) &&
		    ncfg_dhcp_server_plain_name(forward->to_host);
	}
	if (!forward->to) {
		return 0;
	}
	if (strcmp(forward->to, NCFG_PORT_FORWARD_SELF) == 0) {
		return 1;
	}
	return ncfg_address_parse(forward->to, &address, NULL, 0) && !address.is_ipv6 &&
	    !address.has_prefix && address.bytes[0] != 0u && address.bytes[0] != 127u &&
	    address.bytes[0] < 224u;
}

/* An interface's port forwards (0298), one block each. Every value was
 * checked by the compiler, and a name or address the renderer could not write
 * back is refused rather than quoted wrong. */
static void render_port_forwards(const ncfg_interface_t *interface, ncfg_buf_t *body,
    ncfg_unrenderable_t *missing)
{
	size_t at;

	for (at = 0; at < interface->port_forward_count; at++) {
		const ncfg_port_forward_t *forward = &interface->port_forwards[at];

		/* The reservation's name where the forward was written to one
		 * (10.618): writing its address would be a profile that stops
		 * following the reservation the moment it is restored. */
		const char *to = forward->to_host ? forward->to_host : forward->to;

		if (!forward_writable(forward) || (forward->from && strchr(forward->from, '"'))) {
			ncfg_render_refuse(missing, "interface", interface->name, "a port forward `%s`",
			    forward->name ? forward->name : "");
			continue;
		}
		ncfg_buf_addf(body, "\tport_forward \"%s\" {\n\t\tprotocol = \"%s\"\n", forward->name,
		    forward->protocol == NCFG_PORT_FORWARD_UDP ? "udp" : "tcp");
		/* A range as the string it is written as (10.1006). */
		if (forward->port_last > forward->port) {
			ncfg_buf_addf(body, "\t\tport = \"%lld-%lld\"\n", (long long)forward->port,
			    (long long)forward->port_last);
		} else {
			ncfg_buf_addf(body, "\t\tport = %lld\n", (long long)forward->port);
		}
		ncfg_buf_addf(body, "\t\tto = \"%s\"\n", to);
		if (forward->to_port.has) {
			ncfg_buf_addf(body, "\t\tto_port = %lld\n", (long long)forward->to_port.value);
		}
		if (forward->hairpin.has) {
			ncfg_buf_addf(body, "\t\thairpin = %s\n", forward->hairpin.value ? "true" : "false");
		}
		if (forward->from) {
			ncfg_buf_addf(body, "\t\tfrom = \"%s\"\n", forward->from);
		}
		ncfg_buf_add_text(body, "\t}\n");
	}
}

void ncfg_render_interface(const ncfg_interface_t *interface, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	const char *name = interface->name;
	ncfg_buf_t  body;
	/*
	 * A hook is the one thing here that cannot be rendered in principle
	 * rather than not yet. The language takes a phase block of **inline
	 * shell**, which the compiler materialises into a file; the document
	 * carries a path and a hash and no shell at all, deliberately, because a
	 * document that could carry shell would be remote code execution with
	 * extra steps. So there is nothing in the document to write the block
	 * back from, and recovering it would mean reading the file off disk --
	 * which would make a profile depend on something outside the config
	 * files, against 0009. Named rather than attempted, and whether that
	 * trade is worth revisiting is a design question rather than this
	 * function's.
	 */
	if (interface->hook_count > 0) {
		ncfg_render_refuse(missing, "interface", name, "hooks");
	}

	ncfg_buf_init(&body, 0);
	render_interface_keys(interface, &body, missing);
	if (!interface->enabled) {
		ncfg_buf_add_text(&body, "\tenabled = false\n");
	}
	if (interface->forwarding.has) {
		ncfg_buf_addf(&body, "\tforwarding = %s\n",
		    interface->forwarding.value ? "true" : "false");
	}
	if (interface->on_drift.has) {
		ncfg_buf_addf(&body, "\ton_drift = \"%s\"\n", ncfg_render_word_or_gap(
		    ncfg_drift_policy_name((int)interface->on_drift.value)));
	}
	/*
	 * **The most expensive line in this file to lose.** A guard is why an
	 * interface must not be disrupted, and the reason string is the whole
	 * value: a profile saved without it comes back as an interface netcfgd
	 * may take down, and the thing it was guarding -- an NFS root, a lab
	 * uplink -- goes with it. It was refused, so every machine with one
	 * could not save a profile at all; the only consolation is that a
	 * refusal is not a drop.
	 */
	if (interface->guard) {
		ncfg_buf_add_text(&body, "\tguard = ");
		ncfg_render_quote(&body, interface->guard->reason);
		ncfg_buf_add_char(&body, '\n');
	}
	render_addressing(interface->addressing, interface->addressing_count, "interface", name,
	    &body, missing);
	render_routes(interface->routes, interface->route_count, "interface", name, &body, missing);
	if (interface->dns &&
	    !ncfg_render_dns(interface->dns, "\t", &body)) {
		/* See `ncfg_render_dns`: present and empty is not the same document as
		 * absent, and the difference is whether a lease's resolvers are taken
		 * or ignored. */
		ncfg_buf_add_text(&body, "\tdns { }\n");
	}
	if (interface->advertise) {
		render_advertise(interface->advertise, name, &body, missing);
	}
	if (interface->dhcp_server) {
		render_dhcp_server(interface, &body, missing);
	}
	render_port_forwards(interface, &body, missing);

	ncfg_render_opening(text, "interface", name, overrides);
	ncfg_render_label(text, name);
	ncfg_buf_addf(text, " {\n%s}\n", ncfg_buf_text(&body));
	ncfg_buf_free(&body);
}

/* ------------------------------------------------------------------------ *
 * Wireless networks
 * ------------------------------------------------------------------------ */

/* An SSID is bytes rather than text, and the language reads it back as
 * lowercase hex. Uppercase would be a second spelling of one SSID, which the
 * byte-identical guarantee does not survive. */
static void quote_ssid(ncfg_buf_t *body, const ncfg_ssid_t *ssid)
{
	static const char digits[] = "0123456789abcdef";
	size_t            i;

	ncfg_buf_add_char(body, '"');
	for (i = 0; i < ssid->length; i++) {
		ncfg_buf_add_char(body, digits[ssid->bytes[i] >> 4]);
		ncfg_buf_add_char(body, digits[ssid->bytes[i] & 0x0fu]);
	}
	ncfg_buf_add_char(body, '"');
}

static void render_security(const ncfg_security_t *security, ncfg_buf_t *body)
{
	switch (security->kind) {
	case NCFG_SECURITY_OWE:
		ncfg_buf_add_text(body, "\t\towe = true\n");
		break;
	case NCFG_SECURITY_PSK:
		ncfg_buf_add_text(body, "\t\tpsk = ");
		ncfg_render_quote_secret(body, &security->psk.passphrase);
		ncfg_buf_add_char(body, '\n');
		/* See `psk_proto_words`: the default is the permissive generation, so
		 * an omitted `proto` is a downgrade rather than a tidier file. */
		if (security->psk.proto != NCFG_PSK_PROTO_WPA2_WPA3) {
			ncfg_buf_addf(body, "\t\tproto = \"%s\"\n",
			    ncfg_render_word_or_gap(ncfg_render_word(psk_proto_words,
			        NCFG_COUNT_OF(psk_proto_words), security->psk.proto)));
		}
		break;
	case NCFG_SECURITY_EAP:
		render_eap(&security->eap, body);
		break;
	case NCFG_SECURITY_RADIUS:
		ncfg_buf_addf(body, "\t\tradius {\n\t\t\tserver = \"%s\"\n",
		    security->radius.server ? security->radius.server : "");
		if (security->radius.port.has) {
			ncfg_buf_addf(body, "\t\t\tport = %lld\n", (long long)security->radius.port.value);
		}
		ncfg_buf_add_text(body, "\t\t\tsecret = ");
		ncfg_render_quote_secret(body, &security->radius.secret);
		ncfg_buf_add_char(body, '\n');
		for (size_t at = 0; at < security->radius.vlan_count; at++) {
			ncfg_buf_addf(body, "\t\t\tvlan \"%lld\" {\n\t\t\t\tbridge = ",
			    (long long)security->radius.vlans[at].id);
			ncfg_render_quote(body, security->radius.vlans[at].bridge);
			ncfg_buf_add_text(body, "\n\t\t\t}\n");
		}
		ncfg_buf_add_text(body, "\t\t}\n");
		break;
	case NCFG_SECURITY_LOGIN:
		ncfg_buf_add_text(body, "\t\tlogin {\n\t\t\tcertificate = ");
		ncfg_render_quote_secret(body, &security->radius.certificate);
		ncfg_buf_add_char(body, '\n');
		if (security->radius.client_ca) {
			ncfg_buf_add_text(body, "\t\t\tclient_ca = ");
			ncfg_render_quote_secret(body, security->radius.client_ca);
			ncfg_buf_add_char(body, '\n');
		}
		for (size_t at = 0; at < security->radius.vlan_count; at++) {
			ncfg_buf_addf(body, "\t\t\tvlan \"%lld\" {\n\t\t\t\tbridge = ",
			    (long long)security->radius.vlans[at].id);
			ncfg_render_quote(body, security->radius.vlans[at].bridge);
			ncfg_buf_add_text(body, "\n\t\t\t}\n");
		}
		ncfg_buf_add_text(body, "\t\t}\n");
		break;
	default:
		ncfg_buf_add_text(body, "\t\topen = true\n");
		break;
	}
}

/* The keys that sit beside `wifi` rather than inside it. A function of its own
 * because the block's two halves are written by two functions and the split is
 * where a key ends up at the wrong nesting. */
static void render_network_keys(const ncfg_wifi_network_t *network, ncfg_buf_t *body)
{
	size_t i;

	/* **Absent is a statement, not an absence**, which is what the first
	 * version of this read it as. `document.h` says so where the field is
	 * declared: absent means "whatever the access points in `bssid` call
	 * themselves", while omitting the key makes the SSID the block's label.
	 * Three states, and writing nothing for the third collapsed it into the
	 * first -- `ssid = "@bssid"` vanished and the document came back as a
	 * network named after its own label, so `ncfg profile save` refused on any
	 * machine with a network pinned by access point.
	 *
	 * Found on the Rust side first and fixed there as well; the two renderers
	 * were written independently and had the same hole. The marker's spelling
	 * comes from the lowerer that defines it rather than being retyped here. */
	if (network->ssid.has) {
		size_t length = strlen(network->id ? network->id : "");

		/* The id is the SSID unless they differ, in which case the bytes are
		 * written and the id stays a handle. */
		if (length != network->ssid.length ||
		    memcmp(network->id, network->ssid.bytes, length) != 0) {
			ncfg_buf_add_text(body, "\tssid = ");
			quote_ssid(body, &network->ssid);
			ncfg_buf_add_char(body, '\n');
		}
	} else {
		ncfg_buf_add_text(body, "\tssid = ");
		ncfg_render_quote(body, ncfg_ssid_from_bssid);
		ncfg_buf_add_char(body, '\n');
	}
	if (network->hidden) {
		ncfg_buf_add_text(body, "\thidden = true\n");
	}
	if (network->metered) {
		ncfg_buf_add_text(body, "\tmetered = true\n");
	}
	/* Network level, beside `metered`, and deliberately not inside `wifi`
	 * where the supplicant's own ranking used to sit. The two are different
	 * scales running opposite ways: this is the kernel's metric, lower wins,
	 * and it ranks this network's routes against every other link once joined.
	 * A profile keeping only one would come back ranking differently from the
	 * machine it was saved on (0154). */
	if (network->metric.has) {
		ncfg_buf_addf(body, "\tmetric = %lld\n", (long long)network->metric.value);
	}
	/* Was dropped in silence. A bssid list is how an operator pins a network
	 * to the access points that are actually theirs, so losing it widens the
	 * network to any radio broadcasting the same name -- which is the thing
	 * the key exists to prevent. */
	if (network->bssid_count > 0) {
		ncfg_render_list_t pins;

		ncfg_render_list_init(&pins);
		for (i = 0; i < network->bssid_count; i++) {
			ncfg_render_quote(ncfg_render_list_next(&pins), network->bssid[i]);
		}
		ncfg_render_list_emit(body, "\t", "bssid", &pins, 0);
		ncfg_render_list_free(&pins);
	}
}

/*
 * One `access_point` block: a radio this machine runs as an AP.
 *
 * **Refused wholesale until now**, so a machine running a hotspot could not save
 * a profile -- and the configuration is one somebody set up deliberately, which
 * is the worst kind to lose.
 *
 * Here rather than in `render.c` because it reuses two statics this file already
 * has: `render_security`, which a network's `wifi` block uses, and `quote_ssid`.
 * A second copy of either would be a second place for the key-management
 * spellings to drift, which is the argument that put networks and interfaces in
 * one file to begin with.
 *
 * The label is the SSID unless the document said otherwise, exactly as a
 * network's is -- and then it is hex, because an SSID is 0 to 32 arbitrary
 * octets while a label is text.
 *
 * **One list, and which key it is under IS the policy.** The compiler refuses a
 * block carrying both an `allow` and a `deny`, so there is no separate value to
 * write; the key says it. The list is bracketed even for one station, because
 * `access_control` is where a reader most needs to see that it is a list rather
 * than a single permitted address.
 */
void ncfg_render_access_point(const ncfg_access_point_t *point, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	ncfg_buf_t body;
	size_t     length;

	ncfg_buf_init(&body, 0);
	ncfg_buf_add_text(&body, "\tdevice = ");
	ncfg_render_quote(&body, point->device);
	ncfg_buf_add_char(&body, '\n');

	length = strlen(point->id ? point->id : "");
	if (length != point->ssid.length ||
	    memcmp(point->id, point->ssid.bytes, length) != 0) {
		ncfg_buf_add_text(&body, "\tssid = ");
		quote_ssid(&body, &point->ssid);
		ncfg_buf_add_char(&body, '\n');
	}
	if (point->channel.has) {
		/*
		 * **The model's test, not a copy.** That is the rule `check_channel_in_band`
		 * states after the compiler grew its own pair of statics: one implementation of
		 * which channels are in which band, in the model, used by the compiler, by the
		 * hostapd renderer and now by this.
		 *
		 * The document's range for a channel is `R_U16` while the language takes 1 to 14
		 * or 36 to 177 depending on the band, so a document read from JSON holds
		 * channels this cannot write back. Measured: 0, 20, 300 and 65535 each rendered
		 * and then failed the round trip in the compiler's own words.
		 *
		 * What is no band at all writes the channel as it stands; the compiler says so.
		 */
		const char *band = ncfg_access_point_effective_band(point->band,
		    &point->channel);

		if (band && !ncfg_channel_in_band(band, point->channel.value)) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "channel %lld, which is not in the %s GHz band",
			    (long long)point->channel.value, band);
		} else {
			ncfg_buf_addf(&body, "\tchannel = %lld\n",
			    (long long)point->channel.value);
		}
	}
	if (point->band) {
		ncfg_buf_add_text(&body, "\tband = ");
		ncfg_render_quote(&body, point->band);
		ncfg_buf_add_char(&body, '\n');
	}
	if (point->regdom) {
		ncfg_buf_add_text(&body, "\tregdom = ");
		ncfg_render_quote(&body, point->regdom);
		ncfg_buf_add_char(&body, '\n');
	}
	if (point->hidden) {
		ncfg_buf_add_text(&body, "\thidden = true\n");
	}
	if (point->isolate_stations) {
		ncfg_buf_add_text(&body, "\tisolate_stations = true\n");
	}
	if (point->join_button) {
		ncfg_buf_add_text(&body, "\tjoin_button = true\n");
	}
	if (point->fast_roaming) {
		ncfg_buf_add_text(&body, "\tfast_roaming = true\n");
	}
	if (point->wds) {
		ncfg_buf_add_text(&body, "\twds = true\n");
	}
	if (point->width.has) {
		const char *band = ncfg_access_point_effective_band(point->band, &point->channel);

		if (point->width.value >= 80 && band && strcmp(band, "2.4") == 0) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a width of %lld MHz on 2.4 GHz", (long long)point->width.value);
		} else if (point->width.value == 20 || point->width.value == 40 ||
		    point->width.value == 80 || point->width.value == 160) {
			ncfg_buf_addf(&body, "\twidth = %lld\n", (long long)point->width.value);
		} else {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a width of %lld MHz", (long long)point->width.value);
		}
	}
	if (point->neighbour_reports) {
		ncfg_buf_add_text(&body, "\tneighbour_reports = true\n");
	} else if (point->neighbour_count) {
		ncfg_render_refuse(missing, "access_point", point->id,
		    "declared neighbours with `neighbour_reports` off");
	}
	/* The reader takes any string and any channel; the language takes a
	 * BSSID in hostapd's spelling, once, on a channel a report can name. */
	{
		size_t at;

		for (at = 0; at < point->neighbour_count; at++) {
			const ncfg_neighbour_t *neighbour = &point->neighbours[at];
			char                    bssid[NCFG_STATION_ADDRESS_SIZE];
			size_t                  before;
			int                     twice = 0;

			for (before = 0; before < at; before++) {
				twice |= strcmp(point->neighbours[before].bssid, neighbour->bssid) == 0;
			}
			if (!ncfg_station_address_normalize(neighbour->bssid, bssid, sizeof(bssid), NULL,
			        0) || strcmp(bssid, neighbour->bssid) != 0) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "a neighbour named `%s`, which is not a BSSID", neighbour->bssid);
			} else if (twice) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "neighbour `%s` declared twice", neighbour->bssid);
			} else if (!neighbour->channel.has ||
			    ncfg_neighbour_class(neighbour->channel.value) == 0) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "neighbour `%s` on no channel a neighbour report can name",
				    neighbour->bssid);
			} else if (point->neighbour_reports) {
				ncfg_buf_add_text(&body, "\tneighbour ");
				ncfg_render_quote(&body, neighbour->bssid);
				ncfg_buf_addf(&body, " { channel = %lld }\n",
				    (long long)neighbour->channel.value);
			}
		}
	}
	if (point->steering) {
		const ncfg_steering_t *steering = point->steering;

		if (!point->neighbour_reports) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "steering with `neighbour_reports` off");
		} else if (steering->signal.has && !ncfg_roam_signal_in_range(steering->signal.value)) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "steering below %lld, which is not a signal strength",
			    (long long)steering->signal.value);
		} else if (!steering->signal.has && !steering->band) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a steering block that moves nobody");
		} else {
			ncfg_buf_add_text(&body, "\tsteering {\n");
			if (steering->signal.has) {
				ncfg_buf_addf(&body, "\t\tsignal = %lld\n", (long long)steering->signal.value);
			}
			if (steering->band) {
				ncfg_buf_add_text(&body, "\t\tband = true\n");
			}
			ncfg_buf_add_text(&body, "\t}\n");
		}
	}
	/* Only a stated one: the derived domain is the absence of this line, and
	 * writing it out would pin a profile to an SSID it may be saved away from. */
	if (point->mobility_domain) {
		ncfg_buf_add_text(&body, "\tmobility_domain = ");
		ncfg_render_quote(&body, point->mobility_domain);
		ncfg_buf_add_char(&body, '\n');
	}
	if (point->roaming_key) {
		ncfg_buf_add_text(&body, "\troaming_key = ");
		ncfg_render_quote_secret(&body, point->roaming_key);
		ncfg_buf_add_char(&body, '\n');
	}
	ncfg_buf_add_text(&body, "\twifi {\n");
	render_security(&point->security, &body);
	ncfg_buf_add_text(&body, "\t}\n");
	/* The network's own passwords (10.935), as references -- refused where the
	 * compiler would refuse them: a name hostapd's file cannot carry, or keys
	 * on a network that is not WPA2's alone. */
	if (point->key_count && (point->security.kind != NCFG_SECURITY_PSK ||
	        point->security.psk.proto != NCFG_PSK_PROTO_WPA2)) {
		ncfg_render_refuse(missing, "access_point", point->id,
		    "keys of its own on a network that is not WPA2's alone");
	}
	for (size_t key = 0; key < point->key_count; key++) {
		if (!ncfg_firewall_slot_name_valid(point->keys[key].name)) {
			ncfg_render_refuse(missing, "access_point", point->id, "a key named `%s`",
			    point->keys[key].name ? point->keys[key].name : "");
			continue;
		}
		ncfg_buf_add_text(&body, "\tkey ");
		ncfg_render_quote(&body, point->keys[key].name);
		ncfg_buf_add_text(&body, " {\n\t\tpassphrase = ");
		ncfg_render_quote_secret(&body, &point->keys[key].passphrase);
		ncfg_buf_add_char(&body, '\n');
		if (point->keys[key].zone) {
			ncfg_buf_add_text(&body, "\t\tzone = ");
			ncfg_render_quote(&body, point->keys[key].zone);
			ncfg_buf_add_char(&body, '\n');
		}
		ncfg_buf_add_text(&body, "\t}\n");
	}

	if (point->access_control) {
		const ncfg_access_control_t *acl = point->access_control;
		/* **What was written, where a list was named** (10.591): `stations`
		 * is then the lists resolved, and rendering it would save a profile
		 * that no longer follows the list. */
		char *const *addresses = acl->list_count ? acl->written : acl->stations;
		size_t       address_count = acl->list_count ? acl->written_count : acl->station_count;
		size_t       i;
		size_t       said = 0;

		ncfg_buf_addf(&body, "\taccess_control { %s = [",
		    acl->policy == NCFG_ACL_POLICY_ALLOW ? "allow" : "deny");
		for (i = 0; i < acl->list_count; i++, said++) {
			if (said) {
				ncfg_buf_add_text(&body, ", ");
			}
			ncfg_buf_add_char(&body, '"');
			ncfg_buf_add_text(&body, "@host_list:");
			ncfg_buf_add_text(&body, acl->lists[i]);
			ncfg_buf_add_char(&body, '"');
		}
		for (i = 0; i < address_count; i++, said++) {
			if (said) {
				ncfg_buf_add_text(&body, ", ");
			}
			ncfg_render_quote(&body, addresses[i]);
		}
		/* Where no list is named, `written` was not kept and the prefixes are
		 * the other half of what was written (10.591). */
		for (i = 0; !acl->list_count && i < acl->prefix_count; i++, said++) {
			if (said) {
				ncfg_buf_add_text(&body, ", ");
			}
			ncfg_render_quote(&body, acl->prefixes[i]);
		}
		ncfg_buf_add_text(&body, "] }\n");
	}

	/* An access point's label is its SSID too, and bounded the same way -- the
	 * same `ncfg_ssid_from_bytes` refusal, raised from the other of its two
	 * sites. Guarding the network's alone left this one faulting. */
	if (!point->id || point->id[0] == '\0' || strlen(point->id) > NCFG_SSID_MAX_LEN) {
		ncfg_render_refuse(missing, "access_point", point->id,
		    "a name of %zu octets, which an ssid cannot be (1 to %d)",
		    point->id ? strlen(point->id) : (size_t)0, NCFG_SSID_MAX_LEN);
		ncfg_buf_free(&body);
		return;
	}
	ncfg_render_opening(text, "access_point", point->id, overrides);
	ncfg_render_quote(text, point->id);
	ncfg_buf_addf(text, " {\n%s}\n", ncfg_buf_text(&body));
	ncfg_buf_free(&body);
}

/*
 * One `mesh` block (10.588).
 *
 * The label is the mesh ID and there is no key for a different one, so a
 * document whose two disagree -- which only one read from JSON can hold -- is
 * refused rather than written as a label that compiles to another mesh. The
 * rest are the lowering's refusals asked again, so nothing is written back that
 * the compiler would refuse: no channel, a channel outside its band, and a
 * security a mesh does not have.
 */
void ncfg_render_host_list(const ncfg_host_list_t *list, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	size_t i;

	/* The lowerer's refusal, asked again: a name it would not take back is a
	 * profile that does not load. */
	if (!ncfg_is_host_list_name(list->name)) {
		ncfg_render_refuse(missing, "host_list", list->name,
		    "a name a host list cannot have: letters, digits, `-`, `_` and `.`");
		return;
	}
	ncfg_render_opening(text, "host_list", list->name, overrides);
	ncfg_render_quote(text, list->name);
	ncfg_buf_add_text(text, " {\n\tmac = [");
	for (i = 0; i < list->mac_count; i++) {
		if (i) {
			ncfg_buf_add_text(text, ", ");
		}
		ncfg_render_quote(text, list->mac[i]);
	}
	ncfg_buf_add_text(text, "]\n");
	/* Only where it has some (10.1005). */
	if (list->address_count) {
		ncfg_buf_add_text(text, "\taddress = [");
		for (i = 0; i < list->address_count; i++) {
			if (i) {
				ncfg_buf_add_text(text, ", ");
			}
			ncfg_render_quote(text, list->addresses[i]);
		}
		ncfg_buf_add_text(text, "]\n");
	}
	/* Its files and their pins (10.1017), only where it reads some. */
	if (list->file_count) {
		ncfg_buf_add_text(text, "\tfile = [");
		for (i = 0; i < list->file_count; i++) {
			if (i) {
				ncfg_buf_add_text(text, ", ");
			}
			ncfg_render_quote(text, list->file[i]);
		}
		ncfg_buf_add_text(text, "]\n");
	}
	if (list->file_sha256_count) {
		ncfg_buf_add_text(text, "\tsha256 = [");
		for (i = 0; i < list->file_sha256_count; i++) {
			if (i) {
				ncfg_buf_add_text(text, ", ");
			}
			ncfg_render_quote(text, list->file_sha256[i]);
		}
		ncfg_buf_add_text(text, "]\n");
	}
	ncfg_buf_add_text(text, "}\n");
}

/* A zone (10.927): its name and what it reaches. Its compiled rules are not
 * written; the firewall's renderer leaves every `>` rule out. */
void ncfg_render_zone(const ncfg_zone_t *zone, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	size_t i;

	if (!ncfg_firewall_slot_name_valid(zone->name)) {
		ncfg_render_refuse(missing, "zone", zone->name,
		    "a name a zone cannot have: a letter, then letters, digits, `-` or `_`");
		return;
	}
	ncfg_render_opening(text, "zone", zone->name, overrides);
	ncfg_render_quote(text, zone->name);
	ncfg_buf_add_text(text, " {\n\treach = [");
	for (i = 0; i < zone->reach_count; i++) {
		if (i) {
			ncfg_buf_add_text(text, ", ");
		}
		ncfg_render_quote(text, zone->reach[i]);
	}
	ncfg_buf_add_text(text, "]\n");
	if (zone->host_count) {
		ncfg_buf_add_text(text, "\thosts = [");
		for (i = 0; i < zone->host_count; i++) {
			if (i) {
				ncfg_buf_add_text(text, ", ");
			}
			ncfg_render_quote(text, zone->hosts[i]);
		}
		ncfg_buf_add_text(text, "]\n");
	}
	if (zone->client_count) {
		ncfg_buf_add_text(text, "\tclients = [");
		for (i = 0; i < zone->client_count; i++) {
			if (i) {
				ncfg_buf_add_text(text, ", ");
			}
			ncfg_render_quote(text, zone->clients[i]);
		}
		ncfg_buf_add_text(text, "]\n");
	}
	if (zone->client_limit) {
		ncfg_buf_add_text(text, "\tclient_limit = ");
		ncfg_render_quote(text, zone->client_limit);
		ncfg_buf_add_text(text, "\n");
	}
	ncfg_buf_add_text(text, "}\n");
}

/* A `swconfig` block (10.1094): the switch's name and its VLANs, each the
 * canonical "VID: PORTS" the compiler made. A name it would refuse is not
 * written, so that what is written compiles again. */
void ncfg_render_swconfig(const ncfg_swconfig_t *sw, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	size_t length = sw->name ? strlen(sw->name) : 0u;
	size_t i;

	if (length == 0u || length >= 16u || strspn(sw->name, "abcdefghijklmnopqrstuvwxyz"
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != length) {
		ncfg_render_refuse(missing, "swconfig", sw->name,
		    "a name a switch cannot have: what `swconfig list` names it, as \"switch0\"");
		return;
	}
	ncfg_render_opening(text, "swconfig", sw->name, overrides);
	ncfg_render_quote(text, sw->name);
	ncfg_buf_add_text(text, " {\n\tvlans = [");
	for (i = 0; i < sw->vlan_count; i++) {
		if (i) {
			ncfg_buf_add_text(text, ", ");
		}
		ncfg_render_quote(text, sw->vlans[i]);
	}
	ncfg_buf_add_text(text, "]\n}\n");
}

/* One of a unifi block's optional switches: written only where it is a
 * choice, since absent is "leave the controller's" (10.1114). */
static void render_optbool(ncfg_buf_t *text, const char *indent, const char *key,
    ncfg_optbool_t value)
{
	if (value.has) {
		ncfg_buf_addf(text, "%s%s = %s\n", indent, key, value.value ? "true" : "false");
	}
}

/*
 * A `unifi` block (10.1114): the controller, then its VLANs and WiFi
 * networks, each a block of its own as written. The key is a reference and
 * never a value; an access point's security is one of the three the
 * compiler takes there, and anything else is refused rather than written
 * as something that would not compile again.
 */
void ncfg_render_unifi(const ncfg_unifi_t *unifi, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	size_t at;

	const char *why = NULL;

	if (!unifi->name || !unifi->url || !unifi->certificate || !unifi->api_key.name) {
		ncfg_render_refuse(missing, "unifi", unifi->name,
		    "a controller with no url, key or certificate, which would not compile again");
		return;
	}
	if (!ncfg_unifi_url_valid(unifi->url, &why)) {
		ncfg_render_refuse(missing, "unifi", unifi->name, "a `url` the compiler refuses: %s", why);
		return;
	}
	/* The compiler's canonical pin, and nothing else, compiles back to it. */
	if (strncmp(unifi->certificate, "sha256:", 7) != 0 || strlen(unifi->certificate) != 71u ||
	    strspn(unifi->certificate + 7, "0123456789abcdef") != 64u) {
		ncfg_render_refuse(missing, "unifi", unifi->name,
		    "a `certificate` that is not \"sha256:\" and 64 lowercase hex digits");
		return;
	}
	if (!unifi->site || unifi->site[0] == '\0') {
		ncfg_render_refuse(missing, "unifi", unifi->name, "an empty `site`");
		return;
	}
	for (at = 0; at < unifi->vlan_count; at++) {
		const char *name = unifi->vlans[at].name;

		if (!name || name[0] == '\0' || strpbrk(name, "\t\n\r")) {
			ncfg_render_refuse(missing, "unifi", unifi->name, "a vlan with no name, or a "
			    "control character in it");
			return;
		}
	}
	for (at = 0; at < unifi->access_point_count; at++) {
		const ncfg_unifi_access_point_t *point = &unifi->access_points[at];
		size_t                           other;
		int                              found = point->vlan == NULL;

		if (!point->name || point->name[0] == '\0' || strlen(point->name) > 32u ||
		    strpbrk(point->name, "\t\n\r")) {
			ncfg_render_refuse(missing, "unifi", unifi->name, "an access_point whose name "
			    "cannot be an SSID");
			return;
		}
		for (other = 0; !found && other < unifi->vlan_count; other++) {
			found = strcmp(point->vlan, unifi->vlans[other].name) == 0;
		}
		if (!found) {
			ncfg_render_refuse(missing, "unifi", unifi->name, "access_point `%s` on vlan `%s`, "
			    "which the block has no `vlan` for", point->name, point->vlan);
			return;
		}
		for (other = 0; other < point->band_count; other++) {
			if (!ncfg_is_band(point->bands[other])) {
				ncfg_render_refuse(missing, "unifi", unifi->name, "access_point `%s` on a band "
				    "that is not 2.4, 5 or 6", point->name);
				return;
			}
		}
	}
	ncfg_render_opening(text, "unifi", unifi->name, overrides);
	ncfg_render_quote(text, unifi->name);
	ncfg_buf_add_text(text, " {\n\turl = ");
	ncfg_render_quote(text, unifi->url);
	ncfg_buf_add_text(text, "\n\tapi_key = ");
	ncfg_render_quote_secret(text, &unifi->api_key);
	ncfg_buf_add_text(text, "\n\tcertificate = ");
	ncfg_render_quote(text, unifi->certificate);
	ncfg_buf_add_char(text, '\n');
	if (unifi->site && strcmp(unifi->site, NCFG_UNIFI_SITE_DEFAULT) != 0) {
		ncfg_buf_add_text(text, "\tsite = ");
		ncfg_render_quote(text, unifi->site);
		ncfg_buf_add_char(text, '\n');
	}
	for (at = 0; at < unifi->vlan_count; at++) {
		const ncfg_unifi_vlan_t *vlan = &unifi->vlans[at];

		ncfg_buf_add_text(text, "\tvlan ");
		ncfg_render_quote(text, vlan->name);
		ncfg_buf_addf(text, " {\n\t\tid = %lld\n", (long long)vlan->id);
		render_optbool(text, "\t\t", "enabled", vlan->enabled);
		ncfg_buf_add_text(text, "\t}\n");
	}
	for (at = 0; at < unifi->access_point_count; at++) {
		const ncfg_unifi_access_point_t *point = &unifi->access_points[at];
		const ncfg_security_t           *security = &point->security;
		size_t                           band;

		if (security->kind != NCFG_SECURITY_OPEN && security->kind != NCFG_SECURITY_OWE &&
		    security->kind != NCFG_SECURITY_PSK) {
			ncfg_render_refuse(missing, "unifi", unifi->name,
			    "access_point `%s` has a security a unifi access point cannot", point->name);
			continue;
		}
		ncfg_buf_add_text(text, "\taccess_point ");
		ncfg_render_quote(text, point->name);
		ncfg_buf_add_text(text, " {\n");
		if (point->vlan) {
			ncfg_buf_add_text(text, "\t\tvlan = ");
			ncfg_render_quote(text, point->vlan);
			ncfg_buf_add_char(text, '\n');
		}
		if (point->band_count) {
			ncfg_buf_add_text(text, "\t\tbands = [");
			for (band = 0; band < point->band_count; band++) {
				if (band) {
					ncfg_buf_add_text(text, ", ");
				}
				ncfg_render_quote(text, point->bands[band]);
			}
			ncfg_buf_add_text(text, "]\n");
		}
		render_optbool(text, "\t\t", "enabled", point->enabled);
		render_optbool(text, "\t\t", "hidden", point->hidden);
		render_optbool(text, "\t\t", "fast_roaming", point->fast_roaming);
		render_optbool(text, "\t\t", "steering", point->steering);
		render_optbool(text, "\t\t", "isolate_stations", point->isolate_stations);
		ncfg_buf_add_text(text, "\t\twifi {\n");
		if (security->kind == NCFG_SECURITY_PSK) {
			ncfg_buf_add_text(text, "\t\t\tpsk = ");
			ncfg_render_quote_secret(text, &security->psk.passphrase);
			ncfg_buf_add_char(text, '\n');
			if (security->psk.proto != NCFG_PSK_PROTO_WPA2_WPA3) {
				ncfg_buf_addf(text, "\t\t\tproto = \"%s\"\n",
				    ncfg_render_word_or_gap(ncfg_render_word(psk_proto_words,
				        NCFG_COUNT_OF(psk_proto_words), security->psk.proto)));
			}
		} else if (security->kind == NCFG_SECURITY_OWE) {
			ncfg_buf_add_text(text, "\t\t\towe = true\n");
		} else {
			ncfg_buf_add_text(text, "\t\t\topen = true\n");
		}
		ncfg_buf_add_text(text, "\t\t}\n\t}\n");
	}
	ncfg_buf_add_text(text, "}\n");
}

/* A list of strings as `key = ["a", "b"]`, for a record's addresses. */
static void render_word_list(ncfg_buf_t *text, const char *key, char *const *words,
    size_t count)
{
	size_t at;

	if (!count) {
		return;
	}
	ncfg_buf_addf(text, "\t%s = [", key);
	for (at = 0; at < count; at++) {
		if (at) {
			ncfg_buf_add_text(text, ", ");
		}
		ncfg_render_quote(text, words[at]);
	}
	ncfg_buf_add_text(text, "]\n");
}

/*
 * A DNS record (0303), refused where `ncfg_dns_record_check` would refuse it
 * -- the lowerer asks the same question, so a profile never carries a record
 * it would not load.
 */
void ncfg_render_dns_record(const ncfg_dns_record_t *record, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	const char *why = NULL;
	const struct {
		const char *key;
		const char *value;
	} texts[] = {
		{ "cname", record->cname },
		{ "mx", record->mx },
		{ "txt", record->txt },
		{ "srv", record->srv },
	};
	const struct {
		const char          *key;
		const ncfg_optint_t *value;
	} numbers[] = {
		{ "preference", &record->preference },
		{ "port", &record->port },
		{ "priority", &record->priority },
		{ "weight", &record->weight },
	};
	size_t at;

	if (!ncfg_dns_record_check(record, &why)) {
		ncfg_render_refuse(missing, "dns_record", record->name, "%s",
		    why ? why : "it cannot be served");
		return;
	}
	ncfg_render_opening(text, "dns_record", record->name, overrides);
	ncfg_render_quote(text, record->name);
	ncfg_buf_add_text(text, " {\n");
	render_word_list(text, "address", record->address, record->address_count);
	for (at = 0; at < sizeof(texts) / sizeof(texts[0]); at++) {
		if (texts[at].value) {
			ncfg_buf_addf(text, "\t%s = ", texts[at].key);
			ncfg_render_quote(text, texts[at].value);
			ncfg_buf_add_char(text, '\n');
		}
	}
	for (at = 0; at < sizeof(numbers) / sizeof(numbers[0]); at++) {
		if (numbers[at].value->has) {
			ncfg_buf_addf(text, "\t%s = %lld\n", numbers[at].key,
			    (long long)numbers[at].value->value);
		}
	}
	render_word_list(text, "forward", record->forward, record->forward_count);
	ncfg_buf_add_text(text, "}\n");
}

/* A block list (0305), refused where `ncfg_block_list_check` would refuse it. */
void ncfg_render_block_list(const ncfg_block_list_t *list, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	const char *why = NULL;

	if (!ncfg_block_list_check(list, &why)) {
		ncfg_render_refuse(missing, "block_list", list->name, "%s",
		    why ? why : "it cannot be applied");
		return;
	}
	ncfg_render_opening(text, "block_list", list->name, overrides);
	ncfg_render_quote(text, list->name);
	ncfg_buf_add_text(text, " {\n");
	render_word_list(text, "file", list->file, list->file_count);
	render_word_list(text, "url", list->url, list->url_count);
	render_word_list(text, "domain", list->domain, list->domain_count);
	render_word_list(text, "allow", list->allow, list->allow_count);
	ncfg_buf_add_text(text, "}\n");
}

void ncfg_render_mesh(const ncfg_mesh_t *mesh, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	ncfg_buf_t  body;
	const char *band;
	size_t      length = strlen(mesh->id ? mesh->id : "");

	if (!mesh->id || length == 0u || length > NCFG_SSID_MAX_LEN ||
	    length != mesh->mesh_id.length || memcmp(mesh->id, mesh->mesh_id.bytes, length) != 0) {
		ncfg_render_refuse(missing, "mesh", mesh->id,
		    "a mesh ID that is not its label, which the language cannot say");
		return;
	}
	if (!mesh->channel.has) {
		ncfg_render_refuse(missing, "mesh", mesh->id, "no channel, which a mesh needs");
		return;
	}
	band = ncfg_access_point_effective_band(mesh->band, &mesh->channel);
	if (band && !ncfg_channel_in_band(band, mesh->channel.value)) {
		ncfg_render_refuse(missing, "mesh", mesh->id,
		    "channel %lld, which is not in the %s GHz band", (long long)mesh->channel.value,
		    band);
		return;
	}
	if (mesh->security.kind != NCFG_SECURITY_OPEN &&
	    !(mesh->security.kind == NCFG_SECURITY_PSK &&
	    mesh->security.psk.proto != NCFG_PSK_PROTO_WPA2)) {
		ncfg_render_refuse(missing, "mesh", mesh->id,
		    "security a mesh does not have: SAE or none");
		return;
	}

	ncfg_buf_init(&body, 0);
	ncfg_buf_add_text(&body, "\tdevice = ");
	ncfg_render_quote(&body, mesh->device);
	ncfg_buf_add_char(&body, '\n');
	ncfg_buf_addf(&body, "\tchannel = %lld\n", (long long)mesh->channel.value);
	if (mesh->band) {
		ncfg_buf_add_text(&body, "\tband = ");
		ncfg_render_quote(&body, mesh->band);
		ncfg_buf_add_char(&body, '\n');
	}
	ncfg_buf_add_text(&body, "\twifi {\n");
	render_security(&mesh->security, &body);
	ncfg_buf_add_text(&body, "\t}\n");
	ncfg_render_opening(text, "mesh", mesh->id, overrides);
	ncfg_render_quote(text, mesh->id);
	ncfg_buf_addf(text, " {\n%s}\n", ncfg_buf_text(&body));
	ncfg_buf_free(&body);
}

void ncfg_render_network(const ncfg_wifi_network_t *network, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing)
{
	const char *id = network->id;
	ncfg_buf_t  body;

	ncfg_buf_init(&body, 0);
	render_network_keys(network, &body);

	ncfg_buf_add_text(&body, "\twifi {\n");
	render_security(&network->security, &body);
	if (!network->autoconnect) {
		ncfg_buf_add_text(&body, "\t\tautoconnect = false\n");
	}
	/* Also dropped in silence, and it lives inside `wifi` rather than beside
	 * it. **The block whenever it exists, and in it what was written** (10.769):
	 * this wrote every value whenever the block existed, which pinned the two a
	 * person had not chosen at today's defaults -- the opposite failure from
	 * the probe's, and the same rule. An empty block is still written, being
	 * a different document from no block at all. */
	if (network->roam) {
		/*
		 * **Both of the compiler's own tests, from the model**, because the
		 * members' ranges are wider than the language: `signal` is `R_I32` and
		 * dBm is negative, and the two intervals are each `R_U32` with an order
		 * between them that neither range can express. A document read from JSON
		 * holds such a policy, and before this it was written out and then
		 * rejected by the program that wrote it.
		 *
		 * Found by a sweep over every numeric leaf of a renderable document
		 * rather than by reading the lowering: these two messages say "is not a
		 * signal strength" and "cannot be longer than", so the grep that
		 * enumerated the other six constraints by their wording missed both.
		 */
		const ncfg_roam_policy_t *roam = network->roam;

		if (!ncfg_roam_signal_in_range(ncfg_roam_signal(roam))) {
			ncfg_render_refuse(missing, "network", id,
			    "a roam signal of %lld, which is not dBm (%d to %d)",
			    (long long)ncfg_roam_signal(roam), NCFG_ROAM_SIGNAL_MIN,
			    NCFG_ROAM_SIGNAL_MAX);
		} else if (!ncfg_roam_intervals_ordered(ncfg_roam_interval(roam),
		    ncfg_roam_slow_interval(roam))) {
			ncfg_render_refuse(missing, "network", id,
			    "a roam `interval` of %lld longer than its `slow_interval` of %lld",
			    (long long)ncfg_roam_interval(roam), (long long)ncfg_roam_slow_interval(roam));
		} else {
			ncfg_buf_add_text(&body, "\t\troam {\n");
			if (roam->signal.has) {
				ncfg_buf_addf(&body, "\t\t\tsignal = %lld\n", (long long)roam->signal.value);
			}
			if (roam->interval.has) {
				ncfg_buf_addf(&body, "\t\t\tinterval = %lld\n",
				    (long long)roam->interval.value);
			}
			if (roam->slow_interval.has) {
				ncfg_buf_addf(&body, "\t\t\tslow_interval = %lld\n",
				    (long long)roam->slow_interval.value);
			}
			ncfg_buf_add_text(&body, "\t\t}\n");
		}
	}
	ncfg_buf_add_text(&body, "\t}\n");

	/* All three were dropped in silence, and they are the worst of the set: a
	 * `network` block takes the same `config`, `routes` and `dns` an interface
	 * does, so a profile that lost them brought the machine back on DHCP
	 * against the wrong nameserver. */
	render_addressing(network->addressing, network->addressing_count, "network", id, &body,
	    missing);
	render_routes(network->routes, network->route_count, "network", id, &body, missing);
	if (network->dns && !ncfg_render_dns(network->dns, "\t", &body)) {
		/* Present and empty says the same thing here as on an interface. */
		ncfg_buf_add_text(&body, "\tdns { }\n");
	}
	/* Refused for the reason `ncfg_render_interface` gives at the same
	 * refusal, and it is the same reason rather than a matching one: the
	 * document holds a hook's path and hash and never its shell, so there is
	 * nothing here to write a phase block back from. Not "yet". */
	if (network->hook_count > 0) {
		ncfg_render_refuse(missing, "network", id, "hooks");
	}

	/* The label IS the SSID, so it is empty-to-32-octets like one. An empty label
	 * renders as `network "" {` and leaves nothing to call the network; a label
	 * past `NCFG_SSID_MAX_LEN` is one `ncfg_ssid_from_bytes` refuses. The `id` is
	 * a separate string from `ssid` and carries no length of its own, so a
	 * document read from JSON can hold a long one beside a legal ssid. */
	if (!id || id[0] == '\0') {
		ncfg_render_refuse(missing, "network", NULL,
		    "a network with no name, which the language has no way to write");
		ncfg_buf_free(&body);
		return;
	}
	if (strlen(id) > NCFG_SSID_MAX_LEN) {
		ncfg_render_refuse(missing, "network", id,
		    "a name of %zu octets, which is more than an ssid's %d", strlen(id),
		    NCFG_SSID_MAX_LEN);
		ncfg_buf_free(&body);
		return;
	}
	ncfg_render_opening(text, "network", id, overrides);
	ncfg_render_quote(text, id);
	ncfg_buf_addf(text, " {\n%s}\n", ncfg_buf_text(&body));
	ncfg_buf_free(&body);
}
