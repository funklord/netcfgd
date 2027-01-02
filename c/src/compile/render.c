/*
 * render.c -- the renderer's machinery, its host-wide policy, and the walk.
 *
 * Lives beside the parser deliberately, so that a key added to one is under
 * the nose of whoever adds it to the other. `render_private.h` says why this
 * module is three files and which one holds what.
 *
 * THE SPELLINGS ARE THE LANGUAGE'S, NEVER THE DOCUMENT'S
 *   Several word sets across these three files duplicate tables that already
 *   exist in the model, and the duplication is the point rather than an
 *   oversight: the document spells an interface kind `wire_guard` and
 *   `open_vpn`, and the configuration language spells the same two `wireguard`
 *   and `openvpn`. It spells a WPA generation `wpa2_wpa3`, and the language
 *   reads `wpa2+wpa3` and `wpa2wpa3` and neither of those. Reaching for
 *   `ncfg_interface_kind_name` here would compile a block with the feature
 *   silently missing, which is a defect this project has shipped twice. Each
 *   table says in its own comment which side it is on.
 *
 * WHAT WAS WRITTEN IS WRITTEN, WHAT WAS NOT IS LEFT OUT
 *   A value is written where the configuration gave it, whatever it equals,
 *   and left out where it did not -- so a person reading the profile can tell
 *   what was chosen from what was merely true, and a choice survives the day
 *   its default moves. That is the holder's rule (`working-practice.md`, *A
 *   config file records choices, not values*), and it needs the model to say
 *   which a value was: an `ncfg_optint_t` or an enum with a "default" member,
 *   not a number the compiler filled in.
 *
 *   This read "a value equal to the parser's default is not written" until
 *   10.767, which is the opposite rule wearing the same purpose: it could not
 *   tell `down_after = 3` written from 3 inherited, and the probe -- the one
 *   block whose numbers the compiler filled in -- lost every chosen default on
 *   a `profile save`. A bond's `mode` is still written whatever it is, because
 *   the *parser* requires the key even though the model defaults it: a model
 *   default and a language default are not the same fact.
 *
 * A CHOICE THE ROUND TRIP CANNOT SEE NEEDS AN ASSERTION ON THE TEXT
 *   Adding a form here? Ask whether it changes what the document MEANS or what
 *   the file SAYS. The round trip and four corpora cover the first. For the
 *   second they are structurally blind, because both forms compile to the same
 *   document -- so no number of further corpora helps, and only an assertion
 *   on the output's bytes can tell them apart.
 *
 *   Seven such choices exist today and all seven are pinned that way: the
 *   canonical spelling of an alias, omitting a block that is entirely default,
 *   a newline written raw rather than escaped, a label bare rather than
 *   quoted, a single-entry list bracketed rather than bare, a rate under the
 *   largest suffix that divides it, and a `qdisc` in the short form. Three of
 *   those were found missing in one pass after the first two had been fixed
 *   separately, which is what the class costs when it has no name: each
 *   instance looks like its own oversight.
 */
#include "ncfg/schedule.h"
#include "ncfg/render.h"

#include "lower_internal.h"
#include "render_private.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/lex.h"
#include "ncfg/value.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The three words `connectivity { requires = ... }` takes, from
 * `netcfgd-model/src/connectivity.rs`. The same on both sides. */
static const char *const requires_words[] = { "route", "probe", "address" };

const char *ncfg_render_word(const char *const *words, size_t count, int which)
{
	if (which < 0 || (size_t)which >= count) {
		return NULL;
	}
	return words[(size_t)which];
}

const char *ncfg_render_word_or_gap(const char *word)
{
	return word ? word : "?";
}

/* ------------------------------------------------------------------------ *
 * The override set
 * ------------------------------------------------------------------------ */

void ncfg_overrides_init(ncfg_overrides_t *overrides)
{
	if (!overrides) {
		return;
	}
	overrides->keys = NULL;
	overrides->count = 0;
	overrides->capacity = 0;
}

void ncfg_overrides_free(ncfg_overrides_t *overrides)
{
	size_t i;

	if (!overrides) {
		return;
	}
	for (i = 0; i < overrides->count; i++) {
		free(overrides->keys[i]);
	}
	free(overrides->keys);
	ncfg_overrides_init(overrides);
}

/* Grow a `char **` by one slot. Shared by the override set and the refusal
 * list because they are the same list with different contents, and two copies
 * of a growth loop is two places for an off-by-one. */
static int push_string(char ***items, size_t *count, size_t *capacity, char *owned)
{
	if (*count == *capacity) {
		size_t wanted = *capacity ? *capacity * 2u : 8u;
		char **grown = realloc(*items, wanted * sizeof(*grown));

		if (!grown) {
			return 0;
		}
		*items = grown;
		*capacity = wanted;
	}
	(*items)[(*count)++] = owned;
	return 1;
}

/* `"<kind> <name>"`, which is the Rust's key spelling kept exactly, so a
 * caller ported from that side needs no translation. */
static char *override_key(const char *kind, const char *name)
{
	size_t kind_length = strlen(kind ? kind : "");
	size_t name_length = strlen(name ? name : "");
	char  *key = malloc(kind_length + name_length + 2u);

	if (!key) {
		return NULL;
	}
	memcpy(key, kind ? kind : "", kind_length);
	key[kind_length] = ' ';
	memcpy(key + kind_length + 1u, name ? name : "", name_length);
	key[kind_length + 1u + name_length] = '\0';
	return key;
}

int ncfg_overrides_add(ncfg_overrides_t *overrides, const char *kind, const char *name, char *err,
    size_t err_size)
{
	char *key;

	if (!overrides) {
		ncfg_error_set(err, err_size, "an override was recorded with nowhere to put it");
		return 0;
	}
	key = override_key(kind, name);
	if (!key || !push_string(&overrides->keys, &overrides->count, &overrides->capacity, key)) {
		free(key);
		ncfg_error_set(err, err_size, "out of memory recording an override");
		return 0;
	}
	return 1;
}

int ncfg_overrides_has(const ncfg_overrides_t *overrides, const char *kind, const char *name)
{
	size_t i;
	char  *key;
	int    found = 0;

	if (!overrides || overrides->count == 0) {
		return 0;
	}
	key = override_key(kind, name);
	if (!key) {
		return 0;
	}
	for (i = 0; i < overrides->count && !found; i++) {
		found = strcmp(overrides->keys[i], key) == 0;
	}
	free(key);
	return found;
}

/* ------------------------------------------------------------------------ *
 * The refusal list
 * ------------------------------------------------------------------------ */

void ncfg_unrenderable_init(ncfg_unrenderable_t *missing)
{
	if (!missing) {
		return;
	}
	missing->items = NULL;
	missing->count = 0;
	missing->capacity = 0;
	missing->failed = 0;
}

void ncfg_unrenderable_free(ncfg_unrenderable_t *missing)
{
	size_t i;

	if (!missing) {
		return;
	}
	for (i = 0; i < missing->count; i++) {
		free(missing->items[i]);
	}
	free(missing->items);
	ncfg_unrenderable_init(missing);
}

void ncfg_render_refuse(ncfg_unrenderable_t *missing, const char *scope, const char *name,
    const char *format, ...)
{
	va_list args;
	int     wanted;
	size_t  prefix;
	char   *text;

	if (!missing || missing->failed) {
		return;
	}
	va_start(args, format);
	wanted = vsnprintf(NULL, 0, format, args);
	va_end(args);
	if (wanted < 0) {
		missing->failed = 1;
		return;
	}
	prefix = 0;
	if (scope) {
		prefix = strlen(scope) + 2u; /* the scope and the ": " after it */
		if (name) {
			prefix += strlen(name) + 1u; /* and a space before the name */
		}
	}
	text = malloc(prefix + (size_t)wanted + 1u);
	if (!text) {
		missing->failed = 1;
		return;
	}
	if (scope) {
		int written = name ? snprintf(text, prefix + 1u, "%s %s: ", scope, name)
		                   : snprintf(text, prefix + 1u, "%s: ", scope);

		if (written < 0) {
			free(text);
			missing->failed = 1;
			return;
		}
	}
	va_start(args, format);
	wanted = vsnprintf(text + prefix, (size_t)wanted + 1u, format, args);
	va_end(args);
	if (wanted < 0 ||
	    !push_string(&missing->items, &missing->count, &missing->capacity, text)) {
		free(text);
		missing->failed = 1;
	}
}

/* ------------------------------------------------------------------------ *
 * Writing values the lexer reads back
 * ------------------------------------------------------------------------ */

/* The one escape loop, so that a key added anywhere cannot be written through
 * a second one that forgot the backslash. */
static void add_escaped(ncfg_buf_t *out, const char *value)
{
	const char *at;

	for (at = value ? value : ""; *at; at++) {
		if (*at == '\\' || *at == '"') {
			ncfg_buf_add_char(out, '\\');
		}
		ncfg_buf_add_char(out, *at);
	}
}

void ncfg_render_quote(ncfg_buf_t *out, const char *value)
{
	ncfg_buf_add_char(out, '"');
	add_escaped(out, value);
	ncfg_buf_add_char(out, '"');
}

void ncfg_render_quote_secret(ncfg_buf_t *out, const ncfg_secret_ref_t *reference)
{
	static const char *const prefixes[] = { "@secret:", "@secret:keyring:", "@secret:pass:",
		"@secret:exec:", "@secret:estate:" };
	const char *prefix = ncfg_render_word(prefixes, NCFG_COUNT_OF(prefixes),
	    reference->provider);

	ncfg_buf_add_char(out, '"');
	ncfg_buf_add_text(out, prefix ? prefix : "@secret:");
	add_escaped(out, reference->name);
	ncfg_buf_add_char(out, '"');
}

/* ------------------------------------------------------------------------ *
 * Lists
 * ------------------------------------------------------------------------ */

void ncfg_render_list_init(ncfg_render_list_t *list)
{
	ncfg_buf_init(&list->joined, 0);
	list->count = 0;
}

void ncfg_render_list_free(ncfg_render_list_t *list)
{
	ncfg_buf_free(&list->joined);
	list->count = 0;
}

ncfg_buf_t *ncfg_render_list_next(ncfg_render_list_t *list)
{
	if (list->count > 0) {
		ncfg_buf_add_text(&list->joined, ", ");
	}
	list->count++;
	return &list->joined;
}

void ncfg_render_list_emit(ncfg_buf_t *body, const char *indent, const char *key,
    const ncfg_render_list_t *list, int always_bracket)
{
	if (list->count == 0) {
		return;
	}
	ncfg_buf_addf(body, "%s%s = ", indent, key);
	if (always_bracket || list->count > 1u) {
		ncfg_buf_addf(body, "[%s]\n", ncfg_buf_text(&list->joined));
	} else {
		ncfg_buf_addf(body, "%s\n", ncfg_buf_text(&list->joined));
	}
}

/*
 * A block label: bare where the lexer would read it back as one, quoted where
 * it would not.
 *
 * **The names are not hypothetical.** An `interface` and a `device` label were
 * always written bare, so a name the compiler accepts -- through a quoted
 * label, which `parse.c` has always taken, or as a string in a bond's
 * `members` -- could render to text that does not parse. `.th0` and `2eth` are
 * both names the kernel creates happily, and a leading digit is an ordinary way
 * to name a mobile interface (`4g0`). On such a machine `ncfg profile save`
 * refused, because the snapshot it rendered would not compile.
 *
 * Asked of the lexer's own predicates rather than restating the rule, which is
 * why `eth0.42` -- the universal spelling of a VLAN interface -- stays bare: a
 * dot is legal inside an identifier and not at its start. A second copy of that
 * rule would go wrong silently, the renderer emitting bare labels the lexer had
 * stopped accepting.
 *
 * Found on the Rust side and fixed in both; the two renderers were written
 * independently and had the same hole.
 */
void ncfg_render_label(ncfg_buf_t *text, const char *name)
{
	const unsigned char *bytes = (const unsigned char *)(name ? name : "");
	size_t               i;
	int                  bare;

	/* An empty label cannot be bare: quoting says so, where writing nothing
	 * would silently produce `device {`. */
	bare = bytes[0] != '\0' && ncfg_is_ident_start(bytes[0]);
	for (i = 1u; bare && bytes[i] != '\0'; i++) {
		if (!ncfg_is_ident_continue(bytes[i])) {
			bare = 0;
		}
	}
	if (bare) {
		ncfg_buf_add_text(text, (const char *)bytes);
	} else {
		ncfg_render_quote(text, (const char *)bytes);
	}
}

void ncfg_render_opening(ncfg_buf_t *text, const char *kind, const char *name,
    const ncfg_overrides_t *overrides)
{
	ncfg_buf_add_char(text, '\n');
	if (ncfg_overrides_has(overrides, kind, name)) {
		ncfg_buf_add_text(text, "override ");
	}
	ncfg_buf_add_text(text, kind);
	ncfg_buf_add_char(text, ' ');
}

/* ------------------------------------------------------------------------ *
 * DNS
 * ------------------------------------------------------------------------ */

/*
 * A DNS scope, and whether it wrote anything.
 *
 * The answer matters to the two callers that have one: **an empty `dns { }` is
 * a statement, not an absence.** On an interface or a network it says "use the
 * nameservers this network hands out" -- decision 0007 makes a per-interface
 * policy a scope in its own right rather than an overlay -- so the block being
 * present and empty differs from its being absent, and a profile that lost it
 * would come back ignoring the lease's resolvers. Writing nothing when every
 * field is at its default is right for `global`, where the block carries no
 * meaning of its own, and was wrong for the other two.
 */
int ncfg_render_dns(const ncfg_dns_policy_t *dns, const char *indent, ncfg_buf_t *body)
{
	static const char *const transports[] = { "plain", "tls" };
	static const char *const dnssecs[] = { "no", "allow", "yes" };
	ncfg_render_list_t servers;
	ncfg_render_list_t search;
	ncfg_render_list_t domains;
	ncfg_render_list_t options;
	const char        *mode = NULL;
	int                mode_differs;
	size_t             i;

	ncfg_render_list_init(&servers);
	for (i = 0; i < dns->server_count; i++) {
		const ncfg_dns_server_t *server = &dns->servers[i];
		ncfg_buf_t               text;

		/* The language's spelling, which is resolved's: `[v6]:port` and
		 * `v4:port`, then `#name` (0339). */
		ncfg_buf_init(&text, 0);
		if (server->port.has) {
			ncfg_buf_addf(&text, strchr(server->addr ? server->addr : "", ':') ? "[%s]:%lld"
			                                                                   : "%s:%lld",
			    server->addr ? server->addr : "", (long long)server->port.value);
		} else {
			ncfg_buf_add_text(&text, server->addr ? server->addr : "");
		}
		if (server->sni) {
			ncfg_buf_addf(&text, "#%s", server->sni);
		}
		ncfg_render_quote(ncfg_render_list_next(&servers), ncfg_buf_text(&text));
		ncfg_buf_free(&text);
	}
	ncfg_render_list_init(&options);
	for (i = 0; i < dns->option_count; i++) {
		ncfg_render_quote(ncfg_render_list_next(&options), dns->options[i]);
	}
	ncfg_render_list_init(&search);
	for (i = 0; i < dns->search_count; i++) {
		ncfg_render_quote(ncfg_render_list_next(&search), dns->search[i]);
	}
	ncfg_render_list_init(&domains);
	for (i = 0; i < dns->domain_count; i++) {
		ncfg_buf_t *slot = ncfg_render_list_next(&domains);

		/* The `~` is the exclusive marker the parser reads back. A routing
		 * domain and a search suffix are two lists here and one list
		 * distinguished by that prefix in the text. */
		ncfg_buf_add_char(slot, '"');
		if (dns->domains[i].exclusive) {
			ncfg_buf_add_char(slot, '~');
		}
		ncfg_buf_add_text(slot, dns->domains[i].suffix ? dns->domains[i].suffix : "");
		ncfg_buf_add_char(slot, '"');
	}

	mode = ncfg_dns_mode_name(dns->mode.mode);
	mode_differs = dns->mode.mode != NCFG_DNS_MODE_NONE;

	if (servers.count == 0 && search.count == 0 && domains.count == 0 && options.count == 0 &&
	    !dns->transport.has && !dns->dnssec.has && !mode_differs) {
		ncfg_render_list_free(&servers);
		ncfg_render_list_free(&search);
		ncfg_render_list_free(&domains);
		ncfg_render_list_free(&options);
		return 0;
	}
	ncfg_buf_addf(body, "%sdns {\n", indent);
	if (mode && mode_differs) {
		ncfg_buf_addf(body, "%s\tmode = \"%s\"\n", indent, mode);
	}
	ncfg_render_list_emit(body, indent, "\tservers", &servers, 1);
	ncfg_render_list_emit(body, indent, "\tsearch", &search, 1);
	ncfg_render_list_emit(body, indent, "\tdomains", &domains, 1);
	ncfg_render_list_emit(body, indent, "\toptions", &options, 1);
	/* Written where stated, whatever it equals: a stated `plain` is a choice
	 * a later default must not take away. */
	if (dns->transport.has && dns->transport.value >= 0 &&
	    dns->transport.value < (int64_t)NCFG_COUNT_OF(transports)) {
		ncfg_buf_addf(body, "%s\ttransport = \"%s\"\n", indent,
		    transports[dns->transport.value]);
	}
	if (dns->dnssec.has && dns->dnssec.value >= 0 &&
	    dns->dnssec.value < (int64_t)NCFG_COUNT_OF(dnssecs)) {
		ncfg_buf_addf(body, "%s\tdnssec = \"%s\"\n", indent, dnssecs[dns->dnssec.value]);
	}
	ncfg_buf_addf(body, "%s}\n", indent);
	ncfg_render_list_free(&servers);
	ncfg_render_list_free(&search);
	ncfg_render_list_free(&domains);
	ncfg_render_list_free(&options);
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Host-wide policy
 * ------------------------------------------------------------------------ */

/* `root`, `any`, `user:NAME` or `group:NAME`, which is the whole shape -- four
 * of them, deliberately, and no expression language. */
static void quote_principal(ncfg_buf_t *body, const ncfg_principal_t *principal)
{
	ncfg_buf_t text;

	ncfg_buf_init(&text, 0);
	switch (principal->kind) {
	case NCFG_PRINCIPAL_ANY:
		ncfg_buf_add_text(&text, "any");
		break;
	case NCFG_PRINCIPAL_USER:
		ncfg_buf_addf(&text, "user:%s", principal->name ? principal->name : "");
		break;
	case NCFG_PRINCIPAL_GROUP:
		ncfg_buf_addf(&text, "group:%s", principal->name ? principal->name : "");
		break;
	default:
		ncfg_buf_add_text(&text, "root");
		break;
	}
	ncfg_render_quote(body, ncfg_buf_text(&text));
	ncfg_buf_free(&text);
}

static int principal_is_root(const ncfg_principal_t *principal)
{
	return principal->kind == NCFG_PRINCIPAL_ROOT;
}

static void render_control(const ncfg_control_t *control, ncfg_buf_t *body)
{
	static const char *const keys[] = { "view", "laptop", "admin" };
	const ncfg_principal_t  *tiers[3];
	/*
	 * A loop over one of these indexes the other, and the sibling's length is
	 * written by hand, so adding a key without its value reads past the end and
	 * dereferences what it finds.
	 *
	 * **gcc already says something, and what it says is a property of the
	 * optimisation level rather than of the source.** Measured on the break
	 * itself -- a fifth bridge key with no fifth value -- at this tree's warning
	 * flags: `iteration 4 invokes undefined behavior` at `-Os`, `-O2` and `-Og`,
	 * and NOTHING at `-O0`, the diagnostic coming from the loop optimiser. There
	 * is no `-Werror` here either, so where it does speak it is a line a build
	 * scrolls past.
	 *
	 * So this is not redundant with the warning and does not replace it: it is a
	 * hard error at every level, including the one where the compiler is silent.
	 * Same device as the `sizeof(ncfg_device_t)` assertion in render_device.c and
	 * for the same reason -- make the rot loud at build time.
	 */
	_Static_assert(NCFG_COUNT_OF(keys) == NCFG_COUNT_OF(tiers),
	    "a tiers per keys");
	size_t                   i;

	tiers[0] = &control->view;
	tiers[1] = &control->laptop;
	tiers[2] = &control->root;
	/* The default -- every tier the netcfgd group's (10.994) -- is left out, so
	 * it goes on following the default; anything else is written whole. */
	if (ncfg_control_is_default(control)) {
		return;
	}
	ncfg_buf_add_text(body, "\tcontrol {\n");
	/* The principals only where they differ: a block written for one user's
	 * grant (0347) must not pin the tiers everybody else follows. */
	if (!ncfg_principal_is_default(&control->view) ||
	    !ncfg_principal_is_default(&control->laptop) ||
	    control->root.kind != NCFG_PRINCIPAL_ROOT) {
		for (i = 0; i < NCFG_COUNT_OF(keys); i++) {
			ncfg_buf_addf(body, "\t\t%s = ", keys[i]);
			quote_principal(body, tiers[i]);
			ncfg_buf_add_char(body, '\n');
		}
	}
	for (i = 0; i < control->user_count; i++) {
		const ncfg_grant_t *grant = &control->users[i];
		const char         *word = ncfg_grant_tier_word(grant->tier);

		ncfg_buf_add_text(body, "\t\tuser ");
		ncfg_render_label(body, grant->user);
		ncfg_buf_addf(body, " {\n\t\t\ttier = \"%s\"\n", word ? word : "none");
		if (grant->estate) {
			ncfg_buf_add_text(body, "\t\t\testate = true\n");
		}
		ncfg_buf_add_text(body, "\t\t}\n");
	}
	ncfg_buf_add_text(body, "\t}\n");
}

/* `upnp { }`, `iptv { }` or `ipv6_relay { }` as written, or nothing where it is off (0310,
 * 10.1178, 10.1179). */
static void render_upnp(const char *key, const ncfg_upnp_t *upnp, ncfg_buf_t *body)
{
	ncfg_render_list_t list;
	size_t             at;

	if (!upnp) {
		return;
	}
	ncfg_buf_addf(body, "\t%s {\n", key);
	ncfg_render_list_init(&list);
	for (at = 0; at < upnp->lan_count; at++) {
		ncfg_render_quote(ncfg_render_list_next(&list), upnp->lan[at]);
	}
	ncfg_render_list_emit(body, "\t\t", "lan", &list, 0);
	ncfg_render_list_free(&list);
	if (upnp->uplink) {
		ncfg_buf_add_text(body, "\t\tuplink = ");
		ncfg_render_quote(body, upnp->uplink);
		ncfg_buf_add_char(body, '\n');
	}
	ncfg_buf_add_text(body, "\t}\n");
}

/* `in_use { ... }` (10.1042): only the keys a choice was made for, so a
 * profile saved from a document that follows the defaults goes on following
 * them. */
static void render_in_use(const ncfg_in_use_policy_t *policy, ncfg_buf_t *body)
{
	if (!policy || (!policy->nfs.has && !policy->ssh.has && !policy->estate.has)) {
		return;
	}
	ncfg_buf_add_text(body, "\tin_use {\n");
	if (policy->nfs.has) {
		ncfg_buf_addf(body, "\t\tnfs = %s\n", policy->nfs.value ? "true" : "false");
	}
	if (policy->ssh.has) {
		ncfg_buf_addf(body, "\t\tssh = %s\n", policy->ssh.value ? "true" : "false");
	}
	if (policy->estate.has) {
		ncfg_buf_addf(body, "\t\testate = %s\n", policy->estate.value ? "true" : "false");
	}
	ncfg_buf_add_text(body, "\t}\n");
}

static void render_remote(const ncfg_remote_policy_t *remote, ncfg_buf_t *body)
{
	static const char *const keys[] = { "view", "laptop", "admin" };
	int                      tiers[3];
	/* Paired, as above. */
	_Static_assert(NCFG_COUNT_OF(keys) == NCFG_COUNT_OF(tiers),
	    "a tiers per keys");
	size_t                   i;

	tiers[0] = remote->view;
	tiers[1] = remote->laptop;
	tiers[2] = remote->root;
	if (!tiers[0] && !tiers[1] && !tiers[2] && principal_is_root(&remote->agent) &&
	    !remote->visitors.has) {
		return;
	}
	ncfg_buf_add_text(body, "\tremote {\n");
	for (i = 0; i < NCFG_COUNT_OF(keys); i++) {
		ncfg_buf_addf(body, "\t\t%s = %s\n", keys[i], tiers[i] ? "true" : "false");
	}
	/*
	 * **Dropped in silence by the Rust this ports, and reachable from the
	 * language** -- `lower_remote_key` reads it. `agent` is not a fourth tier:
	 * it says who on *this* machine may hold the other end of the socket, and
	 * it decides that socket's mode and group (0159). Root when unwritten, so
	 * a profile that lost it would close a socket the operator had opened to a
	 * group, with nothing said. See render.h on why a drop is worse than a
	 * refusal; this is now neither.
	 */
	if (!principal_is_root(&remote->agent)) {
		ncfg_buf_add_text(body, "\t\tagent = ");
		quote_principal(body, &remote->agent);
		ncfg_buf_add_char(body, '\n');
	}
	if (remote->visitors.has) {
		static const char *const words[] = { "none", "view", "laptop", "admin" };
		const int64_t            at = remote->visitors.value;

		ncfg_buf_addf(body, "\t\tvisitors = \"%s\"\n",
		    at >= 0 && at < (int64_t)NCFG_COUNT_OF(words) ? words[at] : "none");
	}
	ncfg_buf_add_text(body, "\t}\n");
}

/*
 * `connectivity { requires = ...; ignore = [...] }`.
 *
 * **Also neither rendered nor refused by the Rust this ports**, and also
 * reachable from the language (`lower_connectivity_key`). Losing it puts a
 * machine back on the default ignore list, which is how a wired-only machine
 * with no network at all came to report itself connected by naming `docker0`
 * -- the defect the key was added for. Writing `ignore` **replaces** the
 * default rather than adding to it, so the list is written whole or not at
 * all, and an empty one is a statement in the way an empty `dns { }` is.
 */
static void render_connectivity(const ncfg_connectivity_policy_t *policy, ncfg_buf_t *body)
{
	const char *word = ncfg_render_word(requires_words, NCFG_COUNT_OF(requires_words),
	    policy->requires_);
	int         ignore_differs;
	size_t      i;

	ignore_differs = policy->ignore_count != ncfg_connectivity_default_ignore_count;
	for (i = 0; !ignore_differs && i < policy->ignore_count; i++) {
		ignore_differs = strcmp(policy->ignore[i] ? policy->ignore[i] : "",
		    ncfg_connectivity_default_ignore[i]) != 0;
	}
	if (policy->requires_ == NCFG_REQUIRES_ROUTE && !ignore_differs) {
		return;
	}
	ncfg_buf_add_text(body, "\tconnectivity {\n");
	if (word && policy->requires_ != NCFG_REQUIRES_ROUTE) {
		ncfg_buf_addf(body, "\t\trequires = \"%s\"\n", word);
	}
	if (ignore_differs) {
		ncfg_render_list_t ignore;

		ncfg_render_list_init(&ignore);
		for (i = 0; i < policy->ignore_count; i++) {
			ncfg_render_quote(ncfg_render_list_next(&ignore), policy->ignore[i]);
		}
		if (ignore.count == 0) {
			ncfg_buf_add_text(body, "\t\tignore = []\n");
		} else {
			ncfg_render_list_emit(body, "\t\t", "ignore", &ignore, 0);
		}
		ncfg_render_list_free(&ignore);
	}
	ncfg_buf_add_text(body, "\t}\n");
}

static void render_globals(const ncfg_document_t *document, ncfg_buf_t *text)
{
	const ncfg_globals_t *globals = &document->globals;
	ncfg_buf_t            body;

	ncfg_buf_init(&body, 0);

	/* `globals.profile` is deliberately not written. `ncfg profile save`
	 * selects the profile afterwards through its own drop-in, and a profile
	 * that named itself would make the loader choose again -- which the
	 * loader refuses. */
	if (globals->confirm_default.has) {
		ncfg_buf_addf(&body, "\tconfirm = %lld\n",
		    (long long)globals->confirm_default.value);
	}
	/* Where it was written, whatever it says (10.770): this left out
	 * `reconcile` as the default, so a profile saved from a document that
	 * chose it came back following whatever the default later became. */
	if (globals->on_drift_default.has) {
		ncfg_buf_addf(&body, "\ton_drift = \"%s\"\n", ncfg_render_word_or_gap(
		    ncfg_drift_policy_name((int)globals->on_drift_default.value)));
	}
	if (globals->networking != NCFG_NETWORKING_ON) {
		ncfg_buf_add_text(&body, "\tnetworking = \"off\"\n");
	}
	if (globals->flow_offload.has) {
		ncfg_buf_addf(&body, "\tflow_offload = \"%s\"\n",
		    globals->flow_offload.value == NCFG_FLOW_OFFLOAD_HARDWARE ? "hardware" : "software");
	}
	/* The locked subject keys (0290), rendered whenever there are any: an empty
	 * list is the absence of the key rather than `locked = []`, because the
	 * two mean the same thing here -- unlike `connectivity.ignore` above,
	 * where an empty list clears a default and has to be told apart from
	 * silence. */
	if (globals->mdns_between_count != 0u) {
		ncfg_render_list_t between;
		size_t             at;

		ncfg_render_list_init(&between);
		for (at = 0; at < globals->mdns_between_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&between), globals->mdns_between[at]);
		}
		ncfg_render_list_emit(&body, "\t", "mdns_between", &between, 0);
		ncfg_render_list_free(&between);
	}
	if (globals->locked_count != 0u) {
		ncfg_render_list_t locked;
		size_t             at;

		ncfg_render_list_init(&locked);
		for (at = 0; at < globals->locked_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&locked), globals->locked[at]);
		}
		ncfg_render_list_emit(&body, "\t", "locked", &locked, 0);
		ncfg_render_list_free(&locked);
	}
	switch (globals->hostname_policy.kind) {
	case NCFG_HOSTNAME_POLICY_FROM_DHCP:
		/* **`dhcp`, which is the only spelling the language takes.**
		 * `lower_global` compares against `"dhcp"` and everything else falls
		 * through to the hostname check -- where `from_dhcp` is refused outright,
		 * an underscore not being legal in a hostname. So this wrote a document
		 * that does not compile, and `ncfg profile save` refused on any machine
		 * with `hostname = "dhcp"` in it. The same defect was found and fixed in
		 * the Rust renderer; the two were written from one understanding and
		 * inherited the same mistake. */
		ncfg_buf_add_text(&body, "\thostname = \"dhcp\"\n");
		break;
	case NCFG_HOSTNAME_POLICY_STATIC:
		ncfg_buf_add_text(&body, "\thostname = ");
		ncfg_render_quote(&body, globals->hostname_policy.name);
		ncfg_buf_add_char(&body, '\n');
		break;
	default:
		break;
	}
	if (globals->regdom) {
		ncfg_buf_add_text(&body, "\tregdom = ");
		ncfg_render_quote(&body, globals->regdom);
		ncfg_buf_add_char(&body, '\n');
	}
	(void)ncfg_render_dns(&globals->dns, "\t", &body);
	render_control(&globals->control, &body);
	render_remote(&globals->remote, &body);
	render_upnp("upnp", globals->upnp, &body);
	render_upnp("iptv", globals->iptv, &body);
	render_upnp("ipv6_relay", globals->ipv6_relay, &body);
	render_in_use(globals->in_use, &body);
	render_connectivity(&globals->connectivity, &body);

	if (ncfg_buf_text(&body)[0] != '\0') {
		/* `global` is a singleton whose sub-blocks merge (0147), so this is
		 * never `override`: writing one that replaced the block would discard
		 * whatever the base said about the parts this does not mention. */
		ncfg_buf_add_text(text, "\nglobal {\n");
		ncfg_buf_add_text(text, ncfg_buf_text(&body));
		ncfg_buf_add_text(text, "}\n");
	}
	ncfg_buf_free(&body);
}

/* ------------------------------------------------------------------------ *
 * The whole document
 * ------------------------------------------------------------------------ */

/*
 * The header the snapshot carries.
 *
 * **It says what is below it**: what follows a default is left out, so it goes
 * on following it. Where the model records whether a value was written -- a
 * probe's numbers (10.767) and a roam block's (10.769) -- a written one is kept
 * whatever it equals. Where it does not -- `on_drift`, `autoconnect`,
 * `networking`, the control and remote blocks -- a value equal to the default
 * cannot be told from none and is left out, which is 10.743's reasoning: writing
 * them all would pin defaults nobody chose. The line says only what holds for
 * both. It said the opposite of all of this until 10.743.
 */
static const char header[] = "# Written by netcfgd from what this machine was running.\n"
    "#\n"
    "# This is ordinary netcfgd configuration: edit it, diff it, commit it.\n"
    "# It is a snapshot rather than a hand-written profile: what follows a\n"
    "# default is left out, so it goes on following the default.\n";

/*
 * One `rule` block: a routing rule, as configuration text.
 *
 * **Refused wholesale until now**, so a machine with any policy routing could
 * not save a profile -- and a rule is not a thing an operator writes by
 * accident, so refusing it fell on exactly the configurations somebody had
 * thought hardest about.
 *
 * `priority` is written unconditionally because it is what a rule is ordered by
 * and the compiler requires one. Everything else is written only when it is
 * there, which for the optional integers means asking `has` rather than
 * comparing against a value a rule may legitimately hold.
 *
 * **`lookup`, not `table`.** The compiler reads both and the model calls it
 * `table`; a profile is read by people, so it gets the spelling the example
 * file teaches.
 *
 * **`l3mdev` and `lookup` are mutually exclusive and that is why this is
 * careful.** A VRF supplies the table, so the compiler refuses a rule carrying
 * both -- and it also refuses one with no lookup, no action and no `l3mdev` at
 * all. A renderer that dropped `l3mdev` would turn a valid VRF rule into a
 * document that does not compile, which is what happened in the Rust renderer
 * and was caught by the same round trip that found the rest of this.
 *
 * The spellings come from `ncfg_rule_action_name` and `ncfg_rule_family_name`,
 * which the lowerer's own `..._from_name` pair invert -- so there is no table
 * here to put in the wrong order, which is the mistake the wifi backend table
 * made when it was carried over from the other language.
 */
static void render_rule(const ncfg_routing_rule_t *rule, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text)
{
	ncfg_buf_t body;

	ncfg_buf_init(&body, 0);
	ncfg_buf_addf(&body, "\tpriority = %lld\n", (long long)rule->priority);
	if (rule->family != NCFG_RULE_FAMILY_INET) {
		ncfg_buf_addf(&body, "\tfamily = \"%s\"\n",
		    ncfg_render_word_or_gap(ncfg_rule_family_name(rule->family)));
	}
	if (rule->from) {
		ncfg_buf_add_text(&body, "\tfrom = ");
		ncfg_render_quote(&body, rule->from);
		ncfg_buf_add_char(&body, '\n');
	}
	if (rule->to) {
		ncfg_buf_add_text(&body, "\tto = ");
		ncfg_render_quote(&body, rule->to);
		ncfg_buf_add_char(&body, '\n');
	}
	if (rule->iif) {
		ncfg_buf_add_text(&body, "\tiif = ");
		ncfg_render_quote(&body, rule->iif);
		ncfg_buf_add_char(&body, '\n');
	}
	if (rule->oif) {
		ncfg_buf_add_text(&body, "\toif = ");
		ncfg_render_quote(&body, rule->oif);
		ncfg_buf_add_char(&body, '\n');
	}
	if (rule->fwmark.has) {
		ncfg_buf_addf(&body, "\tfwmark = %lld\n", (long long)rule->fwmark.value);
	}
	if (rule->fwmask.has) {
		ncfg_buf_addf(&body, "\tfwmask = %lld\n", (long long)rule->fwmask.value);
	}
	if (rule->table.has) {
		ncfg_buf_addf(&body, "\tlookup = %lld\n", (long long)rule->table.value);
	}
	if (rule->suppress_prefixlength.has) {
		ncfg_buf_addf(&body, "\tsuppress_prefixlength = %lld\n",
		    (long long)rule->suppress_prefixlength.value);
	}
	if (rule->invert) {
		ncfg_buf_add_text(&body, "\tinvert = true\n");
	}
	if (rule->l3mdev) {
		ncfg_buf_add_text(&body, "\tl3mdev = true\n");
	}
	if (rule->action != NCFG_RULE_ACTION_LOOKUP) {
		ncfg_buf_addf(&body, "\taction = \"%s\"\n",
		    ncfg_render_word_or_gap(ncfg_rule_action_name(rule->action)));
	}
	ncfg_render_opening(text, "rule", rule->id, overrides);
	ncfg_render_quote(text, rule->id);
	ncfg_buf_addf(text, " {\n%s}\n", ncfg_buf_text(&body));
	ncfg_buf_free(&body);
}

/*
 * A name the language will read back, or a refusal saying why not.
 *
 * `ncfg_usable_name` is the model's and is the one test the configuration
 * language applies to a link name -- `lower_value.c` wraps it as
 * `ncfg_name_ok` to attach a span and a sentence, and the supplicant backend
 * calls it directly. Nothing in the document's field tables applies it: a name
 * is `NCFG_F_STR`, so a document read from JSON holds names no `device` block
 * could have declared.
 *
 * Measured before this existed: a device renamed to `eth 0`, to the empty
 * string, to one with a newline in it, or to 64 characters each rendered
 * cleanly and then failed its own round trip on the lowerer's words. So
 * `ncfg profile save` wrote the profile, failed its proof and rolled it back,
 * telling the operator it was a fault in the snapshot.
 */
static void refuse_unusable_name(ncfg_unrenderable_t *missing, const char *scope,
    const char *owner, const char *what, const char *name)
{
	const char *why;

	if (!name) {
		return;
	}
	why = ncfg_usable_name(name);
	if (!why) {
		return;
	}
	ncfg_render_refuse(missing, scope, owner, "%s `%s`, which is not a name the language takes: %s",
	    what, name, why);
}

/*
 * Every name this renderer can write, checked once before the walk.
 *
 * **One pass rather than a guard at each of fifteen sites.** The names are
 * spread over three files and a tagged union, and a check per site is fifteen
 * places to forget; this is one list, and the list's obligation is to track
 * what the LOWERING validates -- `ncfg_require_interface_label` for a block's
 * label, and the ten `ncfg_as_interface_name` call sites plus the per-word
 * check in `lower_kind.c` for the references.
 *
 * **Deliberately not stricter than the language.** `ingress_redirect` is a
 * name the lowering does NOT validate, so it is not here: refusing it would
 * stop a profile saving over something the language reads back perfectly well,
 * which is the mistake the band-6 case in `render_link.c` records.
 */
static void refuse_unusable_names(const ncfg_document_t *document, ncfg_unrenderable_t *missing)
{
	size_t i;
	size_t j;

	for (i = 0; i < document->device_count; i++) {
		const ncfg_device_t         *device = &document->devices[i];
		const ncfg_interface_kind_t *kind = &device->kind;

		refuse_unusable_name(missing, "device", device->name, "its own name", device->name);
		refuse_unusable_name(missing, "device", device->name, "`master`", device->master);
		switch (kind->kind) {
		case NCFG_KIND_BRIDGE:
			for (j = 0; j < kind->bridge.member_count; j++) {
				refuse_unusable_name(missing, "device", device->name, "a bridge member",
				    kind->bridge.members[j]);
			}
			break;
		case NCFG_KIND_BOND:
			for (j = 0; j < kind->bond.member_count; j++) {
				refuse_unusable_name(missing, "device", device->name, "a bond member",
				    kind->bond.members[j]);
			}
			break;
		case NCFG_KIND_VLAN:
			refuse_unusable_name(missing, "device", device->name, "`parent`",
			    kind->vlan.parent);
			break;
		case NCFG_KIND_VXLAN:
			refuse_unusable_name(missing, "device", device->name, "`parent`",
			    kind->vxlan.parent);
			break;
		case NCFG_KIND_MACVLAN:
			refuse_unusable_name(missing, "device", device->name, "`parent`",
			    kind->macvlan.parent);
			break;
		case NCFG_KIND_MESH_POINT:
			refuse_unusable_name(missing, "device", device->name, "`parent`",
			    kind->mesh_point.parent);
			break;
		case NCFG_KIND_RADIO:
			refuse_unusable_name(missing, "device", device->name, "`phy`",
			    kind->radio.phy);
			break;
		case NCFG_KIND_TUNNEL:
			refuse_unusable_name(missing, "device", device->name, "`parent`",
			    kind->tunnel.parent);
			/* The one name here that is a host's (10.1180). */
			if (kind->tunnel.remote_name && (!ncfg_is_hostname(kind->tunnel.remote_name) ||
			    strspn(kind->tunnel.remote_name, "0123456789.") == strlen(kind->tunnel.remote_name))) {
				ncfg_render_refuse(missing, "device", device->name,
				    "a far end `%s`, which is no host's name", kind->tunnel.remote_name);
			}
			break;
		case NCFG_KIND_TUN:
			refuse_unusable_name(missing, "device", device->name, "`parent`",
			    kind->tun.clat_uplink);
			break;
		case NCFG_KIND_PPPOE:
			refuse_unusable_name(missing, "device", device->name, "`parent`",
			    kind->pppoe.parent);
			break;
		case NCFG_KIND_VETH:
			refuse_unusable_name(missing, "device", device->name, "`peer`",
			    kind->veth.peer);
			break;
		default:
			break;
		}
	}
	for (i = 0; i < document->interface_count; i++) {
		const ncfg_interface_t *interface = &document->interfaces[i];

		refuse_unusable_name(missing, "interface", interface->name, "its own name",
		    interface->name);
		/* A prefix to advertise names the interface whose delegation it comes
		 * from, so it is a link name like any other -- and `lower_interface.c`
		 * silently truncated one until it was made to refuse. */
		for (j = 0; interface->advertise && j < interface->advertise->prefix_count; j++) {
			refuse_unusable_name(missing, "interface", interface->name,
			    "an advertised prefix's source",
			    interface->advertise->prefixes[j].source);
		}
	}
	/* A length and not `ncfg_usable_name`: the member's comment calls a
	 * delegation source an interface name and the example file writes one that
	 * is not, so whether it must be a name is open -- see `project.md`. The
	 * length is not open, and truncating it named a different delegation. */
	for (i = 0; i < document->interface_count; i++) {
		const ncfg_interface_t *interface = &document->interfaces[i];

		for (j = 0; j < interface->addressing_count; j++) {
			const char *source = interface->addressing[j].delegated.prefix.source;

			if (interface->addressing[j].kind != NCFG_ADDRESS_SOURCE_DELEGATED
			    || !source || strlen(source) <= NCFG_DELEGATION_SOURCE_MAX) {
				continue;
			}
			ncfg_render_refuse(missing, "interface", interface->name,
			    "a delegation source `%s`, longer than the language carries", source);
		}
		/*
		 * **An addressing entry is word-split, so no part of one may hold a
		 * space.** `@pd:a b` is two entries by the time `ncfg_as_words` has
		 * finished, and the second is not an address -- which is the message the
		 * compiler gives. Quoting cannot help: the entry is already a quoted
		 * string and the split is in the entry's own grammar, not the lexer's.
		 *
		 * This is not the open question about whether a source must be an
		 * interface name -- it holds either way, and a name could not contain a
		 * space anyway.
		 */
		for (j = 0; j < interface->addressing_count; j++) {
			const ncfg_delegated_t *delegated = &interface->addressing[j].delegated;
			const char             *parts[2];
			size_t                  which;

			if (interface->addressing[j].kind != NCFG_ADDRESS_SOURCE_DELEGATED) {
				continue;
			}
			parts[0] = delegated->prefix.source;
			parts[1] = delegated->suffix;
			for (which = 0; which < NCFG_COUNT_OF(parts); which++) {
				/* `/` opens the subnet and `=` opens the suffix, so a source holding
				 * either comes back as a different source with a subnet or a suffix
				 * the document never had -- silently, where a space is merely
				 * refused. The suffix is last, so only whitespace can split it. */
				if (!parts[which]
				    || !strpbrk(parts[which], which == 0u ? " \t/=" : " \t")) {
					continue;
				}
				ncfg_render_refuse(missing, "interface", interface->name,
				    "a delegation %s `%s`, which holds a space an entry cannot",
				    which == 0u ? "source" : "suffix", parts[which]);
			}
		}
	}
	for (i = 0; i < document->rule_count; i++) {
		refuse_unusable_name(missing, "rule", NULL, "`iif`", document->rules[i].iif);
		refuse_unusable_name(missing, "rule", NULL, "`oif`", document->rules[i].oif);
	}
	for (i = 0; i < document->access_point_count; i++) {
		refuse_unusable_name(missing, "access_point", document->access_points[i].id,
		    "`device`", document->access_points[i].device);
	}
	for (i = 0; i < document->mesh_count; i++) {
		refuse_unusable_name(missing, "mesh", document->meshes[i].id, "`device`",
		    document->meshes[i].device);
	}
}

/*
 * A secret reference the language can write, or a refusal.
 *
 * `@secret:` needs a name after it -- `lower_value.c` refuses one without, and
 * the member is a plain string, so a document read from JSON carries a
 * nameless reference and the renderer wrote `psk = "@secret:"` which does not
 * compile. Nineteen of the fault lines 10.454 pinned were this one member in
 * its seven places.
 *
 * **In the pre-walk pass rather than threaded to those seven.** Four of them --
 * `render_pppoe`, `quote_cert_source`, `render_eap`, `render_security` -- take
 * no refusal buffer, and 10.449 declined exactly that threading for
 * `_or_gap`. One list here is one place to forget rather than seven.
 */
static void refuse_nameless_secret(ncfg_unrenderable_t *missing, const char *scope,
    const char *owner, const char *what, const ncfg_secret_ref_t *reference)
{
	if (!reference) {
		return;
	}
	/*
	 * **A colon is the provider's delimiter, so a name cannot hold one.**
	 * `@secret:<provider>:<name>` is read by splitting on it, so a FILE secret
	 * named `keyring:wifi` renders to exactly what a KEYRING secret named
	 * `wifi` renders to -- the rendering stops being injective, and the two
	 * documents are no longer distinguishable in a profile. A name whose first
	 * part is NOT a provider word is merely refused on recompile, which is the
	 * loud half of the same fault.
	 */
	if (reference->name && strchr(reference->name, ':')) {
		ncfg_render_refuse(missing, scope, owner,
		    "%s named `%s`, which holds the colon that separates a provider from a name",
		    what, reference->name);
		return;
	}
	if (reference->name && reference->name[0] != '\0') {
		return;
	}
	ncfg_render_refuse(missing, scope, owner, "%s with no name, which `@secret:` cannot say",
	    what);
}

/* A certificate kept in the secret store rather than at a path. */
static void refuse_nameless_cert(ncfg_unrenderable_t *missing, const char *scope,
    const char *owner, const char *what, const ncfg_cert_source_t *source)
{
	if (!source->has || source->kind != NCFG_CERT_SOURCE_STORED) {
		return;
	}
	refuse_nameless_secret(missing, scope, owner, what, &source->stored);
}

static void refuse_nameless_eap(ncfg_unrenderable_t *missing, const char *scope,
    const char *owner, const ncfg_eap_config_t *eap)
{
	refuse_nameless_secret(missing, scope, owner, "an eap `password`", eap->password);
	refuse_nameless_cert(missing, scope, owner, "an eap `ca_cert`", &eap->ca_cert);
	refuse_nameless_cert(missing, scope, owner, "an eap `client_cert`", &eap->client_cert);
	refuse_nameless_cert(missing, scope, owner, "an eap `private_key`", &eap->private_key);
}

static void refuse_nameless_security(ncfg_unrenderable_t *missing, const char *scope,
    const char *owner, const ncfg_security_t *security)
{
	switch (security->kind) {
	case NCFG_SECURITY_PSK:
		refuse_nameless_secret(missing, scope, owner, "a `psk`", &security->psk.passphrase);
		break;
	case NCFG_SECURITY_EAP:
		refuse_nameless_eap(missing, scope, owner, &security->eap);
		break;
	case NCFG_SECURITY_RADIUS: {
		char canonical[NCFG_ADDRESS_MAX];
		char why[128];

		/* What the lowerer refuses, refused here rather than written back
		 * for it to refuse (10.947): a reader takes any string and any port,
		 * and only an access point has a RADIUS server. */
		if (strcmp(scope, "access_point") != 0) {
			ncfg_render_refuse(missing, scope, owner,
			    "a RADIUS server, which only an access point asks");
		}
		if (!security->radius.server || strchr(security->radius.server, '/') ||
		    !ncfg_address_canonical(security->radius.server, canonical, sizeof(canonical),
		        why, sizeof(why)) ||
		    strcmp(canonical, security->radius.server) != 0) {
			ncfg_render_refuse(missing, scope, owner,
			    "a RADIUS `server` of `%s`, which is not an address as the kernel spells one",
			    security->radius.server ? security->radius.server : "");
		}
		if (security->radius.port.has && security->radius.port.value < 1) {
			ncfg_render_refuse(missing, scope, owner, "a RADIUS `port` of %lld",
			    (long long)security->radius.port.value);
		}
		refuse_nameless_secret(missing, scope, owner, "a radius `secret`",
		    &security->radius.secret);
		break;
	}
	case NCFG_SECURITY_LOGIN:
		if (strcmp(scope, "access_point") != 0) {
			ncfg_render_refuse(missing, scope, owner,
			    "a `login`, which only an access point takes");
		}
		refuse_nameless_secret(missing, scope, owner, "a login `certificate`",
		    &security->radius.certificate);
		refuse_nameless_secret(missing, scope, owner, "a login `client_ca`",
		    security->radius.client_ca);
		break;
	default:
		break;
	}
}

/*
 * Every secret a document can carry, checked once before the walk.
 *
 * The list is the seven `ncfg_secret_ref_t` members in `document.h` and the
 * four places a `security` or an `eap` hangs off: a network's and an access
 * point's `security`, an interface's `dot1x`, and the three device kinds that
 * hold one of their own.
 */
static void refuse_nameless_secrets(const ncfg_document_t *document,
    ncfg_unrenderable_t *missing)
{
	size_t i;
	size_t j;

	/* A UniFi controller's key, and each WiFi network's passphrase (10.1114). */
	for (i = 0; i < document->unifi_count; i++) {
		const ncfg_unifi_t *unifi = &document->unifis[i];

		refuse_nameless_secret(missing, "unifi", unifi->name, "an `api_key`", &unifi->api_key);
		for (j = 0; j < unifi->access_point_count; j++) {
			refuse_nameless_security(missing, "unifi", unifi->name,
			    &unifi->access_points[j].security);
		}
	}
	for (i = 0; i < document->device_count; i++) {
		const ncfg_device_t         *device = &document->devices[i];
		const ncfg_interface_kind_t *kind = &device->kind;

		switch (kind->kind) {
		case NCFG_KIND_WIREGUARD:
			refuse_nameless_secret(missing, "device", device->name, "a `private_key`",
			    &kind->wireguard.private_key);
			for (j = 0; j < kind->wireguard.peer_count; j++) {
				refuse_nameless_secret(missing, "device", device->name,
				    "a peer's `preshared_key`", kind->wireguard.peers[j].preshared_key);
			}
			break;
		case NCFG_KIND_OPENVPN:
			refuse_nameless_secret(missing, "device", device->name, "an openvpn `password`",
			    kind->openvpn.password);
			break;
		case NCFG_KIND_OPENCONNECT:
			refuse_nameless_secret(missing, "device", device->name, "an openconnect `password`",
			    kind->openconnect.password);
			break;
		case NCFG_KIND_PPPOE:
			refuse_nameless_secret(missing, "device", device->name, "a pppoe `password`",
			    &kind->pppoe.password);
			break;
		default:
			break;
		}
		/* A modem's SIM PIN (10.1045), whatever the device's kind. */
		if (device->modem) {
			refuse_nameless_secret(missing, "device", device->name, "a SIM `pin`",
			    device->modem->pin);
		}
	}
	for (i = 0; i < document->interface_count; i++) {
		if (document->interfaces[i].dot1x) {
			refuse_nameless_eap(missing, "interface", document->interfaces[i].name,
			    document->interfaces[i].dot1x);
		}
	}
	for (i = 0; i < document->network_count; i++) {
		refuse_nameless_security(missing, "network", document->networks[i].id,
		    &document->networks[i].security);
	}
	for (i = 0; i < document->access_point_count; i++) {
		refuse_nameless_security(missing, "access_point", document->access_points[i].id,
		    &document->access_points[i].security);
	}
	for (i = 0; i < document->mesh_count; i++) {
		refuse_nameless_security(missing, "mesh", document->meshes[i].id,
		    &document->meshes[i].security);
	}
}

/*
 * The strings whose shape the field tables do not carry.
 *
 * **Nine validators the language applies and the document does not.** Each
 * member here is `NCFG_F_STR`, so the reader accepts any text and the renderer
 * wrote it back for the compiler to refuse. 10.454's sweep found them by
 * exercising the program rather than by reading it, and pinned them until each
 * had a guard; these are the ones whose test was already reachable or was one
 * line to promote.
 *
 * **Three of them are closed sets stored as free strings** -- `regdom`,
 * `duplex`, `band` -- which is the reason the hole exists at all: were they
 * enums, the reader would refuse nonsense and none of this would arise. Making
 * them enums changes the document's wire form and so the frozen witness, which
 * is a decision with 0020 attached and not one to take while guarding.
 */
/*
 * Layer one's firewall (0294), written back as the operator wrote it.
 *
 * **Paired with the lowerer on purpose.** Either alone is a trap: a writer
 * with no parser emits a config netcfgd cannot read, and a parser with no
 * writer drops the block the first time anything rewrites the file. The
 * refusal this replaces was what made the gap between them safe to stand in
 * (10.563).
 *
 * The order is the document's, which is the chain's: nftables evaluates in
 * order, so sorting here would change what the ruleset does.
 */
static const char *firewall_action_word(int action)
{
	switch (action) {
	case NCFG_FIREWALL_ACCEPT:
		return "accept";
	case NCFG_FIREWALL_DROP:
		return "drop";
	case NCFG_FIREWALL_REJECT:
		return "reject";
	/* Into a chain of the firewall's own (10.1011). */
	case NCFG_FIREWALL_JUMP:
		return "jump";
	case NCFG_FIREWALL_GOTO:
		return "goto";
	case NCFG_FIREWALL_RETURN:
		return "return";
	default:
		/* `value.h`'s convention: no plausible word for a value that is not
		 * one. A rule this build cannot name is refused by the caller rather
		 * than written as something else. */
		return NULL;
	}
}

static const char *firewall_protocol_word(int protocol)
{
	/* The model's word table, which nft.c's agrees with (10.1004): a
	 * compile-time file does not include sys (0263). */
	return ncfg_firewall_protocol_word(protocol);
}

/* Why `text` is not an interface a rule may match -- a link's name, or the
 * start of one and a `*` (0345) -- or NULL where it is. */
static const char *interface_pattern_unusable(const char *text)
{
	char         prefix[16];
	const size_t length = strlen(text);

	if (length > 1u && text[length - 1u] == '*') {
		if (length - 1u >= sizeof(prefix) - 1u || memchr(text, '*', length - 1u)) {
			return "a pattern has one `*`, at the end";
		}
		memcpy(prefix, text, length - 1u);
		prefix[length - 1u] = '\0';
		return ncfg_usable_name(prefix);
	}
	return ncfg_usable_name(text);
}

/* A list of words as `KEY = [...]`, quoted. */
static void render_words(ncfg_buf_t *body, const char *key, char *const *words, size_t count)
{
	ncfg_render_list_t list;
	size_t             at;

	if (count == 0u) {
		return;
	}
	ncfg_render_list_init(&list);
	for (at = 0; at < count; at++) {
		ncfg_render_quote(ncfg_render_list_next(&list), words[at]);
	}
	ncfg_render_list_emit(body, "\t\t\t", key, &list, 0);
	ncfg_render_list_free(&list);
}

/* Ports kept as text, `KEY = [22, "1000-2000"]`: a number bare, a range as the
 * string the language reads it from. */
static void render_port_texts(ncfg_buf_t *body, const char *key, char *const *ports,
    size_t count)
{
	size_t at;

	if (count == 0u) {
		return;
	}
	ncfg_buf_addf(body, "\t\t\t%s = [", key);
	for (at = 0; at < count; at++) {
		if (strchr(ports[at], '-')) {
			ncfg_buf_addf(body, "%s\"%s\"", at ? ", " : "", ports[at]);
		} else {
			ncfg_buf_addf(body, "%s%s", at ? ", " : "", ports[at]);
		}
	}
	ncfg_buf_add_text(body, "]\n");
}

static void render_firewall_rule(const ncfg_firewall_rule_t *rule, ncfg_buf_t *body,
    ncfg_unrenderable_t *missing, const char *chain)
{
	/* A rule that sets and goes on is `continue` (0346). */
	const char *action = rule->action == NCFG_FIREWALL_NONE ? "continue"
	                                                        : firewall_action_word(rule->action);
	const char *protocol = firewall_protocol_word(rule->protocol);
	size_t      at;

	if (!action || !protocol) {
		ncfg_render_refuse(missing, "firewall", chain,
		    "rule `%s` carries an action or a protocol this build has no word for",
		    rule->name ? rule->name : "(unnamed)");
		return;
	}
	/* An interface the compiler would refuse is refused here rather than
	 * written: the extreme sweep found it once the example configuration's
	 * forward chain named one (10.623), for `interface` as much as for the
	 * new `out_interface`. */
	{
		const char *why = rule->interface ? interface_pattern_unusable(rule->interface) : NULL;

		if (!why && rule->out_interface) {
			why = interface_pattern_unusable(rule->out_interface);
		}
		for (at = 0; !why && at < rule->not_interface_count; at++) {
			why = interface_pattern_unusable(rule->not_interfaces[at]);
		}
		for (at = 0; !why && at < rule->not_out_interface_count; at++) {
			why = interface_pattern_unusable(rule->not_out_interfaces[at]);
		}
		if (why) {
			ncfg_render_refuse(missing, "firewall", chain,
			    "rule `%s` names an interface that is not one: %s",
			    rule->name ? rule->name : "(unnamed)", why);
			return;
		}
	}
	/* UTC pieces belong to an undo copy rebuilt from the kernel (10.663),
	 * whose local schedule is gone: there is nothing to write back as
	 * configuration, and writing the pieces as `hours` would be wrong by the
	 * offset. A compiled document never carries them. */
	if (rule->utc_piece_count != 0u) {
		ncfg_render_refuse(missing, "firewall", chain,
		    "rule `%s` carries its schedule only as the kernel holds it, in UTC, which "
		    "has no local hours to write back", rule->name ? rule->name : "(unnamed)");
		return;
	}
	/* A schedule the compiler would refuse is refused here rather than
	 * written, as an interface is above: the extreme sweep found `hours` an
	 * arbitrary string the day it was added. */
	if (rule->hours &&
	    !ncfg_schedule_hours_parse(rule->hours, NULL, NULL, NULL, 0, NULL, 0)) {
		ncfg_render_refuse(missing, "firewall", chain,
		    "rule `%s` has hours `%s`, which are not a window of the day",
		    rule->name ? rule->name : "(unnamed)", rule->hours);
		return;
	}
	/* `over` the same way (10.885): the shape the compiler keeps,
	 * "COUNT/SECONDSs" within its bounds, or a refusal. */
	{
		/* And `limit` and `limit_over` the same way (10.1000). */
		const char *rates[3] = { rule->over, rule->limit, rule->limit_over };
		size_t      r;

		for (r = 0; r < 3u; r++) {
			unsigned long count = 0, seconds = 0;
			char          unit = 0, tail = 0;

			if (!rates[r]) {
				continue;
			}
			/* Bytes a second (10.1009, 10.1010), `over`'s per source or
			 * `@dst`, a limit's for the whole rule: a second's window, as
			 * the compiler writes it, and nothing more. */
			if (rates[r][0] == 'B') {
				unsigned long long bytes = 0;
				int                used = 0;

				if (sscanf(rates[r], "B%llu/1s%n", &bytes, &used) != 1 || bytes == 0u ||
				    bytes > (unsigned long long)INT64_MAX / 8u ||
				    (rates[r][used] != '\0' &&
				        (r != 0u || strcmp(rates[r] + used, "@dst") != 0))) {
					ncfg_render_refuse(missing, "firewall", chain,
					    "rule `%s` counts at `%s`, which is not a rate the language writes",
					    rule->name ? rule->name : "(unnamed)", rates[r]);
					return;
				}
				continue;
			}
			if (sscanf(rates[r], "%lu/%lu%c%c", &count, &seconds, &unit, &tail) != 3 ||
			    unit != 's' || count == 0 || count > 1000000UL || seconds == 0 ||
			    seconds > 604800UL) {
				ncfg_render_refuse(missing, "firewall", chain,
				    "rule `%s` counts at `%s`, which is not a rate the language writes",
				    rule->name ? rule->name : "(unnamed)", rates[r]);
				return;
			}
		}
	}
	{
		/* Marks the compiler would refuse are refused here too (0346). */
		const char *const marks[4] = { rule->mark, rule->ct_mark, rule->set_mark,
			rule->set_ct_mark };
		size_t            m;

		for (m = 0; m < 4u; m++) {
			char normal[32];

			if (marks[m] && (!ncfg_firewall_mark_normal(marks[m], normal, sizeof(normal)) ||
			    strcmp(normal, marks[m]) != 0)) {
				ncfg_render_refuse(missing, "firewall", chain,
				    "rule `%s` has a mark `%s` the language does not write",
				    rule->name ? rule->name : "(unnamed)", marks[m]);
				return;
			}
		}
	}
	/* A class chosen by its handle alone is an undo copy's, read off the
	 * kernel, which has no name to write back (10.1008). */
	if (rule->class_id && !rule->set_class) {
		ncfg_render_refuse(missing, "firewall", chain,
		    "rule `%s` queues in class %llx, which no `set_class` names",
		    rule->name ? rule->name : "(unnamed)", (unsigned long long)rule->class_id);
		return;
	}
	/* `DEVICE:CLASS`, two words the language takes (10.1008). */
	if (rule->set_class) {
		const char *colon = strchr(rule->set_class, ':');
		size_t      letter;
		int         plain = colon && colon != rule->set_class && colon[1] != '\0';

		for (letter = 0; plain && rule->set_class[letter] != '\0'; letter++) {
			const char one = rule->set_class[letter];

			plain = (one >= 'a' && one <= 'z') || (one >= 'A' && one <= 'Z') ||
			    (one >= '0' && one <= '9') || one == '-' || one == '_' || one == '.' ||
			    (one == ':' && rule->set_class + letter == colon);
		}
		if (!plain) {
			ncfg_render_refuse(missing, "firewall", chain,
			    "rule `%s` sets a class `%s` the language does not write",
			    rule->name ? rule->name : "(unnamed)", rule->set_class);
			return;
		}
	}
	if (rule->reject_with && ncfg_firewall_reject_code(rule->reject_with) < 0) {
		ncfg_render_refuse(missing, "firewall", chain,
		    "rule `%s` answers with `%s`, which is not an answer a reject gives",
		    rule->name ? rule->name : "(unnamed)", rule->reject_with);
		return;
	}
	for (at = 0; at < rule->day_count; at++) {
		if (ncfg_schedule_day(rule->days[at], NULL) < 0) {
			ncfg_render_refuse(missing, "firewall", chain,
			    "rule `%s` has `%s` among its days, which is not a day",
			    rule->name ? rule->name : "(unnamed)", rule->days[at]);
			return;
		}
	}
	/* A jump names its chain, and only a jump names one (10.1011). */
	if ((rule->action == NCFG_FIREWALL_JUMP || rule->action == NCFG_FIREWALL_GOTO) !=
	        (rule->jump != NULL) ||
	    (rule->jump && !ncfg_firewall_slot_name_valid(rule->jump))) {
		ncfg_render_refuse(missing, "firewall", chain,
		    "rule `%s` jumps to a chain the language does not write",
		    rule->name ? rule->name : "(unnamed)");
		return;
	}
	ncfg_buf_addf(body, "\t\t%s ", action);
	ncfg_render_quote(body, rule->name);
	ncfg_buf_add_text(body, " {\n");
	if (rule->jump) {
		ncfg_buf_addf(body, "\t\t\tchain = \"%s\"\n", rule->jump);
	}
	/* `any` is the default and is left out, which keeps a rule that matches
	 * every protocol as short as it reads. */
	if (rule->protocol == NCFG_FIREWALL_PROTO_NUMBER) {
		/* By its number where the language has no word (10.1004). */
		ncfg_buf_addf(body, "\t\t\tprotocol = %lld\n", (long long)rule->protocol_number);
	} else if (rule->protocol != NCFG_FIREWALL_PROTO_ANY) {
		ncfg_buf_addf(body, "\t\t\tprotocol = \"%s\"\n", protocol);
	}
	if (rule->port_count == 1u && rule->port_range_count == 0u) {
		/* One port as a number rather than a list of one, because that is
		 * what somebody writes and the lowerer takes either. */
		ncfg_buf_addf(body, "\t\t\tport     = %lld\n", (long long)rule->ports[0]);
	} else if (rule->port_count + rule->port_range_count > 0u) {
		size_t written = 0;

		/* The single ports, then the ranges as strings (0331): the document
		 * keeps the two apart, so their order between is not recorded. */
		ncfg_buf_add_text(body, "\t\t\tport     = [");
		for (at = 0; at < rule->port_count; at++) {
			ncfg_buf_addf(body, "%s%lld", written++ ? ", " : "", (long long)rule->ports[at]);
		}
		for (at = 0; at < rule->port_range_count; at++) {
			ncfg_buf_addf(body, "%s\"%s\"", written++ ? ", " : "", rule->port_ranges[at]);
		}
		ncfg_buf_add_text(body, "]\n");
	}
	/* What was written where a host list was named (10.1005), and the
	 * addresses themselves otherwise. */
	if (rule->from_written_count) {
		render_words(body, "from", rule->from_written, rule->from_written_count);
	} else {
		render_words(body, "from", rule->from, rule->from_count);
	}
	if (rule->to_written_count) {
		render_words(body, "to", rule->to_written, rule->to_written_count);
	} else {
		render_words(body, "to", rule->to, rule->to_count);
	}
	if (rule->interface) {
		ncfg_buf_add_text(body, "\t\t\tinterface = ");
		ncfg_render_quote(body, rule->interface);
		ncfg_buf_add_text(body, "\n");
	}
	if (rule->out_interface) {
		ncfg_buf_add_text(body, "\t\t\tout_interface = ");
		ncfg_render_quote(body, rule->out_interface);
		ncfg_buf_add_text(body, "\n");
	}
	if (rule->state_count != 0u) {
		ncfg_render_list_t list;

		ncfg_render_list_init(&list);
		for (at = 0; at < rule->state_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&list), rule->states[at]);
		}
		ncfg_render_list_emit(body, "\t\t\t", "state", &list, 0);
		ncfg_render_list_free(&list);
	}
	if (rule->icmp_type_count) {
		/* By name where the type has one, so the file reads as written
		 * (0333). */
		ncfg_buf_add_text(body, "\t\t\ticmp_type = [");
		for (at = 0; at < rule->icmp_type_count; at++) {
			const char *name = ncfg_icmp_type_name(
			    rule->protocol == NCFG_FIREWALL_PROTO_ICMPV6, rule->icmp_types[at]);

			if (name) {
				ncfg_buf_addf(body, "%s\"%s\"", at ? ", " : "", name);
			} else {
				ncfg_buf_addf(body, "%s%lld", at ? ", " : "", (long long)rule->icmp_types[at]);
			}
		}
		ncfg_buf_add_text(body, "]\n");
	}
	/* The exclusions (0345), each as its positive key is written. */
	render_words(body, "not_from",
	    rule->not_from_written_count ? rule->not_from_written : rule->not_from,
	    rule->not_from_written_count ? rule->not_from_written_count : rule->not_from_count);
	render_words(body, "not_to", rule->not_to_written_count ? rule->not_to_written : rule->not_to,
	    rule->not_to_written_count ? rule->not_to_written_count : rule->not_to_count);
	render_port_texts(body, "not_port", rule->not_ports, rule->not_port_count);
	render_port_texts(body, "source_port", rule->source_ports, rule->source_port_count);
	render_port_texts(body, "not_source_port", rule->not_source_ports,
	    rule->not_source_port_count);
	render_words(body, "not_interface", rule->not_interfaces, rule->not_interface_count);
	render_words(body, "not_out_interface", rule->not_out_interfaces,
	    rule->not_out_interface_count);
	render_words(body, "not_mac", rule->not_mac, rule->not_mac_count);
	if (rule->not_icmp_type_count) {
		ncfg_buf_add_text(body, "\t\t\tnot_icmp_type = [");
		for (at = 0; at < rule->not_icmp_type_count; at++) {
			const char *name = ncfg_icmp_type_name(
			    rule->protocol == NCFG_FIREWALL_PROTO_ICMPV6, rule->not_icmp_types[at]);

			if (name) {
				ncfg_buf_addf(body, "%s\"%s\"", at ? ", " : "", name);
			} else {
				ncfg_buf_addf(body, "%s%lld", at ? ", " : "",
				    (long long)rule->not_icmp_types[at]);
			}
		}
		ncfg_buf_add_text(body, "]\n");
	}
	render_words(body, "not_protocol", rule->not_protocols, rule->not_protocol_count);
	if (rule->log) {
		ncfg_buf_add_text(body, "\t\t\tlog = true\n");
	}
	if (rule->reset) {
		ncfg_buf_add_text(body, "\t\t\treset = true\n");
	}
	render_words(body, "tcp_flags", rule->tcp_flags, rule->tcp_flag_count);
	render_words(body, "not_tcp_flags", rule->not_tcp_flags, rule->not_tcp_flag_count);
	if (rule->reject_with) {
		ncfg_buf_add_text(body, "\t\t\treject_with = ");
		ncfg_render_quote(body, rule->reject_with);
		ncfg_buf_add_text(body, "\n");
	}
	if (rule->translated) {
		ncfg_buf_add_text(body, "\t\t\ttranslated = true\n");
	}
	if (rule->over && rule->over[0] == 'B') {
		/* Bytes a second per address (10.1009), written as the rate it is. */
		unsigned long long bytes = 0;

		(void)sscanf(rule->over, "B%llu", &bytes);
		ncfg_buf_add_text(body, "\t\t\tover = ");
		ncfg_render_rate(body, (int64_t)bytes * 8);
		ncfg_buf_add_text(body, "\n");
		if (strstr(rule->over, "@dst")) {
			ncfg_buf_add_text(body, "\t\t\tover_by = \"destination\"\n");
		}
	} else if (rule->over) {
		ncfg_buf_addf(body, "\t\t\tover = \"%s\"\n", rule->over);
	}
	if (rule->limit && rule->limit[0] == 'B') {
		unsigned long long bytes = 0;

		(void)sscanf(rule->limit, "B%llu", &bytes);
		ncfg_buf_add_text(body, "\t\t\tlimit = ");
		ncfg_render_rate(body, (int64_t)bytes * 8);
		ncfg_buf_add_text(body, "\n");
	} else if (rule->limit) {
		ncfg_buf_addf(body, "\t\t\tlimit = \"%s\"\n", rule->limit);
	}
	/* Marks and DSCP matched, then what the rule sets (0346); a DSCP by name
	 * where it has one. */
	{
		const char *const marks[4] = { rule->mark, rule->ct_mark, rule->set_mark,
			rule->set_ct_mark };
		const char *const keys[4] = { "mark", "ct_mark", "set_mark", "set_ct_mark" };
		const ncfg_optint_t *dscps[2] = { &rule->dscp, &rule->set_dscp };
		const char *const dscp_keys[2] = { "dscp", "set_dscp" };
		size_t            m;

		for (m = 0; m < 4u; m++) {
			if (marks[m]) {
				ncfg_buf_addf(body, "\t\t\t%s = ", keys[m]);
				ncfg_render_quote(body, marks[m]);
				ncfg_buf_add_text(body, "\n");
			}
		}
		for (m = 0; m < 2u; m++) {
			const char *name = dscps[m]->has ? ncfg_firewall_dscp_name(dscps[m]->value) : NULL;

			if (name) {
				ncfg_buf_addf(body, "\t\t\t%s = \"%s\"\n", dscp_keys[m], name);
			} else if (dscps[m]->has) {
				ncfg_buf_addf(body, "\t\t\t%s = %lld\n", dscp_keys[m],
				    (long long)dscps[m]->value);
			}
		}
		if (rule->restore_mark) {
			ncfg_buf_add_text(body, "\t\t\trestore_mark = true\n");
		}
		if (rule->spoofed) {
			ncfg_buf_add_text(body, "\t\t\tspoofed = true\n");
		}
		if (rule->to_type) {
			ncfg_buf_addf(body, "\t\t\tto_type = \"%s\"\n", rule->to_type);
		}
		if (rule->set_class) {
			ncfg_buf_add_text(body, "\t\t\tset_class = ");
			ncfg_render_quote(body, rule->set_class);
			ncfg_buf_add_text(body, "\n");
		}
		if (rule->save_mark) {
			ncfg_buf_add_text(body, "\t\t\tsave_mark = true\n");
		}
		if (rule->notrack) {
			ncfg_buf_add_text(body, "\t\t\tnotrack = true\n");
		}
	}
	if (rule->user) {
		ncfg_buf_add_text(body, "\t\t\tuser = ");
		ncfg_render_quote(body, rule->user);
		ncfg_buf_add_text(body, "\n");
	}
	if (rule->group) {
		ncfg_buf_add_text(body, "\t\t\tgroup = ");
		ncfg_render_quote(body, rule->group);
		ncfg_buf_add_text(body, "\n");
	}
	render_words(body, "not_user", rule->not_users, rule->not_user_count);
	render_words(body, "not_group", rule->not_groups, rule->not_group_count);
	if (rule->connections_over > 0) {
		ncfg_buf_addf(body, "\t\t\tconnections_over = %lld\n",
		    (long long)rule->connections_over);
	}
	if (rule->limit_over && rule->limit_over[0] == 'B') {
		unsigned long long bytes = 0;

		(void)sscanf(rule->limit_over, "B%llu", &bytes);
		ncfg_buf_add_text(body, "\t\t\tlimit_over = ");
		ncfg_render_rate(body, (int64_t)bytes * 8);
		ncfg_buf_add_text(body, "\n");
	} else if (rule->limit_over) {
		ncfg_buf_addf(body, "\t\t\tlimit_over = \"%s\"\n", rule->limit_over);
	}
	/* The lists named, then what was written beside them; where no list is
	 * named, `mac` is what was written (10.592). */
	if (rule->mac_count != 0u || rule->mac_list_count != 0u) {
		ncfg_render_list_t list;
		char *const       *written = rule->mac_list_count ? rule->mac_written : rule->mac;
		size_t             written_count =
		    rule->mac_list_count ? rule->mac_written_count : rule->mac_count;

		ncfg_render_list_init(&list);
		for (at = 0; at < rule->mac_list_count; at++) {
			ncfg_buf_t *one = ncfg_render_list_next(&list);

			ncfg_buf_add_char(one, '"');
			ncfg_buf_add_text(one, "@host_list:");
			ncfg_buf_add_text(one, rule->mac_lists[at]);
			ncfg_buf_add_char(one, '"');
		}
		for (at = 0; at < written_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&list), written[at]);
		}
		ncfg_render_list_emit(body, "\t\t\t", "mac", &list, 0);
		ncfg_render_list_free(&list);
	}
	/* The schedule as written (10.663). A rule carrying UTC pieces is an undo
	 * copy and never reaches a profile, which is written from the document. */
	if (rule->hours) {
		ncfg_buf_add_text(body, "\t\t\thours = ");
		ncfg_render_quote(body, rule->hours);
		ncfg_buf_add_text(body, "\n");
	}
	if (rule->day_count != 0u) {
		ncfg_render_list_t list;

		ncfg_render_list_init(&list);
		for (at = 0; at < rule->day_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&list), rule->days[at]);
		}
		ncfg_render_list_emit(body, "\t\t\t", "days", &list, 0);
		ncfg_render_list_free(&list);
	}
	ncfg_buf_add_text(body, "\t\t}\n");
}

static void render_firewall_chain(const ncfg_firewall_chain_t *chain, const char *name,
    ncfg_buf_t *body, ncfg_unrenderable_t *missing)
{
	size_t at;

	/* **A chain of the firewall's own** (10.1011): its name, no policy and
	 * no slots, which it cannot have. */
	if (chain->name) {
		if (!ncfg_firewall_slot_name_valid(chain->name) || strlen(chain->name) > 32u ||
		    chain->slot_count != 0) {
			ncfg_render_refuse(missing, "firewall", chain->name,
			    "a chain the language does not write");
			return;
		}
		ncfg_buf_addf(body, "\tchain \"%s\" {\n", chain->name);
	} else {
		/* **The policy is always written**, where most keys here are
		 * written only when they are not the default: a chain with no
		 * policy is refused by the lowerer, so a rendered chain that
		 * omitted it would be a file this program wrote and would then
		 * refuse to read. */
		ncfg_buf_addf(body, "\t%s {\n\t\tpolicy = \"%s\"\n", name,
		    chain->policy == NCFG_FIREWALL_POLICY_DROP ? "drop" : "accept");
	}
	/* The slots first, since they are evaluated first (0340). */
	for (at = 0; at < chain->slot_count; at++) {
		const ncfg_firewall_slot_t *slot = &chain->slots[at];

		/* A zone's, which the zone writes back (10.933). */
		if (slot->zone) {
			continue;
		}
		const char                 *action = slot->action == NCFG_FIREWALL_NONE
		                                         ? "none" : firewall_action_word(slot->action);

		if (!action || !ncfg_firewall_slot_name_valid(slot->name) ||
		    (slot->match != NCFG_FIREWALL_SLOT_FROM && slot->match != NCFG_FIREWALL_SLOT_TO)) {
			ncfg_render_refuse(missing, "firewall", name,
			    "a slot this build cannot write back");
			continue;
		}
		ncfg_buf_add_text(body, "\t\tslot ");
		ncfg_render_quote(body, slot->name);
		ncfg_buf_addf(body, " { action = \"%s\"; match = \"%s\"", action,
		    slot->match == NCFG_FIREWALL_SLOT_TO ? "to" : "from");
		if (slot->timeout > 0) {
			char text[32];

			ncfg_firewall_duration_text(slot->timeout, text, sizeof(text));
			ncfg_buf_addf(body, "; timeout = \"%s\"", text);
		}
		ncfg_buf_add_text(body, " }\n");
	}
	for (at = 0; at < chain->rule_count; at++) {
		/* A preset's rule is written in its preset, not here (0341), and
		 * a zone's is compiled from its zones (10.927). */
		if (strchr(chain->rules[at].name, '/') != NULL ||
		    strchr(chain->rules[at].name, '>') != NULL) {
			continue;
		}
		render_firewall_rule(&chain->rules[at], body, missing, name);
	}
	ncfg_buf_add_text(body, "\t}\n");
}

/*
 * The presets a firewall uses (0341), each a `preset` block holding the rules
 * named `PRESET/RULE` in each chain, under their own names. A preset that
 * contributed no rules is written empty, so the firewall's `presets` still
 * names something defined. A `/` rule whose preset is not listed is refused.
 */
static void render_presets(const ncfg_firewall_t *firewall, ncfg_buf_t *text,
    ncfg_unrenderable_t *missing)
{
	const ncfg_firewall_chain_t *chains[NCFG_FIREWALL_CHAIN_COUNT];
	size_t                       p, c, r;

	/* Every chain, the two of 0346 where present. */
	for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
		chains[c] = ncfg_firewall_chain_at(firewall, c);
	}
	for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
		for (r = 0; chains[c] && r < chains[c]->rule_count; r++) {
			const char *slash = strchr(chains[c]->rules[r].name, '/');
			int         listed = 0;

			if (!slash) {
				continue;
			}
			for (p = 0; p < firewall->preset_count; p++) {
				listed = listed ||
				    (strlen(firewall->presets[p]) == (size_t)(slash - chains[c]->rules[r].name) &&
				    strncmp(firewall->presets[p], chains[c]->rules[r].name,
				        (size_t)(slash - chains[c]->rules[r].name)) == 0);
			}
			if (!listed) {
				ncfg_render_refuse(missing, "firewall", ncfg_firewall_chain_word(c),
				    "rule `%s` is a preset's, and the firewall uses no such preset",
				    chains[c]->rules[r].name);
			}
		}
	}
	for (p = 0; p < firewall->preset_count; p++) {
		const char  *preset = firewall->presets[p];
		const size_t length = strlen(preset);

		ncfg_buf_add_text(text, "\npreset ");
		ncfg_render_quote(text, preset);
		ncfg_buf_add_text(text, " {\n");
		for (c = 0; c < NCFG_FIREWALL_CHAIN_COUNT; c++) {
			int opened = 0;

			for (r = 0; chains[c] && r < chains[c]->rule_count; r++) {
				ncfg_firewall_rule_t one = chains[c]->rules[r];

				if (strncmp(one.name, preset, length) != 0 || one.name[length] != '/') {
					continue;
				}
				if (!opened) {
					ncfg_buf_addf(text, "\t%s {\n", ncfg_firewall_chain_word(c));
					opened = 1;
				}
				one.name = one.name + length + 1u;
				render_firewall_rule(&one, text, missing, ncfg_firewall_chain_word(c));
			}
			if (opened) {
				ncfg_buf_add_text(text, "\t}\n");
			}
		}
		ncfg_buf_add_text(text, "}\n");
	}
}

static void render_firewall(const ncfg_document_t *document, ncfg_buf_t *text,
    ncfg_unrenderable_t *missing)
{
	ncfg_buf_t body;

	if (!document->firewall) {
		/* **Absent rather than empty**, which is the pointer's whole purpose:
		 * a document with no `firewall` block writes none, and that is not
		 * the same as three chains that accept everything. */
		return;
	}
	render_presets(document->firewall, text, missing);
	/* A jump to a chain the firewall does not have is a file the compiler
	 * would refuse (10.1011). */
	{
		size_t c;
		size_t r;
		size_t u;

		for (c = 0; c < ncfg_firewall_chain_total(document->firewall); c++) {
			const ncfg_firewall_chain_t *chain = ncfg_firewall_chain_at(document->firewall, c);

			for (r = 0; chain && r < chain->rule_count; r++) {
				int known = 0;

				for (u = 0; chain->rules[r].jump && u < document->firewall->chain_count; u++) {
					known = known || (document->firewall->chains[u].name &&
					    strcmp(document->firewall->chains[u].name, chain->rules[r].jump) == 0);
				}
				if (chain->rules[r].jump && !known) {
					ncfg_render_refuse(missing, "firewall", chain->name ? chain->name
					    : ncfg_firewall_chain_word(c), "rule `%s` jumps to `%s`, which is no "
					    "chain of the firewall's", chain->rules[r].name ? chain->rules[r].name
					    : "(unnamed)", chain->rules[r].jump);
					return;
				}
			}
		}
	}
	ncfg_buf_init(&body, 0);
	if (document->firewall->replace_count) {
		ncfg_render_list_t list;
		size_t             at;

		ncfg_render_list_init(&list);
		for (at = 0; at < document->firewall->replace_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&list), document->firewall->replaces[at]);
		}
		ncfg_render_list_emit(&body, "\t", "replaces", &list, 0);
		ncfg_render_list_free(&list);
	}
	if (document->firewall->preset_count) {
		ncfg_render_list_t list;
		size_t             at;

		ncfg_render_list_init(&list);
		for (at = 0; at < document->firewall->preset_count; at++) {
			ncfg_render_quote(ncfg_render_list_next(&list), document->firewall->presets[at]);
		}
		ncfg_render_list_emit(&body, "\t", "presets", &list, 0);
		ncfg_render_list_free(&list);
	}
	render_firewall_chain(&document->firewall->input, "input", &body, missing);
	render_firewall_chain(&document->firewall->forward, "forward", &body, missing);
	render_firewall_chain(&document->firewall->output, "output", &body, missing);
	/* Only where present (0346). */
	if (document->firewall->prerouting) {
		render_firewall_chain(document->firewall->prerouting, "prerouting", &body, missing);
	}
	if (document->firewall->postrouting) {
		render_firewall_chain(document->firewall->postrouting, "postrouting", &body, missing);
	}
	/* The firewall's own chains (10.1011), by name. */
	{
		size_t at;

		for (at = 0; at < document->firewall->chain_count; at++) {
			render_firewall_chain(&document->firewall->chains[at],
			    document->firewall->chains[at].name, &body, missing);
		}
	}
	ncfg_buf_add_text(text, "\nfirewall {\n");
	ncfg_buf_add_text(text, ncfg_buf_text(&body));
	ncfg_buf_add_text(text, "}\n");
	ncfg_buf_free(&body);
}

static void refuse_unwritable_strings(const ncfg_document_t *document,
    ncfg_unrenderable_t *missing)
{
	static const char *const tiers[] = { "view", "laptop", "admin" };
	const ncfg_principal_t  *who[4];
	ncfg_address_t           address;
	char                     normal[64];
	size_t                   i;

	if (document->globals.hostname_policy.kind == NCFG_HOSTNAME_POLICY_STATIC
	    && !ncfg_is_hostname(document->globals.hostname_policy.name)) {
		ncfg_render_refuse(missing, "global", NULL, "a hostname `%s`, which is not one",
		    document->globals.hostname_policy.name
		        ? document->globals.hostname_policy.name : "");
	}

	/* A `user:` or `group:` principal is the word and then a name, so an empty
	 * one renders as `user:` and the parser has nothing to take. */
	who[0] = &document->globals.control.view;
	who[1] = &document->globals.control.laptop;
	who[2] = &document->globals.control.root;
	who[3] = &document->globals.remote.agent;
	for (i = 0; i < document->globals.control.user_count; i++) {
		const char *user = document->globals.control.users[i].user;

		if (!ncfg_grant_user_valid(user)) {
			ncfg_render_refuse(missing, "global", NULL,
			    "a grant for `%s`, which is not a user's name", user ? user : "");
		}
	}
	for (i = 0; i < NCFG_COUNT_OF(who); i++) {
		if (who[i]->kind != NCFG_PRINCIPAL_USER && who[i]->kind != NCFG_PRINCIPAL_GROUP) {
			continue;
		}
		if (who[i]->name && who[i]->name[0] != '\0') {
			continue;
		}
		ncfg_render_refuse(missing, "global", NULL,
		    "a `%s` principal with no name after it",
		    i < NCFG_COUNT_OF(tiers) ? tiers[i] : "agent");
	}

	for (i = 0; i < document->device_count; i++) {
		const ncfg_device_t *device = &document->devices[i];

		if (device->wifi) {
			if (device->wifi->regdom && !ncfg_is_regdom(device->wifi->regdom)) {
				ncfg_render_refuse(missing, "device", device->name,
				    "a `regdom` of `%s`, which is not a country code",
				    device->wifi->regdom);
			}
			if (device->wifi->portal_check
			    && strcmp(device->wifi->portal_check, NCFG_PORTAL_CHECK_NONE) != 0
			    && strncmp(device->wifi->portal_check, "http://", 7u) != 0) {
				ncfg_render_refuse(missing, "device", device->name,
				    "a `portal_check` of `%s`, which is not an `http://` url",
				    device->wifi->portal_check);
			}
		}
		if (device->link_settings && device->link_settings->duplex
		    && !ncfg_is_duplex(device->link_settings->duplex)) {
			ncfg_render_refuse(missing, "device", device->name,
			    "a `duplex` of `%s`, which is neither full nor half",
			    device->link_settings->duplex);
		}
		if (device->link_settings && device->link_settings->wol) {
			uint32_t modes;

			if (!ncfg_wol_modes(device->link_settings->wol, &modes)) {
				ncfg_render_refuse(missing, "device", device->name,
				    "a `wol` of `%s`, which is not ethtool's letters or `off`",
				    device->link_settings->wol);
			}
		}
		if (device->modem && device->modem->apn && device->modem->apn[0] == '\0') {
			ncfg_render_refuse(missing, "device", device->name, "an `apn` with nothing in it");
		}
	}

	/* A token is an interface identifier, so an address with no prefix -- the
	 * lowering's own three conditions. */
	for (i = 0; i < document->interface_count; i++) {
		const char *token = document->interfaces[i].ipv6_token;

		if (!token) {
			continue;
		}
		if (ncfg_address_parse(token, &address, NULL, 0) && !address.has_prefix
		    && address.is_ipv6) {
			continue;
		}
		ncfg_render_refuse(missing, "interface", document->interfaces[i].name,
		    "an `ipv6_token` of `%s`, which is not an IPv6 address", token);
	}

	for (i = 0; i < document->bluetooth_count; i++) {
		const char *at = document->bluetooth[i].address;

		if (at && ncfg_hardware_address_strict(at, normal, sizeof(normal), NULL, 0)) {
			continue;
		}
		ncfg_render_refuse(missing, "bluetooth", document->bluetooth[i].id,
		    "an address `%s`, which is not a Bluetooth address", at ? at : "");
	}

	for (i = 0; i < document->access_point_count; i++) {
		const ncfg_access_point_t *point = &document->access_points[i];

		if (point->regdom && !ncfg_is_regdom(point->regdom)) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a `regdom` of `%s`, which is not a country code", point->regdom);
		}
		if (point->band && !ncfg_is_band(point->band)) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a `band` of `%s`, which is not one of 2.4, 5 or 6", point->band);
		}
		/* The three fast-roaming states the lowerer refuses, refused here
		 * rather than written back for it to refuse (10.587). */
		if (point->mobility_domain && !ncfg_is_mobility_domain(point->mobility_domain)) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a `mobility_domain` of `%s`, which is not four hex digits",
			    point->mobility_domain);
		} else if (point->mobility_domain && !point->fast_roaming) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a `mobility_domain` without fast roaming");
		}
		if (point->fast_roaming && !ncfg_can_roam_fast(point)) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "fast roaming on security that cannot carry it");
		}
		if (point->roaming_key && !ncfg_roaming_key_serves(point)) {
			ncfg_render_refuse(missing, "access_point", point->id,
			    "a `roaming_key` that nothing would use: no fast roaming, or neither WPA3 nor `radius`");
		}
		refuse_nameless_secret(missing, "access_point", point->id, "a `roaming_key`",
		    point->roaming_key);
		/* Its RADIUS VLANs (10.949), as the compiler insists: in order and
		 * once each, an interface name the kernel takes, and each bridge
		 * one this document declares. */
		/* Two `login` radios on one FreeRADIUS port, as the compiler
		 * refuses (10.954). */
		for (size_t other = 0; point->security.kind == NCFG_SECURITY_LOGIN && point->device &&
		    other < document->access_point_count; other++) {
			const ncfg_access_point_t *them = &document->access_points[other];

			if (them != point && them->security.kind == NCFG_SECURITY_LOGIN && them->device &&
			    strcmp(them->device, point->device) != 0 &&
			    ncfg_login_port(them->device) == ncfg_login_port(point->device)) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "a `login` on `%s`, whose FreeRADIUS port `%s` takes as well",
				    point->device, them->device);
			}
		}
		for (size_t at = 0; ncfg_security_is_enterprise(&point->security) &&
		    at < point->security.radius.vlan_count; at++) {
			const ncfg_radius_vlan_t *vlan = &point->security.radius.vlans[at];
			char                      name[64];
			int                       bridge = 0;

			if (at > 0u && point->security.radius.vlans[at - 1u].id >= vlan->id) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "RADIUS VLANs out of order or named twice, at %lld", (long long)vlan->id);
			}
			if (point->device && (size_t)snprintf(name, sizeof(name), "%s.%lld",
			        point->device, (long long)vlan->id) > 15u) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "VLAN %lld on a radio whose name leaves no room for it", (long long)vlan->id);
			}
			for (size_t d = 0; d < document->device_count; d++) {
				bridge = bridge || (document->devices[d].name && vlan->bridge &&
				    strcmp(document->devices[d].name, vlan->bridge) == 0 &&
				    document->devices[d].kind.kind == NCFG_KIND_BRIDGE);
			}
			if (!bridge) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "VLAN %lld going to `%s`, which is not a bridge the document declares",
				    (long long)vlan->id, vlan->bridge ? vlan->bridge : "");
			}
		}
		/* Its own keys (10.935): each passphrase a reference with a name, and
		 * each zone one the document declares, as the compiler insists. */
		for (size_t key = 0; key < point->key_count; key++) {
			int declared = 0;

			refuse_nameless_secret(missing, "access_point", point->id,
			    "a key's `passphrase`", &point->keys[key].passphrase);
			for (size_t z = 0; point->keys[key].zone && z < document->zone_count; z++) {
				declared = declared || (document->zones[z].name &&
				    strcmp(document->zones[z].name, point->keys[key].zone) == 0);
			}
			if (point->keys[key].zone && !declared) {
				ncfg_render_refuse(missing, "access_point", point->id,
				    "a key putting stations in zone `%s`, which no zone declares",
				    point->keys[key].zone);
			}
		}
	}
}

int ncfg_render(const ncfg_document_t *document, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing, char *err, size_t err_size)
{
	size_t i;

	if (!document || !text) {
		ncfg_error_set(err, err_size,
		    "a document was rendered with nothing to render it into");
		return 0;
	}
	/* See render.h: a caller with nowhere to put the refusals is a caller
	 * discarding them, which is the silent drop this module exists to refuse
	 * wearing a different hat. */
	if (!missing) {
		ncfg_error_set(err, err_size,
		    "a document was rendered with nowhere to report what it could not render");
		return 0;
	}

	/* Before anything is written, because a name the language will not read
	 * back makes the whole profile unusable rather than one block. */
	refuse_unusable_names(document, missing);
	refuse_nameless_secrets(document, missing);
	refuse_unwritable_strings(document, missing);

	/* `schema_version` and `generated_by` are deliberately not written: the
	 * configuration language cannot express either, and the compiler
	 * regenerates both. */
	ncfg_buf_add_text(text, header);
	render_globals(document, text);
	render_firewall(document, text, missing);
	for (i = 0; i < document->interface_count; i++) {
		ncfg_render_interface(&document->interfaces[i], overrides, text, missing);
	}
	for (i = 0; i < document->network_count; i++) {
		ncfg_render_network(&document->networks[i], overrides, text, missing);
	}
	for (i = 0; i < document->device_count; i++) {
		ncfg_render_device(&document->devices[i], overrides, document, text, missing);
	}

	/* Named rather than skipped: these have no rendering yet, and a profile
	 * that quietly lacked them would be wrong in a way nobody would see until
	 * the rule or the access point was needed. */
	for (i = 0; i < document->rule_count; i++) {
		render_rule(&document->rules[i], overrides, text);
	}
	/* Before the access points that name them, so a profile reads in the
	 * order it is used. */
	for (i = 0; i < document->host_list_count; i++) {
		ncfg_render_host_list(&document->host_lists[i], overrides, text, missing);
	}
	for (i = 0; i < document->zone_count; i++) {
		ncfg_render_zone(&document->zones[i], overrides, text, missing);
	}
	for (i = 0; i < document->swconfig_count; i++) {
		ncfg_render_swconfig(&document->swconfigs[i], overrides, text, missing);
	}
	for (i = 0; i < document->managed_switch_count; i++) {
		ncfg_render_managed_switch(&document->managed_switches[i], overrides, text, missing);
	}
	for (i = 0; i < document->unifi_count; i++) {
		ncfg_render_unifi(&document->unifis[i], overrides, text, missing);
	}
	for (i = 0; i < document->dns_record_count; i++) {
		ncfg_render_dns_record(&document->dns_records[i], overrides, text, missing);
	}
	for (i = 0; i < document->block_list_count; i++) {
		ncfg_render_block_list(&document->block_lists[i], overrides, text, missing);
	}
	for (i = 0; i < document->access_point_count; i++) {
		ncfg_render_access_point(&document->access_points[i], overrides, text, missing);
	}
	for (i = 0; i < document->mesh_count; i++) {
		ncfg_render_mesh(&document->meshes[i], overrides, text, missing);
	}
	for (i = 0; i < document->bluetooth_count; i++) {
		ncfg_render_bluetooth(&document->bluetooth[i], overrides, text);
	}
	for (i = 0; i < document->linkset_count; i++) {
		ncfg_render_linkset(&document->linksets[i], overrides, text);
	}

	if (missing->failed) {
		ncfg_error_set(err, err_size,
		    "out of memory collecting what could not be rendered");
		ncfg_buf_free(text);
		return 0;
	}
	if (missing->count > 0) {
		ncfg_error_set(err, err_size, "%zu part(s) of this document have no rendering here",
		    missing->count);
		/* Half a profile that looks whole is worse than none, which is
		 * buf.h's argument about a failed buffer one level up. */
		ncfg_buf_free(text);
		return 0;
	}
	if (ncfg_buf_failed(text)) {
		ncfg_error_set(err, err_size, "the rendered configuration did not fit");
		return 0;
	}
	return 1;
}
