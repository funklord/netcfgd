/*
 * lower_global.c -- `global`, and the DNS scope that appears in three places.
 *
 * `global` is the block with no interface to attach to: name resolution, who
 * may ask netcfgd for what, what to do when the machine stops matching the
 * document, and whether this machine does networking at all. It is also the
 * one block a drop-in may add to rather than replace, which is `merge.c`'s
 * business and not this file's -- by the time anything here runs, the folding
 * has happened and what arrives is one block's worth of items.
 *
 * The `dns` reader lives here rather than with the interface because the same
 * scope is written in three places -- `global`, an interface and a network --
 * and three readers is three chances to accept `servers` in one and not in
 * another.
 */
#include <stdlib.h>
#include <string.h>

#include "lower_internal.h"

#include "ncfg/base.h"
#include "ncfg/value.h"

/* ------------------------------------------------------------------------ *
 * Principals
 * ------------------------------------------------------------------------ */

/* Parse `root`, `any`, `user:NAME` or `group:NAME`. Returns 1, or 0 with the
 * offending text explained in `why`, for a diagnostic that can quote it. */
static int principal_parse(ncfg_lower_ctx_t *ctx, const char *text, ncfg_principal_t *out,
    char *why, size_t why_size)
{
	const char *name;

	if (strcmp(text, "root") == 0) {
		out->kind = NCFG_PRINCIPAL_ROOT;
		return 1;
	}
	if (strcmp(text, "any") == 0) {
		out->kind = NCFG_PRINCIPAL_ANY;
		return 1;
	}
	if (strncmp(text, "user:", 5u) == 0) {
		name = text + 5;
		if (name[0] == '\0') {
			ncfg_error_set(why, why_size, "user: needs a name after it");
			return 0;
		}
		out->kind = NCFG_PRINCIPAL_USER;
	} else if (strncmp(text, "group:", 6u) == 0) {
		name = text + 6;
		if (name[0] == '\0') {
			ncfg_error_set(why, why_size, "group: needs a name after it");
			return 0;
		}
		out->kind = NCFG_PRINCIPAL_GROUP;
	} else {
		ncfg_error_set(why, why_size, "`%s` is not root, any, user:NAME or group:NAME", text);
		return 0;
	}
	free(out->name);
	out->name = ncfg_dup(ctx, name);
	return out->name != NULL;
}

/* ------------------------------------------------------------------------ *
 * The DNS scope
 * ------------------------------------------------------------------------ */

/*
 * One server: an address, then optionally a port and the name its TLS
 * certificate carries, in resolved's own spelling (0339):
 *
 *     192.0.2.53   192.0.2.53:853   192.0.2.53#dns.example
 *     192.0.2.53:853#dns.example    2001:db8::53#dns.example
 *     [2001:db8::53]:853#dns.example
 *
 * An IPv6 address with a port needs the brackets, because its own colons
 * would otherwise swallow the port. Whether the delivering mode can carry a
 * port or a name is the document's question, asked once the mode is known.
 */
static int dns_server_of(ncfg_lower_ctx_t *ctx, const char *text, ncfg_span_t span,
    ncfg_dns_server_t *out)
{
	char        host[128];
	const char *hash = strchr(text, '#');
	const char *port_text = NULL;
	size_t      host_length = hash ? (size_t)(hash - text) : strlen(text);

	memset(out, 0, sizeof(*out));
	if (host_length == 0u || host_length >= sizeof(host)) {
		ncfg_diag(ctx, span, "`%s` is not an IP address", text);
		return 0;
	}
	memcpy(host, text, host_length);
	host[host_length] = '\0';
	if (host[0] == '[') {
		char *close = strchr(host, ']');

		if (!close || (close[1] != '\0' && close[1] != ':')) {
			ncfg_diag(ctx, span, "`%s` is not an IP address: a bracketed one is "
			    "`[address]` or `[address]:port`", text);
			return 0;
		}
		if (close[1] == ':') {
			port_text = close + 2;
		}
		*close = '\0';
		memmove(host, host + 1, strlen(host + 1) + 1u);
	} else {
		char *colon = strchr(host, ':');

		/* One colon is an IPv4 address and a port; more is IPv6 alone. */
		if (colon && !strchr(colon + 1, ':')) {
			*colon = '\0';
			port_text = colon + 1;
		}
	}
	if (!ncfg_is_bare_address(host)) {
		ncfg_diag(ctx, span, "`%s` is not an IP address", text);
		return 0;
	}
	if (port_text) {
		char         *end;
		unsigned long port = strtoul(port_text, &end, 10);

		if (end == port_text || *end != '\0' || port == 0ul || port > 65535ul) {
			ncfg_diag(ctx, span, "`%s` names a port that is not 1 to 65535", text);
			return 0;
		}
		out->port.has = 1;
		out->port.value = (int64_t)port;
	}
	if (hash) {
		const char *name = hash + 1;

		if (!ncfg_dns_sni_valid(name)) {
			ncfg_diag(ctx, span, "`%s` names a TLS server name that is not a host name",
			    text);
			return 0;
		}
		out->sni = ncfg_dup(ctx, name);
		if (!out->sni) {
			return 0;
		}
	}
	out->addr = ncfg_canonical_address(ctx, host);
	if (!out->addr) {
		free(out->sni);
		out->sni = NULL;
		return 0;
	}
	return 1;
}

/* A word out of a fixed list, or a diagnostic naming the list. */
static int dns_word(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment,
    const char *const *words, size_t count, const char *what, int64_t *out)
{
	char  *text = ncfg_as_string(ctx, assignment->value);
	size_t at;

	if (!text) {
		return 0;
	}
	for (at = 0u; at < count; at++) {
		if (strcmp(text, words[at]) == 0) {
			*out = (int64_t)at;
			free(text);
			return 1;
		}
	}
	ncfg_diag(ctx, assignment->value->span, "`%s` is not %s", text, what);
	free(text);
	return 0;
}

void ncfg_lower_dns_key(ncfg_lower_ctx_t *ctx, ncfg_dns_policy_t *policy,
    const ncfg_ast_assignment_t *assignment)
{
	const char  *key = assignment->key;
	ncfg_words_t words;
	size_t       i;

	/* netifrc spells this as a space-separated string, so accept that as well
	 * as a list. The two spellings mean exactly the same thing. */
	if (strcmp(key, "dns") == 0 || strcmp(key, "servers") == 0) {
		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			return;
		}
		for (i = 0; i < words.count; i++) {
			ncfg_dns_server_t *server;
			ncfg_dns_server_t  parsed;

			if (!dns_server_of(ctx, words.at[i].text, words.at[i].span, &parsed)) {
				continue;
			}
			server = ncfg_push(ctx, &policy->servers, &policy->server_count,
			    sizeof(*policy->servers));
			if (!server) {
				free(parsed.addr);
				free(parsed.sni);
				break;
			}
			*server = parsed;
		}
		ncfg_words_free(&words);
		return;
	}
	if (strcmp(key, "dns_search") == 0 || strcmp(key, "search") == 0) {
		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			return;
		}
		for (i = 0; i < words.count; i++) {
			(void)ncfg_push_string(ctx, &policy->search, &policy->search_count,
			    words.at[i].text);
		}
		ncfg_words_free(&words);
		return;
	}
	if (strcmp(key, "dns_domains") == 0 || strcmp(key, "domains") == 0) {
		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			return;
		}
		for (i = 0; i < words.count; i++) {
			ncfg_routing_domain_t *domain;
			const char            *suffix = words.at[i].text;
			int                    exclusive = 0;

			/* A leading `~` is resolved's spelling for a routing-only domain.
			 * Accept it so a config copied from resolved does the same thing,
			 * but store the flag rather than the sigil. */
			if (suffix[0] == '~') {
				suffix++;
				exclusive = 1;
			}
			domain = ncfg_push(ctx, &policy->domains, &policy->domain_count,
			    sizeof(*policy->domains));
			if (!domain) {
				break;
			}
			domain->suffix = ncfg_dup(ctx, suffix);
			domain->exclusive = exclusive;
		}
		ncfg_words_free(&words);
		return;
	}
	if (strcmp(key, "dns_mode") == 0 || strcmp(key, "mode") == 0) {
		char           *name = ncfg_as_string(ctx, assignment->value);
		ncfg_dns_mode_t mode;

		if (!name) {
			return;
		}
		/*
		 * The spellings are `value.h`'s, which also takes `resolv.conf` for
		 * `write_resolv_conf` -- the file's own name, which is what an
		 * operator reaches for.
		 */
		if (!ncfg_dns_mode_from_name(name, &mode, NULL, 0)) {
			ncfg_diag(ctx, assignment->value->span,
			    "unknown dns mode `%s`: one of: none, write_resolv_conf, resolvconf, "
			    "openresolv, resolved, dnsmasq, unbound", name);
		} else {
			policy->mode.mode = (int)mode;
		}
		free(name);
		return;
	}
	/* resolv.conf's `options` line, word for word (0339). */
	if (strcmp(key, "dns_options") == 0 || strcmp(key, "options") == 0) {
		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			return;
		}
		for (i = 0; i < words.count; i++) {
			(void)ncfg_push_string(ctx, &policy->options, &policy->option_count,
			    words.at[i].text);
		}
		ncfg_words_free(&words);
		return;
	}
	/* `https` is in the model's set and refused here: no resolver netcfgd
	 * drives speaks DNS over HTTPS (0339). */
	if (strcmp(key, "dns_transport") == 0 || strcmp(key, "transport") == 0) {
		static const char *const transports[] = { "plain", "tls" };
		int64_t value;

		if (dns_word(ctx, assignment, transports, 2u,
		    "a dns transport: one of plain, tls (DNS over TLS)", &value)) {
			policy->transport.has = 1;
			policy->transport.value = value;
		}
		return;
	}
	if (strcmp(key, "dns_dnssec") == 0 || strcmp(key, "dnssec") == 0) {
		static const char *const modes[] = { "no", "allow", "yes" };
		int64_t value;

		if (dns_word(ctx, assignment, modes, 3u, "a dnssec setting: one of no, allow, yes",
		    &value)) {
			policy->dnssec.has = 1;
			policy->dnssec.value = value;
		}
		return;
	}
	ncfg_diag(ctx, assignment->span, "unknown dns key `%s`", key);
}

/* ------------------------------------------------------------------------ *
 * control, remote and connectivity
 * ------------------------------------------------------------------------ */

static void lower_control_key(ncfg_lower_ctx_t *ctx, ncfg_control_t *control,
    const ncfg_ast_assignment_t *assignment)
{
	char             *text = ncfg_as_string(ctx, assignment->value);
	ncfg_principal_t  principal;
	ncfg_principal_t *target;
	char              why[NCFG_ERROR_MAX];

	if (!text) {
		return;
	}
	memset(&principal, 0, sizeof(principal));
	if (!principal_parse(ctx, text, &principal, why, sizeof(why))) {
		ncfg_diag(ctx, assignment->value->span, "%s: for example: group:netdev, user:alice, "
		    "any, root", why);
		free(principal.name);
		free(text);
		return;
	}
	free(text);
	/*
	 * `view`, `laptop`, `root` (0327), and the words they replaced, read as
	 * the same tier. A file saying `admin = "group:netcfgd"` recorded a choice
	 * somebody made, and reading it as `root` keeps that choice exactly while
	 * the tier now says what it always was. `ncfg control set` writes the new
	 * words.
	 */
	if (strcmp(assignment->key, "view") == 0 || strcmp(assignment->key, "observe") == 0) {
		target = &control->view;
	} else if (strcmp(assignment->key, "laptop") == 0 ||
	    strcmp(assignment->key, "wifi") == 0) {
		target = &control->laptop;
	} else if (strcmp(assignment->key, "root") == 0 || strcmp(assignment->key, "admin") == 0) {
		target = &control->root;
	} else {
		ncfg_diag(ctx, assignment->span,
		    "unknown control key `%s`: the tiers are view, laptop and admin, and "
		    "`user NAME { }` grants one user",
		    assignment->key);
		free(principal.name);
		return;
	}
	free(target->name);
	*target = principal;
}

/*
 * One key of the `remote` block: which tiers reach the machine from off it.
 *
 * Booleans, where `control` takes principals, and the asymmetry is 0128's
 * point rather than an omission. A remote caller arrives as `agent/`, so
 * `user:alice` here would be a sentence the daemon cannot evaluate. The
 * diagnostic says so rather than saying "unknown value", because somebody
 * writing it has a reasonable model that happens to be wrong.
 */
static void lower_remote_key(ncfg_lower_ctx_t *ctx, ncfg_remote_policy_t *remote,
    const ncfg_ast_assignment_t *assignment)
{
	int *tier;
	int  flag;

	/*
	 * **Who may connect, which is a different question from which tiers are
	 * open.** The tiers describe a caller the daemon cannot see; this
	 * describes the local process holding the other end of the socket, which
	 * `SO_PEERCRED` answers exactly as it does for `control`. It decides the
	 * socket's mode and group, and it is `root` when unwritten (0159).
	 */
	if (strcmp(assignment->key, "agent") == 0) {
		char            *text = ncfg_as_string(ctx, assignment->value);
		ncfg_principal_t principal;
		char             why[NCFG_ERROR_MAX];

		if (!text) {
			return;
		}
		memset(&principal, 0, sizeof(principal));
		if (!principal_parse(ctx, text, &principal, why, sizeof(why))) {
			ncfg_diag(ctx, assignment->value->span,
			    "%s: `agent` says who on this machine may act as the agent: root, any, "
			    "user:NAME or group:NAME", why);
			free(principal.name);
		} else {
			free(remote->agent.name);
			remote->agent = principal;
		}
		free(text);
		return;
	}
	/*
	 * **A visitor's ceiling, a word rather than a flag** (10.1047): the
	 * tiers below are opened to the estate's callers, and a visitor is none of
	 * them, so a host open to its estate stays shut to strangers until this
	 * says otherwise.
	 */
	if (strcmp(assignment->key, "visitors") == 0) {
		static const char *const words[] = { "none", "view", "laptop", "admin" };
		char  *text = ncfg_as_string(ctx, assignment->value);
		size_t at;

		if (!text) {
			return;
		}
		for (at = 0; at < (sizeof(words) / sizeof(words[0])); at++) {
			if (strcmp(text, words[at]) == 0) {
				remote->visitors.has = 1;
				remote->visitors.value = (int64_t)at;
				break;
			}
		}
		if (at == (sizeof(words) / sizeof(words[0]))) {
			ncfg_diag(ctx, assignment->value->span,
			    "`visitors` is the highest tier somebody visiting from outside the estate "
			    "reaches: none, view, laptop or admin");
		}
		free(text);
		return;
	}
	/* The same words as `control`, old ones included (0327). */
	if (strcmp(assignment->key, "view") == 0 || strcmp(assignment->key, "observe") == 0) {
		tier = &remote->view;
	} else if (strcmp(assignment->key, "laptop") == 0 ||
	    strcmp(assignment->key, "wifi") == 0) {
		tier = &remote->laptop;
	} else if (strcmp(assignment->key, "root") == 0 || strcmp(assignment->key, "admin") == 0) {
		tier = &remote->root;
	} else {
		ncfg_diag(ctx, assignment->span,
		    "unknown remote key `%s`: the tiers are view, laptop and admin; `agent` says "
		    "who may connect, `visitors` how far a visitor goes", assignment->key);
		return;
	}
	if (!ncfg_as_bool(ctx, assignment->value, &flag)) {
		if (assignment->value->kind == NCFG_AST_STRING &&
		    strchr(assignment->value->string, ':')) {
			ncfg_diag(ctx, assignment->value->span,
			    "a remote tier is true or false: `remote` says which tiers reach this "
			    "machine from off it, not who -- every remote caller arrives as the agent, "
			    "so netcfgd has no principal to check. Who the caller is is the agent's to "
			    "decide (0128)");
		}
		return;
	}
	*tier = flag;
}

/*
 * What a word in `requires` means, or 0 if it means nothing.
 *
 * **A separate function, and the reason is the privilege gate.** That gate
 * reads the keys the compiler accepts out of the key matches, collecting every
 * arm until the `unknown ... key` line -- so a nested match on a *value* puts
 * its arms in the key list. Two of these words are `probe` and `route`, which
 * are plausible future keys in a way `on` and `off` are not, and classifying
 * them as ordinary now would pre-approve a key nobody has written yet.
 */
static int connectivity_requires(const char *word, int *out)
{
	if (strcmp(word, "route") == 0) {
		*out = NCFG_REQUIRES_ROUTE;
	} else if (strcmp(word, "probe") == 0) {
		*out = NCFG_REQUIRES_PROBE;
	} else if (strcmp(word, "address") == 0) {
		*out = NCFG_REQUIRES_ADDRESS;
	} else {
		return 0;
	}
	return 1;
}

/*
 * `connectivity { requires = "..."; ignore = [...] }` inside `global`.
 *
 * **Host-wide, because the question is about the machine.** A tray icon says
 * whether *this computer* is on the network; an answer assembled per interface
 * is what four clients were each assembling differently (0243).
 */
static void lower_connectivity_key(ncfg_lower_ctx_t *ctx, ncfg_connectivity_policy_t *policy,
    const ncfg_ast_assignment_t *assignment)
{
	if (strcmp(assignment->key, "requires") == 0) {
		char *word = ncfg_as_string(ctx, assignment->value);
		int   requires_;

		if (!word) {
			return;
		}
		if (connectivity_requires(word, &requires_)) {
			policy->requires_ = requires_;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not something to require for connectivity: one of: route (a default "
			    "route, the default), probe (a probe that answered, for a captive portal), "
			    "address (an address is enough, for a machine on its own subnet)", word);
		}
		free(word);
		return;
	}
	if (strcmp(assignment->key, "ignore") == 0) {
		ncfg_words_t words;
		size_t       i;

		/* **Writing `ignore` replaces the default list rather than adding to
		 * it**, so the five families `document.h` ships are cleared first. */
		for (i = 0; i < policy->ignore_count; i++) {
			free(policy->ignore[i]);
		}
		free(policy->ignore);
		policy->ignore = NULL;
		policy->ignore_count = 0;

		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			return;
		}
		for (i = 0; i < words.count; i++) {
			(void)ncfg_push_string(ctx, &policy->ignore, &policy->ignore_count,
			    words.at[i].text);
		}
		ncfg_words_free(&words);
		return;
	}
	ncfg_diag(ctx, assignment->span, "unknown connectivity key `%s`", assignment->key);
}

/* ------------------------------------------------------------------------ *
 * The keys `global` holds directly, and the ones written at the top level
 * ------------------------------------------------------------------------ */

void ncfg_lower_global_key(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment)
{
	ncfg_globals_t *globals = &ctx->document->globals;
	const char     *key = assignment->key;

	if (strcmp(key, "hostname") == 0) {
		char *name = ncfg_as_string(ctx, assignment->value);

		if (!name) {
			return;
		}
		if (strcmp(name, "dhcp") == 0) {
			globals->hostname_policy.kind = NCFG_HOSTNAME_POLICY_FROM_DHCP;
			free(globals->hostname_policy.name);
			globals->hostname_policy.name = NULL;
		} else if (ncfg_is_hostname(name)) {
			globals->hostname_policy.kind = NCFG_HOSTNAME_POLICY_STATIC;
			free(globals->hostname_policy.name);
			globals->hostname_policy.name = name;
			return;
		} else {
			/* Checked here because the kernel's refusal arrives at apply time
			 * as `EINVAL` on a file write, which names neither the key nor the
			 * line. */
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a hostname: letters, digits, hyphens and dots; each label at "
			    "most 63 characters and the whole name at most 253", name);
		}
		free(name);
		return;
	}
	/* The machine's country; `ncfg_lower_regdom` checks and uppercases it, as
	 * it does an access point's. */
	if (strcmp(key, "regdom") == 0) {
		ncfg_lower_regdom(ctx, &globals->regdom, assignment);
		return;
	}
	if (strcmp(key, "confirm") == 0) {
		ncfg_as_u32_opt(ctx, assignment->value, &globals->confirm_default);
		return;
	}
	if (strcmp(key, "on_drift") == 0) {
		int policy;

		if (ncfg_as_drift(ctx, assignment->value, &policy)) {
			globals->on_drift_default.has = 1;
			globals->on_drift_default.value = policy;
		}
		return;
	}
	if (strcmp(key, "profile") == 0) {
		char *name = ncfg_as_string(ctx, assignment->value);

		if (!name) {
			return;
		}
		/* The same rule a drop-in name follows, and for the same reason: this
		 * becomes a directory netcfgd opens, and a name carrying a separator
		 * would let the configuration choose where that is rather than
		 * netcfgd. */
		if (name[0] == '\0' || strchr(name, '/') || name[0] == '.') {
			ncfg_diag(ctx, assignment->span,
			    "`%s` cannot be a profile name: a plain name -- netcfgd chooses the "
			    "directory it is read from", name);
			free(name);
		} else {
			free(globals->profile);
			globals->profile = name;
		}
		return;
	}
	/*
	 * `locked = ["mtu:eth0", "nat:host"]` -- the subject keys netcfgd may not
	 * set (0290). Lowered as written and not validated against anything here:
	 * a key is checked when a plan is built, where the subjects that exist are
	 * known, and a lock naming nothing is reported there rather than refused
	 * at compile time. A document that locks a subject this build has no op
	 * for is a document for a newer netcfgd, which is a thing to say and not a
	 * thing to reject.
	 */
	if (strcmp(key, "locked") == 0) {
		ncfg_words_t words;
		size_t       i;

		if (!ncfg_as_words(ctx, assignment->value, &words)) {
			ncfg_words_free(&words);
			return;
		}
		for (i = 0; i < words.count; i++) {
			(void)ncfg_push_string(ctx, &globals->locked, &globals->locked_count,
			    words.at[i].text);
		}
		ncfg_words_free(&words);
		return;
	}
	if (strcmp(key, "cable_and_wifi") == 0) {
		char *word = ncfg_as_string(ctx, assignment->value);

		if (!word) {
			return;
		}
		if (strcmp(word, "switch") == 0) {
			ctx->cable_and_wifi = NCFG_CABLE_AND_WIFI_SWITCH;
		} else if (strcmp(word, "bond") == 0) {
			ctx->cable_and_wifi = NCFG_CABLE_AND_WIFI_BOND;
		} else if (strcmp(word, "any") == 0) {
			ctx->cable_and_wifi = NCFG_CABLE_AND_WIFI_ANY;
		} else {
			ncfg_diag(ctx, assignment->span, "`%s` is not a cable_and_wifi setting: one of: "
			    "switch (the cable while one is in, the wifi when not), bond (one address, "
			    "connections kept), any (both up, the metrics decide)", word);
		}
		ctx->cable_and_wifi_span = assignment->span;
		ctx->cable_and_wifi_source = ctx->source;
		free(word);
		return;
	}
	if (strcmp(key, "networking") == 0) {
		char *word = ncfg_as_string(ctx, assignment->value);

		if (!word) {
			return;
		}
		if (strcmp(word, "on") == 0) {
			globals->networking = NCFG_NETWORKING_ON;
		} else if (strcmp(word, "off") == 0) {
			globals->networking = NCFG_NETWORKING_OFF;
		} else {
			ncfg_diag(ctx, assignment->span, "`%s` is not a networking setting: one of: on, "
			    "off", word);
		}
		free(word);
		return;
	}
	if (strcmp(key, "flow_offload") == 0) {
		char *word = ncfg_as_string(ctx, assignment->value);

		if (!word) {
			return;
		}
		if (strcmp(word, "software") == 0) {
			globals->flow_offload.has = 1;
			globals->flow_offload.value = NCFG_FLOW_OFFLOAD_SOFTWARE;
		} else if (strcmp(word, "hardware") == 0) {
			globals->flow_offload.has = 1;
			globals->flow_offload.value = NCFG_FLOW_OFFLOAD_HARDWARE;
		} else {
			ncfg_diag(ctx, assignment->span, "`%s` is not a flow offload: one of: software, "
			    "hardware -- and leaving the key out is off (0319)", word);
		}
		free(word);
		return;
	}
	if (strcmp(key, "dns") == 0 || strcmp(key, "dns_search") == 0 ||
	    strcmp(key, "dns_mode") == 0 || strcmp(key, "dns_domains") == 0 ||
	    strcmp(key, "dns_options") == 0 || strcmp(key, "dns_transport") == 0 ||
	    strcmp(key, "dns_dnssec") == 0) {
		ncfg_lower_dns_key(ctx, &globals->dns, assignment);
		return;
	}
	ncfg_diag(ctx, assignment->span, "unknown top-level key `%s`", key);
}

/* The four sub-blocks of `global`, each of which holds assignments and
 * nothing else. */
/*
 * `upnp { lan = [...]; uplink = "..." }` (0310): which interfaces miniupnpd
 * listens on, and the one it maps ports on. Both are needed, so a block with
 * either missing is refused here; that the uplink translates is asked once
 * every interface is lowered (`check_upnp` in lower.c).
 */
static void lower_upnp(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *inner)
{
	ncfg_globals_t *globals = &ctx->document->globals;
	ncfg_upnp_t    *upnp;
	size_t          i;

	if (globals->upnp) {
		ncfg_diag(ctx, inner->span, "`upnp` is written twice in `global`; write it once");
		return;
	}
	upnp = calloc(1u, sizeof(*upnp));
	if (!upnp) {
		ncfg_lower_oom(ctx);
		return;
	}
	for (i = 0; i < inner->items.count; i++) {
		const ncfg_ast_item_t       *item = inner->items.at[i];
		const ncfg_ast_assignment_t *assignment;

		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			ncfg_diag(ctx, inner->span, "`upnp` holds `lan` and `uplink`, and no blocks");
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "lan") == 0) {
			ncfg_words_t words;
			size_t       at;

			if (ncfg_as_words(ctx, assignment->value, &words)) {
				for (at = 0; at < words.count; at++) {
					if (ncfg_name_ok(ctx, words.at[at].text, words.at[at].span,
					    ncfg_link_name_help)) {
						(void)ncfg_push_string(ctx, &upnp->lan, &upnp->lan_count,
						    words.at[at].text);
					}
				}
			}
			ncfg_words_free(&words);
		} else if (strcmp(assignment->key, "uplink") == 0) {
			free(upnp->uplink);
			upnp->uplink = ncfg_as_interface_name(ctx, assignment->value);
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a upnp key: `lan` names the interfaces clients ask on, "
			    "`uplink` the one ports are mapped on", assignment->key);
		}
	}
	if (upnp->lan_count == 0u || !upnp->uplink) {
		ncfg_diag(ctx, inner->span,
		    "`upnp` needs `lan = [\"...\"]`, the interfaces clients may ask on, and "
		    "`uplink = \"...\"`, the one their ports are opened on");
	}
	globals->upnp = upnp;
	ctx->upnp_span = inner->span;
	ctx->upnp_source = ctx->source;
}

/*
 * `in_use { nfs = false; ssh = false; estate = false }` inside `global`
 * (10.1042): which uses keep a link from being cut. Each key a boolean, and
 * one unwritten is no choice -- the default stands -- so a block written with
 * nothing in it says nothing.
 */
static void lower_in_use(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *inner)
{
	ncfg_globals_t       *globals = &ctx->document->globals;
	ncfg_in_use_policy_t *policy;
	size_t                i;

	if (globals->in_use) {
		ncfg_diag(ctx, inner->span, "`in_use` is written twice in `global`; write it once");
		return;
	}
	policy = calloc(1u, sizeof(*policy));
	if (!policy) {
		ncfg_lower_oom(ctx);
		return;
	}
	for (i = 0; i < inner->items.count; i++) {
		const ncfg_ast_item_t       *item = inner->items.at[i];
		const ncfg_ast_assignment_t *assignment;
		ncfg_optbool_t              *slot;
		int                          flag;

		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			ncfg_diag(ctx, inner->span, "`in_use` holds `nfs`, `ssh` and `estate`, and no blocks");
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "nfs") == 0) {
			slot = &policy->nfs;
		} else if (strcmp(assignment->key, "ssh") == 0) {
			slot = &policy->ssh;
		} else if (strcmp(assignment->key, "estate") == 0) {
			slot = &policy->estate;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not an in_use key: `nfs` (NFS clients and mounts, which also hold "
			    "the server up), `ssh` (a session to this machine's sshd) and `estate` (an "
			    "operator of the estate acting here) each keep their link from being cut",
			    assignment->key);
			continue;
		}
		if (ncfg_as_bool(ctx, assignment->value, &flag)) {
			slot->has = 1;
			slot->value = flag;
		}
	}
	/* **A block with no choice in it is no block**: kept, it read back from a
	 * profile as nothing at all, since there is nothing to write. */
	if (!policy->nfs.has && !policy->ssh.has && !policy->estate.has) {
		free(policy);
		return;
	}
	globals->in_use = policy;
}

/*
 * `node { idle_off = 3600; switch_off = "..." }` inside `global` (10.1096):
 * how the estate switches this machine off, through the fuzznet node netcfgd
 * serves. `idle_off` is seconds from 60, fuzznet's `host/idle-off`;
 * `switch_off` a shell command, run as root by fuzznet once nothing holds the
 * machine. Neither written, the block is no block.
 */
static void lower_node(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *inner)
{
	ncfg_globals_t     *globals = &ctx->document->globals;
	ncfg_node_policy_t *node;
	size_t              i;

	if (globals->node) {
		ncfg_diag(ctx, inner->span, "`node` is written twice in `global`; write it once");
		return;
	}
	node = calloc(1u, sizeof(*node));
	if (!node) {
		ncfg_lower_oom(ctx);
		return;
	}
	for (i = 0; i < inner->items.count; i++) {
		const ncfg_ast_item_t       *item = inner->items.at[i];
		const ncfg_ast_assignment_t *assignment;
		int64_t                      seconds;

		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			ncfg_diag(ctx, inner->span, "`node` holds `idle_off` and `switch_off`, and no blocks");
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "idle_off") == 0) {
			if (!ncfg_as_u32(ctx, assignment->value, &seconds)) {
				continue;
			}
			/* fuzznet's own floor for an idle time, and diskcfgd's: a machine
			 * switched off a minute after its last hold is the shortest that
			 * leaves a person time to hold it. */
			if (seconds < 60 || seconds > 1000000000LL) {
				ncfg_diag(ctx, assignment->value->span,
				    "`idle_off` is seconds with nothing holding this machine before the estate "
				    "switches it off, from 60; %lld is not", (long long)seconds);
				continue;
			}
			node->idle_off.has = 1;
			node->idle_off.value = seconds;
		} else if (strcmp(assignment->key, "switch_off") == 0) {
			char *command = ncfg_as_string(ctx, assignment->value);

			if (!command) {
				continue;
			}
			if (!command[0] || strchr(command, '\n')) {
				ncfg_diag(ctx, assignment->value->span,
				    "`switch_off` is one line of shell that switches this machine off, run as "
				    "root, such as \"/usr/sbin/poweroff\"");
				free(command);
				continue;
			}
			free(node->switch_off);
			node->switch_off = command;
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a node key: `idle_off` (seconds with nothing holding this "
			    "machine before the estate switches it off) and `switch_off` (the command "
			    "that does)", assignment->key);
		}
	}
	if (!node->idle_off.has && !node->switch_off) {
		free(node);
		return;
	}
	globals->node = node;
}

/*
 * `user NAME { tier = "laptop"; estate = false }` inside `control` (0347): one
 * local user's grant, which replaces the principals for that user alone.
 * `tier` is required, since a grant that says nothing about what is granted
 * is a mistake rather than a choice; `estate` is false where unwritten.
 */
static void lower_control_user(ncfg_lower_ctx_t *ctx, ncfg_control_t *control,
    const ncfg_ast_block_t *block)
{
	ncfg_grant_t grant;
	ncfg_grant_t *grown;
	size_t        i;
	int           has_tier = 0;

	if (!ncfg_grant_user_valid(block->label)) {
		ncfg_diag(ctx, block->span,
		    "`user` takes a local user's name: `user alice { tier = \"laptop\" }`");
		return;
	}
	if (ncfg_control_grant(control, block->label)) {
		ncfg_diag(ctx, block->span, "user `%s` is granted twice", block->label);
		return;
	}
	memset(&grant, 0, sizeof(grant));
	for (i = 0; i < block->items.count; i++) {
		const ncfg_ast_item_t       *item = block->items.at[i];
		const ncfg_ast_assignment_t *assignment;

		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			ncfg_diag(ctx, block->span, "a user's grant holds `tier` and `estate` only");
			continue;
		}
		assignment = &item->as.assignment;
		if (strcmp(assignment->key, "tier") == 0) {
			char *text = ncfg_as_string(ctx, assignment->value);
			int   tier = ncfg_grant_tier_of_word(text);

			if (text && tier < 0) {
				ncfg_diag(ctx, assignment->value->span,
				    "`%s` is not a tier: none, view, laptop or admin", text);
			} else if (text) {
				grant.tier = tier;
				has_tier = 1;
			}
			free(text);
		} else if (strcmp(assignment->key, "estate") == 0) {
			(void)ncfg_as_bool(ctx, assignment->value, &grant.estate);
		} else {
			ncfg_diag(ctx, assignment->span,
			    "`%s` is not a user grant key: `tier` says what the user may do, `estate` "
			    "whether through this machine they reach the estate's other hosts",
			    assignment->key);
		}
	}
	if (!has_tier) {
		ncfg_diag(ctx, block->span,
		    "user `%s` needs a `tier`: none, view, laptop or admin", block->label);
		return;
	}
	grown = realloc(control->users, (control->user_count + 1u) * sizeof(*grown));
	grant.user = strdup(block->label);
	if (!grown || !grant.user) {
		if (grown) {
			control->users = grown;
		}
		free(grant.user);
		ncfg_diag(ctx, block->span, "out of memory");
		return;
	}
	control->users = grown;
	control->users[control->user_count++] = grant;
}

static void lower_global_sub_block(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *inner)
{
	ncfg_globals_t *globals = &ctx->document->globals;
	size_t          i;

	for (i = 0; i < inner->items.count; i++) {
		const ncfg_ast_item_t *item = inner->items.at[i];

		if (item->kind == NCFG_AST_ITEM_BLOCK && strcmp(inner->head, "control") == 0 &&
		    strcmp(item->as.block.head, "user") == 0) {
			lower_control_user(ctx, &globals->control, &item->as.block);
			continue;
		}
		if (item->kind != NCFG_AST_ITEM_ASSIGNMENT) {
			continue;
		}
		if (strcmp(inner->head, "dns") == 0) {
			ncfg_lower_dns_key(ctx, &globals->dns, &item->as.assignment);
		} else if (strcmp(inner->head, "control") == 0) {
			lower_control_key(ctx, &globals->control, &item->as.assignment);
		} else if (strcmp(inner->head, "connectivity") == 0) {
			lower_connectivity_key(ctx, &globals->connectivity, &item->as.assignment);
		} else {
			lower_remote_key(ctx, &globals->remote, &item->as.assignment);
		}
	}
}

void ncfg_lower_global_block(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block)
{
	size_t i;

	for (i = 0; i < block->item_count; i++) {
		const ncfg_ast_item_t *item = block->items[i].item;

		/* Each item is answered against the file it was written in, because
		 * `global` is the one block assembled from several. */
		ctx->source = block->items[i].source;
		switch (item->kind) {
		case NCFG_AST_ITEM_ASSIGNMENT:
			ncfg_lower_global_key(ctx, &item->as.assignment);
			break;
		case NCFG_AST_ITEM_BLOCK: {
			const char *head = item->as.block.head;

			if (strcmp(head, "dns") == 0 || strcmp(head, "control") == 0 ||
			    strcmp(head, "connectivity") == 0 || strcmp(head, "remote") == 0) {
				lower_global_sub_block(ctx, &item->as.block);
			} else if (strcmp(head, "upnp") == 0) {
				lower_upnp(ctx, &item->as.block);
			} else if (strcmp(head, "in_use") == 0) {
				lower_in_use(ctx, &item->as.block);
			} else if (strcmp(head, "node") == 0) {
				lower_node(ctx, &item->as.block);
			} else {
				ncfg_diag(ctx, item->as.block.span, "`%s` is not valid inside `global`", head);
			}
			break;
		}
		case NCFG_AST_ITEM_HOOK:
			ncfg_diag(ctx, item->as.hook.span, "hooks belong to an interface, not to `global`");
			break;
		case NCFG_AST_ITEM_INCLUDE:
			ncfg_diag(ctx, item->as.include.span,
			    "include was not resolved before compiling");
			break;
		default:
			break;
		}
	}
}
