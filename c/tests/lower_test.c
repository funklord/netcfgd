/*
 * lower_test.c -- drop-in precedence, and what the language means.
 *
 * WHY THIS EXISTS, AND WHAT IT IS HELD AGAINST
 *   The lowering is the largest thing in the compiler and almost all of it is
 *   judgement: which words a key accepts, which combinations are refused, and
 *   what the refusal says. None of that is checkable by reading the types, so
 *   the cases are the specification.
 *
 *   Three sources, and each is here for a different reason.
 *
 *   **`doc/netcfgd.conf.example` is the acceptance test.** The file calls
 *   itself "every feature, with the syntax to use it" and the postinst points
 *   an operator at it as the thing to read on a machine with no network. Every
 *   commented top-level block in it is uncommented and compiled here, exactly
 *   as `tool/example_gate.py` does it for the Rust -- and the extraction
 *   refuses to pass if it finds fewer blocks than it should, because a sweep
 *   over an empty list reports success exactly as loudly as a real one.
 *
 *   **The cases from `crates/netcfgd-compile/tests/compile.rs`** that belong to
 *   lowering: the diagnostics, the refusals, the defaults and the canonical
 *   spellings. Most of them name a defect that shipped, and the case is the
 *   expensive half to rediscover.
 *
 *   **Precedence**, which has no other home: a drop-in overriding a scalar, a
 *   block redefined without `override` refused naming both places, `override`
 *   replacing wholesale rather than merging, and `global` accumulating from
 *   several files.
 *
 * WHAT A CHECK LOOKS AT
 *   A refusal is checked by the *words* of its message rather than by the fact
 *   that it failed, because "it did not compile" is satisfied by a compiler
 *   that refuses everything. Where the Rust's test asserted on a phrase, the
 *   same phrase is asserted here.
 */
#include "ncfg/ast.h"
#include "ncfg/base.h"
#include "ncfg/document.h"
#include "ncfg/hostapd.h"
#include "ncfg/config.h"
#include "ncfg/lower.h"
#include "ncfg/render.h"
#include "ncfg/parse.h"
#include "ncfg/state.h"
#include "ncfg/value.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* ------------------------------------------------------------------------ *
 * A hook sink that records instead of writing
 *
 * The compiler needs `{phase, path, sha256}` and cannot produce them without
 * touching a filesystem, so the caller supplies this. A fake keeps the whole
 * front end pure, which is the property that lets these cases run from strings
 * with no directory anywhere.
 * ------------------------------------------------------------------------ */

typedef struct {
	int  count;
	int  phases[16];
	char owners[16][32];
	char bodies[16][256];
} fake_hooks_t;

static int record_hook(void *state, int phase, const char *owner, const char *body,
    size_t body_length, ncfg_hook_ref_t *out, char *err, size_t err_size)
{
	fake_hooks_t *seen = state;
	char          path[64];
	char          sha[65];
	int           index = seen->count;
	int           i;

	if (index >= 16) {
		ncfg_error_set(err, err_size, "too many hooks for this fixture");
		return 0;
	}
	seen->phases[index] = phase;
	(void)snprintf(seen->owners[index], sizeof(seen->owners[index]), "%s", owner);
	(void)snprintf(seen->bodies[index], sizeof(seen->bodies[index]), "%.*s",
	    (int)(body_length < 255u ? body_length : 255u), body);
	seen->count++;

	(void)snprintf(path, sizeof(path), "/run/netcfgd/hooks/%s.%d", owner, index);
	for (i = 0; i < 64; i++) {
		sha[i] = '0';
	}
	sha[64] = '\0';
	sha[63] = (char)('0' + (index % 10));
	out->phase = phase;
	out->path = malloc(strlen(path) + 1u);
	out->sha256 = malloc(65u);
	if (!out->path || !out->sha256) {
		free(out->path);
		free(out->sha256);
		out->path = NULL;
		out->sha256 = NULL;
		ncfg_error_set(err, err_size, "out of memory recording a hook");
		return 0;
	}
	memcpy(out->path, path, strlen(path) + 1u);
	memcpy(out->sha256, sha, 65u);
	return 1;
}

static fake_hooks_t hooks_seen;

static const ncfg_hook_sink_t recording_sink = { record_hook, &hooks_seen };

/* ------------------------------------------------------------------------ *
 * Compiling a fixture
 * ------------------------------------------------------------------------ */

typedef struct {
	const char *name;
	const char *text;
} fixture_t;

/* Every diagnostic the last compile produced, rendered and newline-joined.
 * One buffer rather than a returned string, because every caller wants to
 * `strstr` it and nobody wants to free it. */
static char said[8192];

/*
 * Compile `count` files in precedence order.
 *
 * Returns the document, or NULL with every diagnostic in `said`. The hook sink
 * is the recording one unless `sink` says otherwise; `hooks_seen` is reset on
 * every call so a case can look at what its own hooks did.
 */
static ncfg_document_t *build_recording(const fixture_t *files, size_t count,
    const ncfg_hook_sink_t *sink, ncfg_provenance_t *provenance)
{
	ncfg_source_t      sources[4];
	ncfg_ast_file_t   *trees[4] = { NULL, NULL, NULL, NULL };
	ncfg_lower_diags_t diags = { 0 };
	ncfg_document_t   *document = NULL;
	char               err[NCFG_ERROR_MAX];
	size_t             at = 0;
	size_t             i;

	said[0] = '\0';
	memset(&hooks_seen, 0, sizeof(hooks_seen));
	if (count > 4) {
		(void)snprintf(said, sizeof(said), "too many files for this fixture");
		return NULL;
	}
	for (i = 0; i < count; i++) {
		ncfg_diags_t parse_diags = { 0 };

		if (!ncfg_parse(files[i].text, strlen(files[i].text), &trees[i], &parse_diags, err,
		    sizeof(err))) {
			char line[NCFG_ERROR_MAX + 64];

			ncfg_diag_render(parse_diags.count ? &parse_diags.at[0] : NULL, files[i].name,
			    line, sizeof(line));
			(void)snprintf(said, sizeof(said), "%s\n", parse_diags.count ? line : err);
			ncfg_diags_free(&parse_diags);
			goto done;
		}
		ncfg_diags_free(&parse_diags);
		sources[i].name = files[i].name;
		sources[i].file = trees[i];
	}

	document = ncfg_compile_with_provenance(sources, count, sink ? sink : &recording_sink,
	    provenance, &diags, err, sizeof(err));
	for (i = 0; i < diags.count; i++) {
		char line[NCFG_ERROR_MAX + 64];

		ncfg_lower_diag_render(&diags.at[i], line, sizeof(line));
		at += (size_t)snprintf(said + at, sizeof(said) - at, "%s\n", line);
		if (at >= sizeof(said)) {
			break;
		}
	}
	if (!document && diags.count == 0) {
		(void)snprintf(said, sizeof(said), "%s", err);
	}
	ncfg_lower_diags_free(&diags);

done:
	for (i = 0; i < count; i++) {
		ncfg_ast_file_free(trees[i]);
	}
	return document;
}

/* Compile with nowhere to put the positions, which is what every case but the
 * provenance ones wants. */
static ncfg_document_t *build(const fixture_t *files, size_t count, const ncfg_hook_sink_t *sink)
{
	return build_recording(files, count, sink, NULL);
}

/* One file, called `netcfgd.conf`, which is what most cases need. */
static ncfg_document_t *build_one(const char *text)
{
	fixture_t file = { "netcfgd.conf", NULL };

	file.text = text;
	return build(&file, 1u, NULL);
}

/* Compiles, and the caller goes on to look at the document. */
/* Whether anything in this document holds a hook, which has no rendering by
 * construction -- see `compiles` below. */
static int carries_hooks(const ncfg_document_t *document)
{
	size_t i;

	for (i = 0; i < document->interface_count; i++) {
		if (document->interfaces[i].hook_count > 0) {
			return 1;
		}
	}
	for (i = 0; i < document->network_count; i++) {
		if (document->networks[i].hook_count > 0) {
			return 1;
		}
	}
	return 0;
}

static ncfg_document_t *compiles(const char *text, const char *what)
{
	ncfg_document_t *document = build_one(text);
	char             why[NCFG_ERROR_MAX];

	if (!document) {
		printf("%-70s %s\n", what, "FAILED");
		printf("    expected success, got:\n%s", said);
		failures++;
		return NULL;
	}
	/*
	 * **And prove the renderer can write it back.** Free here, and a corpus
	 * the renderer's own suite does not overlap: every document in this file
	 * was written to exercise lowering, with no reason to ask about rendering.
	 * That non-overlap is the whole argument for asking more than one corpus,
	 * and this file has already found one renderer defect by being asked --
	 * `global { hostname = "dhcp" }` rendering as `from_dhcp`, which the
	 * renderer's own cases had no case for. It was asked once, by hand; this
	 * is the standing version.
	 *
	 * **These documents are the lowering's output, which is what makes the
	 * question valid.** `c/tests/planfix.h` builds documents from JSON and the
	 * same guard there reported 62 faults that were not: the lowering
	 * synthesises a device per interface, so a document that never went
	 * through it gains devices on recompile and can never round trip. The
	 * property belongs to compiled documents.
	 *
	 * `profile save`'s safety is exactly this property, so a document the
	 * renderer cannot reproduce is a machine whose profile cannot be saved.
	 * The message says the renderer is at fault, because a test about lowering
	 * failing with a complaint about rendering is otherwise a confusing place
	 * to start.
	 */
	/*
	 * **Hooks are skipped structurally, not tolerated.** A hook in the
	 * language is a phase block of inline shell that the compiler materialises
	 * into a file; the document carries a path and a hash and no shell, so
	 * there is nothing to write the block back from and never will be. A
	 * document carrying one has no round trip to assert, which is a different
	 * statement from one that fails.
	 */
	why[0] = '\0';
	if (!carries_hooks(document) && !ncfg_config_round_trips(document, why, sizeof(why))) {
		printf("%-70s %s\n", what, "FAILED");
		printf("    THE RENDERER, not this case: %s\n", why);
		failures++;
	}
	return document;
}

/* Refused, and the message says `needle`. Both halves matter: "it did not
 * compile" is satisfied by a compiler that refuses everything. */
static void refuses(const char *text, const char *needle, const char *what)
{
	ncfg_document_t *document = build_one(text);
	int              ok;

	if (document) {
		printf("%-70s %s\n", what, "FAILED");
		printf("    expected a refusal, but it compiled\n");
		failures++;
		ncfg_document_free(document);
		return;
	}
	ok = strstr(said, needle) != NULL;
	check(ok, what);
	if (!ok) {
		printf("    wanted `%s`, said:\n%s", needle, said);
	}
}

static const ncfg_interface_t *interface_named(const ncfg_document_t *document, const char *name)
{
	size_t i;

	for (i = 0; i < document->interface_count; i++) {
		if (strcmp(document->interfaces[i].name, name) == 0) {
			return &document->interfaces[i];
		}
	}
	return NULL;
}

static const ncfg_device_t *device_named(const ncfg_document_t *document, const char *name)
{
	size_t i;

	for (i = 0; i < document->device_count; i++) {
		if (strcmp(document->devices[i].name, name) == 0) {
			return &document->devices[i];
		}
	}
	return NULL;
}

/* ------------------------------------------------------------------------ *
 * Addressing
 * ------------------------------------------------------------------------ */

static void addressing_cases(void)
{
	ncfg_document_t        *document;
	const ncfg_interface_t *interface;

	document = compiles("interface eth0 {\n\tconfig = \"192.0.2.10/24\"\n"
	    "\troutes = \"default via 192.0.2.1\"\n}\n", "a static ethernet interface compiles");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 1u &&
		    interface->addressing[0].kind == NCFG_ADDRESS_SOURCE_STATIC &&
		    strcmp(interface->addressing[0].static_address.address, "192.0.2.10/24") == 0,
		    "  the address reaches the model");
		check(interface && interface->route_count == 1u &&
		    strcmp(interface->routes[0].destination, "default") == 0 &&
		    interface->routes[0].via && strcmp(interface->routes[0].via, "192.0.2.1") == 0,
		    "  and so does the default route");
		/* **Every interface names hardware, so every interface gets a
		 * device.** An operator who wrote only an interface has said nothing
		 * about the adapter, and the honest reading is a physical device with
		 * defaults rather than the absence of one. */
		check(device_named(document, "eth0") != NULL,
		    "  an interface with no device block gets one anyway");
		ncfg_document_free(document);
	}

	document = compiles("interface eth0 { config = \"dhcp\" }\n",
	    "dhcp is spelled as a config value");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 1u &&
		    interface->addressing[0].kind == NCFG_ADDRESS_SOURCE_DHCP4,
		    "  and becomes a dhcp4 source");
		ncfg_document_free(document);
	}

	document = compiles("interface eth0 { config = [\"dhcp\", \"slaac\", \"192.0.2.10/24\"] }\n",
	    "several sources compose rather than choosing");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 3u,
		    "  all three entries contribute");
		ncfg_document_free(document);
	}

	/* netifrc separates addresses with spaces and uses newlines only when an
	 * entry carries modifiers that contain spaces. Splitting on newlines alone
	 * treats the first line as one malformed address. */
	document = compiles("interface eth0 { config = \"192.0.2.2/24 192.0.2.3/24\" }\n",
	    "several addresses on one line are separate entries");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 2u, "  two of them");
		ncfg_document_free(document);
	}

	document = compiles("interface eth0 {\n\tconfig = \"192.168.0.2/24 192.168.0.3/24\n"
	    "4321:0:1:2:3:4:567:89ab/64\"\n}\n", "spaces and newlines both separate entries");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 3u,
		    "  three entries across two lines");
		ncfg_document_free(document);
	}

	/* Without the modifier table this splits into two addresses, because a
	 * netmask is itself address-shaped. */
	document = compiles("interface eth0 { config = \"192.168.0.2 netmask 255.255.255.0\" }\n",
	    "a netmask does not start a second address");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 1u &&
		    strcmp(interface->addressing[0].static_address.address, "192.168.0.2/24") == 0,
		    "  and is converted to a prefix length");
		ncfg_document_free(document);
	}

	refuses("interface eth0 { config = \"192.168.0.2 netmask 255.0.255.0\" }\n",
	    "is not a contiguous netmask", "a non-contiguous netmask is refused");
	refuses("interface eth0 { config = \"192.168.0.2/24 netmask 255.255.255.0\" }\n",
	    "not both", "a prefix length and a netmask together are refused");

	document = compiles("interface eth0 {\n\tconfig = \"192.0.2.2/24 peer 192.0.2.3 "
	    "preferred_lft 1800 valid_lft 3600\"\n}\n", "the supported modifiers reach the model");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing[0].static_address.peer &&
		    strcmp(interface->addressing[0].static_address.peer, "192.0.2.3") == 0 &&
		    interface->addressing[0].static_address.preferred_lifetime.value == 1800 &&
		    interface->addressing[0].static_address.valid_lifetime.value == 3600,
		    "  peer and both lifetimes");
		ncfg_document_free(document);
	}

	/* Section 2's rule about unknown fields is a rule about the language too:
	 * acting on a subset of what the author wrote is the failure mode, and it
	 * is worse here than in the document because the author is looking at the
	 * line. */
	refuses("interface eth0 { config = \"192.0.2.2/24 scope host\" }\n",
	    "is not supported by this build", "an unsupported modifier is named, not ignored");
	refuses("interface eth0 { config = \"dhcp4 preferred_lft 60\" }\n",
	    "is not something `dhcp4` takes",
	    "a modifier a keyword source does not take is refused");

	document = compiles("interface eth0 { config = \"null\" }\n",
	    "null yields no addressing at all");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 0, "  and is not an error");
		ncfg_document_free(document);
	}

	refuses("interface eth0 { config = \"noop\" }\n", "reconciled model",
	    "noop is refused with the reason");
	refuses("interface eth0 { config = \"wombat\" }\n", "is not an address or keyword",
	    "a word that is neither an address nor a keyword is refused");
	refuses("interface eth0 { config = \"192.0.2.10\" }\n", "is not an address",
	    "an address without a prefix length is refused");
	refuses("interface eth0 { config = \"192.0.2.10/64\" }\n", "is not between 0 and 32",
	    "an impossible prefix length is refused");

	/*
	 * The kernel's spelling, not the operator's. `2001:0db8::1/64` was an
	 * address that added and deleted itself on every apply, for ever, because
	 * the comparison against what the kernel reports is a string comparison.
	 */
	document = compiles("interface eth0 { config = \"2001:0DB8::1/64\" }\n",
	    "an address is stored in the kernel's spelling");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface &&
		    strcmp(interface->addressing[0].static_address.address, "2001:db8::1/64") == 0,
		    "  compressed and lowercased");
		ncfg_document_free(document);
	}

	document = compiles("interface eth0 { config = \"slaac privacy prefer_temporary\" }\n",
	    "slaac takes a privacy setting");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface &&
		    interface->addressing[0].slaac.privacy == NCFG_SLAAC_PRIVACY_PREFER_TEMPORARY,
		    "  and RFC 4941 reaches the model");
		ncfg_document_free(document);
	}
	refuses("interface eth0 { config = \"slaac privacy sometimes\" }\n",
	    "is not a privacy setting", "an unknown privacy setting is refused");

	document = compiles("interface wan0 { config = \"dhcp6\" }\n",
	    "a plain dhcp6 asks for no prefix");
	if (document) {
		interface = interface_named(document, "wan0");
		check(interface && interface->addressing[0].dhcp6.prefix_delegation == NULL,
		    "  no delegation is requested");
		ncfg_document_free(document);
	}

	/* Each of these implies `pd`, so a length with no `pd` beside it is not
	 * silently inert. */
	document = compiles("interface wan0 { config = \"dhcp6 pd_length 60\" }\n",
	    "a prefix length alone still asks for delegation");
	if (document) {
		interface = interface_named(document, "wan0");
		check(interface && interface->addressing[0].dhcp6.prefix_delegation &&
		    interface->addressing[0].dhcp6.prefix_delegation->length.value == 60,
		    "  and carries the length");
		ncfg_document_free(document);
	}
	refuses("interface wan0 { config = \"dhcp6 pd_length 200\" }\n", "between 0 and 128",
	    "a prefix length that is not one is refused");

	/* The prefix is a reference because no config file could contain a block
	 * an ISP has not handed out yet. */
	document = compiles("interface lan0 { config = \"@pd:wan0/2\" }\n",
	    "a delegated prefix is a reference");
	if (document) {
		interface = interface_named(document, "lan0");
		check(interface && interface->addressing[0].kind == NCFG_ADDRESS_SOURCE_DELEGATED &&
		    strcmp(interface->addressing[0].delegated.prefix.source, "wan0") == 0 &&
		    interface->addressing[0].delegated.prefix.subnet == 2,
		    "  naming the interface and the sub-prefix");
		ncfg_document_free(document);
	}
}

/* ------------------------------------------------------------------------ *
 * Routes
 * ------------------------------------------------------------------------ */

static void route_cases(void)
{
	ncfg_document_t        *document;
	const ncfg_interface_t *interface;

	/*
	 * **A route destination is `default` or a network, and a typo is neither.**
	 * The check let any word through on the grounds that `default` is not a
	 * prefix, so a misspelling compiled, planned, and failed at `route.add` --
	 * after three other actions had been carried out, leaving a machine half
	 * configured over a spelling.
	 */
	refuses("interface eth0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\troutes = [\"not-a-prefix via 10.0.0.254\"]\n}\n",
	    "is not a route destination", "a destination that is neither is refused");
	refuses("interface eth0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\troutes = [\"not-a-prefix via 10.0.0.254\"]\n}\n",
	    "not-a-prefix", "  and the message names it");

	document = compiles("interface eth0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\troutes = [\"default via 10.0.0.254\", \"10.50.0.0/16 via 10.0.0.254\"]\n}\n",
	    "default and a network are both route destinations");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->route_count == 2u, "  both survive");
		ncfg_document_free(document);
	}

	/*
	 * `ip route add 10.1.2.3/8` is refused outright with `EINVAL`, and
	 * `2001:db8:1::5/64` is stored masked -- so the desired text never matches
	 * what comes back and the second apply fails `EEXIST`. Refused rather than
	 * masked, because masking would change what the operator wrote into
	 * something else and say nothing.
	 */
	refuses("interface eth0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\troutes = [\"10.1.2.3/8 via 10.0.0.254\"]\n}\n",
	    "has host bits set", "a destination with host bits set is refused");
	refuses("interface eth0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\troutes = [\"10.1.2.3/8 via 10.0.0.254\"]\n}\n",
	    "10.0.0.0/8", "  and the message shows the network it names");

	refuses("interface eth0 { config = \"dhcp\"; routes = \"default via wombat\" }\n",
	    "needs an IP address", "`via` without an address is refused");
	refuses("interface eth0 { config = \"dhcp\"; routes = \"default via 10.0.0.1 wombat\" }\n",
	    "unknown route keyword", "an unknown route keyword is refused");

	document = compiles("interface eth0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\troutes = \"10.9.0.0/24 via 10.0.0.2 metric 50 table 100 onlink\"\n}\n",
	    "a route carries metric, table and onlink");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->routes[0].metric.value == 50 &&
		    interface->routes[0].table.value == 100 && interface->routes[0].onlink,
		    "  all three reach the model");
		ncfg_document_free(document);
	}
}

/* ------------------------------------------------------------------------ *
 * Precedence
 * ------------------------------------------------------------------------ */

static void precedence_cases(void)
{
	ncfg_document_t *document;
	fixture_t        files[3];

	files[0].name = "netcfgd.conf";
	files[0].text = "hostname = \"first\"\n";
	files[1].name = "conf.d/10-later.conf";
	files[1].text = "hostname = \"second\"\n";
	document = build(files, 2u, NULL);
	if (!document) {
		check(0, "a later drop-in wins for a scalar");
		printf("    said:\n%s", said);
	} else {
		check(document->globals.hostname_policy.kind == NCFG_HOSTNAME_POLICY_STATIC &&
		    strcmp(document->globals.hostname_policy.name, "second") == 0,
		    "a later drop-in wins for a scalar");
		ncfg_document_free(document);
	}

	/*
	 * Naming the file, not just the line. The two definitions are usually in
	 * different files -- that is what drop-ins are for -- and "line 1" on its
	 * own sends the reader to the wrong file.
	 */
	files[0].text = "interface eth0 { config = \"dhcp\" }\n";
	files[1].text = "interface eth0 { config = \"192.0.2.1/24\" }\n";
	document = build(files, 2u, NULL);
	check(document == NULL, "redefining a block without override is an error");
	check(strstr(said, "is already defined") != NULL, "  it says so");
	check(strstr(said, "netcfgd.conf:1") != NULL, "  and names the first definition's file");
	check(strstr(said, "conf.d/10-later.conf:1:") != NULL, "  and the second's");
	check(strstr(said, "write `override interface eth0`") != NULL, "  and what to write");
	ncfg_document_free(document);

	/* `override` replaces wholesale rather than merging keys. Merging would
	 * make the result depend on which keys the earlier block happened to set,
	 * which is exactly the unpredictability the keyword exists to remove. */
	files[0].text = "interface eth0 {\n\tconfig = \"192.0.2.1/24\"\n\tpreference = 50\n}\n";
	files[1].text = "override interface eth0 {\n\tconfig = \"dhcp\"\n}\n";
	document = build(files, 2u, NULL);
	if (!document) {
		check(0, "override replaces a block entirely");
		printf("    said:\n%s", said);
	} else {
		const ncfg_interface_t *interface = interface_named(document, "eth0");

		check(interface && interface->addressing_count == 1u &&
		    interface->addressing[0].kind == NCFG_ADDRESS_SOURCE_DHCP4,
		    "override replaces a block entirely");
		check(interface && !interface->preference.has,
		    "  the key the replaced block carried is gone");
		ncfg_document_free(document);
	}

	files[0].text = "interface eth0 { config = \"dhcp\" }\n";
	files[1].text = "override interface eth1 { config = \"dhcp\" }\n";
	document = build(files, 2u, NULL);
	check(document == NULL && strstr(said, "has nothing to override") != NULL,
	    "override with nothing to override is an error");
	ncfg_document_free(document);

	/*
	 * **`global` is a singleton several independent things contribute to**,
	 * and a drop-in model has no other way to say so: `ncfg control set` writes
	 * one sub-block and the gui writes another.
	 */
	files[0].text = "global {\n\tdns { mode = \"resolved\" }\n}\n";
	files[1].text = "global {\n\tcontrol { observe = \"group:netdev\" }\n}\n";
	document = build(files, 2u, NULL);
	if (!document) {
		check(0, "two files may each contribute to global");
		printf("    said:\n%s", said);
	} else {
		check(document->globals.dns.mode.mode == NCFG_DNS_MODE_RESOLVED &&
		    document->globals.control.view.kind == NCFG_PRINCIPAL_GROUP &&
		    strcmp(document->globals.control.view.name, "netdev") == 0,
		    "two files may each contribute to global");
		ncfg_document_free(document);
	}

	/* A sub-block both files set is a real disagreement and gets the same
	 * error any other duplicate would. */
	files[0].text = "global {\n\tdns { mode = \"resolved\" }\n}\n";
	files[1].text = "global {\n\tdns { mode = \"dnsmasq\" }\n}\n";
	document = build(files, 2u, NULL);
	check(document == NULL && strstr(said, "is already set in `global`") != NULL,
	    "two files setting the same thing in global is still an error");
	ncfg_document_free(document);

	/* A scalar directly in `global` is a key, and later wins for a key. */
	files[0].text = "global {\n\tconfirm = 30\n}\n";
	files[1].text = "global {\n\tconfirm = 120\n}\n";
	document = build(files, 2u, NULL);
	if (!document) {
		check(0, "a scalar in global is a key, so later wins");
		printf("    said:\n%s", said);
	} else {
		check(document->globals.confirm_default.value == 120,
		    "a scalar in global is a key, so later wins");
		ncfg_document_free(document);
	}

	files[0].text = "post_up {\necho hi\n}\n";
	document = build(files, 1u, NULL);
	check(document == NULL && strstr(said, "must be inside an interface block") != NULL,
	    "a hook at the top level is refused");
	ncfg_document_free(document);

	files[0].text = "include \"/etc/netcfgd/site.conf\"\n";
	document = build(files, 1u, NULL);
	check(document == NULL && strstr(said, "include was not resolved") != NULL,
	    "an unresolved include is an error");
	ncfg_document_free(document);
}

/* ------------------------------------------------------------------------ *
 * global
 * ------------------------------------------------------------------------ */

static void global_cases(void)
{
	ncfg_document_t *document;

	document = compiles("global { hostname = \"dhcp\" }\n", "`hostname = dhcp` is a policy");
	if (document) {
		check(document->globals.hostname_policy.kind == NCFG_HOSTNAME_POLICY_FROM_DHCP,
		    "  and not a name");
		ncfg_document_free(document);
	}
	document = compiles("global { hostname = \"kitchen-pi\" }\n", "a hostname is pinned");
	if (document) {
		check(document->globals.hostname_policy.kind == NCFG_HOSTNAME_POLICY_STATIC,
		    "  as a static policy");
		ncfg_document_free(document);
	}
	/* Checked here because the kernel's refusal arrives at apply time as
	 * `EINVAL` on a file write, which names neither the key nor the line. */
	refuses("global { hostname = \"-nope\" }\n", "is not a hostname",
	    "a leading hyphen is not a hostname");
	/* UPnP (0310): an uplink that translates, LANs it has, and never itself. */
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "interface wan0 { config = \"81.0.0.1/24\" }\n"
	    "global { upnp { lan = [\"lan0\"]; uplink = \"wan0\" } }\n", "does not translate",
	    "UPnP on an uplink without NAT is refused, naming the key to add");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "interface wan0 {\n\tconfig = \"81.0.0.1/24\"\n\tnat = true\n}\n"
	    "global { upnp { lan = [\"lan0\", \"wan0\"]; uplink = \"wan0\" } }\n",
	    "anybody on the internet", "  and listening on the uplink itself is refused");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "interface wan0 {\n\tconfig = \"81.0.0.1/24\"\n\tnat = true\n}\n"
	    "global { upnp { lan = [\"lan9\"]; uplink = \"wan0\" } }\n",
	    "has no `interface` block", "  and so is a LAN interface the document does not have");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "interface wan0 {\n\tconfig = \"81.0.0.1/24\"\n\tnat = true\n}\n"
	    "global { upnp { uplink = \"wan0\" } }\n", "needs `lan",
	    "  and a block with no LAN interfaces");
	/* A provider's television (10.1178): both ends, each ours, each once. */
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { iptv { lan = \"lan0\" } }\n", "`iptv` needs `lan", "television from nowhere is refused");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { iptv { lan = \"lan0\"; uplink = \"tv0\" } }\n", "has no `interface` block",
	    "  and from what the document does not have");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { iptv { lan = \"lan0\"; uplink = \"lan0\" } }\n", "to itself", "  and to itself");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\ninterface tv0 { config = \"dhcp\" }\n"
	    "global { iptv { lan = [\"lan0\", \"lan0\"]; uplink = \"tv0\" } }\n", "twice", "  and to one twice");
	refuses("global { iptv { lan = \"lan0\"; uplink = \"tv0\"; group = \"x\" } }\n", "not an iptv key",
	    "  and a key it does not have");
	/* The uplink's /64 shared (10.1179), by the same rules in its own name. */
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { ipv6_relay { uplink = \"lan0\" } }\n", "`ipv6_relay` needs `lan", "a /64 shared with nobody is refused");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { ipv6_relay { lan = \"lan0\"; uplink = \"wan0\" } }\n", "the uplink of `ipv6_relay`, `wan0`",
	    "  and one of a link the document does not have");
	/* mDNS between networks (10.1176): two or more, each once, each ours, none out. */
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { mdns_between = [\"lan0\"] }\n", "two interfaces or more",
	    "mDNS carried between one network is refused");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { mdns_between = [\"lan0\", \"lan0\"] }\n", "twice", "  and between it and itself");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "global { mdns_between = [\"lan0\", \"iot0\"] }\n", "has no `interface` block",
	    "  and with one the document does not have");
	refuses("interface lan0 { config = \"192.168.7.1/24\" }\n"
	    "interface wan0 {\n\tconfig = \"81.0.0.1/24\"\n\tnat = true\n}\n"
	    "global { mdns_between = [\"lan0\", \"wan0\"] }\n", "leads out",
	    "  and with the one that leads to the internet");
	refuses("interface eth0 { config = \"dhcp\"; away_from = [\"Home\"] }\n", "only a WireGuard, OpenVPN or openconnect tunnel",
	    "a cable taken down at home is refused (10.1186)");
	refuses("interface wan0 { config = \"dhcp\"; data_limit = \"50\" }\n", "not an amount of data",
	    "an amount of data without its unit is refused (10.1190)");
	refuses("interface wan0 { config = \"dhcp\"; data_limit = \"-5GB\" }\n", "not an amount of data",
	    "  and one below nothing");
	refuses("interface wan0 { config = \"dhcp\"; data_limit = \"99999999999TB\" }\n", "not an amount of data",
	    "  and one no counter reaches");
	refuses("interface wan0 { config = \"dhcp\"; data_limit = \"5GB\"; data_limit_day = 32 }\n", "1 to 31",
	    "  and a day no month has");
	refuses("interface wan0 { config = \"dhcp\"; data_limit_day = 15 }\n", "nothing is counted without `data_limit`",
	    "  and a day with no amount, which counted nothing and said so nowhere");
	document = compiles("interface wan0 { data_limit_day = 15; config = \"dhcp\"; data_limit = \"5GB\" }\n",
	    "  and the day may be written before the amount");
	ncfg_document_free(document);
	refuses("global { hostname = \"a..b\" }\n", "is not a hostname",
	    "an empty label is not a hostname");
	/* What counts as using a link (10.1042): each a choice, an unwritten one
	 * none, and an unknown key refused naming the three. */
	document = compiles("global { in_use { ssh = false } }\n", "in_use compiles");
	if (document) {
		check(document->globals.in_use && document->globals.in_use->ssh.has &&
		        !document->globals.in_use->ssh.value && !document->globals.in_use->nfs.has &&
		        !ncfg_in_use_counts(document, "ssh") && ncfg_in_use_counts(document, "nfs") &&
		        ncfg_in_use_counts(document, "estate"),
		    "  ssh off is a choice, the others follow the default");
		ncfg_document_free(document);
	}
	document = compiles("global { hostname = \"a\" }\n", "a document without in_use");
	if (document) {
		check(!document->globals.in_use && ncfg_in_use_counts(document, "nfs") &&
		        ncfg_in_use_counts(document, "ssh") && ncfg_in_use_counts(document, "estate") &&
		        !ncfg_in_use_counts(document, "smb"),
		    "  counts every kind it knows, and none it does not");
		ncfg_document_free(document);
	}
	document = compiles("global { in_use { } }\n", "an empty in_use compiles");
	if (document) {
		check(!document->globals.in_use, "  and is no block at all, having no choice in it");
		ncfg_document_free(document);
	}
	refuses("global { in_use { smb = false } }\n", "is not an in_use key",
	    "an in_use key it does not know is refused");
	/* The machine's idle time is fuzznet's, in its start.conf (10.1101). */
	refuses("global { node { idle_off = 3600 } }\n", "fuzznet's `idle-off SECONDS`",
	    "a `node` block is refused, saying the idle time is fuzznet's");

	/* **The document default is `reconcile`, which is not C's zero value.**
	 * Every symptom of the milestone was a configuration written, a correct
	 * plan, and nothing that ran it. */
	document = compiles("interface eth0 { config = \"dhcp\" }\n",
	    "the drift default is reconcile without being written");
	if (document) {
		check(ncfg_on_drift_default(&document->globals) == NCFG_DRIFT_POLICY_RECONCILE &&
		    !document->globals.on_drift_default.has,
		    "  which is followed rather than recorded");
		ncfg_document_free(document);
	}
	document = compiles("global { on_drift = \"report\" }\n", "on_drift is sayable");
	if (document) {
		check(ncfg_on_drift_default(&document->globals) == NCFG_DRIFT_POLICY_REPORT,
		    "  as report");
		ncfg_document_free(document);
	}
	document = compiles("global { on_drift = \"reconcile\" }\n",
	    "on_drift written at the default");
	if (document) {
		check(document->globals.on_drift_default.has &&
		    document->globals.on_drift_default.value == NCFG_DRIFT_POLICY_RECONCILE,
		    "  is recorded as chosen");
		ncfg_document_free(document);
	}
	refuses("global { on_drift = \"maybe\" }\n", "unknown drift policy",
	    "an unknown drift policy is refused");

	/*
	 * A host-wide "no networking" is applied at compile time rather than by
	 * the planner, so that `ncfg show` and `ncfg plan` say what netcfgd
	 * actually wants.
	 */
	document = compiles("global { networking = \"off\" }\n"
	    "interface eth0 { config = \"dhcp\" }\n"
	    "interface eth1 { config = \"dhcp\" }\n", "networking off disables every interface");
	if (document) {
		check(document->interface_count == 2u && !document->interfaces[0].enabled &&
		    !document->interfaces[1].enabled, "  both of them");
		ncfg_document_free(document);
	}
	document = compiles("interface eth0 { config = \"dhcp\" }\n",
	    "networking on is the default");
	if (document) {
		check(document->globals.networking == NCFG_NETWORKING_ON &&
		    document->interfaces[0].enabled, "  and the interface stays enabled");
		ncfg_document_free(document);
	}
	refuses("global { networking = \"maybe\" }\n", "is not a networking setting",
	    "an unknown networking setting is refused");

	refuses("global { profile = \"../escape\" }\n", "cannot be a profile name",
	    "a profile name carrying a separator is refused");

	document = compiles("global {\n\tcontrol {\n\t\tview = \"group:netcfgd\"\n"
	    "\t\tlaptop = \"any\"\n\t\troot = \"user:alice\"\n\t}\n}\n",
	    "the control tiers compile");
	if (document) {
		check(document->globals.control.view.kind == NCFG_PRINCIPAL_GROUP &&
		    document->globals.control.laptop.kind == NCFG_PRINCIPAL_ANY &&
		    document->globals.control.root.kind == NCFG_PRINCIPAL_USER,
		    "  each as its own principal");
		ncfg_document_free(document);
	}
	/* The words 0327 replaced name the same tiers: a policy somebody wrote
	 * before the rename keeps meaning what they chose. */
	document = compiles("global {\n\tcontrol {\n\t\tobserve = \"group:netcfgd\"\n"
	    "\t\twifi = \"any\"\n\t\tadmin = \"user:alice\"\n\t}\n}\n",
	    "the old words for the control tiers still compile");
	if (document) {
		check(document->globals.control.view.kind == NCFG_PRINCIPAL_GROUP &&
		    document->globals.control.laptop.kind == NCFG_PRINCIPAL_ANY &&
		    document->globals.control.root.kind == NCFG_PRINCIPAL_USER,
		    "  observe as view, wifi as laptop, admin as root");
		ncfg_document_free(document);
	}
	refuses("global { control { observe = \"wombat\" } }\n", "user:NAME or group:NAME",
	    "a principal that is not one is refused");
	refuses("global { control { wombat = \"root\" } }\n", "unknown control key",
	    "an unknown control key is refused");

	/*
	 * Booleans, where `control` takes principals, and the asymmetry is 0128's
	 * point: a remote caller arrives as the agent, so `user:alice` here would
	 * be a sentence the daemon cannot evaluate.
	 */
	document = compiles("global {\n\tremote {\n\t\tview = true\n\t\troot = false\n"
	    "\t\tagent = \"user:alice\"\n\t}\n}\n", "the remote tiers are booleans");
	if (document) {
		check(document->globals.remote.view && !document->globals.remote.root &&
		    document->globals.remote.agent.kind == NCFG_PRINCIPAL_USER,
		    "  and `agent` is a principal");
		ncfg_document_free(document);
	}
	/* 10.1047: how far a visitor goes, a tier word, none where unwritten. */
	document = compiles("global { remote { root = true\n visitors = \"laptop\" } }\n",
	    "`visitors` takes a tier word");
	if (document) {
		check(document->globals.remote.visitors.has &&
		    document->globals.remote.visitors.value == NCFG_VISITORS_LAPTOP,
		    "  and holds it");
		ncfg_document_free(document);
	}
	document = compiles("global { remote { root = true } }\n",
	    "a remote block without `visitors`");
	if (document) {
		check(!document->globals.remote.visitors.has, "  takes no visitor");
		ncfg_document_free(document);
	}
	refuses("global { remote { visitors = \"everyone\" } }\n", "none, view, laptop or admin",
	    "a word that is no tier is refused, naming the four");
	refuses("global { remote { observe = \"user:alice\" } }\n",
	    "no principal to check", "a principal on a remote tier is refused with the reason");
	document = compiles("global {\n\tremote {\n\t\twifi = true\n\t}\n}\n",
	    "an old word in `remote` still compiles");
	if (document) {
		check(document->globals.remote.laptop && !document->globals.remote.view,
		    "  as the tier it names, and only that one: nesting is the gate's, not the file's");
		ncfg_document_free(document);
	}

	/* **Writing `ignore` replaces the default list rather than adding to
	 * it.** `docker0` is why `ignore` exists at all. */
	document = compiles("interface eth0 { config = \"dhcp\" }\n",
	    "the connectivity ignore list has defaults");
	if (document) {
		check(document->globals.connectivity.ignore_count ==
		    ncfg_connectivity_default_ignore_count, "  the shipped families");
		ncfg_document_free(document);
	}
	document = compiles("global { connectivity { ignore = [\"wg*\"] } }\n",
	    "writing ignore replaces the default list");
	if (document) {
		check(document->globals.connectivity.ignore_count == 1u &&
		    strcmp(document->globals.connectivity.ignore[0], "wg*") == 0,
		    "  rather than adding to it");
		ncfg_document_free(document);
	}
	document = compiles("global { connectivity { requires = \"probe\" } }\n",
	    "connectivity can require a probe");
	if (document) {
		check(document->globals.connectivity.requires_ == NCFG_REQUIRES_PROBE,
		    "  for a machine behind a captive portal");
		ncfg_document_free(document);
	}
	refuses("global { connectivity { requires = \"vibes\" } }\n",
	    "is not something to require", "an unknown connectivity requirement is refused");

	refuses("global { wombat = true }\n", "unknown top-level key",
	    "an unknown key in global is refused");
	refuses("global { wombat { } }\n", "is not valid inside `global`",
	    "an unknown block in global is refused");
	refuses("wombat eth0 { }\n", "unknown top-level block `wombat`",
	    "an unknown top-level block is an error rather than ignored");
}

/* ------------------------------------------------------------------------ *
 * DNS
 * ------------------------------------------------------------------------ */

static void dns_cases(void)
{
	ncfg_document_t *document;

	document = compiles("global {\n\tdns {\n\t\tmode = \"write_resolv_conf\"\n"
	    "\t\tservers = [\"192.0.2.53\", \"2001:db8::53\"]\n\t\tsearch = [\"example.com\"]\n"
	    "\t}\n}\n", "a global dns scope compiles");
	if (document) {
		check(document->globals.dns.mode.mode == NCFG_DNS_MODE_WRITE_RESOLV_CONF &&
		    document->globals.dns.server_count == 2u &&
		    document->globals.dns.search_count == 1u, "  mode, servers and search");
		ncfg_document_free(document);
	}

	/* `lower.rs` accepts the file's own name for `write_resolv_conf`, which is
	 * what an operator reaches for, and the document renders the underscored
	 * spelling back. */
	document = compiles("global { dns { mode = \"resolv.conf\" } }\n",
	    "the file's own name is a spelling of write_resolv_conf");
	if (document) {
		check(document->globals.dns.mode.mode == NCFG_DNS_MODE_WRITE_RESOLV_CONF,
		    "  and means the same mode");
		ncfg_document_free(document);
	}
	/* `exec` left the model with 0339, so it is a word like any other. */
	refuses("global { dns { mode = \"exec\" } }\n", "unknown dns mode",
	    "`exec` is not a dns mode");

	/*
	 * A server's port and TLS name, resolved's spelling, and the scope's
	 * transport, dnssec and options (0339).
	 */
	document = compiles("global { dns {\n\t\tmode = \"resolved\"\n"
	    "\t\tservers = [\"192.0.2.53:853#dns.example\", \"[2001:db8::53]:853#dns.example\","
	    " \"198.51.100.1\", \"2001:db8::1#v6.example\"]\n"
	    "\t\ttransport = \"tls\"\n\t\tdnssec = \"allow\"\n\t} }\n",
	    "a TLS upstream with ports and names compiles");
	if (document) {
		const ncfg_dns_policy_t *dns = &document->globals.dns;
		int                      ported = 0;
		int                      named = 0;
		size_t                   at;

		for (at = 0u; at < dns->server_count; at++) {
			ported += dns->servers[at].port.has && dns->servers[at].port.value == 853;
			named += dns->servers[at].sni != NULL;
		}
		check(dns->server_count == 4u && ported == 2 && named == 3,
		    "  with each server's port and name where it gave one");
		check(dns->transport.has && dns->transport.value == NCFG_DNS_TRANSPORT_TLS &&
		    dns->dnssec.has && dns->dnssec.value == NCFG_DNSSEC_ALLOW,
		    "  and the transport and dnssec");
		ncfg_document_free(document);
	}
	document = compiles("dns_mode = \"write_resolv_conf\"\ndns_options = [\"edns0\", \"ndots:2\"]\n",
	    "resolv.conf options compile at the top level");
	if (document) {
		check(document->globals.dns.option_count == 2u &&
		    strcmp(document->globals.dns.options[1], "ndots:2") == 0,
		    "  in the order written");
		ncfg_document_free(document);
	}
	refuses("global { dns { mode = \"resolved\"; options = [\"edns0\"] } }\n",
	    "resolv.conf's", "options under a mode that writes no resolv.conf are refused");
	refuses("global { dns { mode = \"dnsmasq\"; transport = \"tls\" } }\n",
	    "cannot carry", "DNS over TLS under a mode that cannot carry it is refused");
	refuses("global { dns { mode = \"unbound\"; transport = \"https\" } }\n",
	    "not a dns transport", "DNS over HTTPS is refused, no backend speaking it");
	refuses("global { dns { mode = \"unbound\"; dnssec = \"yes\" } }\n",
	    "cannot set per scope", "dnssec is refused outside resolved");
	refuses("global { dns { mode = \"write_resolv_conf\"; servers = [\"192.0.2.1:5353\"] } }\n",
	    "cannot spell", "a port resolv.conf cannot spell is refused, not dropped to 53");
	refuses("global { dns { mode = \"unbound\"; servers = [\"192.0.2.1#dns.example\"] } }\n",
	    "transport is not tls", "a TLS name with no TLS is refused");
	refuses("global { dns { servers = [\"192.0.2.1:70000\"] } }\n",
	    "not 1 to 65535", "a port out of range is refused");
	refuses("global { dns { servers = [\"[2001:db8::1]x\"] } }\n",
	    "bracketed", "a bracketed address with something after it is refused");
	document = compiles("global { dns { mode = \"dnsmasq\"; servers = [\"2001:db8::1:5353\"] } }\n",
	    "an unbracketed IPv6 address is an address, its colons its own");
	if (document) {
		check(document->globals.dns.server_count == 1u &&
		    !document->globals.dns.servers[0].port.has,
		    "  with no port read out of it");
		ncfg_document_free(document);
	}
	refuses("global { dns { mode = \"wombat\" } }\n", "unknown dns mode",
	    "an unknown dns mode is refused");
	refuses("global { dns { servers = [\"not-an-address\"] } }\n", "is not an IP address",
	    "a nameserver that is not an address is refused");
	refuses("global { dns { wombat = true } }\n", "unknown dns key",
	    "an unknown dns key is refused");

	/*
	 * A config that asks a flat mode for routing domains is an error rather
	 * than something to flatten, because flattening sends internal queries to
	 * a public resolver. The refusal is the document's, which is why there is
	 * no second validator here.
	 */
	refuses("interface eth0 {\n\tconfig = \"dhcp\"\n\tdns { domains = [\"corp.example\"] }\n}\n",
	    "cannot express", "routing domains under a flat mode are refused");

	document = compiles("global { dns { mode = \"openresolv\" } }\n"
	    "interface eth0 {\n\tconfig = \"dhcp\"\n"
	    "\tdns { servers = [\"192.0.2.53\"]; domains = [\"corp.example\", \"~vpn.example\"] }\n"
	    "}\n", "routing domains under a mode that can route compile");
	if (document) {
		const ncfg_interface_t *interface = interface_named(document, "eth0");

		/* A leading `~` is resolved's spelling for a routing-only domain:
		 * accepted, with the flag stored rather than the sigil. */
		check(interface && interface->dns && interface->dns->domain_count == 2u &&
		    !interface->dns->domains[0].exclusive,
		    "  and the tilde becomes a flag rather than a character");
		ncfg_document_free(document);
	}
}

/* ------------------------------------------------------------------------ *
 * Wireless
 * ------------------------------------------------------------------------ */

static void network_cases(void)
{
	ncfg_document_t *document;

	document = compiles("network \"Cafe Wifi\" {\n\twifi { psk = \"@secret:cafe\" }\n}\n",
	    "a psk network compiles");
	if (document) {
		check(document->network_count == 1u &&
		    document->networks[0].security.kind == NCFG_SECURITY_PSK &&
		    strcmp(document->networks[0].security.psk.passphrase.name, "cafe") == 0,
		    "  and the passphrase is a reference");
		/* The default is transition mode: offer both and let the access point
		 * choose, which is what joins a network in transition without being
		 * told about it. */
		check(document->networks[0].security.psk.proto == NCFG_PSK_PROTO_WPA2_WPA3,
		    "  the WPA generation defaults to transitional");
		ncfg_document_free(document);
	}

	/*
	 * The whole point of the indirection is that a config file stays safe to
	 * commit. Accepting a bare string would make that a convention rather than
	 * a property.
	 */
	refuses("network \"Cafe\" { wifi { psk = \"hunter2\" } }\n",
	    "must be a secret reference", "an inline passphrase is refused");
	refuses("network \"Cafe\" { wifi { psk = \"@secret:wombat:name\" } }\n",
	    "is not a secret provider", "an unknown secret provider is refused");
	/* fuzznet's own key grammar, said at the line rather than at an apply. */
	refuses("network \"Cafe\" { wifi { psk = \"@secret:estate:Zone One\" } }\n",
	    "is not a fuzznet setting key", "an estate key fuzznet would refuse is refused here");
	refuses("network \"Cafe\" { wifi { psk = \"@secret:estate:"
	    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" } }\n",
	    "is not a fuzznet setting key", "and so is one past its 64 bytes");

	refuses("network \"Cafe\" { wifi { psk = \"@secret:c\"; open = true } }\n",
	    "one kind of security", "a network has one kind of security");

	/*
	 * **Exactly one means at least one.** Three spellings walked past both
	 * guards and compiled to `security: open`; the middle one is why this is a
	 * refusal rather than a warning -- an operator who writes the word `false`
	 * against `open` has said the opposite of what they got.
	 */
	refuses("network \"Cafe\" { wifi { } }\n", "names no security",
	    "an empty wifi block names no security");
	refuses("network \"Cafe\" { wifi { open = false } }\n", "not which it is",
	    "`open = false` says which kind it is not");
	refuses("network \"Cafe\" { wifi { owe = false } }\n", "names no security",
	    "and so does `owe = false`");
	refuses("network \"Cafe\" { metric = 100 }\n", "so it is an open network",
	    "a network with no wifi block must say so");

	document = compiles("network \"guest\" { wifi { owe = true } }\n",
	    "owe is a third answer to \"is this network secured\"");
	if (document) {
		check(document->networks[0].security.kind == NCFG_SECURITY_OWE,
		    "  and not the same as open");
		ncfg_document_free(document);
	}

	/* **A network with no name is one nothing can join.** An SSID may be empty
	 * -- a hidden access point beacons a zero-length one -- but an operator
	 * cannot configure a network by that name. */
	refuses("network \"\" { wifi { open = true } }\n", "needs a name",
	    "a network block with no name is refused");

	document = compiles("network \"Home\" { ssid = \"66006f6f\"; wifi { open = true } }\n",
	    "a non-text ssid can be given as hex");
	if (document) {
		check(document->networks[0].ssid.has && document->networks[0].ssid.length == 4u &&
		    document->networks[0].ssid.bytes[1] == 0, "  including the NUL in the middle");
		ncfg_document_free(document);
	}
	/* Uppercase is refused, because two spellings of one SSID would break the
	 * byte-identical guarantee. */
	refuses("network \"Home\" { ssid = \"66006F6F\"; wifi { open = true } }\n",
	    "not a usable ssid", "an uppercase hex ssid is refused");

	/* **One entry pins; several choose.** A network pinned to one access point
	 * has nowhere to roam. */
	refuses("network \"Home\" {\n\tbssid = \"00:11:22:33:44:55\"\n"
	    "\twifi { psk = \"@secret:h\"; roam { } }\n}\n",
	    "pinned to one access point", "a pinned network cannot also roam");
	document = compiles("network \"Home\" {\n"
	    "\tbssid = [\"00:11:22:33:44:55\", \"00:11:22:33:44:66\"]\n"
	    "\twifi { psk = \"@secret:h\"; roam { } }\n}\n",
	    "several access points may be roamed between");
	if (document) {
		check(document->networks[0].roam &&
		    ncfg_roam_signal(document->networks[0].roam) == -70 &&
		    ncfg_roam_interval(document->networks[0].roam) == 30 &&
		    ncfg_roam_slow_interval(document->networks[0].roam) == 300 &&
		    !document->networks[0].roam->interval.has,
		    "  and a roam block has defaults worth having");
		ncfg_document_free(document);
	}
	/* Looking *less* often when the signal is bad than when it is good is the
	 * policy inverted, and it reads as a plausible pair of numbers. */
	refuses("network \"C\" { wifi { psk = \"@secret:c\"; roam { interval = 600 } } }\n",
	    "cannot be longer than `slow_interval`",
	    "a short interval longer than the long one is refused");
	refuses("network \"C\" { wifi { psk = \"@secret:c\"; roam { signal = 70 } } }\n",
	    "is not a signal strength", "a positive dBm is not a signal strength");

	/* A bare string is one address and is not split on whitespace, unlike
	 * every other list-shaped key: the count is what tells a pin from a
	 * choice. */
	document = compiles("network \"Home\" { bssid = \"00:11:22:33:44:55\"; "
	    "wifi { psk = \"@secret:h\" } }\n", "one bssid is a pin");
	if (document) {
		check(document->networks[0].bssid_count == 1u, "  and a string is one entry");
		ncfg_document_free(document);
	}

	/* A name read off a scan needs somewhere to read it from. */
	refuses("network \"Nowhere\" { ssid = \"@bssid\"; wifi { psk = \"@secret:n\" } }\n",
	    "lists none", "a discovered name with no access points is refused");
	document = compiles("network \"Site\" {\n\tssid = \"@bssid\"\n"
	    "\tbssid = \"00:11:22:33:44:55\"\n\twifi { psk = \"@secret:s\" }\n}\n",
	    "a network can be named by its access points");
	if (document) {
		check(!document->networks[0].ssid.has, "  and carries no ssid of its own");
		ncfg_document_free(document);
	}

	/*
	 * Retired by 0154, and named rather than left to "unknown wifi key". The
	 * replacement runs the OTHER WAY UP, so the one thing an operator must not
	 * do is copy the number across.
	 */
	refuses("network \"Home\" { wifi { psk = \"@secret:h\"; priority = 5 } }\n",
	    "ranks the other way up", "`priority` names its replacement and the inversion");

	/* No `ca_cert` check: netcfgd refusing a deployment other tools configure
	 * fine is how it gets replaced by one of them. It is a plan warning. */
	document = compiles("network \"eduroam\" {\n\twifi {\n\t\teap = \"peap\"\n"
	    "\t\tidentity = \"you@example.ac.uk\"\n\t\tpassword = \"@secret:eduroam\"\n"
	    "\t\tphase2 = \"auth=MSCHAPV2\"\n\t}\n}\n",
	    "eap without a ca certificate still compiles");
	if (document) {
		check(document->networks[0].security.kind == NCFG_SECURITY_EAP &&
		    document->networks[0].security.eap.method == NCFG_EAP_METHOD_PEAP &&
		    document->networks[0].security.eap.password != NULL,
		    "  method, identity and password");
		ncfg_document_free(document);
	}
	refuses("network \"e\" { wifi { eap = \"peap\"; password = \"@secret:e\" } }\n",
	    "needs an `identity`", "an EAP network needs an identity");
	refuses("network \"e\" { wifi { eap = \"wombat\"; identity = \"a\" } }\n",
	    "is not an EAP method", "an unknown EAP method is refused");

	/* A path is an instruction to open a file as root; a stored reference
	 * grants nothing the caller did not already give netcfgd. */
	document = compiles("network \"corp\" {\n\twifi {\n\t\teap = \"tls\"\n"
	    "\t\tidentity = \"you@corp.example\"\n\t\tca_cert = \"@secret:corp-ca\"\n"
	    "\t\tclient_cert = \"/etc/netcfgd/certs/you.pem\"\n"
	    "\t\tprivate_key = \"@secret:corp-key\"\n\t}\n}\n",
	    "a certificate is a path or stored content");
	if (document) {
		check(document->networks[0].security.eap.ca_cert.kind == NCFG_CERT_SOURCE_STORED &&
		    document->networks[0].security.eap.client_cert.kind == NCFG_CERT_SOURCE_PATH,
		    "  and the two are told apart by the sigil");
		ncfg_document_free(document);
	}

	refuses("network \"Home\" { wifi { psk = \"@secret:h\" }; wombat { } }\n",
	    "is not valid inside `network`", "an unknown block inside a network is refused");
	refuses("network \"Home\" { wifi { psk = \"@secret:h\"; wombat = 1 } }\n",
	    "unknown wifi key", "an unknown wifi key is refused");
}

/*
 * The compiler and the hostapd renderer agree about every band and channel.
 *
 * **This is the check the band rule's move to the model earned, and it is
 * deliberately not derived from that rule.** Until this wave the compiler
 * carried its own private `effective_band` and `channel_in_band`, written from
 * the same Rust as the backend's public pair a few waves apart. They agreed on
 * every input either could be given, so nothing was wrong -- and nothing would
 * have said so if a later edit to one of them had made it wrong. What that
 * costs is not a compile error: an access point whose document and whose
 * running configuration disagree about the band is restarted, on every
 * reconcile, for a document nobody has touched (0222).
 *
 * So the table below is written out by hand rather than computed from
 * `ncfg_access_point_effective_band`. A table produced by the function under
 * test is that function agreeing with itself, however many rows it has; this
 * one is a third witness, and the two layers are each checked against it and
 * against each other.
 *
 * Both verdicts, not just the accepting ones. "The compiler refuses exactly
 * where the renderer would" is the property, and a row where one takes a
 * configuration the other will not is the defect -- in whichever direction:
 * accepted-then-refused fails at `ncfg apply` with the interface already up,
 * and refused-then-would-have-worked is a configuration nobody can write.
 */
static void the_compiler_and_the_renderer_agree_about_bands(void)
{
	static const struct {
		const char *band;    /* NULL for a document that states none */
		int         channel; /* 0 for a document that states none */
		int         stands;  /* whether this pair is one both layers take */
		const char *hw_mode; /* what hostapd is told, where it stands */
	} table[] = {
		{ "2.4", 1, 1, "g" },
		{ "2.4", 14, 1, "g" },
		/* One past the top of 2.4 GHz, and a 5 GHz channel under a 2.4 GHz
		 * band -- the pair that used to compile and plan cleanly and fail at
		 * apply. */
		{ "2.4", 15, 0, NULL },
		{ "2.4", 36, 0, NULL },
		{ "5", 36, 1, "a" },
		{ "5", 177, 1, "a" },
		{ "5", 35, 0, NULL },
		{ "5", 6, 0, NULL },
		/* With no band stated the channel decides, and the split is at 14. */
		{ NULL, 6, 1, "g" },
		{ NULL, 14, 1, "g" },
		{ NULL, 36, 1, "a" },
		/* The gap between the bands belongs to neither, and inferring a band
		 * and then not checking it is how channel 20 became `hw_mode=a`. */
		{ NULL, 15, 0, NULL },
		{ NULL, 20, 0, NULL },
	};
	size_t at;

	for (at = 0; at < sizeof(table) / sizeof(table[0]); at++) {
		char                 text[512];
		char                 what[256];
		char                 message[NCFG_ERROR_MAX];
		ncfg_document_t     *document;
		ncfg_access_point_t  point;
		ncfg_hostapd_lines_t lines;
		int                  compiled;
		int                  rendered_ok;

		(void)snprintf(text, sizeof(text),
		    "access_point \"Home\" {\n\tdevice = \"wlan0\"\n%s%s%s\tchannel = %d\n"
		    "\twifi { psk = \"@secret:ap\" }\n}\n",
		    table[at].band ? "\tband = \"" : "", table[at].band ? table[at].band : "",
		    table[at].band ? "\"\n" : "", table[at].channel);
		document = build_one(text);
		compiled = document != NULL;
		if (document) {
			ncfg_document_free(document);
		}

		/*
		 * The same pair put to the renderer directly, because a pair the
		 * compiler refuses produces no document to render -- and "the two
		 * agree" is a claim about both answers, so the refused rows are
		 * exactly the ones that need asking twice.
		 */
		memset(&point, 0, sizeof(point));
		point.id = (char *)(void *)"home";
		point.ssid.has = 1;
		point.ssid.length = 4u;
		memcpy(point.ssid.bytes, "home", 4u);
		point.device = (char *)(void *)"wlan0";
		point.security.kind = NCFG_SECURITY_OPEN;
		point.band = (char *)(void *)table[at].band;
		point.channel.has = 1;
		point.channel.value = table[at].channel;
		message[0] = '\0';
		rendered_ok = ncfg_hostapd_config(&point, NULL, "/run/netcfgd/hostapd", NULL, NULL,
		    &lines, NULL, message, sizeof(message));

		(void)snprintf(what, sizeof(what), "  band %s channel %d %s",
		    table[at].band ? table[at].band : "(none)", table[at].channel,
		    table[at].stands ? "stands in both layers" : "is refused by both layers");
		check(compiled == table[at].stands && rendered_ok == table[at].stands, what);
		if (compiled != table[at].stands || rendered_ok != table[at].stands) {
			printf("    compiler %s, renderer %s, table says %s\n",
			    compiled ? "took it" : "refused", rendered_ok ? "took it" : "refused",
			    table[at].stands ? "it stands" : "it is refused");
		}
		if (rendered_ok) {
			if (table[at].hw_mode) {
				const char *mode = ncfg_hostapd_value_of(&lines, "hw_mode");

				(void)snprintf(what, sizeof(what),
				    "    and hostapd is told hw_mode=%s", table[at].hw_mode);
				check(mode && strcmp(mode, table[at].hw_mode) == 0, what);
			}
			ncfg_hostapd_lines_free(&lines);
		}
	}
}

/*
 * A `mesh`: one radio, a required channel, SAE or nothing (10.588). Each
 * refusal names what a mesh needs, and a radio given to one does nothing else,
 * whichever block is written first.
 */
static void mesh_cases(void)
{
	ncfg_document_t *document;

	document = compiles("mesh \"backhaul\" {\n\tdevice = \"wlan2\"\n\tchannel = 1\n"
	    "\twifi { psk = \"@secret:mesh\" }\n}\n", "a mesh compiles and names its radio");
	if (document) {
		check(document->mesh_count == 1u && strcmp(document->meshes[0].device, "wlan2") == 0 &&
		    document->meshes[0].channel.value == 1, "  bound to one radio, on one channel");
		check(document->meshes[0].security.psk.proto == NCFG_PSK_PROTO_WPA3,
		    "  and its passphrase recorded as a SAE password, which is all a mesh has");
		ncfg_document_free(document);
	}
	refuses("mesh \"m\" {\n\tchannel = 1\n\twifi { open = true }\n}\n",
	    "does not say which radio", "a mesh without a device is refused");
	refuses("mesh \"m\" {\n\tdevice = \"wlan2\"\n\twifi { open = true }\n}\n",
	    "has no `channel`", "a mesh without a channel is refused, saying why it needs one");
	refuses("mesh \"m\" {\n\tdevice = \"wlan2\"\n\tchannel = 1\n}\n",
	    "so it would be open", "and one with no `wifi` block");
	refuses("mesh \"m\" {\n\tdevice = \"wlan2\"\n\tchannel = 1\n"
	    "\twifi { psk = \"@secret:mesh\"\n\tproto = \"wpa2\" }\n}\n",
	    "SAE alone", "a WPA2 mesh is refused: peers authenticate with SAE");
	refuses("mesh \"m\" {\n\tdevice = \"wlan2\"\n\tchannel = 1\n\twifi { owe = true }\n}\n",
	    "security a mesh does not have", "and so is OWE");
	refuses("mesh \"m\" {\n\tdevice = \"wlan2\"\n\tband = \"2.4\"\n\tchannel = 36\n"
	    "\twifi { open = true }\n}\n", "not in the 2.4 GHz band",
	    "a channel outside its band is refused");
	refuses("mesh \"a\" {\n\tdevice = \"wlan2\"\n\tchannel = 1\n\twifi { open = true }\n}\n"
	    "mesh \"b\" {\n\tdevice = \"wlan2\"\n\tchannel = 6\n\twifi { open = true }\n}\n",
	    "given to mesh `a`", "two meshes on one radio are refused");
	refuses("mesh \"a\" {\n\tdevice = \"wlan2\"\n\tchannel = 1\n\twifi { open = true }\n}\n"
	    "access_point \"ap\" {\n\tdevice = \"wlan2\"\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "given to mesh `a`", "an access point on a mesh's radio is refused");
	refuses("access_point \"ap\" {\n\tdevice = \"wlan2\"\n\twifi { psk = \"@secret:ap\" }\n}\n"
	    "mesh \"a\" {\n\tdevice = \"wlan2\"\n\tchannel = 1\n\twifi { open = true }\n}\n",
	    "runs access point `ap`", "  whichever of the two is written first");

	/*
	 * **And on one radio after all, through a mesh point** (10.687): a
	 * `mesh_point` device is a second interface on the radio's phy, the mesh
	 * runs on it and the access point on the parent -- on one channel, the
	 * mesh's, because a radio is on one at a time.
	 */
	{
		static const char shared[] =
		    "device mesh0 {\n\tmesh_point { parent = \"wlan2\" }\n}\n"
		    "mesh \"a\" {\n\tdevice = \"mesh0\"\n\tchannel = 6\n\twifi { open = true }\n}\n"
		    "access_point \"ap\" {\n\tdevice = \"wlan2\"\n\tchannel = %d\n"
		    "\twifi { psk = \"@secret:ap\" }\n}\n";
		char                  text[sizeof(shared) + 8u];
		const ncfg_device_t  *point;

		(void)snprintf(text, sizeof(text), shared, 6);
		document = compiles(text,
		    "a mesh on a mesh point and an access point on its radio compile, on one channel");
		if (document) {
			point = ncfg_document_device(document, "mesh0");
			check(point && point->kind.kind == NCFG_KIND_MESH_POINT &&
			        strcmp(point->kind.mesh_point.parent, "wlan2") == 0,
			    "  the mesh point is a device of its own kind, on its radio");
			ncfg_document_free(document);
		}
		(void)snprintf(text, sizeof(text), shared, 11);
		refuses(text, "on one channel at a time",
		    "  and on two channels they are refused: one radio, one channel");
	}
	refuses("device mesh0 {\n\tmesh_point { parent = \"wlan2\" }\n}\n"
	    "mesh \"a\" {\n\tdevice = \"mesh0\"\n\tchannel = 6\n\twifi { open = true }\n}\n"
	    "access_point \"ap\" {\n\tdevice = \"wlan2\"\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "give the access point the mesh's, channel = 6",
	    "  as is an access point left to choose, which is told the mesh's channel");
	refuses("device mesh0 {\n\tmesh_point { }\n}\n", "needs a `parent`",
	    "a mesh point with no radio is refused");
	refuses("device mesh0 {\n\tmesh_point { parent = \"wlan2\"; mode = \"x\" }\n}\n",
	    "unknown mesh_point key `mode`", "  and one with a key it does not have");

	/* A radio with no interface, which is every radio on OpenWrt (10.748). */
	document = compiles("device wlan0 {\n\tradio { phy = \"phy0\" }\n"
	    "\twifi { backend = \"wpa_supplicant\" }\n}\n",
	    "a radio is made from its phy, and is a radio like any other");
	if (document) {
		const ncfg_device_t *radio = ncfg_document_device(document, "wlan0");

		check(radio && radio->kind.kind == NCFG_KIND_RADIO &&
		        strcmp(radio->kind.radio.phy, "phy0") == 0 && radio->wifi,
		    "  of its own kind, on its phy, with its wifi block beside it");
		ncfg_document_free(document);
	}
	refuses("device wlan0 {\n\tradio { }\n}\n", "needs a `phy`", "a radio with no phy is refused");
	refuses("device wlan0 {\n\tradio { phy = \"phy0\"; band = \"2g\" }\n}\n",
	    "unknown radio key `band`", "  and one with a key it does not have");
}

static void access_point_cases(void)
{
	ncfg_document_t *document;

	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tchannel = 36\n"
	    "\tband = \"5\"\n\tregdom = \"se\"\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "an access point compiles and names its radio");
	if (document) {
		check(document->access_point_count == 1u &&
		    strcmp(document->access_points[0].device, "wlan0") == 0, "  bound to one device");
		/* **Uppercased on the way in**, so the document holds one spelling of
		 * a code that is conventionally capitals. And `"se"` compiles: until
		 * 0221 the device's copy of this check demanded capitals and the
		 * access point's did not, so one file disagreed with itself. */
		check(strcmp(document->access_points[0].regdom, "SE") == 0,
		    "  and a lowercase regdom is accepted and uppercased");
		ncfg_document_free(document);
	}

	/* Fast roaming: FT-PSK where each access point derives the keys itself, so
	 * only where there is a passphrase to derive from, and on WPA3 alone only
	 * with a `roaming_key` to carry SAE's keys (10.587). */
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\tfast_roaming = true\n\tmobility_domain = \"4F2A\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n",
	    "an access point with fast roaming and a stated mobility domain compiles");
	if (document) {
		check(document->access_points[0].fast_roaming &&
		    strcmp(document->access_points[0].mobility_domain, "4F2A") == 0,
		    "  carrying both, the domain as written");
		ncfg_document_free(document);
	}
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\twifi { psk = \"@secret:ap\"\n\tproto = \"wpa3\" }\n}\n",
	    "Add `roaming_key = \"@secret:NAME\"`",
	    "fast roaming on WPA3 alone with no roaming key is refused, naming what it needs");
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\tfast_roaming = true\n\troaming_key = \"@secret:roam\"\n"
	    "\twifi { psk = \"@secret:ap\"\n\tproto = \"wpa3\" }\n}\n",
	    "and with one it compiles");
	if (document) {
		check(document->access_points[0].roaming_key &&
		    strcmp(document->access_points[0].roaming_key->name, "roam") == 0,
		    "  carrying the key as a reference, never a value");
		ncfg_document_free(document);
	}
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\troaming_key = \"@secret:roam\"\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "names a `roaming_key` it would not use",
	    "a roaming key without fast roaming is refused rather than ignored");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\troaming_key = \"@secret:roam\"\n"
	    "\twifi { psk = \"@secret:ap\"\n\tproto = \"wpa2\" }\n}\n",
	    "WPA2 clients roam fast without one",
	    "  and so is one on WPA2 alone, whose clients roam without it");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\troaming_key = \"plaintext\"\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "@secret:", "  and a roaming key written as a value is refused, as a psk is");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\twifi { open = true }\n}\n", "no passphrase",
	    "and on a network with no passphrase to derive keys from");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tmobility_domain = \"4f2a\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "without `fast_roaming = true`",
	    "a mobility domain alone is refused rather than ignored");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\tmobility_domain = \"4f2\"\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "four hex digits", "and a domain that is not four hex digits");

	/* A guest network (10.648): the stations kept from one another, and a
	 * block that does not say so leaves them free -- the control. */
	document = compiles("access_point \"Guest\" {\n\tdevice = \"wlan0\"\n"
	    "\tisolate_stations = true\n\twifi { open = true }\n}\n",
	    "an access point keeping its stations apart compiles");
	if (document) {
		check(document->access_points[0].isolate_stations,
		    "  carrying the isolation");
		ncfg_document_free(document);
	}
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "control: one that does not say so compiles");
	if (document) {
		check(!document->access_points[0].isolate_stations, "  and leaves its stations free");
		ncfg_document_free(document);
	}
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tjoin_button = true\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "an access point with a join button compiles");
	if (document) {
		check(document->access_points[0].join_button, "  carrying it");
		ncfg_document_free(document);
	}
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tjoin_button = true\n"
	    "\twifi { open = true }\n}\n", "hands over a WPA2 passphrase",
	    "a join button on an open network is refused");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tjoin_button = true\n"
	    "\twifi { psk = \"@secret:ap\"; proto = \"wpa3\" }\n}\n", "hands over a WPA2 passphrase",
	    "  and on one that is WPA3 alone");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tjoin_button = true\n"
	    "\thidden = true\n\twifi { psk = \"@secret:ap\" }\n}\n", "hides its name",
	    "  and on one that hides its name");
	refuses("access_point \"Guest\" {\n\tdevice = \"wlan0\"\n\tisolate_stations = 1\n"
	    "\twifi { open = true }\n}\n", "", "and isolation that is not true or false is refused");

	/* An access point asking a RADIUS server (10.947): the address kept in
	 * the kernel's spelling, the port absent unless stated, and every way
	 * of half-saying it refused by name. */
	document = compiles("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { radius { server = \"2001:DB8::0005\"\n secret = \"@secret:radius\" } }\n}\n",
	    "an access point asking a RADIUS server compiles");
	if (document) {
		const ncfg_security_t *security = &document->access_points[0].security;

		check(security->kind == NCFG_SECURITY_RADIUS, "  as WPA-Enterprise through RADIUS");
		check(security->radius.server && strcmp(security->radius.server, "2001:db8::5") == 0,
		    "  its server in the kernel's spelling, so a running one compares equal");
		check(!security->radius.port.has, "  its port left to the default");
		check(security->radius.secret.name &&
		        strcmp(security->radius.secret.name, "radius") == 0,
		    "  and its secret a reference to the store");
		ncfg_document_free(document);
	}
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { radius { server = \"radius.example\"\n secret = \"@secret:r\" } }\n}\n",
	    "by address alone", "a server named rather than addressed is refused");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { radius { server = \"192.0.2.0/24\"\n secret = \"@secret:r\" } }\n}\n",
	    "by address alone", "  and so is a prefix");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { radius { server = \"192.0.2.5\" } }\n}\n", "needs a secret",
	    "  and one with no secret");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { radius { server = \"192.0.2.5\"\n secret = \"hunter2\" } }\n}\n",
	    "@secret:", "  and a secret written as a value");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { radius { server = \"192.0.2.5\"\n secret = \"@secret:r\"\n port = 0 } }\n"
	    "}\n", "is not a port", "  and port 0");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi {\n psk = \"@secret:ap\"\n radius { server = \"192.0.2.5\"\n "
	    "secret = \"@secret:r\" } }\n}\n", "one kind of security",
	    "  and a passphrase beside it");
	refuses("network \"Office\" {\n\twifi { radius { server = \"192.0.2.5\"\n "
	    "secret = \"@secret:r\" } }\n}\n", "belongs to an `access_point`",
	    "  and on a network joined rather than offered");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\twifi { radius { server = \"192.0.2.5\"\n secret = \"@secret:r\" } }\n}\n",
	    "under a key they share", "  and fast roaming with no key to hand the logins' on under");
	document = compiles("access_point \"Office\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\troaming_key = \"@secret:roam\"\n"
	    "\twifi { radius { server = \"192.0.2.5\"\n secret = \"@secret:r\" } }\n}\n",
	    "  which with one it takes (10.1211)");
	if (document) {
		check(strcmp(ncfg_access_point_key_mgmt(&document->access_points[0]),
		    "WPA-EAP WPA-EAP-SHA256 FT-EAP") == 0, "    offering FT-EAP beside the rest");
		ncfg_document_free(document);
	}
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\troaming_key = \"@secret:roam\"\n"
	    "\twifi { radius { server = \"192.0.2.5\"\n secret = \"@secret:r\" } }\n}\n",
	    "it would not use", "  but not the key alone");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\troaming_key = \"@secret:roam\"\n"
	    "\twifi { login { certificate = \"@secret:office-cert\" } }\n}\n",
	    "it would not use", "  nor for logins checked on this machine");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n\tfast_roaming = true\n"
	    "\twifi { login { certificate = \"@secret:office-cert\" } }\n}\n",
	    "after it was taken away", "    which says why");

	/* 10.954: an access point whose logins FreeRADIUS on this host takes and
	 * fuzznet decides -- a certificate and VLANs, no server of its own. */
	document = compiles("device br-staff {\n\tbridge { }\n}\n"
	    "access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { login {\n certificate = \"@secret:office-cert\"\n"
	    " vlan \"10\" { bridge = \"br-staff\" }\n } }\n}\n",
	    "an access point taking logins on this host compiles");
	if (document) {
		const ncfg_security_t *security = &document->access_points[0].security;

		check(security->kind == NCFG_SECURITY_LOGIN, "  as a login access point");
		check(security->radius.certificate.name &&
		        strcmp(security->radius.certificate.name, "office-cert") == 0 &&
		        !security->radius.server && !security->radius.secret.name,
		    "  its certificate a reference to the store, and no server of its own");
		check(security->radius.vlan_count == 1u && security->radius.vlans[0].id == 10,
		    "  and its VLAN kept");
		check(ncfg_login_port("wlan0") == 18467u, "  on FreeRADIUS port 18467 for wlan0");
		ncfg_document_free(document);
	}
	document = compiles("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { login {\n certificate = \"@secret:office-cert\"\n"
	    " client_ca = \"@secret:office-ca\"\n } }\n}\n",
	    "one taking devices' certificates as well compiles");
	if (document) {
		const ncfg_radius_config_t *login = &document->access_points[0].security.radius;

		check(login->client_ca && login->client_ca->name &&
		        strcmp(login->client_ca->name, "office-ca") == 0,
		    "  who signs the devices' certificates a reference to the store (10.956)");
		ncfg_document_free(document);
	}
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n\twifi { login {\n "
	    "certificate = \"@secret:c\"\n client_ca = \"/etc/ca.pem\" } }\n}\n", "@secret:",
	    "  and a path to it is refused, which root would open");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n\twifi { login { } }\n}\n",
	    "needs `certificate", "a login with no certificate is refused");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { login { certificate = \"/etc/cert.pem\" } }\n}\n", "@secret:",
	    "  and a certificate written as a path, its key being in it");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { login {\n certificate = \"@secret:c\"\n server = \"192.0.2.5\" } }\n}\n",
	    "is a `radius` block", "  and one naming a server, which is radius's");
	refuses("access_point \"Office\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi {\n login { certificate = \"@secret:c\" }\n radius { server = \"192.0.2.5\"\n "
	    "secret = \"@secret:r\" } }\n}\n", "one kind of security",
	    "  and one beside a radius block");
	refuses("network \"Office\" {\n\twifi { login { certificate = \"@secret:c\" } }\n}\n",
	    "belongs to an `access_point`", "  and on a network joined rather than offered");
	refuses("device br-staff {\n\tbridge { }\n}\n"
	    "access_point \"Office\" {\n\tdevice = \"wlan0\"\n\twifi { login {\n "
	    "certificate = \"@secret:c\"\n vlan \"10\" { bridge = \"br-staf\" }\n } }\n}\n",
	    "does not declare as a bridge", "  and one sending a VLAN to an undeclared bridge");
	refuses("access_point \"A\" {\n\tdevice = \"wlan38\"\n"
	    "\twifi { login { certificate = \"@secret:c\" } }\n}\n"
	    "access_point \"B\" {\n\tdevice = \"wlan52\"\n"
	    "\twifi { login { certificate = \"@secret:c\" } }\n}\n", "the same port, 18858",
	    "  and two whose radios give FreeRADIUS one port");

	/* 10.950: the VLANs a RADIUS server may send, each to a bridge this
	 * document declares, sorted, and every way of half-saying one refused. */
#define VLAN_BRIDGE "device br-staff {\n\tbridge { }\n}\ndevice br-guest {\n\tbridge { }\n}\n"
#define VLAN_POINT(body) "access_point \"Office\" {\n\tdevice = \"wlan0\"\n\twifi { radius {\n" \
	" server = \"192.0.2.5\"\n secret = \"@secret:r\"\n" body " } }\n}\n"
	document = compiles(VLAN_BRIDGE VLAN_POINT(" vlan \"20\" { bridge = \"br-guest\" }\n"
	    " vlan \"10\" { bridge = \"br-staff\" }\n"),
	    "an access point mapping RADIUS VLANs to bridges compiles");
	if (document) {
		const ncfg_radius_config_t *radius = &document->access_points[0].security.radius;

		check(radius->vlan_count == 2u && radius->vlans[0].id == 10 &&
		        strcmp(radius->vlans[0].bridge, "br-staff") == 0 && radius->vlans[1].id == 20,
		    "  each VLAN to its bridge, in order");
		ncfg_document_free(document);
	}
	refuses(VLAN_BRIDGE VLAN_POINT(" vlan \"10\" { bridge = \"br-staf\" }\n"),
	    "does not declare as a bridge", "a VLAN going to a bridge nobody declared is refused");
	refuses("device br-staff {\n\tveth { peer = \"x\" }\n}\n"
	    VLAN_POINT(" vlan \"10\" { bridge = \"br-staff\" }\n"),
	    "does not declare as a bridge", "  and so is one going to a device that is no bridge");
	refuses(VLAN_BRIDGE VLAN_POINT(" vlan \"0\" { bridge = \"br-staff\" }\n"), "1 to 4094",
	    "  and VLAN 0");
	refuses(VLAN_BRIDGE VLAN_POINT(" vlan \"4095\" { bridge = \"br-staff\" }\n"), "1 to 4094",
	    "  and VLAN 4095");
	refuses(VLAN_BRIDGE VLAN_POINT(" vlan \"staff\" { bridge = \"br-staff\" }\n"), "1 to 4094",
	    "  and a VLAN named by a word");
	refuses(VLAN_BRIDGE VLAN_POINT(" vlan \"10\" { bridge = \"br-staff\" }\n"
	    " vlan \"10\" { bridge = \"br-guest\" }\n"), "named twice", "  and one named twice");
	refuses(VLAN_BRIDGE VLAN_POINT(" vlan \"10\" { }\n"), "needs the bridge",
	    "  and one going nowhere");
	refuses(VLAN_BRIDGE "access_point \"Office\" {\n\tdevice = \"wlan-office0\"\n"
	    "\twifi { radius {\n server = \"192.0.2.5\"\n secret = \"@secret:r\"\n"
	    " vlan \"4000\" { bridge = \"br-staff\" }\n } }\n}\n", "15 bytes",
	    "  and one whose interface on the radio would be a name too long");
#undef VLAN_POINT
#undef VLAN_BRIDGE

	/* Neighbour reports (10.595): this machine's own access points of the
	 * network are found, and a neighbour elsewhere is declared by BSSID and
	 * channel -- the two things a report has to carry. */
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\tneighbour_reports = true\n"
	    "\tneighbour \"02:00:00:00:09:00\" { channel = 36 }\n"
	    "\tneighbour \"02:00:00:00:0A:00\" { channel = 6 }\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n",
	    "an access point with neighbour reports and declared neighbours compiles");
	if (document) {
		const ncfg_access_point_t *point = &document->access_points[0];

		check(point->neighbour_reports && point->neighbour_count == 2u &&
		    point->neighbours[0].channel.value == 36,
		    "  carrying both neighbours and their channels");
		check(point->neighbour_count == 2u &&
		    strcmp(point->neighbours[1].bssid, "02:00:00:00:0a:00") == 0,
		    "  each BSSID in the one spelling hostapd prints");
		ncfg_document_free(document);
	}
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\tneighbour \"02:00:00:00:09:00\" { channel = 36 }\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "set `neighbour_reports = true`",
	    "a declared neighbour with reports off is refused rather than ignored");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tneighbour \"02:00:00:00:09:00\" { }\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "needs its `channel`",
	    "  and so is one with no channel");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tneighbour \"02:00:00:00:09:00\" { channel = 200 }\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "not a 2.4 or 5 GHz channel",
	    "  and one on a channel no report can name");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tneighbour \"02:00:00:00:09:00\" { channel = 36 }\n"
	    "\tneighbour \"02:00:00:00:09:00\" { channel = 40 }\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "declared twice",
	    "  and one declared twice");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tneighbour \"next door\" { channel = 36 }\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "named by its BSSID",
	    "  and one named by something that is not a BSSID");

	/* The channel width (10.597): 20 or 40, and nothing else. */
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\twidth = 40\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "an access point with a stated width compiles");
	if (document) {
		check(document->access_points[0].width.has &&
		    document->access_points[0].width.value == 40, "  carrying it");
		ncfg_document_free(document);
	}
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\twidth = 320\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "20, 40, 80 or 160",
	    "a width this build does not give is refused, naming the four it does");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tchannel = 6\n\twidth = 160\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "160 MHz is a 5 GHz width",
	    "  and 160 on 2.4 GHz, as 80 is");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\twidth = 80\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "80 MHz is a 5 GHz width",
	    "  and 80 on 2.4 GHz, which is the band an access point naming neither is on");
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tchannel = 36\n"
	    "\twidth = 80\n\twifi { psk = \"@secret:ap\" }\n}\n", "while 80 on channel 36 compiles");
	ncfg_document_free(document);

	/* Steering (10.595 item 2): opt-in, and only where there are neighbours
	 * to send a station to. */
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tsteering {\n\t\tsignal = -75\n\t\tband = true\n\t}\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n",
	    "an access point that steers on signal and band compiles");
	if (document) {
		const ncfg_steering_t *steering = document->access_points[0].steering;

		check(steering && steering->signal.has && steering->signal.value == -75 &&
		    steering->band, "  carrying both");
		ncfg_document_free(document);
	}
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\tsteering { signal = -75 }\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "nowhere to send them", "steering with neighbour reports off is refused");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tsteering { }\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "moves nobody", "  and so is a steering block that turns nothing on");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tsteering { signal = 10 }\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "is not a signal strength", "  and a signal that is not a signal strength");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tsteering { kick = true }\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "unknown steering key", "  and a key steering does not have");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tneighbour_reports = true\n"
	    "\tsteering { band = true }\n\tsteering { signal = -75 }\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n",
	    "a second `steering` block", "  and a second block");

	/* A DHCP server (0297): on an interface with a static IPv4 address, from
	 * its 100th host to its 249th by default; every refusal names why. */
	document = compiles("interface br0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { dns = [\"192.168.1.1\", \"9.9.9.9\"] }\n}\n",
	    "an interface serving DHCP compiles");
	if (document) {
		const ncfg_interface_t *lan = &document->interfaces[0];
		char                    start[NCFG_ADDRESS_MAX];
		char                    end[NCFG_ADDRESS_MAX];
		char                    router[NCFG_ADDRESS_MAX];

		check(lan->dhcp_server && lan->dhcp_server->dns_count == 2u &&
		    ncfg_dhcp_server_range(lan, start, end, router, NULL) &&
		    strcmp(start, "192.168.1.100") == 0 && strcmp(end, "192.168.1.249") == 0 &&
		    strcmp(router, "192.168.1.1/24") == 0,
		    "  handing out .100 to .249 of the network, as the router .1");
		ncfg_document_free(document);
	}
	document = compiles("interface br0 {\n\tdhcp_server {\n\t\trange = \"10.0.0.10 - 10.0.0.20\"\n"
	    "\t\tlease = 3600\n\t}\n\tconfig = \"10.0.0.1/25\"\n}\n",
	    "a stated range and lease compile, the address written after the block");
	if (document) {
		const ncfg_dhcp_server_t *server = document->interfaces[0].dhcp_server;

		check(server && strcmp(server->range_start, "10.0.0.10") == 0 &&
		    strcmp(server->range_end, "10.0.0.20") == 0 && server->lease.value == 3600,
		    "  carrying both, the spaces around the dash dropped");
		ncfg_document_free(document);
	}
	document = compiles("interface br0 {\n\tconfig = \"10.0.0.1/25\"\n\tdhcp_server { }\n}\n",
	    "a /25 serves its default range, cut at its last host");
	if (document) {
		char start[NCFG_ADDRESS_MAX];
		char end[NCFG_ADDRESS_MAX];

		check(ncfg_dhcp_server_range(&document->interfaces[0], start, end, NULL, NULL) &&
		    strcmp(start, "10.0.0.100") == 0 && strcmp(end, "10.0.0.126") == 0,
		    "  .100 to .126");
		ncfg_document_free(document);
	}
	refuses("interface br0 {\n\tconfig = \"dhcp\"\n\tdhcp_server { }\n}\n",
	    "has none", "a DHCP server on an interface with no static IPv4 address is refused");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/26\"\n\tdhcp_server { }\n}\n",
	    "too small for the default range", "  and on a network too small for the default");
	refuses("interface br0 {\n\tconfig = \"10.0.0.150/24\"\n\tdhcp_server { }\n}\n",
	    "inside the default range", "  and where the router's own address is inside it");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { range = \"10.0.1.10-10.0.1.20\" }\n}\n",
	    "not inside the interface's network", "  and a range outside the network");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { range = \"10.0.0.1-10.0.0.20\" }\n}\n",
	    "takes in the interface's own address", "  and one that takes in the router");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { range = \"10.0.0.20-10.0.0.10\" }\n}\n",
	    "runs backwards", "  and one that runs backwards");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n\tdhcp_server { lease = 60 }\n}\n",
	    "is not a lease dnsmasq takes", "  and a lease shorter than dnsmasq's two minutes");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { dns = [\"2001:db8::53\"] }\n}\n",
	    "is not a DNS server a DHCPv4 server can offer", "  and an IPv6 DNS server");
	/* Reservations (10.605): a labelled `host`, the MAC uppercased as every
	 * hardware address in the document is, sorted by name. */
	document = compiles("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n\tdhcp_server {\n"
	    "\t\thost \"tv\" { mac = \"aa:bb:cc:dd:ee:02\"; address = \"10.0.0.150\" }\n"
	    "\t\thost \"printer\" { mac = \"AA:BB:CC:DD:EE:01\"; address = \"10.0.0.10\" }\n"
	    "\t}\n}\n", "a DHCP server with two reservations compiles");
	if (document) {
		const ncfg_dhcp_server_t *server = document->interfaces[0].dhcp_server;

		check(server && server->host_count == 2u &&
		    strcmp(server->hosts[0].name, "printer") == 0 &&
		    strcmp(server->hosts[1].mac, "AA:BB:CC:DD:EE:02") == 0 &&
		    strcmp(server->hosts[1].address, "10.0.0.150") == 0,
		    "  sorted by name, the MAC uppercased, one inside the range allowed");
		ncfg_document_free(document);
	}
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { host \"tv\" { mac = \"aa:bb:cc:dd:ee\"; address = \"10.0.0.9\" } }\n}\n",
	    "is not a hardware address", "  a reservation with a MAC that is not one is refused");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { host \"tv\" { mac = \"aa:bb:cc:dd:ee:01\"; address = \"10.0.1.9\" } }\n}\n",
	    "is not inside the interface's network", "  and one outside the network");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { host \"tv\" { mac = \"aa:bb:cc:dd:ee:01\"; address = \"10.0.0.1\" } }\n}\n",
	    "is the interface's own", "  and one given the router's address");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { host \"tv\" { mac = \"aa:bb:cc:dd:ee:01\" } }\n}\n",
	    "needs both `mac` and `address`", "  and one with no address");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n\tdhcp_server {\n"
	    "\t\thost \"tv\" { mac = \"aa:bb:cc:dd:ee:01\"; address = \"10.0.0.9\" }\n"
	    "\t\thost \"tv2\" { mac = \"AA:BB:CC:DD:EE:01\"; address = \"10.0.0.8\" }\n\t}\n}\n",
	    "share a name, a MAC or an address", "  and two sharing a MAC, whatever its case");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n"
	    "\tdhcp_server { host \"my tv\" { mac = \"aa:bb:cc:dd:ee:01\"; address = \"10.0.0.9\" } }\n}\n",
	    "plain host name", "  and a name dnsmasq could not carry");
	/* Port forwards (0298): labelled, on the interface traffic arrives on,
	 * sorted by name, `to_port` absent where it is the same port. */
	document = compiles("interface wan0 {\n\tnat = true\n"
	    "\tport_forward \"web\" { protocol = \"tcp\"; port = 443; to = \"192.168.1.10\"; "
	    "to_port = 8443 }\n"
	    "\tport_forward \"dns\" { protocol = \"udp\"; port = 53; to = \"192.168.1.11\" }\n"
	    "}\n", "an interface forwarding two ports compiles");
	if (document) {
		const ncfg_interface_t *wan = &document->interfaces[0];

		check(wan->port_forward_count == 2u && strcmp(wan->port_forwards[0].name, "dns") == 0 &&
		    wan->port_forwards[0].protocol == NCFG_PORT_FORWARD_UDP &&
		    !wan->port_forwards[0].to_port.has && wan->port_forwards[1].port == 443 &&
		    wan->port_forwards[1].to_port.value == 8443 &&
		    strcmp(wan->port_forwards[1].to, "192.168.1.10") == 0,
		    "  sorted by name, each with its protocol, ports and host");
		ncfg_document_free(document);
	}
	/* A route says each part once (10.621): a second `via` replaced the first
	 * and leaked it, found by fuzzing, and two gateways are a mistake. */
	refuses("interface eth0 {\n\troutes = [\"default via 192.0.2.1 via 192.0.2.9\"]\n}\n",
	    "`via` is given twice", "a route naming two gateways is refused");
	refuses("interface eth0 {\n\troutes = [\"10.0.0.0/8 via 192.0.2.1 metric 5 metric 6\"]\n}\n",
	    "`metric` is given twice", "  and so is one with two metrics");
	/* And a second `probe` block replaces the first whole (10.621), which the
	 * fuzzer found leaking the first's command: compiles, the second wins. */
	document = compiles("interface eth0 {\n\tprobe { command = \"/bin/true\" }\n"
	    "\tprobe { command = \"/bin/false\" }\n}\n", "two probe blocks compile");
	if (document) {
		check(document->interfaces[0].probe &&
		        strcmp(document->interfaces[0].probe->command, "/bin/false") == 0,
		    "  the second replacing the first");
		ncfg_document_free(document);
	}
	/* The LAN's DNS forwarder (0301): a boolean on the server. */
	document = compiles("interface br0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { dns_forward = true }\n}\n", "a server forwarding DNS compiles");
	if (document) {
		check(document->interfaces[0].dhcp_server &&
		        document->interfaces[0].dhcp_server->dns_forward == 1,
		    "  with the forwarder on");
		ncfg_document_free(document);
	}
	refuses("interface br0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { dns_forward = \"yes\" }\n}\n", "expected true or false",
	    "  and one that is not a boolean is refused");
	refuses("interface wan0 {\n\tport_forward \"web\" { protocol = \"tcp\"; port = 443 }\n}\n",
	    "needs a `protocol`, a `port` and a `to`", "  a forward with nowhere to go is refused");
	/* A forward limited to a source (0336): kept as the network, `/N` only
	 * where it is short of 32, and refused for IPv6 or anyone. */
	document = compiles("interface wan0 {\n"
	    "\tport_forward \"ssh\" { protocol = \"tcp\"; port = 2222; to = \"192.168.1.10\"; "
	    "from = \"198.51.100.77/24\" }\n"
	    "\tport_forward \"rdp\" { protocol = \"tcp\"; port = 3389; to = \"192.168.1.11\"; "
	    "from = \"198.51.100.7/32\" }\n}\n", "forwards limited to a source compile");
	if (document) {
		const ncfg_interface_t *wan = &document->interfaces[0];

		check(wan->port_forward_count == 2u && wan->port_forwards[0].from &&
		        strcmp(wan->port_forwards[0].from, "198.51.100.7") == 0 &&
		        wan->port_forwards[1].from &&
		        strcmp(wan->port_forwards[1].from, "198.51.100.0/24") == 0,
		    "  each source as the network, a host as a bare address");
		ncfg_document_free(document);
	}
	refuses("interface wan0 {\n\tport_forward \"ssh\" { protocol = \"tcp\"; port = 22; "
	    "to = \"192.168.1.10\"; from = \"2001:db8::/32\" }\n}\n",
	    "not a source a port forward can be limited to", "  an IPv6 source is refused");
	refuses("interface wan0 {\n\tport_forward \"ssh\" { protocol = \"tcp\"; port = 22; "
	    "to = \"192.168.1.10\"; from = \"0.0.0.0/0\" }\n}\n",
	    "not a source a port forward can be limited to", "  and so is everyone written as /0");
	/* **To a reservation by name** (10.618): resolved to its address across
	 * interfaces, whichever is read first, and the name kept beside it. */
	document = compiles("interface wan0 {\n"
	    "\tport_forward \"web\" { protocol = \"tcp\"; port = 443; to = \"nas\" }\n}\n"
	    "interface lan0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { host \"nas\" { mac = \"aa:bb:cc:dd:ee:03\"; address = \"192.168.1.12\" } }\n"
	    "}\n", "a forward naming a reservation on another interface compiles");
	if (document) {
		const ncfg_interface_t *wan = NULL;

		for (size_t at = 0; at < document->interface_count; at++) {
			if (strcmp(document->interfaces[at].name, "wan0") == 0) {
				wan = &document->interfaces[at];
			}
		}
		check(wan && wan->port_forward_count == 1u &&
		        strcmp(wan->port_forwards[0].to, "192.168.1.12") == 0 &&
		        wan->port_forwards[0].to_host &&
		        strcmp(wan->port_forwards[0].to_host, "nas") == 0,
		    "  to the reservation's address, with its name kept");
		ncfg_document_free(document);
	}
	refuses("interface wan0 {\n"
	    "\tport_forward \"web\" { protocol = \"tcp\"; port = 443; to = \"printer\" }\n}\n",
	    "nor a reservation any `dhcp_server` declares",
	    "  and a name nothing reserves is refused, not left going nowhere");
	refuses("interface wan0 {\n"
	    "\tport_forward \"web\" { protocol = \"tcp\"; port = 443; to = \"nas\" }\n}\n"
	    "interface lan0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { host \"nas\" { mac = \"aa:bb:cc:dd:ee:03\"; address = \"192.168.1.12\" } }\n}\n"
	    "interface lan1 {\n\tconfig = \"192.168.2.1/24\"\n"
	    "\tdhcp_server { host \"nas\" { mac = \"aa:bb:cc:dd:ee:04\"; address = \"192.168.2.12\" } }\n}\n",
	    "reserved on both", "  and a name reserved on two networks is refused as a guess");
	refuses("interface wan0 {\n\tport_forward \"web\" { protocol = \"tcp\"; port = 443; "
	    "to = \"192.168.1.300\" }\n}\n", "is not a host a port can be forwarded to",
	    "  and digits and dots stay an address, refused as one rather than looked up");
	refuses("interface wan0 {\n\tport_forward \"web\" { protocol = \"icmp\"; port = 1; "
	    "to = \"192.168.1.10\" }\n}\n", "tcp or udp", "  and one of a protocol with no port");
	refuses("interface wan0 {\n\tport_forward \"web\" { protocol = \"tcp\"; port = 70000; "
	    "to = \"192.168.1.10\" }\n}\n", "is not a port", "  and a port past 65535");
	refuses("interface wan0 {\n\tport_forward \"web\" { protocol = \"tcp\"; port = 443; "
	    "to = \"2001:db8::10\" }\n}\n", "one IPv4 address", "  and one to an IPv6 host");
	refuses("interface wan0 {\n\tport_forward \"web\" { protocol = \"tcp\"; port = 443; "
	    "to = \"127.0.0.1\" }\n}\n", "not loopback", "  and one to loopback");
	refuses("interface wan0 {\n"
	    "\tport_forward \"web\" { protocol = \"tcp\"; port = 443; to = \"192.168.1.10\" }\n"
	    "\tport_forward \"web2\" { protocol = \"tcp\"; port = 443; to = \"192.168.1.12\" }\n"
	    "}\n", "would never match", "  and two of one port and protocol on one interface");
	refuses("interface wan0 {\n\tport_forward \"web/x\" { protocol = \"tcp\"; port = 443; "
	    "to = \"192.168.1.10\" }\n}\n", "a name is letters, digits",
	    "  and a name holding the identity's separators (0299)");
	refuses("interface wan0 {\n\tport_forward \"web\" { protocol = \"tcp\"; port = 443; "
	    "to = \"192.168.1.10\"; hairpin = \"no\" }\n}\n", "expected true or false",
	    "  and a hairpin that is not a boolean");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n\tdhcp_server { pool = 5 }\n}\n",
	    "unknown dhcp_server key", "  and a key it does not have");
	refuses("interface br0 {\n\tconfig = \"10.0.0.1/24\"\n\tdhcp_server { }\n"
	    "\tdhcp_server { }\n}\n", "a second `dhcp_server` block", "  and a second block");

	refuses("access_point \"Home\" { wifi { psk = \"@secret:ap\" } }\n",
	    "does not say which radio", "an access point without a device is refused");
	refuses("access_point \"Home\" { device = \"wlan0\" }\n", "so it would be open",
	    "an access point without a wifi block is refused");

	/*
	 * `band = "2.4"` with `channel = 36` used to compile and plan cleanly and
	 * fail at `ncfg apply` with the interface already up. It also kept the
	 * example gate blind, because that gate compiles each block and a
	 * render-time refusal is invisible to it.
	 */
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tband = \"2.4\"\n"
	    "\tchannel = 36\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "is not in the 2.4 GHz band", "a channel outside its band is refused at compile time");
	/* `channel = 0` is hostapd's spelling of "survey and choose", which an
	 * absent `channel` already says. */
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tchannel = 0\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "is not in the 2.4 GHz band",
	    "channel 0 is in no band");
	/* **`6` is accepted here and refused by the renderer**, deliberately: "not
	 * a band" and "a band this build cannot do" are different answers. */
	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tband = \"6\"\n"
	    "\tchannel = 5\n\twifi { psk = \"@secret:ap\" }\n}\n",
	    "band 6 compiles so the renderer can refuse it in its own words");
	if (document) {
		ncfg_document_free(document);
	}
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tband = \"5g\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "is not a band",
	    "a band that is not one is refused at compile time");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n\tregdom = \"Sweden\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n}\n", "is not a regulatory domain",
	    "a malformed regulatory domain is refused");

	document = compiles("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n"
	    "\taccess_control { deny = [\"AA:BB:CC:DD:EE:FF\"] }\n}\n",
	    "an access control block carries one station list");
	if (document) {
		/* Lowercase, sorted and deduplicated, so a comparison against what
		 * hostapd reports is a string comparison rather than a parse. */
		check(document->access_points[0].access_control &&
		    document->access_points[0].access_control->policy == NCFG_ACL_POLICY_DENY &&
		    strcmp(document->access_points[0].access_control->stations[0],
		        "aa:bb:cc:dd:ee:ff") == 0, "  lowercased on the way in");
		ncfg_document_free(document);
	}
	/* hostapd reads one file or the other and never both; a precedence rule
	 * would mean an operator's deny list quietly did nothing. */
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n"
	    "\taccess_control { deny = [\"aa:bb:cc:dd:ee:ff\"]; allow = [\"11:22:33:44:55:66\"] }\n"
	    "}\n", "not both an allow and a deny",
	    "an access point has one station list rather than two");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n"
	    "\taccess_control { deny = [\"aa:bb:cc:dd:ee:ff\"] }\n"
	    "\taccess_control { allow = [\"11:22:33:44:55:66\"] }\n"
	    "}\n", "a second `access_control` block",
	    "  and so is a second block, which would replace the first");
	refuses("access_point \"Home\" {\n\tdevice = \"wlan0\"\n"
	    "\twifi { psk = \"@secret:ap\" }\n\taccess_control { deny = [\"nonsense\"] }\n}\n",
	    "six colon-separated octets", "a malformed station address is refused");
}

/*
 * Host lists (10.591): a named set of addresses an access point's station list
 * can name, resolved into the stations everything downstream reads.
 */
#define AP_OPEN "access_point \"Home\" {\n\tdevice = \"wlan0\"\n\twifi { psk = \"@secret:ap\" }\n"

static void host_list_cases(void)
{
	ncfg_document_t             *document;
	const ncfg_access_control_t *acl;

	document = compiles(AP_OPEN
	    "\taccess_control { allow = [\"@host_list:office\", \"11:22:33:44:55:66\"] }\n}\n"
	    "host_list \"office\" { mac = [\"AA:BB:CC:DD:EE:FF\", \"00:00:00:00:00:01\", "
	    "\"11:22:33:44:55:66\"] }\n",
	    "an access point names a host list declared after it");
	if (document) {
		acl = document->access_points[0].access_control;
		check(document->host_list_count == 1 &&
		    strcmp(document->host_lists[0].name, "office") == 0 &&
		    document->host_lists[0].mac_count == 3 &&
		    strcmp(document->host_lists[0].mac[0], "00:00:00:00:00:01") == 0,
		    "  the list is kept, its addresses lowercased and sorted");
		/* The whole answer, in the one field the planner, hostapd's file and
		 * `ap_stations` read -- and the address in both places once. */
		check(acl && acl->station_count == 3 &&
		    strcmp(acl->stations[0], "00:00:00:00:00:01") == 0 &&
		    strcmp(acl->stations[1], "11:22:33:44:55:66") == 0 &&
		    strcmp(acl->stations[2], "aa:bb:cc:dd:ee:ff") == 0,
		    "  the list is resolved into the stations, without repeats");
		check(acl && acl->list_count == 1 && strcmp(acl->lists[0], "office") == 0 &&
		    acl->written_count == 1 && strcmp(acl->written[0], "11:22:33:44:55:66") == 0,
		    "  and what was written is kept beside it, for profile save");
		ncfg_document_free(document);
	}

	/* Without a list, nothing new: the document is the one it was. */
	document = compiles(AP_OPEN "\taccess_control { deny = [\"aa:bb:cc:dd:ee:ff\"] }\n}\n",
	    "an access control block naming no list compiles as before");
	if (document) {
		acl = document->access_points[0].access_control;
		check(acl && acl->list_count == 0 && acl->written_count == 0 && acl->written == NULL,
		    "  and carries neither the list names nor a second copy of its stations");
		ncfg_document_free(document);
	}

	/* An empty list on a deny side lets everything in, and on an allow side
	 * shuts everything out: reading a missing one as empty is wrong both ways. */
	refuses(AP_OPEN "\taccess_control { deny = [\"@host_list:banned\"] }\n}\n",
	    "which no `host_list` block declares",
	    "a list nothing declares is refused rather than read as empty");
	refuses(AP_OPEN "\taccess_control { deny = [\"@host_list:\"] }\n}\n",
	    "does not name a host list", "a reference with no name is refused");
	refuses("host_list \"office\" { mac = [\"nonsense\"] }\n",
	    "six colon-separated octets", "a host list holds addresses");
	/* It holds addresses too since 10.1005, and nothing else. */
	refuses("host_list \"office\" { owner = \"192.0.2.1\" }\n",
	    "unknown host_list key", "and only stations and addresses");
	refuses("host_list \"two words\" { mac = [] }\n", "cannot name a host list",
	    "a name a reference could not spell is refused");

	/* Files of more addresses (10.1017): an absolute path each, a pin each at
	 * most, and a rule naming the list keeps the name, the list going to the
	 * firewall whole. */
	refuses("host_list \"feed\" { file = [\"feed.txt\"] }\n", "is not an absolute path",
	    "a list's file is an absolute path");
	refuses("host_list \"feed\" { file = [\"/a\"]; sha256 = [\"ABC\"] }\n",
	    "is not a sha256", "a pin is 64 lowercase hex digits");
	refuses("host_list \"feed\" { file = [\"/a\"]; sha256 = [\"\", \"\"] }\n",
	    "pins 2 files by `sha256` and reads 1", "and there are no more pins than files");
	document = compiles("host_list \"feed\" { file = [\"/var/lib/netcfgd/list/a\"]; "
	    "sha256 = [\"\"] }\n"
	    "firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"feed\" { from = [\"@host_list:feed\", \"192.0.2.1\"] }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "a list with only a file, named by a rule");
	check(document && document->firewall && document->firewall->list_count == 1u &&
	    strcmp(document->firewall->lists[0].name, "feed") == 0 &&
	    document->firewall->lists[0].file_count == 1u &&
	    document->firewall->input.rule_count == 1u &&
	    document->firewall->input.rules[0].from_count == 2u &&
	    strcmp(document->firewall->input.rules[0].from[0], "@host_list:feed") == 0,
	    "  the rule keeps the list's name beside the address, and the firewall the list");
	ncfg_document_free(document);

	/* OUI prefixes (10.591): a deny list's, written or through a list. */
	document = compiles(AP_OPEN
	    "\taccess_control { deny = [\"AA-BB-CC-*\", \"@host_list:vendors\"] }\n}\n"
	    "host_list \"vendors\" { mac = [\"de:ad:be:*\", \"00:00:00:00:00:07\"] }\n",
	    "a prefix on a deny list, written and through a list");
	if (document) {
		acl = document->access_points[0].access_control;
		check(acl && acl->prefix_count == 2 && strcmp(acl->prefixes[0], "aa:bb:cc:*") == 0 &&
		    strcmp(acl->prefixes[1], "de:ad:be:*") == 0,
		    "  both prefixes are resolved, lowercased and with colons");
		check(acl && acl->station_count == 1 &&
		    strcmp(acl->stations[0], "00:00:00:00:00:07") == 0,
		    "  and kept apart from the stations, which hostapd can hold");
		check(acl && acl->written_count == 1 && strcmp(acl->written[0], "aa:bb:cc:*") == 0,
		    "  and the one written beside the list is kept as written");
		check(document->host_lists[0].mac_count == 2 &&
		    strcmp(document->host_lists[0].mac[1], "de:ad:be:*") == 0,
		    "  and the list keeps its prefix as it was given");
		check(acl && ncfg_access_control_names(acl, "aa:bb:cc:12:34:56") &&
		    ncfg_access_control_names(acl, "00:00:00:00:00:07") &&
		    !ncfg_access_control_names(acl, "aa:bb:cd:12:34:56"),
		    "  and the list names what its prefixes cover, and nothing else");
		ncfg_document_free(document);
	}
	/* An allow list's prefix expands against the stations fuzznet's records
	 * say were ever seen (10.674), so it compiles as a deny list's does --
	 * written, and reached through a list. */
	document = compiles(AP_OPEN "\taccess_control { allow = [\"aa:bb:cc:*\", "
	    "\"@host_list:vendors\"] }\n}\n"
	    "host_list \"vendors\" { mac = [\"de:ad:be:*\"] }\n",
	    "a prefix on an allow list, written and through a list");
	if (document) {
		acl = document->access_points[0].access_control;
		check(acl && acl->policy == NCFG_ACL_POLICY_ALLOW && acl->prefix_count == 2 &&
		    acl->station_count == 0,
		    "  both prefixes are kept for the planner, and nothing is a station");
		ncfg_document_free(document);
	}
	refuses("host_list \"vendors\" { mac = [\"aa:bb:*\"] }\n", "three octets and a star",
	    "a prefix shorter than the manufacturer's part is refused by name");
	refuses("host_list \"vendors\" { mac = [\"aa:bb:cc:dd:*\"] }\n",
	    "three octets and a star", "and so is a longer one");
	refuses("host_list \"vendors\" { mac = [\"aa:bb:zz:*\"] }\n", "hex octets",
	    "and one that is not hex");

	/* Two lists and a literal on one side: the union, still one list. */
	document = compiles(AP_OPEN
	    "\taccess_control { deny = [\"@host_list:a\", \"@host_list:b\"] }\n}\n"
	    "host_list \"a\" { mac = [\"00:00:00:00:00:0a\"] }\n"
	    "host_list \"b\" { mac = [] }\n",
	    "two lists, one of them empty");
	if (document) {
		acl = document->access_points[0].access_control;
		check(acl && acl->station_count == 1 && acl->list_count == 2 && acl->written_count == 0,
		    "  resolve into one station list, with neither name lost");
		ncfg_document_free(document);
	}
}

/* Where a forwarded packet leaves (0302): the forward chain's own match, and
 * refused where it has no meaning. */
static void firewall_out_interface_cases(void)
{
	ncfg_document_t *document = compiles("firewall {\n\tinput { policy = \"accept\" }\n"
	    "\tforward {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"guest-lan\" { interface = \"guest0\"; out_interface = \"lan0\" }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n",
	    "a forward rule matching where a packet arrives and where it leaves compiles");

	/* Asserted, not only tested: a guard that is false skips every check
	 * under it in silence, which firewall_load's did for weeks. */
	check(document && document->firewall && document->firewall->forward.rule_count == 1,
	    "  as one rule");
	if (document && document->firewall && document->firewall->forward.rule_count == 1) {
		const ncfg_firewall_rule_t *rule = &document->firewall->forward.rules[0];

		check(rule->interface && strcmp(rule->interface, "guest0") == 0 &&
		        rule->out_interface && strcmp(rule->out_interface, "lan0") == 0,
		    "  each interface in its own field");
	} else {
		check(0, "  the rule is there");
	}
	if (document) {
		ncfg_document_free(document);
	}
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { out_interface = \"lan0\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "only a forwarded packet", "  and refused in input, where nothing leaves");
	refuses("firewall {\n\tinput { policy = \"accept\" }\n\tforward { policy = \"accept\" }\n"
	    "\toutput {\n\t\tpolicy = \"accept\"\n\t\tdrop \"x\" { out_interface = \"wan0\" }\n\t}\n}\n",
	    "`interface` is the one it leaves by",
	    "  and in output, where `interface` already is the leaving one");

	/* `over` (10.885): kept as count and seconds, and only where it means
	 * stopping somebody else. */
	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"ssh-guard\" { protocol = \"tcp\"; port = 22; over = \"8/15m\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "a per-source guard compiles");
	check(document && document->firewall && document->firewall->input.rule_count == 1 &&
	        document->firewall->input.rules[0].over &&
	        strcmp(document->firewall->input.rules[0].over, "8/900s") == 0,
	    "  its rate kept as count and seconds");
	if (document) {
		ncfg_document_free(document);
	}
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { over = \"8/15m\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "per-source limit", "  and refused on an accept, which would let the excess in");
	refuses("firewall {\n\tinput { policy = \"accept\" }\n\tforward { policy = \"accept\" }\n"
	    "\toutput {\n\t\tpolicy = \"accept\"\n\t\tdrop \"x\" { over = \"8/15m\" }\n\t}\n}\n",
	    "per-source limit", "  and in output, where the source is this host");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { over = \"eight\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "is not a rate", "  and a rate it cannot read is refused by name");
}

/* Slots (0340): declared in their chain, named once across the firewall,
 * with the refusals saying why. */
static void firewall_slot_cases(void)
{
	ncfg_document_t *document = compiles("firewall {\n\tinput { policy = \"accept\" }\n"
	    "\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tslot \"quarantine\" { action = \"drop\"; match = \"from\" }\n"
	    "\t\tslot \"guests\" { action = \"accept\"; match = \"to\"; timeout = \"90m\" }\n"
	    "\t}\n\toutput { policy = \"accept\" }\n}\n",
	    "a firewall with slots compiles");

	check(document && document->firewall && document->firewall->forward.slot_count == 2,
	    "a chain's slots are lowered, in the order written");
	if (document && document->firewall && document->firewall->forward.slot_count == 2) {
		const ncfg_firewall_slot_t *one = &document->firewall->forward.slots[0];
		const ncfg_firewall_slot_t *two = &document->firewall->forward.slots[1];

		check(strcmp(one->name, "quarantine") == 0 && one->action == NCFG_FIREWALL_DROP &&
		        one->match == NCFG_FIREWALL_SLOT_FROM && one->timeout == 0,
		    "  with its action and match, and no lifetime where none is said");
		check(strcmp(two->name, "guests") == 0 && two->action == NCFG_FIREWALL_ACCEPT &&
		        two->match == NCFG_FIREWALL_SLOT_TO && two->timeout == 5400,
		    "  and a lifetime in seconds where one is");
	}
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tslot \"q\" { action = \"drop\"; match = \"from\" }\n\t}\n"
	    "\tforward {\n\t\tpolicy = \"accept\"\n"
	    "\t\tslot \"q\" { action = \"drop\"; match = \"to\" }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n",
	    "two slots are named", "a slot name used in two chains is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tslot \"q\" { match = \"from\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "does not say its `action`", "  and so is a slot that does not say what it does");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tslot \"q\" { action = \"drop\"; match = \"from\"; timeout = \"8d\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "not a slot's timeout", "  and a lifetime past a week");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tslot \"a b\" { action = \"drop\"; match = \"from\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "cannot name a slot", "  and a name no set can carry");
}

/* A bridge port's isolation (10.912): a bridge's port only. */
static void isolated_port_cases(void)
{
	ncfg_document_t *document = compiles(
	    "device br0 { bridge { members = [\"eth1\"] } }\ndevice eth1 { isolated = true }\n",
	    "an isolated bridge port compiles");
	const ncfg_device_t *port = document ? ncfg_document_device(document, "eth1") : NULL;

	check(port && port->isolated && port->master && strcmp(port->master, "br0") == 0,
	    "  and the port is isolated in its bridge");
	ncfg_document_free(document);
	refuses("device eth2 { isolated = true }\n", "it is a port of nothing",
	    "an isolated device that is no bridge's port is refused");
	refuses("device bond0 { bond { members = [\"eth1\"] } }\ndevice eth1 { isolated = true }\n",
	    "is a bridge port's setting", "  and so is a bond's");
}

/* Wake-on-LAN (10.917): ethtool's letters, or `off`; `s` and the rest are
 * refused at compile time, not by a driver at apply. */
static void wol_cases(void)
{
	ncfg_document_free(compiles("device eth0 { ethtool { wol = \"pg\" } }\n",
	    "`wol = \"pg\"` compiles"));
	ncfg_document_free(compiles("device eth0 { ethtool { wol = \"off\" } }\n",
	    "`wol = \"off\"` compiles"));
	refuses("device eth0 { ethtool { wol = \"s\" } }\n", "is not a wake-on-LAN setting",
	    "`s`, which needs a password the language cannot hold, is refused");
	refuses("device eth0 { ethtool { wol = \"on\" } }\n", "is not a wake-on-LAN setting",
	    "  and so is `on`, which names no mode");
}

/* Zones (10.927): the estate's purposes, compiled into this host's forward
 * chain after the written rules and before the presets, each pair named
 * `ZONE>REACH:IN>OUT` with its reply; the refusals by name. */
static void zone_cases(void)
{
	static const char firewall[] =
	    "firewall {\n\tpresets = [\"web\"]\n\tinput { policy = \"accept\" }\n"
	    "\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"ssh\" { protocol = \"tcp\"; port = 22 }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n"
	    "preset \"web\" { forward { accept \"http\" { protocol = \"tcp\"; port = 80 } } }\n";
	char             text[2048];
	ncfg_document_t *document;
	const ncfg_firewall_chain_t *forward;

	(void)snprintf(text, sizeof(text), "%s"
	    "zone \"guest\" { reach = [\"internet\"] }\nzone \"internet\" { reach = [] }\n"
	    "device g0 { kind = \"dummy\" }\ndevice w0 { kind = \"dummy\" }\n"
	    "interface g0 { config = \"10.10.0.1/24\"; zone = \"guest\" }\n"
	    "interface w0 { config = \"10.20.0.1/24\"; zone = \"internet\" }\n", firewall);
	document = compiles(text, "a guest zone reaching the internet compiles");
	forward = document && document->firewall ? &document->firewall->forward : NULL;
	check(forward && forward->rule_count == 4 &&
	        strcmp(forward->rules[0].name, "ssh") == 0 &&
	        strcmp(forward->rules[1].name, "guest>internet:g0>w0") == 0 &&
	        strcmp(forward->rules[2].name, "guest>internet:w0<g0") == 0 &&
	        strcmp(forward->rules[3].name, "web/http") == 0,
	    "  the written rule, then the zone's pair and its reply, then the preset's");
	check(forward && forward->rule_count == 4 && forward->rules[1].state_count == 0 &&
	        strcmp(forward->rules[1].interface, "g0") == 0 &&
	        strcmp(forward->rules[1].out_interface, "w0") == 0 &&
	        forward->rules[2].state_count == 2 && strcmp(forward->rules[2].interface, "w0") == 0,
	    "  in by the guest link and out by the uplink, and only replies the other way");
	check(document && document->zone_count == 2, "  and both zones are kept");
	{
		char why[NCFG_ERROR_MAX];

		why[0] = '\0';
		check(document && ncfg_config_round_trips(document, why, sizeof(why)),
		    "  and the document is written back and reads as itself: the zones, not "
		    "their compiled rules");
		if (why[0]) {
			printf("  why: %s\n", why);
		}
	}
	ncfg_document_free(document);

	(void)snprintf(text, sizeof(text), "%s"
	    "zone \"guest\" { reach = [\"internet\"] }\nzone \"internet\" { reach = [] }\n", firewall);
	document = compiles(text, "zones with no interface of this host in them compile");
	forward = document && document->firewall ? &document->firewall->forward : NULL;
	check(forward && forward->rule_count == 2, "  and add no rule");
	ncfg_document_free(document);

	/* Declared backwards, the rules come out in name order all the same, so
	 * a profile written back -- zones sorted -- compiles the same ruleset. */
	(void)snprintf(text, sizeof(text), "%s"
	    "zone \"lan\" { reach = [\"internet\", \"guest\"] }\nzone \"internet\" { reach = [] }\n"
	    "zone \"guest\" { reach = [\"internet\"] }\n"
	    "device g0 { kind = \"dummy\" }\ndevice w0 { kind = \"dummy\" }\ndevice l0 { kind = \"dummy\" }\n"
	    "interface g0 { config = \"10.10.0.1/24\"; zone = \"guest\" }\n"
	    "interface w0 { config = \"10.20.0.1/24\"; zone = \"internet\" }\n"
	    "interface l0 { config = \"10.30.0.1/24\"; zone = \"lan\" }\n", firewall);
	document = compiles(text, "zones declared out of name order compile");
	forward = document && document->firewall ? &document->firewall->forward : NULL;
	check(forward && forward->rule_count == 8 &&
	        strcmp(forward->rules[1].name, "guest>internet:g0>w0") == 0 &&
	        strcmp(forward->rules[3].name, "lan>guest:l0>g0") == 0 &&
	        strcmp(forward->rules[5].name, "lan>internet:l0>w0") == 0,
	    "  into rules in name order, zone then reach");
	{
		char why[NCFG_ERROR_MAX];

		why[0] = '\0';
		check(document && ncfg_config_round_trips(document, why, sizeof(why)),
		    "  and the document written back compiles the same ruleset");
		if (why[0]) {
			printf("  why: %s\n", why);
		}
	}
	ncfg_document_free(document);

	/* 10.928: a capped zone's rules lead the chain, ahead of the written
	 * ones -- up keyed on the source, down on the destination. */
	(void)snprintf(text, sizeof(text), "%s"
	    "zone \"guest\" { reach = [\"internet\"]; client_limit = \"5mbit\" }\n"
	    "zone \"internet\" { reach = [] }\n"
	    "device g0 { kind = \"dummy\" }\ndevice w0 { kind = \"dummy\" }\n"
	    "interface g0 { config = \"10.10.0.1/24\"; zone = \"guest\" }\n"
	    "interface w0 { config = \"10.20.0.1/24\"; zone = \"internet\" }\n", firewall);
	document = compiles(text, "a guest zone capped at 5mbit compiles");
	forward = document && document->firewall ? &document->firewall->forward : NULL;
	check(forward && forward->rule_count == 6 &&
	        strcmp(forward->rules[0].name, "guest>limit:up:g0") == 0 &&
	        strcmp(forward->rules[0].over, "B625000/1s") == 0 &&
	        strcmp(forward->rules[0].interface, "g0") == 0 &&
	        strcmp(forward->rules[1].name, "guest>limit:down:g0") == 0 &&
	        strcmp(forward->rules[1].over, "B625000/1s@dst") == 0 &&
	        strcmp(forward->rules[1].out_interface, "g0") == 0 &&
	        strcmp(forward->rules[2].name, "ssh") == 0,
	    "  each way first in the chain, 625000 bytes a second, then the written rule");
	{
		char why[NCFG_ERROR_MAX];

		why[0] = '\0';
		check(document && ncfg_config_round_trips(document, why, sizeof(why)),
		    "  and the cap is written back and reads as itself");
		if (why[0]) {
			printf("  why: %s\n", why);
		}
	}
	ncfg_document_free(document);
	/* 10.930: a zone of hosts by address, reaching a zone of links and
	 * reached by one, each with its reply; and one with no link here at all
	 * compiling only where there is a firewall. */
	(void)snprintf(text, sizeof(text), "%s"
	    "zone \"printers\" { reach = [] ; hosts = [\"192.0.2.20\", \"192.0.2.10\"] }\n"
	    "zone \"staff\" { reach = [\"printers\"] }\n"
	    "device s0 { kind = \"dummy\" }\n"
	    "interface s0 { config = \"10.40.0.1/24\"; zone = \"staff\" }\n", firewall);
	document = compiles(text, "a zone of hosts by address, reached by a zone of links");
	forward = document && document->firewall ? &document->firewall->forward : NULL;
	check(forward && forward->rule_count == 4 &&
	        strcmp(forward->rules[1].name, "staff>printers:s0>hosts") == 0 &&
	        strcmp(forward->rules[1].interface, "s0") == 0 && !forward->rules[1].out_interface &&
	        forward->rules[1].to_count == 2 &&
	        strcmp(forward->rules[1].to[0], "192.0.2.10") == 0 &&
	        strcmp(forward->rules[2].name, "staff>printers:hosts<s0") == 0 &&
	        forward->rules[2].from_count == 2 && forward->rules[2].state_count == 2,
	    "  in by the staff link to the printers' addresses, sorted, and only replies back");
	{
		char why[NCFG_ERROR_MAX];

		why[0] = '\0';
		check(document && ncfg_config_round_trips(document, why, sizeof(why)),
		    "  and the hosts are written back and read as themselves");
		if (why[0]) {
			printf("  why: %s\n", why);
		}
	}
	ncfg_document_free(document);
	/* 10.931: a cap on a zone of hosts, up from its addresses and down to
	 * them, ahead of everything as a link's is. */
	(void)snprintf(text, sizeof(text), "%s"
	    "zone \"kids\" { reach = [] ; hosts = [\"192.0.2.31\", \"192.0.2.30\"]; "
	    "client_limit = \"2mbit\" }\n", firewall);
	document = compiles(text, "a zone of hosts capped at 2mbit compiles");
	forward = document && document->firewall ? &document->firewall->forward : NULL;
	check(forward && forward->rule_count >= 3 &&
	        strcmp(forward->rules[0].name, "kids>limit:up:hosts") == 0 &&
	        strcmp(forward->rules[0].over, "B250000/1s") == 0 &&
	        forward->rules[0].from_count == 2 && !forward->rules[0].interface &&
	        strcmp(forward->rules[1].name, "kids>limit:down:hosts") == 0 &&
	        strcmp(forward->rules[1].over, "B250000/1s@dst") == 0 &&
	        forward->rules[1].to_count == 2 && strcmp(forward->rules[1].to[0], "192.0.2.30") == 0,
	    "  up from its addresses and down to them, sorted, first in the chain");
	ncfg_document_free(document);

	/* 10.932: a written rule naming a slot's members compiles where the
	 * firewall opens the slot, and is refused where it does not. */
	document = compiles(
	    "firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tslot \"printers\" { action = \"drop\"; match = \"from\" }\n\t}\n"
	    "\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"to-printers\" { to = [\"@slot:printers\"] }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n",
	    "a rule naming a slot's members compiles");
	ncfg_document_free(document);
	/* 10.933: a slot that only counts, and rules may not take `none`. */
	document = compiles(
	    "firewall {\n\tinput { policy = \"accept\" }\n"
	    "\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tslot \"printers\" { action = \"none\"; match = \"to\" }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n",
	    "a slot that only counts compiles");
	check(document && document->firewall &&
	    document->firewall->forward.slots[0].action == NCFG_FIREWALL_NONE,
	    "  as a slot with no verdict");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput { policy = \"accept\" }\n"
	        "\tforward {\n\t\tpolicy = \"drop\"\n\t\tnone \"x\" { port = 1 }\n\t}\n"
	        "\toutput { policy = \"accept\" }\n}\n",
	    "", "  and no rule takes `none`");
	refuses("firewall {\n\tinput { policy = \"accept\" }\n"
	        "\tforward {\n\t\tpolicy = \"drop\"\n"
	        "\t\taccept \"to-printers\" { to = [\"@slot:printers\"] }\n\t}\n"
	        "\toutput { policy = \"accept\" }\n}\n",
	    "opens no slot `printers`", "  and one naming a slot nobody opens is refused");

	/* 10.933: a zone's hosts may be a slot's members, refused where the
	 * firewall opens no such slot. */
	document = compiles(
	    "device lan0 { kind = \"dummy\" }\n"
	    "zone \"internet\" { }\n"
	    "zone \"kids\" { hosts = [\"@slot:kids\"]; reach = [\"internet\"] }\n"
	    "interface lan0 { zone = \"internet\" }\n"
	    "firewall {\n\tinput { policy = \"accept\" }\n"
	    "\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tslot \"kids\" { action = \"none\"; match = \"from\" }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n",
	    "a zone whose hosts are a slot's members compiles");
	{
		size_t at;
		int    found = 0;

		for (at = 0; document && document->firewall &&
		     at < document->firewall->forward.rule_count; at++) {
			const ncfg_firewall_rule_t *rule = &document->firewall->forward.rules[at];

			found = found || (strcmp(rule->name, "kids>internet:hosts>lan0") == 0 &&
			    rule->from_count == 1u && strcmp(rule->from[0], "@slot:kids") == 0);
		}
		check(found, "  its rule naming the slot as its source");
	}
	ncfg_document_free(document);
	/* Where the firewall opens no such slot, the zone opens it: counting
	 * only, in forward, and left out of what the renderer writes back. */
	document = compiles("device lan0 { kind = \"dummy\" }\n"
	    "zone \"internet\" { }\n"
	    "zone \"kids\" { hosts = [\"@slot:kids\"]; reach = [\"internet\"] }\n"
	    "interface lan0 { zone = \"internet\" }\n"
	    "firewall {\n\tinput { policy = \"accept\" }\n"
	    "\tforward { policy = \"drop\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "a zone naming a slot no chain opens compiles");
	check(document && document->firewall && document->firewall->forward.slot_count == 1u &&
	    strcmp(document->firewall->forward.slots[0].name, "kids") == 0 &&
	    document->firewall->forward.slots[0].action == NCFG_FIREWALL_NONE &&
	    document->firewall->forward.slots[0].zone,
	    "  and opens it in forward, counting only");
	{
		ncfg_buf_t          written;
		ncfg_unrenderable_t missing;
		char                message[NCFG_ERROR_MAX];
		int                 rendered;

		ncfg_buf_init(&written, 0);
		ncfg_unrenderable_init(&missing);
		rendered = document && ncfg_render(document, NULL, &written, &missing, message,
		    sizeof(message));
		ncfg_buf_add(&written, "", 1u);
		check(rendered && !strstr((const char *)written.data, "slot \"kids\"") &&
		    strstr((const char *)written.data, "@slot:kids"),
		    "  which the renderer leaves to the zone");
		ncfg_unrenderable_free(&missing);
		ncfg_buf_free(&written);
	}
	ncfg_document_free(document);
	/* 10.934: a zone's clients by MAC -- its own slot, named after it,
	 * opened and named by its rules; written back as `clients`, lowercase,
	 * with no slot and no `@slot:` in what is rendered. */
	document = compiles("device lan0 { kind = \"dummy\" }\n"
	    "zone \"internet\" { }\n"
	    "zone \"kids\" { clients = [\"02:AA:BB:CC:DD:01\"]; reach = [\"internet\"] }\n"
	    "interface lan0 { zone = \"internet\" }\n"
	    "firewall {\n\tinput { policy = \"accept\" }\n"
	    "\tforward { policy = \"drop\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "a zone of clients by MAC compiles");
	{
		size_t at;
		int    named = 0;

		for (at = 0; document && document->firewall &&
		     at < document->firewall->forward.rule_count; at++) {
			const ncfg_firewall_rule_t *rule = &document->firewall->forward.rules[at];

			named = named || (strcmp(rule->name, "kids>internet:hosts>lan0") == 0 &&
			    rule->from_count == 1u && strcmp(rule->from[0], "@slot:kids") == 0);
		}
		check(named && document->firewall->forward.slot_count == 1u &&
		    strcmp(document->firewall->forward.slots[0].name, "kids") == 0 &&
		    document->firewall->forward.slots[0].zone,
		    "  its own slot opened, and its rules naming it");
		check(document && document->zone_count == 2u &&
		    document->zones[1].client_count == 1u &&
		    strcmp(document->zones[1].clients[0], "02:aa:bb:cc:dd:01") == 0 &&
		    document->zones[1].host_count == 0u,
		    "  its clients kept lowercase, and its hosts as written");
	}
	{
		ncfg_buf_t          written;
		ncfg_unrenderable_t missing;
		char                message[NCFG_ERROR_MAX];
		int                 rendered;

		ncfg_buf_init(&written, 0);
		ncfg_unrenderable_init(&missing);
		rendered = document && ncfg_render(document, NULL, &written, &missing, message,
		    sizeof(message));
		ncfg_buf_add(&written, "", 1u);
		check(rendered && strstr((const char *)written.data, "02:aa:bb:cc:dd:01") &&
		    !strstr((const char *)written.data, "@slot") &&
		    !strstr((const char *)written.data, "slot \"kids\""),
		    "  rendered back as clients, with no slot");
		ncfg_unrenderable_free(&missing);
		ncfg_buf_free(&written);
	}
	ncfg_document_free(document);
	/* 10.935: an access point's own keys, each putting its stations in a
	 * zone, which then has a slot of its own as a zone of clients does. */
	{
		static const char keyed[] =
		    "device lan0 { kind = \"dummy\" }\n"
		    "zone \"internet\" { }\n"
		    "zone \"kids\" { reach = [\"internet\"] }\n"
		    "interface lan0 { zone = \"internet\" }\n"
		    "access_point \"home\" {\n\tdevice = \"wlan0\"\n"
		    "\twifi { psk = \"@secret:home\"\n\tproto = \"wpa2\" }\n"
		    "\tkey \"kids\" { passphrase = \"@secret:kids-wifi\"; zone = \"kids\" }\n"
		    "\tkey \"guests\" { passphrase = \"@secret:guests-wifi\" }\n}\n"
		    "firewall {\n\tinput { policy = \"accept\" }\n"
		    "\tforward { policy = \"drop\" }\n\toutput { policy = \"accept\" }\n}\n";

		document = compiles(keyed, "an access point with keys of its own compiles");
		check(document && document->access_point_count == 1u &&
		    document->access_points[0].key_count == 2u &&
		    strcmp(document->access_points[0].keys[0].name, "guests") == 0 &&
		    !document->access_points[0].keys[0].zone &&
		    strcmp(document->access_points[0].keys[1].zone, "kids") == 0,
		    "  its keys sorted by name, each with the zone it names");
		check(document && document->firewall && document->firewall->forward.slot_count == 1u &&
		    strcmp(document->firewall->forward.slots[0].name, "kids") == 0,
		    "  and the zone a key names has its slot");
		{
			ncfg_buf_t          written;
			ncfg_unrenderable_t missing;
			char                message[NCFG_ERROR_MAX];
			int                 rendered;

			ncfg_buf_init(&written, 0);
			ncfg_unrenderable_init(&missing);
			rendered = document && ncfg_render(document, NULL, &written, &missing, message,
			    sizeof(message));
			ncfg_buf_add(&written, "", 1u);
			check(rendered &&
			    strstr((const char *)written.data, "key \"kids\" {\n\t\tpassphrase = "
			                                       "\"@secret:kids-wifi\"\n\t\tzone = \"kids\"") &&
			    strstr((const char *)written.data, "key \"guests\""),
			    "  rendered back as keys, the passphrase a reference");
			ncfg_unrenderable_free(&missing);
			ncfg_buf_free(&written);
		}
		ncfg_document_free(document);
	}
	refuses("access_point \"home\" {\n\tdevice = \"wlan0\"\n\twifi { psk = \"@secret:home\" }\n"
	        "\tkey \"kids\" { passphrase = \"@secret:kids-wifi\" }\n}\n",
	    "which are WPA2's", "  and keys on a network offering WPA3 are refused");
	refuses("access_point \"home\" {\n\tdevice = \"wlan0\"\n"
	        "\twifi { psk = \"@secret:home\"\n\tproto = \"wpa2\" }\n"
	        "\tkey \"kids\" { passphrase = \"@secret:kids-wifi\"; zone = \"kids\" }\n}\n",
	    "no `zone \"kids\"` block", "  and so is a key naming a zone nobody declares");
	refuses("access_point \"home\" {\n\tdevice = \"wlan0\"\n"
	        "\twifi { psk = \"@secret:home\"\n\tproto = \"wpa2\" }\n"
	        "\tkey \"kids\" { passphrase = \"@secret:a\" }\n"
	        "\tkey \"kids\" { passphrase = \"@secret:b\" }\n}\n",
	    "two keys named", "  and two keys of one name");
	refuses("access_point \"home\" {\n\tdevice = \"wlan0\"\n"
	        "\twifi { psk = \"@secret:home\"\n\tproto = \"wpa2\" }\n"
	        "\tkey \"kids\" { passphrase = \"in the clear\" }\n}\n",
	    "", "  and a passphrase written in the file rather than named");

	refuses("zone \"kids\" { clients = [\"not-a-mac\"] }\n", "zone `kids`'s client",
	    "  and a client that is not a MAC is refused");

	refuses("zone \"kids\" { hosts = [\"@slot:\"] }\n", "does not name a slot",
	    "  and `@slot:` naming nothing is refused");

	refuses("zone \"printers\" { hosts = [\"not-an-address\"] }\n", "zone `printers`'s host",
	    "a host that is no address is refused at compile time");
	document = compiles("zone \"printers\" { hosts = [\"192.0.2.10\"]; reach = [\"printers\"] }\n",
	    "zones of hosts reach a host with no firewall and no link in them");
	check(document && !document->firewall, "  which is left alone, a laptop given the drop-in");
	ncfg_document_free(document);

	refuses("zone \"guest\" { client_limit = \"fast\" }\n", "is not a rate",
	    "a cap that is no rate is refused");

	refuses("zone \"guest\" { reach = [\"nowhere\"] }\n", "no `zone \"nowhere\"` block declares it",
	    "a zone reaching an undeclared zone is refused");
	refuses("device g0 { kind = \"dummy\" }\n"
	        "interface g0 { config = \"10.10.0.1/24\"; zone = \"guest\" }\n",
	    "no `zone \"guest\"` block declares it", "an interface in an undeclared zone is refused");
	refuses("zone \"guest\" { reach = [] }\ndevice g0 { kind = \"dummy\" }\n"
	        "interface g0 { config = \"10.10.0.1/24\"; zone = \"guest\" }\n",
	    "has no `firewall` block", "  and one on a host with no firewall to compile into");
	(void)snprintf(text, sizeof(text),
	    "firewall {\n\tinput { policy = \"accept\" }\n\tforward { policy = \"drop\"\n"
	    "\t\taccept \"a>b\" { protocol = \"tcp\"; port = 22 }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n");
	refuses(text, "marks a zone's compiled rule", "a written rule may not wear the zone's `>`");
}

/* Presets (0341): a used one's rules after the written ones, named
 * `PRESET/RULE`, in the order `presets` names them; the refusals by name. */
static void firewall_preset_cases(void)
{
	ncfg_document_t *document = compiles(
	    "preset \"dns\" { input { accept \"dns\" { protocol = \"udp\"; port = 53 } } }\n"
	    "preset \"web\" { input { accept \"http\" { protocol = \"tcp\"; port = 80 } } }\n"
	    "preset \"idle\" { output { drop \"x\" { protocol = \"tcp\"; port = 1 } } }\n"
	    "firewall {\n\tpresets = [\"web\", \"dns\"]\n"
	    "\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"ssh\" { protocol = \"tcp\"; port = 22 }\n\t}\n"
	    "\tforward { policy = \"drop\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "a firewall using two presets compiles");

	check(document && document->firewall && document->firewall->input.rule_count == 3 &&
	        strcmp(document->firewall->input.rules[0].name, "ssh") == 0 &&
	        strcmp(document->firewall->input.rules[1].name, "web/http") == 0 &&
	        strcmp(document->firewall->input.rules[2].name, "dns/dns") == 0,
	    "  the written rule first, then each preset's in the order named");
	check(document && document->firewall && document->firewall->output.rule_count == 0 &&
	        document->firewall->preset_count == 2,
	    "  an unused preset contributes nothing, and the list is kept");
	ncfg_document_free(document);
	refuses("firewall {\n\tpresets = [\"nope\"]\n\tinput { policy = \"accept\" }\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "no `preset \"nope\"` block defines it", "a preset used and not defined is refused");
	refuses("preset \"p\" { input { policy = \"drop\" } }\n",
	    "is the host's own firewall's", "  and a preset setting a chain's policy");
	refuses("preset \"p\" { input { slot \"s\" { action = \"drop\"; match = \"from\" } } }\n",
	    "opens a slot", "  and one opening a slot");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"a/b\" { protocol = \"tcp\"; port = 1 }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "marks a preset's rule", "  and a written rule wearing a preset's `/`");
	refuses("preset \"p\" { output { drop \"x\" { mac = [\"02:00:00:00:00:01\"] } } }\n",
	    "output chain", "  and an unused preset is still checked, rule by rule");
}

/* A rule's schedule (10.663): normalised as written, days in week order, and
 * the refusals saying why. */
static void firewall_schedule_cases(void)
{
	ncfg_document_t *document = compiles("firewall {\n\tinput { policy = \"accept\" }\n"
	    "\tforward {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"bedtime\" { interface = \"kids0\"; hours = \"22:00-7:00\"; "
	    "days = [\"sunday\", \"mon\", \"mon\", \"fri\"] }\n\t}\n"
	    "\toutput { policy = \"accept\" }\n}\n",
	    "a rule with hours and days compiles");

	check(document && document->firewall && document->firewall->forward.rule_count == 1,
	    "  as one rule");
	if (document && document->firewall && document->firewall->forward.rule_count == 1) {
		const ncfg_firewall_rule_t *rule = &document->firewall->forward.rules[0];

		check(rule->hours && strcmp(rule->hours, "22:00-07:00") == 0,
		    "  the hours spelled with two digits");
		check(rule->day_count == 3 && strcmp(rule->days[0], "mon") == 0 &&
		        strcmp(rule->days[1], "fri") == 0 && strcmp(rule->days[2], "sun") == 0,
		    "  the days in week order from Monday, short and once each");
		check(rule->utc_piece_count == 0, "  and no UTC pieces, which only an undo copy has");
	} else {
		check(0, "  the rule is there");
	}
	if (document) {
		ncfg_document_free(document);
	}
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { hours = \"07:00-07:00\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "leave `hours` out", "a window of nothing or all day is refused, saying what to write");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { hours = \"10pm-7am\" }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "22:00-07:00", "  as are hours in another shape, naming the one to use");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { days = [\"mon\", \"funday\"] }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "`funday` is not a day", "  and a word that is not a day");
}

/* Host lists in the firewall (10.592): a rule's `mac`. */
static void firewall_mac_cases(void)
{
	ncfg_document_t            *document;
	const ncfg_firewall_rule_t *rule;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"strangers\" { mac = [\"@host_list:banned\", \"AA-BB-CC-*\"] }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n"
	    "host_list \"banned\" { mac = [\"de:ad:be:*\", \"00:00:00:00:00:07\", \"aa:bb:cc:*\"] }\n",
	    "a firewall rule names a host list declared after it, and a prefix");
	check(document && document->firewall && document->firewall->input.rule_count == 1,
	    "  as one rule");
	if (document && document->firewall && document->firewall->input.rule_count == 1) {
		rule = &document->firewall->input.rules[0];
		check(rule->mac_count == 3 && strcmp(rule->mac[0], "00:00:00:00:00:07") == 0 &&
		    strcmp(rule->mac[1], "aa:bb:cc:*") == 0 && strcmp(rule->mac[2], "de:ad:be:*") == 0,
		    "  what was written and the list's, normalised, sorted and without repeats");
		check(rule->mac_list_count == 1 && strcmp(rule->mac_lists[0], "banned") == 0 &&
		    rule->mac_written_count == 1 && strcmp(rule->mac_written[0], "aa:bb:cc:*") == 0,
		    "  and the list's name and what was written beside it are kept");
	} else {
		check(0, "  the rule is there");
	}
	if (document) {
		ncfg_document_free(document);
	}
	/* nftables masks natively, so an accept may take a prefix too. */
	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"ours\" { mac = [\"aa:bb:cc:*\"] }\n\t}\n"
	    "\tforward { policy = \"drop\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "an accept rule may take a prefix, unlike an access point's allow list");
	if (document) {
		check(document->firewall && document->firewall->input.rules[0].mac_written_count == 0,
		    "  and with no list named, nothing is kept twice");
		ncfg_document_free(document);
	}
	refuses("firewall {\n\tinput { policy = \"accept\" }\n\tforward { policy = \"accept\" }\n"
	    "\toutput {\n\t\tpolicy = \"accept\"\n\t\tdrop \"x\" { mac = [\"aa:bb:cc:dd:ee:ff\"] }\n"
	    "\t}\n}\n", "in the output chain",
	    "a `mac` in the output chain is refused, where nothing has a sender yet");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { mac = [\"@host_list:nobody\"] }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "which no `host_list` block declares", "a firewall list nothing declares is refused");

	/* Block lists (0305): a server naming one nothing declares is refused,
	 * since a LAN that reads as filtered and is not fails silently; so is
	 * blocking where nothing forwards, and a list that holds no names. */
	refuses("interface br0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { dns_forward = true; block = [\"ads\"] }\n}\n",
	    "which no `block_list` block declares", "a block list nothing declares is refused");
	refuses("interface br0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { block = [\"ads\"] }\n}\n"
	    "block_list \"ads\" { domain = [\"ads.example\"] }\n",
	    "needs `dns_forward = true`", "  and so is blocking where nothing forwards DNS");
	refuses("interface br0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { dns_intercept = true }\n}\n",
	    "needs `dns_forward = true`", "  and so is intercepting DNS where nothing forwards it");
	refuses("block_list \"ads\" { allow = [\"ads.example\"] }\n", "a block list holds names",
	    "  and a list holding no names");
	refuses("block_list \"ads\" { file = [\"/a.txt\", \"/b.txt\"]; "
	    "url = [\"https://example.org/a.txt\"] }\n", "one for each file",
	    "  and a `url` for some of its files and not others");
	refuses("block_list \"ads\" { file = [\"/a.txt\"]; url = [\"file:///etc/shadow\"] }\n",
	    "http or https", "  and a `url` curl would read from this machine");
	refuses("block_list \"ads\" { file = [\"/a.txt\"]; url = [\"-o/etc/passwd\"] }\n",
	    "http or https", "  and one curl would read as an option");
	refuses("block_list \"ads\" { domain = [\"Ads.Example\"] }\n", "in lowercase",
	    "  and a name in capitals, which dnsmasq would match and a reader might not");
	document = compiles("interface br0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tdhcp_server { dns_forward = true; block = [\"ads\"] }\n}\n"
	    "block_list \"ads\" { file = [\"/var/lib/netcfgd/block/ads.txt\"] }\n",
	    "a forwarding server blocking a declared list compiles");
	if (document) {
		check(document->block_list_count == 1u && document->block_lists[0].file_count == 1u &&
		        document->interfaces[0].dhcp_server->block_count == 1u,
		    "  carrying the list and the server's reference to it");
		ncfg_document_free(document);
	}
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { mac = [\"nonsense\"] }\n\t}\n"
	    "\tforward { policy = \"accept\" }\n\toutput { policy = \"accept\" }\n}\n",
	    "six colon-separated octets", "and a `mac` that is not one");
}

/* ------------------------------------------------------------------------ *
 * Devices and link kinds
 * ------------------------------------------------------------------------ */

static void device_cases(void)
{
	ncfg_document_t     *document;
	const ncfg_device_t *device;

	/*
	 * **An interface name reaches the filesystem all over this tree**, and
	 * `join` with an absolute path replaces the base rather than extending it.
	 * Measured before the check existed: `device "../../etc/evil"` compiled and
	 * planned `link.create ../../etc/evil`.
	 */
	refuses("device \"../../etc/evil\" { kind = \"dummy\" }\n", "is not an interface name",
	    "a device label that is a path is refused");

	/* 10.779: the plan compares a `mac` with the kernel's lowercase text, so
	 * an uppercase one was a `link.set_mac` on every pass; and one that is not
	 * a hardware address failed only at apply. */
	document = compiles("device d0 { mac = \"02:AA:BB:CC:DD:EE\" }\n",
	    "a hardware address in capitals");
	if (document) {
		check(document->device_count == 1 && document->devices[0].mac &&
		    strcmp(document->devices[0].mac, "02:aa:bb:cc:dd:ee") == 0,
		    "  is kept as the kernel prints it");
		ncfg_document_free(document);
	}
	refuses("device d0 { mac = \"zz:zz:zz\" }\n", "not two hex digits",
	    "a `mac` that is no hardware address is refused");
	refuses("device \"abcdefghijklmnopq\" { kind = \"dummy\" }\n",
	    "at most 15 characters", "a device label too long for the kernel is refused");
	refuses("device br0 { bridge { members = [\"eth0/x\"] } }\n", "cannot contain `/`",
	    "a member that is a path is refused");
	/* The accepted list is not decoration: a rule that refused `wlan0` would
	 * satisfy every rejection above and break the machine. */
	document = compiles("interface eth0.100 { config = \"dhcp\" }\n",
	    "an interface name may contain a dot");
	if (document) {
		ncfg_document_free(document);
	}

	document = compiles("device eth1 { managed = false; on_unmanage = \"clear\" }\n",
	    "a device can say what to do when it stops being managed");
	if (document) {
		device = device_named(document, "eth1");
		check(device && !device->managed && device->on_unmanage == NCFG_ON_UNMANAGE_CLEAR,
		    "  leaving is a policy, not an action");
		ncfg_document_free(document);
	}
	refuses("device eth1 { on_unmanage = \"wombat\" }\n", "is not an `on_unmanage` policy",
	    "an unknown unmanage policy is refused");

	document = compiles("device wlan0 {\n\twifi {\n\t\tbackend = \"iwd\"\n"
	    "\t\tmac_policy = \"per_network\"\n\t\tscan_randomization = true\n"
	    "\t\tpowersave = \"off\"\n\t\tportal_check = \"http://example.com/generate_204\"\n"
	    "\t}\n}\n", "a radio's policy compiles");
	if (document) {
		device = device_named(document, "wlan0");
		/* `iwd` is accepted by the compiler and refused at use, so the
		 * diagnostic can explain the reason rather than reading as a typo. */
		check(device && device->wifi && device->wifi->backend == NCFG_WIFI_BACKEND_IWD &&
		    device->wifi->mac_policy == NCFG_MAC_POLICY_PER_NETWORK &&
		    device->wifi->scan_randomization &&
		    device->wifi->powersave == NCFG_POWERSAVE_OFF,
		    "  including the backend this build refuses at use");
		ncfg_document_free(document);
	}
	document = compiles("device wlan0 { wifi { backend = \"netcfgd\" } }\n",
	    "a radio netcfgd joins networks with itself compiles (0348)");
	if (document) {
		device = device_named(document, "wlan0");
		check(device && device->wifi && device->wifi->backend == NCFG_WIFI_BACKEND_NETCFGD,
		    "  as netcfgd's own station");
		ncfg_document_free(document);
	}
	document = compiles("device wlan0 { wifi { } }\n", "mac_policy defaults to permanent");
	if (document) {
		device = device_named(document, "wlan0");
		check(device && device->wifi &&
		    device->wifi->mac_policy == NCFG_MAC_POLICY_PERMANENT &&
		    device->wifi->portal_check == NULL && device->wifi->autoconnect,
		    "  and a device that names no url is not probed");
		ncfg_document_free(document);
	}
	document = compiles("device wlan0 { wifi { portal_check = \"none\" } }\n",
	    "a radio may be asked about no portal at all (10.1168)");
	ncfg_document_free(document);
	/* A portal works by intercepting the request, which is the one thing TLS
	 * prevents -- so an `https` probe reports no portal on exactly the networks
	 * it is for. */
	refuses("device wlan0 { wifi { portal_check = \"https://example.com/x\" } }\n",
	    "cannot use `https`", "an https portal check is refused with the reason");
	refuses("device wlan0 { wifi { portal_check = \"example.com\" } }\n",
	    "is not an `http://` URL", "a portal check that is not a URL is refused");
	refuses("device wlan0 { wifi { mac_policy = \"random\" } }\n", "is not a MAC policy",
	    "the mac_policy the example once documented is refused");

	document = compiles("device eth0 {\n\tethtool {\n\t\tautoneg = \"on\"\n\t\tgro = \"off\"\n"
	    "\t\tduplex = \"full\"\n\t\tspeed = 1000\n\t}\n}\n", "ethtool settings compile");
	if (document) {
		device = device_named(document, "eth0");
		check(device && device->link_settings &&
		    device->link_settings->autoneg == NCFG_TOGGLE_ON &&
		    device->link_settings->gro == NCFG_TOGGLE_OFF &&
		    device->link_settings->speed.value == 1000, "  even though nothing applies them");
		ncfg_document_free(document);
	}
	/* Pinned as the one document that compiled and could not round trip until
	 * 10.437: an empty `ethtool` leaves the device body empty, and such a
	 * device was written nowhere. `declared` tells the renderer the block was
	 * written, so it comes back as `device eth0 { }` and this is ordinary. */
	document = compiles("device eth0 { ethtool { } }\n",
	    "an empty ethtool block produces nothing");
	if (document) {
		device = device_named(document, "eth0");
		check(device && device->link_settings == NULL, "  rather than a structure of defaults");
		ncfg_document_free(document);
	}
	refuses("device eth0 { ethtool { gro = \"maybe\" } }\n", "is not a toggle",
	    "a toggle that is not one is refused");

	document = compiles("device wwan0 { modem { sim = [\"esim\", \"socket\"]; "
	    "apn = \"im.cxn\" } }\n", "a modem block carries the sim order and the apn");
	if (document) {
		device = device_named(document, "wwan0");
		check(device && device->modem && device->modem->sim_count == 2u &&
		    strcmp(device->modem->sim[0], "esim") == 0 &&
		    strcmp(device->modem->apn, "im.cxn") == 0, "  ordered, not a preference");
		ncfg_document_free(document);
	}
	refuses("device wwan0 { modem { sim = [\"esim\", \"esim\"] } }\n", "is listed twice",
	    "a repeated sim source is refused");
	/* These reach a helper that interpolates the APN into
	 * `AT+CGDCONT=1,"IP","<apn>"`, where a quote ends the command early. */
	refuses("device wwan0 { modem { apn = \"im.\\\"cxn\" } }\n", "quote, a backslash",
	    "an apn that would break an AT command is refused");
	/* The SIM's PIN (10.1045): a secret kept here, by name, and no other. */
	document = compiles("device wwan0 { modem { pin = \"@secret:simpin\" } }\n",
	    "a modem's PIN is a secret reference");
	if (document) {
		device = device_named(document, "wwan0");
		check(device && device->modem && device->modem->pin &&
		        device->modem->pin->provider == NCFG_SECRET_PROVIDER_FILE &&
		        strcmp(device->modem->pin->name, "simpin") == 0,
		    "  by name, kept on this machine");
		ncfg_document_free(document);
	}
	/* Roaming (10.1197): said or not said, and nothing in between. */
	document = compiles("device wwan0 { modem { roaming = false } }\n"
	    "device wwan1 { modem { apn = \"x\" } }\n", "a modem may be kept from roaming");
	if (document) {
		device = device_named(document, "wwan0");
		check(device && device->modem && device->modem->roaming.has &&
		        !device->modem->roaming.value, "  and is");
		device = device_named(document, "wwan1");
		check(device && device->modem && !device->modem->roaming.has,
		    "  and one that says nothing says nothing");
		ncfg_document_free(document);
	}
	refuses("device wwan0 { modem { roaming = \"home\" } }\n", "true",
	    "a roaming that is neither yes nor no is refused");
	refuses("device wwan0 { modem { pin = \"1234\" } }\n", "secret",
	    "a PIN written as its value is refused");
	refuses("device wwan0 { modem { pin = \"@secret:pass:sim\" } }\n", "ncfg secret get",
	    "and a PIN from another provider, which the helper cannot read");
	refuses("device wwan0 { modem { imsi = \"1234\" } }\n", "unknown modem key",
	    "an unknown modem key is refused");

	refuses("device eth0 { wombat = 1 }\n", "unknown device key",
	    "an unknown device key is refused");
	refuses("device eth0 { wombat { } }\n", "is not valid inside `device`",
	    "an unknown block inside a device is refused");
	refuses("device eth0 {\npost_up {\necho hi\n}\n}\n", "not to a device",
	    "a hook inside a device is refused");

	/* Named rather than left to "unknown interface key": an operator who wrote
	 * one had a working configuration. */
	refuses("interface eth0 { mtu = 1500 }\n", "belongs in the `device` block now",
	    "`mtu` on an interface names where it moved to");
	refuses("interface eth0 { bridge { members = \"eth1\" } }\n",
	    "belongs in the `device` block now", "and so does a `bridge` block");
	refuses("interface eth0 { ethtool { } }\n", "belongs in the `device` block now",
	    "and so does `ethtool`");
	refuses("interface eth0 { wombat = 1 }\n", "unknown interface key",
	    "an unknown interface key is refused");
}

static void kind_cases(void)
{
	ncfg_document_t     *document;
	const ncfg_device_t *device;

	/*
	 * Before this existed the `members` list was accepted and ignored: a
	 * bridge would be created empty and the apply would report success, which
	 * is the worst way for a feature to be missing.
	 */
	document = compiles("device br0 {\n\tbridge {\n\t\tmembers = [\"eth0\", \"eth1\"]\n"
	    "\t\tstp = true\n\t\tforward_delay = 4\n\t\tvlan_filtering = false\n\t}\n}\n",
	    "bridge members become masters");
	if (document) {
		device = device_named(document, "eth0");
		check(device && device->master && strcmp(device->master, "br0") == 0,
		    "  a member with no block of its own gets a device");
		device = device_named(document, "br0");
		check(device && device->kind.kind == NCFG_KIND_BRIDGE && device->kind.bridge.stp &&
		    device->kind.bridge.forward_delay.value == 4,
		    "  and the bridge parameters survive");
		ncfg_document_free(document);
	}
	/* `max_age` (10.889): kept in seconds, and refused outside the 6 to 40
	 * the kernel takes, by line rather than by an apply's errno. */
	document = compiles("device br0 {\n\tbridge {\n\t\tmembers = [\"eth0\", \"eth1\"]\n"
	    "\t\tstp = true\n\t\tmax_age = 6\n\t}\n}\n", "a bridge's max age compiles");
	if (document) {
		device = device_named(document, "br0");
		check(device && device->kind.bridge.max_age.has &&
		    device->kind.bridge.max_age.value == 6, "  and is kept in seconds");
		ncfg_document_free(document);
	}
	refuses("device br0 { bridge { members = [\"eth0\"]; max_age = 5 } }\n",
	    "6 to 40 seconds", "  and one below the kernel's floor is refused");
	refuses("device br0 { bridge { members = [\"eth0\"]; max_age = 41 } }\n",
	    "6 to 40 seconds", "  and so is one above its ceiling");
	/* A second kind block replaces the first, as the Rust's assignment does,
	 * and the first's member list has to go with it: `make SANITIZE=1 test`
	 * is what sees it if it does not. */
	document = compiles("device br0 {\n\tbridge { members = [\"eth0\"] }\n"
	    "\tbridge { members = [\"eth1\"] }\n}\n", "a second kind block compiles");
	if (document) {
		device = device_named(document, "br0");
		check(device && device->kind.kind == NCFG_KIND_BRIDGE &&
		    device->kind.bridge.member_count == 1u &&
		    strcmp(device->kind.bridge.members[0], "eth1") == 0,
		    "  and the second is the one kept");
		ncfg_document_free(document);
	}
	/* Said twice, differently. One of them is wrong and guessing which would
	 * put an interface in the wrong bridge. */
	refuses("device br0 { bridge { members = \"eth0\" } }\n"
	    "device eth0 { master = \"br1\" }\n", "has one master",
	    "a contradictory membership is refused");
	refuses("device br0 { bridge { members = \"br0\" } }\n", "lists itself as a member",
	    "a bridge that lists itself is refused");
	refuses("device br0 { bridge { wombat = 1 } }\n", "unknown bridge key",
	    "an unknown bridge key is refused");

	/*
	 * A closed set rather than the string it used to be: a string accepts
	 * `activebackup`, which the kernel rejects at apply time -- so the config
	 * compiles, the plan looks right, and the failure arrives with the
	 * interface half-built.
	 */
	document = compiles("device bond0 { bond { members = [\"eth0\"]; mode = \"802.3ad\"; "
	    "miimon = 100 } }\n", "a bonding mode is checked at compile time");
	if (document) {
		device = device_named(document, "bond0");
		check(device && device->kind.kind == NCFG_KIND_BOND &&
		    device->kind.bond.mode == NCFG_BOND_MODE_IEEE_8023AD,
		    "  and `802.3ad` is the spelling iproute2 uses");
		ncfg_document_free(document);
	}
	refuses("device bond0 { bond { members = \"eth0\"; mode = \"activebackup\" } }\n",
	    "is not a bonding mode", "a mode the kernel would reject is refused here");
	refuses("device bond0 { bond { members = \"eth0\" } }\n", "a bond needs a `mode`",
	    "a bond with no mode is refused");
	document = compiles("device bond0 { bond { members = [\"eth0\", \"wlan0\"]; "
	    "mode = \"active-backup\"; primary = \"eth0\" } }\n",
	    "a bond takes the member it prefers (10.1039)");
	if (document) {
		device = device_named(document, "bond0");
		check(device && device->kind.bond.primary &&
		    strcmp(device->kind.bond.primary, "eth0") == 0, "  and keeps its name");
		ncfg_document_free(document);
	}
	refuses("device bond0 { bond { members = [\"eth0\"]; mode = \"active-backup\"; "
	    "primary = \"eth9\" } }\n", "is not one of the bond's `members`",
	    "a primary that is not a member is refused, not recorded and ignored");
	refuses("device bond0 { bond { members = [\"eth0\", \"eth1\"]; mode = \"802.3ad\"; "
	    "primary = \"eth0\" } }\n", "only active-backup, balance-tlb and balance-alb",
	    "and one in a mode with no member in use is refused here, not by the kernel");

	document = compiles("device vlan10 { vlan { parent = \"eth0\"; id = 10 } }\n",
	    "a vlan block sets the kind");
	if (document) {
		device = device_named(document, "vlan10");
		check(device && device->kind.kind == NCFG_KIND_VLAN && device->kind.vlan.id == 10 &&
		    device->kind.vlan.protocol == NCFG_VLAN_PROTOCOL_DOT1Q,
		    "  with 802.1Q as the default protocol");
		ncfg_document_free(document);
	}
	refuses("device vlan10 { vlan { parent = \"eth0\" } }\n", "needs both `parent` and `id`",
	    "a vlan with no id is refused");

	document = compiles("device vx0 { vxlan { id = 100; parent = \"eth0\"; "
	    "local = \"192.0.2.10\"; remote = \"198.51.100.10\"; port = 4789 } }\n",
	    "vxlan compiles");
	if (document) {
		device = device_named(document, "vx0");
		check(device && device->kind.kind == NCFG_KIND_VXLAN && device->kind.vxlan.id == 100 &&
		    device->kind.vxlan.port.value == 4789, "  with its VNI and port");
		ncfg_document_free(document);
	}
	/* A VNI above 24 bits is silently truncated by the kernel, so two tunnels
	 * that look distinct in the config become one. */
	refuses("device vx0 { vxlan { id = 16777216 } }\n", "24 bits",
	    "a VNI wider than 24 bits is refused");
	refuses("device vx0 { vxlan { id = 1; local = \"192.0.2.1\"; remote = \"2001:db8::1\" } }\n",
	    "same address family", "a vxlan with mixed families is refused");
	refuses("device vx0 { vxlan { } }\n", "a vxlan needs an `id`",
	    "a vxlan with no id is refused");

	document = compiles("device veth0 { veth { peer = \"veth1\" } }\n", "veth compiles");
	if (document) {
		device = device_named(document, "veth0");
		check(device && device->kind.kind == NCFG_KIND_VETH &&
		    strcmp(device->kind.veth.peer, "veth1") == 0, "  and names both ends");
		ncfg_document_free(document);
	}
	refuses("device veth0 { veth { } }\n", "a veth needs a `peer`",
	    "a veth with no peer is refused");

	refuses("device mgmt { vrf { } }\n", "a vrf needs a `table`", "a vrf needs a table");
	document = compiles("device mgmt { vrf { table = 100 } }\n", "a vrf compiles");
	if (document) {
		device = device_named(document, "mgmt");
		check(device && device->kind.kind == NCFG_KIND_VRF && device->kind.vrf.table == 100,
		    "  with its table");
		ncfg_document_free(document);
	}

	/* An XFRM interface (0323): the id is required and the kernel refuses 0. */
	refuses("device ipsec0 { xfrm { } }\n", "needs a non-zero `if_id`",
	    "an xfrm interface needs an if_id");
	refuses("device ipsec0 { xfrm { if_id = 0 } }\n", "needs a non-zero `if_id`",
	    "  and not 0, which the kernel refuses");
	document = compiles("device ipsec0 { xfrm { if_id = 7 } }\n", "an xfrm interface compiles");
	if (document) {
		device = device_named(document, "ipsec0");
		check(device && device->kind.kind == NCFG_KIND_XFRM && device->kind.xfrm.if_id == 7,
		    "  with its if_id");
		ncfg_document_free(document);
	}
	document = compiles("device ipsec0 { xfrm { if_id = 7; report_writer = \"ipsec\" } }\n",
	    "an xfrm interface may name the account that writes its report");
	if (document) {
		device = device_named(document, "ipsec0");
		check(device && device->kind.xfrm.report_writer &&
		    strcmp(device->kind.xfrm.report_writer, "ipsec") == 0, "  and keeps it");
		ncfg_document_free(document);
	}

	document = compiles("device mv0 { macvlan { parent = \"eth0\"; mode = \"bridge\" } }\n",
	    "macvlan compiles");
	if (document) {
		device = device_named(document, "mv0");
		check(device && device->kind.macvlan.mode == NCFG_MACVLAN_MODE_BRIDGE, "  in a mode");
		ncfg_document_free(document);
	}
	refuses("device mv0 { macvlan { mode = \"bridge\" } }\n", "needs a `parent`",
	    "a macvlan with no parent is refused");

	document = compiles("device gre0 { tunnel { mode = \"gre\"; local = \"192.0.2.10\"; "
	    "remote = \"198.51.100.10\"; ttl = 64 } }\n", "a gre tunnel compiles");
	if (document) {
		device = device_named(document, "gre0");
		check(device && device->kind.kind == NCFG_KIND_TUNNEL &&
		    device->kind.tunnel.mode == NCFG_TUNNEL_KIND_GRE &&
		    device->kind.tunnel.ttl.value == 64, "  with its endpoints");
		ncfg_document_free(document);
	}
	/* There is no attribute for an underlay in geneve's netlink family and
	 * `ip` offers no `dev` for it either, so a `parent` could only ever be
	 * dropped -- and it was, silently. */
	refuses("device gv0 { tunnel { mode = \"geneve\"; parent = \"eth0\" } }\n",
	    "no underlay interface", "a geneve tunnel has no parent");
	refuses("device gv0 { tunnel { mode = \"geneve\"; local = \"192.0.2.1\" } }\n",
	    "has no `local` address", "  nor a local address, which the kernel does not take");
	/* A v6 remote on an `ipip` produces a link the kernel refuses to build,
	 * with an error naming neither. */
	refuses("device t0 { tunnel { mode = \"ipip\"; remote = \"2001:db8::1\" } }\n",
	    "outer header", "a tunnel endpoint must match its encapsulation");
	refuses("device t0 { tunnel { local = \"192.0.2.1\" } }\n", "a tunnel needs a `mode`",
	    "a tunnel with no mode is refused");
	document = compiles("device t0 { tunnel { mode = \"gre\"; remote = \"office.example.net\" } }\n",
	    "a tunnel to a host by its name compiles (10.1180)");
	if (document) {
		device = device_named(document, "t0");
		check(device && !device->kind.tunnel.remote && device->kind.tunnel.remote_name &&
		    strcmp(device->kind.tunnel.remote_name, "office.example.net") == 0, "  kept as a name");
		ncfg_document_free(document);
	}
	refuses("device t0 { tunnel { mode = \"gre\"; remote = \"192.0.2.300\" } }\n",
	    "neither an IP address nor a host name", "  and an address gone wrong is not one");
	refuses("device t0 { tunnel { mode = \"gre\"; remote = \"an office\" } }\n",
	    "neither an IP address nor a host name", "  nor is anything else");
	refuses("device t0 { tunnel { mode = \"geneve\"; remote = \"office.example.net\" } }\n",
	    "remote` is an address", "  nor a name for geneve");
	document = compiles("device ds0 { tunnel { mode = \"ds-lite\"; parent = \"wan0\" } }\n"
	    "interface wan0 { config = \"dhcp6\" }\n", "a ds-lite tunnel compiles with its uplink alone");
	if (document) {
		device = device_named(document, "ds0");
		check(device && device->kind.tunnel.mode == NCFG_TUNNEL_KIND_IP6TNL &&
		    device->kind.tunnel.ds_lite && device->kind.tunnel.remote_from &&
		    strcmp(device->kind.tunnel.remote_from, "wan0") == 0,
		    "  an ip6tnl to the gateway the uplink's lease names");
		check(document->interface_count == 2u && strcmp(document->interfaces[0].name, "ds0") == 0 &&
		    document->interfaces[0].enabled && document->interfaces[0].addressing_count == 1u &&
		    strcmp(document->interfaces[0].addressing[0].static_address.address, "192.0.0.2/29") == 0 &&
		    document->interfaces[0].route_count == 1u &&
		    strcmp(document->interfaces[0].routes[0].destination, "default") == 0,
		    "  addressed as RFC 6333 has it, with IPv4's way out through it");
		ncfg_document_free(document);
	}
	document = compiles("device ds0 { tunnel { mode = \"ds-lite\"; remote = \"2001:db8::1\" } }\n"
	    "interface ds0 { config = \"192.0.0.3/29\" }\n", "  or to a gateway given on paper");
	if (document) {
		device = device_named(document, "ds0");
		check(device && !device->kind.tunnel.remote_from && document->interface_count == 1u &&
		    document->interfaces[0].addressing_count == 1u && document->interfaces[0].route_count == 0u,
		    "    and an interface that says its own is left alone");
		ncfg_document_free(document);
	}
	refuses("device ds0 { tunnel { mode = \"ds-lite\" } }\n", "needs the provider's gateway",
	    "  but not with neither");
	document = compiles("device map0 { tunnel { mode = \"map-e\"; parent = \"wan0\" } }\n"
	    "interface wan0 { config = \"dhcp6\" }\n", "a map-e tunnel compiles with its uplink alone");
	if (document) {
		const ncfg_interface_t *own = &document->interfaces[0];

		device = device_named(document, "map0");
		check(device && device->kind.tunnel.mode == NCFG_TUNNEL_KIND_IP6TNL && device->kind.tunnel.shared &&
		    strcmp(device->kind.tunnel.shared, "map-e") == 0 && device->kind.tunnel.remote_from &&
		    strcmp(device->kind.tunnel.remote_from, "wan0") == 0, "  an ip6tnl, of that uplink's lease");
		check(document->interface_count == 2u && strcmp(own->name, "map0") == 0 &&
		    own->addressing_count == 0u && own->nat.has && own->nat.value && own->forwarding.has &&
		    own->forwarding.value && own->route_count == 1u &&
		    strcmp(own->routes[0].destination, "default") == 0,
		    "  translated, forwarding, and IPv4's way out");
		ncfg_document_free(document);
	}
	document = compiles("device map0 { tunnel { mode = \"map-e\"; parent = \"wan0\" } }\n"
	    "interface wan0 { config = \"dhcp6\" }\ninterface map0 { nat = false; routes = \"10.0.0.0/8\" }\n",
	    "  and leaves alone what its interface says");
	if (document) {
		const ncfg_interface_t *own = interface_named(document, "map0");

		check(own && !own->nat.value && own->route_count == 1u &&
		    strcmp(own->routes[0].destination, "10.0.0.0/8") == 0, "    its `nat` and its routes");
		ncfg_document_free(document);
	}
	refuses("device map0 { tunnel { mode = \"lw4o6\" } }\n", "takes `parent`", "  but not without an uplink");
	refuses("device map0 { tunnel { mode = \"map-e\"; parent = \"wan0\"; remote = \"2001:db8::1\" } }\n",
	    "takes `parent`", "  nor with an end of its own");
	refuses("device map0 { tunnel { mode = \"map-e\"; parent = \"wan0\"; rule = \"ealen=16\" } }\n",
	    "has no `ipv4prefix`", "  nor with half a rule");
	refuses("device t0 { tunnel { mode = \"gre\"; rule = \"ealen=16\" } }\n", "says nothing to another",
	    "  nor another with any");
	refuses("device map0 { tunnel { mode = \"map-e\"; parent = \"wan0\" } }\n"
	    "interface map0 { nat_address = \"192.0.2.1\" }\n", "its provider gives", "  nor an address to translate to");
	document = compiles("device clat0 { tunnel { mode = \"464xlat\"; parent = \"wan0\" } }\n"
	    "interface wan0 { config = \"slaac\" }\n", "a 464xlat tunnel compiles with its uplink");
	if (document) {
		const ncfg_interface_t *own = &document->interfaces[0];

		device = device_named(document, "clat0");
		check(device && device->kind.kind == NCFG_KIND_TUN && device->kind.tun.mode == NCFG_TUN_MODE_TUN &&
		    device->kind.tun.clat_uplink && strcmp(device->kind.tun.clat_uplink, "wan0") == 0,
		    "  a tun to the kernel, translated over that uplink");
		check(document->interface_count == 2u && strcmp(own->name, "clat0") == 0 && own->addressing_count == 1u &&
		    own->route_count == 1u && own->nat.has && own->nat.value && own->nat_family &&
		    strcmp(own->nat_family, "ipv4") == 0 && own->forwarding.has && own->forwarding.value,
		    "  with an address, a way out, and everybody made that one address");
		ncfg_document_free(document);
	}
	document = compiles("device clat0 { tunnel { mode = \"464xlat\"; parent = \"wan0\" } }\n"
	    "interface clat0 { nat = false }\n", "  and an interface that says otherwise");
	if (document) {
		check(document->interface_count == 1u && document->interfaces[0].nat.has &&
		    !document->interfaces[0].nat.value && document->interfaces[0].addressing_count == 1u,
		    "    is left at what it says");
		ncfg_document_free(document);
	}
	refuses("device clat0 { tunnel { mode = \"464xlat\" } }\n", "takes `parent`", "  not without an uplink");
	refuses("device clat0 { tunnel { mode = \"464xlat\"; parent = \"wan0\"; remote = \"192.0.2.1\" } }\n",
	    "and nothing else", "  nor with a far end");
	refuses("device clat0 { tunnel { mode = \"464xlat\"; parent = \"wan0\" } }\n"
	    "device clat1 { tunnel { mode = \"464xlat\"; parent = \"wan1\" } }\n", "a machine has one", "  nor twice");

	document = compiles("device tun0 { tun { owner = \"openvpn\" } }\n",
	    "a tun device compiles");
	if (document) {
		device = device_named(document, "tun0");
		check(device && device->kind.kind == NCFG_KIND_TUN &&
		    device->kind.tun.mode == NCFG_TUN_MODE_TUN, "  and `tap` is the other spelling");
		ncfg_document_free(document);
	}
	document = compiles("device tap0 { tap { } }\n", "a tap device compiles");
	if (document) {
		device = device_named(document, "tap0");
		check(device && device->kind.tun.mode == NCFG_TUN_MODE_TAP, "  as ethernet frames");
		ncfg_document_free(document);
	}

	document = compiles("device dummy0 { kind = \"dummy\" }\n",
	    "the kinds with no parameters are said as a key");
	if (document) {
		device = device_named(document, "dummy0");
		check(device && device->kind.kind == NCFG_KIND_DUMMY, "  `dummy` being the one");
		ncfg_document_free(document);
	}
	refuses("device d0 { kind = \"wombat\" }\n", "is not a device kind",
	    "an unknown device kind is refused");

	document = compiles("device ppp0 { pppoe { parent = \"eth0\"; username = \"u\"; "
	    "password = \"@secret:isp\" } }\n", "pppoe compiles");
	if (document) {
		device = device_named(document, "ppp0");
		check(device && device->kind.kind == NCFG_KIND_PPPOE &&
		    strcmp(device->kind.pppoe.password.name, "isp") == 0,
		    "  and the password is a reference");
		ncfg_document_free(document);
	}
	refuses("device ppp0 { pppoe { parent = \"eth0\"; username = \"u\"; "
	    "password = \"hunter2\" } }\n", "must be a secret reference",
	    "a pppoe password must be a secret");
	refuses("device ppp0 { pppoe { username = \"u\"; password = \"@secret:i\" } }\n",
	    "needs a `parent`", "a pppoe session with no parent is refused");

	/* Decision 0046: `openvpn --help` lists 253 top-level options, so netcfgd
	 * expressing the surface would be a second configuration language
	 * permanently behind the first. */
	document = compiles("device tun0 { openvpn { config = \"/etc/openvpn/w.ovpn\"; "
	    "username = \"you\"; password = \"@secret:vpn\" } }\n", "openvpn compiles");
	if (document) {
		device = device_named(document, "tun0");
		check(device && device->kind.kind == NCFG_KIND_OPENVPN &&
		    device->kind.openvpn.password != NULL, "  as a path and a login");
		ncfg_document_free(document);
	}
	/* 10.1157: a file netcfgd was sent, kept among its secrets. */
	document = compiles("device tun0 { openvpn { config = \"@secret:file:work\" } }\n",
	    "a stored .ovpn compiles");
	if (document) {
		device = device_named(document, "tun0");
		check(device && ncfg_openvpn_stored(device->kind.openvpn.config) &&
		    strcmp(device->kind.openvpn.config, "@secret:work") == 0, "  as its name");
		ncfg_document_free(document);
	}
	refuses("device tun0 { openvpn { config = \"@secret:pass:work\" } }\n",
	    "no other secret provider", "one another provider would hold is refused");
	refuses("device tun0 { openvpn { config = \"w.ovpn\" } }\n", "is not an absolute path",
	    "a relative .ovpn path is refused");
	/* OpenVPN prompts on the console for whichever is missing, and a daemon
	 * netcfgd started has no console to prompt on. */
	refuses("device tun0 { openvpn { config = \"/x.ovpn\"; username = \"you\" } }\n",
	    "or neither", "an openvpn login needs both halves");
	refuses("device tun0 { openvpn { config = \"/x.ovpn\"; cipher = \"aes\" } }\n",
	    "unknown openvpn key", "another openvpn option is refused by name");

	/* A workplace's VPN (10.1215). */
#define WORK(inside) "device vpn0 { openconnect { " inside " } }\ninterface vpn0 { config = \"reported\" }\n"
	document = compiles(WORK("server = \"vpn.example.com/staff\"; protocol = \"gp\"; username = \"you\"; "
	    "password = \"@secret:work\"; group = \"All Staff\""), "a workplace's VPN compiles");
	if (document) {
		device = device_named(document, "vpn0");
		check(device && device->kind.kind == NCFG_KIND_OPENCONNECT &&
		    strcmp(device->kind.openconnect.server, "vpn.example.com/staff") == 0 &&
		    strcmp(device->kind.openconnect.protocol, "gp") == 0 && device->kind.openconnect.password &&
		    strcmp(device->kind.openconnect.group, "All Staff") == 0, "  as it was written");
		ncfg_document_free(document);
	}
	refuses(WORK("username = \"you\"; password = \"@secret:work\""), "needs a `server`",
	    "one with no server is refused");
	refuses(WORK("server = \"http://x\"; client_cert = \"/c\""), "always reached by https", "and one by http");
	refuses(WORK("server = \"x\"; password = \"@secret:work\""), "needs the `username`",
	    "a password is somebody's");
	document = compiles(WORK("server = \"x\"; username = \"you\""), "with no password a person signs in");
	if (document) {
		device = device_named(document, "vpn0");
		check(device && ncfg_openconnect_by_person(&device->kind.openconnect), "  which the document says");
		ncfg_document_free(document);
	}
	refuses(WORK("server = \"x\"; username = \"you\"; password = \"hunter2\""), "must be a secret reference",
	    "its password is a secret's name");
	refuses(WORK("server = \"x\"; protocol = \"globalprotect\"; client_cert = \"/c\""), "`gp` (GlobalProtect)",
	    "a protocol by another name is told the right one");
	refuses(WORK("server = \"x\"; client_cert = \"c.pem\""), "needs a full path", "a certificate is a full path");
	refuses(WORK("server = \"x\"; client_cert = \"/c\"; server_pin = \"ab:cd\""), "pin-sha256:",
	    "a server's pin is openconnect's");
	refuses(WORK("server = \"x\"; client_cert = \"/c\"; script = \"/x\""), "unknown openconnect key",
	    "and no script can be named");
	refuses("device vpn0 { openconnect { server = \"x\"; client_cert = \"/c\" } }\n"
	    "interface vpn0 { config = \"null\" }\n", "needs `config = \"reported\"`",
	    "an interface that would not take its address is refused");
#undef WORK

	document = compiles("device wg0 {\n\twireguard {\n\t\tprivate_key = \"@secret:wg0\"\n"
	    "\t\tlisten_port = 51820\n\t\tpeer \"office\" {\n"
	    "\t\t\tpublic_key = \"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\"\n"
	    "\t\t\tendpoint = \"vpn.example.com:51820\"\n"
	    "\t\t\tallowed_ips = [\"10.9.0.0/24\"]\n\t\t\tkeepalive = 25\n\t\t}\n\t}\n}\n",
	    "wireguard compiles");
	if (document) {
		device = device_named(document, "wg0");
		check(device && device->kind.kind == NCFG_KIND_WIREGUARD &&
		    device->kind.wireguard.peer_count == 1u &&
		    device->kind.wireguard.listen_port.value == 51820, "  with one peer");
		ncfg_document_free(document);
	}
	refuses("device wg0 { wireguard { private_key = \"@secret:w\"; "
	    "peer \"a\" { public_key = \"nope\"; allowed_ips = \"0.0.0.0/0\" } } }\n",
	    "is not a public key", "a malformed public key is refused at compile time");
	refuses("device wg0 { wireguard { private_key = \"hunter2\" } }\n",
	    "must be a secret reference", "a wireguard private key must be a secret");
	refuses("device wg0 { wireguard { } }\n", "needs a `private_key`",
	    "a wireguard device with no key is refused");
	/* A peer with no allowed IPs receives nothing and is routed nothing. It is
	 * legal to the kernel and never what anybody meant. */
	refuses("device wg0 { wireguard { private_key = \"@secret:w\"; peer \"a\" { "
	    "public_key = \"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\" } } }\n",
	    "nothing would route to it", "a peer with no allowed_ips is refused");
	/* The key is the peer's identity, so the kernel would keep whichever came
	 * last and the other's allowed IPs would silently vanish. */
	refuses("device wg0 { wireguard { private_key = \"@secret:w\"\n"
	    "peer \"a\" { public_key = \"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\"; "
	    "allowed_ips = \"10.0.0.0/8\" }\n"
	    "peer \"b\" { public_key = \"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\"; "
	    "allowed_ips = \"10.1.0.0/16\" } } }\n", "share the public key",
	    "two peers may not share a public key");
}

/* ------------------------------------------------------------------------ *
 * Queueing and bridge VLANs
 * ------------------------------------------------------------------------ */

static void qdisc_cases(void)
{
	ncfg_document_t     *document;
	const ncfg_device_t *device;

	/* Decimal multipliers, as `tc` uses them: `kbit` is 1000 bits, not 1024. */
	document = compiles("device eth0 { qdisc { kind = \"cake\"; bandwidth = \"100mbit\" } }\n",
	    "a shaped rate is converted to bits");
	if (document) {
		device = device_named(document, "eth0");
		check(device && device->qdisc && device->qdisc->bandwidth_bits.value == 100000000,
		    "  a hundred million of them");
		ncfg_document_free(document);
	}
	/* A closed set, not an open string: a scheduler netcfgd does not build
	 * would compile and apply as something it is not. `htb` is in the set
	 * since 10.1008, with its classes; `hfsc` is not. */
	refuses("device eth0 { qdisc { kind = \"hfsc\" } }\n", "or htb with classes under it",
	    "a scheduler outside the set is refused with the ones it has");
	/* A rate on `fq_codel` is somebody expecting their line to be shaped, and
	 * silently dropping it would leave them with an unshaped uplink and a
	 * config that says otherwise. */
	refuses("device eth0 { qdisc { kind = \"fq_codel\"; bandwidth = \"10mbit\" } }\n",
	    "cannot shape to a rate", "a rate on a scheduler that cannot shape is refused");
	refuses("device eth0 { qdisc { kind = \"cake\"; bandwidth = \"wombat\" } }\n",
	    "is not a rate", "a malformed rate is reported");
	refuses("device eth0 { qdisc { kind = \"cake\"; bandwidth = \"0mbit\" } }\n",
	    "would pass nothing", "a shaped rate of zero is refused");
	refuses("device eth0 { qdisc { bandwidth = \"10mbit\" } }\n", "needs a `kind`",
	    "a qdisc block with no kind is refused");
	document = compiles("device eth0 { qdisc = \"fq_codel\" }\n",
	    "the shorthand spelling sets the scheduler");
	if (document) {
		device = device_named(document, "eth0");
		check(device && device->qdisc && device->qdisc->kind == NCFG_QDISC_FQ_CODEL,
		    "  for a scheduler that needs no parameters");
		ncfg_document_free(document);
	}

	/*
	 * The kernel cannot queue traffic on the way in, so the standard answer --
	 * and the only one -- is to redirect it onto an intermediate device, where
	 * it becomes egress and can be shaped like anything else.
	 */
	document = compiles("device eth0 { qdisc { kind = \"cake\"; "
	    "ingress_bandwidth = \"50mbit\" } }\n",
	    "ingress shaping expands into a device and a redirect");
	if (document) {
		device = device_named(document, "eth0");
		check(device && device->ingress_redirect &&
		    strcmp(device->ingress_redirect, "ifb-eth0") == 0, "  the redirect is named");
		device = device_named(document, "ifb-eth0");
		check(device && device->kind.kind == NCFG_KIND_IFB && device->qdisc &&
		    device->qdisc->ingress && device->qdisc->bandwidth_bits.value == 50000000,
		    "  and the ifb carries the rate");
		ncfg_document_free(document);
	}
	refuses("device abcdefghijkl { qdisc { kind = \"cake\"; "
	    "ingress_bandwidth = \"50mbit\" } }\n", "too long a name",
	    "an interface too long to shape arrivals on is refused");
	refuses("device eth0 { qdisc { kind = \"fq_codel\"; ingress_bandwidth = \"50mbit\" } }\n",
	    "cannot shape arriving traffic", "ingress shaping needs cake");
	/* Refused rather than merged: netcfgd would otherwise take over a device
	 * somebody else declared, and the generic duplicate check says nothing
	 * about the ingress shaping that needs the name. */
	refuses("device eth0 { qdisc { kind = \"cake\"; ingress_bandwidth = \"50mbit\" } }\n"
	    "device ifb-eth0 { kind = \"dummy\" }\n", "needs to create a device of that name",
	    "a colliding ifb name is refused");

	/* Ranges are expanded here rather than carried in the model: the kernel
	 * compresses consecutive ids on the way out and this expands them on the
	 * way in. */
	document = compiles("device eth0 { vlans = \"10 pvid untagged\n20-22\" }\n",
	    "bridge vlans compile");
	if (document) {
		device = device_named(document, "eth0");
		check(device && device->bridge_vlan_count == 4u && device->bridge_vlans[0].pvid &&
		    device->bridge_vlans[0].untagged, "  a range expands and a pvid is one");
		ncfg_document_free(document);
	}
	refuses("device eth0 { vlans = \"4095\" }\n", "is not a VLAN id",
	    "an impossible vlan id is refused");
	refuses("device eth0 { vlans = \"0\" }\n", "is not a VLAN id", "and so is zero");
	/* A PVID is where untagged ingress lands, so a range of them would mean
	 * several answers to one question. */
	refuses("device eth0 { vlans = \"10-19 pvid\" }\n", "range cannot be the pvid",
	    "a range cannot be the pvid");
	refuses("device eth0 { vlans = \"20-10\" }\n", "counts backwards",
	    "a range that counts backwards is refused");
	refuses("device eth0 { vlans = \"10 wombat\" }\n", "is not a vlan option",
	    "an unknown vlan option is refused");
}

/* ------------------------------------------------------------------------ *
 * Rules, linksets, bluetooth
 * ------------------------------------------------------------------------ */

static void rule_cases(void)
{
	ncfg_document_t *document;

	document = compiles("rule \"vpn-subnet\" {\n\tfamily = \"ipv4\"\n"
	    "\tfrom = \"192.168.50.0/24\"\n\tlookup = 100\n\tpriority = 1000\n}\n",
	    "policy routing rules compile");
	if (document) {
		check(document->rule_count == 1u && document->rules[0].priority == 1000 &&
		    document->rules[0].table.value == 100 &&
		    document->rules[0].family == NCFG_RULE_FAMILY_INET,
		    "  and `ipv4` is a spelling of `inet`");
		ncfg_document_free(document);
	}
	/* Canonicalised for the same reason an address is: `2001:0DB8::/32` was a
	 * rule torn down and reinstalled on every apply, with a window in between
	 * where it did not exist. */
	document = compiles("rule \"v6\" { family = \"ipv6\"; from = \"2001:0DB8::/32\"; "
	    "lookup = 100; priority = 100 }\n", "a rule selector is canonicalised");
	if (document) {
		check(strcmp(document->rules[0].from, "2001:db8::/32") == 0,
		    "  into the kernel's spelling");
		ncfg_document_free(document);
	}
	/* 10.779: text that is no address went through to apply, which reads an
	 * address and nothing else, and failed there after the actions before it. */
	refuses("rule \"a\" { from = \"300.1.1.1\"; lookup = 100; priority = 100 }\n",
	    "is not an address or a prefix", "a selector that is no address is refused");
	refuses("rule \"a\" { to = \"elsewhere\"; lookup = 100; priority = 100 }\n",
	    "is not an address or a prefix", "  in `to` as well");
	document = compiles("rule \"q\" { from = \"192.168.99.0/24\"; action = \"unreachable\"; "
	    "priority = 1100 }\n", "a rule can refuse traffic rather than redirect it");
	if (document) {
		check(document->rules[0].action == NCFG_RULE_ACTION_UNREACHABLE, "  by naming an action");
		ncfg_document_free(document);
	}
	/* The kernel will assign a priority, but an unnumbered rule lands wherever
	 * it puts one and two applies can produce different orders. */
	refuses("rule \"a\" { from = \"10.0.0.0/8\"; lookup = 100 }\n", "has no `priority`",
	    "a rule without a priority is refused");
	refuses("rule \"a\" { from = \"10.0.0.0/8\"; priority = 100 }\n",
	    "looks up no table and names no action", "a rule that does nothing is refused");
	refuses("rule \"a\" { fwmask = 255; lookup = 1; priority = 100 }\n",
	    "`fwmask` but no `fwmark`", "a mask without a mark is refused");
	refuses("rule \"a\" { action = \"wombat\"; priority = 100 }\n", "is not a rule action",
	    "an unknown rule action is refused");
	refuses("rule \"a\" { family = \"ipx\"; lookup = 1; priority = 1 }\n",
	    "is not an address family", "an unknown address family is refused");
	refuses("rule \"a\" { wombat = 1; lookup = 1; priority = 1 }\n", "unknown rule key",
	    "an unknown rule key is refused");
	refuses("rule { lookup = 1; priority = 1 }\n", "needs a name",
	    "a rule with no label is refused");
}

/*
 * Layer one's firewall, 0294: what the grammar refuses.
 *
 * The acceptances are `render_test`'s, which proves them through the parser
 * and the writer together. These are the refusals -- each one a thing that
 * would otherwise compile into a ruleset nobody asked for, or into a
 * transaction the kernel refuses for a reason that reads as netcfgd's fault.
 */
static void firewall_cases(void)
{
	ncfg_document_t *document;

	/* The shape works, and the model holds what the text said. */
	document = compiles("firewall {\n"
	    "\tinput { policy = \"drop\"; accept \"ssh\" { protocol = \"tcp\"; port = 22 } }\n"
	    "\tforward { policy = \"drop\" }\n"
	    "\toutput { policy = \"accept\" }\n"
	    "}\n", "a firewall block compiles");
	check(document && document->firewall, "a firewall block reaches the document");
	check(document && document->firewall &&
	    document->firewall->input.policy == NCFG_FIREWALL_POLICY_DROP &&
	    document->firewall->input.rule_count == 1u,
	    "  with its chain's policy and its one rule");
	check(document && document->firewall && document->firewall->input.rule_count == 1u &&
	    document->firewall->input.rules[0].port_count == 1u &&
	    document->firewall->input.rules[0].ports[0] == 22,
	    "  and `port = 22` taken as one port rather than refused for not being a list");
	ncfg_document_free(document);

	/* **A policy of `reject`**, which the kernel has no word for: rendering
	 * it as `drop` would be the compiler choosing somebody's posture. */
	refuses("firewall { input { policy = \"reject\" } }\n", "not a chain policy",
	    "a chain policy of reject is refused, the kernel having none");
	/* **No policy at all.** The two answers are opposite for every packet no
	 * rule matched, and a firewall whose author did not say which is not one. */
	refuses("firewall { input { accept \"ssh\" { protocol = \"tcp\"; port = 22 } } }\n",
	    "has no `policy`", "a chain with no policy is refused rather than defaulted");
	/* The name is the rule's identity (0287), so it is required... */
	refuses("firewall { input { policy = \"drop\"; accept { protocol = \"tcp\" } } }\n",
	    "needs a name", "a rule with no name is refused");
	/* ...and unique, or a red row would name a rule nobody can find. */
	refuses("firewall { input { policy = \"drop\";\n"
	    "\taccept \"ssh\" { protocol = \"tcp\"; port = 22 }\n"
	    "\tdrop \"ssh\" { protocol = \"udp\"; port = 22 } } }\n",
	    "named `ssh`", "two rules with one name in a chain are refused");
	/* A port with a protocol that has none: the kernel would refuse the
	 * transaction and name a netlink message rather than this line. */
	refuses("firewall { input { policy = \"drop\";\n"
	    "\taccept \"ping\" { protocol = \"icmp\"; port = 22 } } }\n",
	    "no protocol that has them",
	    "a port on a protocol without ports is refused at compile time");
	refuses("firewall { input { policy = \"drop\";\n"
	    "\taccept \"anything\" { port = 22 } } }\n",
	    "no protocol that has them",
	    "  and so is one with no protocol named at all");
	/* The four words `ct state` takes, and nothing else. */
	refuses("firewall { input { policy = \"drop\";\n"
	    "\taccept \"back\" { state = [\"established\", \"releated\"] } } }\n",
	    "not a connection state", "a misspelled connection state is refused");
	/* The hooks netcfgd owns, named so a typo does not become silence. Since
	 * 0346 prerouting and postrouting are among them. */
	refuses("firewall { ingress { policy = \"drop\" } }\n", "not a firewall chain",
	    "a chain netcfgd does not own is refused");
	refuses("firewall { input { policy = \"drop\"; mangle \"x\" { } } }\n",
	    "not a firewall action", "an action that is not one of the three is refused");
	refuses("firewall { policy = \"drop\" }\n", "not valid directly inside `firewall`",
	    "a key at the top of `firewall` is refused, the chains being where they go");
	/*
	 * **One ruleset, and the merge pass is what enforces it** -- measured,
	 * not assumed: the lowerer's own check for this turned out unreachable,
	 * and the sentence a reader gets is the language's, which names the first
	 * block's line and offers `override`. Asserted here so that a change to
	 * the merge pass shows up as this case rather than as two interleaved
	 * rulesets.
	 */
	refuses("firewall { input { policy = \"drop\" } }\n"
	    "firewall { input { policy = \"accept\" } }\n",
	    "already defined",
	    "a second firewall block is refused by the merge pass, before lowering");
	refuses("firewall {\n"
	    "\tinput { policy = \"drop\" }\n"
	    "\tinput { policy = \"accept\" }\n"
	    "}\n",
	    "a second `input` chain",
	    "and a second chain of one name is refused by the lowerer");
	refuses("firewall { input { policy = \"drop\";\n"
	    "\taccept \"ssh\" { protocol = \"tcp\"; port = 70000 } } }\n",
	    "is not a port", "a port outside the kernel's range is refused");
	refuses("firewall { input { policy = \"drop\";\n"
	    "\taccept \"ssh\" { wombat = 1 } } }\n",
	    "not a firewall rule key", "an unknown rule key is refused, and named");
}

static void linkset_cases(void)
{
	ncfg_document_t *document;

	document = compiles("interface eth0 { config = \"dhcp\"; preference = 100 }\n"
	    "interface wwan0 { config = \"dhcp\"; preference = 700 }\n"
	    "network \"office\" { wifi { psk = \"@secret:o\" }; config = \"dhcp\" }\n"
	    "linkset \"uplink\" { members = [\"eth0\", \"office\", \"wwan0\"] }\n",
	    "a linkset names links that have to exist");
	if (document) {
		check(document->linkset_count == 1u && document->linksets[0].member_count == 3u &&
		    strcmp(document->linksets[0].members[0], "eth0") == 0,
		    "  and the order is the ranking, so nothing sorts it");
		ncfg_document_free(document);
	}
	/* An `uplink` naming an interface this configuration does not describe
	 * answers "disconnected" for ever with nothing saying why. */
	refuses("linkset \"uplink\" { members = [\"eth0\"] }\n",
	    "which this configuration does not describe", "a member that resolves to nothing");
	refuses("linkset \"uplink\" { members = [] }\n", "has no members",
	    "a linkset with no members is refused");
	refuses("interface eth0 { config = \"dhcp\" }\n"
	    "linkset \"eth0\" { members = [\"eth0\"] }\n", "already the name of a link",
	    "a linkset may not share a name with a link");
	refuses("interface eth0 { config = \"dhcp\" }\n"
	    "linkset \"a\" { members = [\"eth0\", \"eth0\"] }\n", "is listed twice",
	    "a member said twice is refused rather than deduplicated");
	refuses("interface eth0 { config = \"dhcp\" }\n"
	    "linkset \"a\" { members = [\"b\"] }\n"
	    "linkset \"b\" { members = [\"a\"] }\n", "contains itself",
	    "a linkset that contains itself through another is refused");
	refuses("linkset \"a\" { wombat = 1 }\n", "is not a `linkset` setting",
	    "an unknown linkset key is refused");
	/* A set composes into another set, which is what makes the group a link in
	 * its own right. */
	document = compiles("interface eth0 { config = \"dhcp\" }\n"
	    "interface eth1 { config = \"dhcp\" }\n"
	    "linkset \"wired\" { members = [\"eth0\", \"eth1\"] }\n"
	    "linkset \"uplink\" { members = [\"wired\"] }\n",
	    "a linkset composes but does not contain itself");
	if (document) {
		ncfg_document_free(document);
	}
}

static void bluetooth_cases(void)
{
	ncfg_document_t *document;

	document = compiles("bluetooth \"headphones\" {\n\taddress = \"aa:bb:cc:dd:ee:ff\"\n"
	    "\tprofile = \"a2dp-sink\"\n}\n", "a bluetooth device compiles");
	if (document) {
		/* Uppercased rather than accepted as written, because the same address
		 * in two cases is two strings to everything downstream. BlueZ prints
		 * uppercase. */
		check(document->bluetooth_count == 1u &&
		    strcmp(document->bluetooth[0].address, "AA:BB:CC:DD:EE:FF") == 0 &&
		    document->bluetooth[0].profile == NCFG_BLUETOOTH_PROFILE_A2DP_SINK &&
		    document->bluetooth[0].autoconnect, "  uppercased, and autoconnect by default");
		ncfg_document_free(document);
	}
	/* **Kebab-cased, and the only set here that is.** The rest of the language
	 * spells its words with underscores. */
	refuses("bluetooth \"h\" { address = \"AA:BB:CC:DD:EE:FF\"; profile = \"a2dp_sink\" }\n",
	    "is not a Bluetooth profile", "the underscored spelling of a profile is refused");
	refuses("bluetooth \"h\" { address = \"AA-BB-CC-DD-EE-FF\"; profile = \"hfp\" }\n",
	    "is not a Bluetooth address", "a dashed address is refused by the language");
	refuses("bluetooth \"h\" { profile = \"hfp\" }\n", "names no address",
	    "a bluetooth device needs an address");
	refuses("bluetooth \"h\" { address = \"AA:BB:CC:DD:EE:FF\" }\n", "names no profile",
	    "and a profile");
	refuses("bluetooth \"h\" { address = \"AA:BB:CC:DD:EE:FF\"; profile = \"hfp\"; "
	    "paired = true }\n", "unknown bluetooth key", "an unknown bluetooth key is refused");
}

/* ------------------------------------------------------------------------ *
 * Interfaces: hooks, probes, dot1x, advertise
 * ------------------------------------------------------------------------ */

static void interface_cases(void)
{
	ncfg_document_t        *document;
	const ncfg_interface_t *interface;

	/*
	 * A hook body ends at the first line that is nothing but a closing brace,
	 * and braces inside the shell DO matter, because netcfgd does not parse
	 * what is in a hook and so cannot tell your braces from its own.
	 */
	document = compiles("interface eth0 {\n\tconfig = \"dhcp\"\n\tpost_up {\n"
	    "greet() { echo hello; }\ngreet\n}\n}\n", "a hook body survives braces in the shell");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->hook_count == 1u &&
		    interface->hooks[0].phase == NCFG_HOOK_PHASE_POST_UP, "  as one post_up hook");
		check(hooks_seen.count == 1 && strstr(hooks_seen.bodies[0], "greet() { echo hello; }"),
		    "  and the sink is handed the shell unchanged");
		ncfg_document_free(document);
	}

	/* Six are written bare and five only after `on`. */
	document = compiles("interface eth0 {\n\tconfig = \"dhcp\"\n"
	    "\ton carrier {\ntrue\n}\n\ton drift {\ntrue\n}\n}\n",
	    "`on` names the remaining phases");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->hook_count == 2u, "  both of them");
		ncfg_document_free(document);
	}

	/* Refusing loudly beats silently dropping the hooks and producing a
	 * document that describes a system nobody asked for. */
	{
		fixture_t file = { "netcfgd.conf",
			"interface eth0 { config = \"dhcp\"\npost_up {\ntrue\n}\n}\n" };
		ncfg_document_t *refused = build(&file, 1u, ncfg_hook_sink_refusing());

		check(refused == NULL && strstr(said, "cannot accept hooks") != NULL,
		    "a sink that will not carry hooks refuses loudly");
		ncfg_document_free(refused);
	}
	refuses("interface eth0 { config = \"dhcp\"\nwombat { key = 1 }\n}\n",
	    "is not valid inside `interface`", "an unknown block inside an interface is refused");

	document = compiles("interface eth0 {\n\tconfig = \"dhcp\"\n\tprobe {\n"
	    "\t\tcommand = \"/usr/share/netcfgd/probe/default\"\n\t\targs = [\"eth0\"]\n"
	    "\t\tinterval = 30\n\t\tdown_after = 3\n\t\tup_after = 2\n\t\thold_down = 60\n"
	    "\t}\n}\n", "a probe compiles");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->probe && interface->probe->arg_count == 1u &&
		    ncfg_probe_down_after(interface->probe) == 3 &&
		    ncfg_probe_require_lease(interface->probe),
		    "  and `require_lease` is on unless turned off");
		/* Written is kept apart from defaulted (10.767): `down_after = 3` was
		 * said, and `timeout` and `require_lease` were not. */
		check(interface && interface->probe && interface->probe->down_after.has &&
		    interface->probe->interval.has && !interface->probe->timeout.has &&
		    !interface->probe->require_lease.has,
		    "  a value written is recorded as written, and one left out as left out");
		ncfg_document_free(document);
	}
	/* A probe runs as root, so it is named by path and not found on PATH. */
	refuses("interface eth0 { config = \"dhcp\"; probe { command = \"ping\" } }\n",
	    "is not an absolute path", "a probe command must be absolute");
	/* A zero count would mean "change my mind on no evidence". */
	refuses("interface eth0 { config = \"dhcp\"; probe { command = \"/bin/true\"; "
	    "up_after = 0 } }\n", "at least 1", "a zero result count is refused");
	refuses("interface eth0 { config = \"dhcp\"; probe { command = \"/bin/true\"; "
	    "wombat = 1 } }\n", "is not valid inside `probe`", "an unknown probe key is refused");

	/*
	 * A token is an interface identifier, so the prefix bits must be zero. The
	 * kernel accepts a full address and silently uses only the host part,
	 * which means a config that looks like it pins a whole address quietly
	 * pins half of one.
	 */
	document = compiles("interface eth0 { config = \"slaac\"; ipv6_token = \"::10\" }\n",
	    "an ipv6 token compiles");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->ipv6_token &&
		    strcmp(interface->ipv6_token, "::10") == 0, "  as the host part only");
		ncfg_document_free(document);
	}
	refuses("interface eth0 { config = \"slaac\"; ipv6_token = \"2001:db8::5\" }\n",
	    "bits set in the prefix half", "an ipv6 token must be host bits only");
	refuses("interface eth0 { config = \"slaac\"; ipv6_token = \"10.0.0.1\" }\n",
	    "is not an IPv6 address", "an ipv4 token is refused");

	/*
	 * Decision 0008 puts 802.1X on the interface rather than inside a wifi
	 * profile, because port-based access control predates radios and nesting
	 * it under an SSID made the wired case inexpressible.
	 */
	document = compiles("interface eth0 {\n\tconfig = \"dhcp\"\n\tdot1x {\n"
	    "\t\teap = \"tls\"\n\t\tidentity = \"host/machine.corp\"\n"
	    "\t\tca_cert = \"/etc/ssl/corp.pem\"\n\t}\n}\n", "a wired port can carry dot1x");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->dot1x &&
		    interface->dot1x->method == NCFG_EAP_METHOD_TLS, "  as an EAP configuration");
		ncfg_document_free(document);
	}
	refuses("interface eth0 { config = \"dhcp\"; dot1x { psk = \"@secret:x\" } }\n",
	    "means nothing on a wired port", "wireless-only keys are refused on a wired port");
	refuses("interface eth0 { config = \"dhcp\"; dot1x { identity = \"a\" } }\n",
	    "needs an `eap` method", "dot1x without a method is refused");

	/* The prefix is a reference for the same reason the address was: no config
	 * file could contain a block an ISP has not handed out yet. */
	document = compiles("interface lan0 {\n\tconfig = \"192.168.1.1/24\"\n\tadvertise {\n"
	    "\t\tbackend = \"radvd\"\n\t\tprefixes = [\"@pd:wan0/1\"]\n\t\tlifetime = 1800\n"
	    "\t}\n}\n", "an interface can advertise a delegated prefix");
	if (document) {
		interface = interface_named(document, "lan0");
		check(interface && interface->advertise && interface->advertise->prefix_count == 1u &&
		    strcmp(interface->advertise->prefixes[0].source, "wan0") == 0 &&
		    interface->advertise->prefixes[0].subnet == 1, "  naming a subnet of it");
		check(interface && interface->advertise->dns,
		    "  and `dns` defaults to true rather than false");
		ncfg_document_free(document);
	}
	/* The machine's country, which is `global` because the domain is one per
	 * kernel (0296). Uppercased as an access point's is. */
	document = compiles("global { regdom = \"de\" }\n", "a machine's country compiles");
	if (document) {
		check(document->globals.regdom && strcmp(document->globals.regdom, "DE") == 0,
		    "  and is held uppercased");
		ncfg_document_free(document);
	}
	refuses("global { regdom = \"Deutschland\" }\n", "is not a regulatory domain",
	    "a country that is not two letters is refused");

	/* A second block replaces the first, as the Rust's assignment does. The
	 * first used to be freed as a struct and its prefixes leaked with their
	 * names: `make SANITIZE=1 test` is what sees that. */
	document = compiles("interface lan0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tadvertise { prefixes = [\"@pd:wan0\"]; backend = \"radvd\" }\n"
	    "\tadvertise { prefixes = [\"@pd:wan1\"] }\n}\n",
	    "a second advertise block compiles");
	if (document) {
		interface = interface_named(document, "lan0");
		check(interface && interface->advertise && interface->advertise->prefix_count == 1u &&
		    strcmp(interface->advertise->prefixes[0].source, "wan1") == 0,
		    "  and the second is the one kept");
		ncfg_document_free(document);
	}
	/* A prefix the file knows (0304): a /64 the interface is on. */
	document = compiles("interface lan0 {\n\tconfig = [\"192.168.1.1/24\", \"fd00:7::1/64\"]\n"
	    "\tadvertise { prefixes = [\"fd00:7::/64\", \"@pd:wan0\"] }\n}\n",
	    "an interface can advertise a static prefix beside a delegated one");
	if (document) {
		interface = interface_named(document, "lan0");
		check(interface && interface->advertise &&
		        interface->advertise->static_prefix_count == 1u &&
		        strcmp(interface->advertise->static_prefixes[0], "fd00:7::/64") == 0 &&
		        interface->advertise->prefix_count == 1u,
		    "  each kept as itself");
		ncfg_document_free(document);
	}
	refuses("interface lan0 { advertise { prefixes = [\"2001:db8::/64\"] } }\n",
	    "holds no address in it", "a static prefix the interface is not on is refused");
	refuses("interface lan0 {\n\tconfig = \"2001:db8::1/56\"\n"
	    "\tadvertise { prefixes = [\"2001:db8::/56\"] }\n}\n",
	    "is not a prefix to advertise", "  and so is one that is not a /64");
	refuses("interface lan0 {\n\tconfig = \"2001:db8::1/64\"\n"
	    "\tadvertise { prefixes = [\"2001:db8::1/64\"] }\n}\n",
	    "is not a prefix to advertise", "  and one written as an address, not the network");
	refuses("interface lan0 { advertise { managed = true } }\n",
	    "needs a prefix to advertise", "an advertise block needs something to advertise");
	refuses("interface lan0 { advertise { prefixes = [\"@pd:w\"]; backend = \"wombat\" } }\n",
	    "router advertisement backend", "an unknown advertise backend is refused");

	document = compiles("interface eth0 {\n\tconfig = \"dhcp\"\n\tenabled = true\n"
	    "\tpreference = 100\n\tforwarding = true\n\tnat = true\n\ton_drift = \"ignore\"\n"
	    "\tguard = \"nfs root\"\n}\n", "the rest of an interface compiles");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->preference.value == 100 &&
		    interface->forwarding.has && interface->forwarding.value &&
		    interface->nat.has && interface->on_drift.has &&
		    interface->on_drift.value == NCFG_DRIFT_POLICY_IGNORE,
		    "  and absent is different from false throughout");
		/* The reason is a string rather than a flag because the refusal text is
		 * the whole value: "eth0 is critical" sends the reader looking. */
		check(interface && interface->guard &&
		    strcmp(interface->guard->reason, "nfs root") == 0, "  a guard carries its reason");
		ncfg_document_free(document);
	}
}

/* ------------------------------------------------------------------------ *
 * The example file, which is the acceptance test
 * ------------------------------------------------------------------------ */

#define EXAMPLE_PATH "../doc/netcfgd.conf.example"

/*
 * The blocks in the example that are expected NOT to compile alone, named
 * rather than skipped by pattern so that a fourth joining them is a failure.
 *
 *   - `override interface` needs the block it overrides.
 *   - one `interface eth0` carries a per-interface `dns` scope with routing
 *     domains, which needs the `global` block whose `dns_mode` can express
 *     them; alone it compiles against the default mode `none` and is refused.
 *   - the `linkset` names the links it chooses between, and a member that
 *     resolves to nothing is refused on purpose.
 *   - the `access_point "Family"` names a `host_list`, and a list nothing
 *     declares is refused on purpose (10.591).
 *   - the `interface "br0"` applying a block list names it, for the same
 *     reason (0305).
 *   - the `global` turning UPnP on names its LAN and its uplink, and an
 *     uplink with no `interface` block is refused on purpose (0310).
 *   - the `access_point "Office"` mapping a RADIUS VLAN names the bridge the
 *     VLAN goes to, and a bridge nothing declares is refused on purpose
 *     (10.950): hostapd would make it, and nothing would address it.
 *   - `cable_and_wifi` is expanded against a cable and a radio, and refused
 *     where there are none (10.1040); `cable_and_wifi_is_one_word` and the
 *     shipped profiles compile it over a laptop.
 *   - the `firewall` choosing htb classes names the device whose tree they
 *     are in, declared in the block above it, and a class no tree has is
 *     refused on purpose (10.1008).
 *
 *   - the `interface wg0` with `away_from` is a tunnel's by the `device`
 *     block above it, and only a tunnel takes one (10.1186).
 *
 *   - `translation` joins an interface, and one that is not there is refused
 *     (10.1066); `translation_cases` compiles it beside one.
 *
 *   - `mdns_between` names two networks, and one with no `interface` block is
 *     refused on purpose (10.1176).
 *   - `iptv` names an uplink and a LAN, likewise (10.1178), and `ipv6_relay` (10.1179).
 *
 * All thirteen are correct as documentation and meaningless in isolation. A gate
 * that silently tolerated "anything that does not compile" would tolerate the
 * next real error too. `tool/example_gate.py` keeps the same list.
 */
static const char *const expected_incomplete[] = {
	"override interface eth0 {",
	"interface eth0 {\n\tconfig = \"dhcp\"\n\tdns {",
	"linkset \"uplink\" {",
	"access_point \"Family\" {",
	/* Parenthesised, which is how clang is told a joined literal is meant. */
	("interface \"br0\" {\n\tconfig = \"192.168.1.1/24\"\n\tdhcp_server {\n"
	 "\t\tdns_forward = true\n"),
	"global {\n\tupnp {",
	/* The RADIUS VLAN's bridge, declared in the blocks above it (10.950). */
	("access_point \"Office\" {\n\tdevice = \"wlan0\"\n\twifi {\n\t\tradius {\n"
	 "\t\t\tserver = \"192.0.2.5\"\n\t\t\tsecret = \"@secret:office-radius\"\n\t\t\tvlan"),
	/* The htb classes' device, declared in the block above it (10.1008). */
	"firewall {\n\tpostrouting {\n\t\tpolicy = \"accept\"\n\t\tcontinue \"sip\"",
	"global {\n\tcable_and_wifi = \"switch\"",
	/* A tunnel by its `device` block, above it (10.1186). */
	"interface wg0 {\n\tconfig    = \"10.9.0.2/24\"\n\taway_from",
	/* The networks each names, every one an `interface` block's (10.1176, 10.1178). */
	"global {\n\tiptv {",
	"global {\n\tipv6_relay {",
	"global {\n\tmdns_between = [",
	/* Its interface and its firewall are the blocks above it (10.1066). */
	"translation \"wan0\" {",
};

/* Every top-level block head this build accepts. The example calls itself
 * "every feature, with the syntax to use it", and a block that is missing
 * entirely is invisible to a gate that only compiles what is there --
 * `bluetooth` was in the language from 0149 and in that file never. */
static const char *const block_heads[] = { "global", "interface", "device", "network",
	"access_point", "rule", "linkset", "bluetooth", "host_list", "translation" };

static char *read_example(size_t *length_out)
{
	FILE  *handle = fopen(EXAMPLE_PATH, "rb");
	char  *text;
	long   size;
	size_t got;

	if (!handle) {
		return NULL;
	}
	if (fseek(handle, 0, SEEK_END) != 0 || (size = ftell(handle)) < 0) {
		(void)fclose(handle);
		return NULL;
	}
	rewind(handle);
	text = malloc((size_t)size + 1u);
	if (!text) {
		(void)fclose(handle);
		return NULL;
	}
	got = fread(text, 1u, (size_t)size, handle);
	(void)fclose(handle);
	text[got] = '\0';
	*length_out = got;
	return text;
}

/* Whether a line, minus its leading `#`, ends a statement with `{` once
 * trailing whitespace is gone. This is `example_gate.py`'s `body.strip()
 * .endswith("{")`, byte for byte. */
static int opens_block(const char *body, size_t length)
{
	while (length > 0 && (body[length - 1u] == ' ' || body[length - 1u] == '\t' ||
	    body[length - 1u] == '\r')) {
		length--;
	}
	return length > 0 && body[length - 1u] == '{';
}

static int brace_delta(const char *body, size_t length)
{
	int    delta = 0;
	size_t i;

	for (i = 0; i < length; i++) {
		if (body[i] == '{') {
			delta++;
		} else if (body[i] == '}') {
			delta--;
		}
	}
	return delta;
}

/*
 * A mutated copy of one example block, and the counters a run reports.
 *
 * **What a mutation is for.** The example blocks are each correct, so asking
 * them to round trip exercises the renderer over the fields their authors
 * wrote. A mutation reaches the combinations nobody wrote: a number changed, a
 * boolean flipped, a line removed. Most mutations produce something that does
 * not compile, which is fine -- the property asserted is "compiles and round
 * trips, or does not compile", and the only failure is a document that
 * compiles and cannot be written back.
 *
 * **Deterministic, so a failure reproduces.** One xorshift seeded from a
 * constant, not from the clock. A case that fails here fails again on the next
 * run with the same mutation, which a random seed would not give.
 *
 * **Bounded by construction.** `MUTATIONS_PER_BLOCK` applications per block and
 * nothing recursive, so the worst case is that constant times the block count.
 * Measured at 73 microseconds per round trip, so the whole sweep is under a
 * second -- `running-code.md` asks what makes it stop, and it is a `for`.
 */
#define MUTATIONS_PER_BLOCK 120u

static uint32_t mutate_state = 0x9e3779b9u;

static uint32_t mutate_next(void)
{
	mutate_state ^= mutate_state << 13;
	mutate_state ^= mutate_state >> 17;
	mutate_state ^= mutate_state << 5;
	return mutate_state;
}

/* One mutation of `source` into `out`. Returns 0 where it would not fit, which
 * is a skip rather than a failure. */
static int mutate_block(const char *source, char *out, size_t out_size)
{
	size_t length = strlen(source);
	size_t at;

	if (length == 0u || length + 2u >= out_size) {
		return 0;
	}
	memcpy(out, source, length + 1u);
	at = mutate_next() % length;
	switch (mutate_next() % 5u) {
	case 0:
		/* A digit becomes another digit, which is how a value lands outside
		 * what its key accepts without changing the shape of the text. */
		if (out[at] >= '0' && out[at] <= '9') {
			out[at] = (char)('0' + (int)(mutate_next() % 10u));
		}
		break;
	case 1:
		/* A boolean flips, which is the case `require_lease` was. */
		if (strstr(out, "true")) {
			char *found = strstr(out, "true");

			memcpy(found, "fals", 4u);
			memmove(found + 4, found + 4, strlen(found + 4) + 1u);
			found[4] = 'e';
		} else if (strstr(out, "false")) {
			char *found = strstr(out, "false");

			memcpy(found, "true", 4u);
			memmove(found + 4, found + 5, strlen(found + 5) + 1u);
		}
		break;
	case 2: {
		/* A line goes, which is how a required key goes missing and how an
		 * optional one stops being set. */
		char *line = out + at;
		char *start = line;
		char *end = strchr(line, '\n');

		while (start > out && start[-1] != '\n') {
			start--;
		}
		if (end) {
			memmove(start, end + 1, strlen(end + 1) + 1u);
		} else {
			*start = '\0';
		}
		break;
	}
	case 3:
		/* Truncated, which leaves an unclosed block most of the time and
		 * occasionally a shorter valid one. */
		out[at] = '\0';
		break;
	default:
		/* A character goes, which reaches the lexer rather than the keys. */
		memmove(out + at, out + at + 1, strlen(out + at + 1) + 1u);
		break;
	}
	return out[0] != '\0';
}

/*
 * **The pinned baseline is gone because it reached zero.**
 *
 * The string half of the sweep below found fifteen constraints the language
 * applied and the renderer did not, and carried them as a pinned list keyed on
 * the compiler's reason -- so the set could not grow while they were cleared
 * one batch at a time. All fifteen are guarded now, so a fault is a fault again
 * and nothing is waived.
 *
 * Kept as a note rather than as an empty table, which C has no spelling for.
 * If a batch of findings ever needs landing again, the shape to bring back is:
 * pin on the compiler's REASON and not on the JSON key -- a key is shared, and
 * a pin on `name` would have masked the device-name guard -- and assert that
 * every pin still fires, which is what reported four of the fifteen as fixed
 * before anybody thought to look.
 */

/*
 * Every numeric leaf of a document, taken to an extreme.
 *
 * **What this asks that nothing else did.** `mutate_block` mutates the
 * configuration TEXT, so every document it produces came from compiling -- and
 * a document that came from compiling cannot hold a value the compiler
 * refuses. The documents `ncfg profile save` renders did not all come from
 * compiling: a profile or a state file is read back through
 * `ncfg_document_read`, whose ranges are the field tables' and are wider than
 * the language in several places. So the property here is the one the text-side
 * sweep structurally cannot reach:
 *
 *   a document the reader accepts is REFUSED BY NAME or ROUND TRIPS.
 *
 * "Renders, and then does not recompile" is the fault -- a profile written and
 * then rejected by the program that wrote it, which `profile_save` turns into
 * "a fault in the snapshot... please report it" after rolling the write back.
 *
 * **It found two constraints that reading the lowering had missed.** Six had
 * been enumerated by grepping its diagnostics for wordings like "at least" and
 * "must be"; `roam`'s two say "is not a signal strength" and "cannot be longer
 * than", so the grep could not see them and the enumeration was declared
 * complete while they were open. A count inherits its detector.
 *
 * Bounded: the leaves of one document, twice each, no recursion. The scan is
 * one pass over the canonical form, which is pretty-printed, so a leaf is
 * `": "` and then a digit or a minus.
 */
static void numeric_extremes(const ncfg_document_t *document, size_t line, size_t *checked,
    size_t *refused, size_t *faults)
{
	static const char *const numbers[] = { "0", "99999" };
	/* A string the language will not take: one with whitespace in it, an empty
	 * one, and one too long for a link name. The members' own type is
	 * `NCFG_F_STR`, which carries no shape, so the reader accepts all three and
	 * the question is whether the renderer notices. They are quoted here as
	 * they go into JSON. */
	static const char *const strings[] = {
		"\"a b\"", "\"\"",
		"\"0123456789012345678901234567890123456789012345678901234567890123\"",
		/* **Delimiters, because the renderer writes composite strings.**
		 * `@secret:<provider>:<name>`, `@pd:<source>/<subnet>=<suffix>` and a
		 * route's word-split phrase each carry a separator, and a value holding
		 * one comes back meaning something else rather than failing -- a `via` of
		 * `192.0.2.1 metric 9` is a route with a metric nobody wrote. Whitespace
		 * alone could not find those: the first three strings above missed every
		 * one. */
		"\"a:b\"", "\"a/b=c\""
	};
	ncfg_buf_t  canonical;
	const char *text;
	size_t      at;
	char        message[NCFG_ERROR_MAX];

	ncfg_buf_init(&canonical, 0);
	message[0] = '\0';
	if (!ncfg_document_write_canonical((ncfg_document_t *)document, &canonical, message,
	    sizeof(message))) {
		ncfg_buf_free(&canonical);
		return;
	}
	text = ncfg_buf_text(&canonical);
	for (at = 0; text[at] != '\0'; at++) {
		size_t start;
		size_t end;
		size_t which;

		if (text[at] != '"' || text[at + 1u] != ':' || text[at + 2u] != ' ') {
			continue;
		}
		const char *const *extremes;
		size_t             count;

		start = at + 3u;
		if (text[start] == '-' || (text[start] >= '0' && text[start] <= '9')) {
			extremes = numbers;
			count = sizeof(numbers) / sizeof(numbers[0]);
		} else if (text[start] == '"') {
			extremes = strings;
			count = sizeof(strings) / sizeof(strings[0]);
		} else {
			continue;
		}
		/* The document's own format, which the renderer never writes: mutating it
		 * tests the schema check rather than this property. */
		if (at >= 7u && (strncmp(text + at - 5u, "major", 5u) == 0
		    || strncmp(text + at - 5u, "minor", 5u) == 0)) {
			continue;
		}
		if (extremes == strings) {
			/* The writer escapes what it puts in a string, so the first
			 * unescaped quote ends it. */
			end = start + 1u;
			while (text[end] != '\0' && text[end] != '"') {
				end += (text[end] == '\\' && text[end + 1u] != '\0') ? 2u : 1u;
			}
			if (text[end] != '"') {
				continue;
			}
			end++;
		} else {
			end = start + (text[start] == '-' ? 1u : 0u);
			while (text[end] >= '0' && text[end] <= '9') {
				end++;
			}
		}
		for (which = 0; which < count; which++) {
			ncfg_buf_t       variant;
			ncfg_document_t *other;
			char             why[NCFG_ERROR_MAX];

			if ((size_t)(end - start) == strlen(extremes[which])
			    && strncmp(text + start, extremes[which], end - start) == 0) {
				continue;
			}
			ncfg_buf_init(&variant, 0);
			ncfg_buf_add(&variant, text, start);
			ncfg_buf_add_text(&variant, extremes[which]);
			ncfg_buf_add_text(&variant, text + end);
			message[0] = '\0';
			other = ncfg_document_read(ncfg_buf_text(&variant), variant.length, message,
			    sizeof(message));
			ncfg_buf_free(&variant);
			/* **Sorted again, as document_compare.c says a document from
			 * anywhere but the compiler is owed.** A name taken to an extreme
			 * moves its element in a list sorted by name -- the first block
			 * with two of them, a `unifi` block's access points (10.1114), met
			 * it -- and the recompile is sorted, so an unsorted original would
			 * read as a renderer fault that is only an order. */
			if (other) {
				ncfg_document_canonicalize(other);
			}
			if (!other) {
				/* Outside the field's own range, so not a document at all. */
				continue;
			}
			(*checked)++;
			why[0] = '\0';
			if (ncfg_config_round_trips(other, why, sizeof(why))) {
				ncfg_document_free(other);
				continue;
			}
			if (strncmp(why, "it cannot be rendered at all", 28u) == 0) {
				(*refused)++;
				ncfg_document_free(other);
				continue;
			}
			printf("%s:%zu: a document with %.*s = %s renders and will not recompile\n",
			    EXAMPLE_PATH, line, (int)(at + 1u - (at >= 24u ? at - 24u : 0u)),
			    text + (at >= 24u ? at - 24u : 0u), extremes[which]);
			printf("    %s\n", why);
			(*faults)++;
			ncfg_document_free(other);
		}
	}
	ncfg_buf_free(&canonical);
}

/*
 * `cable_and_wifi` (10.1040): one word a shipped profile can say, expanded
 * against the document. Each case goes through `compiles`, which also renders
 * the result and recompiles it -- the word is consumed, so what is written
 * back has to be the expansion itself.
 */
#define LAPTOP \
	"interface eth0 {\n\tconfig = \"dhcp\"\n\tpreference = 100\n}\n" \
	"device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n" \
	"interface wlan0 {\n\tconfig = \"dhcp\"\n}\n"

static void cable_and_wifi_is_one_word(void)
{
	ncfg_document_t        *document;
	const ncfg_device_t    *device;
	const ncfg_interface_t *interface;

	document = compiles(LAPTOP "global { cable_and_wifi = \"switch\" }\n",
	    "`cable_and_wifi = \"switch\"` groups the cable and the radio (10.1040)");
	if (document) {
		check(document->linkset_count == 1u &&
		    strcmp(document->linksets[0].name, "uplink") == 0 &&
		    document->linksets[0].member_count == 2u &&
		    strcmp(document->linksets[0].members[0], "eth0") == 0 &&
		    strcmp(document->linksets[0].members[1], "wlan0") == 0,
		    "  as `uplink`, the cable first");
		interface = interface_named(document, "wlan0");
		check(interface && interface->preference.has && interface->preference.value == 3000,
		    "  and the radio, having no preference, ranks after the cable");
		ncfg_document_free(document);
	}

	document = compiles(LAPTOP "global { cable_and_wifi = \"bond\" }\n",
	    "`cable_and_wifi = \"bond\"` makes one link of the two");
	if (document) {
		device = device_named(document, "bond0");
		check(device && device->kind.kind == NCFG_KIND_BOND &&
		    device->kind.bond.mode == NCFG_BOND_MODE_ACTIVE_BACKUP &&
		    device->kind.bond.primary && strcmp(device->kind.bond.primary, "eth0") == 0 &&
		    device->kind.bond.member_count == 2u,
		    "  bond0, active-backup, the cable its primary");
		interface = interface_named(document, "bond0");
		check(interface && interface->addressing_count == 1u &&
		    interface->addressing[0].kind == NCFG_ADDRESS_SOURCE_DHCP4,
		    "  with the cable's address moved onto it");
		interface = interface_named(document, "eth0");
		check(interface && interface->addressing_count == 0u, "  the cable keeps none");
		interface = interface_named(document, "wlan0");
		check(interface && interface->addressing_count == 0u, "  nor the radio");
		device = device_named(document, "wlan0");
		check(device && device->master && strcmp(device->master, "bond0") == 0 && device->wifi,
		    "  which is a member, and keeps its wifi");
		device = device_named(document, "eth0");
		check(device && device->master && strcmp(device->master, "bond0") == 0,
		    "  as the cable is, given a device of its own");
		ncfg_document_free(document);
	}

	document = compiles(LAPTOP "linkset \"uplink\" {\n\tmembers = [\"eth0\", \"wlan0\"]\n}\n"
	    "global { cable_and_wifi = \"any\" }\n",
	    "`cable_and_wifi = \"any\"` takes the uplink group away");
	if (document) {
		check(document->linkset_count == 0u, "  so neither link is held back as a spare");
		ncfg_document_free(document);
	}

	refuses(LAPTOP "interface eth1 {\n\tconfig = \"10.1.1.1/24\"\n\tforwarding = true\n}\n"
	    "global { cable_and_wifi = \"switch\" }\n", "routes for others",
	    "`cable_and_wifi` is refused on a machine that routes, naming why");
	refuses("interface eth0 {\n\tconfig = \"dhcp\"\n}\nglobal { cable_and_wifi = \"bond\" }\n",
	    "no radio", "and on one with no radio");
	refuses(LAPTOP "global { cable_and_wifi = \"fast\" }\n", "is not a cable_and_wifi setting",
	    "and a word it does not know is refused with the three it does");
}

/*
 * The profiles the package ships, each over a laptop's own configuration
 * (10.1040). Read from packaging/ rather than restated: a shipped file that
 * stopped compiling would otherwise be found by whoever chose it.
 */
static void the_shipped_profiles_compile(void)
{
	static const char *const names[] = { "offline", "cable-then-wifi", "keep-connections",
		"any-network" };
	size_t at;

	for (at = 0; at < sizeof(names) / sizeof(names[0]); at++) {
		char             path[256];
		char             what[160];
		char            *text = NULL;
		char            *both;
		long             size = -1;
		FILE            *handle;
		ncfg_document_t *document;

		(void)snprintf(path, sizeof(path), "../packaging/profile/%s/10-%s.conf", names[at],
		    names[at]);
		handle = fopen(path, "rb");
		if (handle && fseek(handle, 0, SEEK_END) == 0 && (size = ftell(handle)) >= 0 &&
		    fseek(handle, 0, SEEK_SET) == 0) {
			text = calloc(1, (size_t)size + 1u);
			if (text && fread(text, 1, (size_t)size, handle) != (size_t)size) {
				free(text);
				text = NULL;
			}
		}
		if (handle) {
			(void)fclose(handle);
		}
		(void)snprintf(what, sizeof(what), "the shipped `%s` profile compiles over a laptop",
		    names[at]);
		if (!text) {
			check(0, what);
			continue;
		}
		both = calloc(1, strlen(LAPTOP) + strlen(text) + 1u);
		if (both) {
			strcpy(both, LAPTOP);
			strcat(both, text);
			document = compiles(both, what);
			ncfg_document_free(document);
		}
		free(both);
		free(text);
	}
}

static void example_cases(void)
{
	size_t length = 0;
	char  *text = read_example(&length);
	char  *cursor;
	char   block[8192];
	size_t block_length = 0;
	int    depth = 0;
	size_t number = 0;
	size_t start = 0;
	size_t found = 0;
	size_t allowed = 0;
	size_t bad = 0;
	size_t unrenderable = 0;
	size_t compiled_mutations = 0;
	size_t refused_mutations = 0;
	size_t round_tripped_mutations = 0;
	size_t waived_mutations = 0;
	size_t unrenderable_mutations = 0;
	size_t numeric_checked = 0;
	size_t numeric_refused = 0;
	size_t numeric_faults = 0;
	size_t head;

	if (!text) {
		/* A gate that cannot find its corpus must fail rather than pass
		 * quietly: a sweep over nothing reports success exactly as loudly as a
		 * real one. */
		check(0, "the example file is readable from the test's directory");
		printf("    could not open %s\n", EXAMPLE_PATH);
		return;
	}

	cursor = text;
	while (*cursor) {
		char  *newline = strchr(cursor, '\n');
		size_t line_length = newline ? (size_t)(newline - cursor) : strlen(cursor);
		char  *body = cursor + 1;
		size_t body_length = line_length ? line_length - 1u : 0;

		number++;
		if (cursor[0] != '#') {
			goto next;
		}
		if (depth == 0) {
			if (!opens_block(body, body_length)) {
				goto next;
			}
			block_length = 0;
			start = number;
			depth = brace_delta(body, body_length);
			if (body_length + 1u < sizeof(block)) {
				memcpy(block, body, body_length);
				block_length = body_length;
				block[block_length++] = '\n';
			}
			goto next;
		}
		if (block_length + body_length + 2u < sizeof(block)) {
			memcpy(block + block_length, body, body_length);
			block_length += body_length;
			block[block_length++] = '\n';
		}
		depth += brace_delta(body, body_length);
		if (depth == 0) {
			ncfg_document_t *document;
			int              expected = 0;
			size_t           i;

			block[block_length] = '\0';
			found++;
			for (i = 0; i < sizeof(expected_incomplete) / sizeof(expected_incomplete[0]); i++) {
				if (strncmp(block, expected_incomplete[i],
				    strlen(expected_incomplete[i])) == 0) {
					expected = 1;
				}
			}
			document = build_one(block);
			if (document && expected) {
				printf("%s:%zu: compiles alone now; take it off the list\n", EXAMPLE_PATH,
				    start);
				bad++;
			} else if (!document && !expected) {
				char first[96];

				(void)snprintf(first, sizeof(first), "%.*s",
				    (int)(strchr(block, '\n') - block), block);
				printf("%s:%zu: %s\n", EXAMPLE_PATH, start, first);
				printf("    %s", said);
				bad++;
			} else if (!document) {
				allowed++;
			}
			/*
			 * **And whether the renderer can write each one back.** The
			 * example file is the corpus a reader meets first and the one
			 * `profile save` is most likely to be pointed at, and nothing had
			 * ever asked it this. A block the renderer cannot reproduce is a
			 * machine whose profile cannot be saved, and this is the third
			 * corpus to be asked -- the first two being `compiles()` above and
			 * the renderer's own cases.
			 *
			 * Hooks are skipped for the reason `compiles` gives: the document
			 * holds a path and a hash and never the shell, so there is nothing
			 * to write the block back from.
			 */
			if (document && !carries_hooks(document)) {
				char why[NCFG_ERROR_MAX];

				why[0] = '\0';
				if (!ncfg_config_round_trips(document, why, sizeof(why))) {
					printf("%s:%zu: THE RENDERER, not the example: %s\n",
					    EXAMPLE_PATH, start, why);
					unrenderable++;
				}
				/* And the same block's document taken to its numeric extremes, which is
				 * the half the text-side mutations cannot reach. */
				numeric_extremes(document, start, &numeric_checked, &numeric_refused,
				    &numeric_faults);
			}
			ncfg_document_free(document);
			/*
			 * And the same question of mutations of this block, which reach
			 * the field combinations nobody wrote. See `mutate_block`: the
			 * property is "compiles and round trips, or does not compile",
			 * and a document that compiles and cannot be written back is the
			 * only failure.
			 */
			for (i = 0; i < MUTATIONS_PER_BLOCK; i++) {
				char             mutated[sizeof(block)];
				ncfg_document_t *copy;

				if (!mutate_block(block, mutated, sizeof(mutated))) {
					continue;
				}
				copy = build_one(mutated);
				if (!copy) {
					refused_mutations++;
					continue;
				}
				compiled_mutations++;
				if (!carries_hooks(copy)) {
					char why[NCFG_ERROR_MAX];

					why[0] = '\0';
					if (ncfg_config_round_trips(copy, why, sizeof(why))) {
						round_tripped_mutations++;
					} else {
						if (unrenderable_mutations < 4u) {
							printf("%s:%zu: THE RENDERER, on a mutation: %s\n"
							    "  the mutation was:\n%s\n",
							    EXAMPLE_PATH, start, why, mutated);
						}
						unrenderable_mutations++;
					}
				} else {
					waived_mutations++;
				}
				ncfg_document_free(copy);
			}
		}

	next:
		if (!newline) {
			break;
		}
		cursor = newline + 1;
	}

	/*
	 * The extractor silently finding nothing is the failure mode this gate
	 * shares with every other. Fifty is `example_gate.py`'s floor and the file
	 * currently carries ninety-three.
	 */
	check(found >= 50u, "the example extractor finds the blocks it should");
	check(unrenderable == 0u, "  and every block that compiles can be written back");
	check(unrenderable_mutations == 0u,
	    "  and so can every mutation of one that still compiles");
	check(numeric_faults == 0u,
	    "  and so can every document whose numbers were taken to an extreme");
	/* The floors are this sweep's own control: a scan that found no numeric leaf,
	 * or a reader that refused every variant, would report no faults exactly as
	 * loudly as a clean run. Measured on the run that added it. */
	check(numeric_checked >= 60u,
	    "  and the numeric sweep reached documents rather than nothing");
	check(numeric_refused >= 8u,
	    "  with some refused, which is what says the guards are reached");
	/*
	 * **The floors, which are the control.** A `mutate_block` that produced
	 * garbage would make every mutation refuse, and a sweep where nothing
	 * compiles reports success exactly as loudly as a real one -- so the
	 * counts are asserted, not just printed. Measured on the run that added
	 * this -- 6656 compiled and 3650 round tripped -- and the floors are set
	 * near half of each: loose enough that the example file gaining blocks
	 * does not fail them, tight enough that a mutator which stopped producing
	 * compilable output does. The seed is fixed, so these move only when the
	 * corpus or the mutator moves.
	 */
	check(compiled_mutations >= 3000u,
	    "  and the mutations reach the compiler rather than all being refused");
	/*
	 * Raised from 1500 with 10.437, because the fix moved the denominator.
	 * While the empty-device hole stood, 3006 of these were waived and 3650
	 * round tripped; closing it waives 230 and round trips 6426 -- the hole
	 * was suppressing 42% of this sweep. A floor of 1500 against 6426 is one
	 * that cannot fail, which is 10.426's own lesson about the 400 and 300 it
	 * started with, arriving a second time by a different route: **a fix can
	 * make a gate vacuous as surely as a regression can.**
	 *
	 * Only a regression crosses this downward. More blocks in the example mean
	 * more mutations, so growth moves it the other way.
	 */
	check(round_tripped_mutations >= 5000u, "  and enough of them to be worth asking");
	printf("    %zu mutations compiled, %zu round tripped, %zu refused, %zu waived\n",
	    compiled_mutations, round_tripped_mutations, refused_mutations, waived_mutations);
	if (found < 50u) {
		printf("    only %zu blocks found in %s; the extractor is broken, not the file\n",
		    found, EXAMPLE_PATH);
	}
	check(bad == 0, "every block in the example compiles, or is a named exception");
	if (bad == 0) {
		printf("    %zu blocks compiled, %zu known-incomplete and named\n", found, allowed);
	}
	check(allowed == sizeof(expected_incomplete) / sizeof(expected_incomplete[0]),
	    "each named exception is still one");

	/* Every block the language accepts is written down in the example. A
	 * feature nobody can find is not far from a feature nobody has. */
	for (head = 0; head < sizeof(block_heads) / sizeof(block_heads[0]); head++) {
		char  wanted[32];
		char *at = text;
		int   seen = 0;

		(void)snprintf(wanted, sizeof(wanted), "\n#%s ", block_heads[head]);
		seen = strstr(text, wanted) != NULL;
		if (!seen) {
			(void)snprintf(wanted, sizeof(wanted), "\n#%s{", block_heads[head]);
			seen = strstr(text, wanted) != NULL;
		}
		if (!seen) {
			(void)snprintf(wanted, sizeof(wanted), "\n#override %s ", block_heads[head]);
			seen = strstr(text, wanted) != NULL;
		}
		(void)at;
		if (!seen) {
			printf("    the language has a `%s` block and %s has none\n", block_heads[head],
			    EXAMPLE_PATH);
		}
		check(seen, block_heads[head]);
	}

	free(text);
}

/* ------------------------------------------------------------------------ *
 * Diagnostics themselves
 * ------------------------------------------------------------------------ */

static void diagnostic_cases(void)
{
	refuses("global { control { user alice { estate = true } } }\n", "needs a `tier`",
	    "a user's grant with no tier");
	refuses("global { control { user alice { tier = \"owner\" } } }\n", "not a tier",
	    "a tier that is not one of the four");
	refuses("global { control { user \"-x\" { tier = \"view\" } } }\n", "local user's name",
	    "a user name useradd would not take");
	refuses("global { control { user a { tier = \"view\" }\n user a { tier = \"none\" } } }\n",
	    "granted twice", "one user granted twice");

	fixture_t        file = { "conf.d/20-wifi.conf", NULL };
	ncfg_document_t *document;

	/* A diagnostic names the file, the line and the column, or the reader
	 * searches a directory of drop-ins for the line that was meant. */
	file.text = "interface eth0 {\n\tconfig = \"dhcp\"\n\twombat = 1\n}\n";
	document = build(&file, 1u, NULL);
	check(document == NULL && strstr(said, "conf.d/20-wifi.conf:3:") != NULL,
	    "a diagnostic names its file, line and column");
	ncfg_document_free(document);

	/* A configuration with four errors should take one edit round rather than
	 * four. */
	file.text = "interface eth0 {\n\twombat = 1\n\tbadger = 2\n\tstoat = 3\n}\n";
	document = build(&file, 1u, NULL);
	check(document == NULL && strstr(said, "wombat") && strstr(said, "badger") &&
	    strstr(said, "stoat"), "every mistake is reported, not only the first");
	ncfg_document_free(document);

	/*
	 * Past `NCFG_DIAGS_MAX` the count goes on rising and nothing more is kept:
	 * a diagnostic per line is a file-sized allocation bought with a malformed
	 * file, and nobody reads the sixty-fifth.
	 */
	{
		static char many[16384];
		ncfg_source_t      source;
		ncfg_ast_file_t   *tree = NULL;
		ncfg_lower_diags_t diags = { 0 };
		char               err[NCFG_ERROR_MAX];
		size_t             at = 0;
		int                i;

		at += (size_t)snprintf(many + at, sizeof(many) - at, "interface eth0 {\n");
		for (i = 0; i < 100; i++) {
			at += (size_t)snprintf(many + at, sizeof(many) - at, "\tkey%d = 1\n", i);
		}
		(void)snprintf(many + at, sizeof(many) - at, "}\n");

		check(ncfg_parse(many, strlen(many), &tree, NULL, err, sizeof(err)),
		    "a file with a hundred unknown keys parses");
		source.name = "netcfgd.conf";
		source.file = tree;
		document = ncfg_compile(&source, 1u, NULL, &diags, err, sizeof(err));
		check(document == NULL && diags.count == NCFG_DIAGS_MAX && diags.total == 100u,
		    "  and the diagnostics are capped with the total kept");
		ncfg_document_free(document);
		ncfg_lower_diags_free(&diags);
		ncfg_ast_file_free(tree);
	}
}

/* ------------------------------------------------------------------------ *
 * Ownership
 * ------------------------------------------------------------------------ */

static void ownership_cases(void)
{
	ncfg_lower_diags_t diags = { 0 };
	ncfg_merged_t     *merged = NULL;
	ncfg_source_t      source;
	ncfg_ast_file_t   *tree = NULL;
	char               err[NCFG_ERROR_MAX];
	const char        *text = "interface eth0 { config = \"dhcp\" }\n";

	/* Freeing something that was never filled in is nothing, which is the rule
	 * every error path in this module is written on. */
	ncfg_lower_diags_free(&diags);
	ncfg_merged_free(NULL);
	ncfg_document_free(NULL);
	check(1, "freeing what was never filled in is nothing");

	check(ncfg_parse(text, strlen(text), &tree, NULL, err, sizeof(err)), "a fixture parses");
	source.name = "netcfgd.conf";
	source.file = tree;
	check(ncfg_merge(&source, 1u, &merged, &diags, err, sizeof(err)) && merged != NULL,
	    "merge hands back a result on its own");
	{
		ncfg_document_t *document = ncfg_lower(merged, NULL, &diags, err, sizeof(err));

		/* `ncfg_lower` stops short of canonicalising and validating, which is
		 * what `ncfg_compile` adds. */
		check(document != NULL, "lower hands back a document on its own");
		ncfg_document_free(document);
	}
	ncfg_merged_free(merged);
	ncfg_lower_diags_free(&diags);
	ncfg_ast_file_free(tree);
}


/* ------------------------------------------------------------------------ *
 * Where each field was written
 *
 * The producer half of `ncfg explain`. What these cases hold the lowering to
 * is not that it records *something* but that it records **the key the
 * consumer asks for**: `explain.c` builds `interfaces[eth0].addressing[0]` and
 * looks it up, so a table keyed any other way is worse than no table -- every
 * lookup misses while the table looks full, and the notice that would have
 * said "no positions here" is gone because the table is not empty.
 *
 * The file name is the other half. `lex.h`'s span carries no source id (0263),
 * so the name cannot come out of the span the way the Rust's does; it comes
 * from beside it, out of the merged item or the merged block. The two-file
 * fixture is what makes that assertable rather than assumed.
 * ------------------------------------------------------------------------ */

/* The one fixture the key case reads, with a field of every recorded kind. */
static const char *const provenance_main =
    "device eth0 {\n"
    "\tmtu = 1400\n"
    "}\n"
    "interface eth0 {\n"
    "\tconfig = [\"10.0.0.2/24\", \"10.0.0.3/24\"]\n"
    "\troutes = [\"default via 10.0.0.1\", \"192.168.9.0/24 via 10.0.0.9\"]\n"
    "\tguard = \"the office link\"\n"
    "\tpreference = 10\n"
    "\tdns = \"10.0.0.1\"\n"
    "}\n"
    "rule \"r1\" {\n"
    "\tpriority = 100\n"
    "\tfrom = \"10.0.0.0/8\"\n"
    "\tlookup = 100\n"
    "}\n"
    "linkset \"office\" {\n"
    "\tmembers = \"eth0\"\n"
    "}\n"
    "access_point \"Home\" {\n"
    "\tdevice = \"wlan0\"\n"
    "\tchannel = 36\n"
    "\tband = \"5\"\n"
    "\twifi { psk = \"@secret:ap\" }\n"
    "}\n";

/* And a drop-in, so that "which file" has an answer that can be wrong. */
static const char *const provenance_dropin =
    "interface eth1 {\n"
    "\tconfig = \"dhcp\"\n"
    "}\n";

/* `file:line:column` for `path`, or a sentence saying it is not there. */
static const char *located(const ncfg_provenance_t *provenance, const char *path)
{
	static char where[NCFG_ERROR_MAX];
	const ncfg_provenance_entry_t *entry = ncfg_provenance_lookup(provenance, path);

	if (!entry) {
		(void)snprintf(where, sizeof(where), "<nothing recorded>");
		return where;
	}
	ncfg_provenance_location(entry, where, sizeof(where));
	return where;
}

static void at(const ncfg_provenance_t *provenance, const char *path, const char *expected)
{
	char what[160];

	(void)snprintf(what, sizeof(what), "%s is at %s", path, expected);
	check(strcmp(located(provenance, path), expected) == 0, what);
	if (strcmp(located(provenance, path), expected) != 0) {
		printf("    got %s\n", located(provenance, path));
	}
}

static void the_keys_are_the_ones_explain_asks_for(void)
{
	fixture_t         files[2];
	ncfg_provenance_t provenance;
	ncfg_document_t  *document;
	size_t            i;
	int               ordered = 1;

	files[0].name = "netcfgd.conf";
	files[0].text = provenance_main;
	files[1].name = "conf.d/10-lan.conf";
	files[1].text = provenance_dropin;
	memset(&provenance, 0, sizeof(provenance));
	document = build_recording(files, 2u, NULL, &provenance);
	if (!document) {
		check(0, "a configuration with a field of every recorded kind compiles");
		printf("    %s", said);
		ncfg_provenance_free(&provenance);
		return;
	}

	/* The interface block, which is what `explain` looks up first and the one
	 * entry whose file name comes from the block rather than from an item. */
	at(&provenance, "interfaces[eth0]", "netcfgd.conf:4:1");
	/* The MTU is recorded on the `device` block and keyed under the interface
	 * (0155 pass 1a), which is the one key whose two halves come from
	 * different blocks -- and exactly what `explain.c` asks for. */
	at(&provenance, "interfaces[eth0].mtu", "netcfgd.conf:2:2");
	/* Per entry rather than per assignment: two addresses on one line are two
	 * fields, and a reader sent to the line learns which line and not which
	 * address. */
	at(&provenance, "interfaces[eth0].addressing[0]", "netcfgd.conf:5:12");
	at(&provenance, "interfaces[eth0].addressing[1]", "netcfgd.conf:5:27");
	/* Keyed by destination, because `ncfg_document_canonicalize` sorts routes
	 * and an index would name whichever one sorted into that slot. */
	at(&provenance, "interfaces[eth0].routes[default]", "netcfgd.conf:6:12");
	at(&provenance, "interfaces[eth0].routes[192.168.9.0/24]", "netcfgd.conf:6:36");
	at(&provenance, "interfaces[eth0].guard", "netcfgd.conf:7:2");
	at(&provenance, "interfaces[eth0].preference", "netcfgd.conf:8:2");
	at(&provenance, "interfaces[eth0].dns", "netcfgd.conf:9:2");
	/* The four blocks that have a name and no recorded fields. */
	at(&provenance, "rule.r1", "netcfgd.conf:11:1");
	at(&provenance, "linkset.office", "netcfgd.conf:16:1");
	at(&provenance, "access_point.Home", "netcfgd.conf:19:1");

	/* And the drop-in's own file, which is the whole of what a span with no
	 * source id costs: the name travels beside the position or not at all. */
	at(&provenance, "interfaces[eth1]", "conf.d/10-lan.conf:1:1");
	at(&provenance, "interfaces[eth1].addressing[0]", "conf.d/10-lan.conf:2:11");

	/* Fourteen and no more, so that a key quietly added or dropped is a failed
	 * check rather than a table nobody counted. */
	check(provenance.count == 14u, "the table holds exactly the fourteen positions above");

	for (i = 1u; i < provenance.count; i++) {
		if (strcmp(provenance.entries[i - 1u].path, provenance.entries[i].path) >= 0) {
			ordered = 0;
		}
	}
	check(ordered, "and is ordered by path, so two compiles give one file");

	ncfg_provenance_free(&provenance);
	ncfg_document_free(document);
}

/*
 * Four keys write one path, and the first of them is what a reader is sent to.
 *
 * `dns`, `dns_search`, `dns_mode` and `dns_domains` are one policy, and the
 * position worth having is where that policy started being written rather than
 * wherever the last of them happens to sit. `ncfg_provenance_canonicalize`
 * keeps the first record for a path and `state.h` says why; this is the case
 * that would notice if it stopped.
 */
static void repeated_records_for_one_path_keep_the_first(void)
{
	fixture_t         file;
	ncfg_provenance_t provenance;
	ncfg_document_t  *document;
	size_t            i;
	size_t            seen = 0;

	file.name = "netcfgd.conf";
	file.text = "interface eth0 {\n"
	            "\tconfig = \"dhcp\"\n"
	            "\tdns_mode = \"resolvconf\"\n"
	            "\tdns_search = \"example.com\"\n"
	            "\tdns = \"10.0.0.1\"\n"
	            "}\n";
	memset(&provenance, 0, sizeof(provenance));
	document = build_recording(&file, 1u, NULL, &provenance);
	if (!document) {
		check(0, "an interface writing its DNS policy four ways compiles");
		printf("    %s", said);
		ncfg_provenance_free(&provenance);
		return;
	}
	for (i = 0; i < provenance.count; i++) {
		if (strcmp(provenance.entries[i].path, "interfaces[eth0].dns") == 0) {
			seen++;
		}
	}
	check(seen == 1u, "four DNS keys leave one entry, not four");
	at(&provenance, "interfaces[eth0].dns", "netcfgd.conf:3:2");
	ncfg_provenance_free(&provenance);
	ncfg_document_free(document);
}

/*
 * A `network` block's addressing is recorded under no path at all.
 *
 * It has one: `interfaces[...]` names an interface, and a wireless profile is
 * not one. Recording it under the network's own name would be a key nothing
 * looks up, which is the cheaper half of the same mistake -- so the block is
 * recorded and its addressing is not, which is the Rust's arrangement.
 */
static void a_network_records_its_name_and_not_its_addressing(void)
{
	fixture_t         file;
	ncfg_provenance_t provenance;
	ncfg_document_t  *document;
	size_t            i;
	int               stray = 0;

	file.name = "netcfgd.conf";
	file.text = "network \"office\" {\n"
	            "\tconfig = \"10.0.0.2/24\"\n"
	            "\twifi {\n"
	            "\t\tpsk = \"@secret:office\"\n"
	            "\t}\n"
	            "}\n";
	memset(&provenance, 0, sizeof(provenance));
	document = build_recording(&file, 1u, NULL, &provenance);
	if (!document) {
		check(0, "a network block compiles");
		printf("    %s", said);
		ncfg_provenance_free(&provenance);
		return;
	}
	at(&provenance, "network.office", "netcfgd.conf:1:1");
	for (i = 0; i < provenance.count; i++) {
		if (strncmp(provenance.entries[i].path, "interfaces[", 11u) == 0) {
			stray = 1;
		}
	}
	check(!stray, "and its addressing is under no interface path");
	check(provenance.count == 1u, "so the block's name is the only thing recorded");
	ncfg_provenance_free(&provenance);
	ncfg_document_free(document);
}

/*
 * A configuration that was refused leaves nothing behind.
 *
 * Half a table for a document nobody got is a set of paths into nothing, and
 * the caller that asked is the one that would write it to `/run` beside a
 * document from the compile before.
 */
static void a_refused_configuration_records_no_positions(void)
{
	fixture_t         file;
	ncfg_provenance_t provenance;
	ncfg_document_t  *document;

	file.name = "netcfgd.conf";
	/* The interface lowers and records, and the unknown block after it is what
	 * refuses the compile -- so this is a table that really was filled in and
	 * then given up, rather than one that was never written to. */
	file.text = "interface eth0 {\n"
	            "\tconfig = \"dhcp\"\n"
	            "}\n"
	            "nonsense \"x\" {\n"
	            "}\n";
	memset(&provenance, 0, sizeof(provenance));
	document = build_recording(&file, 1u, NULL, &provenance);
	check(document == NULL, "a configuration with an unknown block is refused");
	check(provenance.count == 0u, "and the positions it had already recorded are given up");
	ncfg_provenance_free(&provenance);
	ncfg_document_free(document);
}

/*
 * The table is bounded and the configuration is not.
 *
 * `NCFG_PROVENANCE_MAX` is the other list a compile produces whose length is
 * chosen by whoever writes the directory. Past it nothing more is recorded and
 * **the compile is unaffected**, which is the half worth pinning: a bound that
 * refused the configuration would make a large machine uncompilable to buy an
 * explanation nobody asked for. The bound is read from the header rather than
 * spelled here, so a test cannot go on passing against a number that moved.
 */
static void the_table_is_bounded_and_the_configuration_is_not(void)
{
	/* Two entries per interface -- the block and its one addressing entry --
	 * so this asks for a quarter more than the bound allows. */
	const size_t      wanted = (NCFG_PROVENANCE_MAX / 2u) + (NCFG_PROVENANCE_MAX / 8u);
	fixture_t         file;
	ncfg_provenance_t provenance;
	ncfg_document_t  *document;
	char             *text;
	size_t            at_byte = 0;
	size_t            i;

	text = malloc(wanted * 48u + 1u);
	if (!text) {
		check(0, "the bound fixture could be built");
		return;
	}
	for (i = 0; i < wanted; i++) {
		at_byte += (size_t)snprintf(text + at_byte, wanted * 48u + 1u - at_byte,
		    "interface eth%zu { config = \"dhcp\" }\n", i);
	}
	file.name = "netcfgd.conf";
	file.text = text;
	memset(&provenance, 0, sizeof(provenance));
	document = build_recording(&file, 1u, NULL, &provenance);
	if (!document) {
		check(0, "a configuration with more fields than the table holds still compiles");
		printf("    %s", said);
		ncfg_provenance_free(&provenance);
		free(text);
		return;
	}
	check(document->interface_count == wanted,
	    "a configuration past the position bound compiles whole");
	check(provenance.count == NCFG_PROVENANCE_MAX,
	    "and the table stops at NCFG_PROVENANCE_MAX rather than growing with it");
	/* What a short table costs is a gap per field, which is the state
	 * `explain.h` already describes: the first interface is still located and
	 * the last simply is not. */
	check(ncfg_provenance_lookup(&provenance, "interfaces[eth0]") != NULL,
	    "what it did record is still there");
	ncfg_provenance_free(&provenance);
	ncfg_document_free(document);
	free(text);
}

/*
 * A key too long to spell records nothing, rather than the part that fitted.
 *
 * A truncated key is the one failure the consumer cannot see: `explain` asks
 * for the whole path, misses, and says nothing -- because the table has
 * entries, so the "no positions in this build" notice is correctly silent. A
 * missing entry reads as a field nobody wrote; a truncated one reads the same
 * way and has quietly claimed a path belonging to nothing.
 */
static void a_key_that_does_not_fit_is_not_recorded_by_halves(void)
{
	fixture_t         file;
	ncfg_provenance_t provenance;
	ncfg_document_t  *document;
	char              text[1024];
	char              label[512];
	size_t            i;
	int               stray = 0;

	for (i = 0; i < sizeof(label) - 1u; i++) {
		label[i] = 'r';
	}
	label[sizeof(label) - 1u] = '\0';
	(void)snprintf(text, sizeof(text),
	    "rule \"%s\" { priority = 100; from = \"10.0.0.0/8\"; lookup = 100 }\n"
	    "interface eth0 { config = \"dhcp\" }\n",
	    label);
	file.name = "netcfgd.conf";
	file.text = text;
	memset(&provenance, 0, sizeof(provenance));
	document = build_recording(&file, 1u, NULL, &provenance);
	if (!document) {
		check(0, "a rule with a very long name compiles");
		printf("    %s", said);
		ncfg_provenance_free(&provenance);
		return;
	}
	for (i = 0; i < provenance.count; i++) {
		if (strncmp(provenance.entries[i].path, "rule.", 5u) == 0) {
			stray = 1;
		}
	}
	check(!stray, "a key too long to spell records nothing rather than a prefix of itself");
	check(ncfg_provenance_lookup(&provenance, "interfaces[eth0]") != NULL,
	    "and the fields around it are recorded as usual");
	ncfg_provenance_free(&provenance);
	ncfg_document_free(document);
}

static void provenance_cases(void)
{
	the_keys_are_the_ones_explain_asks_for();
	repeated_records_for_one_path_keep_the_first();
	a_network_records_its_name_and_not_its_addressing();
	a_refused_configuration_records_no_positions();
	the_table_is_bounded_and_the_configuration_is_not();
	a_key_that_does_not_fit_is_not_recorded_by_halves();
}

/*
 * A vlan id is twelve bits with 4095 reserved, so the language stops at 4094.
 *
 * It stopped at 65535 and said "between 0 and 4095", the 65535 being a
 * faithful port of the Rust's `u16::try_from` -- the width of a C short rather
 * than a fact about VLANs. Ids from 4095 up compiled and reached a kernel that
 * refuses them with an errno instead of a name. Settled by the copyright
 * holder 2026-10-09: the spec decides this, not the Rust.
 *
 * Both edges, because a bound asserted on one side is half a bound.
 */
static void vlan_id_cases(void)
{
	const char *top = "device v {\n\tvlan {\n\t\tparent = \"eth0\"\n"
	    "\t\tid = 4094\n\t}\n}\n";
	/* `compiles` proves the round trip as well, so the renderer's own new bound
	 * is asserted against the top of the range by the same line. */
	ncfg_document_t *document = compiles(top, "a vlan id of 4094 is the top, and round trips");

	if (document) {
		check(document->device_count == 1u && document->devices[0].kind.vlan.id == 4094,
		    "  and keeps the id it was given");
		ncfg_document_free(document);
	}
	refuses("device v {\n\tvlan {\n\t\tparent = \"eth0\"\n\t\tid = 4095\n\t}\n}\n",
	    "between 0 and 4094", "and 4095, which 802.1Q reserves, is refused by name");
	refuses("device v {\n\tvlan {\n\t\tparent = \"eth0\"\n\t\tid = 65535\n\t}\n}\n",
	    "between 0 and 4094", "and so is the old bound's own upper limit");
}

/*
 * `switch NAME { up = BOOL }` (0329): an interface held down apart from its
 * block, in a file of its own. It sets the interface's `enabled` whichever
 * file is read first, a phase word followed by `=` is a key and not a hook,
 * and a switch naming no interface is refused rather than doing nothing.
 */
/* `log = true` on a firewall rule (0330), beside `over` too (0338), and the
 * mark bit that takes reserved from a routing rule and a WireGuard device. */
static void firewall_log_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"telnet\" {\n\t\t\tprotocol = \"tcp\"\n\t\t\tport = 23\n"
	    "\t\t\tlog = true\n\t\t}\n\t}\n}\n",
	    "a logged firewall rule compiles, and renders back");
	if (document) {
		check(document->firewall && document->firewall->input.rule_count == 1u &&
		        document->firewall->input.rules[0].log,
		    "  and the rule logs");
		ncfg_document_free(document);
	}
	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"ssh\" {\n\t\t\tprotocol = \"tcp\"\n\t\t\tport = 22\n"
	    "\t\t\tover = \"8/15m\"\n\t\t\tlog = true\n\t\t}\n\t}\n}\n",
	    "a rule that logs and counts `over` compiles, and renders back");
	if (document) {
		check(document->firewall && document->firewall->input.rules[0].log &&
		        document->firewall->input.rules[0].over,
		    "  and keeps both");
		ncfg_document_free(document);
	}
	refuses("rule \"a\" { fwmark = 2147483649; lookup = 1; priority = 100 }\n",
	    "reserves", "a routing rule's mark on the reserved bit is refused");
	refuses("rule \"a\" { fwmark = 1; fwmask = 4294967295; lookup = 1; priority = 100 }\n",
	    "reserves", "  and so is a mask naming it");
	document = compiles("rule \"a\" { fwmark = 1; fwmask = 255; lookup = 1; priority = 100 }\n",
	    "  a mark and mask below it compile");
	ncfg_document_free(document);
	refuses("device wg0 { wireguard { private_key = \"@secret:w\"; fwmark = 2147483648 } }\n",
	    "reserves", "  a WireGuard fwmark on the reserved bit is refused");
}

/* Port ranges beside single ports (0331), and what is not a range. */
static void firewall_port_range_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"games\" {\n\t\t\tprotocol = \"udp\"\n"
	    "\t\t\tport = [27015, \"6000-6010\", \" 7000-7001\"]\n\t\t}\n\t}\n}\n",
	    "a rule with single ports and ranges compiles, and renders back");
	check(document && document->firewall && document->firewall->input.rule_count == 1,
	    "  as one rule");
	if (document && document->firewall && document->firewall->input.rule_count == 1) {
		const ncfg_firewall_rule_t *rule = &document->firewall->input.rules[0];

		check(rule->port_count == 1 && rule->ports[0] == 27015 &&
		        rule->port_range_count == 2 &&
		        strcmp(rule->port_ranges[0], "6000-6010") == 0 &&
		        strcmp(rule->port_ranges[1], "7000-7001") == 0,
		    "  the single port, and each range in one spelling");
	}
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { protocol = \"tcp\"; port = \"2000-1000\" }\n\t}\n}\n",
	    "is not a port range", "a range written high to low is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { protocol = \"tcp\"; port = \"0-10\" }\n\t}\n}\n",
	    "is not a port range", "a range from port 0 is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { port = \"1000-2000\" }\n\t}\n}\n",
	    "no protocol that has them", "a range with no protocol is refused, as a port is");
}

/* `reset = true` on a tcp reject (0332), and nowhere else. */
static void firewall_reset_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\treject \"ident\" { protocol = \"tcp\"; port = 113; reset = true }\n\t}\n}\n",
	    "a tcp reject answering with a reset compiles, and renders back");
	check(document && document->firewall && document->firewall->input.rule_count == 1 &&
	        document->firewall->input.rules[0].reset,
	    "  and answers with a reset");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = \"tcp\"; reset = true }\n\t}\n}\n",
	    "only a `reject`", "a reset on a drop is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\treject \"x\" { protocol = \"udp\"; reset = true }\n\t}\n}\n",
	    "only a `reject`", "a reset on a udp reject is refused");
}

/* ICMP types by name or number, each protocol's names its own (0333). */
static void firewall_icmp_type_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"ping\" { protocol = \"icmp\"; icmp_type = \"echo-request\" }\n"
	    "\t\taccept \"nd\" { icmp_type = [\"nd-neighbor-solicit\", 136, \"echo-request\"]; "
	    "protocol = \"icmpv6\" }\n\t}\n}\n",
	    "icmp types by name and number compile, and render back");
	check(document && document->firewall && document->firewall->input.rule_count == 2,
	    "  as two rules");
	if (document && document->firewall && document->firewall->input.rule_count == 2) {
		const ncfg_firewall_rule_t *ping = &document->firewall->input.rules[0];
		const ncfg_firewall_rule_t *nd = &document->firewall->input.rules[1];

		check(ping->icmp_type_count == 1 && ping->icmp_types[0] == 8,
		    "  echo-request is 8 for icmp");
		check(nd->icmp_type_count == 3 && nd->icmp_types[0] == 135 && nd->icmp_types[1] == 136 &&
		        nd->icmp_types[2] == 128,
		    "  and 128 for icmpv6, the protocol written after the type");
	}
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { protocol = \"tcp\"; icmp_type = 8 }\n\t}\n}\n",
	    "no ICMP protocol", "an icmp type on a tcp rule is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { protocol = \"icmp\"; icmp_type = \"nd-router-advert\" }\n\t}\n}\n",
	    "knows by name", "an icmpv6 name on an icmp rule is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { protocol = \"icmp\"; icmp_type = 300 }\n\t}\n}\n",
	    "0 to 255", "a type past 255 is refused");
}

/* The protocols netcfgd's own tunnels and IPsec carry, and sctp's ports
 * (0335). */
static void firewall_tunnel_protocol_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"gre\" { protocol = \"gre\"; from = [\"192.0.2.7\"] }\n"
	    "\t\taccept \"esp\" { protocol = \"esp\" }\n"
	    "\t\taccept \"ah\" { protocol = \"ah\" }\n"
	    "\t\taccept \"diameter\" { protocol = \"sctp\"; port = [3868, \"2905-2906\"] }\n"
	    "\t\taccept \"ipip\" { protocol = \"ipip\" }\n"
	    "\t\taccept \"sit\" { protocol = \"sit\" }\n\t}\n}\n",
	    "gre, esp, ah, sctp, ipip and sit compile, and render back");
	check(document && document->firewall && document->firewall->input.rule_count == 6,
	    "  as six rules");
	if (document && document->firewall && document->firewall->input.rule_count == 6) {
		const ncfg_firewall_rule_t *rules = document->firewall->input.rules;

		check(rules[0].protocol == NCFG_FIREWALL_PROTO_GRE &&
		        rules[1].protocol == NCFG_FIREWALL_PROTO_ESP &&
		        rules[2].protocol == NCFG_FIREWALL_PROTO_AH &&
		        rules[3].protocol == NCFG_FIREWALL_PROTO_SCTP &&
		        rules[4].protocol == NCFG_FIREWALL_PROTO_IPIP &&
		        rules[5].protocol == NCFG_FIREWALL_PROTO_SIT,
		    "  each its own protocol");
		check(rules[3].port_count == 1 && rules[3].port_range_count == 1,
		    "  and sctp keeps its port and its range");
	}
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { protocol = \"gre\"; port = 22 }\n\t}\n}\n",
	    "no protocol that has them", "a port on a gre rule is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { protocol = \"ospfv9\" }\n\t}\n}\n",
	    "not a protocol netcfgd matches", "a protocol outside the set is refused");
}

/* `clamp_mss = true` on an interface (0334). */
static void clamp_mss_cases(void)
{
	ncfg_document_t        *document;
	const ncfg_interface_t *interface;

	document = compiles("interface ppp0 {\n\tconfig = \"reported\"\n\tclamp_mss = true\n}\n",
	    "an interface clamping the MSS compiles, and renders back");
	interface = document ? interface_named(document, "ppp0") : NULL;
	check(interface && interface->clamp_mss, "  and clamps");
	ncfg_document_free(document);
}

/* What a packet must not be (0345), and interface patterns. */
static void firewall_exclusion_cases(void)
{
	ncfg_document_t            *document;
	const ncfg_firewall_rule_t *rule;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\tdrop \"martians\" { to = \"127.0.0.0/8\"; not_interface = \"lo\" }\n"
	    "\t\taccept \"lan\" { interface = \"eth*\"; not_interface = [\"eth9\", \"ethx*\"] }\n"
	    "\t\taccept \"ssh\" { protocol = \"tcp\"; port = 22; not_from = [\"fd00::/8\", "
	    "\"10.0.0.5\", \"10.9.0.0/16\"] }\n"
	    "\t\taccept \"high\" { protocol = \"tcp\"; port = \"1000-9000\"; "
	    "not_port = [2049, \"4045-4049\"] }\n"
	    "\t\taccept \"icmp\" { protocol = \"icmp\"; not_icmp_type = [\"redirect\", 13] }\n"
	    "\t\tdrop \"other\" { not_protocol = [\"tcp\", \"udp\"]; not_mac = "
	    "\"AA:BB:CC:*\" }\n\t}\n\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"out\" { interface = \"br0\"; not_out_interface = \"wg*\" }\n\t}\n}\n",
	    "exclusions and interface patterns compile, and render back");
	check(document && document->firewall && document->firewall->input.rule_count == 6u,
	    "  six input rules");
	if (document && document->firewall && document->firewall->input.rule_count == 6u) {
		rule = &document->firewall->input.rules[0];
		check(rule->not_interface_count == 1u && strcmp(rule->not_interfaces[0], "lo") == 0,
		    "  an excluded interface is kept");
		rule = &document->firewall->input.rules[1];
		check(rule->interface && strcmp(rule->interface, "eth*") == 0 &&
		        rule->not_interface_count == 2u,
		    "  a pattern is kept as written");
		rule = &document->firewall->input.rules[2];
		check(rule->not_from_count == 3u && strcmp(rule->not_from[0], "10.0.0.5") == 0 &&
		        strcmp(rule->not_from[1], "10.9.0.0/16") == 0 &&
		        strcmp(rule->not_from[2], "fd00::/8") == 0,
		    "  excluded addresses are kept IPv4 first, each family as written");
		rule = &document->firewall->input.rules[3];
		check(rule->not_port_count == 2u && strcmp(rule->not_ports[0], "2049") == 0 &&
		        strcmp(rule->not_ports[1], "4045-4049") == 0,
		    "  excluded ports and ranges are kept as text");
		rule = &document->firewall->input.rules[4];
		check(rule->not_icmp_type_count == 2u && rule->not_icmp_types[0] == 5 &&
		        rule->not_icmp_types[1] == 13,
		    "  excluded ICMP types are numbers");
		rule = &document->firewall->input.rules[5];
		check(rule->not_protocol_count == 2u && rule->not_mac_count == 1u &&
		        strcmp(rule->not_mac[0], "aa:bb:cc:*") == 0,
		    "  excluded protocols and stations are kept, stations normalised");
	}
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { not_port = 22 }\n\t}\n}\n",
	    "excludes ports with no protocol", "an excluded port with no protocol is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = \"tcp\"; not_protocol = \"udp\" }\n\t}\n}\n",
	    "excludes others", "a protocol and an excluded protocol together are refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { from = \"10.0.0.0/8\"; not_from = \"fd00::1\" }\n\t}\n}\n",
	    "could never apply", "an exclusion of a family the rule's addresses lack is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = \"tcp\"; not_icmp_type = 8 }\n\t}\n}\n",
	    "no ICMP protocol", "an excluded ICMP type on tcp is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { interface = \"e*th*\" }\n\t}\n}\n",
	    "not an interface pattern", "a `*` short of the end is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { not_out_interface = \"eth0\" }\n\t}\n}\n",
	    "out_interface", "an excluded leaving interface outside forward is refused");
	refuses("firewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { not_mac = \"aa:bb:cc:dd:ee:ff\" }\n\t}\n}\n",
	    "output chain", "an excluded station in output is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { not_interface = [\"a1\", \"a2\", \"a3\", \"a4\", \"a5\", "
	    "\"a6\", \"a7\", \"a8\", \"a9\", \"b1\", \"b2\", \"b3\", \"b4\", \"b5\", \"b6\", "
	    "\"b7\", \"b8\"] }\n\t}\n}\n",
	    "is the most", "seventeen exclusions of one kind are refused");
}

/* The source port (10.997), and the ones excluded. */
static void firewall_source_port_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"dns\" { protocol = \"udp\"; source_port = 53 }\n"
	    "\t\taccept \"high\" { protocol = \"tcp\"; source_port = [\"1024-65535\", 80]; "
	    "not_source_port = 1900 }\n\t}\n}\n",
	    "source ports compile, and render back");
	check(document && document->firewall && document->firewall->input.rule_count == 2u &&
	        document->firewall->input.rules[1].source_port_count == 2u &&
	        strcmp(document->firewall->input.rules[1].source_ports[0], "1024-65535") == 0 &&
	        document->firewall->input.rules[1].not_source_port_count == 1u,
	    "  kept as text, ranges and numbers");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { source_port = 53 }\n\t}\n}\n",
	    "source ports with no protocol", "a source port with no protocol is refused");
}

/* What a reject answers with (10.998). */
static void firewall_reject_with_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\treject \"lan\" { from = \"10.0.0.0/8\"; reject_with = \"admin-prohibited\" }\n"
	    "\t\treject \"plain\" { reject_with = \"port-unreachable\" }\n\t}\n}\n",
	    "a reject's answer compiles, and renders back");
	check(document && document->firewall && document->firewall->input.rule_count == 2u &&
	        document->firewall->input.rules[0].reject_with &&
	        strcmp(document->firewall->input.rules[0].reject_with, "admin-prohibited") == 0 &&
	        !document->firewall->input.rules[1].reject_with,
	    "  kept, and the default is no key at all");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { reject_with = \"no-route\" }\n\t}\n}\n",
	    "only a `reject`", "an answer on a drop is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\treject \"x\" { protocol = \"tcp\"; reset = true; reject_with = \"no-route\" }\n"
	    "\t}\n}\n",
	    "without `reset`", "an answer beside a reset is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\treject \"x\" { reject_with = \"net-prohibited\" }\n\t}\n}\n",
	    "not an answer a reject gives", "an answer nftables has no code for is refused");
}

/* TCP flags set and clear (10.999). */
static void firewall_tcp_flag_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\tdrop \"not-syn\" { protocol = \"tcp\"; state = \"new\"; not_tcp_flags = \"syn\" }\n"
	    "\t\tdrop \"xmas\" { protocol = \"tcp\"; tcp_flags = [\"urg\", \"fin\", \"psh\"] }\n"
	    "\t}\n}\n",
	    "TCP flags compile, and render back");
	check(document && document->firewall && document->firewall->input.rule_count == 2u &&
	        document->firewall->input.rules[1].tcp_flag_count == 3u &&
	        strcmp(document->firewall->input.rules[1].tcp_flags[0], "fin") == 0 &&
	        strcmp(document->firewall->input.rules[1].tcp_flags[2], "urg") == 0,
	    "  kept in the header's order");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = \"udp\"; tcp_flags = \"syn\" }\n\t}\n}\n",
	    "without `protocol", "TCP flags on udp are refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = \"tcp\"; tcp_flags = \"syn\"; not_tcp_flags = \"syn\" }\n"
	    "\t}\n}\n",
	    "both set and clear", "a flag both set and clear is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = \"tcp\"; tcp_flags = \"syx\" }\n\t}\n}\n",
	    "not a TCP flag", "a word that is no flag is refused");
}

/* A rate for the whole rule (10.1000). */
static void firewall_limit_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"ping\" { protocol = \"icmp\"; limit = \"10/1s\" }\n"
	    "\t\tdrop \"flood\" { protocol = \"udp\"; limit_over = \"100/1m\"; log = true }\n"
	    "\t}\n}\n",
	    "whole-rule rates compile, and render back");
	check(document && document->firewall && document->firewall->input.rule_count == 2u &&
	        strcmp(document->firewall->input.rules[0].limit, "10/1s") == 0 &&
	        strcmp(document->firewall->input.rules[1].limit_over, "100/60s") == 0,
	    "  kept in seconds, as `over` is");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { limit = \"1/1s\"; limit_over = \"2/1s\" }\n\t}\n}\n",
	    "within its rate or past it", "a limit within and past together is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { limit = \"often\" }\n\t}\n}\n",
	    "not a rate `limit` takes", "a limit that is no rate is refused, naming its key");
}

/* Connections per source (10.1001). */
static void firewall_connections_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\treject \"ssh-conns\" { protocol = \"tcp\"; port = 22; state = \"new\"; "
	    "connections_over = 4; reset = true }\n\t}\n}\n",
	    "a connection count compiles, and renders back");
	check(document && document->firewall && document->firewall->input.rule_count == 1u &&
	        document->firewall->input.rules[0].connections_over == 4,
	    "  kept");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { connections_over = 4 }\n\t}\n}\n",
	    "per-source limit", "a connection count on an accept is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { connections_over = 4; over = \"8/1m\" }\n\t}\n}\n",
	    "write a rule for each", "a connection count beside `over` is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { connections_over = 0 }\n\t}\n}\n",
	    "not a count of connections", "a count of none is refused");
}

/* Who sent it (10.1002). */
static void firewall_owner_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\treject \"nobody-out\" { user = \"nobody\"; not_group = [0, \"adm\"] }\n"
	    "\t\taccept \"root-out\" { user = 0 }\n\t}\n}\n",
	    "owners compile, and render back");
	check(document && document->firewall && document->firewall->output.rule_count == 2u &&
	        strcmp(document->firewall->output.rules[0].user, "nobody") == 0 &&
	        document->firewall->output.rules[0].not_group_count == 2u &&
	        strcmp(document->firewall->output.rules[1].user, "0") == 0,
	    "  kept as written, a name or a number");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { user = \"root\" }\n\t}\n}\n",
	    "only a packet this host sends", "an owner outside output is refused");
	refuses("firewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { user = \"r;m\" }\n\t}\n}\n",
	    "not a user or group", "an owner that is no name is refused");
	refuses("firewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { user = [\"a\", \"b\"] }\n\t}\n}\n",
	    "names one owner", "two users in `user` are refused");
}

/* Prerouting and postrouting, and what a rule sets (0346). */
static void firewall_mangle_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tcontinue \"mail\" { protocol = \"tcp\"; port = 25; set_mark = 9 }\n"
	    "\t\taccept \"dns\" { protocol = \"udp\"; port = 53; notrack = true }\n\t}\n"
	    "\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tcontinue \"restore\" { restore_mark = true }\n"
	    "\t\tcontinue \"voice\" { protocol = \"udp\"; port = 5060; set_mark = \"0x20/0xF0\"; "
	    "save_mark = true; set_dscp = \"ef\" }\n"
	    "\t\tdrop \"marked\" { mark = \"3/0xf\"; ct_mark = 5; dscp = 48 }\n\t}\n"
	    "\tpostrouting {\n\t\tpolicy = \"drop\"\n"
	    "\t\tcontinue \"ct\" { set_ct_mark = \"0x100/0xff00\" }\n\t}\n}\n",
	    "prerouting, postrouting and what a rule sets compile, and render back");
	check(document && document->firewall && document->firewall->prerouting &&
	        document->firewall->postrouting &&
	        document->firewall->postrouting->policy == NCFG_FIREWALL_POLICY_DROP &&
	        document->firewall->prerouting->rule_count == 3u,
	    "  both chains, present where written");
	if (document && document->firewall && document->firewall->prerouting &&
	    document->firewall->prerouting->rule_count == 3u) {
		const ncfg_firewall_rule_t *voice = &document->firewall->prerouting->rules[1];
		const ncfg_firewall_rule_t *marked = &document->firewall->prerouting->rules[2];

		check(voice->action == NCFG_FIREWALL_NONE && strcmp(voice->set_mark, "0x20/0xf0") == 0 &&
		        voice->save_mark && voice->set_dscp.has && voice->set_dscp.value == 46,
		    "  continue, a masked mark normalised, a DSCP by name");
		check(strcmp(marked->mark, "0x3/0xf") == 0 && strcmp(marked->ct_mark, "0x5") == 0 &&
		        marked->dscp.has && marked->dscp.value == 48,
		    "  marks and a DSCP matched");
		check(strcmp(document->firewall->output.rules[0].set_mark, "0x9") == 0 &&
		        document->firewall->output.rules[1].notrack,
		    "  a mark set in output, and a rule that skips tracking");
	}
	ncfg_document_free(document);
	document = compiles("firewall {\n\tinput { policy = \"accept\" }\n}\n",
	    "a firewall without them has neither");
	check(document && document->firewall && !document->firewall->prerouting &&
	        !document->firewall->postrouting,
	    "  and is the document it was");
	ncfg_document_free(document);
	refuses("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\treject \"x\" { protocol = \"tcp\" }\n\t}\n}\n",
	    "cannot answer", "a reject in prerouting is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"x\" { notrack = true }\n\t}\n}\n",
	    "already run", "notrack in input is refused");
	refuses("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tcontinue \"x\" { set_mark = \"0x80000001\" }\n\t}\n}\n",
	    "keeps for itself", "a mark using netcfgd's bit is refused");
	refuses("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tcontinue \"x\" { protocol = \"tcp\" }\n\t}\n}\n",
	    "sets nothing", "a continue that sets nothing is refused");
	refuses("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tslot \"s\" { action = \"drop\"; match = \"from\" }\n\t}\n}\n",
	    "a slot in the prerouting chain", "a slot in prerouting is refused");
	refuses("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tcontinue \"x\" { set_mark = \"0x30/0x10\" }\n\t}\n}\n",
	    "not a mark", "a mark outside its mask is refused");
	refuses("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tcontinue \"x\" { set_dscp = \"af99\" }\n\t}\n}\n",
	    "not a DSCP", "a DSCP that is none is refused");
}

/* Any IP protocol, by word or number (10.1004). */
static void firewall_protocol_number_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"ospf\" { protocol = 89 }\n"
	    "\t\taccept \"exp\" { protocol = 253 }\n"
	    "\t\taccept \"dccp\" { protocol = \"dccp\"; port = 5004 }\n"
	    "\t\tdrop \"odd\" { not_protocol = [17, 253, \"vrrp\"] }\n\t}\n}\n",
	    "protocols by word and by number compile, and render back");
	check(document && document->firewall && document->firewall->input.rule_count == 4u &&
	        document->firewall->input.rules[0].protocol == NCFG_FIREWALL_PROTO_OSPF &&
	        document->firewall->input.rules[1].protocol == NCFG_FIREWALL_PROTO_NUMBER &&
	        document->firewall->input.rules[1].protocol_number == 253,
	    "  a number becomes its word where it has one, and stays a number otherwise");
	check(document && document->firewall && document->firewall->input.rule_count == 4u &&
	        document->firewall->input.rules[3].not_protocol_count == 3u &&
	        strcmp(document->firewall->input.rules[3].not_protocols[0], "udp") == 0 &&
	        strcmp(document->firewall->input.rules[3].not_protocols[1], "253") == 0,
	    "  and an excluded number the same way");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = 256 }\n\t}\n}\n",
	    "not an IP protocol", "a protocol past 255 is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { protocol = \"carrier-pigeon\" }\n\t}\n}\n",
	    "not a protocol netcfgd matches", "a protocol that is no word is refused");
}

/* A host list's addresses, named by a rule (10.1005). */
static void firewall_host_address_cases(void)
{
	ncfg_document_t *document;

	document = compiles("host_list \"printers\" { mac = [\"00:11:22:33:44:55\"]; "
	    "address = [\"10.0.0.20\", \"2001:DB8::20\", \"10.9.0.0/16\"] }\n"
	    "firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"print\" { protocol = \"tcp\"; port = 631; "
	    "from = [\"@host_list:printers\", \"192.0.2.1\"] }\n"
	    "\t\tdrop \"no-printers\" { protocol = \"tcp\"; port = 22; "
	    "not_from = \"@host_list:printers\" }\n\t}\n}\n",
	    "a rule naming a host list's addresses compiles, and renders back");
	check(document && document->host_list_count == 1u &&
	        document->host_lists[0].address_count == 3u &&
	        strcmp(document->host_lists[0].addresses[1], "2001:db8::20") == 0,
	    "  the list keeps its addresses in the kernel's spelling");
	if (document && document->firewall && document->firewall->input.rule_count == 2u) {
		const ncfg_firewall_rule_t *print = &document->firewall->input.rules[0];
		const ncfg_firewall_rule_t *none = &document->firewall->input.rules[1];

		check(print->from_count == 4u && strcmp(print->from[0], "10.0.0.20") == 0 &&
		        strcmp(print->from[3], "192.0.2.1") == 0 && print->from_written_count == 2u &&
		        strcmp(print->from_written[0], "@host_list:printers") == 0,
		    "  a rule's addresses resolved, what was written kept");
		check(none->not_from_count == 3u && strcmp(none->not_from[0], "10.0.0.20") == 0 &&
		        strcmp(none->not_from[2], "2001:db8::20") == 0,
		    "  and an exclusion's, IPv4 first");
	}
	ncfg_document_free(document);
	refuses("host_list \"x\" { mac = [\"00:11:22:33:44:55\"] }\n"
	    "firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"y\" { from = \"@host_list:x\" }\n\t}\n}\n",
	    "lists no `address`", "a host list with no address named by a rule is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"y\" { to = \"@host_list:nobody\" }\n\t}\n}\n",
	    "no `host_list` block declares", "a host list nobody declares is refused");
	refuses("host_list \"x\" { mac = []; address = [\"10.0.0.300\"] }\n",
	    "not an address or a network", "a host list's address that is none is refused");
}

/* A forwarded range, and a forward to this host (10.1006). */
static void port_forward_range_cases(void)
{
	ncfg_document_t *document;

	document = compiles("interface wan0 {\n\tconfig = \"203.0.113.1/24\"\n\tforwarding = true\n"
	    "\tport_forward \"games\" { protocol = \"udp\"; port = \"27000-27015\"; "
	    "to = \"192.168.1.10\" }\n}\n"
	    "interface lan0 {\n\tconfig = \"192.168.1.1/24\"\n"
	    "\tport_forward \"proxy\" { protocol = \"tcp\"; port = 80; to = \"@self\"; "
	    "to_port = 3128 }\n}\n",
	    "a forwarded range and a forward to this host compile, and render back");
	check(document && document->interface_count == 2u, "  both interfaces");
	if (document && document->interface_count == 2u) {
		const ncfg_interface_t *lan = &document->interfaces[0];
		const ncfg_interface_t *wan = &document->interfaces[1];

		check(wan->port_forward_count == 1u && wan->port_forwards[0].port == 27000 &&
		        wan->port_forwards[0].port_last == 27015 && !wan->port_forwards[0].to_port.has,
		    "  a range keeps its first and last port");
		check(lan->port_forward_count == 1u &&
		        strcmp(lan->port_forwards[0].to, NCFG_PORT_FORWARD_SELF) == 0,
		    "  and `@self` is kept as written");
	}
	ncfg_document_free(document);
	refuses("interface wan0 {\n\tport_forward \"x\" { protocol = \"tcp\"; port = \"80-90\"; "
	    "to = \"192.168.1.10\"; to_port = 8080 }\n}\n",
	    "the same ports", "a range with a to_port is refused");
	refuses("interface wan0 {\n\tport_forward \"x\" { protocol = \"tcp\"; port = 80; "
	    "to = \"@self\"; hairpin = false }\n}\n",
	    "no return path", "a forward to this host with hairpin is refused");
	refuses("interface wan0 {\n"
	    "\tport_forward \"x\" { protocol = \"tcp\"; port = \"80-90\"; to = \"192.168.1.10\" }\n"
	    "\tport_forward \"y\" { protocol = \"tcp\"; port = 85; to = \"192.168.1.11\" }\n}\n",
	    "would never match", "a port inside another forward's range is refused");
}

/* Source NAT to an address (10.1007). */
static void nat_address_cases(void)
{
	ncfg_document_t *document;

	document = compiles("interface wan0 {\n\tconfig = \"203.0.113.1/24\"\n"
	    "\tnat_address = \"2001:DB8::5\"\n}\n",
	    "an address to translate to compiles, and renders back");
	check(document && document->interface_count == 1u &&
	        document->interfaces[0].nat_address &&
	        strcmp(document->interfaces[0].nat_address, "2001:db8::5") == 0,
	    "  kept as the kernel prints it");
	check(document && document->interface_count == 1u && document->interfaces[0].nat.has &&
	        document->interfaces[0].nat.value,
	    "  and it is NAT without `nat = true` written");
	ncfg_document_free(document);
	document = compiles("interface wan0 {\n\tconfig = \"dhcp\"\n\tnat = \"ipv4\"\n}\n",
	    "NAT of IPv4 alone compiles, and renders back");
	check(document && document->interface_count == 1u && document->interfaces[0].nat.value &&
	        document->interfaces[0].nat_family &&
	        strcmp(document->interfaces[0].nat_family, "ipv4") == 0,
	    "  as NAT, with its family beside it");
	ncfg_document_free(document);
	refuses("interface wan0 {\n\tnat = \"ipv6\"\n}\n", "true, false or", "any other word is refused");
	refuses("interface wan0 {\n\tnat = \"ipv4\"\n\tnat_address = \"2001:db8::5\"\n}\n",
	    "translates IPv4 alone", "  and so is an IPv6 address to translate to beside it");
	refuses("interface wan0 {\n\tnat = false\n\tnat_address = \"203.0.113.9\"\n}\n",
	    "remove one", "an address to translate to beside `nat = false` is refused");
	refuses("interface wan0 {\n\tnat_address = \"203.0.113.0/24\"\n}\n",
	    "no prefix length", "a network to translate to is refused");
}

/* An htb tree, and a firewall rule choosing a class of it (10.1008). */
static void htb_cases(void)
{
	static const char *const device =
	    "device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	    "\t\tbandwidth = \"100mbit\"\n\t\tdefault = \"bulk\"\n"
	    "\t\tclass \"web\" { rate = \"40mbit\"; priority = 1 }\n"
	    "\t\tclass \"bulk\" { rate = \"10mbit\"; ceil = \"50mbit\"; queue = \"fq\" }\n"
	    "\t\tclass \"video\" { rate = \"20mbit\"; parent = \"web\" }\n\t}\n}\n";
	ncfg_document_t *document;
	char             text[2048];

	snprintf(text, sizeof(text), "%sfirewall {\n\tpostrouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tcontinue \"tv\" { protocol = \"udp\"; port = 5004; set_class = \"wan0:video\" }\n"
	    "\t}\n}\n", device);
	document = compiles(text, "an htb tree and a rule choosing its class compile, and render back");
	check(document && document->device_count == 1u && document->devices[0].qdisc &&
	        document->devices[0].qdisc->class_count == 3u &&
	        strcmp(document->devices[0].qdisc->classes[0].name, "bulk") == 0,
	    "  the classes kept sorted by name");
	check(document && document->firewall && document->firewall->postrouting &&
	        document->firewall->postrouting->rule_count == 1u &&
	        document->firewall->postrouting->rules[0].class_id == 0x6e0011,
	    "  and the rule's class resolved to its handle, 6e:11");
	ncfg_document_free(document);
	refuses("device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	    "\t\tdefault = \"a\"\n\t\tclass \"a\" { rate = \"1mbit\" }\n\t}\n}\n",
	    "needs a `bandwidth`", "an htb tree with no bandwidth is refused");
	refuses("device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	    "\t\tbandwidth = \"10mbit\"\n\t\tclass \"a\" { rate = \"1mbit\" }\n\t}\n}\n",
	    "needs a `default`", "an htb tree with no default is refused");
	refuses("device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	    "\t\tbandwidth = \"10mbit\"\n\t\tdefault = \"a\"\n\t\tclass \"a\" { rate = \"1mbit\" }\n"
	    "\t\tclass \"b\" { rate = \"1mbit\"; parent = \"a\" }\n\t}\n}\n",
	    "needs a `default`", "a default with classes under it is refused");
	refuses("device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	    "\t\tbandwidth = \"10mbit\"\n\t\tdefault = \"a\"\n\t\tclass \"a\" { rate = \"6mbit\" }\n"
	    "\t\tclass \"b\" { rate = \"6mbit\" }\n\t}\n}\n",
	    "more than the", "classes promised more than the link are refused");
	refuses("device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	    "\t\tbandwidth = \"10mbit\"\n\t\tdefault = \"a\"\n"
	    "\t\tclass \"a\" { rate = \"1mbit\"; ceil = \"20mbit\" }\n\t}\n}\n",
	    "ceiling below its rate or above", "a ceiling above the link's is refused");
	refuses("device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"htb\"\n"
	    "\t\tbandwidth = \"10mbit\"\n\t\tdefault = \"a\"\n"
	    "\t\tclass \"a\" { rate = \"1mbit\"; parent = \"b\" }\n"
	    "\t\tclass \"b\" { rate = \"1mbit\"; parent = \"a\" }\n\t}\n}\n",
	    "round a loop", "classes that are each other's parent are refused");
	refuses("device wan0 {\n\tkind = \"dummy\"\n\tqdisc {\n\t\tkind = \"cake\"\n"
	    "\t\tclass \"a\" { rate = \"1mbit\" }\n\t}\n}\n",
	    "htb tree's", "a class under cake is refused");
	refuses("device wan0 {\n\tqdisc = \"htb\"\n}\n", "write it as a",
	    "htb in the short form is refused");
	snprintf(text, sizeof(text), "%sfirewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"tv\" { set_class = \"wan0:video\" }\n\t}\n}\n", device);
	refuses(text, "before the kernel routes", "choosing a class in input is refused");
	snprintf(text, sizeof(text), "%sfirewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"tv\" { set_class = \"wan0:web\" }\n\t}\n}\n", device);
	refuses(text, "no classes under it", "choosing a class with classes under it is refused");
	snprintf(text, sizeof(text), "%sfirewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\taccept \"tv\" { set_class = \"lan0:video\" }\n\t}\n}\n", device);
	refuses(text, "no classes under it", "choosing a class of a device with no tree is refused");
}

/* `over` as bytes a second per address, either end (10.1009). */
static void over_rate_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tdrop \"up\" { interface = \"lan0\"; over = \"5mbit\" }\n"
	    "\t\tdrop \"down\" { out_interface = \"lan0\"; over = \"5mbit\"; over_by = \"destination\" }\n"
	    "\t}\n}\n", "caps written as rules compile, and render back");
	check(document && document->firewall && document->firewall->forward.rule_count == 2u &&
	        strcmp(document->firewall->forward.rules[0].over, "B625000/1s") == 0 &&
	        strcmp(document->firewall->forward.rules[1].over, "B625000/1s@dst") == 0,
	    "  each a byte meter, the second keyed on the destination");
	ncfg_document_free(document);
	refuses("firewall {\n\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tdrop \"x\" { over = \"8/1m\"; over_by = \"destination\" }\n\t}\n}\n",
	    "for a rate in bytes", "a count of packets per destination is refused");
	refuses("firewall {\n\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tdrop \"x\" { over = \"5mbit\"; over_by = \"both\" }\n\t}\n}\n",
	    "`source` or `destination`", "an over_by that is neither end is refused");
	refuses("firewall {\n\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tdrop \"x\" { over = \"4bit\" }\n\t}\n}\n",
	    "less than a byte", "a rate under a byte a second is refused");
	/* A whole rule's rate in bytes (10.1010): arriving traffic policed. */
	document = compiles("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"police\" { interface = \"wan0\"; limit_over = \"50mbit\" }\n"
	    "\t\taccept \"some\" { limit = \"1gbit\" }\n\t}\n}\n",
	    "a policer compiles, and renders back");
	check(document && document->firewall && document->firewall->prerouting &&
	        document->firewall->prerouting->rule_count == 2u &&
	        strcmp(document->firewall->prerouting->rules[0].limit_over, "B6250000/1s") == 0 &&
	        strcmp(document->firewall->prerouting->rules[1].limit, "B125000000/1s") == 0,
	    "  each limit kept as bytes a second");
	ncfg_document_free(document);
}

/* Chains of the firewall's own, reached by jump and goto (10.1011). */
static void user_chain_cases(void)
{
	ncfg_document_t *document;

	document = compiles("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\tjump \"ssh\" { protocol = \"tcp\"; port = 22; chain = \"guard\" }\n\t}\n"
	    "\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tgoto \"lan\" { interface = \"lan0\"; chain = \"lan\" }\n\t}\n"
	    "\tchain \"guard\" {\n\t\tdrop \"flood\" { over = \"8/15m\" }\n"
	    "\t\tjump \"more\" { chain = \"lan\" }\n\t\taccept \"rest\" { }\n\t}\n"
	    "\tchain \"lan\" {\n\t\taccept \"web\" { protocol = \"tcp\"; port = 443 }\n\t}\n}\n",
	    "chains of the firewall's own compile, and render back");
	check(document && document->firewall && document->firewall->chain_count == 2u &&
	        strcmp(document->firewall->chains[0].name, "guard") == 0 &&
	        document->firewall->chains[0].rule_count == 3u &&
	        document->firewall->input.rules[0].action == NCFG_FIREWALL_JUMP &&
	        strcmp(document->firewall->input.rules[0].jump, "guard") == 0 &&
	        document->firewall->forward.rules[0].action == NCFG_FIREWALL_GOTO,
	    "  sorted by name, each jump naming where it goes");
	ncfg_document_free(document);
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\tjump \"x\" { protocol = \"tcp\" }\n\t}\n}\n",
	    "needs the `chain` it goes to", "a jump with no chain is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\taccept \"x\" { chain = \"guard\" }\n\t}\n\tchain \"guard\" { }\n}\n",
	    "only a `jump` or `goto`", "a chain named by an accept is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\tjump \"x\" { chain = \"nowhere\" }\n\t}\n}\n",
	    "not a `chain` of", "a jump to a chain nobody wrote is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\tjump \"x\" { chain = \"a\" }\n\t}\n"
	    "\tchain \"a\" { jump \"y\" { chain = \"b\" } }\n"
	    "\tchain \"b\" { goto \"z\" { chain = \"a\" } }\n}\n",
	    "reached again by its own jumps", "chains jumping round a loop are refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"drop\"\n"
	    "\t\tjump \"x\" { chain = \"out\" }\n\t}\n"
	    "\tchain \"out\" { drop \"y\" { out_interface = \"wan0\" } }\n}\n",
	    "reached from input", "a chain reached from a hook it does not fit is refused");
	document = compiles("firewall {\n\tforward {\n\t\tpolicy = \"drop\"\n"
	    "\t\tjump \"x\" { chain = \"out\" }\n\t}\n"
	    "\tchain \"out\" { drop \"y\" { out_interface = \"wan0\" } }\n}\n",
	    "the same chain reached from forward compiles");
	ncfg_document_free(document);
	refuses("firewall {\n\tchain \"input\" { }\n}\n", "not a base chain's",
	    "a chain named as a base chain is refused");
	refuses("firewall {\n\tchain \"a\" { policy = \"drop\" }\n}\n", "has no policy",
	    "a policy on a chain of the firewall's own is refused");
	refuses("firewall {\n\tchain \"a\" { continue \"x\" { notrack = true } }\n}\n",
	    "which a jump does not reach", "notrack in a chain of the firewall's own is refused");
	/* The reverse-path check (10.1013). */
	document = compiles("firewall {\n\tprerouting {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"spoofed\" { spoofed = true }\n\t}\n}\n",
	    "the reverse-path check compiles, and renders back");
	check(document && document->firewall && document->firewall->prerouting &&
	        document->firewall->prerouting->rules[0].spoofed,
	    "  kept on the rule");
	ncfg_document_free(document);
	refuses("firewall {\n\toutput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { spoofed = true }\n\t}\n}\n",
	    "only a packet that came in", "the reverse-path check in output is refused");
	refuses("firewall {\n\tinput {\n\t\tpolicy = \"accept\"\n"
	    "\t\tdrop \"x\" { spoofed = false }\n\t}\n}\n",
	    "what leaving it out does", "spoofed = false is refused as saying nothing");
}

/* What an interface translates, said apart from its block (10.1066). */
static void translation_cases(void)
{
	ncfg_document_t *document;

	document = compiles("translation \"wan0\" {\n\tnat = true\n\tclamp_mss = true\n"
	    "\tport_forward \"web\" { protocol = \"tcp\"; port = 443; to = \"192.168.1.10\" }\n}\n"
	    "interface wan0 {\n\tconfig = \"192.0.2.2/24\"\n\tnat = true\n}\n",
	    "a translation joins its interface, written before it and saying one thing again");
	check(document && document->interface_count == 1u && document->interfaces[0].nat.value &&
	        document->interfaces[0].clamp_mss && document->interfaces[0].port_forward_count == 1u &&
	        document->interfaces[0].addressing_count == 1u, "  which keeps what its block says");
	ncfg_document_free(document);
	document = compiles("interface wan0 {\n\tconfig = \"192.0.2.2/24\"\n}\n"
	    "firewall {\n\treplaces = [\"iptables:filter/INPUT\"]\n\tinput { policy = \"accept\" }\n}\n"
	    "translation \"wan0\" {\n\tnat = true\n"
	    "\treplaces = [\"iptables:nat/POSTROUTING\", \"iptables:filter/INPUT\"]\n}\n",
	    "what it replaces goes to the firewall");
	check(document && document->firewall && document->firewall->replace_count == 2u,
	    "  each once");
	ncfg_document_free(document);
	refuses("interface wan0 {\n\tnat = false\n}\ntranslation \"wan0\" { nat = true }\n",
	    "set otherwise by `interface wan0`", "a disagreement is refused");
	refuses("interface wan0 {\n\tport_forward \"a\" { protocol = \"tcp\"; port = 1; to = \"10.0.0.1\" }\n}\n"
	    "translation \"wan0\" { port_forward \"a\" { protocol = \"tcp\"; port = 1; to = \"10.0.0.2\" } }\n",
	    "already set", "  and one port sent to two hosts");
	refuses("translation \"wan9\" { nat = true }\n", "name of an interface",
	    "a translation for no interface is refused");
	refuses("interface wan0 { }\ntranslation \"wan0\" { config = \"192.0.2.1/24\" }\n",
	    "not a translation's", "and one that would set an address");
	refuses("interface wan0 { }\ntranslation \"wan0\" { replaces = [\"iptables:nat/POSTROUTING\"] }\n",
	    "kept by the `firewall`", "and one that replaces with no firewall");
}

static void switch_cases(void)
{
	ncfg_document_t        *document;
	const ncfg_interface_t *interface;

	document = compiles("switch wg0 { up = false }\n"
	    "interface wg0 {\n\tconfig = \"10.9.0.2/24\"\n}\n",
	    "a switch before the interface it names compiles");
	if (document) {
		interface = interface_named(document, "wg0");
		check(interface && !interface->enabled, "  and holds the interface down");
		ncfg_document_free(document);
	}
	document = compiles("interface wg0 {\n\tconfig = \"10.9.0.2/24\"\n\tenabled = false\n}\n"
	    "switch wg0 { up = true }\n",
	    "a switch can hold up an interface its block disables");
	if (document) {
		interface = interface_named(document, "wg0");
		check(interface && interface->enabled, "  and the switch is what holds");
		ncfg_document_free(document);
	}
	document = compiles("interface eth0 {\n\tconfig = \"dhcp\"\n\tup {\necho up\n\t}\n}\n",
	    "`up {` is still a hook");
	if (document) {
		interface = interface_named(document, "eth0");
		check(interface && interface->hook_count == 1u, "  with its one body");
		ncfg_document_free(document);
	}
	refuses("switch wg1 { up = false }\ninterface wg0 {\n\tconfig = \"dhcp\"\n}\n",
	    "names no interface", "a switch naming no interface is refused");
	refuses("switch wg0 { }\ninterface wg0 {\n\tconfig = \"dhcp\"\n}\n", "says nothing",
	    "a switch that says nothing is refused");
	refuses("switch wg0 { up = false; down = true }\ninterface wg0 {\n\tconfig = \"dhcp\"\n}\n",
	    "unknown switch key", "a switch key other than `up` is refused");
	refuses("switch wg0 { up = \"no\" }\ninterface wg0 {\n\tconfig = \"dhcp\"\n}\n", "",
	    "a switch that is not a boolean is refused");
}

/*
 * A managed switch (10.1117): its VLANs as their canonical text in VID order,
 * `t` after a tagged port, the credentials as references; and each way the
 * block can be wrong refused with a sentence that names it.
 */
static const char managed_switch_head[] = "managed_switch \"core\" {\n\taddress = \"10.0.0.2\"\n"
    "\tsnmp {\n\t\tuser = \"netcfgd\"\n\t\tauth_secret = \"@secret:core-auth\"\n"
    "\t\tprivacy_secret = \"@secret:core-privacy\"\n\t}\n\tuplinks = \"24\"\n";

static void managed_switch_case(const char *body, const char *says, const char *what)
{
	char text[2048];

	snprintf(text, sizeof(text), "%s%s}\n", managed_switch_head, body);
	refuses(text, says, what);
}

static void managed_switch_cases(void)
{
	ncfg_document_t *document;
	char             text[2048];

	snprintf(text, sizeof(text), "%s\tvlans = [\"10: 4  5 24t\", \" 1 : 1 2 3 24\"]\n"
	    "\tvlan_names = [\"10:staff\"]\n\tport \"5\" { alias = \"printer\"; poe = false }\n"
	    "\tport \"4\" { enabled = true }\n}\n", managed_switch_head);
	document = compiles(text, "a managed switch with two VLANs and two ports compiles");
	check(document && document->managed_switch_count == 1u &&
	        document->managed_switches[0].vlan_count == 2u &&
	        strcmp(document->managed_switches[0].vlans[0], "1: 1 2 3 24") == 0 &&
	        strcmp(document->managed_switches[0].vlans[1], "10: 4 5 24t") == 0,
	    "  each VLAN its canonical text, in VID order");
	check(document && document->managed_switch_count == 1u &&
	        document->managed_switches[0].vlan_name_count == 1u &&
	        strcmp(document->managed_switches[0].vlan_names[0], "10: staff") == 0,
	    "  a VLAN's name as \"VID: NAME\"");
	check(document && document->managed_switch_count == 1u &&
	        document->managed_switches[0].port_count == 2u &&
	        strcmp(document->managed_switches[0].ports[0].name, "4") == 0 &&
	        document->managed_switches[0].ports[1].poe.has &&
	        !document->managed_switches[0].ports[1].poe.value &&
	        document->managed_switches[0].auth_secret &&
	        strcmp(document->managed_switches[0].auth_secret->name, "core-auth") == 0,
	    "  its ports by name, and its secrets as references");
	ncfg_document_free(document);

	managed_switch_case("\tvlans = [\"10: 1 2\", \"20: 2 3\"]\n", "untagged in VLAN 10 and VLAN 20",
	    "a port untagged in two VLANs is refused");
	managed_switch_case("\tvlans = [\"1:\"]\n", "VLAN 1 cannot be one that must not exist",
	    "VLAN 1 written as one that must not exist is refused");
	managed_switch_case("\tvlans = [\"4095: 1\"]\n", "outside 1 to 4094", "VLAN 4095 is refused");
	managed_switch_case("\tvlans = [\"10: 1 1\"]\n", "names port `1` twice", "a port named twice is refused");
	managed_switch_case("\tvlans = [\"10: 1\", \"10: 2\"]\n", "given twice", "a VLAN given twice is refused");
	managed_switch_case("\tvlans = [\"10: 1\"]\n\tvlan_names = [\"20: guests\"]\n", "does not hold",
	    "a name for a VLAN the block does not hold is refused");
	managed_switch_case("\tsnmp { auth = \"md5\" }\n", "MD5 is refused", "MD5 is refused by name");
	managed_switch_case("\tsnmp { privacy = \"des\" }\n", "DES is", "DES is refused by name");
	managed_switch_case("\tport \"4\" { speed = 100 }\n", "unknown switch port key",
	    "a port key there is none of is refused");
	refuses("managed_switch \"core\" {\n\taddress = \"10.0.0.2\"\n\tsnmp { version = \"2c\" }\n}\n",
	    "no `community_secret`", "v2c without a community secret is refused");
	refuses("managed_switch \"core\" {\n\taddress = \"10.0.0.2\"\n\tsnmp {\n\t\tuser = \"u\"\n"
	    "\t\tauth_secret = \"@secret:a\"\n\t\tprivacy_secret = \"@secret:p\"\n\t}\n"
	    "\tvlans = [\"10: 1\"]\n}\n", "names no `uplinks`", "managed VLANs without uplinks are refused");
	refuses("managed_switch \"core\" {\n\tsnmp {\n\t\tuser = \"u\"\n\t\tauth_secret = \"@secret:a\"\n"
	    "\t\tprivacy = \"none\"\n\t}\n}\n", "has no `address`", "a switch with no address is refused");
}

/*
 * A router's switch (10.1094): its VLANs, kept as their canonical text in VID
 * order, so that two spellings of one table are one document; and each way an
 * entry can be wrong refused with a sentence that names it.
 */
static void swconfig_cases(void)
{
	ncfg_document_t *document;

	document = compiles("swconfig \"switch0\" {\n\tvlans = [\"2:1 6t\", \" 1 : 0  2 3 4 6t \"]\n}\n",
	    "a switch with two VLANs compiles");
	check(document && document->swconfig_count == 1u &&
	        strcmp(document->swconfigs[0].name, "switch0") == 0 &&
	        document->swconfigs[0].vlan_count == 2u &&
	        strcmp(document->swconfigs[0].vlans[0], "1: 0 2 3 4 6t") == 0 &&
	        strcmp(document->swconfigs[0].vlans[1], "2: 1 6t") == 0,
	    "  each VLAN its canonical text, in VID order");
	ncfg_document_free(document);
	document = compiles("swconfig \"switch0\" {\n\tvlans = \"10: 0 6t\\n2: 1 6t\"\n}\n",
	    "one string, a VLAN a line, is the same list");
	check(document && document->swconfig_count == 1u && document->swconfigs[0].vlan_count == 2u &&
	        strcmp(document->swconfigs[0].vlans[0], "2: 1 6t") == 0 &&
	        strcmp(document->swconfigs[0].vlans[1], "10: 0 6t") == 0,
	    "  and 2 comes before 10");
	ncfg_document_free(document);
	document = compiles("switch wg0 { up = false }\ndevice wg0 { kind = \"dummy\" }\n"
	    "interface wg0 { config = \"192.0.2.1/24\" }\n",
	    "`switch` is still the block that holds a link down");
	check(document && document->swconfig_count == 0u, "  and makes no swconfig switch");
	ncfg_document_free(document);

	refuses("swconfig \"switch0\" {\n\tvlans = [\"1 0 6t\"]\n}\n", "its VID, a colon",
	    "a VLAN with no colon is refused");
	refuses("swconfig \"switch0\" {\n\tvlans = [\"4095: 0 6t\"]\n}\n", "outside 1 to 4094",
	    "VLAN 4095 is refused");
	refuses("swconfig \"switch0\" {\n\tvlans = [\"1: 0 0 6t\"]\n}\n", "named twice",
	    "a port named twice is refused");
	refuses("swconfig \"switch0\" {\n\tvlans = [\"1: 0 6x\"]\n}\n", "not a list of switch ports",
	    "a port that is no number is refused");
	refuses("swconfig \"switch0\" {\n\tvlans = [\"1:\"]\n}\n", "names no port",
	    "a VLAN with no port is refused");
	refuses("swconfig \"switch0\" {\n\tvlans = [\"1: 0 6t\", \"1: 2 6t\"]\n}\n", "given twice",
	    "a VLAN given twice is refused");
	refuses("swconfig \"switch0\" {\n}\n", "names no VLAN", "a switch with no VLANs is refused");
	refuses("swconfig \"switch0\" {\n\tports = 7\n}\n", "unknown swconfig key",
	    "a key it does not hold is refused");
	refuses("swconfig \"sw itch\" {\n\tvlans = [\"1: 0 6t\"]\n}\n", "not a switch's name",
	    "a name no switch has is refused");
	refuses("swconfig \"switch0\" {\n\tvlans = [\"1: 0 6t\"]\n}\n"
	    "swconfig \"switch0\" {\n\tvlans = [\"2: 1 6t\"]\n}\n", "override swconfig switch0",
	    "one switch declared twice is refused, as any block is");
}

int main(void)
{
	addressing_cases();
	route_cases();
	precedence_cases();
	global_cases();
	translation_cases();
	switch_cases();
	firewall_tunnel_protocol_cases();
	clamp_mss_cases();
	firewall_port_range_cases();
	firewall_reset_cases();
	firewall_exclusion_cases();
	firewall_source_port_cases();
	firewall_reject_with_cases();
	firewall_tcp_flag_cases();
	firewall_limit_cases();
	firewall_connections_cases();
	firewall_owner_cases();
	firewall_mangle_cases();
	firewall_protocol_number_cases();
	firewall_host_address_cases();
	port_forward_range_cases();
	nat_address_cases();
	htb_cases();
	over_rate_cases();
	user_chain_cases();
	firewall_icmp_type_cases();
	firewall_log_cases();
	dns_cases();
	network_cases();
	access_point_cases();
	host_list_cases();
	firewall_mac_cases();
	firewall_out_interface_cases();
	firewall_slot_cases();
	firewall_preset_cases();
	isolated_port_cases();
	wol_cases();
	zone_cases();
	firewall_schedule_cases();
	mesh_cases();
	the_compiler_and_the_renderer_agree_about_bands();
	device_cases();
	kind_cases();
	vlan_id_cases();
	qdisc_cases();
	rule_cases();
	firewall_cases();
	linkset_cases();
	bluetooth_cases();
	interface_cases();
	diagnostic_cases();
	ownership_cases();
	cable_and_wifi_is_one_word();
	the_shipped_profiles_compile();
	example_cases();
	provenance_cases();
	swconfig_cases();
	managed_switch_cases();

	if (failures) {
		printf("\n%d check(s) failed\n", failures);
		return 1;
	}
	printf("\nevery check passed\n");
	return 0;
}
