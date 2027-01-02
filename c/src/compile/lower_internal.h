/*
 * lower_internal.h -- what the lowering files share.
 *
 * Private to `src/compile/lower*.c`. Nothing outside this directory includes
 * it, and nothing in `lower.h` mentions any of it.
 *
 * WHY THE LOWERING IS SEVERAL FILES
 *   The Rust it replaces is one 5,166-line module, which is the largest file
 *   in the compiler by a factor of three. It is split here by the block the
 *   code is about -- interface, device, network, rule -- because that is the
 *   axis along which somebody reads it: a question about `access_point` is
 *   answered in one file rather than by scrolling past wireguard peers. The
 *   shared readers are here and in `lower_value.c` so that there is one
 *   `as_string` and one "is this an interface name", which is the property
 *   the Rust got from having a single module.
 *
 * THE FAILURE MODEL, WHICH IS `buf.h`'S
 *   `ncfg_lower_ctx_t.failed` is set by the first allocation that fails and
 *   never cleared, and every allocator here is a no-op afterwards. That is
 *   what lets a hundred lowering sites be written without an out-of-memory
 *   branch each -- which is what makes the error handling get done at all --
 *   and the entry point checks once, at the end, and hands back nothing.
 *
 *   A *diagnostic* is a different thing from a failure: it means the operator
 *   wrote something wrong, the lowering carries on so that the next mistake is
 *   found too, and the document is discarded at the end.
 */
#ifndef NCFG_LOWER_INTERNAL_H
#define NCFG_LOWER_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/lower.h"

/* ------------------------------------------------------------------------ *
 * The merged form
 * ------------------------------------------------------------------------ */

/*
 * One statement of a merged block, with the file it was written in.
 *
 * Every block carries a list of these rather than using the AST's items
 * directly, and the reason is `global`: it is folded together from several
 * files, so one block's items do not all come from one place. Built for every
 * block rather than only for that one, because a special case that exists for
 * a single head is a special case somebody reads the wrong way round.
 */
typedef struct {
	const ncfg_ast_item_t *item;
	const char            *source;
} ncfg_merged_item_t;

typedef struct {
	const ncfg_ast_block_t *block;
	const char             *source;
	ncfg_merged_item_t     *items;
	size_t                  item_count;
	size_t                  item_capacity;
} ncfg_merged_block_t;

typedef struct {
	const ncfg_ast_assignment_t *assignment;
	const char                  *source;
} ncfg_merged_assignment_t;

struct ncfg_merged {
	ncfg_merged_block_t      *blocks;
	size_t                    block_count;
	size_t                    block_capacity;
	ncfg_merged_assignment_t *assignments;
	size_t                    assignment_count;
	size_t                    assignment_capacity;
};

/* ------------------------------------------------------------------------ *
 * The state one lowering carries
 * ------------------------------------------------------------------------ */

typedef struct {
	/* The file whose text the current item came from, for a diagnostic. */
	const char             *source;
	ncfg_lower_diags_t     *diags;
	const ncfg_hook_sink_t *hooks;
	ncfg_document_t        *document;
	/* Where each field was written, or NULL for a caller that wants none.
	 * Appended to by `ncfg_record` and by nothing else. */
	ncfg_provenance_t      *provenance;
	/* Set by the first allocation failure and never cleared. */
	int                     failed;
	/* Where `global { upnp { } }` was written, for the refusal that needs
	 * every interface lowered first (0310). */
	ncfg_span_t             between_span[3]; /* and `iptv`, `ipv6_relay` (10.1178, 10.1179) */
	/* The last tunnel with an address shared by ports (10.1210), for what its
	 * interface may not say. */
	ncfg_span_t             shared_span;
	const char             *shared_source;
	int                     has_clat; /* a device is `464xlat` already (10.1181) */
	const char             *between_source[3];
	/* And `mdns_between`, for the same (10.1176). */
	ncfg_span_t             mdns_span;
	const char             *mdns_source;
	/* The last `away_from` read (10.1186), for what it is given to. */
	ncfg_span_t             away_span;
	const char             *away_source;
	/* An `openconnect` block, for its `interface` (10.1215). */
	ncfg_span_t             vpn_span;
	const char             *vpn_source;
	/* Where the firewall's `presets` was written, for a preset it names and
	 * nothing defines (0341). */
	ncfg_span_t             presets_span;
	const char             *presets_source;
	/* Where the first `zone` block or interface `zone` was written, for the
	 * refusals that need every block lowered first (10.927). */
	ncfg_span_t             zones_span;
	const char             *zones_source;
	int                     zones_seen;
	/* `global { cable_and_wifi = ... }` (10.1040): what the cable and the
	 * radio are to be. Expanded once every block is lowered, and **not kept in
	 * the document**: the document holds what it expanded to, so a rendering
	 * recompiles to the same thing and `ncfg show` says what runs. */
	int                     cable_and_wifi; /* ncfg_cable_and_wifi_t */
	ncfg_span_t             cable_and_wifi_span;
	const char             *cable_and_wifi_source;
} ncfg_lower_ctx_t;

typedef enum {
	NCFG_CABLE_AND_WIFI_UNSAID = 0,
	/* The `uplink` set: the cable while one is in, the wifi when not. */
	NCFG_CABLE_AND_WIFI_SWITCH,
	/* One active-backup bond, primary the cable: one address, connections kept. */
	NCFG_CABLE_AND_WIFI_BOND,
	/* Both up, each its own address, the metrics decide: no set. */
	NCFG_CABLE_AND_WIFI_ANY
} ncfg_cable_and_wifi_t;

/* Note that something could not be allocated. Sticky. */
void ncfg_lower_oom(ncfg_lower_ctx_t *ctx);

/*
 * Report a mistake in the configuration at `span`.
 *
 * One sentence, with any help joined on after a colon -- `parse.h`'s rule, so
 * that a grep for a diagnostic finds all of it rather than half.
 */
void ncfg_diag(ncfg_lower_ctx_t *ctx, ncfg_span_t span, const char *format, ...);

/* Whether any diagnostic has been reported, which is what decides whether the
 * document is handed over. */
int ncfg_diags_any(const ncfg_lower_ctx_t *ctx);

/* ------------------------------------------------------------------------ *
 * Where a field was written
 * ------------------------------------------------------------------------ */

/*
 * Record that the field at `format` was written at `span`, in `source`.
 *
 * Nothing happens where the context was given no table, which is the ordinary
 * case: `ncfg_compile` asks for none and pays one NULL test per field for it.
 *
 * **`source` is an argument and is deliberately not read from the context.**
 * `lex.h`'s span carries no source id (0263), so the file name has to come
 * from beside the span rather than out of it -- and `ctx->source` is a
 * *moving* variable, reassigned per item as a block is walked. A record taken
 * after that walk would name whichever file the block's last item came from,
 * which on a `global` folded out of two drop-ins is a different file from the
 * one the block was opened in. So the caller passes the name it means:
 * `block->source` where the block is the subject, `ctx->source` where the item
 * being lowered is.
 *
 * A path that does not fit the buffer records nothing rather than a truncated
 * key: a key spelled wrong is a lookup that misses while the table looks full,
 * which is the one failure `explain` cannot see. So is the bound:
 * `NCFG_PROVENANCE_MAX` entries and no more.
 */
void ncfg_record(ncfg_lower_ctx_t *ctx, const char *source, ncfg_span_t span, const char *format,
    ...);

/* ------------------------------------------------------------------------ *
 * Allocation
 * ------------------------------------------------------------------------ */

/* A copy of `text`, or NULL with the context marked failed. Copying NULL is
 * NULL and is not a failure. */
char *ncfg_dup(ncfg_lower_ctx_t *ctx, const char *text);

/*
 * Append one zeroed element to a counted array, and return it.
 *
 * `array` is the address of the `T *`. The array is grown to exactly the new
 * count: these lists are tens of entries at most, and exact sizing means the
 * document's own free walk -- which knows a pointer and a count and no
 * capacity -- describes the allocation exactly.
 */
void *ncfg_push(ncfg_lower_ctx_t *ctx, void *array, size_t *count, size_t element_size);

/* The same, for a list of strings. `text` is copied. */
int ncfg_push_string(ncfg_lower_ctx_t *ctx, char ***array, size_t *count, const char *text);

/* Take ownership of an already-allocated string, which saves a copy where the
 * caller built the text itself. Frees `text` and fails on out of memory. */
int ncfg_push_string_owned(ncfg_lower_ctx_t *ctx, char ***array, size_t *count, char *text);

/* Whether a list of strings already holds this one. */
int ncfg_has_string(char *const *array, size_t count, const char *text);

/*
 * Releasing a piece of a document that never became part of one.
 *
 * **The document's own free walk is table-driven and private to the model**,
 * and it can only be asked to free a whole document. A block this module
 * refuses after it has already built half of it -- a network with no `wifi`, a
 * rule with no `priority` -- never reaches the document, so these are what
 * stop a refusal from being a leak. There is one per aggregate, which is
 * `base.h`'s third convention applied to the pieces rather than to the whole.
 */
void ncfg_strings_free(char **list, size_t count);
void ncfg_security_free(ncfg_security_t *security);
/* An access point's RADIUS server and its VLANs (10.947, 10.949). */
void ncfg_radius_free(ncfg_radius_config_t *radius);
void ncfg_dns_policy_free(ncfg_dns_policy_t *dns);
/* One source's own allocations, leaving it zeroed; the array is the caller's. */
void ncfg_address_source_release(ncfg_address_source_t *one);
void ncfg_address_sources_free(ncfg_address_source_t *list, size_t count);
void ncfg_routes_free(ncfg_route_t *list, size_t count);
void ncfg_hooks_free(ncfg_hook_ref_t *list, size_t count);

/* ------------------------------------------------------------------------ *
 * Words
 * ------------------------------------------------------------------------ */

/* One word of a list or a string, with the span to complain at. */
typedef struct {
	char       *text;
	ncfg_span_t span;
} ncfg_word_t;

typedef struct {
	ncfg_word_t *at;
	size_t       count;
} ncfg_words_t;

void ncfg_words_free(ncfg_words_t *words);

/* Every firewall rule's `@host_list:NAME` addresses resolved (10.1005), once
 * every block is read, as its stations are. */
void ncfg_lower_firewall_host_addresses(ncfg_lower_ctx_t *ctx, ncfg_span_t span);
/* Each rule's `set_class` resolved to its class's handle (10.1008). */
void ncfg_lower_firewall_classes(ncfg_lower_ctx_t *ctx, ncfg_span_t span);

/* ------------------------------------------------------------------------ *
 * Reading a value
 *
 * Each returns 1 and writes `*out`, or returns 0 having reported why -- which
 * is `value.h`'s convention, for its reason: a reader that returned the first
 * variant on a misspelling would be the silent version of the same defect.
 * ------------------------------------------------------------------------ */

char *ncfg_as_string(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value);
int   ncfg_as_bool(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, int *out);
int   ncfg_as_i64(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, int64_t *out);
int   ncfg_as_u32(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, int64_t *out);
/* `as_u32` into an `ncfg_optint_t`, which is what most of the model's numbers
 * are. Leaves the slot alone where the value was not a number. */
void  ncfg_as_u32_opt(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, ncfg_optint_t *out);
/*
 * `as_u32` narrowed to `high`, dropped **silently** where it does not fit.
 *
 * The Rust spells this `as_u32(..).and_then(|n| u16::try_from(n).ok())` at six
 * sites, and the `.ok()` is why `listen_port = 70000` compiles to a document
 * with no listen port and no diagnostic. Preserved rather than corrected: the
 * port is judged against the Rust's own tests for the same behaviour, and the
 * places this is wrong are named in the record rather than fixed one at a time
 * here.
 */
void  ncfg_as_narrow_opt(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, int64_t high,
    ncfg_optint_t *out);

/* A string splits on whitespace, a list gives its elements. */
int ncfg_as_words(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, ncfg_words_t *out);
/* A string splits on newlines, a list gives its elements. The netifrc spelling
 * puts several addresses or routes in one quoted string, one per line, and
 * that is the shape most existing configs are in. */
int ncfg_as_lines(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, ncfg_words_t *out);

/* `"@secret:NAME"` or `"@secret:provider:NAME"`. */
int ncfg_as_secret(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, ncfg_secret_ref_t *out);
/* A path on this machine, or `@secret:` content netcfgd holds. */
int ncfg_as_cert_source(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value,
    ncfg_cert_source_t *out);
/* One of the three drift policies. */
int ncfg_as_drift(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value, int *out);

/* ------------------------------------------------------------------------ *
 * Names, addresses and the other small checks
 * ------------------------------------------------------------------------ */

/* Why the name matters, where a link is referred to. */
extern const char *const ncfg_link_name_help;
/* The same, where a block is named for the link it declares. */
extern const char *const ncfg_link_label_help;

/* What an operator writes when the network's name is not theirs to state:
 * `ssid = "@bssid"`, the SSID being whatever the access points in `bssid` are
 * advertising. Declared here rather than left static to `lower_network.c`
 * because the RENDERER needs the same spelling -- a network with no stated SSID
 * has to be written back with this marker, and a second copy of the string is
 * how the two halves would come to disagree about what the language says. */
extern const char *const ncfg_ssid_from_bssid;

/* A queueing discipline's spelling, as `ncfg_qdisc_kind` reads it back. Shared
 * with the renderer so the closed set has one home. NULL for a kind out of
 * range, which `ncfg_render_word_or_gap` turns into a visible gap. */
const char *ncfg_qdisc_kind_name(int kind);

/*
 * A tunnel's mode word, and whether that mode's outer header is IPv6.
 *
 * Exposed for the renderer, which had grown a second copy of the word list --
 * the fault 10.381 names, committed by the same hand that recorded it. The
 * family rule travels with the words because the renderer has to refuse what
 * `lower_tunnel` refuses: a `geneve` whose `remote` is IPv6 is a document the
 * language cannot express, so writing it back produces a profile that does not
 * compile.
 */
const char *ncfg_tunnel_mode_name(int kind);
int         ncfg_tunnel_is_v6(int kind);

/* The one place the "not an interface name" diagnostic is built. */
int   ncfg_name_ok(ncfg_lower_ctx_t *ctx, const char *text, ncfg_span_t span, const char *help);
/* A string that has to be a name the kernel would take for a link. */
char *ncfg_as_interface_name(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value);

/* A block's label, or NULL having said that it needs one. */
char *ncfg_require_label(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block);

/* An ICMP or ICMPv6 type's name as nft spells it, or NULL for one with none
 * here; and the number a name stands for, or -1 (0333). `icmpv6` is nonzero
 * for ICMPv6, whose numbers are its own. */
const char *ncfg_icmp_type_name(int icmpv6, int64_t type);
int64_t ncfg_icmp_type_number(int icmpv6, const char *name);
/* The same, for a block whose label names a link. */
char *ncfg_require_interface_label(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block);

/* The kernel's own spelling of an address or prefix, or NULL where it is not
 * one. This is `value.h`'s `ncfg_address_canonical`, which records what it
 * cost when it was missing. */
char *ncfg_canonical_address(ncfg_lower_ctx_t *ctx, const char *text);
/* Whether text is an address with no prefix length. */
int   ncfg_is_bare_address(const char *text);
/* Whether text is `address/length`, which is what an allowed IP is. */
int   ncfg_is_prefix(const char *text);
/* Reject an address that is not `IP/prefixlen` here rather than at apply time,
 * when the interface is half configured. */
int   ncfg_check_cidr(ncfg_lower_ctx_t *ctx, const char *text, ncfg_span_t span);
/*
 * The network a prefix names, masked.
 *
 * Returns 1 with the canonical text in `*out` where no host bit was set, 0
 * with the masked text in `*out` where one was, and -1 where the text is not a
 * prefix at all. `*out` is allocated on 1 and 0 and NULL on -1.
 */
int   ncfg_network_of(ncfg_lower_ctx_t *ctx, const char *text, char **out);
/* Whether a string is a hostname the kernel will take. */
int   ncfg_is_hostname(const char *name);
/*
 * Three closed sets the document stores as free strings, so the reader admits
 * anything and the renderer has to ask the same question the lowering does.
 * Declared here rather than moved to the model because the renderer is this
 * module's own: `render_device.c` and `render_link.c` already include this
 * header.
 */
int   ncfg_is_regdom(const char *name);
/* Four hex digits, either case: an 802.11r mobility domain (10.587). */
int   ncfg_is_mobility_domain(const char *text);
/* Whether an access point's security can carry fast roaming: a passphrase, and
 * not WPA3 alone unless a `roaming_key` carries SAE's keys. The lowerer refuses
 * by it and the renderer refuses to write back what the lowerer would refuse. */
int   ncfg_can_roam_fast(const ncfg_access_point_t *point);
/* Whether a `roaming_key` would be used: fast roaming, on a passphrase whose
 * `proto` has WPA3 in it. The same pair of refusals as the one above. */
int   ncfg_roaming_key_serves(const ncfg_access_point_t *point);
int   ncfg_is_duplex(const char *name);
int   ncfg_is_band(const char *name);
/* An IPv4 netmask as a prefix length, or -1 for a non-contiguous one. */
int   ncfg_netmask_to_prefix(const char *text);

/* An SSID: 0 to 32 arbitrary octets. Returns 1, or 0 with the reason in
 * `*why` -- a static sentence, never allocated. */
int ncfg_ssid_from_bytes(const char *text, size_t length, ncfg_ssid_t *out, const char **why);
/* Lowercase hex, which is the canonical encoding. Uppercase is refused,
 * because two spellings of one SSID would break the byte-identical
 * guarantee. */
int ncfg_ssid_from_hex(const char *text, ncfg_ssid_t *out, const char **why);

/*
 * A station address as an access control list holds it: lowercase, colons.
 *
 * `normalize_station` from `crates/netcfgd-model/src/device.rs`, and neither
 * of `value.h`'s two hardware-address readers: both of those uppercase,
 * because BlueZ prints uppercase, and `document.h` requires this list to be
 * lowercase so that a comparison against what hostapd reports is a string
 * comparison rather than a parse.
 *
 * Returns an allocated string, or NULL with the reason in `*why`.
 */
char *ncfg_normalize_station(ncfg_lower_ctx_t *ctx, const char *text, char *why, size_t why_size);


/* ------------------------------------------------------------------------ *
 * The block lowerers
 * ------------------------------------------------------------------------ */

void ncfg_lower_global_key(ncfg_lower_ctx_t *ctx, const ncfg_ast_assignment_t *assignment);
void ncfg_lower_global_block(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block);

/* Layer one's `firewall` block (0294), into `ctx->document->firewall`. A
 * second one is refused and the first stands: there is one ruleset, and two
 * merged would interleave their rules in an order nobody wrote. */
void ncfg_lower_firewall(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block);

/* Every `preset` block checked, and the ones the firewall uses appended to
 * its chains after the written rules (0341). After every block is lowered. */
void ncfg_lower_presets(ncfg_lower_ctx_t *ctx, const struct ncfg_merged *merged);
/* Zones (10.927): one block, and the compile into this host's forward chain,
 * run once every block is lowered and before the presets. */
/* A rate such as `100mbit`, in bits per second (lower_device.c). */
int ncfg_lower_rate_bits(ncfg_lower_ctx_t *ctx, const char *text, ncfg_span_t span, int64_t *out);
int ncfg_lower_zone(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged, ncfg_zone_t *out);
/* A `swconfig` block: a router's switch and its VLANs (10.1094). */
int ncfg_lower_swconfig(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_swconfig_t *out);
/* A `managed_switch` block: a switch this host sets over SNMP (10.1117). */
int ncfg_lower_managed_switch(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged,
    ncfg_managed_switch_t *out);
/* A `unifi` block: a UniFi controller, its VLANs and WiFi networks (10.1114). */
int ncfg_lower_unifi(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *merged, ncfg_unifi_t *out);
/* Whether a controller's `url` is one the block takes, and why not where it is
 * not -- the compiler's rule, which the renderer asks too. */
int ncfg_unifi_url_valid(const char *url, const char **why);
void ncfg_lower_zones(ncfg_lower_ctx_t *ctx);
/* A `dns` scope, wherever one is written: in `global`, on an interface, or on
 * a network. One reader, because three spellings of one scope is how they come
 * to accept different words. */
void ncfg_lower_dns_key(ncfg_lower_ctx_t *ctx, ncfg_dns_policy_t *policy,
    const ncfg_ast_assignment_t *assignment);

int ncfg_lower_device(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_device_t *out);
/* Whether a block head names a kind, so a caller can route it before parsing.
 * `device` and `interface` both ask, the second so that it can say the block
 * moved rather than "unknown". */
int ncfg_is_kind_block(const char *head);
/* The block that says what kind of thing to create. Returns 0 where the head
 * is not a kind at all, leaving `out` alone. */
int ncfg_lower_kind_block(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *inner,
    ncfg_interface_kind_t *out);
/* The `qdisc { ... }` block. Returns 0 having reported why. */
/* What is wrong with an htb tree, or NULL (10.1008); the lowering and the
 * renderer both ask. */
const char *ncfg_qdisc_tree_problem(const ncfg_qdisc_policy_t *policy, char *why,
    size_t why_size);
/* An htb policy's classes and default, freed (10.1008); the struct stays. */
void ncfg_qdisc_policy_release(ncfg_qdisc_policy_t *policy);
int ncfg_lower_qdisc(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_qdisc_policy_t *out);
/* One of the schedulers decision 0023 allows, or a diagnostic naming them. */
int ncfg_qdisc_kind(ncfg_lower_ctx_t *ctx, const char *name, ncfg_span_t span, int *out);
/* One bridge VLAN entry: `10`, `10 pvid untagged`, or a range `10-19`. */
void ncfg_lower_bridge_vlans(ncfg_lower_ctx_t *ctx, const ncfg_word_t *entry,
    ncfg_bridge_vlan_t **list, size_t *count);

int ncfg_lower_interface(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_interface_t *out);
/*
 * One entry of a `config` value, appended to `list`.
 *
 * `owner` is the interface the list belongs to, and each entry's position is
 * recorded under `interfaces[<owner>].addressing[<index>]`. It is NULL for a
 * list that is not an interface's -- a `network` block's -- which records
 * nothing, because nothing looks an addressing entry up by any other path.
 *
 * **The index is safe to key by only because `ncfg_document_canonicalize`
 * leaves `addressing` in the order it was written.** It sorts routes, hooks,
 * members and stations; this one list it deliberately does not, and that is
 * what makes `addressing[0]` mean the same entry in the table and in the
 * document a reader is holding. A route is keyed by its destination for the
 * other half of the same reason.
 */
void ncfg_lower_config(ncfg_lower_ctx_t *ctx, const ncfg_ast_value_t *value,
    ncfg_address_source_t **list, size_t *count, const char *owner);
/* One entry of a `routes` value. */
int ncfg_lower_route(ncfg_lower_ctx_t *ctx, const ncfg_word_t *entry, ncfg_route_t *out);
/* A hook body, through the sink. Appends to `list` or reports why not. */
void ncfg_lower_hook(ncfg_lower_ctx_t *ctx, const ncfg_ast_hook_t *hook, const char *owner,
    ncfg_hook_ref_t **list, size_t *count);

int ncfg_lower_network(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_wifi_network_t *out);
int ncfg_lower_access_point(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_access_point_t *out);
int ncfg_lower_mesh(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block, ncfg_mesh_t *out);

/* How an `access_control` list names a `host_list` (10.591), and how long its
 * name may be. */
#define NCFG_HOST_LIST_NAME_MAX 64
int ncfg_is_host_list_name(const char *name);

/* `dns_record "nas.home.lan" { ... }` (0303). 0, with a diagnostic, for one
 * `ncfg_dns_record_check` refuses. */
int ncfg_lower_dns_record(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_dns_record_t *out);

/* `block_list "ads" { ... }` (0305). 0, with a diagnostic, for one
 * `ncfg_block_list_check` refuses. */
int ncfg_lower_block_list(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_block_list_t *out);

int ncfg_lower_host_list(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_host_list_t *out);
/*
 * The keys a `wifi` block can carry, before they become an `ncfg_security_t`.
 *
 * Collected first and interpreted second, because which fields matter depends
 * on which kind of security was named -- and that may be named after them.
 * Shared with an interface's `dot1x`, so that the two cannot drift into
 * accepting different spellings of one thing.
 */
typedef struct {
	int                has_psk;
	ncfg_secret_ref_t  psk;
	int                proto; /* ncfg_psk_proto_t */
	int                open;
	int                owe;
	int                has_eap;
	int                eap; /* ncfg_eap_method_t */
	char              *identity;
	char              *anonymous_identity;
	int                has_password;
	ncfg_secret_ref_t  password;
	ncfg_cert_source_t ca_cert;
	ncfg_cert_source_t client_cert;
	ncfg_cert_source_t private_key;
	char              *phase2;
	char              *domain_suffix_match;
	/* An access point's `radius { ... }` (10.947); `has_radius` once one
	 * was read whole. */
	int                  radius_named;
	int                  has_radius;
	/* An access point's `login { ... }` (10.954), into `radius` as well:
	 * the two cannot both be named. */
	int                  login_named;
	int                  has_login;
	ncfg_radius_config_t radius;
} ncfg_wifi_keys_t;

void ncfg_wifi_keys_free(ncfg_wifi_keys_t *keys);
/* One `key = value` inside a network's `wifi` block. `network` may be NULL
 * where there is none, which is what an access point and a `dot1x` block
 * have. */
void ncfg_lower_wifi_key(ncfg_lower_ctx_t *ctx, ncfg_wifi_keys_t *keys,
    ncfg_wifi_network_t *network, const ncfg_ast_assignment_t *assignment);
/* One `key = value` inside an interface's `dot1x` block. */
void ncfg_lower_dot1x_key(ncfg_lower_ctx_t *ctx, ncfg_wifi_keys_t *keys,
    const ncfg_ast_assignment_t *assignment);
/* Turn the collected keys into the one security mode they describe. Takes
 * ownership of what `keys` holds on success. */
int ncfg_build_security(ncfg_lower_ctx_t *ctx, ncfg_wifi_keys_t *keys,
    const ncfg_ast_block_t *block, ncfg_security_t *out);
/* The `wifi` block of a network or an access point: how to authenticate.
 * Returns 0 where it named no security, having said so. */
int ncfg_lower_wifi_block(ncfg_lower_ctx_t *ctx, const ncfg_ast_block_t *block,
    ncfg_wifi_network_t *network, ncfg_security_t *out);
/* The `band` and `regdom` keys, checked here rather than at render time.
 * Both spellings of `regdom` come here, and until 0221 only one did. */
void ncfg_lower_band(ncfg_lower_ctx_t *ctx, char **band, const ncfg_ast_assignment_t *assignment);
void ncfg_lower_regdom(ncfg_lower_ctx_t *ctx, char **regdom,
    const ncfg_ast_assignment_t *assignment);

int ncfg_lower_rule(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_routing_rule_t *out);
int ncfg_lower_linkset(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_linkset_t *out);
int ncfg_lower_bluetooth(ncfg_lower_ctx_t *ctx, const ncfg_merged_block_t *block,
    ncfg_bluetooth_device_t *out);

#endif /* NCFG_LOWER_INTERNAL_H */
