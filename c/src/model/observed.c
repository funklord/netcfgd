/*
 * observed.c -- the observation: its tables, its tagged unions, and the
 * operations `observed.h` publishes.
 *
 * Every table below is `crates/netcfgd-model/src/observed.rs` read out field
 * by field -- **which member is required, which has a default, and which is
 * left out of the output when it is at that default.** That last one is not
 * cosmetic: `doc/schema/observed.json` is a frozen witness that has to be
 * blessed deliberately when it moves, so a field that starts writing itself
 * when it did not before re-blesses a witness for no change in what the
 * machine does.
 *
 * THE RUST'S THREE SHAPES, AND WHICH FLAG EACH ONE IS
 *
 *   A member with no serde attribute at all is **required**: `up`, `carrier`,
 *   `mtu`, an address's `ownership`, a rule's `action`.
 *
 *   `#[serde(default)]` alone is optional on the way in and **always written**
 *   on the way out. That is the pair a reader gets wrong most easily, because
 *   the two halves look like one statement and are not: a link's `kind` is a
 *   `String` and not an `Option<String>`, so an empty one writes `""` and does
 *   not vanish. `text_always` below is that one member's whole reason.
 *
 *   `skip_serializing_if` is what omits, and only that. `NCFG_FF_OMIT_EMPTY`
 *   is on exactly the lists the Rust marks `Vec::is_empty` and deliberately
 *   not on the others -- `"routes": []` goes on being written because an
 *   upgrade must not look like a configuration change.
 *
 * WHAT IS COPIED FROM document.c, AND WHY IT HAD TO BE
 *
 *   An address that is an address, a 32-octet key in base64, an SSID in
 *   lowercase hex, and the whole DNS-policy table are declared here a second
 *   time. They are private to `document.c` and that file belongs to somebody
 *   else, so there was no third choice: either this module reads a DNS policy
 *   with its own table or it cannot read the `dns` list at all.
 *
 *   **That is the hazard `field.h` opens with** -- a list that must agree with
 *   a struct and is maintained by hand does not stay agreeing -- so the
 *   agreement is not left to care. The witness carries a DNS policy with
 *   servers, a search list, an empty `domains` and an option; it carries an
 *   SSID, a device key and a peer key; and it carries addresses in a tunnel
 *   and a route. A member added to `ncfg_dns_policy_t` and missed here is a
 *   byte that does not match in `observed_test`, named with its offset. The
 *   right repair is for `document.c` to publish the table; until it does, the
 *   test is what holds the two copies together.
 */
#include "field.h"

#include "ncfg/observed.h"

#include <stdlib.h>
#include <string.h>

#define COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))
#define WORD_SET(what_, table_) { what_, table_, COUNT_OF(table_), NULL, NULL }
#define VALUE_SET(what_, namer_, reader_) { what_, NULL, 0, namer_, reader_ }
#define TYPE(what_, fields_) { what_, fields_, COUNT_OF(fields_), NULL }

/* The Rust's own widths, checked on the way in so that nothing is lost by
 * storing every number as an `int64_t`. */
#define R_U8  .low = 0, .high = 255
#define R_U16 .low = 0, .high = 65535
#define R_U32 .low = 0, .high = 4294967295LL
/* A `u64` in the Rust; the reader's own integer is signed, so this is where
 * the two meet. No shaped rate comes near it. */
#define R_U64 .low = 0, .high = INT64_MAX
#define R_I32 .low = -2147483647LL - 1, .high = 2147483647LL

/* ------------------------------------------------------------------------ *
 * The sets value.h owns
 *
 * Reached through its own functions rather than copied, because a second table
 * of those spellings is the defect value.h exists to prevent. The shims are
 * here because this engine stores a closed set as an `int`, and C does not
 * promise that an `enum` is one.
 * ------------------------------------------------------------------------ */

#define VALUE_SHIM(prefix, type)                                                            \
	static int prefix##_read(const char *name, int *out, char *err, size_t err_size)         \
	{                                                                                       \
		type value = (type)0;                                                               \
		if (!prefix##_from_name(name, &value, err, err_size)) {                             \
			return 0;                                                                       \
		}                                                                                   \
		*out = (int)value;                                                                  \
		return 1;                                                                           \
	}

VALUE_SHIM(ncfg_hook_phase, ncfg_hook_phase_t)
VALUE_SHIM(ncfg_rule_action, ncfg_rule_action_t)
VALUE_SHIM(ncfg_rule_family, ncfg_rule_family_t)
VALUE_SHIM(ncfg_dns_mode, ncfg_dns_mode_t)

static const ncfg_enum_t hook_phase_set =
    VALUE_SET("hook phase", ncfg_hook_phase_name, ncfg_hook_phase_read);
static const ncfg_enum_t rule_action_set =
    VALUE_SET("rule action", ncfg_rule_action_name, ncfg_rule_action_read);
static const ncfg_enum_t rule_family_set =
    VALUE_SET("rule family", ncfg_rule_family_name, ncfg_rule_family_read);
static const ncfg_enum_t dns_mode_set =
    VALUE_SET("dns mode", ncfg_dns_mode_name, ncfg_dns_mode_read);

/* ------------------------------------------------------------------------ *
 * The sets this module owns
 *
 * Every word was read out of `observed.rs` and `link.rs` rather than
 * remembered. **`wire_guard` and `open_vpn` are here too**, for the same
 * `rename_all = "snake_case"` reason as the document's interface kinds and the
 * same pair this project has already shipped wrong twice.
 * ------------------------------------------------------------------------ */

static const char *const ownership_words[] = { "ours", "foreign", "unknown" };
static const ncfg_enum_t ownership_set = WORD_SET("ownership", ownership_words);

static const char *const origin_words[] = { "static", "dhcp4", "dhcp6", "slaac", "link_local",
	"delegated" };
static const ncfg_enum_t origin_set = WORD_SET("addressing origin", origin_words);

static const char *const backend_kind_words[] = { "dhcp4", "dhcp6", "supplicant",
	"access_point", "wire_guard", "pppoe", "open_vpn", "dns", "router_advert",
	"link_local", "dhcp_server", "upnp", "station", "mdns", "iptv",
	"ipv6_relay", "clat", "openconnect" };
static const ncfg_enum_t backend_kind_set = WORD_SET("backend kind", backend_kind_words);

static const char *const link_category_words[] = { "loopback", "ethernet", "wifi", "modem",
	"bridge", "bond", "vlan", "wireguard", "tunnel", "virtual", "linkset", "other" };
static const ncfg_enum_t link_category_set = WORD_SET("link category", link_category_words);

static const char *const presence_words[] = { "present", "absent", "unknown" };
static const ncfg_enum_t presence_set = WORD_SET("presence", presence_words);

static const char *const subject_words[] = { "interface", "network", "linkset" };
static const ncfg_enum_t subject_set = WORD_SET("row subject", subject_words);

static const char *const rung_words[] = { "offline", "local", "routed", "online" };
static const ncfg_enum_t rung_set = WORD_SET("connectivity rung", rung_words);

static const char *const step_words[] = { "none", "interface", "radio", "link", "association",
	"address", "route", "router", "resolver", "portal", "probe" };
static const ncfg_enum_t step_set = WORD_SET("diagnosis step", step_words);

/* The JSON spellings, which are snake_case. `ncfg_ineligible_name` deliberately
 * answers with a different set of words -- see `observed_link.c`. */
static const char *const ineligible_words[] = { "absent", "unjoined", "no_carrier", "probe",
	"empty", "cycle" };
static const ncfg_enum_t ineligible_set = WORD_SET("ineligibility", ineligible_words);

static const char *const route_scope_words[] = { "global", "link", "host" };
static const ncfg_enum_t route_scope_set = WORD_SET("route scope", route_scope_words);

static const char *const acl_policy_words[] = { "deny", "allow" };
static const ncfg_enum_t acl_policy_set = WORD_SET("access control policy", acl_policy_words);

/* Copied from `document.c` with the DNS policy table below, and for the same
 * reason: that table is private there. */
static const char *const dnssec_words[] = { "no", "allow", "yes" };
static const ncfg_enum_t dnssec_set = WORD_SET("dnssec posture", dnssec_words);

static const char *const dns_transport_words[] = { "plain", "tls", "https" };
static const ncfg_enum_t dns_transport_set = WORD_SET("dns transport", dns_transport_words);

const char *ncfg_ownership_name(int ownership)
{
	return ncfg_field_enum_name(&ownership_set, ownership);
}

const char *ncfg_origin_name(int origin)
{
	return ncfg_field_enum_name(&origin_set, origin);
}

const char *ncfg_backend_kind_name(int kind)
{
	return ncfg_field_enum_name(&backend_kind_set, kind);
}

const char *ncfg_link_category_name(int category)
{
	return ncfg_field_enum_name(&link_category_set, category);
}

const char *ncfg_presence_name(int presence)
{
	return ncfg_field_enum_name(&presence_set, presence);
}

const char *ncfg_subject_name(int subject)
{
	return ncfg_field_enum_name(&subject_set, subject);
}

const char *ncfg_rung_name(int rung)
{
	return ncfg_field_enum_name(&rung_set, rung);
}

const char *ncfg_step_name(int step)
{
	return ncfg_field_enum_name(&step_set, step);
}

/* ------------------------------------------------------------------------ *
 * A string the Rust holds as a `String` and not an `Option<String>`
 *
 * One member: a link's `kind`. The engine's ordinary string omits a NULL, which
 * is right for every `Option<String>` here and wrong for this one -- an
 * observation of a plain ethernet card carries `"kind": ""`, and a reader that
 * dropped it would write a document the Rust cannot round-trip to.
 * ------------------------------------------------------------------------ */

static int text_always_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	char **slot = field;
	char  *text = ncfg_field_string(doc, node, "a link kind", err, err_size);

	if (!text) {
		return 0;
	}
	free(*slot);
	*slot = text;
	return 1;
}

static void text_always_write(ncfg_json_writer_t *writer, const void *field)
{
	char *const *slot = field;

	ncfg_json_write_string(writer, *slot ? *slot : "");
}

static void text_always_release(void *field)
{
	char **slot = field;

	free(*slot);
	*slot = NULL;
}

static const ncfg_custom_t text_always = { text_always_read, text_always_write, NULL,
	text_always_release, NULL };

/* ------------------------------------------------------------------------ *
 * An address that is an address, and never a prefix
 *
 * The Rust holds a tunnel endpoint and a route's next hop as `IpAddr`, so a
 * value carrying `/24` is refused by the parse rather than by a later check,
 * and what is written back is the address re-rendered. That re-rendering is
 * the point: `value.h`'s `ncfg_address_canonical` records what it cost when it
 * was missing -- a rule written `2001:0DB8::/32` was torn down and reinstalled
 * on every apply, for ever, because the comparison against what the kernel
 * reports is a string comparison.
 * ------------------------------------------------------------------------ */

static int address_text_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	char         **slot = field;
	ncfg_address_t address;
	char           rendered[NCFG_ADDRESS_MAX];
	char          *text = ncfg_field_string(doc, node, "an address", err, err_size);
	size_t         size;

	if (!text) {
		return 0;
	}
	if (!ncfg_address_parse(text, &address, err, err_size)) {
		free(text);
		return 0;
	}
	if (address.has_prefix) {
		ncfg_error_set(err, err_size, "`%s` carries a prefix length, and this is an address",
		    text);
		free(text);
		return 0;
	}
	free(text);
	if (!ncfg_address_render(&address, rendered, sizeof(rendered), err, err_size)) {
		return 0;
	}
	size = strlen(rendered) + 1u;
	free(*slot);
	*slot = malloc(size);
	if (!*slot) {
		ncfg_error_set(err, err_size, "out of memory reading an address");
		return 0;
	}
	memcpy(*slot, rendered, size);
	return 1;
}

static void address_text_write(ncfg_json_writer_t *writer, const void *field)
{
	char *const *slot = field;

	ncfg_json_write_string(writer, *slot);
}

static int address_text_omit(const void *field)
{
	char *const *slot = field;

	return *slot == NULL;
}

static const ncfg_custom_t address_text = { address_text_read, address_text_write,
	address_text_omit, text_always_release, NULL };

/* ------------------------------------------------------------------------ *
 * A 32-octet key, in the base64 every WireGuard tool shows
 *
 * Held as octets and re-rendered rather than kept as text, because base64 has
 * more than one spelling of one key -- the final character carries four
 * significant bits -- and two spellings must compare equal for a plan to tell
 * "unchanged" from "different".
 * ------------------------------------------------------------------------ */

/*
 * A key out of a JSON string node.
 *
 * **The decoding is `ncfg_key_parse`'s**, which is in this module and was
 * spelled out a second time here. `ncfg_key_render`'s comment already records
 * why two *writers* of this format is a hazard; two readers is the same thing
 * pointed the other way, and it is the direction its own comment names -- a
 * record written in one spelling and read in another is a key that never
 * compares equal to itself. What is left here is finding the text.
 */
static int key_octets_read(const ncfg_json_doc_t *doc, uint32_t node, unsigned char *key,
    char *err, size_t err_size)
{
	size_t      length = 0;
	const char *text = ncfg_json_string(doc, node, &length);

	return ncfg_key_parse(text, text ? length : 0u, key, err, err_size);
}

/* `document.h`'s renderer. This file had an identical copy of it, which is the
 * hazard `ncfg_key_parse`'s comment names pointed at the writing side: one
 * spelling in, one out, everywhere. */
static void key_octets_write(ncfg_json_writer_t *writer, const unsigned char *key)
{
	char text[NCFG_KEY_TEXT_SIZE];

	if (!ncfg_key_render(key, text, sizeof(text), NULL, 0)) {
		return;
	}
	ncfg_json_write_string(writer, text);
}

static int public_key_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	return key_octets_read(doc, node, field, err, err_size);
}

static void public_key_write(ncfg_json_writer_t *writer, const void *field)
{
	key_octets_write(writer, field);
}

static const ncfg_custom_t public_key_custom = { public_key_read, public_key_write, NULL, NULL,
	NULL };

/* The device's own key, which is present exactly when a private key is loaded
 * -- so unlike a peer's it is an option and omits itself when absent. */
static int device_key_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_observed_key_t *key = field;

	if (!key_octets_read(doc, node, key->bytes, err, err_size)) {
		return 0;
	}
	key->has = 1;
	return 1;
}

static void device_key_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_observed_key_t *key = field;

	key_octets_write(writer, key->bytes);
}

static int device_key_omit(const void *field)
{
	const ncfg_observed_key_t *key = field;

	return !key->has;
}

static const ncfg_custom_t device_key_custom = { device_key_read, device_key_write,
	device_key_omit, NULL, NULL };

/* ------------------------------------------------------------------------ *
 * An SSID: 0 to 32 arbitrary octets, in lowercase hex
 *
 * **Not a string.** 802.11 places no encoding requirement on an SSID and real
 * networks ship ones that are not valid UTF-8. Uppercase hex is refused on the
 * way in, because two spellings of one SSID would break the byte-identical
 * guarantee this module's witness rests on.
 * ------------------------------------------------------------------------ */

static int ssid_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_ssid_t *ssid = field;
	size_t       length = 0;
	const char  *text = ncfg_json_string(doc, node, &length);
	size_t       i;

	if (!text) {
		ncfg_error_set(err, err_size, "an ssid is lowercase hex, and this is not a string");
		return 0;
	}
	if (length % 2u != 0u) {
		ncfg_error_set(err, err_size, "an ssid is an even number of hex digits, and this is %zu",
		    length);
		return 0;
	}
	if (length / 2u > NCFG_SSID_MAX_LEN) {
		ncfg_error_set(err, err_size, "an ssid is %zu octets, and the maximum is %d",
		    length / 2u, NCFG_SSID_MAX_LEN);
		return 0;
	}
	for (i = 0; i < length; i += 2u) {
		unsigned value = 0;
		size_t   half;

		for (half = 0; half < 2u; half++) {
			char     digit = text[i + half];
			unsigned nibble;

			if (digit >= '0' && digit <= '9') {
				nibble = (unsigned)(digit - '0');
			} else if (digit >= 'a' && digit <= 'f') {
				nibble = (unsigned)(digit - 'a') + 10u;
			} else {
				ncfg_error_set(err, err_size,
				    "an ssid is lowercase hex, and `%c` is not a digit of it", digit);
				return 0;
			}
			value = (value << 4) | nibble;
		}
		ssid->bytes[i / 2u] = (unsigned char)value;
	}
	ssid->length = length / 2u;
	ssid->has = 1;
	return 1;
}

static void ssid_write(ncfg_json_writer_t *writer, const void *field)
{
	static const char  hex[] = "0123456789abcdef";
	const ncfg_ssid_t *ssid = field;
	char               text[NCFG_SSID_MAX_LEN * 2u + 1u];
	size_t             i;

	for (i = 0; i < ssid->length && i < NCFG_SSID_MAX_LEN; i++) {
		text[i * 2u] = hex[ssid->bytes[i] >> 4];
		text[i * 2u + 1u] = hex[ssid->bytes[i] & 0x0fu];
	}
	text[i * 2u] = '\0';
	ncfg_json_write_string(writer, text);
}

/* A running access point announces one or it is not an access point, so there
 * is nothing to omit and the required check is the table's. */
static const ncfg_custom_t ssid_custom = { ssid_read, ssid_write, NULL, NULL, NULL };
/* A station's joined network (0348), which is none as often as not. */
static int joined_omit(const void *field)
{
	return !((const ncfg_ssid_t *)field)->has;
}
static const ncfg_custom_t joined_custom = { ssid_read, ssid_write, joined_omit, NULL, NULL };

/* ------------------------------------------------------------------------ *
 * The DNS policy, copied from document.c because it is private there
 * ------------------------------------------------------------------------ */

/* The mode, a word. */
static int dns_mode_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_dns_mode_value_t *value = field;

	return ncfg_field_enum(&dns_mode_set, doc, node, &value->mode, err, err_size);
}

static void dns_mode_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_dns_mode_value_t *value = field;
	const char                  *word = ncfg_field_enum_name(&dns_mode_set, value->mode);

	if (word) {
		ncfg_json_write_string(writer, word);
	}
}

static const ncfg_custom_t dns_mode_custom = { dns_mode_read, dns_mode_write, NULL, NULL,
	NULL };

static const ncfg_field_t dns_server_fields[] = {
	{ .name = "addr", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED, .custom = &address_text,
	    .offset = offsetof(ncfg_dns_server_t, addr) },
	{ .name = "port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_dns_server_t, port) },
	{ .name = "sni", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dns_server_t, sni) }
};
static const ncfg_type_t dns_server_type = TYPE("dns server", dns_server_fields);

static const ncfg_field_t routing_domain_fields[] = {
	{ .name = "suffix", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_routing_domain_t, suffix) },
	{ .name = "exclusive", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_routing_domain_t, exclusive) }
};
static const ncfg_type_t routing_domain_type = TYPE("routing domain", routing_domain_fields);

static const ncfg_field_t dns_policy_fields[] = {
	{ .name = "mode", .kind = NCFG_F_CUSTOM, .custom = &dns_mode_custom,
	    .offset = offsetof(ncfg_dns_policy_t, mode) },
	{ .name = "servers", .kind = NCFG_F_LIST, .type = &dns_server_type,
	    .element_size = sizeof(ncfg_dns_server_t),
	    .offset = offsetof(ncfg_dns_policy_t, servers),
	    .count_offset = offsetof(ncfg_dns_policy_t, server_count) },
	{ .name = "search", .kind = NCFG_F_STR_LIST, .offset = offsetof(ncfg_dns_policy_t, search),
	    .count_offset = offsetof(ncfg_dns_policy_t, search_count) },
	{ .name = "domains", .kind = NCFG_F_LIST, .type = &routing_domain_type,
	    .element_size = sizeof(ncfg_routing_domain_t),
	    .offset = offsetof(ncfg_dns_policy_t, domains),
	    .count_offset = offsetof(ncfg_dns_policy_t, domain_count) },
	{ .name = "options", .kind = NCFG_F_STR_LIST, .offset = offsetof(ncfg_dns_policy_t, options),
	    .count_offset = offsetof(ncfg_dns_policy_t, option_count) },
	{ .name = "dnssec", .kind = NCFG_F_OPT_ENUM, .choices = &dnssec_set,
	    .offset = offsetof(ncfg_dns_policy_t, dnssec) },
	{ .name = "transport", .kind = NCFG_F_OPT_ENUM, .choices = &dns_transport_set,
	    .offset = offsetof(ncfg_dns_policy_t, transport) }
};
static const ncfg_type_t dns_policy_type = TYPE("dns policy", dns_policy_fields);

/* ------------------------------------------------------------------------ *
 * The link vocabulary that travels in the observation
 * ------------------------------------------------------------------------ */

static const ncfg_field_t link_entry_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_link_entry_t, name) },
	{ .name = "category", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &link_category_set, .offset = offsetof(ncfg_link_entry_t, category) },
	{ .name = "presence", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &presence_set, .offset = offsetof(ncfg_link_entry_t, presence) },
	{ .name = "configured", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_link_entry_t, configured) },
	{ .name = "subject", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &subject_set,
	    .offset = offsetof(ncfg_link_entry_t, subject) },
	{ .name = "carrier", .kind = NCFG_F_STR, .offset = offsetof(ncfg_link_entry_t, carrier) },
	{ .name = "sets", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_link_entry_t, sets),
	    .count_offset = offsetof(ncfg_link_entry_t, set_count) },
	{ .name = "master", .kind = NCFG_F_STR, .offset = offsetof(ncfg_link_entry_t, master) }
};
static const ncfg_type_t link_entry_type = TYPE("link row", link_entry_fields);

static const ncfg_field_t standing_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_standing_t, name) },
	{ .name = "interface", .kind = NCFG_F_STR, .offset = offsetof(ncfg_standing_t, interface) },
	{ .name = "metric", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_standing_t, metric) },
	{ .name = "ineligible", .kind = NCFG_F_OPT_ENUM, .choices = &ineligible_set,
	    .offset = offsetof(ncfg_standing_t, ineligible) }
};
static const ncfg_type_t standing_type = TYPE("linkset member", standing_fields);

static const ncfg_field_t chosen_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_chosen_t, name) },
	{ .name = "active", .kind = NCFG_F_STR, .offset = offsetof(ncfg_chosen_t, active) },
	{ .name = "interface", .kind = NCFG_F_STR, .offset = offsetof(ncfg_chosen_t, interface) },
	{ .name = "members", .kind = NCFG_F_LIST, .flags = NCFG_FF_REQUIRED, .type = &standing_type,
	    .element_size = sizeof(ncfg_standing_t), .offset = offsetof(ncfg_chosen_t, members),
	    .count_offset = offsetof(ncfg_chosen_t, member_count) }
};
static const ncfg_type_t chosen_type = TYPE("linkset choice", chosen_fields);

static const ncfg_field_t primary_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_primary_t, interface) },
	{ .name = "label", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_primary_t, label) },
	{ .name = "wireless", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_primary_t, wireless) }
};
static const ncfg_type_t primary_type = TYPE("primary link", primary_fields);

static const ncfg_field_t portal_seen_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_portal_seen_t, interface) },
	{ .name = "url", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_portal_seen_t, url) }
};
static const ncfg_type_t portal_seen_type = TYPE("captive portal", portal_seen_fields);

static const ncfg_field_t diagnosis_fields[] = {
	{ .name = "step", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &step_set,
	    .offset = offsetof(ncfg_diagnosis_t, step) },
	{ .name = "interface", .kind = NCFG_F_STR, .offset = offsetof(ncfg_diagnosis_t, interface) },
	{ .name = "what", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_diagnosis_t, what) },
	{ .name = "advice", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_diagnosis_t, advice) }
};
static const ncfg_type_t diagnosis_type = TYPE("diagnosis", diagnosis_fields);

static const ncfg_field_t connectivity_fields[] = {
	{ .name = "rung", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &rung_set,
	    .offset = offsetof(ncfg_connectivity_t, rung) },
	{ .name = "primary", .kind = NCFG_F_OPT_STRUCT, .type = &primary_type,
	    .element_size = sizeof(ncfg_primary_t),
	    .offset = offsetof(ncfg_connectivity_t, primary) },
	{ .name = "portal", .kind = NCFG_F_OPT_STRUCT, .type = &portal_seen_type,
	    .element_size = sizeof(ncfg_portal_seen_t),
	    .offset = offsetof(ncfg_connectivity_t, portal) },
	{ .name = "diagnosis", .kind = NCFG_F_OPT_STRUCT, .type = &diagnosis_type,
	    .element_size = sizeof(ncfg_diagnosis_t),
	    .offset = offsetof(ncfg_connectivity_t, diagnosis) }
};
static const ncfg_type_t connectivity_type = TYPE("connectivity verdict", connectivity_fields);

void ncfg_connectivity_verdict_free(ncfg_connectivity_t *verdict)
{
	if (!verdict) {
		return;
	}
	ncfg_type_free(&connectivity_type, verdict);
	free(verdict);
}

/* ------------------------------------------------------------------------ *
 * The pieces of a link
 * ------------------------------------------------------------------------ */

static const ncfg_field_t rfkill_fields[] = {
	{ .name = "switch", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_rfkill_t, switch_) },
	{ .name = "soft", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_observed_rfkill_t, soft) },
	{ .name = "hard", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_observed_rfkill_t, hard) }
};
static const ncfg_type_t rfkill_type = TYPE("rfkill switch", rfkill_fields);

static const ncfg_field_t accept_ra_fields[] = {
	{ .name = "value", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U8,
	    .offset = offsetof(ncfg_observed_accept_ra_t, value) },
	{ .name = "effective", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_accept_ra_t, effective) }
};
static const ncfg_type_t accept_ra_type = TYPE("accept_ra state", accept_ra_fields);

static const ncfg_field_t observed_bond_fields[] = {
	{ .name = "mode", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_bond_t, mode) },
	{ .name = "miimon", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_bond_t, miimon) },
	{ .name = "primary", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_bond_t, primary) }
};
static const ncfg_type_t observed_bond_type = TYPE("observed bond", observed_bond_fields);

static const ncfg_field_t observed_bridge_fields[] = {
	{ .name = "stp", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_observed_bridge_t, stp) },
	{ .name = "forward_delay", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_bridge_t, forward_delay) },
	{ .name = "hello_time", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_bridge_t, hello_time) },
	{ .name = "max_age", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_bridge_t, max_age) },
	{ .name = "ageing_time", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_bridge_t, ageing_time) },
	{ .name = "priority", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_observed_bridge_t, priority) },
	{ .name = "vlan_filtering", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_bridge_t, vlan_filtering) }
};
static const ncfg_type_t observed_bridge_type = TYPE("observed bridge", observed_bridge_fields);

static const ncfg_field_t observed_macvlan_fields[] = {
	{ .name = "mode", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_macvlan_t, mode) }
};
static const ncfg_type_t observed_macvlan_type =
    TYPE("observed macvlan", observed_macvlan_fields);

static const ncfg_field_t observed_vlan_fields[] = {
	{ .name = "id", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_observed_vlan_t, id) },
	{ .name = "protocol", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_vlan_t, protocol) }
};
static const ncfg_type_t observed_vlan_type = TYPE("observed vlan", observed_vlan_fields);

static const ncfg_field_t observed_tunnel_fields[] = {
	{ .name = "local", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_observed_tunnel_t, local) },
	{ .name = "remote", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_observed_tunnel_t, remote) },
	{ .name = "ttl", .kind = NCFG_F_OPT_INT, R_U8,
	    .offset = offsetof(ncfg_observed_tunnel_t, ttl) },
	{ .name = "key", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_tunnel_t, key) }
};
static const ncfg_type_t observed_tunnel_type = TYPE("observed tunnel", observed_tunnel_fields);

static const ncfg_field_t observed_vxlan_fields[] = {
	{ .name = "id", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_vxlan_t, id) },
	{ .name = "local", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_observed_vxlan_t, local) },
	{ .name = "remote", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_observed_vxlan_t, remote) },
	{ .name = "port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_observed_vxlan_t, port) }
};
static const ncfg_type_t observed_vxlan_type = TYPE("observed vxlan", observed_vxlan_fields);

static const ncfg_field_t wg_peer_fields[] = {
	{ .name = "public_key", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &public_key_custom, .offset = offsetof(ncfg_observed_wg_peer_t, public_key) },
	{ .name = "preshared_key", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_wg_peer_t, preshared_key) },
	{ .name = "preshared_matches", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_wg_peer_t, preshared_matches) },
	{ .name = "endpoint", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_wg_peer_t, endpoint) },
	{ .name = "allowed_ips", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_wg_peer_t, allowed_ips),
	    .count_offset = offsetof(ncfg_observed_wg_peer_t, allowed_ip_count) },
	{ .name = "keepalive", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_observed_wg_peer_t, keepalive) }
};
static const ncfg_type_t wg_peer_type = TYPE("observed wireguard peer", wg_peer_fields);

static const ncfg_field_t observed_wireguard_fields[] = {
	{ .name = "public_key", .kind = NCFG_F_CUSTOM, .custom = &device_key_custom,
	    .offset = offsetof(ncfg_observed_wireguard_t, public_key) },
	{ .name = "listen_port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_observed_wireguard_t, listen_port) },
	{ .name = "fwmark", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_wireguard_t, fwmark) },
	{ .name = "key_matches", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_wireguard_t, key_matches) },
	{ .name = "peers", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &wg_peer_type,
	    .element_size = sizeof(ncfg_observed_wg_peer_t),
	    .offset = offsetof(ncfg_observed_wireguard_t, peers),
	    .count_offset = offsetof(ncfg_observed_wireguard_t, peer_count) }
};
static const ncfg_type_t observed_wireguard_type =
    TYPE("observed wireguard device", observed_wireguard_fields);

/* ------------------------------------------------------------------------ *
 * A link
 * ------------------------------------------------------------------------ */

static const ncfg_field_t observed_link_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_link_t, name) },
	{ .name = "index", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, index) },
	{ .name = "kind", .kind = NCFG_F_CUSTOM, .custom = &text_always,
	    .offset = offsetof(ncfg_observed_link_t, kind) },
	{ .name = "wireless", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, wireless) },
	{ .name = "wds", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_link_t, wds) },
	{ .name = "power_save", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, power_save) },
	{ .name = "joined", .kind = NCFG_F_CUSTOM, .custom = &joined_custom,
	    .offset = offsetof(ncfg_observed_link_t, joined) },
	{ .name = "heard", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, heard),
	    .count_offset = offsetof(ncfg_observed_link_t, heard_count) },
	{ .name = "mesh_peers", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, mesh_peers),
	    .count_offset = offsetof(ncfg_observed_link_t, mesh_peer_count) },
	{ .name = "access_point", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, access_point) },
	{ .name = "high_throughput", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, high_throughput) },
	{ .name = "forty_mhz", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, forty_mhz),
	    .count_offset = offsetof(ncfg_observed_link_t, forty_mhz_count) },
	{ .name = "very_high_throughput", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_link_t, very_high_throughput) },
	{ .name = "hundred_sixty_mhz", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_link_t, hundred_sixty_mhz) },
	{ .name = "hundred_sixty_mhz_6", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_link_t, hundred_sixty_mhz_6) },
	{ .name = "high_efficiency", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, high_efficiency),
	    .count_offset = offsetof(ncfg_observed_link_t, high_efficiency_count) },
	{ .name = "category", .kind = NCFG_F_OPT_ENUM, .choices = &link_category_set,
	    .offset = offsetof(ncfg_observed_link_t, category) },
	{ .name = "network", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_link_t, network) },
	{ .name = "up", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_link_t, up) },
	{ .name = "carrier", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_link_t, carrier) },
	{ .name = "given_up", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, given_up),
	    .count_offset = offsetof(ncfg_observed_link_t, given_up_count) },
	{ .name = "reachable", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, reachable) },
	{ .name = "probe_detail", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_link_t, probe_detail) },
	{ .name = "mtu", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, mtu) },
	{ .name = "mac", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, mac) },
	{ .name = "vendor", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, vendor) },
	{ .name = "model", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, model) },
	{ .name = "driver", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, driver) },
	{ .name = "in_use", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, in_use),
	    .count_offset = offsetof(ncfg_observed_link_t, in_use_count) },
	{ .name = "master", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, master) },
	{ .name = "parent", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, parent) },
	{ .name = "offloads", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_link_t, offloads),
	    .count_offset = offsetof(ncfg_observed_link_t, offload_count) },
	/* Omitted when empty, unlike `offloads` beside it: every ordinary device
	 * holds nothing fixed, so writing it always would put an empty list on
	 * every link of every observation for the few that do. That also makes a
	 * record written before this field existed read back as "none", which is
	 * the right answer for one nobody asked the question of. */
	{ .name = "offloads_fixed", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, offloads_fixed),
	    .count_offset = offsetof(ncfg_observed_link_t, offloads_fixed_count) },
	{ .name = "autoneg", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, autoneg) },
	{ .name = "speed", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, speed) },
	{ .name = "duplex", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, duplex) },
	{ .name = "advertised_speed", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, advertised_speed) },
	{ .name = "speed_restricted", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_link_t, speed_restricted) },
	{ .name = "rx_ring", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, rx_ring) },
	{ .name = "tx_ring", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, tx_ring) },
	{ .name = "rx_ring_max", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, rx_ring_max) },
	{ .name = "tx_ring_max", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, tx_ring_max) },
	{ .name = "wol", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, wol) },
	{ .name = "wol_supported", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, wol_supported) },
	{ .name = "ipv6_token", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_link_t, ipv6_token) },
	{ .name = "qdisc", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_link_t, qdisc) },
	{ .name = "qdisc_bandwidth_bits", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_observed_link_t, qdisc_bandwidth_bits) },
	{ .name = "qdisc_nat", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_link_t, qdisc_nat) },
	{ .name = "port_isolated", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_link_t, port_isolated) },
	{ .name = "xfrm_if_id", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, xfrm_if_id) },
	{ .name = "vrf_table", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_link_t, vrf_table) },
	{ .name = "qdisc_ingress", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, qdisc_ingress) },
	{ .name = "qdisc_tree", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_link_t, qdisc_tree) },
	{ .name = "ingress_redirect", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_link_t, ingress_redirect) },
	{ .name = "forwarding", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, forwarding) },
	{ .name = "rfkill", .kind = NCFG_F_OPT_STRUCT, .type = &rfkill_type,
	    .element_size = sizeof(ncfg_observed_rfkill_t),
	    .offset = offsetof(ncfg_observed_link_t, rfkill) },
	{ .name = "privacy", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, privacy) },
	{ .name = "accept_ra", .kind = NCFG_F_OPT_STRUCT, .type = &accept_ra_type,
	    .element_size = sizeof(ncfg_observed_accept_ra_t),
	    .offset = offsetof(ncfg_observed_link_t, accept_ra) },
	/* Defaults to `unknown`, which is why a link nobody has a record of is
	 * never deleted -- and it is not this enum's zero value, so the fallback
	 * is spelled out. */
	{ .name = "ownership", .kind = NCFG_F_ENUM, .choices = &ownership_set,
	    .fallback = NCFG_OWNERSHIP_UNKNOWN,
	    .offset = offsetof(ncfg_observed_link_t, ownership) },
	{ .name = "private_key_loaded", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_link_t, private_key_loaded) },
	{ .name = "bond", .kind = NCFG_F_OPT_STRUCT, .type = &observed_bond_type,
	    .element_size = sizeof(ncfg_observed_bond_t),
	    .offset = offsetof(ncfg_observed_link_t, bond) },
	{ .name = "bridge", .kind = NCFG_F_OPT_STRUCT, .type = &observed_bridge_type,
	    .element_size = sizeof(ncfg_observed_bridge_t),
	    .offset = offsetof(ncfg_observed_link_t, bridge) },
	{ .name = "macvlan", .kind = NCFG_F_OPT_STRUCT, .type = &observed_macvlan_type,
	    .element_size = sizeof(ncfg_observed_macvlan_t),
	    .offset = offsetof(ncfg_observed_link_t, macvlan) },
	{ .name = "vlan", .kind = NCFG_F_OPT_STRUCT, .type = &observed_vlan_type,
	    .element_size = sizeof(ncfg_observed_vlan_t),
	    .offset = offsetof(ncfg_observed_link_t, vlan) },
	{ .name = "tunnel", .kind = NCFG_F_OPT_STRUCT, .type = &observed_tunnel_type,
	    .element_size = sizeof(ncfg_observed_tunnel_t),
	    .offset = offsetof(ncfg_observed_link_t, tunnel) },
	{ .name = "vxlan", .kind = NCFG_F_OPT_STRUCT, .type = &observed_vxlan_type,
	    .element_size = sizeof(ncfg_observed_vxlan_t),
	    .offset = offsetof(ncfg_observed_link_t, vxlan) },
	{ .name = "wireguard", .kind = NCFG_F_OPT_STRUCT, .type = &observed_wireguard_type,
	    .element_size = sizeof(ncfg_observed_wireguard_t),
	    .offset = offsetof(ncfg_observed_link_t, wireguard) }
};
static const ncfg_type_t observed_link_type = TYPE("observed link", observed_link_fields);

static const ncfg_field_t observed_bluetooth_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_bluetooth_t, name) },
	{ .name = "rfkill", .kind = NCFG_F_OPT_STRUCT, .type = &rfkill_type,
	    .element_size = sizeof(ncfg_observed_rfkill_t),
	    .offset = offsetof(ncfg_observed_bluetooth_t, rfkill) }
};
static const ncfg_type_t observed_bluetooth_type =
    TYPE("bluetooth adapter", observed_bluetooth_fields);

static const ncfg_field_t observed_port_fields[] = {
	{ .name = "device", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_port_t, device) },
	{ .name = "index", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_observed_port_t, index) },
	{ .name = "type", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_port_t, type) },
	{ .name = "interface", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_port_t, interface) },
	{ .name = "rdma", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_port_t, rdma) }
};
static const ncfg_type_t observed_port_type = TYPE("card port", observed_port_fields);

static const ncfg_field_t observed_swconfig_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_swconfig_t, name) },
	{ .name = "present", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_observed_swconfig_t, present) },
	{ .name = "vlans_on", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_swconfig_t, vlans_on) },
	{ .name = "vlans", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_swconfig_t, vlans),
	    .count_offset = offsetof(ncfg_observed_swconfig_t, vlan_count) },
	{ .name = "applied", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_swconfig_t, applied) }
};
static const ncfg_type_t observed_swconfig_type = TYPE("swconfig switch",
    observed_swconfig_fields);

static const ncfg_field_t observed_switch_port_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_switch_port_t, name) },
	{ .name = "alias", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_switch_port_t, alias) },
	{ .name = "enabled", .kind = NCFG_F_INT, .low = -1, .high = 1,
	    .offset = offsetof(ncfg_observed_switch_port_t, enabled) },
	{ .name = "poe", .kind = NCFG_F_INT, .low = -1, .high = 1,
	    .offset = offsetof(ncfg_observed_switch_port_t, poe) },
	{ .name = "pvid", .kind = NCFG_F_INT, .flags = NCFG_FF_OMIT_ZERO, .low = 0, .high = 4094,
	    .offset = offsetof(ncfg_observed_switch_port_t, pvid) },
	{ .name = "link", .kind = NCFG_F_INT, .low = -1, .high = 1, .fallback = -1,
	    .offset = offsetof(ncfg_observed_switch_port_t, link) }
};
static const ncfg_type_t observed_switch_port_type = TYPE("managed switch port",
    observed_switch_port_fields);

static const ncfg_field_t observed_switch_neighbour_fields[] = {
	{ .name = "port", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_switch_neighbour_t, port) },
	{ .name = "system_name", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_switch_neighbour_t, system_name) },
	{ .name = "port_id", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_switch_neighbour_t, port_id) },
	{ .name = "port_description", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_switch_neighbour_t, port_description) },
	{ .name = "chassis", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_switch_neighbour_t, chassis) }
};
static const ncfg_type_t observed_switch_neighbour_type = TYPE("managed switch neighbour",
    observed_switch_neighbour_fields);

static const ncfg_field_t observed_managed_switch_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_managed_switch_t, name) },
	{ .name = "reachable", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_managed_switch_t, reachable) },
	{ .name = "note", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_managed_switch_t, note) },
	{ .name = "age", .kind = NCFG_F_INT, .flags = NCFG_FF_OMIT_ZERO, .low = 0,
	    .high = 4294967295LL, .offset = offsetof(ncfg_observed_managed_switch_t, age) },
	{ .name = "object_id", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_managed_switch_t, object_id) },
	{ .name = "system_name", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_managed_switch_t, system_name) },
	{ .name = "location", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_managed_switch_t, location) },
	{ .name = "contact", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_managed_switch_t, contact) },
	{ .name = "standard_vlans", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_managed_switch_t, standard_vlans) },
	{ .name = "save_known", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_managed_switch_t, save_known) },
	{ .name = "vlans", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_managed_switch_t, vlans),
	    .count_offset = offsetof(ncfg_observed_managed_switch_t, vlan_count) },
	{ .name = "vlan_names", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_managed_switch_t, vlan_names),
	    .count_offset = offsetof(ncfg_observed_managed_switch_t, vlan_name_count) },
	{ .name = "ports", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_switch_port_type, .element_size = sizeof(ncfg_observed_switch_port_t),
	    .offset = offsetof(ncfg_observed_managed_switch_t, ports),
	    .count_offset = offsetof(ncfg_observed_managed_switch_t, port_count) },
	{ .name = "neighbours", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_switch_neighbour_type,
	    .element_size = sizeof(ncfg_observed_switch_neighbour_t),
	    .offset = offsetof(ncfg_observed_managed_switch_t, neighbours),
	    .count_offset = offsetof(ncfg_observed_managed_switch_t, neighbour_count) },
	{ .name = "neighbours_note", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_managed_switch_t, neighbours_note) }
};
static const ncfg_type_t observed_managed_switch_type = TYPE("managed switch",
    observed_managed_switch_fields);

static const ncfg_field_t observed_unifi_vlan_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_unifi_vlan_t, name) },
	{ .name = "id", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_unifi_vlan_t, id) },
	{ .name = "vlan_id", .kind = NCFG_F_INT, .low = 0, .high = 4095,
	    .offset = offsetof(ncfg_observed_unifi_vlan_t, vlan_id) },
	{ .name = "enabled", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_vlan_t, enabled) },
	{ .name = "management", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_vlan_t, management) }
};
static const ncfg_type_t observed_unifi_vlan_type = TYPE("unifi network",
    observed_unifi_vlan_fields);

static const ncfg_field_t observed_unifi_access_point_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, name) },
	{ .name = "id", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, id) },
	{ .name = "enabled", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, enabled) },
	{ .name = "hidden", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, hidden) },
	{ .name = "steering", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, steering) },
	{ .name = "isolate_stations", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, isolate_stations) },
	{ .name = "fast_roaming", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, fast_roaming) },
	{ .name = "security", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, security) },
	{ .name = "passphrase_matches", .kind = NCFG_F_INT, .low = -1, .high = 1, .fallback = -1,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, passphrase_matches) },
	{ .name = "vlan", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, vlan) },
	{ .name = "bands", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_unifi_access_point_t, bands),
	    .count_offset = offsetof(ncfg_observed_unifi_access_point_t, band_count) }
};
static const ncfg_type_t observed_unifi_access_point_type = TYPE("unifi wifi network",
    observed_unifi_access_point_fields);

static const ncfg_field_t observed_unifi_device_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_unifi_device_t, name) },
	{ .name = "model", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_unifi_device_t, model) },
	{ .name = "mac_address", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_device_t, mac_address) },
	{ .name = "address", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_device_t, address) },
	{ .name = "state", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_unifi_device_t, state) },
	{ .name = "firmware", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_device_t, firmware) },
	{ .name = "firmware_updatable", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_device_t, firmware_updatable) }
};
static const ncfg_type_t observed_unifi_device_type = TYPE("unifi device",
    observed_unifi_device_fields);

/* The private API's rows (10.1115): -1 and absent are "not given". */
#define UNIFI_ROW_STR(type, member) \
	{ .name = #member, .kind = NCFG_F_STR, .offset = offsetof(type, member) }
#define UNIFI_ROW_INT(type, member, top) \
	{ .name = #member, .kind = NCFG_F_INT, .low = -1, .high = (top), .fallback = -1, \
	    .offset = offsetof(type, member) }

static const ncfg_field_t observed_unifi_radio_fields[] = {
	UNIFI_ROW_STR(ncfg_observed_unifi_radio_t, device),
	UNIFI_ROW_STR(ncfg_observed_unifi_radio_t, device_name),
	UNIFI_ROW_STR(ncfg_observed_unifi_radio_t, radio),
	UNIFI_ROW_STR(ncfg_observed_unifi_radio_t, band),
	UNIFI_ROW_INT(ncfg_observed_unifi_radio_t, channel, 1000),
	UNIFI_ROW_INT(ncfg_observed_unifi_radio_t, clients, 100000),
	UNIFI_ROW_INT(ncfg_observed_unifi_radio_t, utilisation, 100)
};
static const ncfg_type_t observed_unifi_radio_type = TYPE("unifi radio",
    observed_unifi_radio_fields);

static const ncfg_field_t observed_unifi_bssid_fields[] = {
	UNIFI_ROW_STR(ncfg_observed_unifi_bssid_t, device),
	UNIFI_ROW_STR(ncfg_observed_unifi_bssid_t, device_name),
	UNIFI_ROW_STR(ncfg_observed_unifi_bssid_t, bssid),
	UNIFI_ROW_STR(ncfg_observed_unifi_bssid_t, essid),
	UNIFI_ROW_STR(ncfg_observed_unifi_bssid_t, radio),
	UNIFI_ROW_STR(ncfg_observed_unifi_bssid_t, band),
	UNIFI_ROW_INT(ncfg_observed_unifi_bssid_t, channel, 1000),
	UNIFI_ROW_INT(ncfg_observed_unifi_bssid_t, clients, 100000)
};
static const ncfg_type_t observed_unifi_bssid_type = TYPE("unifi bssid",
    observed_unifi_bssid_fields);

static const ncfg_field_t observed_unifi_port_fields[] = {
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, device),
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, device_name),
	UNIFI_ROW_INT(ncfg_observed_unifi_port_t, port, 1000),
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, name),
	UNIFI_ROW_INT(ncfg_observed_unifi_port_t, link, 1),
	UNIFI_ROW_INT(ncfg_observed_unifi_port_t, speed, 1000000),
	UNIFI_ROW_INT(ncfg_observed_unifi_port_t, poe_capable, 1),
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, poe_mode),
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, poe_watts),
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, networks_from),
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, native),
	UNIFI_ROW_STR(ncfg_observed_unifi_port_t, tagging),
	{ .name = "tagged", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_unifi_port_t, tagged),
	    .count_offset = offsetof(ncfg_observed_unifi_port_t, tagged_count) },
	{ .name = "excluded", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_unifi_port_t, excluded),
	    .count_offset = offsetof(ncfg_observed_unifi_port_t, excluded_count) }
};
static const ncfg_type_t observed_unifi_port_type = TYPE("unifi switch port",
    observed_unifi_port_fields);

static const ncfg_field_t observed_unifi_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_unifi_t, name) },
	{ .name = "reached", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_observed_unifi_t, reached) },
	{ .name = "problem", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_unifi_t, problem) },
	{ .name = "version", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_unifi_t, version) },
	{ .name = "vlans", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_unifi_vlan_type, .element_size = sizeof(ncfg_observed_unifi_vlan_t),
	    .offset = offsetof(ncfg_observed_unifi_t, vlans),
	    .count_offset = offsetof(ncfg_observed_unifi_t, vlan_count) },
	{ .name = "access_points", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_unifi_access_point_type,
	    .element_size = sizeof(ncfg_observed_unifi_access_point_t),
	    .offset = offsetof(ncfg_observed_unifi_t, access_points),
	    .count_offset = offsetof(ncfg_observed_unifi_t, access_point_count) },
	{ .name = "owned", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_unifi_t, owned),
	    .count_offset = offsetof(ncfg_observed_unifi_t, owned_count) },
	{ .name = "certificate_matches", .kind = NCFG_F_INT, .low = -1, .high = 1, .fallback = -1,
	    .offset = offsetof(ncfg_observed_unifi_t, certificate_matches) },
	{ .name = "presented", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_t, presented) },
	{ .name = "devices", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_unifi_device_type, .element_size = sizeof(ncfg_observed_unifi_device_t),
	    .offset = offsetof(ncfg_observed_unifi_t, devices),
	    .count_offset = offsetof(ncfg_observed_unifi_t, device_count) },
	{ .name = "devices_problem", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_t, devices_problem) },
	{ .name = "private_read", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_unifi_t, private_read) },
	{ .name = "private_note", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_unifi_t, private_note) },
	{ .name = "radios", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_unifi_radio_type, .element_size = sizeof(ncfg_observed_unifi_radio_t),
	    .offset = offsetof(ncfg_observed_unifi_t, radios),
	    .count_offset = offsetof(ncfg_observed_unifi_t, radio_count) },
	{ .name = "bssids", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_unifi_bssid_type, .element_size = sizeof(ncfg_observed_unifi_bssid_t),
	    .offset = offsetof(ncfg_observed_unifi_t, bssids),
	    .count_offset = offsetof(ncfg_observed_unifi_t, bssid_count) },
	{ .name = "ports", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_unifi_port_type, .element_size = sizeof(ncfg_observed_unifi_port_t),
	    .offset = offsetof(ncfg_observed_unifi_t, ports),
	    .count_offset = offsetof(ncfg_observed_unifi_t, port_count) }
};
static const ncfg_type_t observed_unifi_type = TYPE("unifi controller", observed_unifi_fields);

/* ------------------------------------------------------------------------ *
 * Addresses, routes, rules, bridge VLANs
 * ------------------------------------------------------------------------ */

static const ncfg_field_t observed_address_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_address_t, interface) },
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_address_t, address) },
	{ .name = "proto", .kind = NCFG_F_OPT_INT, R_U8,
	    .offset = offsetof(ncfg_observed_address_t, proto) },
	/* Required here and defaulted on a link, which is the Rust's own
	 * asymmetry: an address's ownership is read from `IFA_PROTO` or from the
	 * `/run` fallback, and either way somebody has decided. */
	{ .name = "ownership", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &ownership_set, .offset = offsetof(ncfg_observed_address_t, ownership) },
	{ .name = "origin", .kind = NCFG_F_OPT_ENUM, .choices = &origin_set,
	    .offset = offsetof(ncfg_observed_address_t, origin) },
	{ .name = "leased", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_address_t, leased) }
};
static const ncfg_type_t observed_address_type =
    TYPE("observed address", observed_address_fields);

static const ncfg_field_t observed_route_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_route_t, interface) },
	{ .name = "destination", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_route_t, destination) },
	{ .name = "via", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_observed_route_t, via) },
	{ .name = "metric", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_route_t, metric) },
	{ .name = "table", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_route_t, table) },
	{ .name = "src", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_observed_route_t, src) },
	{ .name = "scope", .kind = NCFG_F_OPT_ENUM, .choices = &route_scope_set,
	    .offset = offsetof(ncfg_observed_route_t, scope) },
	{ .name = "proto", .kind = NCFG_F_OPT_INT, R_U8,
	    .offset = offsetof(ncfg_observed_route_t, proto) },
	{ .name = "ownership", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &ownership_set, .offset = offsetof(ncfg_observed_route_t, ownership) },
	{ .name = "origin", .kind = NCFG_F_OPT_ENUM, .choices = &origin_set,
	    .offset = offsetof(ncfg_observed_route_t, origin) },
	{ .name = "family", .kind = NCFG_F_OPT_ENUM, .choices = &rule_family_set,
	    .offset = offsetof(ncfg_observed_route_t, family) }
};
static const ncfg_type_t observed_route_type = TYPE("observed route", observed_route_fields);

static const ncfg_field_t observed_rule_fields[] = {
	{ .name = "priority", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_observed_rule_t, priority) },
	{ .name = "family", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &rule_family_set, .offset = offsetof(ncfg_observed_rule_t, family) },
	{ .name = "from", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_rule_t, from) },
	{ .name = "to", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_rule_t, to) },
	{ .name = "iif", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_rule_t, iif) },
	{ .name = "oif", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_rule_t, oif) },
	{ .name = "fwmark", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_rule_t, fwmark) },
	{ .name = "fwmask", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_rule_t, fwmask) },
	{ .name = "table", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_rule_t, table) },
	{ .name = "action", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &rule_action_set, .offset = offsetof(ncfg_observed_rule_t, action) },
	{ .name = "suppress_prefixlength", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_rule_t, suppress_prefixlength) },
	{ .name = "l3mdev", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_rule_t, l3mdev) },
	{ .name = "invert", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_rule_t, invert) },
	{ .name = "ownership", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &ownership_set, .offset = offsetof(ncfg_observed_rule_t, ownership) }
};
static const ncfg_type_t observed_rule_type = TYPE("observed routing rule", observed_rule_fields);

static const ncfg_field_t bridge_vlan_fields[] = {
	{ .name = "index", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_observed_bridge_vlan_t, index) },
	{ .name = "vid", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U16,
	    .offset = offsetof(ncfg_observed_bridge_vlan_t, vid) },
	{ .name = "pvid", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_bridge_vlan_t, pvid) },
	{ .name = "untagged", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_bridge_vlan_t, untagged) }
};
static const ncfg_type_t bridge_vlan_type = TYPE("observed bridge vlan", bridge_vlan_fields);

/* ------------------------------------------------------------------------ *
 * What netcfgd was told rather than read
 * ------------------------------------------------------------------------ */

static const ncfg_field_t delegation_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_delegation_t, interface) },
	{ .name = "prefixes", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_delegation_t, prefixes),
	    .count_offset = offsetof(ncfg_delegation_t, prefix_count) }
};
static const ncfg_type_t delegation_type = TYPE("delegation", delegation_fields);

static const ncfg_field_t reported_route_fields[] = {
	{ .name = "destination", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_reported_route_t, destination) },
	/* A plain string and deliberately not an address: parsing it here would
	 * put the refusal where the operator cannot see which line of whose file
	 * was wrong. */
	{ .name = "via", .kind = NCFG_F_STR, .offset = offsetof(ncfg_reported_route_t, via) }
};
static const ncfg_type_t reported_route_type = TYPE("reported route", reported_route_fields);

static const ncfg_field_t observed_report_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_report_t, interface) },
	{ .name = "addresses", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_report_t, addresses),
	    .count_offset = offsetof(ncfg_observed_report_t, address_count) },
	{ .name = "gateways", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_report_t, gateways),
	    .count_offset = offsetof(ncfg_observed_report_t, gateway_count) },
	{ .name = "nameservers", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_report_t, nameservers),
	    .count_offset = offsetof(ncfg_observed_report_t, nameserver_count) },
	{ .name = "search", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_report_t, search),
	    .count_offset = offsetof(ncfg_observed_report_t, search_count) },
	/* Defaulted on the way in so a report written before this existed still
	 * parses, and written even when empty because the Rust does not skip it. */
	{ .name = "routes", .kind = NCFG_F_LIST, .type = &reported_route_type,
	    .element_size = sizeof(ncfg_reported_route_t),
	    .offset = offsetof(ncfg_observed_report_t, routes),
	    .count_offset = offsetof(ncfg_observed_report_t, route_count) },
	{ .name = "peers", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_report_t, peers),
	    .count_offset = offsetof(ncfg_observed_report_t, peer_count) },
	{ .name = "iccid", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_report_t, iccid) },
	{ .name = "sim", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_report_t, sim) },
	{ .name = "portal", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_report_t, portal) },
	{ .name = "aftr", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_report_t, aftr) },
	{ .name = "map_e", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_report_t, map_e) },
	{ .name = "lw4o6", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_report_t, lw4o6) },
	{ .name = "metered", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_report_t, metered) },
	{ .name = "roaming", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_report_t, roaming) }
};
static const ncfg_type_t observed_report_type = TYPE("interface report", observed_report_fields);

/* ------------------------------------------------------------------------ *
 * Backends, and the one tagged union in this module
 * ------------------------------------------------------------------------ */

/*
 * `unset` and `unknown` are bare words; `set` carries the policy it is
 * enforcing, so it arrives as `{"set": "deny"}` -- serde's external tagging of
 * an enum with one payload-carrying variant.
 *
 * Three answers rather than an option, because the two ways of having no
 * policy lead to opposite actions: `unset` may be reported and converged
 * against, `unknown` may not.
 */
static int observed_policy_read(const ncfg_json_doc_t *doc, uint32_t node, void *field,
    char *err, size_t err_size)
{
	ncfg_observed_policy_t *value = field;
	uint32_t                only;
	int                     policy = 0;

	if (ncfg_json_type(doc, node) == NCFG_JSON_STRING) {
		if (ncfg_json_string_equals(doc, node, "unset")) {
			value->kind = NCFG_OBSERVED_POLICY_UNSET;
			return 1;
		}
		if (ncfg_json_string_equals(doc, node, "unknown")) {
			value->kind = NCFG_OBSERVED_POLICY_UNKNOWN;
			return 1;
		}
		ncfg_error_set(err, err_size,
		    "an access point policy is `unset`, `unknown`, or `{\"set\": ...}`");
		return 0;
	}
	only = ncfg_field_only_member(doc, node);
	if (only == NCFG_JSON_NONE || ncfg_json_member(doc, node, "set") != only) {
		ncfg_error_set(err, err_size,
		    "an access point policy is `unset`, `unknown`, or `{\"set\": ...}`");
		return 0;
	}
	if (!ncfg_field_enum(&acl_policy_set, doc, only, &policy, err, err_size)) {
		return 0;
	}
	value->kind = NCFG_OBSERVED_POLICY_SET;
	value->policy = policy;
	return 1;
}

static void observed_policy_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_observed_policy_t *value = field;
	const char                   *word;

	if (value->kind == NCFG_OBSERVED_POLICY_SET) {
		word = ncfg_field_enum_name(&acl_policy_set, value->policy);
		ncfg_json_write_object_begin(writer);
		if (word) {
			ncfg_json_write_member_string(writer, "set", word);
		}
		ncfg_json_write_object_end(writer);
		return;
	}
	/* A plausible word for a value that is not one is worse than no word, and
	 * the writer's own rule then makes the observation unfinishable rather
	 * than letting half of one be sent. */
	if (value->kind == NCFG_OBSERVED_POLICY_UNSET) {
		ncfg_json_write_string(writer, "unset");
	} else if (value->kind == NCFG_OBSERVED_POLICY_UNKNOWN) {
		ncfg_json_write_string(writer, "unknown");
	}
}

static const ncfg_custom_t observed_policy_custom = { observed_policy_read,
	observed_policy_write, NULL, NULL, NULL };

static const ncfg_field_t observed_neighbour_fields[] = {
	{ .name = "bssid", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_neighbour_t, bssid) },
	{ .name = "ssid", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_neighbour_t, ssid) },
	{ .name = "nr", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_neighbour_t, nr) }
};
static const ncfg_type_t observed_neighbour_type =
    TYPE("observed neighbour", observed_neighbour_fields);

static const ncfg_field_t observed_steerable_fields[] = {
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_steerable_t, address) },
	{ .name = "signal", .kind = NCFG_F_OPT_INT, R_I32,
	    .offset = offsetof(ncfg_observed_steerable_t, signal) },
	{ .name = "connected", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_steerable_t, connected) },
	{ .name = "inactive", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_steerable_t, inactive) }
};
static const ncfg_type_t observed_steerable_type =
    TYPE("steerable station", observed_steerable_fields);

static const ncfg_field_t observed_steered_fields[] = {
	{ .name = "station", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_steered_t, station) },
	{ .name = "ago", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_observed_steered_t, ago) },
	{ .name = "imminent", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_steered_t, imminent) }
};
static const ncfg_type_t observed_steered_type =
    TYPE("steered station", observed_steered_fields);

static const ncfg_field_t access_control_fields[] = {
	{ .name = "policy", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &observed_policy_custom,
	    .offset = offsetof(ncfg_observed_access_control_t, policy) },
	{ .name = "denied", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_access_control_t, denied),
	    .count_offset = offsetof(ncfg_observed_access_control_t, denied_count) },
	{ .name = "accepted", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_access_control_t, accepted),
	    .count_offset = offsetof(ncfg_observed_access_control_t, accepted_count) },
	/* Left out when empty, so an observation with nobody associated -- and
	 * every one before 10.591 -- is what it was. */
	{ .name = "associated", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_access_control_t, associated),
	    .count_offset = offsetof(ncfg_observed_access_control_t, associated_count) },
	/* Left out when empty, so every observation before 10.935 is what it was. */
	{ .name = "keyed", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_access_control_t, keyed),
	    .count_offset = offsetof(ncfg_observed_access_control_t, keyed_count) },
	{ .name = "associated_unread", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_control_t, associated_unread) },
	{ .name = "neighbours", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_neighbour_type, .element_size = sizeof(ncfg_observed_neighbour_t),
	    .offset = offsetof(ncfg_observed_access_control_t, neighbours),
	    .count_offset = offsetof(ncfg_observed_access_control_t, neighbour_count) },
	{ .name = "steerable", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_steerable_type, .element_size = sizeof(ncfg_observed_steerable_t),
	    .offset = offsetof(ncfg_observed_access_control_t, steerable),
	    .count_offset = offsetof(ncfg_observed_access_control_t, steerable_count) },
	{ .name = "steered", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_steered_type, .element_size = sizeof(ncfg_observed_steered_t),
	    .offset = offsetof(ncfg_observed_access_control_t, steered),
	    .count_offset = offsetof(ncfg_observed_access_control_t, steered_count) }
};
static const ncfg_type_t access_control_type =
    TYPE("observed access control", access_control_fields);

static const ncfg_field_t observed_access_point_fields[] = {
	{ .name = "ssid", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED, .custom = &ssid_custom,
	    .offset = offsetof(ncfg_observed_access_point_t, ssid) },
	{ .name = "band", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_access_point_t, band) },
	{ .name = "channel", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_observed_access_point_t, channel) },
	{ .name = "key_mgmt", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_access_point_t, key_mgmt) },
	{ .name = "hidden", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_access_point_t, hidden) },
	{ .name = "regdom", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_access_point_t, regdom) },
	{ .name = "mobility_domain", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_access_point_t, mobility_domain) },
	{ .name = "wds", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, wds) },
	{ .name = "neighbour_reports", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, neighbour_reports) },
	{ .name = "isolate_stations", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, isolate_stations) },
	{ .name = "join_button", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, join_button) },
	{ .name = "high_throughput", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, high_throughput) },
	{ .name = "forty_mhz", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, forty_mhz) },
	{ .name = "very_high_throughput", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, very_high_throughput) },
	{ .name = "eighty_mhz", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, eighty_mhz) },
	{ .name = "hundred_sixty_mhz", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, hundred_sixty_mhz) },
	{ .name = "high_efficiency", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_access_point_t, high_efficiency) },
	{ .name = "radius_server", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_access_point_t, radius_server) },
	{ .name = "radius_port", .kind = NCFG_F_OPT_INT, .low = 0, .high = 65535,
	    .offset = offsetof(ncfg_observed_access_point_t, radius_port) },
	{ .name = "radius_vlans", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_access_point_t, radius_vlans) }
};
static const ncfg_type_t observed_access_point_type =
    TYPE("running access point", observed_access_point_fields);

int ncfg_observed_hostapd_lacks(const ncfg_observed_t *observed, const char *key)
{
	size_t at;

	for (at = 0; observed && key && at < observed->hostapd_lacks_count; at++) {
		if (observed->hostapd_lacks[at] && strcmp(observed->hostapd_lacks[at], key) == 0) {
			return 1;
		}
	}
	return 0;
}

void ncfg_observed_access_control_free(ncfg_observed_access_control_t *access_control)
{
	if (!access_control) {
		return;
	}
	ncfg_type_free(&access_control_type, access_control);
	free(access_control);
}

void ncfg_observed_unifi_release(ncfg_observed_unifi_t *unifi)
{
	if (unifi) {
		ncfg_type_free(&observed_unifi_type, unifi);
		memset(unifi, 0, sizeof(*unifi));
	}
}

/* Through the table, by writing it and reading it back: a copy written by
 * hand would be a second list of the struct's members to keep in step. */
int ncfg_observed_unifi_copy(const ncfg_observed_unifi_t *from, ncfg_observed_unifi_t *to)
{
	ncfg_buf_t         text;
	ncfg_json_writer_t writer;
	ncfg_json_doc_t   *doc;
	int                ok;

	memset(to, 0, sizeof(*to));
	ncfg_buf_init(&text, 0);
	ncfg_json_write_init(&writer, &text);
	ncfg_type_write(&observed_unifi_type, &writer, from);
	if (!ncfg_json_write_done(&writer)) {
		ncfg_buf_free(&text);
		return 0;
	}
	doc = ncfg_json_parse(text.data, text.length, NULL, 0);
	ncfg_buf_free(&text);
	if (!doc) {
		return 0;
	}
	ok = ncfg_type_init(&observed_unifi_type, to) &&
	    ncfg_type_read(&observed_unifi_type, doc, ncfg_json_root(doc), to, NULL, 0);
	ncfg_json_free(doc);
	if (!ok) {
		ncfg_type_free(&observed_unifi_type, to);
		memset(to, 0, sizeof(*to));
	}
	return ok;
}

void ncfg_observed_access_point_free(ncfg_observed_access_point_t *access_point)
{
	if (!access_point) {
		return;
	}
	ncfg_type_free(&observed_access_point_type, access_point);
	free(access_point);
}

static const ncfg_field_t observed_lease_fields[] = {
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_lease_t, address) },
	{ .name = "mac", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_lease_t, mac) },
	{ .name = "hostname", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_lease_t, hostname) },
	{ .name = "expires", .kind = NCFG_F_INT, .offset = offsetof(ncfg_observed_lease_t, expires) }
};
static const ncfg_type_t observed_lease_type = TYPE("lease", observed_lease_fields);

static const ncfg_field_t observed_mapping_fields[] = {
	{ .name = "protocol", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_mapping_t, protocol) },
	{ .name = "external_port", .kind = NCFG_F_INT,
	    .offset = offsetof(ncfg_observed_mapping_t, external_port) },
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_mapping_t, address) },
	{ .name = "internal_port", .kind = NCFG_F_INT,
	    .offset = offsetof(ncfg_observed_mapping_t, internal_port) },
	{ .name = "expires", .kind = NCFG_F_INT,
	    .offset = offsetof(ncfg_observed_mapping_t, expires) },
	{ .name = "description", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_mapping_t, description) }
};
static const ncfg_type_t observed_mapping_type = TYPE("mapping", observed_mapping_fields);

static const ncfg_field_t observed_backend_fields[] = {
	{ .name = "kind", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &backend_kind_set, .offset = offsetof(ncfg_observed_backend_t, kind) },
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_backend_t, interface) },
	{ .name = "running", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_backend_t, running) },
	{ .name = "answering", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_backend_t, answering) },
	{ .name = "access_control", .kind = NCFG_F_OPT_STRUCT, .type = &access_control_type,
	    .element_size = sizeof(ncfg_observed_access_control_t),
	    .offset = offsetof(ncfg_observed_backend_t, access_control) },
	{ .name = "started_metric", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_observed_backend_t, started_metric) },
	{ .name = "started_with", .kind = NCFG_F_OPT_STRUCT, .type = &observed_access_point_type,
	    .element_size = sizeof(ncfg_observed_access_point_t),
	    .offset = offsetof(ncfg_observed_backend_t, started_with) },
	{ .name = "secret_matches", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_backend_t, secret_matches) },
	{ .name = "networks_match", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_backend_t, networks_match) },
	{ .name = "config_matches", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_backend_t, config_matches) },
	{ .name = "config_present", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_backend_t, config_present) },
	{ .name = "advertised", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_backend_t, advertised),
	    .count_offset = offsetof(ncfg_observed_backend_t, advertised_count) },
	{ .name = "served", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_backend_t, served) },
	{ .name = "said", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_backend_t, said) },
	{ .name = "forwarder_off", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_backend_t, forwarder_off) },
	{ .name = "dhcpv6_off", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_backend_t, dhcpv6_off) },
	{ .name = "upstream_moved", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_backend_t, upstream_moved) },
	/* Absent where none (0303), so an observation without a DHCP server
	 * is the one it was. */
	{ .name = "leases", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_lease_type, .element_size = sizeof(ncfg_observed_lease_t),
	    .offset = offsetof(ncfg_observed_backend_t, leases),
	    .count_offset = offsetof(ncfg_observed_backend_t, lease_count) },
	{ .name = "mappings", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_mapping_type, .element_size = sizeof(ncfg_observed_mapping_t),
	    .offset = offsetof(ncfg_observed_backend_t, mappings),
	    .count_offset = offsetof(ncfg_observed_backend_t, mapping_count) }
};
static const ncfg_type_t observed_backend_type = TYPE("backend", observed_backend_fields);

/*
 * `(kind, interface, count)`, which serde writes as a three-element array.
 *
 * A custom rather than a table, because a table reads members by name and this
 * has none: the tuple is positional, and a reader that accepted an object here
 * would accept something the Rust refuses.
 */
static int backend_restart_read(const ncfg_json_doc_t *doc, uint32_t node, void *field,
    char *err, size_t err_size)
{
	ncfg_backend_restart_t *entry = field;
	int64_t                 count = 0;
	int                     kind = 0;

	if (ncfg_json_type(doc, node) != NCFG_JSON_ARRAY || ncfg_json_count(doc, node) != 3u) {
		ncfg_error_set(err, err_size,
		    "a backend restart count is a list of a kind, an interface and a number");
		return 0;
	}
	if (!ncfg_field_enum(&backend_kind_set, doc, ncfg_json_at(doc, node, 0), &kind, err,
	    err_size)) {
		return 0;
	}
	free(entry->interface);
	entry->interface = ncfg_field_string(doc, ncfg_json_at(doc, node, 1),
	    "the interface of a backend restart count", err, err_size);
	if (!entry->interface) {
		return 0;
	}
	count = ncfg_json_int(doc, ncfg_json_at(doc, node, 2), -1);
	if (ncfg_json_type(doc, ncfg_json_at(doc, node, 2)) != NCFG_JSON_NUMBER || count < 0 ||
	    count > 4294967295LL) {
		ncfg_error_set(err, err_size,
		    "a backend restart count is a whole number from 0 to 4294967295");
		return 0;
	}
	entry->kind = kind;
	entry->count = count;
	return 1;
}

static void backend_restart_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_backend_restart_t *entry = field;
	const char                   *word = ncfg_field_enum_name(&backend_kind_set, entry->kind);

	ncfg_json_write_array_begin(writer);
	if (word) {
		ncfg_json_write_string(writer, word);
	}
	ncfg_json_write_string(writer, entry->interface);
	ncfg_json_write_int(writer, entry->count);
	ncfg_json_write_array_end(writer);
}

static void backend_restart_release(void *field)
{
	ncfg_backend_restart_t *entry = field;

	free(entry->interface);
	entry->interface = NULL;
}

static const ncfg_custom_t backend_restart_custom = { backend_restart_read,
	backend_restart_write, NULL, backend_restart_release, NULL };

static const ncfg_field_t applied_dns_fields[] = {
	{ .name = "scope", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_applied_dns_t, scope) },
	{ .name = "tunnel", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_applied_dns_t, tunnel) },
	{ .name = "alone", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_applied_dns_t, alone) },
	{ .name = "policy", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &dns_policy_type, .offset = offsetof(ncfg_applied_dns_t, policy) }
};
static const ncfg_type_t applied_dns_type = TYPE("applied dns scope", applied_dns_fields);

static const ncfg_field_t hook_state_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_hook_state_t, interface) },
	{ .name = "phase", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &hook_phase_set,
	    .offset = offsetof(ncfg_observed_hook_state_t, phase) },
	{ .name = "value", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_hook_state_t, value) }
};
static const ncfg_type_t hook_state_type = TYPE("hook state", hook_state_fields);

static const char *const held_off_words[] = { "place", "sign_in", "no_way_out" };
static const ncfg_enum_t held_off_set = WORD_SET("reason to stay down", held_off_words);
static const ncfg_field_t held_off_fields[] = {
	{ .name = "interface", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_held_off_t, interface) },
	{ .name = "why", .kind = NCFG_F_ENUM, .choices = &held_off_set, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_held_off_t, why) },
	{ .name = "at", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_held_off_t, at) }
};
static const ncfg_type_t held_off_type = TYPE("tunnel held off", held_off_fields);

/* ------------------------------------------------------------------------ *
 * The observation
 *
 * `#[serde(default)]` on the struct itself, so **every member here is
 * optional**: a bare netlink snapshot carries a handful of these and an
 * observation written by an older netcfgd carries fewer still. That is the one
 * place this module is more permissive than the document, and it is the Rust's
 * choice rather than this port's.
 * ------------------------------------------------------------------------ */

static const ncfg_field_t observed_firewall_rule_fields[] = {
	{ .name = "chain", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, chain) },
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, name) },
	{ .name = "digest", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, digest) },
	{ .name = "action", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, action) },
	{ .name = "protocol", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, protocol) },
	{ .name = "port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, port) },
	/* Absent where unset (0331). */
	{ .name = "port_range", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, port_range) },
	/* Absent where unset (0333). */
	{ .name = "icmp_type", .kind = NCFG_F_OPT_INT, R_U8,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, icmp_type) },
	{ .name = "from", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_rule_t, from) },
	{ .name = "to", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_rule_t, to) },
	{ .name = "interface", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, interface) },
	{ .name = "out_interface", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, out_interface) },
	{ .name = "states", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, states),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, state_count) },
	{ .name = "translated", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, translated) },
	/* Absent when false (0332). */
	{ .name = "reset", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, reset) },
	{ .name = "over", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, over) },
	/* Absent when false (0338). */
	{ .name = "marked", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, marked) },
	/* Absent where the rule carries no counter (10.901). */
	{ .name = "packets", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, packets) },
	{ .name = "bytes", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, bytes) },
	{ .name = "mac", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_rule_t, mac) },
	/* Absent where unset (10.663), so every observation written before it
	 * reads and writes back unchanged. */
	{ .name = "time", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_rule_t, time) },
	/* The exclusions (0345), each omitted when empty. */
	{ .name = "not_from", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_from),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_from_count) },
	{ .name = "not_to", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_to),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_to_count) },
	{ .name = "not_ports", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_ports),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_port_count) },
	{ .name = "not_interfaces", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_interfaces),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_interface_count) },
	{ .name = "not_out_interfaces", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_out_interfaces),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_out_interface_count) },
	{ .name = "not_mac", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_mac),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_mac_count) },
	{ .name = "not_icmp_types", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_icmp_types),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_icmp_type_count) },
	{ .name = "not_protocols", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_protocols),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_protocol_count) },
	/* 10.997, each absent where unset. */
	{ .name = "source_port", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, source_port) },
	{ .name = "not_source_ports", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_source_ports),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_source_port_count) },
	{ .name = "reject_with", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, reject_with) },
	{ .name = "tcp_flags", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, tcp_flags) },
	{ .name = "not_tcp_flags", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_tcp_flags) },
	{ .name = "limit", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, limit) },
	{ .name = "limit_over", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, limit_over) },
	{ .name = "connections_over", .kind = NCFG_F_INT, R_U16, .flags = NCFG_FF_OMIT_ZERO,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, connections_over) },
	{ .name = "user", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_rule_t, user) },
	{ .name = "group", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, group) },
	{ .name = "not_users", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_users),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_user_count) },
	{ .name = "not_groups", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, not_groups),
	    .count_offset = offsetof(ncfg_observed_firewall_rule_t, not_group_count) },
	/* 0346, each absent where unset. */
	{ .name = "mark", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_rule_t, mark) },
	{ .name = "ct_mark", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, ct_mark) },
	{ .name = "dscp", .kind = NCFG_F_OPT_INT, .low = 0, .high = 63,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, dscp) },
	{ .name = "set_mark", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, set_mark) },
	{ .name = "class_id", .kind = NCFG_F_INT, .flags = NCFG_FF_OMIT_ZERO, R_U32,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, class_id) },
	{ .name = "jump", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, jump) },
	{ .name = "spoofed", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, spoofed) },
	{ .name = "to_type", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, to_type) },
	{ .name = "set_ct_mark", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, set_ct_mark) },
	{ .name = "restore_mark", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, restore_mark) },
	{ .name = "save_mark", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, save_mark) },
	{ .name = "set_dscp", .kind = NCFG_F_OPT_INT, .low = 0, .high = 63,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, set_dscp) },
	{ .name = "notrack", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_rule_t, notrack) }
};
static const ncfg_type_t observed_firewall_rule_type =
    TYPE("observed firewall rule", observed_firewall_rule_fields);

/* A slot's rule (0340). Every member but the counts and `timeout` is always
 * written; the list itself is absent where there are none, so every
 * observation written before it reads and writes back unchanged. */
static const ncfg_field_t observed_firewall_slot_fields[] = {
	{ .name = "chain", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, chain) },
	{ .name = "name", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, name) },
	{ .name = "action", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, action) },
	{ .name = "match", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, match) },
	{ .name = "timeout", .kind = NCFG_F_INT, .flags = NCFG_FF_OMIT_ZERO, .low = 0,
	    .high = 604800, .offset = offsetof(ncfg_observed_firewall_slot_t, timeout) },
	{ .name = "ipv6", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, ipv6) },
	{ .name = "packets", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, packets) },
	{ .name = "bytes", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, bytes) },
	{ .name = "members", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_slot_t, members),
	    .count_offset = offsetof(ncfg_observed_firewall_slot_t, member_count) }
};
static const ncfg_type_t observed_firewall_slot_type =
    TYPE("observed firewall slot", observed_firewall_slot_fields);

static const ncfg_field_t observed_firewall_fields[] = {
	{ .name = "input", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_t, input) },
	{ .name = "forward", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_t, forward) },
	{ .name = "output", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_firewall_t, output) },
	/* Absent where the chain is not there (0346). */
	{ .name = "prerouting", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_t, prerouting) },
	{ .name = "postrouting", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_firewall_t, postrouting) },
	{ .name = "rules", .kind = NCFG_F_LIST, .type = &observed_firewall_rule_type,
	    .element_size = sizeof(ncfg_observed_firewall_rule_t),
	    .offset = offsetof(ncfg_observed_firewall_t, rules),
	    .count_offset = offsetof(ncfg_observed_firewall_t, rule_count) },
	{ .name = "unread", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_t, unread),
	    .count_offset = offsetof(ncfg_observed_firewall_t, unread_count) },
	{ .name = "slots", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_firewall_slot_type,
	    .element_size = sizeof(ncfg_observed_firewall_slot_t),
	    .offset = offsetof(ncfg_observed_firewall_t, slots),
	    .count_offset = offsetof(ncfg_observed_firewall_t, slot_count) },
	/* 10.1011, omitted where none. */
	{ .name = "chains", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_t, chains),
	    .count_offset = offsetof(ncfg_observed_firewall_t, chain_count) },
	/* 10.1017, omitted where none. */
	{ .name = "lists", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_firewall_t, lists),
	    .count_offset = offsetof(ncfg_observed_firewall_t, list_count) }
};
static const ncfg_type_t observed_firewall_type =
    TYPE("observed firewall", observed_firewall_fields);

void ncfg_observed_firewall_free(ncfg_observed_firewall_t *firewall)
{
	if (!firewall) {
		return;
	}
	ncfg_type_free(&observed_firewall_type, firewall);
	free(firewall);
}

static const ncfg_field_t observed_offload_fields[] = {
	{ .name = "hardware", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_observed_offload_t, hardware) },
	{ .name = "devices", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_offload_t, devices),
	    .count_offset = offsetof(ncfg_observed_offload_t, device_count) },
	{ .name = "rules", .kind = NCFG_F_INT, R_U32, .offset = offsetof(ncfg_observed_offload_t, rules) }
};
static const ncfg_type_t observed_offload_type =
    TYPE("observed flow offload", observed_offload_fields);

void ncfg_observed_offload_free(ncfg_observed_offload_t *offload)
{
	if (!offload) {
		return;
	}
	ncfg_type_free(&observed_offload_type, offload);
	free(offload);
}

static const ncfg_field_t observed_forward_fields[] = {
	{ .name = "kind", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_forward_t, kind) },
	{ .name = "address", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_forward_t, address) },
	{ .name = "network", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_forward_t, network) },
	{ .name = "via", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_forward_t, via) },
	{ .name = "interface", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_forward_t, interface) },
	{ .name = "name", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_forward_t, name) },
	{ .name = "digest", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_forward_t, digest) },
	{ .name = "protocol", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_forward_t, protocol) },
	{ .name = "port", .kind = NCFG_F_INT, R_U16,
	    .offset = offsetof(ncfg_observed_forward_t, port) },
	/* Absent for one port (10.1006). */
	{ .name = "port_last", .kind = NCFG_F_INT, R_U16, .flags = NCFG_FF_OMIT_ZERO,
	    .offset = offsetof(ncfg_observed_forward_t, port_last) },
	{ .name = "to", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_forward_t, to) },
	{ .name = "to_port", .kind = NCFG_F_INT, R_U16,
	    .offset = offsetof(ncfg_observed_forward_t, to_port) },
	/* Absent where nothing limits the source (0336). */
	{ .name = "from", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_forward_t, from) }
};
static const ncfg_type_t observed_forward_type =
    TYPE("observed port forward", observed_forward_fields);

void ncfg_observed_forwards_free(ncfg_observed_forward_t *forwards, size_t count)
{
	size_t at;

	for (at = 0; forwards && at < count; at++) {
		ncfg_type_free(&observed_forward_type, &forwards[at]);
	}
	free(forwards);
}

static const ncfg_field_t observed_fields[] = {
	{ .name = "connectivity", .kind = NCFG_F_OPT_STRUCT, .type = &connectivity_type,
	    .element_size = sizeof(ncfg_connectivity_t),
	    .offset = offsetof(ncfg_observed_t, connectivity) },
	{ .name = "inventory", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &link_entry_type, .element_size = sizeof(ncfg_link_entry_t),
	    .offset = offsetof(ncfg_observed_t, inventory),
	    .count_offset = offsetof(ncfg_observed_t, inventory_count) },
	{ .name = "linksets", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &chosen_type,
	    .element_size = sizeof(ncfg_chosen_t), .offset = offsetof(ncfg_observed_t, linksets),
	    .count_offset = offsetof(ncfg_observed_t, linkset_count) },
	{ .name = "links", .kind = NCFG_F_LIST, .type = &observed_link_type,
	    .element_size = sizeof(ncfg_observed_link_t), .offset = offsetof(ncfg_observed_t, links),
	    .count_offset = offsetof(ncfg_observed_t, link_count) },
	{ .name = "bluetooth", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_bluetooth_type, .element_size = sizeof(ncfg_observed_bluetooth_t),
	    .offset = offsetof(ncfg_observed_t, bluetooth),
	    .count_offset = offsetof(ncfg_observed_t, bluetooth_count) },
	{ .name = "ports", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_port_type, .element_size = sizeof(ncfg_observed_port_t),
	    .offset = offsetof(ncfg_observed_t, ports),
	    .count_offset = offsetof(ncfg_observed_t, port_count) },
	{ .name = "regdom", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_t, regdom) },
	{ .name = "hostapd_has_he", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_t, hostapd_has_he) },
	{ .name = "hostapd_lacks", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, hostapd_lacks),
	    .count_offset = offsetof(ncfg_observed_t, hostapd_lacks_count) },
	{ .name = "regdom_set_by", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_observed_t, regdom_set_by) },
	{ .name = "addresses", .kind = NCFG_F_LIST, .type = &observed_address_type,
	    .element_size = sizeof(ncfg_observed_address_t),
	    .offset = offsetof(ncfg_observed_t, addresses),
	    .count_offset = offsetof(ncfg_observed_t, address_count) },
	{ .name = "routes", .kind = NCFG_F_LIST, .type = &observed_route_type,
	    .element_size = sizeof(ncfg_observed_route_t),
	    .offset = offsetof(ncfg_observed_t, routes),
	    .count_offset = offsetof(ncfg_observed_t, route_count) },
	{ .name = "backends", .kind = NCFG_F_LIST, .type = &observed_backend_type,
	    .element_size = sizeof(ncfg_observed_backend_t),
	    .offset = offsetof(ncfg_observed_t, backends),
	    .count_offset = offsetof(ncfg_observed_t, backend_count) },
	{ .name = "dns", .kind = NCFG_F_LIST, .type = &applied_dns_type,
	    .element_size = sizeof(ncfg_applied_dns_t), .offset = offsetof(ncfg_observed_t, dns),
	    .count_offset = offsetof(ncfg_observed_t, dns_count) },
	{ .name = "rules", .kind = NCFG_F_LIST, .type = &observed_rule_type,
	    .element_size = sizeof(ncfg_observed_rule_t), .offset = offsetof(ncfg_observed_t, rules),
	    .count_offset = offsetof(ncfg_observed_t, rule_count) },
	{ .name = "bridge_vlans", .kind = NCFG_F_LIST, .type = &bridge_vlan_type,
	    .element_size = sizeof(ncfg_observed_bridge_vlan_t),
	    .offset = offsetof(ncfg_observed_t, bridge_vlans),
	    .count_offset = offsetof(ncfg_observed_t, bridge_vlan_count) },
	{ .name = "delegations", .kind = NCFG_F_LIST, .type = &delegation_type,
	    .element_size = sizeof(ncfg_delegation_t),
	    .offset = offsetof(ncfg_observed_t, delegations),
	    .count_offset = offsetof(ncfg_observed_t, delegation_count) },
	{ .name = "reports", .kind = NCFG_F_LIST, .type = &observed_report_type,
	    .element_size = sizeof(ncfg_observed_report_t),
	    .offset = offsetof(ncfg_observed_t, reports),
	    .count_offset = offsetof(ncfg_observed_t, report_count) },
	{ .name = "qdisc_applied", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_t, qdisc_applied),
	    .count_offset = offsetof(ncfg_observed_t, qdisc_applied_count) },
	{ .name = "ingress_applied", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_t, ingress_applied),
	    .count_offset = offsetof(ncfg_observed_t, ingress_applied_count) },
	{ .name = "privacy_applied", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_t, privacy_applied),
	    .count_offset = offsetof(ncfg_observed_t, privacy_applied_count) },
	{ .name = "backend_restarts", .kind = NCFG_F_LIST, .custom = &backend_restart_custom,
	    .element_size = sizeof(ncfg_backend_restart_t),
	    .offset = offsetof(ncfg_observed_t, backend_restarts),
	    .count_offset = offsetof(ncfg_observed_t, backend_restart_count) },
	{ .name = "accept_ra_applied", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_t, accept_ra_applied),
	    .count_offset = offsetof(ncfg_observed_t, accept_ra_applied_count) },
	{ .name = "forwarding_applied", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_t, forwarding_applied),
	    .count_offset = offsetof(ncfg_observed_t, forwarding_applied_count) },
	{ .name = "nat", .kind = NCFG_F_STR_LIST, .offset = offsetof(ncfg_observed_t, nat),
	    .count_offset = offsetof(ncfg_observed_t, nat_count) },
	/* Absent when empty (0334). */
	{ .name = "clamp_mss", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, clamp),
	    .count_offset = offsetof(ncfg_observed_t, clamp_count) },
	{ .name = "clamp_mss_rules", .kind = NCFG_F_INT, .flags = NCFG_FF_OMIT_ZERO,
	    .offset = offsetof(ncfg_observed_t, clamp_rules) },
	{ .name = "nat_conflicts", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_observed_t, nat_conflicts),
	    .count_offset = offsetof(ncfg_observed_t, nat_conflict_count) },
	{ .name = "hook_state", .kind = NCFG_F_LIST, .type = &hook_state_type,
	    .element_size = sizeof(ncfg_observed_hook_state_t),
	    .offset = offsetof(ncfg_observed_t, hook_state),
	    .count_offset = offsetof(ncfg_observed_t, hook_state_count) },
	{ .name = "held_off", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &held_off_type, .element_size = sizeof(ncfg_observed_held_off_t),
	    .offset = offsetof(ncfg_observed_t, held_off),
	    .count_offset = offsetof(ncfg_observed_t, held_off_count) },
	{ .name = "hostname", .kind = NCFG_F_STR, .offset = offsetof(ncfg_observed_t, hostname) },
	{ .name = "address_proto_supported", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_observed_t, address_proto_supported) },
	/* Last and omitted when absent, so an observation with no firewall --
	 * and every one before 10.592 -- is what it was. */
	{ .name = "firewall", .kind = NCFG_F_OPT_STRUCT, .type = &observed_firewall_type,
	    .element_size = sizeof(ncfg_observed_firewall_t),
	    .offset = offsetof(ncfg_observed_t, firewall) },
	/* Omitted when absent for the same reason (0319). */
	{ .name = "offload", .kind = NCFG_F_OPT_STRUCT, .type = &observed_offload_type,
	    .element_size = sizeof(ncfg_observed_offload_t),
	    .offset = offsetof(ncfg_observed_t, offload) },
	{ .name = "filter_neighbours", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, filter_neighbours),
	    .count_offset = offsetof(ncfg_observed_t, filter_neighbour_count) },
	{ .name = "forward_droppers", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, forward_droppers),
	    .count_offset = offsetof(ncfg_observed_t, forward_dropper_count) },
	{ .name = "input_droppers", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, input_droppers),
	    .count_offset = offsetof(ncfg_observed_t, input_dropper_count) },
	{ .name = "iptables_legacy", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, iptables_legacy),
	    .count_offset = offsetof(ncfg_observed_t, iptables_legacy_count) },
	{ .name = "ip6tables_legacy", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, ip6tables_legacy),
	    .count_offset = offsetof(ncfg_observed_t, ip6tables_legacy_count) },
	{ .name = "iptables_nft", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, iptables_nft),
	    .count_offset = offsetof(ncfg_observed_t, iptables_nft_count) },
	{ .name = "ip6tables_nft", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, ip6tables_nft),
	    .count_offset = offsetof(ncfg_observed_t, ip6tables_nft_count) },
	{ .name = "firewall_replaced", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, firewall_replaced),
	    .count_offset = offsetof(ncfg_observed_t, firewall_replaced_count) },
	{ .name = "bridge_nf_call_iptables", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_t, bridge_nf_call_iptables) },
	{ .name = "bridge_nf_call_ip6tables", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_t, bridge_nf_call_ip6tables) },
	{ .name = "port_forwards", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_forward_type, .element_size = sizeof(ncfg_observed_forward_t),
	    .offset = offsetof(ncfg_observed_t, port_forwards),
	    .count_offset = offsetof(ncfg_observed_t, port_forward_count) },
	{ .name = "port_forwards_unread", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, port_forwards_unread),
	    .count_offset = offsetof(ncfg_observed_t, port_forward_unread_count) },
	{ .name = "seen_stations", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, seen_stations),
	    .count_offset = offsetof(ncfg_observed_t, seen_station_count) },
	{ .name = "has_nameserver", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_observed_t, has_nameserver) },
	{ .name = "nameservers", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, nameservers),
	    .count_offset = offsetof(ncfg_observed_t, nameserver_count) },
	{ .name = "unanswered", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_observed_t, unanswered),
	    .count_offset = offsetof(ncfg_observed_t, unanswered_count) },
	/* Left out when empty (10.1094). */
	{ .name = "swconfig", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_swconfig_type, .element_size = sizeof(ncfg_observed_swconfig_t),
	    .offset = offsetof(ncfg_observed_t, swconfigs),
	    .count_offset = offsetof(ncfg_observed_t, swconfig_count) },
	/* Left out when empty (10.1117). */
	{ .name = "managed_switches", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_managed_switch_type, .element_size = sizeof(ncfg_observed_managed_switch_t),
	    .offset = offsetof(ncfg_observed_t, managed_switches),
	    .count_offset = offsetof(ncfg_observed_t, managed_switch_count) },
	/* Left out when empty (10.1114). */
	{ .name = "unifi", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &observed_unifi_type, .element_size = sizeof(ncfg_observed_unifi_t),
	    .offset = offsetof(ncfg_observed_t, unifis),
	    .count_offset = offsetof(ncfg_observed_t, unifi_count) }
};
static const ncfg_type_t observed_type = TYPE("observation", observed_fields);
/* The same members under a status answer's envelope, whose `response` the
 * decoder has already read. */
static const ncfg_type_t status_type = { "status answer", observed_fields,
	COUNT_OF(observed_fields), "response" };

/* ------------------------------------------------------------------------ *
 * The operations
 * ------------------------------------------------------------------------ */

ncfg_observed_t *ncfg_observed_new(char *err, size_t err_size)
{
	ncfg_observed_t *observed = calloc(1, sizeof(*observed));

	if (!observed || !ncfg_type_init(&observed_type, observed)) {
		ncfg_error_set(err, err_size, "out of memory building an empty observation");
		ncfg_observed_free(observed);
		return NULL;
	}
	return observed;
}

void ncfg_observed_free(ncfg_observed_t *observed)
{
	if (!observed) {
		return;
	}
	ncfg_type_free(&observed_type, observed);
	free(observed);
}

ncfg_observed_t *ncfg_observed_from_status(const ncfg_json_doc_t *doc, uint32_t object,
    char *err, size_t err_size)
{
	ncfg_observed_t *observed;

	if (!doc || object == NCFG_JSON_NONE) {
		ncfg_error_set(err, err_size, "there is no status answer to read an observation from");
		return NULL;
	}
	observed = calloc(1, sizeof(*observed));
	if (!observed) {
		ncfg_error_set(err, err_size, "out of memory reading an observation");
		return NULL;
	}
	if (!ncfg_type_init(&status_type, observed)) {
		ncfg_observed_free(observed);
		ncfg_error_set(err, err_size, "out of memory reading an observation");
		return NULL;
	}
	if (!ncfg_type_read(&status_type, doc, object, observed, err, err_size)) {
		ncfg_observed_free(observed);
		return NULL;
	}
	return observed;
}

ncfg_observed_t *ncfg_observed_read(const char *text, size_t length, char *err, size_t err_size)
{
	ncfg_json_doc_t *json = ncfg_json_parse(text, length, err, err_size);
	ncfg_observed_t *observed;

	if (!json) {
		return NULL;
	}
	observed = calloc(1, sizeof(*observed));
	if (!observed) {
		ncfg_json_free(json);
		ncfg_error_set(err, err_size, "out of memory reading an observation");
		return NULL;
	}
	if (!ncfg_type_init(&observed_type, observed)) {
		ncfg_error_set(err, err_size, "out of memory reading an observation");
		goto refused;
	}
	if (!ncfg_type_read(&observed_type, json, ncfg_json_root(json), observed, err, err_size)) {
		goto refused;
	}
	ncfg_json_free(json);
	return observed;

refused:
	ncfg_json_free(json);
	ncfg_observed_free(observed);
	return NULL;
}

void ncfg_observed_write_members(ncfg_json_writer_t *writer, const ncfg_observed_t *observed)
{
	if (!writer || !observed) {
		return;
	}
	ncfg_type_write(&observed_type, writer, observed);
}

int ncfg_observed_write(const ncfg_observed_t *observed, ncfg_buf_t *buf, char *err,
    size_t err_size)
{
	ncfg_json_writer_t writer;

	if (!observed || !buf) {
		ncfg_error_set(err, err_size, "no observation to write");
		return 0;
	}
	ncfg_json_write_init(&writer, buf);
	ncfg_json_write_object_begin(&writer);
	ncfg_observed_write_members(&writer, observed);
	ncfg_json_write_object_end(&writer);
	if (!ncfg_json_write_done(&writer)) {
		const char *why = ncfg_json_write_failure(&writer);

		ncfg_error_set(err, err_size, "the observation could not be written: %s",
		    why ? why : "it did not fit");
		return 0;
	}
	return 1;
}

/*
 * Laid out, for the reason `ncfg_document_write_canonical` is: this is what
 * lands in `/run/netcfgd/observed.json`, the Rust writes it with
 * `serde_json::to_string_pretty`, and a file an operator reads with `cat`
 * should not depend on which of the two programs wrote it.
 *
 * No hash rides on this one -- an observation is not compared by identity the
 * way a document is -- so the argument here is only the reader's. It is still
 * the same rule, kept in the same place, because a project where one canonical
 * encoding is laid out and the other is not has two rules to remember.
 */
int ncfg_observed_write_canonical(ncfg_observed_t *observed, ncfg_buf_t *buf, char *err,
    size_t err_size)
{
	ncfg_buf_t compact;

	if (!observed || !buf) {
		ncfg_error_set(err, err_size, "no observation to write");
		return 0;
	}
	ncfg_observed_canonicalize(observed);
	ncfg_buf_init(&compact, 0);
	if (!ncfg_observed_write(observed, &compact, err, err_size)) {
		ncfg_buf_free(&compact);
		return 0;
	}
	if (!ncfg_json_pretty(ncfg_buf_text(&compact), buf)) {
		ncfg_error_set(err, err_size, "the observation could not be laid out");
		ncfg_buf_free(&compact);
		return 0;
	}
	ncfg_buf_free(&compact);
	return 1;
}

/* ------------------------------------------------------------------------ *
 * Two of these lists, published for the ownership record
 * ------------------------------------------------------------------------ */

/*
 * `owned.json` carries a backend list and a DNS scope list of exactly the
 * shapes above, because it is where the observation's own two come *from*.
 * These six calls are that, and they exist so that `src/host/state.c` reads
 * and writes them through the tables here rather than through a second copy:
 * a DNS policy codec written twice is the duplication 0263 forbids, and the
 * half that drifts is whichever one nobody is looking at.
 *
 * The element tables stay private. What is published is the list walk, which
 * is a loop rather than a codec -- `ncfg_type_read`, `ncfg_type_write` and
 * `ncfg_type_free` were already published for exactly this reason.
 */
static int read_elements(const ncfg_type_t *type, size_t element_size,
    const ncfg_json_doc_t *doc, uint32_t node, void **out, size_t *count_out, char *err,
    size_t err_size)
{
	const ncfg_json_node_t *array = ncfg_json_node(doc, node);
	uint32_t                child;
	size_t                  count;
	size_t                  index = 0;
	char                   *items;

	*out = NULL;
	*count_out = 0;
	if (!array || array->type != NCFG_JSON_ARRAY) {
		ncfg_error_set(err, err_size, "the %ss of this record are not a list", type->what);
		return 0;
	}
	count = array->child_count;
	if (count == 0) {
		return 1;
	}
	items = calloc(count, element_size);
	if (!items) {
		ncfg_error_set(err, err_size, "out of memory reading %zu recorded %s(s)", count,
		    type->what);
		return 0;
	}
	/*
	 * Both handed to the caller before an element is read, so that a failure
	 * half way leaves a list the caller's own free walk can still take apart
	 * -- `read_list` in `field.c` does the same thing for the same reason.
	 */
	*out = items;
	*count_out = count;
	for (child = array->first_child; child != NCFG_JSON_NONE; index++) {
		const ncfg_json_node_t *element = ncfg_json_node(doc, child);
		void                   *slot = items + index * element_size;

		if (!element || index >= count) {
			ncfg_error_set(err, err_size,
			    "the %ss of this record are a list that changed under the reader",
			    type->what);
			return 0;
		}
		if (!ncfg_type_init(type, slot)) {
			ncfg_error_set(err, err_size, "out of memory reading a recorded %s",
			    type->what);
			return 0;
		}
		if (!ncfg_type_read(type, doc, child, slot, err, err_size)) {
			return 0;
		}
		child = element->next_sibling;
	}
	return 1;
}

static void write_elements(const ncfg_type_t *type, size_t element_size,
    ncfg_json_writer_t *writer, const void *items, size_t count)
{
	size_t index;

	ncfg_json_write_array_begin(writer);
	for (index = 0; items && index < count; index++) {
		const char *slot = (const char *)items + index * element_size;

		ncfg_json_write_object_begin(writer);
		ncfg_type_write(type, writer, slot);
		ncfg_json_write_object_end(writer);
	}
	ncfg_json_write_array_end(writer);
}

static void free_elements(const ncfg_type_t *type, size_t element_size, void *items, size_t count)
{
	size_t index;

	for (index = 0; items && index < count; index++) {
		ncfg_type_free(type, (char *)items + index * element_size);
	}
	free(items);
}

int ncfg_observed_backends_read(const ncfg_json_doc_t *doc, uint32_t node,
    ncfg_observed_backend_t **out, size_t *count_out, char *err, size_t err_size)
{
	if (!doc || !out || !count_out) {
		ncfg_error_set(err, err_size, "a backend list was asked for with nowhere to put it");
		return 0;
	}
	return read_elements(&observed_backend_type, sizeof(ncfg_observed_backend_t), doc, node,
	    (void **)out, count_out, err, err_size);
}

void ncfg_observed_backends_write(ncfg_json_writer_t *writer,
    const ncfg_observed_backend_t *backends, size_t count)
{
	if (!writer) {
		return;
	}
	write_elements(&observed_backend_type, sizeof(*backends), writer, backends, count);
}

void ncfg_observed_backends_free(ncfg_observed_backend_t *backends, size_t count)
{
	free_elements(&observed_backend_type, sizeof(*backends), backends, count);
}

void ncfg_observed_backend_free(ncfg_observed_backend_t *backend)
{
	if (!backend) {
		return;
	}
	ncfg_type_free(&observed_backend_type, backend);
}

void ncfg_observed_link_write(ncfg_json_writer_t *writer, const ncfg_observed_link_t *link)
{
	if (!writer || !link) {
		return;
	}
	ncfg_type_write(&observed_link_type, writer, link);
}

void ncfg_observed_address_write(ncfg_json_writer_t *writer,
    const ncfg_observed_address_t *address)
{
	if (!writer || !address) {
		return;
	}
	ncfg_type_write(&observed_address_type, writer, address);
}

void ncfg_observed_route_write(ncfg_json_writer_t *writer, const ncfg_observed_route_t *route)
{
	if (!writer || !route) {
		return;
	}
	ncfg_type_write(&observed_route_type, writer, route);
}

int ncfg_applied_dns_read(const ncfg_json_doc_t *doc, uint32_t node, ncfg_applied_dns_t **out,
    size_t *count_out, char *err, size_t err_size)
{
	if (!doc || !out || !count_out) {
		ncfg_error_set(err, err_size,
		    "a list of delivered dns scopes was asked for with nowhere to put it");
		return 0;
	}
	return read_elements(&applied_dns_type, sizeof(ncfg_applied_dns_t), doc, node, (void **)out,
	    count_out, err, err_size);
}

void ncfg_applied_dns_write(ncfg_json_writer_t *writer, const ncfg_applied_dns_t *dns,
    size_t count)
{
	if (!writer) {
		return;
	}
	write_elements(&applied_dns_type, sizeof(*dns), writer, dns, count);
}

void ncfg_applied_dns_free(ncfg_applied_dns_t *dns, size_t count)
{
	free_elements(&applied_dns_type, sizeof(*dns), dns, count);
}
