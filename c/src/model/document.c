/*
 * document.c -- the desired-state document: its tables, its tagged unions,
 * and the four operations `document.h` publishes.
 *
 * Every table below is `crates/netcfgd-model` read out field by field --
 * **which member is required, which has a default, and which is left out of
 * the output when it is at that default.** That last one is not cosmetic.
 * `doc/schema/document.json` is a frozen witness that has to be blessed
 * deliberately when it moves (decision 0020), so a field that starts writing
 * itself when it did not before re-blesses a witness for no change in what the
 * machine does -- and an upgrade then looks like a configuration change to
 * everything downstream.
 *
 * The spellings are read from the Rust and never from memory. Two of them are
 * not what a config author writes -- `wire_guard` and `open_vpn` -- and that
 * pair is exactly the one this project has shipped wrong twice, compiling a
 * block with the feature silently missing. They are in `document.h`'s comment
 * as well, because somebody will try to tidy them.
 */
#include "field.h"

#include "ncfg/document.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))
#define WORD_SET(what_, table_) { what_, table_, COUNT_OF(table_), NULL, NULL }
#define VALUE_SET(what_, namer_, reader_) { what_, NULL, 0, namer_, reader_ }
#define TYPE(what_, fields_) { what_, fields_, COUNT_OF(fields_), NULL }
#define TAGGED(what_, fields_, tag_) { what_, fields_, COUNT_OF(fields_), tag_ }

/* The Rust's own widths, checked on the way in so that nothing is lost by
 * storing every number as an `int64_t`. A `u16` port refuses 70000 and says
 * what the range was. */
#define R_U8  .low = 0, .high = 255
#define R_U16 .low = 0, .high = 65535
#define R_U32 .low = 0, .high = 4294967295LL
/* A `u64` in the Rust; the reader's own integer is signed, so this is where
 * the two meet. No shaped rate comes near it. */
#define R_U64 .low = 0, .high = INT64_MAX
#define R_I32 .low = -2147483647LL - 1, .high = 2147483647LL

/* ------------------------------------------------------------------------ *
 * The six sets value.h owns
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
VALUE_SHIM(ncfg_bluetooth_profile, ncfg_bluetooth_profile_t)
VALUE_SHIM(ncfg_drift_policy, ncfg_drift_policy_t)
VALUE_SHIM(ncfg_dns_mode, ncfg_dns_mode_t)

static const ncfg_enum_t hook_phase_set =
    VALUE_SET("hook phase", ncfg_hook_phase_name, ncfg_hook_phase_read);
static const ncfg_enum_t rule_action_set =
    VALUE_SET("rule action", ncfg_rule_action_name, ncfg_rule_action_read);
static const ncfg_enum_t rule_family_set =
    VALUE_SET("rule family", ncfg_rule_family_name, ncfg_rule_family_read);
static const ncfg_enum_t bluetooth_profile_set =
    VALUE_SET("bluetooth profile", ncfg_bluetooth_profile_name, ncfg_bluetooth_profile_read);
static const ncfg_enum_t drift_policy_set =
    VALUE_SET("drift policy", ncfg_drift_policy_name, ncfg_drift_policy_read);
static const ncfg_enum_t dns_mode_set =
    VALUE_SET("dns mode", ncfg_dns_mode_name, ncfg_dns_mode_read);

/* ------------------------------------------------------------------------ *
 * The sets this module owns
 * ------------------------------------------------------------------------ */

static const char *const secret_provider_words[] = { "file", "keyring", "pass", "exec",
	                                             "estate" };
static const ncfg_enum_t secret_provider_set = WORD_SET("secret provider", secret_provider_words);

const char *ncfg_secret_provider_word(int provider)
{
	if (provider < 0 || (size_t)provider >= sizeof(secret_provider_words) / sizeof(*secret_provider_words)) {
		return NULL;
	}
	return secret_provider_words[provider];
}

int ncfg_secret_provider_from_word(const char *word, size_t length)
{
	size_t at;

	for (at = 0; word && at < sizeof(secret_provider_words) / sizeof(*secret_provider_words); at++) {
		if (strlen(secret_provider_words[at]) == length &&
		    strncmp(secret_provider_words[at], word, length) == 0) {
			return (int)at;
		}
	}
	return -1;
}




static const char *const slaac_privacy_words[] = { "none", "prefer_temporary" };
static const ncfg_enum_t slaac_privacy_set = WORD_SET("slaac privacy", slaac_privacy_words);

/* In `ncfg_visitors_t`'s order, the tier words `control` uses. */
static const char *const visitors_words[] = { "none", "view", "laptop", "admin" };
static const ncfg_enum_t visitors_set = WORD_SET("visitors", visitors_words);

static const char *const address_source_words[] = { "static", "delegated", "dhcp4", "dhcp6",
	"slaac", "link_local", "reported" };
static const ncfg_enum_t address_source_set = WORD_SET("addressing source", address_source_words);


static const char *const dnssec_words[] = { "no", "allow", "yes" };
static const ncfg_enum_t dnssec_set = WORD_SET("dnssec posture", dnssec_words);

static const char *const dns_transport_words[] = { "plain", "tls", "https" };
static const ncfg_enum_t dns_transport_set = WORD_SET("dns transport", dns_transport_words);

static const char *const eap_method_words[] = { "peap", "ttls", "tls", "pwd" };
static const ncfg_enum_t eap_method_set = WORD_SET("eap method", eap_method_words);

static const char *const psk_proto_words[] = { "wpa2", "wpa3", "wpa2_wpa3" };
static const ncfg_enum_t psk_proto_set = WORD_SET("wpa generation", psk_proto_words);

static const char *const security_words[] = { "open", "psk", "eap", "owe", "radius", "login" };
static const ncfg_enum_t security_set = WORD_SET("security type", security_words);

static const char *const vlan_protocol_words[] = { "dot1q", "dot1ad" };
static const ncfg_enum_t vlan_protocol_set = WORD_SET("vlan protocol", vlan_protocol_words);

/* `iproute2`'s spellings, and the one set here that is neither snake nor
 * kebab all through: `802.3ad` is what every piece of bonding documentation
 * calls LACP, and a tidier word would be a bond the kernel refuses. */
static const char *const bond_mode_words[] = { "balance-rr", "active-backup", "balance-xor",
	"broadcast", "802.3ad", "balance-tlb", "balance-alb" };
static const ncfg_enum_t bond_mode_set = WORD_SET("bond mode", bond_mode_words);

static const char *const macvlan_mode_words[] = { "private", "vepa", "bridge", "passthru" };
static const ncfg_enum_t macvlan_mode_set = WORD_SET("macvlan mode", macvlan_mode_words);

static const char *const tunnel_kind_words[] = { "gre", "gretap", "ip6gre", "ipip", "sit",
	"ip6tnl", "geneve" };
static const ncfg_enum_t tunnel_kind_set = WORD_SET("tunnel encapsulation", tunnel_kind_words);

static const char *const tun_mode_words[] = { "tun", "tap" };
static const ncfg_enum_t tun_mode_set = WORD_SET("tun mode", tun_mode_words);

/* **`wire_guard` and `open_vpn`, and neither is a typo to tidy up.** See the
 * file comment and `document.h`: these are the document's spellings and the
 * configuration language's are `wireguard` and `openvpn`. */
static const char *const interface_kind_words[] = { "physical", "bridge", "bond", "vlan",
	"vxlan", "wire_guard", "pppoe", "open_vpn", "dummy", "veth", "vrf", "macvlan", "tunnel",
	"tun", "ifb", "mesh_point", "radio", "xfrm", "openconnect" };
static const ncfg_enum_t interface_kind_set = WORD_SET("interface kind", interface_kind_words);
/* A kind added to the enum is added here to be read at all, so this is where
 * `NCFG_KIND_LAST` is held to the enum: the release walks every arm up to it
 * (10.906). */
_Static_assert(sizeof(interface_kind_words) / sizeof(interface_kind_words[0]) ==
    (size_t)NCFG_KIND_LAST + 1u, "NCFG_KIND_LAST is not the last kind");

static const char *const qdisc_kind_words[] = { "fq_codel", "cake", "fq", "pfifo_fast",
	"noqueue", "htb" };
static const ncfg_enum_t qdisc_kind_set = WORD_SET("queueing discipline", qdisc_kind_words);

static const char *const toggle_words[] = { "unmanaged", "on", "off" };
static const ncfg_enum_t toggle_set = WORD_SET("toggle", toggle_words);

static const char *const wifi_backend_words[] = { "auto", "iwd", "wpa_supplicant", "netcfgd" };
static const ncfg_enum_t wifi_backend_set = WORD_SET("wifi backend", wifi_backend_words);

static const char *const powersave_words[] = { "default", "on", "off" };
static const ncfg_enum_t powersave_set = WORD_SET("powersave setting", powersave_words);

static const char *const mac_policy_words[] = { "permanent", "per_network", "per_connection" };
static const ncfg_enum_t mac_policy_set = WORD_SET("mac policy", mac_policy_words);

static const char *const on_unmanage_words[] = { "leave", "clear" };
static const ncfg_enum_t on_unmanage_set = WORD_SET("unmanage policy", on_unmanage_words);

static const char *const acl_policy_words[] = { "deny", "allow" };
static const ncfg_enum_t acl_policy_set = WORD_SET("access control policy", acl_policy_words);

static const char *const requires_words[] = { "route", "probe", "address" };
static const ncfg_enum_t requires_set = WORD_SET("connectivity requirement", requires_words);

static const char *const networking_words[] = { "on", "off" };
static const ncfg_enum_t networking_set = WORD_SET("networking setting", networking_words);
static const char *const flow_offload_words[] = { "software", "hardware" };
static const ncfg_enum_t flow_offload_set = WORD_SET("flow offload", flow_offload_words);

static const char *const cert_source_words[] = { "path", "stored" };
static const char *const principal_words[] = { "root", "any", "user", "group" };
static const char *const hostname_policy_words[] = { "none", "from_dhcp", "static" };
static const char *const ra_backend_words[] = { "auto", "odhcpd", "radvd", "uradvd" };

const char *ncfg_address_source_kind_name(int kind)
{
	return ncfg_field_enum_name(&address_source_set, kind);
}

const char *ncfg_openvpn_stored(const char *config)
{
	static const char mark[] = "@secret:";

	return config && strncmp(config, mark, sizeof(mark) - 1u) == 0 ? config + sizeof(mark) - 1u : NULL;
}

const char *ncfg_interface_kind_name(int kind)
{
	return ncfg_field_enum_name(&interface_kind_set, kind);
}

/*
 * **The configuration language's word for the same kind**, which differs from
 * the document's in exactly two places and in both of them it matters.
 *
 * `wire_guard` and `open_vpn` are what the JSON carries; `wireguard` and
 * `openvpn` are what an operator writes in a `device` block. Anything that a
 * person reads against the file they wrote -- a refusal telling them which
 * block to add, a plan reason saying what the document asked for -- has to use
 * this one, and anything serialised has to use the other.
 *
 * **Here rather than in either caller, because the words have been shipped the
 * wrong way round three times.** `render_device.c` carried a private copy of
 * this table for its refusal and said so in a comment counting two; the
 * planner did not have a copy and reached for the document's, so `ncfg plan`
 * said `kind: wire_guard` beside an observed side already saying `wireguard`.
 * A table that is one table cannot disagree with itself.
 *
 * The two lists are index-for-index with `interface_kind_words`, which is what
 * makes one tag answer both; `document_test` holds that.
 *
 * NULL outside the set, `value.h`'s convention.
 */
static const char *const language_kind_words[] = { "physical", "bridge", "bond", "vlan",
	"vxlan", "wireguard", "pppoe", "openvpn", "dummy", "veth", "vrf", "macvlan", "tunnel",
	"tun", "ifb", "mesh_point", "radio", "xfrm", "openconnect" };
static const ncfg_enum_t language_kind_set = WORD_SET("interface kind", language_kind_words);

const char *ncfg_interface_kind_language_name(int kind)
{
	return ncfg_field_enum_name(&language_kind_set, kind);
}

const char *ncfg_mac_policy_name(int policy)
{
	return ncfg_field_enum_name(&mac_policy_set, policy);
}

/* The six characters an interface name may not carry whitespace as. */
static int name_whitespace(char one)
{
	return one == ' ' || one == '\t' || one == '\r' || one == '\n' || one == '\v' ||
	    one == '\f';
}

/* Hex and lowercasing spelled out rather than taken from `<ctype.h>`, whose
 * answers are the locale's. A station address is ASCII by definition and this
 * is the one place its spelling is decided. */
static int hex_digit(char one)
{
	return (one >= '0' && one <= '9') || (one >= 'a' && one <= 'f') ||
	    (one >= 'A' && one <= 'F');
}

static char lower_hex(char one)
{
	return one >= 'A' && one <= 'F' ? (char)(one - 'A' + 'a') : one;
}

int ncfg_station_address_normalize(const char *text, char *out, size_t out_size, char *err,
    size_t err_size)
{
	char        separator = ':';
	size_t      part;
	const char *walk;

	if (!text || !out || out_size < NCFG_STATION_ADDRESS_SIZE) {
		ncfg_error_set(err, err_size,
		    "a station address was normalised with nowhere to put it");
		return 0;
	}
	if (strchr(text, '-') != NULL) {
		separator = '-';
	}
	/* Six parts, and exactly six: a count that is not six is a different kind
	 * of mistake from a part that is not hex, and the two say different things
	 * to whoever wrote the list. */
	walk = text;
	part = 1u;
	while ((walk = strchr(walk, separator)) != NULL) {
		part++;
		walk++;
	}
	if (part != 6u) {
		ncfg_error_set(err, err_size,
		    "a station address is six colon-separated octets, such as "
		    "`aa:bb:cc:dd:ee:ff`; `%s` has %zu",
		    text, part);
		return 0;
	}
	walk = text;
	for (part = 0u; part < 6u; part++) {
		if (!hex_digit(walk[0]) || !hex_digit(walk[1]) ||
		    (walk[2] != separator && walk[2] != '\0')) {
			char   shown[8];
			size_t length = 0;

			while (length < 3u && walk[length] != '\0' && walk[length] != separator) {
				shown[length] = walk[length];
				length++;
			}
			shown[length] = '\0';
			ncfg_error_set(err, err_size,
			    "`%s` is not a two-digit hex octet, in the station address `%s`", shown,
			    text);
			return 0;
		}
		out[part * 3u] = lower_hex(walk[0]);
		out[part * 3u + 1u] = lower_hex(walk[1]);
		if (part < 5u) {
			out[part * 3u + 2u] = ':';
		}
		walk += 3u;
	}
	out[NCFG_STATION_ADDRESS_LEN] = '\0';
	return 1;
}

int ncfg_neighbour_class(int64_t channel)
{
	if (channel >= 1 && channel <= 13) {
		return 81;
	}
	if (channel == 14) {
		return 82;
	}
	if (channel >= 36 && channel <= 48) {
		return 115;
	}
	if (channel >= 52 && channel <= 64) {
		return 118;
	}
	if (channel >= 100 && channel <= 144) {
		return 121;
	}
	if (channel >= 149 && channel <= 161) {
		return 124;
	}
	if (channel >= 165 && channel <= 177) {
		return 125;
	}
	return 0;
}

int ncfg_station_is_prefix(const char *text)
{
	size_t length = text ? strlen(text) : 0u;

	return length > 0u && text[length - 1u] == '*';
}

int ncfg_station_prefix_normalize(const char *text, char *out, size_t out_size, char *err,
    size_t err_size)
{
	char   separator;
	size_t part;

	if (!text || !out || out_size < NCFG_STATION_PREFIX_SIZE) {
		ncfg_error_set(err, err_size, "a station prefix was normalised with nowhere to put it");
		return 0;
	}
	separator = strchr(text, '-') ? '-' : ':';
	/* `aa:bb:cc:*` and nothing else: three octets, the separator, the star. A
	 * shorter or longer prefix is a different feature -- a mask -- and is
	 * refused by name rather than read as the nearest thing to it. */
	if (strlen(text) != NCFG_STATION_PREFIX_LEN || text[8] != separator || text[9] != '*') {
		ncfg_error_set(err, err_size,
		    "a station prefix is three octets and a star, such as `aa:bb:cc:*` -- the "
		    "manufacturer's part of an address; `%s` is not one", text);
		return 0;
	}
	for (part = 0u; part < 3u; part++) {
		const char *at = text + part * 3u;

		if (!hex_digit(at[0]) || !hex_digit(at[1]) || (part < 2u && at[2] != separator)) {
			ncfg_error_set(err, err_size,
			    "a station prefix is three two-digit hex octets and a star, such as "
			    "`aa:bb:cc:*`; `%s` is not one", text);
			return 0;
		}
		out[part * 3u] = lower_hex(at[0]);
		out[part * 3u + 1u] = lower_hex(at[1]);
		out[part * 3u + 2u] = ':';
	}
	out[9] = '*';
	out[NCFG_STATION_PREFIX_LEN] = '\0';
	return 1;
}

int ncfg_station_entry_matches(const char *entry, const char *address)
{
	if (!entry || !address) {
		return 0;
	}
	if (ncfg_station_is_prefix(entry)) {
		/* `aa:bb:cc:` -- the nine characters before the star. */
		return strlen(entry) == NCFG_STATION_PREFIX_LEN &&
		    strlen(address) == NCFG_STATION_ADDRESS_LEN &&
		    strncmp(entry, address, NCFG_STATION_PREFIX_LEN - 1u) == 0;
	}
	return strcmp(entry, address) == 0;
}

int ncfg_access_control_names(const ncfg_access_control_t *acl, const char *address)
{
	size_t at;

	if (!acl || !address) {
		return 0;
	}
	for (at = 0; at < acl->station_count; at++) {
		if (ncfg_station_entry_matches(acl->stations[at], address)) {
			return 1;
		}
	}
	for (at = 0; at < acl->prefix_count; at++) {
		if (ncfg_station_entry_matches(acl->prefixes[at], address)) {
			return 1;
		}
	}
	return 0;
}

const char *ncfg_usable_name(const char *name)
{
	size_t at;

	if (!name || name[0] == '\0') {
		return "an interface name cannot be empty";
	}
	if (strlen(name) > NCFG_INTERFACE_NAME_MAX) {
		return "an interface name is at most 15 characters";
	}
	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
		/* Not "a directory is not an interface name": every caller prefixes
		 * "`{name}` is not an interface name: ", so that phrasing said it
		 * twice in one line. */
		return "the kernel keeps `.` and `..` for directories";
	}
	for (at = 0; name[at]; at++) {
		if (name[at] == '/') {
			return "an interface name cannot contain `/`";
		}
		if (name[at] == ':') {
			return "an interface name cannot contain `:`";
		}
		if (name_whitespace(name[at])) {
			return "an interface name cannot contain whitespace";
		}
	}
	return NULL;
}

int ncfg_phase2_pins_nothing(const char *phase2)
{
	const char *at = phase2;

	if (!at) {
		return 1;
	}
	while (*at) {
		const char *token;
		const char *equals;

		while (*at == ' ' || *at == '\t' || *at == '\n' || *at == '\r') {
			at++;
		}
		token = at;
		while (*at && *at != ' ' && *at != '\t' && *at != '\n' && *at != '\r') {
			at++;
		}
		if (at == token) {
			break;
		}
		/* A token pins something when it is `key=value` with both halves
		 * present. `strchr` over the token rather than the rest of the string:
		 * an `=` in a later token says nothing about this one. */
		for (equals = token; equals < at && *equals != '='; equals++) {
			/* nothing */
		}
		if (equals > token && equals < at - 1) {
			return 0;
		}
	}
	return 1;
}

/*
 * The word a tunnel encapsulation goes on the wire as.
 *
 * **The document's spelling and the kernel's are the same word**, deliberately
 * rather than by luck: `TunnelKind::name` in the Rust is documented as "the
 * kernel's name for this link kind" and serde's `snake_case` of the variant
 * produces the identical string, so the model holds one table and the executor
 * reads it. A second list here -- or in `src/apply/` -- is how a `gretap`
 * comes to mean one thing on the way out and another on the way back in, which
 * is what `ops.h` refuses to have happen to a mode number.
 *
 * NULL outside the set, `value.h`'s convention.
 */
const char *ncfg_tunnel_kind_name(int kind)
{
	return ncfg_field_enum_name(&tunnel_kind_set, kind);
}

/*
 * The number the kernel wants in `IFLA_BOND_MODE`.
 *
 * `ncfg_bond_mode_t`'s order **is** the kernel's numbering -- `src/observe/
 * build.c` already reads a kernel mode back by indexing `bond_mode_words` with
 * it -- so this is that fact written down once and bounded, not a second
 * table. -1 for a value outside the set, which is a mode this build has no
 * word for and must not send as some other mode.
 */
int ncfg_bond_mode_number(int mode)
{
	if (!ncfg_field_enum_name(&bond_mode_set, mode)) {
		return -1;
	}
	return mode;
}

/*
 * The number the kernel wants in `IFLA_MACVLAN_MODE`.
 *
 * **Flags, not an enumeration**: the kernel numbers the modes 1, 2, 4, 8 and
 * 16 and its validator refuses anything else, so 0 for the first mode and 3
 * for the fourth are `EINVAL` rather than a mode nobody meant. The document's
 * order is private, vepa, bridge, passthru, which is the same order, so the
 * mapping is a shift -- and 16, the `source` mode netcfgd cannot express, is
 * outside the set and answers -1 here as it reads back as no mode at all in
 * `src/observe/build.c`.
 */
int ncfg_macvlan_mode_number(int mode)
{
	if (!ncfg_field_enum_name(&macvlan_mode_set, mode)) {
		return -1;
	}
	return 1 << mode;
}

/*
 * The ethertype the kernel wants in `IFLA_VLAN_PROTOCOL`.
 *
 * **Not an ordinal and not a flag bit**, unlike the two above: it is the
 * ethertype an 802.1Q or an 802.1ad tag carries, which the kernel reads
 * big-endian and refuses at any other value -- so there is nothing here to
 * derive and the two numbers are written out.
 *
 * No `default:`, which is `apply.c`'s rule and for its reason: `-Wswitch`
 * names a protocol added to the enum rather than letting it quietly answer
 * -1 for a tag the document can express. -1 for a value outside the set, which
 * is `ncfg_bond_mode_number`'s convention and means a protocol this build must
 * not send as some other protocol.
 */
const char *ncfg_vlan_protocol_name(int protocol)
{
	return ncfg_field_enum_name(&vlan_protocol_set, protocol);
}

int ncfg_vlan_protocol_ethertype(int protocol)
{
	switch ((ncfg_vlan_protocol_t)protocol) {
	case NCFG_VLAN_PROTOCOL_DOT1Q:
		return 0x8100;
	case NCFG_VLAN_PROTOCOL_DOT1AD:
		return 0x88a8;
	}
	return -1;
}

/*
 * The kernel's own feature names, per offload field.
 *
 * **One table, in the model, for the two modules that must agree on it.** It
 * lived privately in `src/plan/offload.c` while the planner was the only
 * caller, above a comment saying the second caller takes this one rather than
 * writing its own; `src/observe/offloads.c` is that caller, and this is the
 * move that comment asked for rather than the copy it refused. `interface.rs`
 * keeps it in the model in the Rust for the same reason and says so: the
 * planner needs it and the planner is pure.
 *
 * `static const char *const` per field rather than one flattened array with
 * offsets, so that the length of each is the array's own and cannot be got
 * wrong by a second constant.
 */
static const char *const offload_gro[] = { "rx-gro" };
static const char *const offload_gso[] = { "tx-generic-segmentation" };
static const char *const offload_tso[] = { "tx-tcp-segmentation" };
static const char *const offload_rx_checksum[] = { "rx-checksum" };
static const char *const offload_tx_checksum[] = { "tx-checksum-ip-generic",
	"tx-checksum-ipv4", "tx-checksum-ipv6" };

#define OFFLOAD_NAMES(array) \
	do { \
		*count = sizeof(array) / sizeof((array)[0]); \
		return array; \
	} while (0)

/*
 * No `default:`, which is `apply.c`'s rule and for its reason: `-Wswitch`
 * names a field added to the enum rather than letting it quietly answer "no
 * names", which downstream reads as an offload nobody manages.
 */
const char *const *ncfg_offload_field_names(int field, size_t *count)
{
	size_t ignored = 0;

	if (!count) {
		count = &ignored;
	}
	*count = 0;
	switch ((ncfg_offload_field_t)field) {
	case NCFG_OFFLOAD_GRO:
		OFFLOAD_NAMES(offload_gro);
	case NCFG_OFFLOAD_GSO:
		OFFLOAD_NAMES(offload_gso);
	case NCFG_OFFLOAD_TSO:
		OFFLOAD_NAMES(offload_tso);
	case NCFG_OFFLOAD_RX_CHECKSUM:
		OFFLOAD_NAMES(offload_rx_checksum);
	case NCFG_OFFLOAD_TX_CHECKSUM:
		OFFLOAD_NAMES(offload_tx_checksum);
	}
	return NULL;
}

/* The member of the `ethtool` block one field names. Absent settings are
 * `NCFG_TOGGLE_UNMANAGED`, which is what the whole block being absent means
 * too. */
int ncfg_link_settings_offload(const ncfg_link_settings_t *settings, int field)
{
	if (!settings) {
		return NCFG_TOGGLE_UNMANAGED;
	}
	switch ((ncfg_offload_field_t)field) {
	case NCFG_OFFLOAD_GRO:
		return settings->gro;
	case NCFG_OFFLOAD_GSO:
		return settings->gso;
	case NCFG_OFFLOAD_TSO:
		return settings->tso;
	case NCFG_OFFLOAD_RX_CHECKSUM:
		return settings->rx_checksum;
	case NCFG_OFFLOAD_TX_CHECKSUM:
		return settings->tx_checksum;
	}
	return NCFG_TOGGLE_UNMANAGED;
}

/*
 * Whether at most one of this kind may appear on one interface.
 *
 * Two DHCP clients on one link is always a bug, so it is refused at compile
 * time rather than raced at runtime. Any number of `static` and `delegated`
 * entries is legitimate: the list is a composition, not a set of alternatives.
 */
int ncfg_address_source_is_singleton(int kind)
{
	switch (kind) {
	case NCFG_ADDRESS_SOURCE_DHCP4:
	case NCFG_ADDRESS_SOURCE_DHCP6:
	case NCFG_ADDRESS_SOURCE_SLAAC:
	case NCFG_ADDRESS_SOURCE_LINK_LOCAL:
	case NCFG_ADDRESS_SOURCE_REPORTED:
		return 1;
	default:
		return 0;
	}
}

int ncfg_dns_mode_can_route(int mode)
{
	switch (mode) {
	case NCFG_DNS_MODE_NONE:
	case NCFG_DNS_MODE_WRITE_RESOLV_CONF:
	case NCFG_DNS_MODE_RESOLVCONF:
		return 0;
	default:
		return 1;
	}
}

int ncfg_dns_sni_valid(const char *name)
{
	size_t length = name ? strlen(name) : 0u;

	return length > 0u && length <= 253u &&
	    strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") == length;
}

int ncfg_firewall_duration(const char *text, int64_t *seconds)
{
	unsigned long amount = 0;
	char          unit = 0;
	char          tail = 0;
	int64_t       value;

	if (!text || !seconds || text[0] < '0' || text[0] > '9' ||
	    sscanf(text, "%lu%c%c", &amount, &unit, &tail) != 2 || amount == 0 ||
	    amount > 604800UL) {
		return 0;
	}
	switch (unit) {
	case 's':
		value = (int64_t)amount;
		break;
	case 'm':
		value = (int64_t)amount * 60;
		break;
	case 'h':
		value = (int64_t)amount * 3600;
		break;
	case 'd':
		value = (int64_t)amount * 86400;
		break;
	default:
		return 0;
	}
	if (value > 604800) {
		return 0;
	}
	*seconds = value;
	return 1;
}

void ncfg_firewall_duration_text(int64_t seconds, char *out, size_t out_size)
{
	if (!out || out_size == 0u) {
		return;
	}
	if (seconds > 0 && seconds % 86400 == 0) {
		(void)snprintf(out, out_size, "%lldd", (long long)(seconds / 86400));
	} else if (seconds > 0 && seconds % 3600 == 0) {
		(void)snprintf(out, out_size, "%lldh", (long long)(seconds / 3600));
	} else if (seconds > 0 && seconds % 60 == 0) {
		(void)snprintf(out, out_size, "%lldm", (long long)(seconds / 60));
	} else {
		(void)snprintf(out, out_size, "%llds", (long long)seconds);
	}
}

int ncfg_firewall_slot_name_valid(const char *name)
{
	size_t length = name ? strlen(name) : 0u;

	return length > 0u && length <= NCFG_FIREWALL_SLOT_NAME_MAX &&
	    ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) &&
	    strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") ==
	        length;
}

int ncfg_dns_policy_needs_routing(const ncfg_dns_policy_t *policy)
{
	return policy && policy->domain_count != 0;
}

const char *const ncfg_connectivity_default_ignore[] = { "docker*", "br-*", "veth*", "virbr*",
	"vnet*" };
const size_t ncfg_connectivity_default_ignore_count =
    COUNT_OF(ncfg_connectivity_default_ignore);

/* ------------------------------------------------------------------------ *
 * An address that is an address, and never a prefix
 *
 * The Rust holds these as `IpAddr`, so a document naming `192.0.2.1/24` as a
 * next hop is refused by the parse rather than by a later check, and what is
 * written back is the address re-rendered. That re-rendering is the point:
 * `value.h`'s `ncfg_address_canonical` records what it cost when it was
 * missing -- a rule written `2001:0DB8::/32` was torn down and reinstalled on
 * every apply, for ever, because the comparison against what the kernel
 * reports is a string comparison.
 * ------------------------------------------------------------------------ */

static int address_text_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	char         **slot = field;
	ncfg_address_t address;
	char           rendered[NCFG_ADDRESS_MAX];
	char          *text = ncfg_field_string(doc, node, "an address", err, err_size);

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
	free(*slot);
	*slot = malloc(strlen(rendered) + 1u);
	if (!*slot) {
		ncfg_error_set(err, err_size, "out of memory reading an address");
		return 0;
	}
	memcpy(*slot, rendered, strlen(rendered) + 1u);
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

static void address_text_release(void *field)
{
	char **slot = field;

	free(*slot);
	*slot = NULL;
}

static const ncfg_custom_t address_text = { address_text_read, address_text_write,
	address_text_omit, address_text_release, NULL };

/* ------------------------------------------------------------------------ *
 * The leaves
 * ------------------------------------------------------------------------ */

static const ncfg_field_t version_fields[] = {
	{ .name = "major", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U16,
	    .offset = offsetof(ncfg_version_t, major) },
	{ .name = "minor", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U16,
	    .offset = offsetof(ncfg_version_t, minor) }
};
static const ncfg_type_t version_type = TYPE("schema version", version_fields);

static const ncfg_field_t secret_ref_fields[] = {
	{ .name = "provider", .kind = NCFG_F_ENUM, .choices = &secret_provider_set,
	    .fallback = NCFG_SECRET_PROVIDER_FILE, .offset = offsetof(ncfg_secret_ref_t, provider) },
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_secret_ref_t, name) }
};
static const ncfg_type_t secret_ref_type = TYPE("secret reference", secret_ref_fields);

static const ncfg_field_t prefix_ref_fields[] = {
	{ .name = "source", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_prefix_ref_t, source) },
	{ .name = "subnet", .kind = NCFG_F_INT, R_U16,
	    .offset = offsetof(ncfg_prefix_ref_t, subnet) }
};
static const ncfg_type_t prefix_ref_type = TYPE("prefix reference", prefix_ref_fields);

/* ------------------------------------------------------------------------ *
 * Addressing sources, and the tag that chooses between them
 * ------------------------------------------------------------------------ */

static const ncfg_field_t static_fields[] = {
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_static_t, address) },
	{ .name = "peer", .kind = NCFG_F_STR, .offset = offsetof(ncfg_static_t, peer) },
	{ .name = "preferred_lifetime", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_static_t, preferred_lifetime) },
	{ .name = "valid_lifetime", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_static_t, valid_lifetime) }
};
static const ncfg_type_t static_type = TAGGED("static address", static_fields, "source");

static const ncfg_field_t delegated_fields[] = {
	{ .name = "prefix", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &prefix_ref_type, .offset = offsetof(ncfg_delegated_t, prefix) },
	{ .name = "suffix", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_delegated_t, suffix) }
};
static const ncfg_type_t delegated_type = TAGGED("delegated address", delegated_fields, "source");

static const ncfg_field_t pd_request_fields[] = {
	{ .name = "hint", .kind = NCFG_F_STR, .offset = offsetof(ncfg_pd_request_t, hint) },
	{ .name = "length", .kind = NCFG_F_OPT_INT, R_U8,
	    .offset = offsetof(ncfg_pd_request_t, length) }
};
static const ncfg_type_t pd_request_type = TYPE("prefix delegation request", pd_request_fields);

static const ncfg_type_t dhcp4_type = { "dhcp4 lease", NULL, 0, "source" };

static const ncfg_field_t dhcp6_fields[] = {
	{ .name = "prefix_delegation", .kind = NCFG_F_OPT_STRUCT, .type = &pd_request_type,
	    .element_size = sizeof(ncfg_pd_request_t),
	    .offset = offsetof(ncfg_dhcp6_t, prefix_delegation) }
};
static const ncfg_type_t dhcp6_type = TAGGED("dhcp6 lease", dhcp6_fields, "source");

static const ncfg_field_t slaac_fields[] = {
	{ .name = "privacy", .kind = NCFG_F_ENUM, .choices = &slaac_privacy_set,
	    .fallback = NCFG_SLAAC_PRIVACY_NONE, .offset = offsetof(ncfg_slaac_t, privacy) }
};
static const ncfg_type_t slaac_type = TAGGED("slaac", slaac_fields, "source");

/* Two variants with nothing inside them, and a table each so that a member
 * added to one of them is still refused by name. */
static const ncfg_type_t link_local_type = { "link-local addressing", NULL, 0, "source" };
static const ncfg_type_t reported_type = { "reported addressing", NULL, 0, "source" };

static int address_source_read(const ncfg_json_doc_t *doc, uint32_t node, void *field,
    char *err, size_t err_size)
{
	ncfg_address_source_t *source = field;
	uint32_t               tag;
	int                    kind = 0;
	const ncfg_type_t     *type;
	void                  *payload;

	if (ncfg_json_type(doc, node) != NCFG_JSON_OBJECT) {
		ncfg_error_set(err, err_size, "an addressing source is an object, and this is not one");
		return 0;
	}
	tag = ncfg_json_member(doc, node, "source");
	if (tag == NCFG_JSON_NONE) {
		ncfg_error_set(err, err_size, "an addressing source has no `source`");
		return 0;
	}
	if (!ncfg_field_enum(&address_source_set, doc, tag, &kind, err, err_size)) {
		return 0;
	}
	source->kind = kind;
	switch (kind) {
	case NCFG_ADDRESS_SOURCE_STATIC:
		type = &static_type;
		payload = &source->static_address;
		break;
	case NCFG_ADDRESS_SOURCE_DELEGATED:
		type = &delegated_type;
		payload = &source->delegated;
		break;
	case NCFG_ADDRESS_SOURCE_DHCP4:
		type = &dhcp4_type;
		payload = &source->kind;
		break;
	case NCFG_ADDRESS_SOURCE_DHCP6:
		type = &dhcp6_type;
		payload = &source->dhcp6;
		break;
	case NCFG_ADDRESS_SOURCE_SLAAC:
		type = &slaac_type;
		payload = &source->slaac;
		break;
	case NCFG_ADDRESS_SOURCE_LINK_LOCAL:
		type = &link_local_type;
		payload = &source->kind;
		break;
	default:
		type = &reported_type;
		payload = &source->kind;
		break;
	}
	if (!ncfg_type_init(type, payload)) {
		ncfg_error_set(err, err_size, "out of memory reading an addressing source");
		return 0;
	}
	return ncfg_type_read(type, doc, node, payload, err, err_size);
}

static void address_source_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_address_source_t *source = field;
	const char                  *word = ncfg_field_enum_name(&address_source_set, source->kind);

	ncfg_json_write_object_begin(writer);
	if (word) {
		ncfg_json_write_member_string(writer, "source", word);
	}
	switch (source->kind) {
	case NCFG_ADDRESS_SOURCE_STATIC:
		ncfg_type_write(&static_type, writer, &source->static_address);
		break;
	case NCFG_ADDRESS_SOURCE_DELEGATED:
		ncfg_type_write(&delegated_type, writer, &source->delegated);
		break;
	case NCFG_ADDRESS_SOURCE_DHCP6:
		ncfg_type_write(&dhcp6_type, writer, &source->dhcp6);
		break;
	case NCFG_ADDRESS_SOURCE_SLAAC:
		ncfg_type_write(&slaac_type, writer, &source->slaac);
		break;
	default:
		break;
	}
	ncfg_json_write_object_end(writer);
}

/*
 * Freed without consulting the tag, which is the whole reason the arms are a
 * struct rather than a union: an arm added to the enum and missed here would
 * be a leak nothing reports, and the arms that were never read are zeroed.
 */
static void address_source_release(void *field)
{
	ncfg_address_source_t *source = field;

	ncfg_type_free(&static_type, &source->static_address);
	ncfg_type_free(&delegated_type, &source->delegated);
	ncfg_type_free(&dhcp6_type, &source->dhcp6);
	ncfg_type_free(&slaac_type, &source->slaac);
}

static const ncfg_custom_t address_source_custom = { address_source_read, address_source_write,
	NULL, address_source_release, NULL };

/* ------------------------------------------------------------------------ *
 * Routes, hooks, DNS
 * ------------------------------------------------------------------------ */

static const ncfg_field_t route_fields[] = {
	{ .name = "destination", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_route_t, destination) },
	{ .name = "via", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_route_t, via) },
	{ .name = "metric", .kind = NCFG_F_OPT_INT, R_U32, .offset = offsetof(ncfg_route_t, metric) },
	{ .name = "table", .kind = NCFG_F_OPT_INT, R_U32, .offset = offsetof(ncfg_route_t, table) },
	{ .name = "src", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_route_t, src) },
	{ .name = "onlink", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_route_t, onlink) }
};
static const ncfg_type_t route_type = TYPE("route", route_fields);

static const ncfg_field_t hook_fields[] = {
	{ .name = "phase", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &hook_phase_set,
	    .offset = offsetof(ncfg_hook_ref_t, phase) },
	{ .name = "path", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_hook_ref_t, path) },
	{ .name = "sha256", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_hook_ref_t, sha256) }
};
static const ncfg_type_t hook_type = TYPE("hook", hook_fields);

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
 * Security
 * ------------------------------------------------------------------------ */

static int cert_source_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_cert_source_t *source = field;
	uint32_t            only = ncfg_field_only_member(doc, node);

	if (only != NCFG_JSON_NONE && ncfg_json_member(doc, node, "path") == only) {
		source->has = 1;
		source->kind = NCFG_CERT_SOURCE_PATH;
		free(source->path);
		source->path = ncfg_field_string(doc, only, "a certificate path", err, err_size);
		return source->path != NULL;
	}
	if (only != NCFG_JSON_NONE && ncfg_json_member(doc, node, "stored") == only) {
		source->has = 1;
		source->kind = NCFG_CERT_SOURCE_STORED;
		if (!ncfg_type_init(&secret_ref_type, &source->stored)) {
			ncfg_error_set(err, err_size, "out of memory reading stored certificate material");
			return 0;
		}
		return ncfg_type_read(&secret_ref_type, doc, only, &source->stored, err, err_size);
	}
	ncfg_error_set(err, err_size,
	    "certificate material is `{\"%s\": ...}` or `{\"%s\": ...}` and this is neither",
	    cert_source_words[0], cert_source_words[1]);
	return 0;
}

static void cert_source_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_cert_source_t *source = field;

	ncfg_json_write_object_begin(writer);
	if (source->kind == NCFG_CERT_SOURCE_PATH) {
		ncfg_json_write_member_string(writer, cert_source_words[0], source->path);
	} else {
		ncfg_json_write_key(writer, cert_source_words[1]);
		ncfg_json_write_object_begin(writer);
		ncfg_type_write(&secret_ref_type, writer, &source->stored);
		ncfg_json_write_object_end(writer);
	}
	ncfg_json_write_object_end(writer);
}

static int cert_source_omit(const void *field)
{
	const ncfg_cert_source_t *source = field;

	return !source->has;
}

static void cert_source_release(void *field)
{
	ncfg_cert_source_t *source = field;

	free(source->path);
	source->path = NULL;
	ncfg_type_free(&secret_ref_type, &source->stored);
	source->has = 0;
}

static const ncfg_custom_t cert_source_custom = { cert_source_read, cert_source_write,
	cert_source_omit, cert_source_release, NULL };

static const ncfg_field_t eap_fields[] = {
	{ .name = "method", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &eap_method_set,
	    .offset = offsetof(ncfg_eap_config_t, method) },
	{ .name = "identity", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_eap_config_t, identity) },
	{ .name = "anonymous_identity", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_eap_config_t, anonymous_identity) },
	{ .name = "password", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_eap_config_t, password) },
	{ .name = "domain_suffix_match", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_eap_config_t, domain_suffix_match) },
	{ .name = "ca_cert", .kind = NCFG_F_CUSTOM, .custom = &cert_source_custom,
	    .offset = offsetof(ncfg_eap_config_t, ca_cert) },
	{ .name = "client_cert", .kind = NCFG_F_CUSTOM, .custom = &cert_source_custom,
	    .offset = offsetof(ncfg_eap_config_t, client_cert) },
	{ .name = "private_key", .kind = NCFG_F_CUSTOM, .custom = &cert_source_custom,
	    .offset = offsetof(ncfg_eap_config_t, private_key) },
	{ .name = "phase2", .kind = NCFG_F_STR, .offset = offsetof(ncfg_eap_config_t, phase2) }
};
static const ncfg_type_t eap_type = TYPE("802.1X configuration", eap_fields);
static const ncfg_type_t eap_security_type = TAGGED("eap network", eap_fields, "type");

static const ncfg_field_t psk_fields[] = {
	{ .name = "passphrase", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &secret_ref_type, .offset = offsetof(ncfg_psk_config_t, passphrase) },
	{ .name = "proto", .kind = NCFG_F_ENUM, .choices = &psk_proto_set,
	    .fallback = NCFG_PSK_PROTO_WPA2_WPA3, .offset = offsetof(ncfg_psk_config_t, proto) }
};
static const ncfg_type_t psk_type = TAGGED("psk network", psk_fields, "type");

static const ncfg_field_t radius_vlan_fields[] = {
	{ .name = "id", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, .low = 1,
	    .high = NCFG_RADIUS_VLAN_MAX, .offset = offsetof(ncfg_radius_vlan_t, id) },
	{ .name = "bridge", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_radius_vlan_t, bridge) }
};
static const ncfg_type_t radius_vlan_type = TYPE("RADIUS vlan", radius_vlan_fields);

static const ncfg_field_t radius_fields[] = {
	{ .name = "server", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_radius_config_t, server) },
	{ .name = "port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_radius_config_t, port) },
	{ .name = "secret", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &secret_ref_type, .offset = offsetof(ncfg_radius_config_t, secret) },
	{ .name = "vlans", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &radius_vlan_type, .element_size = sizeof(ncfg_radius_vlan_t),
	    .offset = offsetof(ncfg_radius_config_t, vlans),
	    .count_offset = offsetof(ncfg_radius_config_t, vlan_count) }
};
static const ncfg_type_t radius_security_type = TAGGED("radius access point", radius_fields,
    "type");
/* `login`'s (10.954): no server, port or secret, which are netcfgd's own on
 * this host, and the certificate FreeRADIUS proves the host with. */
static const ncfg_field_t login_fields[] = {
	{ .name = "certificate", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &secret_ref_type, .offset = offsetof(ncfg_radius_config_t, certificate) },
	{ .name = "client_ca", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_radius_config_t, client_ca) },
	{ .name = "vlans", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &radius_vlan_type, .element_size = sizeof(ncfg_radius_vlan_t),
	    .offset = offsetof(ncfg_radius_config_t, vlans),
	    .count_offset = offsetof(ncfg_radius_config_t, vlan_count) }
};
static const ncfg_type_t login_security_type = TAGGED("login access point", login_fields,
    "type");
static const ncfg_type_t open_security_type = { "open network", NULL, 0, "type" };
static const ncfg_type_t owe_security_type = { "owe network", NULL, 0, "type" };

static int security_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_security_t   *security = field;
	uint32_t           tag;
	int                kind = 0;
	const ncfg_type_t *type;
	void              *payload;

	if (ncfg_json_type(doc, node) != NCFG_JSON_OBJECT) {
		ncfg_error_set(err, err_size, "a security choice is an object, and this is not one");
		return 0;
	}
	tag = ncfg_json_member(doc, node, "type");
	if (tag == NCFG_JSON_NONE) {
		ncfg_error_set(err, err_size, "a security choice has no `type`");
		return 0;
	}
	if (!ncfg_field_enum(&security_set, doc, tag, &kind, err, err_size)) {
		return 0;
	}
	security->kind = kind;
	switch (kind) {
	case NCFG_SECURITY_PSK:
		type = &psk_type;
		payload = &security->psk;
		break;
	case NCFG_SECURITY_EAP:
		type = &eap_security_type;
		payload = &security->eap;
		break;
	case NCFG_SECURITY_RADIUS:
		type = &radius_security_type;
		payload = &security->radius;
		break;
	case NCFG_SECURITY_LOGIN:
		type = &login_security_type;
		payload = &security->radius;
		break;
	case NCFG_SECURITY_OWE:
		type = &owe_security_type;
		payload = &security->kind;
		break;
	default:
		type = &open_security_type;
		payload = &security->kind;
		break;
	}
	if (!ncfg_type_init(type, payload)) {
		ncfg_error_set(err, err_size, "out of memory reading a security choice");
		return 0;
	}
	return ncfg_type_read(type, doc, node, payload, err, err_size);
}

static void security_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_security_t *security = field;
	const char            *word = ncfg_field_enum_name(&security_set, security->kind);

	ncfg_json_write_object_begin(writer);
	if (word) {
		ncfg_json_write_member_string(writer, "type", word);
	}
	if (security->kind == NCFG_SECURITY_PSK) {
		ncfg_type_write(&psk_type, writer, &security->psk);
	} else if (security->kind == NCFG_SECURITY_EAP) {
		ncfg_type_write(&eap_security_type, writer, &security->eap);
	} else if (security->kind == NCFG_SECURITY_RADIUS) {
		ncfg_type_write(&radius_security_type, writer, &security->radius);
	} else if (security->kind == NCFG_SECURITY_LOGIN) {
		ncfg_type_write(&login_security_type, writer, &security->radius);
	}
	ncfg_json_write_object_end(writer);
}

static void security_release(void *field)
{
	ncfg_security_t *security = field;

	ncfg_type_free(&psk_type, &security->psk);
	ncfg_type_free(&eap_security_type, &security->eap);
	/* One of the two, by kind: they share the struct and its VLAN list. */
	ncfg_type_free(security->kind == NCFG_SECURITY_LOGIN ? &login_security_type
	                                                     : &radius_security_type,
	    &security->radius);
}

static const ncfg_custom_t security_custom = { security_read, security_write, NULL,
	security_release, NULL };

/* ------------------------------------------------------------------------ *
 * Link kinds
 * ------------------------------------------------------------------------ */

static const ncfg_field_t bridge_fields[] = {
	{ .name = "members", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_bridge_config_t, members),
	    .count_offset = offsetof(ncfg_bridge_config_t, member_count) },
	{ .name = "stp", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_bridge_config_t, stp) },
	{ .name = "forward_delay", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_bridge_config_t, forward_delay) },
	{ .name = "hello_time", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_bridge_config_t, hello_time) },
	{ .name = "max_age", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_bridge_config_t, max_age) },
	{ .name = "ageing_time", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_bridge_config_t, ageing_time) },
	{ .name = "priority", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_bridge_config_t, priority) },
	{ .name = "vlan_filtering", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_bridge_config_t, vlan_filtering) }
};
static const ncfg_type_t bridge_type = TAGGED("bridge", bridge_fields, "kind");

static const ncfg_field_t bond_fields[] = {
	{ .name = "members", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_bond_config_t, members),
	    .count_offset = offsetof(ncfg_bond_config_t, member_count) },
	{ .name = "mode", .kind = NCFG_F_ENUM, .choices = &bond_mode_set,
	    .fallback = NCFG_BOND_MODE_ACTIVE_BACKUP, .offset = offsetof(ncfg_bond_config_t, mode) },
	{ .name = "miimon", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_bond_config_t, miimon) },
	{ .name = "primary", .kind = NCFG_F_STR, .offset = offsetof(ncfg_bond_config_t, primary) }
};
static const ncfg_type_t bond_type = TAGGED("bond", bond_fields, "kind");

static const ncfg_field_t vlan_fields[] = {
	{ .name = "parent", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_vlan_config_t, parent) },
	{ .name = "id", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U16,
	    .offset = offsetof(ncfg_vlan_config_t, id) },
	{ .name = "protocol", .kind = NCFG_F_ENUM, .choices = &vlan_protocol_set,
	    .fallback = NCFG_VLAN_PROTOCOL_DOT1Q,
	    .offset = offsetof(ncfg_vlan_config_t, protocol) }
};
static const ncfg_type_t vlan_type = TAGGED("vlan", vlan_fields, "kind");

static const ncfg_field_t vxlan_fields[] = {
	{ .name = "id", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_vxlan_config_t, id) },
	{ .name = "parent", .kind = NCFG_F_STR, .offset = offsetof(ncfg_vxlan_config_t, parent) },
	{ .name = "local", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_vxlan_config_t, local) },
	{ .name = "remote", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_vxlan_config_t, remote) },
	{ .name = "port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_vxlan_config_t, port) }
};
static const ncfg_type_t vxlan_type = TAGGED("vxlan", vxlan_fields, "kind");

/*
 * A Curve25519 key, held as octets and written back as base64.
 *
 * `key.rs` keeps the octets rather than the text because base64 has more than
 * one spelling of one key -- the final character carries four significant bits
 * -- and two spellings have to compare equal for a plan to tell "unchanged"
 * from "different". No base64 dependency: a fixed-length codec is thirty lines.
 */
static const char base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int base64_value(char digit, unsigned *out)
{
	const char *found = digit ? strchr(base64_alphabet, digit) : NULL;

	if (!found) {
		return 0;
	}
	*out = (unsigned)(found - base64_alphabet);
	return 1;
}

int ncfg_key_parse(const char *text, size_t length, unsigned char out[NCFG_KEY_LEN], char *err,
    size_t err_size)
{
	unsigned accumulator = 0;
	unsigned bits = 0;
	size_t   written = 0;
	size_t   i;

	if (!out) {
		ncfg_error_set(err, err_size, "there is nowhere to put a key");
		return 0;
	}
	memset(out, 0, NCFG_KEY_LEN);
	/* 44 characters, the last of which is the one pad: 32 octets is not a
	 * multiple of three, which is where the single `=` comes from. */
	if (!text || length != NCFG_KEY_TEXT_LEN || text[43] != '=') {
		ncfg_error_set(err, err_size,
		    "a key is 44 characters of base64 ending in `=`, and this one is %zu",
		    text ? length : (size_t)0);
		return 0;
	}
	for (i = 0; i < 43u; i++) {
		unsigned digit = 0;

		if (!base64_value(text[i], &digit)) {
			/* The character is named and the key is not: a private key
			 * that failed to parse is still a private key, and the one
			 * byte that is wrong is what an operator needs. */
			ncfg_error_set(err, err_size, "a key is base64, and `%c` is not", text[i]);
			return 0;
		}
		accumulator = (accumulator << 6) | digit;
		bits += 6u;
		if (bits >= 8u) {
			bits -= 8u;
			if (written < NCFG_KEY_LEN) {
				out[written++] = (unsigned char)((accumulator >> bits) & 0xffu);
			}
		}
	}
	/* The low two bits of the last character are not decoded. A key that sets
	 * them is still a valid key -- `wg` emits them -- so they are ignored
	 * rather than refused, and the re-rendering clears them. */
	if (written != NCFG_KEY_LEN) {
		ncfg_error_set(err, err_size, "a key decodes to 32 octets, and this one to %zu",
		    written);
		return 0;
	}
	return 1;
}

static int public_key_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	size_t      length = 0;
	const char *text = ncfg_json_string(doc, node, &length);

	return ncfg_key_parse(text, text ? length : 0, field, err, err_size);
}

int ncfg_key_render(const unsigned char key[NCFG_KEY_LEN], char *out, size_t out_size,
    char *err, size_t err_size)
{
	size_t at = 0;
	size_t i;

	if (!key || !out || out_size < NCFG_KEY_TEXT_SIZE) {
		/* Named by its size and never by its value: a key that would not fit
		 * is still a key. */
		if (out && out_size) {
			/* Emptied rather than left as it was, which is `ncfg_key_parse`'s
			 * rule on its own refusal -- and it is what lets a caller with a
			 * buffer that cannot be too small discard the status without
			 * reading an uninitialised one if it ever is. */
			out[0] = '\0';
		}
		ncfg_error_set(err, err_size, "a key needs %u bytes to render into",
		    (unsigned)NCFG_KEY_TEXT_SIZE);
		return 0;
	}
	for (i = 0; i < NCFG_KEY_LEN; i += 3u) {
		size_t   have = NCFG_KEY_LEN - i < 3u ? NCFG_KEY_LEN - i : 3u;
		unsigned block = 0;
		size_t   j;

		for (j = 0; j < have; j++) {
			block |= (unsigned)key[i + j] << (16u - 8u * (unsigned)j);
		}
		for (j = 0; j < 4u; j++) {
			out[at++] = j < have + 1u ?
			    base64_alphabet[(block >> (18u - 6u * (unsigned)j)) & 0x3fu] : '=';
		}
	}
	out[at] = '\0';
	return 1;
}

static void public_key_write(ncfg_json_writer_t *writer, const void *field)
{
	char text[NCFG_KEY_TEXT_SIZE];

	if (!ncfg_key_render(field, text, sizeof(text), NULL, 0)) {
		return;
	}
	ncfg_json_write_string(writer, text);
}

static const ncfg_custom_t public_key_custom = { public_key_read, public_key_write, NULL, NULL,
	NULL };

static const ncfg_field_t wg_peer_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_wg_peer_t, name) },
	{ .name = "public_key", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &public_key_custom, .offset = offsetof(ncfg_wg_peer_t, public_key) },
	{ .name = "preshared_key", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_wg_peer_t, preshared_key) },
	{ .name = "endpoint", .kind = NCFG_F_STR, .offset = offsetof(ncfg_wg_peer_t, endpoint) },
	{ .name = "allowed_ips", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_wg_peer_t, allowed_ips),
	    .count_offset = offsetof(ncfg_wg_peer_t, allowed_ip_count) },
	{ .name = "keepalive", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_wg_peer_t, keepalive) }
};
static const ncfg_type_t wg_peer_type = TYPE("wireguard peer", wg_peer_fields);

static const ncfg_field_t wireguard_fields[] = {
	{ .name = "private_key", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &secret_ref_type, .offset = offsetof(ncfg_wireguard_config_t, private_key) },
	{ .name = "listen_port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_wireguard_config_t, listen_port) },
	{ .name = "fwmark", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_wireguard_config_t, fwmark) },
	{ .name = "peers", .kind = NCFG_F_LIST, .flags = NCFG_FF_REQUIRED, .type = &wg_peer_type,
	    .element_size = sizeof(ncfg_wg_peer_t),
	    .offset = offsetof(ncfg_wireguard_config_t, peers),
	    .count_offset = offsetof(ncfg_wireguard_config_t, peer_count) }
};
static const ncfg_type_t wireguard_type = TAGGED("wireguard tunnel", wireguard_fields, "kind");

static const ncfg_field_t pppoe_fields[] = {
	{ .name = "parent", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_pppoe_config_t, parent) },
	{ .name = "username", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_pppoe_config_t, username) },
	{ .name = "password", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &secret_ref_type, .offset = offsetof(ncfg_pppoe_config_t, password) },
	{ .name = "service", .kind = NCFG_F_STR, .offset = offsetof(ncfg_pppoe_config_t, service) },
	{ .name = "ac", .kind = NCFG_F_STR, .offset = offsetof(ncfg_pppoe_config_t, ac) }
};
static const ncfg_type_t pppoe_type = TAGGED("pppoe session", pppoe_fields, "kind");

static const ncfg_field_t openvpn_fields[] = {
	{ .name = "config", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_openvpn_config_t, config) },
	{ .name = "username", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openvpn_config_t, username) },
	{ .name = "password", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_openvpn_config_t, password) }
};
static const ncfg_type_t openvpn_type = TAGGED("openvpn tunnel", openvpn_fields, "kind");

const char *ncfg_openconnect_protocol_at(size_t at)
{
	static const char *const names[] = { "anyconnect", "gp", "fortinet", "pulse", "nc", "f5",
		"array" };

	return at < sizeof(names) / sizeof(names[0]) ? names[at] : NULL;
}

int ncfg_openconnect_fault(const ncfg_openconnect_config_t *vpn, char *out, size_t out_size)
{
	const struct {
		const char *key;
		const char *path;
	} paths[] = { { "ca_cert", vpn->ca_cert }, { "client_cert", vpn->client_cert },
		{ "private_key", vpn->private_key } };
	size_t at;

	if (!vpn->server || !vpn->server[0]) {
		(void)snprintf(out, out_size, "an openconnect VPN needs a `server`, such as `vpn.example.com`, "
		    "as the workplace gave it");
		return 1;
	}
	if (strncmp(vpn->server, "http://", 7u) == 0 || strpbrk(vpn->server, " \t") || vpn->server[0] == '-') {
		(void)snprintf(out, out_size, "`%s` is not a VPN server: it is a name or an address, with "
		    "`:PORT` or `/GROUP` after it where the workplace says so, and is always reached by https",
		    vpn->server);
		return 1;
	}
	for (at = 0; vpn->protocol && ncfg_openconnect_protocol_at(at); at++) {
		if (strcmp(ncfg_openconnect_protocol_at(at), vpn->protocol) == 0) {
			break;
		}
	}
	if (vpn->protocol && !ncfg_openconnect_protocol_at(at)) {
		(void)snprintf(out, out_size, "unknown VPN protocol `%s`: `anyconnect` (Cisco, and the "
		    "default), `gp` (GlobalProtect), `fortinet`, `pulse`, `nc` (Juniper), `f5` or `array`",
		    vpn->protocol);
		return 1;
	}
	/* openconnect asks for what is missing, and nobody is there to answer. */
	if ((vpn->username != NULL) != (vpn->password != NULL)) {
		(void)snprintf(out, out_size, "an openconnect VPN needs both `username` and `password`, or "
		    "neither where a `client_cert` is the login: netcfgd has nobody to ask for the other");
		return 1;
	}
	if (!vpn->username && !vpn->client_cert) {
		(void)snprintf(out, out_size, "an openconnect VPN needs a login: `username` and `password`, a "
		    "`client_cert`, or both. One that signs in through a web browser cannot be held by netcfgd");
		return 1;
	}
	if (vpn->server_pin && strncmp(vpn->server_pin, "pin-sha256:", 11u) != 0) {
		(void)snprintf(out, out_size, "`server_pin` is the server certificate's digest as openconnect "
		    "writes it, `pin-sha256:` and 44 characters, and `%s` is not one", vpn->server_pin);
		return 1;
	}
	for (at = 0; at < sizeof(paths) / sizeof(paths[0]); at++) {
		if (paths[at].path && paths[at].path[0] != '/') {
			(void)snprintf(out, out_size, "`%s` is a file openconnect opens, so it needs a full path, and "
			    "`%s` is not one", paths[at].key, paths[at].path);
			return 1;
		}
	}
	return 0;
}

static const ncfg_field_t openconnect_fields[] = {
	{ .name = "server", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_openconnect_config_t, server) },
	{ .name = "protocol", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openconnect_config_t, protocol) },
	{ .name = "username", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openconnect_config_t, username) },
	{ .name = "password", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_openconnect_config_t, password) },
	{ .name = "group", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openconnect_config_t, group) },
	{ .name = "server_pin", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openconnect_config_t, server_pin) },
	{ .name = "ca_cert", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openconnect_config_t, ca_cert) },
	{ .name = "client_cert", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openconnect_config_t, client_cert) },
	{ .name = "private_key", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_openconnect_config_t, private_key) }
};
static const ncfg_type_t openconnect_type = TAGGED("openconnect VPN", openconnect_fields, "kind");

static const ncfg_field_t veth_fields[] = {
	{ .name = "peer", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_veth_config_t, peer) }
};
static const ncfg_type_t veth_type = TAGGED("veth", veth_fields, "kind");

static const ncfg_field_t vrf_fields[] = {
	{ .name = "table", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_vrf_config_t, table) }
};
static const ncfg_type_t vrf_type = TAGGED("vrf", vrf_fields, "kind");

static const ncfg_field_t xfrm_fields[] = {
	/* From 1: the kernel refuses 0 and the language does too, so a document
	 * read back with 0 would render a profile its own compiler refused. */
	{ .name = "if_id", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, .low = 1,
	    .high = 4294967295LL, .offset = offsetof(ncfg_xfrm_config_t, if_id) },
	{ .name = "report_writer", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_xfrm_config_t, report_writer) },
	{ .name = "connection", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_xfrm_config_t, connection) },
	{ .name = "child", .kind = NCFG_F_STR, .offset = offsetof(ncfg_xfrm_config_t, child) }
};
static const ncfg_type_t xfrm_type = TAGGED("xfrm", xfrm_fields, "kind");

static const ncfg_field_t macvlan_fields[] = {
	{ .name = "parent", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_macvlan_config_t, parent) },
	{ .name = "mode", .kind = NCFG_F_ENUM, .choices = &macvlan_mode_set,
	    .fallback = NCFG_MACVLAN_MODE_PRIVATE,
	    .offset = offsetof(ncfg_macvlan_config_t, mode) }
};
static const ncfg_type_t macvlan_type = TAGGED("macvlan", macvlan_fields, "kind");

static const ncfg_field_t tunnel_fields[] = {
	{ .name = "mode", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &tunnel_kind_set,
	    .offset = offsetof(ncfg_tunnel_config_t, mode) },
	{ .name = "local", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_tunnel_config_t, local) },
	{ .name = "remote", .kind = NCFG_F_CUSTOM, .custom = &address_text,
	    .offset = offsetof(ncfg_tunnel_config_t, remote) },
	{ .name = "remote_name", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_tunnel_config_t, remote_name) },
	{ .name = "remote_from", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_tunnel_config_t, remote_from) },
	{ .name = "ds_lite", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_tunnel_config_t, ds_lite) },
	{ .name = "shared", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_tunnel_config_t, shared) },
	{ .name = "rule", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_tunnel_config_t, rule) },
	{ .name = "parent", .kind = NCFG_F_STR, .offset = offsetof(ncfg_tunnel_config_t, parent) },
	{ .name = "ttl", .kind = NCFG_F_OPT_INT, R_U8,
	    .offset = offsetof(ncfg_tunnel_config_t, ttl) },
	{ .name = "key", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_tunnel_config_t, key) }
};
static const ncfg_type_t tunnel_type = TAGGED("tunnel", tunnel_fields, "kind");

static const ncfg_field_t tun_fields[] = {
	{ .name = "mode", .kind = NCFG_F_ENUM, .choices = &tun_mode_set,
	    .fallback = NCFG_TUN_MODE_TUN, .offset = offsetof(ncfg_tun_config_t, mode) },
	{ .name = "owner", .kind = NCFG_F_STR, .offset = offsetof(ncfg_tun_config_t, owner) },
	{ .name = "group", .kind = NCFG_F_STR, .offset = offsetof(ncfg_tun_config_t, group) },
	{ .name = "clat_uplink", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_tun_config_t, clat_uplink) }
};
static const ncfg_type_t tun_type = TAGGED("tun device", tun_fields, "kind");

static const ncfg_field_t mesh_point_fields[] = {
	{ .name = "parent", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_mesh_point_config_t, parent) }
};
static const ncfg_type_t mesh_point_type = TAGGED("mesh point", mesh_point_fields, "kind");

static const ncfg_field_t radio_fields[] = {
	{ .name = "phy", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_radio_config_t, phy) }
};
static const ncfg_type_t radio_type = TAGGED("radio", radio_fields, "kind");

static const ncfg_type_t physical_type = { "physical device", NULL, 0, "kind" };
static const ncfg_type_t dummy_type = { "dummy device", NULL, 0, "kind" };
static const ncfg_type_t ifb_type = { "ifb device", NULL, 0, "kind" };

/* Which table and which arm each kind uses. One switch rather than three,
 * because a kind added to two of them and not the third is the shape of defect
 * this whole file is arranged to make impossible. */
static const ncfg_type_t *kind_arm(int kind, ncfg_interface_kind_t *value, void **payload)
{
	switch (kind) {
	case NCFG_KIND_BRIDGE:
		*payload = &value->bridge;
		return &bridge_type;
	case NCFG_KIND_BOND:
		*payload = &value->bond;
		return &bond_type;
	case NCFG_KIND_VLAN:
		*payload = &value->vlan;
		return &vlan_type;
	case NCFG_KIND_VXLAN:
		*payload = &value->vxlan;
		return &vxlan_type;
	case NCFG_KIND_WIREGUARD:
		*payload = &value->wireguard;
		return &wireguard_type;
	case NCFG_KIND_PPPOE:
		*payload = &value->pppoe;
		return &pppoe_type;
	case NCFG_KIND_OPENVPN:
		*payload = &value->openvpn;
		return &openvpn_type;
	case NCFG_KIND_OPENCONNECT:
		*payload = &value->openconnect;
		return &openconnect_type;
	case NCFG_KIND_VETH:
		*payload = &value->veth;
		return &veth_type;
	case NCFG_KIND_VRF:
		*payload = &value->vrf;
		return &vrf_type;
	case NCFG_KIND_XFRM:
		*payload = &value->xfrm;
		return &xfrm_type;
	case NCFG_KIND_MACVLAN:
		*payload = &value->macvlan;
		return &macvlan_type;
	case NCFG_KIND_TUNNEL:
		*payload = &value->tunnel;
		return &tunnel_type;
	case NCFG_KIND_TUN:
		*payload = &value->tun;
		return &tun_type;
	case NCFG_KIND_DUMMY:
		*payload = &value->kind;
		return &dummy_type;
	case NCFG_KIND_IFB:
		*payload = &value->kind;
		return &ifb_type;
	case NCFG_KIND_MESH_POINT:
		*payload = &value->mesh_point;
		return &mesh_point_type;
	case NCFG_KIND_RADIO:
		*payload = &value->radio;
		return &radio_type;
	default:
		*payload = &value->kind;
		return &physical_type;
	}
}

static int interface_kind_read(const ncfg_json_doc_t *doc, uint32_t node, void *field,
    char *err, size_t err_size)
{
	ncfg_interface_kind_t *value = field;
	uint32_t               tag;
	int                    kind = 0;
	const ncfg_type_t     *type;
	void                  *payload = NULL;

	if (ncfg_json_type(doc, node) != NCFG_JSON_OBJECT) {
		ncfg_error_set(err, err_size, "an interface kind is an object, and this is not one");
		return 0;
	}
	tag = ncfg_json_member(doc, node, "kind");
	if (tag == NCFG_JSON_NONE) {
		ncfg_error_set(err, err_size, "an interface kind has no `kind`");
		return 0;
	}
	if (!ncfg_field_enum(&interface_kind_set, doc, tag, &kind, err, err_size)) {
		return 0;
	}
	value->kind = kind;
	type = kind_arm(kind, value, &payload);
	if (!ncfg_type_init(type, payload)) {
		ncfg_error_set(err, err_size, "out of memory reading an interface kind");
		return 0;
	}
	return ncfg_type_read(type, doc, node, payload, err, err_size);
}

static void interface_kind_write(ncfg_json_writer_t *writer, const void *field)
{
	/* The arm is chosen by the same switch the reader used, and reading a
	 * const value through it is the one place a cast earns its keep: the
	 * switch is what must not be written twice. */
	ncfg_interface_kind_t *value = (ncfg_interface_kind_t *)(uintptr_t)field;
	void                  *payload = NULL;
	const ncfg_type_t     *type = kind_arm(value->kind, value, &payload);
	const char            *word = ncfg_field_enum_name(&interface_kind_set, value->kind);

	ncfg_json_write_object_begin(writer);
	if (word) {
		ncfg_json_write_member_string(writer, "kind", word);
	}
	ncfg_type_write(type, writer, payload);
	ncfg_json_write_object_end(writer);
}

/*
 * Every arm, through `kind_arm` itself (10.906): the release once listed the
 * arms a second time by hand, and the xfrm arm added later reached only the
 * switch, so its three names leaked on every free. Arms are separate members
 * rather than a union, so freeing all of them is right whatever `kind` says.
 */
static void interface_kind_release(void *field)
{
	ncfg_interface_kind_t *value = field;
	int                    kind;

	for (kind = 0; kind <= (int)NCFG_KIND_LAST; kind++) {
		void              *payload = NULL;
		const ncfg_type_t *type = kind_arm(kind, value, &payload);

		ncfg_type_free(type, payload);
	}
}

static const ncfg_custom_t interface_kind_custom = { interface_kind_read, interface_kind_write,
	NULL, interface_kind_release, NULL };

void ncfg_interface_kind_release(ncfg_interface_kind_t *kind)
{
	if (!kind) {
		return;
	}
	interface_kind_release(kind);
	memset(kind, 0, sizeof(*kind));
}

/* ------------------------------------------------------------------------ *
 * Devices
 * ------------------------------------------------------------------------ */

static const ncfg_field_t bridge_vlan_fields[] = {
	{ .name = "vid", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U16,
	    .offset = offsetof(ncfg_bridge_vlan_t, vid) },
	{ .name = "pvid", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_bridge_vlan_t, pvid) },
	{ .name = "untagged", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_bridge_vlan_t, untagged) }
};
static const ncfg_type_t bridge_vlan_type = TYPE("bridge vlan", bridge_vlan_fields);

/* One class of an htb tree (10.1008). */
static const ncfg_field_t qdisc_class_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_qdisc_class_t, name) },
	{ .name = "parent", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_qdisc_class_t, parent) },
	{ .name = "rate_bits", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U64,
	    .offset = offsetof(ncfg_qdisc_class_t, rate_bits) },
	{ .name = "ceil_bits", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_qdisc_class_t, ceil_bits) },
	{ .name = "priority", .kind = NCFG_F_OPT_INT, .low = 0, .high = 7,
	    .offset = offsetof(ncfg_qdisc_class_t, priority) },
	{ .name = "queue", .kind = NCFG_F_ENUM, .choices = &qdisc_kind_set,
	    .offset = offsetof(ncfg_qdisc_class_t, queue) }
};
static const ncfg_type_t qdisc_class_type = TYPE("qdisc class", qdisc_class_fields);

static const ncfg_field_t qdisc_fields[] = {
	{ .name = "kind", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &qdisc_kind_set,
	    .offset = offsetof(ncfg_qdisc_policy_t, kind) },
	{ .name = "bandwidth_bits", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_qdisc_policy_t, bandwidth_bits) },
	{ .name = "ingress_bandwidth_bits", .kind = NCFG_F_OPT_INT, R_U64,
	    .offset = offsetof(ncfg_qdisc_policy_t, ingress_bandwidth_bits) },
	{ .name = "ingress", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_qdisc_policy_t, ingress) },
	/* 10.1008, omitted where empty. */
	{ .name = "classes", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &qdisc_class_type, .element_size = sizeof(ncfg_qdisc_class_t),
	    .offset = offsetof(ncfg_qdisc_policy_t, classes),
	    .count_offset = offsetof(ncfg_qdisc_policy_t, class_count) },
	{ .name = "default_class", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_qdisc_policy_t, default_class) }
};
static const ncfg_type_t qdisc_type = TYPE("qdisc policy", qdisc_fields);

uint32_t ncfg_qdisc_class_minor(const ncfg_qdisc_policy_t *policy, const char *name)
{
	size_t at;

	for (at = 0; policy && name && at < policy->class_count; at++) {
		if (policy->classes[at].name && strcmp(policy->classes[at].name, name) == 0) {
			return 0x10u + (uint32_t)at;
		}
	}
	return 0;
}

static const ncfg_field_t link_settings_fields[] = {
	{ .name = "autoneg", .kind = NCFG_F_ENUM, .choices = &toggle_set,
	    .offset = offsetof(ncfg_link_settings_t, autoneg) },
	{ .name = "speed", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_link_settings_t, speed) },
	{ .name = "duplex", .kind = NCFG_F_STR, .offset = offsetof(ncfg_link_settings_t, duplex) },
	{ .name = "wol", .kind = NCFG_F_STR, .offset = offsetof(ncfg_link_settings_t, wol) },
	{ .name = "rx_ring", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_link_settings_t, rx_ring) },
	{ .name = "tx_ring", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_link_settings_t, tx_ring) },
	{ .name = "gro", .kind = NCFG_F_ENUM, .choices = &toggle_set,
	    .offset = offsetof(ncfg_link_settings_t, gro) },
	{ .name = "gso", .kind = NCFG_F_ENUM, .choices = &toggle_set,
	    .offset = offsetof(ncfg_link_settings_t, gso) },
	{ .name = "tso", .kind = NCFG_F_ENUM, .choices = &toggle_set,
	    .offset = offsetof(ncfg_link_settings_t, tso) },
	{ .name = "rx_checksum", .kind = NCFG_F_ENUM, .choices = &toggle_set,
	    .offset = offsetof(ncfg_link_settings_t, rx_checksum) },
	{ .name = "tx_checksum", .kind = NCFG_F_ENUM, .choices = &toggle_set,
	    .offset = offsetof(ncfg_link_settings_t, tx_checksum) }
};
static const ncfg_type_t link_settings_type = TYPE("link settings", link_settings_fields);

static const ncfg_field_t wifi_device_fields[] = {
	{ .name = "backend", .kind = NCFG_F_ENUM, .choices = &wifi_backend_set,
	    .fallback = NCFG_WIFI_BACKEND_AUTO,
	    .offset = offsetof(ncfg_wifi_device_policy_t, backend) },
	{ .name = "autoconnect", .kind = NCFG_F_BOOL, .fallback = 1,
	    .offset = offsetof(ncfg_wifi_device_policy_t, autoconnect) },
	{ .name = "portal_check", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_wifi_device_policy_t, portal_check) },
	{ .name = "regdom", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_wifi_device_policy_t, regdom) },
	{ .name = "powersave", .kind = NCFG_F_ENUM, .choices = &powersave_set,
	    .fallback = NCFG_POWERSAVE_DEFAULT,
	    .offset = offsetof(ncfg_wifi_device_policy_t, powersave) },
	{ .name = "mac_policy", .kind = NCFG_F_ENUM, .choices = &mac_policy_set,
	    .fallback = NCFG_MAC_POLICY_PERMANENT,
	    .offset = offsetof(ncfg_wifi_device_policy_t, mac_policy) },
	{ .name = "scan_randomization", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_wifi_device_policy_t, scan_randomization) },
	{ .name = "wds", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_wifi_device_policy_t, wds) }
};
static const ncfg_type_t wifi_device_type = TYPE("wifi device policy", wifi_device_fields);

static const ncfg_field_t modem_fields[] = {
	{ .name = "sim", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_modem_policy_t, sim),
	    .count_offset = offsetof(ncfg_modem_policy_t, sim_count) },
	{ .name = "apn", .kind = NCFG_F_STR, .offset = offsetof(ncfg_modem_policy_t, apn) },
	{ .name = "pin", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t), .offset = offsetof(ncfg_modem_policy_t, pin) },
	{ .name = "resolvers", .kind = NCFG_F_STR, .offset = offsetof(ncfg_modem_policy_t, resolvers) },
	{ .name = "roaming", .kind = NCFG_F_OPT_BOOL, .offset = offsetof(ncfg_modem_policy_t, roaming) }
};
static const ncfg_type_t modem_type = TYPE("modem policy", modem_fields);

static const ncfg_field_t device_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_device_t, name) },
	{ .name = "managed", .kind = NCFG_F_BOOL, .fallback = 1,
	    .offset = offsetof(ncfg_device_t, managed) },
	{ .name = "on_unmanage", .kind = NCFG_F_ENUM, .choices = &on_unmanage_set,
	    .fallback = NCFG_ON_UNMANAGE_LEAVE, .offset = offsetof(ncfg_device_t, on_unmanage) },
	{ .name = "wifi", .kind = NCFG_F_OPT_STRUCT, .type = &wifi_device_type,
	    .element_size = sizeof(ncfg_wifi_device_policy_t),
	    .offset = offsetof(ncfg_device_t, wifi) },
	{ .name = "modem", .kind = NCFG_F_OPT_STRUCT, .type = &modem_type,
	    .element_size = sizeof(ncfg_modem_policy_t), .offset = offsetof(ncfg_device_t, modem) },
	{ .name = "mtu", .kind = NCFG_F_OPT_INT, R_U32, .offset = offsetof(ncfg_device_t, mtu) },
	{ .name = "mac", .kind = NCFG_F_STR, .offset = offsetof(ncfg_device_t, mac) },
	{ .name = "link_settings", .kind = NCFG_F_OPT_STRUCT, .type = &link_settings_type,
	    .element_size = sizeof(ncfg_link_settings_t),
	    .offset = offsetof(ncfg_device_t, link_settings) },
	{ .name = "kind", .kind = NCFG_F_CUSTOM, .custom = &interface_kind_custom,
	    .offset = offsetof(ncfg_device_t, kind) },
	{ .name = "master", .kind = NCFG_F_STR, .offset = offsetof(ncfg_device_t, master) },
	{ .name = "qdisc", .kind = NCFG_F_OPT_STRUCT, .type = &qdisc_type,
	    .element_size = sizeof(ncfg_qdisc_policy_t), .offset = offsetof(ncfg_device_t, qdisc) },
	{ .name = "ingress_redirect", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_device_t, ingress_redirect) },
	{ .name = "bridge_vlans", .kind = NCFG_F_LIST, .type = &bridge_vlan_type,
	    .element_size = sizeof(ncfg_bridge_vlan_t),
	    .offset = offsetof(ncfg_device_t, bridge_vlans),
	    .count_offset = offsetof(ncfg_device_t, bridge_vlan_count) },
	/* Last, because the Rust's struct has it last and the witness compares
	 * members in order. Absent reads as 0, which is the safe direction: a
	 * document written before this field existed has no written devices as far
	 * as the renderer is concerned, which is what it did anyway. */
	{ .name = "declared", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_device_t, declared) },
	/* A bridge port's isolation (10.912). Last and omitted when false, for
	 * the reason the members before it give. */
	{ .name = "isolated", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_device_t, isolated) }
};
static const ncfg_type_t device_type = TYPE("device", device_fields);

/* ------------------------------------------------------------------------ *
 * Interfaces
 * ------------------------------------------------------------------------ */

static int ra_backend_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_ra_backend_t *value = field;
	size_t             i;

	if (ncfg_json_type(doc, node) == NCFG_JSON_STRING) {
		for (i = 0; i < COUNT_OF(ra_backend_words); i++) {
			if (ncfg_json_string_equals(doc, node, ra_backend_words[i])) {
				value->kind = (int)i;
				return 1;
			}
		}
	}
	ncfg_error_set(err, err_size, "that is not a router advertisement backend");
	return 0;
}

static void ra_backend_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_ra_backend_t *value = field;

	if (value->kind >= 0 && (size_t)value->kind < COUNT_OF(ra_backend_words)) {
		ncfg_json_write_string(writer, ra_backend_words[value->kind]);
	}
}

static const ncfg_custom_t ra_backend_custom = { ra_backend_read, ra_backend_write, NULL, NULL,
	NULL };

static const ncfg_field_t ra_fields[] = {
	{ .name = "backend", .kind = NCFG_F_CUSTOM, .custom = &ra_backend_custom,
	    .offset = offsetof(ncfg_ra_policy_t, backend) },
	{ .name = "prefixes", .kind = NCFG_F_LIST, .type = &prefix_ref_type,
	    .element_size = sizeof(ncfg_prefix_ref_t),
	    .offset = offsetof(ncfg_ra_policy_t, prefixes),
	    .count_offset = offsetof(ncfg_ra_policy_t, prefix_count) },
	/* Absent where none (0304), so a policy written before it reads and
	 * writes back unchanged. */
	{ .name = "static_prefixes", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_ra_policy_t, static_prefixes),
	    .count_offset = offsetof(ncfg_ra_policy_t, static_prefix_count) },
	{ .name = "managed", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_ra_policy_t, managed) },
	{ .name = "other_config", .kind = NCFG_F_BOOL,
	    .offset = offsetof(ncfg_ra_policy_t, other_config) },
	{ .name = "dns", .kind = NCFG_F_BOOL, .fallback = 1,
	    .offset = offsetof(ncfg_ra_policy_t, dns) },
	{ .name = "lifetime", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_ra_policy_t, lifetime) }
};
static const ncfg_type_t ra_type = TYPE("router advertisement policy", ra_fields);

/* A DHCP server's policy (0297). Every member omitted where unset, so an
 * interface without one is what it was. */
static const ncfg_field_t dhcp_host_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_dhcp_host_t, name) },
	{ .name = "mac", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_dhcp_host_t, mac) },
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_dhcp_host_t, address) }
};
static const ncfg_type_t dhcp_host_type = TYPE("DHCP reservation", dhcp_host_fields);

/* A custom option's type (0303), in `ncfg_dhcp_option_kind_t`'s order. */
static const char *const dhcp_option_kind_words[] = { "ip", "text", "u8", "u16", "u32", "bool",
	"hex" };
static const ncfg_enum_t dhcp_option_kind_set =
    WORD_SET("DHCP option type", dhcp_option_kind_words);

static const ncfg_field_t dhcp_option_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_dhcp_option_t, name) },
	{ .name = "code", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U8,
	    .offset = offsetof(ncfg_dhcp_option_t, code) },
	{ .name = "kind", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &dhcp_option_kind_set, .offset = offsetof(ncfg_dhcp_option_t, kind) },
	{ .name = "ip", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_dhcp_option_t, ip),
	    .count_offset = offsetof(ncfg_dhcp_option_t, ip_count) },
	{ .name = "text", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dhcp_option_t, text) },
	{ .name = "number", .kind = NCFG_F_OPT_INT,
	    .offset = offsetof(ncfg_dhcp_option_t, number) }
};
static const ncfg_type_t dhcp_option_type = TYPE("DHCP option", dhcp_option_fields);

static const ncfg_field_t dhcp_server_fields[] = {
	{ .name = "range_start", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_dhcp_server_t, range_start) },
	{ .name = "range_end", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_dhcp_server_t, range_end) },
	{ .name = "lease", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_dhcp_server_t, lease) },
	{ .name = "dns", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_dhcp_server_t, dns),
	    .count_offset = offsetof(ncfg_dhcp_server_t, dns_count) },
	{ .name = "hosts", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &dhcp_host_type, .element_size = sizeof(ncfg_dhcp_host_t),
	    .offset = offsetof(ncfg_dhcp_server_t, hosts),
	    .count_offset = offsetof(ncfg_dhcp_server_t, host_count) },
	/* Absent where off (0301), so a server written before it existed reads
	 * and writes back unchanged. */
	{ .name = "dns_forward", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_dhcp_server_t, dns_forward) },
	{ .name = "dns_intercept", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_dhcp_server_t, dns_intercept) },
	/* The standard options (0303), each absent where unset for the same
	 * reason: a server written before them reads and writes back unchanged. */
	{ .name = "gateway", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dhcp_server_t, gateway) },
	{ .name = "domain", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dhcp_server_t, domain) },
	{ .name = "ntp", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_dhcp_server_t, ntp),
	    .count_offset = offsetof(ncfg_dhcp_server_t, ntp_count) },
	{ .name = "boot_file", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_dhcp_server_t, boot_file) },
	{ .name = "boot_server", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_dhcp_server_t, boot_server) },
	{ .name = "tftp_server", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_dhcp_server_t, tftp_server) },
	{ .name = "wpad", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dhcp_server_t, wpad) },
	{ .name = "options", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &dhcp_option_type, .element_size = sizeof(ncfg_dhcp_option_t),
	    .offset = offsetof(ncfg_dhcp_server_t, options),
	    .count_offset = offsetof(ncfg_dhcp_server_t, option_count) },
	{ .name = "range6_start", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_dhcp_server_t, range6_start) },
	{ .name = "range6_end", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_dhcp_server_t, range6_end) },
	{ .name = "relay", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_dhcp_server_t, relay),
	    .count_offset = offsetof(ncfg_dhcp_server_t, relay_count) },
	{ .name = "block", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_dhcp_server_t, block),
	    .count_offset = offsetof(ncfg_dhcp_server_t, block_count) }
};
static const ncfg_type_t dhcp_server_type = TYPE("DHCP server", dhcp_server_fields);

/* A port forward (0298). The protocol is two words, not the firewall's five:
 * a forward of "any" protocol has no port to match. */
static const char *const port_forward_proto_words[] = { "tcp", "udp" };
static const ncfg_enum_t port_forward_proto_set =
    WORD_SET("port forward protocol", port_forward_proto_words);

static const ncfg_field_t port_forward_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_port_forward_t, name) },
	{ .name = "protocol", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &port_forward_proto_set, .offset = offsetof(ncfg_port_forward_t, protocol) },
	{ .name = "port", .kind = NCFG_F_INT, R_U16, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_port_forward_t, port) },
	/* Absent for a single port (10.1006). */
	{ .name = "port_last", .kind = NCFG_F_INT, R_U16, .flags = NCFG_FF_OMIT_ZERO,
	    .offset = offsetof(ncfg_port_forward_t, port_last) },
	{ .name = "to", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_port_forward_t, to) },
	/* Absent unless `to` named a reservation (10.618), so a document written
	 * before it existed reads and writes back unchanged. */
	{ .name = "to_host", .kind = NCFG_F_STR, .offset = offsetof(ncfg_port_forward_t, to_host) },
	{ .name = "to_port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_port_forward_t, to_port) },
	{ .name = "hairpin", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_port_forward_t, hairpin) },
	/* Absent for a forward anyone may use (0336), so no document or digest
	 * written before it changes. */
	{ .name = "from", .kind = NCFG_F_STR, .offset = offsetof(ncfg_port_forward_t, from) }
};
static const ncfg_type_t port_forward_type = TYPE("port forward", port_forward_fields);

static const ncfg_field_t guard_fields[] = {
	{ .name = "reason", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_guard_t, reason) }
};
static const ncfg_type_t guard_type = TYPE("guard", guard_fields);

static const ncfg_field_t probe_fields[] = {
	{ .name = "command", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_probe_policy_t, command) },
	{ .name = "args", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_probe_policy_t, args),
	    .count_offset = offsetof(ncfg_probe_policy_t, arg_count) },
	/* Each optional, so a value somebody wrote is told apart from one this
	 * build would choose (10.767). Written where given, whatever it equals. */
	{ .name = "interval", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_probe_policy_t, interval) },
	{ .name = "timeout", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_probe_policy_t, timeout) },
	{ .name = "down_after", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_probe_policy_t, down_after) },
	{ .name = "require_lease", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_probe_policy_t, require_lease) },
	{ .name = "up_after", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_probe_policy_t, up_after) },
	{ .name = "hold_down", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_probe_policy_t, hold_down) }
};

int64_t ncfg_probe_interval(const ncfg_probe_policy_t *probe)
{
	return probe->interval.has ? probe->interval.value : NCFG_PROBE_INTERVAL_DEFAULT;
}

int64_t ncfg_probe_timeout(const ncfg_probe_policy_t *probe)
{
	return probe->timeout.has ? probe->timeout.value : NCFG_PROBE_TIMEOUT_DEFAULT;
}

int64_t ncfg_probe_down_after(const ncfg_probe_policy_t *probe)
{
	return probe->down_after.has ? probe->down_after.value : NCFG_PROBE_DOWN_AFTER_DEFAULT;
}

int64_t ncfg_probe_up_after(const ncfg_probe_policy_t *probe)
{
	return probe->up_after.has ? probe->up_after.value : NCFG_PROBE_UP_AFTER_DEFAULT;
}

int64_t ncfg_probe_hold_down(const ncfg_probe_policy_t *probe)
{
	return probe->hold_down.has ? probe->hold_down.value : NCFG_PROBE_HOLD_DOWN_DEFAULT;
}

int ncfg_probe_require_lease(const ncfg_probe_policy_t *probe)
{
	return probe->require_lease.has ? probe->require_lease.value :
	    NCFG_PROBE_REQUIRE_LEASE_DEFAULT;
}
static const ncfg_type_t probe_type = TYPE("probe policy", probe_fields);

static const ncfg_field_t interface_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_interface_t, name) },
	{ .name = "enabled", .kind = NCFG_F_BOOL, .fallback = 1,
	    .offset = offsetof(ncfg_interface_t, enabled) },
	{ .name = "addressing", .kind = NCFG_F_LIST, .custom = &address_source_custom,
	    .element_size = sizeof(ncfg_address_source_t),
	    .offset = offsetof(ncfg_interface_t, addressing),
	    .count_offset = offsetof(ncfg_interface_t, addressing_count) },
	{ .name = "routes", .kind = NCFG_F_LIST, .type = &route_type,
	    .element_size = sizeof(ncfg_route_t), .offset = offsetof(ncfg_interface_t, routes),
	    .count_offset = offsetof(ncfg_interface_t, route_count) },
	{ .name = "dns", .kind = NCFG_F_OPT_STRUCT, .type = &dns_policy_type,
	    .element_size = sizeof(ncfg_dns_policy_t), .offset = offsetof(ncfg_interface_t, dns) },
	{ .name = "hooks", .kind = NCFG_F_LIST, .type = &hook_type,
	    .element_size = sizeof(ncfg_hook_ref_t), .offset = offsetof(ncfg_interface_t, hooks),
	    .count_offset = offsetof(ncfg_interface_t, hook_count) },
	{ .name = "on_drift", .kind = NCFG_F_OPT_ENUM, .choices = &drift_policy_set,
	    .offset = offsetof(ncfg_interface_t, on_drift) },
	{ .name = "dot1x", .kind = NCFG_F_OPT_STRUCT, .type = &eap_type,
	    .element_size = sizeof(ncfg_eap_config_t), .offset = offsetof(ncfg_interface_t, dot1x) },
	{ .name = "advertise", .kind = NCFG_F_OPT_STRUCT, .type = &ra_type,
	    .element_size = sizeof(ncfg_ra_policy_t),
	    .offset = offsetof(ncfg_interface_t, advertise) },
	{ .name = "dhcp_server", .kind = NCFG_F_OPT_STRUCT, .type = &dhcp_server_type,
	    .element_size = sizeof(ncfg_dhcp_server_t),
	    .offset = offsetof(ncfg_interface_t, dhcp_server) },
	{ .name = "port_forwards", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &port_forward_type, .element_size = sizeof(ncfg_port_forward_t),
	    .offset = offsetof(ncfg_interface_t, port_forwards),
	    .count_offset = offsetof(ncfg_interface_t, port_forward_count) },
	{ .name = "forwarding", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_interface_t, forwarding) },
	{ .name = "nat", .kind = NCFG_F_OPT_BOOL, .offset = offsetof(ncfg_interface_t, nat) },
	{ .name = "nat_address", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_interface_t, nat_address) },
	{ .name = "nat_family", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_interface_t, nat_family) },
	/* Absent when false (0334). */
	{ .name = "clamp_mss", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_interface_t, clamp_mss) },
	{ .name = "guard", .kind = NCFG_F_OPT_STRUCT, .type = &guard_type,
	    .element_size = sizeof(ncfg_guard_t), .offset = offsetof(ncfg_interface_t, guard) },
	{ .name = "ipv6_token", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_interface_t, ipv6_token) },
	{ .name = "preference", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_interface_t, preference) },
	{ .name = "probe", .kind = NCFG_F_OPT_STRUCT, .type = &probe_type,
	    .element_size = sizeof(ncfg_probe_policy_t), .offset = offsetof(ncfg_interface_t, probe) },
	/* Absent where the interface is in no zone (10.927). */
	{ .name = "zone", .kind = NCFG_F_STR, .offset = offsetof(ncfg_interface_t, zone) },
	/* Absent where a tunnel has none (10.1186). */
	{ .name = "away_from", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_interface_t, away_from),
	    .count_offset = offsetof(ncfg_interface_t, away_from_count) },
	/* Absent where nobody counts what it carries (10.1190). */
	{ .name = "data_limit", .kind = NCFG_F_OPT_INT, .flags = NCFG_FF_OMIT_EMPTY, .low = 1,
	    .high = INT64_MAX, .offset = offsetof(ncfg_interface_t, data_limit) },
	{ .name = "data_limit_day", .kind = NCFG_F_OPT_INT, .flags = NCFG_FF_OMIT_EMPTY, .low = 1,
	    .high = 31, .offset = offsetof(ncfg_interface_t, data_limit_day) }
};
static const ncfg_type_t interface_type = TYPE("interface", interface_fields);

/* ------------------------------------------------------------------------ *
 * Wifi networks and access points
 * ------------------------------------------------------------------------ */

int ncfg_ssid_parse_hex(const char *text, size_t length, ncfg_ssid_t *out, char *err,
    size_t err_size)
{
	ncfg_ssid_t *ssid = out;
	size_t       i;

	if (!text || !out) {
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
			char digit = text[i + half];
			unsigned nibble;

			/* **Lowercase only, and uppercase is refused rather than
			 * accepted**: two spellings of one ssid would break the
			 * byte-identical guarantee the whole document rests on. */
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

static int ssid_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	size_t      length = 0;
	const char *text = ncfg_json_string(doc, node, &length);

	return ncfg_ssid_parse_hex(text, text ? length : 0u, field, err, err_size);
}

static void ssid_write(ncfg_json_writer_t *writer, const void *field)
{
	static const char hex[] = "0123456789abcdef";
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

static int ssid_omit(const void *field)
{
	const ncfg_ssid_t *ssid = field;

	return !ssid->has;
}

static const ncfg_custom_t ssid_custom = { ssid_read, ssid_write, ssid_omit, NULL, NULL };
/* An access point states one or it is not an access point, so there is nothing
 * to omit and the required check is the table's. */
static const ncfg_custom_t ssid_required_custom = { ssid_read, ssid_write, NULL, NULL, NULL };

/* Optional, as a probe's are, so a value written is told from one inherited
 * (10.769). */
static const ncfg_field_t roam_fields[] = {
	{ .name = "signal", .kind = NCFG_F_OPT_INT, R_I32,
	    .offset = offsetof(ncfg_roam_policy_t, signal) },
	{ .name = "interval", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_roam_policy_t, interval) },
	{ .name = "slow_interval", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_roam_policy_t, slow_interval) }
};

int64_t ncfg_roam_signal(const ncfg_roam_policy_t *roam)
{
	return roam->signal.has ? roam->signal.value : NCFG_ROAM_SIGNAL_DEFAULT;
}

int64_t ncfg_roam_interval(const ncfg_roam_policy_t *roam)
{
	return roam->interval.has ? roam->interval.value : NCFG_ROAM_INTERVAL_DEFAULT;
}

int64_t ncfg_roam_slow_interval(const ncfg_roam_policy_t *roam)
{
	return roam->slow_interval.has ? roam->slow_interval.value :
	    NCFG_ROAM_SLOW_INTERVAL_DEFAULT;
}
static const ncfg_type_t roam_type = TYPE("roam policy", roam_fields);

static const ncfg_field_t network_fields[] = {
	{ .name = "id", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_wifi_network_t, id) },
	{ .name = "ssid", .kind = NCFG_F_CUSTOM, .custom = &ssid_custom,
	    .offset = offsetof(ncfg_wifi_network_t, ssid) },
	{ .name = "hidden", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_wifi_network_t, hidden) },
	{ .name = "security", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &security_custom, .offset = offsetof(ncfg_wifi_network_t, security) },
	{ .name = "metric", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_wifi_network_t, metric) },
	{ .name = "autoconnect", .kind = NCFG_F_BOOL, .fallback = 1,
	    .offset = offsetof(ncfg_wifi_network_t, autoconnect) },
	{ .name = "metered", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_wifi_network_t, metered) },
	{ .name = "bssid", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_wifi_network_t, bssid),
	    .count_offset = offsetof(ncfg_wifi_network_t, bssid_count) },
	{ .name = "roam", .kind = NCFG_F_OPT_STRUCT, .type = &roam_type,
	    .element_size = sizeof(ncfg_roam_policy_t),
	    .offset = offsetof(ncfg_wifi_network_t, roam) },
	{ .name = "addressing", .kind = NCFG_F_LIST, .custom = &address_source_custom,
	    .element_size = sizeof(ncfg_address_source_t),
	    .offset = offsetof(ncfg_wifi_network_t, addressing),
	    .count_offset = offsetof(ncfg_wifi_network_t, addressing_count) },
	{ .name = "routes", .kind = NCFG_F_LIST, .type = &route_type,
	    .element_size = sizeof(ncfg_route_t), .offset = offsetof(ncfg_wifi_network_t, routes),
	    .count_offset = offsetof(ncfg_wifi_network_t, route_count) },
	{ .name = "dns", .kind = NCFG_F_OPT_STRUCT, .type = &dns_policy_type,
	    .element_size = sizeof(ncfg_dns_policy_t),
	    .offset = offsetof(ncfg_wifi_network_t, dns) },
	{ .name = "hooks", .kind = NCFG_F_LIST, .type = &hook_type,
	    .element_size = sizeof(ncfg_hook_ref_t), .offset = offsetof(ncfg_wifi_network_t, hooks),
	    .count_offset = offsetof(ncfg_wifi_network_t, hook_count) }
};
static const ncfg_type_t network_type = TYPE("wifi network", network_fields);

static const ncfg_field_t access_control_fields[] = {
	{ .name = "policy", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED, .choices = &acl_policy_set,
	    .offset = offsetof(ncfg_access_control_t, policy) },
	{ .name = "stations", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_access_control_t, stations),
	    .count_offset = offsetof(ncfg_access_control_t, station_count) },
	/* Left out when empty, which is every list without a prefix (10.591). */
	{ .name = "prefixes", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_access_control_t, prefixes),
	    .count_offset = offsetof(ncfg_access_control_t, prefix_count) },
	/* Both left out when empty, which is every block naming no host list, so
	 * those documents are byte for byte what they were (10.591). */
	{ .name = "lists", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_access_control_t, lists),
	    .count_offset = offsetof(ncfg_access_control_t, list_count) },
	{ .name = "written", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_access_control_t, written),
	    .count_offset = offsetof(ncfg_access_control_t, written_count) }
};
static const ncfg_type_t access_control_type = TYPE("access control list", access_control_fields);

static const ncfg_field_t neighbour_fields[] = {
	{ .name = "bssid", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_neighbour_t, bssid) },
	{ .name = "channel", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_neighbour_t, channel) }
};
static const ncfg_type_t neighbour_type = TYPE("neighbour", neighbour_fields);

static const ncfg_field_t steering_fields[] = {
	{ .name = "signal", .kind = NCFG_F_OPT_INT, R_I32,
	    .offset = offsetof(ncfg_steering_t, signal) },
	{ .name = "band", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_steering_t, band) }
};
static const ncfg_type_t steering_type = TYPE("steering", steering_fields);

/* 10.935: an access point's own passwords, each a name, a secret and a zone. */
static const ncfg_field_t access_point_key_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_access_point_key_t, name) },
	{ .name = "passphrase", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &secret_ref_type, .offset = offsetof(ncfg_access_point_key_t, passphrase) },
	{ .name = "zone", .kind = NCFG_F_STR, .offset = offsetof(ncfg_access_point_key_t, zone) }
};
static const ncfg_type_t access_point_key_type = TYPE("access point key", access_point_key_fields);

static const ncfg_field_t access_point_fields[] = {
	{ .name = "id", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_access_point_t, id) },
	{ .name = "ssid", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &ssid_required_custom, .offset = offsetof(ncfg_access_point_t, ssid) },
	{ .name = "device", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_access_point_t, device) },
	{ .name = "security", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &security_custom, .offset = offsetof(ncfg_access_point_t, security) },
	{ .name = "channel", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_access_point_t, channel) },
	{ .name = "band", .kind = NCFG_F_STR, .offset = offsetof(ncfg_access_point_t, band) },
	{ .name = "hidden", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_access_point_t, hidden) },
	{ .name = "regdom", .kind = NCFG_F_STR, .offset = offsetof(ncfg_access_point_t, regdom) },
	{ .name = "access_control", .kind = NCFG_F_OPT_STRUCT, .type = &access_control_type,
	    .element_size = sizeof(ncfg_access_control_t),
	    .offset = offsetof(ncfg_access_point_t, access_control) },
	/* Left out when off, so a document without fast roaming is byte for byte
	 * the document it was and an older reader still takes it. */
	{ .name = "fast_roaming", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_access_point_t, fast_roaming) },
	{ .name = "mobility_domain", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_access_point_t, mobility_domain) },
	{ .name = "wds", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_access_point_t, wds) },
	{ .name = "roaming_key", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_access_point_t, roaming_key) },
	/* Both omitted when off or empty, so every earlier document is what it
	 * was (10.595). */
	{ .name = "neighbour_reports", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_access_point_t, neighbour_reports) },
	/* Omitted when off, so every earlier document is what it was (10.648). */
	{ .name = "isolate_stations", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_access_point_t, isolate_stations) },
	/* Omitted when off, so every earlier document is what it was (10.1183). */
	{ .name = "join_button", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_access_point_t, join_button) },
	/* Omitted when empty, so every earlier document is what it was (10.935). */
	{ .name = "keys", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &access_point_key_type, .element_size = sizeof(ncfg_access_point_key_t),
	    .offset = offsetof(ncfg_access_point_t, keys),
	    .count_offset = offsetof(ncfg_access_point_t, key_count) },
	{ .name = "neighbours", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &neighbour_type, .element_size = sizeof(ncfg_neighbour_t),
	    .offset = offsetof(ncfg_access_point_t, neighbours),
	    .count_offset = offsetof(ncfg_access_point_t, neighbour_count) },
	{ .name = "steering", .kind = NCFG_F_OPT_STRUCT, .type = &steering_type,
	    .element_size = sizeof(ncfg_steering_t),
	    .offset = offsetof(ncfg_access_point_t, steering) },
	{ .name = "width", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_access_point_t, width) }
};
static const ncfg_type_t access_point_type = TYPE("access point", access_point_fields);

static const ncfg_field_t mesh_fields[] = {
	{ .name = "id", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_mesh_t, id) },
	{ .name = "mesh_id", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &ssid_required_custom, .offset = offsetof(ncfg_mesh_t, mesh_id) },
	{ .name = "device", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_mesh_t, device) },
	{ .name = "security", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &security_custom, .offset = offsetof(ncfg_mesh_t, security) },
	{ .name = "channel", .kind = NCFG_F_OPT_INT, R_U16, .offset = offsetof(ncfg_mesh_t, channel) },
	{ .name = "band", .kind = NCFG_F_STR, .offset = offsetof(ncfg_mesh_t, band) }
};
static const ncfg_type_t mesh_type = TYPE("mesh", mesh_fields);

static const ncfg_field_t dns_record_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_dns_record_t, name) },
	{ .name = "address", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_dns_record_t, address),
	    .count_offset = offsetof(ncfg_dns_record_t, address_count) },
	{ .name = "cname", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dns_record_t, cname) },
	{ .name = "mx", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dns_record_t, mx) },
	{ .name = "preference", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_dns_record_t, preference) },
	{ .name = "txt", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dns_record_t, txt) },
	{ .name = "srv", .kind = NCFG_F_STR, .offset = offsetof(ncfg_dns_record_t, srv) },
	{ .name = "port", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_dns_record_t, port) },
	{ .name = "priority", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_dns_record_t, priority) },
	{ .name = "weight", .kind = NCFG_F_OPT_INT, R_U16,
	    .offset = offsetof(ncfg_dns_record_t, weight) },
	{ .name = "forward", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_dns_record_t, forward),
	    .count_offset = offsetof(ncfg_dns_record_t, forward_count) }
};
static const ncfg_type_t dns_record_type = TYPE("DNS record", dns_record_fields);

static const ncfg_field_t block_list_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_block_list_t, name) },
	{ .name = "domain", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_block_list_t, domain),
	    .count_offset = offsetof(ncfg_block_list_t, domain_count) },
	{ .name = "file", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_block_list_t, file),
	    .count_offset = offsetof(ncfg_block_list_t, file_count) },
	{ .name = "url", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_block_list_t, url),
	    .count_offset = offsetof(ncfg_block_list_t, url_count) },
	{ .name = "allow", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_block_list_t, allow),
	    .count_offset = offsetof(ncfg_block_list_t, allow_count) }
};
static const ncfg_type_t block_list_type = TYPE("block list", block_list_fields);

static const ncfg_field_t host_list_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_host_list_t, name) },
	{ .name = "mac", .kind = NCFG_F_STR_LIST, .offset = offsetof(ncfg_host_list_t, mac),
	    .count_offset = offsetof(ncfg_host_list_t, mac_count) },
	/* Absent when empty (10.1005). */
	{ .name = "address", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_host_list_t, addresses),
	    .count_offset = offsetof(ncfg_host_list_t, address_count) },
	{ .name = "file", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_host_list_t, file),
	    .count_offset = offsetof(ncfg_host_list_t, file_count) },
	{ .name = "sha256", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_host_list_t, file_sha256),
	    .count_offset = offsetof(ncfg_host_list_t, file_sha256_count) }
};
static const ncfg_type_t host_list_type = TYPE("host list", host_list_fields);

static const ncfg_field_t zone_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_zone_t, name) },
	{ .name = "reach", .kind = NCFG_F_STR_LIST, .offset = offsetof(ncfg_zone_t, reach),
	    .count_offset = offsetof(ncfg_zone_t, reach_count) },
	/* Absent where the zone caps nobody (10.928). */
	{ .name = "client_limit", .kind = NCFG_F_STR, .offset = offsetof(ncfg_zone_t, client_limit) },
	/* Absent where the zone names no host by address (10.930). */
	{ .name = "hosts", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_zone_t, hosts), .count_offset = offsetof(ncfg_zone_t, host_count) },
	{ .name = "clients", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_zone_t, clients),
	    .count_offset = offsetof(ncfg_zone_t, client_count) }
};
static const ncfg_type_t zone_type = TYPE("zone", zone_fields);

static const ncfg_field_t swconfig_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_swconfig_t, name) },
	{ .name = "vlans", .kind = NCFG_F_STR_LIST, .offset = offsetof(ncfg_swconfig_t, vlans),
	    .count_offset = offsetof(ncfg_swconfig_t, vlan_count) }
};
static const ncfg_type_t swconfig_type = TYPE("swconfig switch", swconfig_fields);

static const ncfg_field_t managed_switch_port_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_managed_switch_port_t, name) },
	{ .name = "alias", .kind = NCFG_F_STR, .offset = offsetof(ncfg_managed_switch_port_t, alias) },
	{ .name = "enabled", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_managed_switch_port_t, enabled) },
	{ .name = "poe", .kind = NCFG_F_OPT_BOOL, .offset = offsetof(ncfg_managed_switch_port_t, poe) }
};
static const ncfg_type_t managed_switch_port_type = TYPE("managed switch port",
    managed_switch_port_fields);

/* A managed switch (10.1117). Each optional member is left out when absent,
 * so a document that names none reads and writes as before. */
static const ncfg_field_t managed_switch_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_managed_switch_t, name) },
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_managed_switch_t, address) },
	{ .name = "port", .kind = NCFG_F_OPT_INT, .low = 1, .high = 65535,
	    .offset = offsetof(ncfg_managed_switch_t, port) },
	{ .name = "snmp_version", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_managed_switch_t, snmp_version) },
	{ .name = "snmp_user", .kind = NCFG_F_STR, .offset = offsetof(ncfg_managed_switch_t, snmp_user) },
	{ .name = "snmp_auth", .kind = NCFG_F_STR, .offset = offsetof(ncfg_managed_switch_t, snmp_auth) },
	{ .name = "snmp_privacy", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_managed_switch_t, snmp_privacy) },
	{ .name = "auth_secret", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_managed_switch_t, auth_secret) },
	{ .name = "privacy_secret", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_managed_switch_t, privacy_secret) },
	{ .name = "community_secret", .kind = NCFG_F_OPT_STRUCT, .type = &secret_ref_type,
	    .element_size = sizeof(ncfg_secret_ref_t),
	    .offset = offsetof(ncfg_managed_switch_t, community_secret) },
	{ .name = "system_name", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_managed_switch_t, system_name) },
	{ .name = "location", .kind = NCFG_F_STR, .offset = offsetof(ncfg_managed_switch_t, location) },
	{ .name = "contact", .kind = NCFG_F_STR, .offset = offsetof(ncfg_managed_switch_t, contact) },
	{ .name = "vlans", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_managed_switch_t, vlans),
	    .count_offset = offsetof(ncfg_managed_switch_t, vlan_count) },
	{ .name = "vlan_names", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_managed_switch_t, vlan_names),
	    .count_offset = offsetof(ncfg_managed_switch_t, vlan_name_count) },
	{ .name = "management_vlan", .kind = NCFG_F_OPT_INT, .low = 1, .high = 4094,
	    .offset = offsetof(ncfg_managed_switch_t, management_vlan) },
	{ .name = "uplinks", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_managed_switch_t, uplinks),
	    .count_offset = offsetof(ncfg_managed_switch_t, uplink_count) },
	{ .name = "ports", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &managed_switch_port_type, .element_size = sizeof(ncfg_managed_switch_port_t),
	    .offset = offsetof(ncfg_managed_switch_t, ports),
	    .count_offset = offsetof(ncfg_managed_switch_t, port_count) },
	{ .name = "save", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_managed_switch_t, save) }
};
static const ncfg_type_t managed_switch_type = TYPE("managed switch", managed_switch_fields);

/* A UniFi controller's VLANs and WiFi networks (10.1114). */
static const ncfg_field_t unifi_vlan_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_unifi_vlan_t, name) },
	{ .name = "id", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, .low = 2, .high = 4009,
	    .offset = offsetof(ncfg_unifi_vlan_t, id) },
	{ .name = "enabled", .kind = NCFG_F_OPT_BOOL, .offset = offsetof(ncfg_unifi_vlan_t, enabled) }
};
static const ncfg_type_t unifi_vlan_type = TYPE("unifi vlan", unifi_vlan_fields);

static const ncfg_field_t unifi_access_point_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_unifi_access_point_t, name) },
	{ .name = "vlan", .kind = NCFG_F_STR, .offset = offsetof(ncfg_unifi_access_point_t, vlan) },
	{ .name = "bands", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_unifi_access_point_t, bands),
	    .count_offset = offsetof(ncfg_unifi_access_point_t, band_count) },
	{ .name = "enabled", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_unifi_access_point_t, enabled) },
	{ .name = "hidden", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_unifi_access_point_t, hidden) },
	{ .name = "fast_roaming", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_unifi_access_point_t, fast_roaming) },
	{ .name = "steering", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_unifi_access_point_t, steering) },
	{ .name = "isolate_stations", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_unifi_access_point_t, isolate_stations) },
	{ .name = "security", .kind = NCFG_F_CUSTOM, .flags = NCFG_FF_REQUIRED,
	    .custom = &security_custom, .offset = offsetof(ncfg_unifi_access_point_t, security) }
};
static const ncfg_type_t unifi_access_point_type = TYPE("unifi access point",
    unifi_access_point_fields);

static const ncfg_field_t unifi_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_unifi_t, name) },
	{ .name = "url", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_unifi_t, url) },
	{ .name = "api_key", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &secret_ref_type, .offset = offsetof(ncfg_unifi_t, api_key) },
	{ .name = "certificate", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_unifi_t, certificate) },
	{ .name = "site", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_unifi_t, site) },
	{ .name = "vlans", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &unifi_vlan_type,
	    .element_size = sizeof(ncfg_unifi_vlan_t), .offset = offsetof(ncfg_unifi_t, vlans),
	    .count_offset = offsetof(ncfg_unifi_t, vlan_count) },
	{ .name = "access_points", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &unifi_access_point_type, .element_size = sizeof(ncfg_unifi_access_point_t),
	    .offset = offsetof(ncfg_unifi_t, access_points),
	    .count_offset = offsetof(ncfg_unifi_t, access_point_count) }
};
static const ncfg_type_t unifi_type = TYPE("unifi controller", unifi_fields);

/* ------------------------------------------------------------------------ *
 * Rules, bluetooth devices, linksets
 * ------------------------------------------------------------------------ */

static const ncfg_field_t rule_fields[] = {
	{ .name = "id", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_routing_rule_t, id) },
	{ .name = "priority", .kind = NCFG_F_INT, .flags = NCFG_FF_REQUIRED, R_U32,
	    .offset = offsetof(ncfg_routing_rule_t, priority) },
	{ .name = "family", .kind = NCFG_F_ENUM, .choices = &rule_family_set,
	    .fallback = NCFG_RULE_FAMILY_INET, .offset = offsetof(ncfg_routing_rule_t, family) },
	{ .name = "from", .kind = NCFG_F_STR, .offset = offsetof(ncfg_routing_rule_t, from) },
	{ .name = "to", .kind = NCFG_F_STR, .offset = offsetof(ncfg_routing_rule_t, to) },
	{ .name = "iif", .kind = NCFG_F_STR, .offset = offsetof(ncfg_routing_rule_t, iif) },
	{ .name = "oif", .kind = NCFG_F_STR, .offset = offsetof(ncfg_routing_rule_t, oif) },
	{ .name = "fwmark", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_routing_rule_t, fwmark) },
	{ .name = "fwmask", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_routing_rule_t, fwmask) },
	{ .name = "table", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_routing_rule_t, table) },
	{ .name = "action", .kind = NCFG_F_ENUM, .choices = &rule_action_set,
	    .fallback = NCFG_RULE_ACTION_LOOKUP, .offset = offsetof(ncfg_routing_rule_t, action) },
	{ .name = "suppress_prefixlength", .kind = NCFG_F_OPT_INT, R_U32,
	    .offset = offsetof(ncfg_routing_rule_t, suppress_prefixlength) },
	{ .name = "l3mdev", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_routing_rule_t, l3mdev) },
	{ .name = "invert", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_routing_rule_t, invert) }
};
static const ncfg_type_t rule_type = TYPE("routing rule", rule_fields);

static const ncfg_field_t bluetooth_fields[] = {
	{ .name = "id", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_bluetooth_device_t, id) },
	{ .name = "address", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_bluetooth_device_t, address) },
	{ .name = "profile", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &bluetooth_profile_set,
	    .offset = offsetof(ncfg_bluetooth_device_t, profile) },
	{ .name = "autoconnect", .kind = NCFG_F_BOOL, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_bluetooth_device_t, autoconnect) }
};
static const ncfg_type_t bluetooth_type = TYPE("bluetooth device", bluetooth_fields);

static const ncfg_field_t linkset_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_linkset_t, name) },
	{ .name = "members", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_linkset_t, members),
	    .count_offset = offsetof(ncfg_linkset_t, member_count) }
};
static const ncfg_type_t linkset_type = TYPE("linkset", linkset_fields);

/* ------------------------------------------------------------------------ *
 * Host-wide policy
 * ------------------------------------------------------------------------ */

static int principal_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_principal_t *principal = field;
	uint32_t          only;
	size_t            i;

	if (ncfg_json_type(doc, node) == NCFG_JSON_STRING) {
		for (i = 0; i < 2u; i++) {
			if (ncfg_json_string_equals(doc, node, principal_words[i])) {
				/* Over a default that named a group, which a word has none of. */
				free(principal->name);
				principal->name = NULL;
				principal->kind = (int)i;
				return 1;
			}
		}
		ncfg_error_set(err, err_size, "a principal is root, any, a user or a group");
		return 0;
	}
	only = ncfg_field_only_member(doc, node);
	for (i = 2u; only != NCFG_JSON_NONE && i < COUNT_OF(principal_words); i++) {
		if (ncfg_json_member(doc, node, principal_words[i]) == only) {
			principal->kind = (int)i;
			free(principal->name);
			principal->name = ncfg_field_string(doc, only, "the name of a principal", err,
			    err_size);
			return principal->name != NULL;
		}
	}
	ncfg_error_set(err, err_size,
	    "a principal is `\"root\"`, `\"any\"`, `{\"user\": ...}` or `{\"group\": ...}`");
	return 0;
}

static void principal_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_principal_t *principal = field;

	if (principal->kind == NCFG_PRINCIPAL_USER || principal->kind == NCFG_PRINCIPAL_GROUP) {
		ncfg_json_write_object_begin(writer);
		ncfg_json_write_member_string(writer, principal_words[principal->kind],
		    principal->name);
		ncfg_json_write_object_end(writer);
		return;
	}
	if (principal->kind >= 0 && (size_t)principal->kind < COUNT_OF(principal_words)) {
		ncfg_json_write_string(writer, principal_words[principal->kind]);
	}
}

static void principal_release(void *field)
{
	ncfg_principal_t *principal = field;

	free(principal->name);
	principal->name = NULL;
}

static const ncfg_custom_t principal_custom = { principal_read, principal_write, NULL,
	principal_release, NULL };

static const char *const grant_tier_words[] = { "none", "view", "laptop", "admin" };
static const ncfg_enum_t  grant_tier_set = WORD_SET("tier", grant_tier_words);

static const ncfg_field_t grant_fields[] = {
	{ .name = "user", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_grant_t, user) },
	{ .name = "tier", .kind = NCFG_F_ENUM, .choices = &grant_tier_set,
	    .offset = offsetof(ncfg_grant_t, tier) },
	{ .name = "estate", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_grant_t, estate) }
};
static const ncfg_type_t grant_type = TYPE("user grant", grant_fields);

static const ncfg_field_t control_fields[] = {
	{ .name = "view", .kind = NCFG_F_CUSTOM, .custom = &principal_custom,
	    .offset = offsetof(ncfg_control_t, view) },
	{ .name = "laptop", .kind = NCFG_F_CUSTOM, .custom = &principal_custom,
	    .offset = offsetof(ncfg_control_t, laptop) },
	{ .name = "root", .kind = NCFG_F_CUSTOM, .custom = &principal_custom,
	    .offset = offsetof(ncfg_control_t, root) },
	{ .name = "users", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &grant_type,
	    .element_size = sizeof(ncfg_grant_t),
	    .offset = offsetof(ncfg_control_t, users),
	    .count_offset = offsetof(ncfg_control_t, user_count) }
};
static const ncfg_type_t control_type = TYPE("control policy", control_fields);

static const ncfg_field_t remote_fields[] = {
	{ .name = "view", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_remote_policy_t, view) },
	{ .name = "laptop", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_remote_policy_t, laptop) },
	{ .name = "root", .kind = NCFG_F_BOOL, .offset = offsetof(ncfg_remote_policy_t, root) },
	{ .name = "agent", .kind = NCFG_F_CUSTOM, .custom = &principal_custom,
	    .offset = offsetof(ncfg_remote_policy_t, agent) },
	{ .name = "visitors", .kind = NCFG_F_OPT_ENUM, .choices = &visitors_set,
	    .offset = offsetof(ncfg_remote_policy_t, visitors) }
};
static const ncfg_type_t remote_type = TYPE("remote policy", remote_fields);

static const ncfg_field_t connectivity_fields[] = {
	{ .name = "requires", .kind = NCFG_F_ENUM, .choices = &requires_set,
	    .fallback = NCFG_REQUIRES_ROUTE,
	    .offset = offsetof(ncfg_connectivity_policy_t, requires_) },
	{ .name = "ignore", .kind = NCFG_F_STR_LIST,
	    .offset = offsetof(ncfg_connectivity_policy_t, ignore),
	    .count_offset = offsetof(ncfg_connectivity_policy_t, ignore_count) }
};
static const ncfg_type_t connectivity_type = TYPE("connectivity policy", connectivity_fields);

/* The five patterns a document that says nothing gets, materialised. */
static int connectivity_default_ignore(ncfg_connectivity_policy_t *policy)
{
	size_t i;

	policy->ignore = calloc(ncfg_connectivity_default_ignore_count, sizeof(*policy->ignore));
	if (!policy->ignore) {
		return 0;
	}
	policy->ignore_count = ncfg_connectivity_default_ignore_count;
	for (i = 0; i < policy->ignore_count; i++) {
		size_t length = strlen(ncfg_connectivity_default_ignore[i]) + 1u;

		policy->ignore[i] = malloc(length);
		if (!policy->ignore[i]) {
			return 0;
		}
		memcpy(policy->ignore[i], ncfg_connectivity_default_ignore[i], length);
	}
	return 1;
}

static int connectivity_init(void *field)
{
	return connectivity_default_ignore(field);
}

static int connectivity_read(const ncfg_json_doc_t *doc, uint32_t node, void *field, char *err,
    size_t err_size)
{
	ncfg_connectivity_policy_t *policy = field;
	int                         stated = ncfg_json_member(doc, node, "ignore") != NCFG_JSON_NONE;

	if (!ncfg_type_read(&connectivity_type, doc, node, policy, err, err_size)) {
		return 0;
	}
	/* Stating `ignore` **replaces** the default rather than adding to it, so
	 * an operator who needs one of those links counted can have it -- and a
	 * block that states none keeps all five. */
	if (!stated && !connectivity_default_ignore(policy)) {
		ncfg_error_set(err, err_size, "out of memory reading a connectivity policy");
		return 0;
	}
	return 1;
}

static void connectivity_write(ncfg_json_writer_t *writer, const void *field)
{
	ncfg_json_write_object_begin(writer);
	ncfg_type_write(&connectivity_type, writer, field);
	ncfg_json_write_object_end(writer);
}

/*
 * Written only where it says something the default does not.
 *
 * A machine that has never written a `connectivity` block has the same bytes
 * it had before the block existed, which is the rule every optional field in
 * this model follows and the one that keeps an upgrade from looking like a
 * configuration change.
 */
static int connectivity_omit(const void *field)
{
	const ncfg_connectivity_policy_t *policy = field;
	size_t                            i;

	if (policy->requires_ != NCFG_REQUIRES_ROUTE ||
	    policy->ignore_count != ncfg_connectivity_default_ignore_count) {
		return 0;
	}
	for (i = 0; i < policy->ignore_count; i++) {
		if (!policy->ignore[i] ||
		    strcmp(policy->ignore[i], ncfg_connectivity_default_ignore[i]) != 0) {
			return 0;
		}
	}
	return 1;
}

static void connectivity_release(void *field)
{
	ncfg_type_free(&connectivity_type, field);
}

static const ncfg_custom_t connectivity_custom = { connectivity_read, connectivity_write,
	connectivity_omit, connectivity_release, connectivity_init };

static int hostname_policy_read(const ncfg_json_doc_t *doc, uint32_t node, void *field,
    char *err, size_t err_size)
{
	ncfg_hostname_policy_t *policy = field;
	uint32_t                only;

	if (ncfg_json_type(doc, node) == NCFG_JSON_STRING) {
		size_t i;

		for (i = 0; i < 2u; i++) {
			if (ncfg_json_string_equals(doc, node, hostname_policy_words[i])) {
				policy->kind = (int)i;
				return 1;
			}
		}
		ncfg_error_set(err, err_size, "a hostname policy is none, from_dhcp or a static name");
		return 0;
	}
	only = ncfg_field_only_member(doc, node);
	if (only == NCFG_JSON_NONE ||
	    ncfg_json_member(doc, node, hostname_policy_words[2]) != only) {
		ncfg_error_set(err, err_size,
		    "a hostname policy is `\"none\"`, `\"from_dhcp\"` or `{\"static\": \"...\"}`");
		return 0;
	}
	policy->kind = NCFG_HOSTNAME_POLICY_STATIC;
	free(policy->name);
	policy->name = ncfg_field_string(doc, only, "a static hostname", err, err_size);
	return policy->name != NULL;
}

static void hostname_policy_write(ncfg_json_writer_t *writer, const void *field)
{
	const ncfg_hostname_policy_t *policy = field;

	if (policy->kind == NCFG_HOSTNAME_POLICY_STATIC) {
		ncfg_json_write_object_begin(writer);
		ncfg_json_write_member_string(writer, hostname_policy_words[2], policy->name);
		ncfg_json_write_object_end(writer);
		return;
	}
	if (policy->kind >= 0 && (size_t)policy->kind < COUNT_OF(hostname_policy_words)) {
		ncfg_json_write_string(writer, hostname_policy_words[policy->kind]);
	}
}

static void hostname_policy_release(void *field)
{
	ncfg_hostname_policy_t *policy = field;

	free(policy->name);
	policy->name = NULL;
}

static const ncfg_custom_t hostname_policy_custom = { hostname_policy_read,
	hostname_policy_write, NULL, hostname_policy_release, NULL };

static const ncfg_field_t upnp_fields[] = {
	{ .name = "lan", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_upnp_t, lan), .count_offset = offsetof(ncfg_upnp_t, lan_count) },
	{ .name = "uplink", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_upnp_t, uplink) }
};
static const ncfg_type_t upnp_type = TYPE("upnp", upnp_fields);

static const ncfg_field_t in_use_fields[] = {
	{ .name = "nfs", .kind = NCFG_F_OPT_BOOL, .offset = offsetof(ncfg_in_use_policy_t, nfs) },
	{ .name = "ssh", .kind = NCFG_F_OPT_BOOL, .offset = offsetof(ncfg_in_use_policy_t, ssh) },
	{ .name = "estate", .kind = NCFG_F_OPT_BOOL,
	    .offset = offsetof(ncfg_in_use_policy_t, estate) }
};
static const ncfg_type_t in_use_type = TYPE("in use", in_use_fields);


int ncfg_in_use_counts(const ncfg_document_t *document, const char *kind)
{
	const ncfg_in_use_policy_t *policy = document ? document->globals.in_use : NULL;
	const ncfg_optbool_t       *chosen;

	if (!kind) {
		return 0;
	}
	if (strcmp(kind, "nfs") == 0) {
		chosen = policy ? &policy->nfs : NULL;
	} else if (strcmp(kind, "ssh") == 0) {
		chosen = policy ? &policy->ssh : NULL;
	} else if (strcmp(kind, "estate") == 0) {
		chosen = policy ? &policy->estate : NULL;
	} else {
		return 0;
	}
	return chosen && chosen->has ? chosen->value != 0 : 1;
}

static const ncfg_field_t globals_fields[] = {
	{ .name = "dns", .kind = NCFG_F_STRUCT, .type = &dns_policy_type,
	    .offset = offsetof(ncfg_globals_t, dns) },
	/* Optional, so that `reconcile` written is told from `reconcile`
	 * inherited (10.770). It used to be a plain enum with `reconcile` as its
	 * fallback, because C's zero value would have meant `report`; absent now
	 * reads through `ncfg_on_drift_default`, so a zero cannot mean `report`
	 * at all. An older document, which always carried the value, keeps it
	 * as chosen. */
	{ .name = "on_drift_default", .kind = NCFG_F_OPT_ENUM, .choices = &drift_policy_set,
	    .offset = offsetof(ncfg_globals_t, on_drift_default) },
	/* The one field in the model whose Rust counterpart has no
	 * `skip_serializing_if`, so it is written as `null` rather than omitted.
	 * The witness states a window, so only a comparison against the installed
	 * Rust on a machine that states none could have found it. */
	{ .name = "confirm_default", .kind = NCFG_F_OPT_INT, R_U32,
	    .flags = NCFG_FF_NULL_ABSENT,
	    .offset = offsetof(ncfg_globals_t, confirm_default) },
	{ .name = "networking", .kind = NCFG_F_ENUM, .choices = &networking_set,
	    .fallback = NCFG_NETWORKING_ON, .offset = offsetof(ncfg_globals_t, networking) },
	/* Omitted when absent, so a document that never asked writes what it did
	 * before 0319 and the frozen witness still matches itself. */
	{ .name = "flow_offload", .kind = NCFG_F_OPT_ENUM, .choices = &flow_offload_set,
	    .offset = offsetof(ncfg_globals_t, flow_offload) },
	{ .name = "profile", .kind = NCFG_F_STR, .offset = offsetof(ncfg_globals_t, profile) },
	{ .name = "regdom", .kind = NCFG_F_STR, .offset = offsetof(ncfg_globals_t, regdom) },
	{ .name = "hostname_policy", .kind = NCFG_F_CUSTOM, .custom = &hostname_policy_custom,
	    .offset = offsetof(ncfg_globals_t, hostname_policy) },
	{ .name = "control", .kind = NCFG_F_STRUCT, .type = &control_type,
	    .offset = offsetof(ncfg_globals_t, control) },
	{ .name = "remote", .kind = NCFG_F_STRUCT, .type = &remote_type,
	    .offset = offsetof(ncfg_globals_t, remote) },
	{ .name = "connectivity", .kind = NCFG_F_CUSTOM, .custom = &connectivity_custom,
	    .offset = offsetof(ncfg_globals_t, connectivity) },
	/* The subject keys netcfgd may not set (0290). A plain string list, which
	 * is what makes the table carry its freeing, copying, comparison and JSON
	 * without a line written anywhere else. */
	/* **Omitted when empty, unlike `connectivity.ignore` above**, and the
	 * difference is not style: an empty `ignore` clears a default and has to
	 * be told apart from silence, while an empty `locked` and no `locked` mean
	 * the same thing. Writing it would also put a key in every document this
	 * build renders that the Rust half does not know, which the `agree` gate
	 * compares and which cost four fixtures before this flag was found. */
	{ .name = "locked", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_globals_t, locked),
	    .count_offset = offsetof(ncfg_globals_t, locked_count) },
	/* Absent when off (0310), which is what keeps every document before it
	 * byte for byte what it was, and the Rust half's renderings with it. */
	{ .name = "upnp", .kind = NCFG_F_OPT_STRUCT, .type = &upnp_type,
	    .element_size = sizeof(ncfg_upnp_t), .offset = offsetof(ncfg_globals_t, upnp) },
	{ .name = "iptv", .kind = NCFG_F_OPT_STRUCT, .type = &upnp_type,
	    .element_size = sizeof(ncfg_upnp_t), .offset = offsetof(ncfg_globals_t, iptv) },
	{ .name = "ipv6_relay", .kind = NCFG_F_OPT_STRUCT, .type = &upnp_type,
	    .element_size = sizeof(ncfg_upnp_t), .offset = offsetof(ncfg_globals_t, ipv6_relay) },
	/* Absent when off, as `upnp` is. */
	{ .name = "mdns_between", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_globals_t, mdns_between),
	    .count_offset = offsetof(ncfg_globals_t, mdns_between_count) },
	{ .name = "in_use", .kind = NCFG_F_OPT_STRUCT, .type = &in_use_type,
	    .element_size = sizeof(ncfg_in_use_policy_t), .offset = offsetof(ncfg_globals_t, in_use) }
};
static const ncfg_type_t globals_type = TYPE("globals block", globals_fields);

/* ------------------------------------------------------------------------ *
 * The firewall, layer one (0294)
 * ------------------------------------------------------------------------ */

/* `continue` is NCFG_FIREWALL_NONE on a rule (0346): it sets and goes on. */
static const char *const firewall_action_words[] = { "accept", "drop", "reject", "continue",
	"jump", "goto", "return" };
static const ncfg_enum_t firewall_action_set = WORD_SET("firewall action", firewall_action_words);
/* A slot's, which may also be `none` (10.933), in the enum's order. */
static const char *const firewall_slot_action_words[] = { "accept", "drop", "reject", "none" };
static const ncfg_enum_t firewall_slot_action_set =
    WORD_SET("firewall slot action", firewall_slot_action_words);

/* **No `reject`**, nftables having no `policy reject`: a chain's policy is what
 * happens to a packet no rule matched, and the kernel offers two. A document
 * asking for a third is refused rather than rendered as one of these. */
static const char *const firewall_policy_words[] = { "accept", "drop" };
static const ncfg_enum_t firewall_policy_set = WORD_SET("firewall policy", firewall_policy_words);

/* `proto` rather than `protocol` in the identifier, which keeps the line
 * inside the column limit and matches `NCFG_FIREWALL_PROTO_*`; the word an
 * operator reads is still "firewall protocol". */
static const char *const firewall_proto_words[] = { "any", "tcp", "udp", "icmp", "icmpv6",
	"gre", "esp", "ah", "sctp", "ipip", "sit", "igmp", "dccp", "ospf", "pim", "vrrp", "l2tp",
	"udplite", "number" };
static const ncfg_enum_t firewall_proto_set = WORD_SET("firewall protocol", firewall_proto_words);

/* Each protocol's IANA number, by the same index as its word (0294, 0335,
 * 10.1004); 0 for `any` and `number`, which have none of their own. Here
 * rather than in nft.c so that the compiler can read it without including the
 * kernel's side (0263); nft.c's functions ask these. */
static const unsigned char firewall_proto_numbers[] = { 0, 6, 17, 1, 58, 47, 50, 51, 132, 4,
	41, 2, 33, 89, 103, 112, 115, 136, 0 };
_Static_assert(sizeof(firewall_proto_numbers) ==
    sizeof(firewall_proto_words) / sizeof(firewall_proto_words[0]),
    "a protocol word without a number, or the reverse");

const char *ncfg_firewall_protocol_word(int protocol)
{
	if (protocol < 0 ||
	    (size_t)protocol >= sizeof(firewall_proto_words) / sizeof(firewall_proto_words[0])) {
		return NULL;
	}
	return firewall_proto_words[protocol];
}

int ncfg_firewall_protocol_from_word(const char *word)
{
	size_t at;

	for (at = 0; word && at < sizeof(firewall_proto_words) / sizeof(firewall_proto_words[0]);
	     at++) {
		if (strcmp(firewall_proto_words[at], word) == 0) {
			return (int)at;
		}
	}
	return -1;
}

unsigned char ncfg_firewall_protocol_number(int protocol)
{
	if (protocol <= NCFG_FIREWALL_PROTO_ANY || protocol >= NCFG_FIREWALL_PROTO_NUMBER) {
		return 0;
	}
	return firewall_proto_numbers[protocol];
}

int ncfg_firewall_protocol_of_number(unsigned char number)
{
	int protocol;

	for (protocol = NCFG_FIREWALL_PROTO_ANY + 1; protocol < NCFG_FIREWALL_PROTO_NUMBER;
	     protocol++) {
		if (firewall_proto_numbers[protocol] == number) {
			return protocol;
		}
	}
	return NCFG_FIREWALL_PROTO_NUMBER;
}

static const ncfg_field_t firewall_rule_fields[] = {
	/* Required, because it is the rule's identity rather than a label on it:
	 * 0287's red row names it, and the subject key renders it. */
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_firewall_rule_t, name) },
	{ .name = "action", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &firewall_action_set, .offset = offsetof(ncfg_firewall_rule_t, action) },
	/* `any` is a word rather than an absence, so that a rule matching every
	 * protocol says so in the document instead of saying nothing. */
	{ .name = "protocol", .kind = NCFG_F_ENUM, .choices = &firewall_proto_set,
	    .offset = offsetof(ncfg_firewall_rule_t, protocol) },
	/* Absent unless the protocol is `number` (10.1004). */
	{ .name = "protocol_number", .kind = NCFG_F_INT, R_U8, .flags = NCFG_FF_OMIT_ZERO,
	    .offset = offsetof(ncfg_firewall_rule_t, protocol_number) },
	{ .name = "ports", .kind = NCFG_F_INT_LIST, R_U16, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, ports),
	    .count_offset = offsetof(ncfg_firewall_rule_t, port_count) },
	/* Absent when empty (0333). */
	{ .name = "icmp_types", .kind = NCFG_F_INT_LIST, R_U8, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, icmp_types),
	    .count_offset = offsetof(ncfg_firewall_rule_t, icmp_type_count) },
	/* Absent when empty (0331). */
	{ .name = "port_ranges", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, port_ranges),
	    .count_offset = offsetof(ncfg_firewall_rule_t, port_range_count) },
	{ .name = "from", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, from),
	    .count_offset = offsetof(ncfg_firewall_rule_t, from_count) },
	{ .name = "to", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, to),
	    .count_offset = offsetof(ncfg_firewall_rule_t, to_count) },
	{ .name = "interface", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, interface) },
	/* Absent where unset (0302), so every ruleset written before it reads and
	 * writes back unchanged. */
	{ .name = "out_interface", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, out_interface) },
	{ .name = "states", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, states),
	    .count_offset = offsetof(ncfg_firewall_rule_t, state_count) },
	/* Absent when false (0310), so every ruleset before it reads and writes
	 * back unchanged. */
	{ .name = "translated", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_firewall_rule_t, translated) },
	{ .name = "over", .kind = NCFG_F_STR, .offset = offsetof(ncfg_firewall_rule_t, over) },
	/* Absent when false (0330), as `translated` is. */
	{ .name = "log", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_firewall_rule_t, log) },
	/* Absent when false (0332). */
	{ .name = "reset", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_firewall_rule_t, reset) },
	/* The three source-station fields, omitted when empty, so a ruleset that
	 * names no station is the document it was (10.592). */
	{ .name = "mac", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, mac),
	    .count_offset = offsetof(ncfg_firewall_rule_t, mac_count) },
	{ .name = "mac_lists", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, mac_lists),
	    .count_offset = offsetof(ncfg_firewall_rule_t, mac_list_count) },
	{ .name = "mac_written", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, mac_written),
	    .count_offset = offsetof(ncfg_firewall_rule_t, mac_written_count) },
	/* The schedule, each omitted when unset (10.663), so every ruleset written
	 * before it reads and writes back unchanged. */
	{ .name = "hours", .kind = NCFG_F_STR, .offset = offsetof(ncfg_firewall_rule_t, hours) },
	{ .name = "days", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, days),
	    .count_offset = offsetof(ncfg_firewall_rule_t, day_count) },
	{ .name = "utc_pieces", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, utc_pieces),
	    .count_offset = offsetof(ncfg_firewall_rule_t, utc_piece_count) },
	/* What the packet must not be (0345), each omitted when empty. */
	{ .name = "not_from", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_from),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_from_count) },
	{ .name = "not_to", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_to),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_to_count) },
	{ .name = "not_ports", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_ports),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_port_count) },
	{ .name = "not_interfaces", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_interfaces),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_interface_count) },
	{ .name = "not_out_interfaces", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_out_interfaces),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_out_interface_count) },
	{ .name = "not_mac", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_mac),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_mac_count) },
	{ .name = "not_icmp_types", .kind = NCFG_F_INT_LIST, R_U8, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_icmp_types),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_icmp_type_count) },
	{ .name = "not_protocols", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_protocols),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_protocol_count) },
	/* The source port (10.997), omitted when empty. */
	{ .name = "source_ports", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, source_ports),
	    .count_offset = offsetof(ncfg_firewall_rule_t, source_port_count) },
	{ .name = "not_source_ports", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_source_ports),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_source_port_count) },
	/* Absent for the default answer (10.998). */
	{ .name = "reject_with", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, reject_with) },
	/* Both absent when empty (10.999). */
	{ .name = "tcp_flags", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, tcp_flags),
	    .count_offset = offsetof(ncfg_firewall_rule_t, tcp_flag_count) },
	{ .name = "not_tcp_flags", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_tcp_flags),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_tcp_flag_count) },
	/* Both absent where unset (10.1000). */
	{ .name = "limit", .kind = NCFG_F_STR, .offset = offsetof(ncfg_firewall_rule_t, limit) },
	{ .name = "limit_over", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, limit_over) },
	/* Absent where 0 (10.1001). */
	{ .name = "connections_over", .kind = NCFG_F_INT, R_U16, .flags = NCFG_FF_OMIT_ZERO,
	    .offset = offsetof(ncfg_firewall_rule_t, connections_over) },
	/* Each absent where unset (10.1002). */
	{ .name = "user", .kind = NCFG_F_STR, .offset = offsetof(ncfg_firewall_rule_t, user) },
	{ .name = "group", .kind = NCFG_F_STR, .offset = offsetof(ncfg_firewall_rule_t, group) },
	{ .name = "not_users", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_users),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_user_count) },
	{ .name = "not_groups", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_groups),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_group_count) },
	/* What a rule sets and matches of marks and DSCP (0346), each absent
	 * where unset. */
	{ .name = "set_mark", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, set_mark) },
	/* 10.1008: the class as written, and its handle. */
	{ .name = "set_class", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, set_class) },
	/* 10.1011: the chain a `jump` or `goto` goes to. */
	{ .name = "jump", .kind = NCFG_F_STR, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, jump) },
	/* 10.1013, absent when false. */
	{ .name = "spoofed", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_firewall_rule_t, spoofed) },
	{ .name = "to_type", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, to_type) },
	{ .name = "class_id", .kind = NCFG_F_INT, .flags = NCFG_FF_OMIT_ZERO, R_U32,
	    .offset = offsetof(ncfg_firewall_rule_t, class_id) },
	{ .name = "set_ct_mark", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, set_ct_mark) },
	{ .name = "restore_mark", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_firewall_rule_t, restore_mark) },
	{ .name = "save_mark", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_firewall_rule_t, save_mark) },
	{ .name = "set_dscp", .kind = NCFG_F_OPT_INT, .low = 0, .high = 63,
	    .offset = offsetof(ncfg_firewall_rule_t, set_dscp) },
	{ .name = "notrack", .kind = NCFG_F_BOOL, .flags = NCFG_FF_OMIT_FALSE,
	    .offset = offsetof(ncfg_firewall_rule_t, notrack) },
	{ .name = "mark", .kind = NCFG_F_STR, .offset = offsetof(ncfg_firewall_rule_t, mark) },
	{ .name = "ct_mark", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_firewall_rule_t, ct_mark) },
	{ .name = "dscp", .kind = NCFG_F_OPT_INT, .low = 0, .high = 63,
	    .offset = offsetof(ncfg_firewall_rule_t, dscp) },
	/* What was written where a host list was named (10.1005), each absent
	 * when empty. */
	{ .name = "from_written", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, from_written),
	    .count_offset = offsetof(ncfg_firewall_rule_t, from_written_count) },
	{ .name = "to_written", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, to_written),
	    .count_offset = offsetof(ncfg_firewall_rule_t, to_written_count) },
	{ .name = "not_from_written", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_from_written),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_from_written_count) },
	{ .name = "not_to_written", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_rule_t, not_to_written),
	    .count_offset = offsetof(ncfg_firewall_rule_t, not_to_written_count) }
};
static const ncfg_type_t firewall_rule_type = TYPE("firewall rule", firewall_rule_fields);

static const char *const firewall_slot_match_words[] = { "from", "to" };
static const ncfg_enum_t firewall_slot_match_set =
    WORD_SET("firewall slot match", firewall_slot_match_words);

/* A slot (0340). A week is the longest default lifetime, as it is `over`'s
 * longest window: a membership meant to last longer is a static value. */
static const ncfg_field_t firewall_slot_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_firewall_slot_t, name) },
	{ .name = "action", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &firewall_slot_action_set, .offset = offsetof(ncfg_firewall_slot_t, action) },
	{ .name = "match", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &firewall_slot_match_set, .offset = offsetof(ncfg_firewall_slot_t, match) },
	{ .name = "timeout", .kind = NCFG_F_INT, .flags = NCFG_FF_OMIT_ZERO, .low = 0,
	    .high = 604800, .offset = offsetof(ncfg_firewall_slot_t, timeout) }
};
static const ncfg_type_t firewall_slot_type = TYPE("firewall slot", firewall_slot_fields);

static const ncfg_field_t firewall_chain_fields[] = {
	{ .name = "policy", .kind = NCFG_F_ENUM, .flags = NCFG_FF_REQUIRED,
	    .choices = &firewall_policy_set, .offset = offsetof(ncfg_firewall_chain_t, policy) },
	/* **Never sorted**, unlike every other list in this document: nftables
	 * evaluates a chain in order, so the order IS the policy. The comparison
	 * the table generates is therefore order-sensitive, which is what makes a
	 * reordered chain a change the planner sees. */
	{ .name = "rules", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &firewall_rule_type, .element_size = sizeof(ncfg_firewall_rule_t),
	    .offset = offsetof(ncfg_firewall_chain_t, rules),
	    .count_offset = offsetof(ncfg_firewall_chain_t, rule_count) },
	/* In the order written, never sorted, for the rules' reason. */
	{ .name = "slots", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &firewall_slot_type, .element_size = sizeof(ncfg_firewall_slot_t),
	    .offset = offsetof(ncfg_firewall_chain_t, slots),
	    .count_offset = offsetof(ncfg_firewall_chain_t, slot_count) }
};
static const ncfg_type_t firewall_chain_type = TYPE("firewall chain", firewall_chain_fields);

/* A chain of the firewall's own (10.1011): a name and rules, no hook, no
 * policy and no slots. */
static const ncfg_field_t firewall_user_chain_fields[] = {
	{ .name = "name", .kind = NCFG_F_STR, .flags = NCFG_FF_REQUIRED,
	    .offset = offsetof(ncfg_firewall_chain_t, name) },
	{ .name = "rules", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &firewall_rule_type, .element_size = sizeof(ncfg_firewall_rule_t),
	    .offset = offsetof(ncfg_firewall_chain_t, rules),
	    .count_offset = offsetof(ncfg_firewall_chain_t, rule_count) }
};
static const ncfg_type_t firewall_user_chain_type = TYPE("firewall chain",
    firewall_user_chain_fields);

static const ncfg_field_t firewall_fields[] = {
	{ .name = "input", .kind = NCFG_F_STRUCT, .type = &firewall_chain_type,
	    .offset = offsetof(ncfg_firewall_t, input) },
	{ .name = "forward", .kind = NCFG_F_STRUCT, .type = &firewall_chain_type,
	    .offset = offsetof(ncfg_firewall_t, forward) },
	{ .name = "output", .kind = NCFG_F_STRUCT, .type = &firewall_chain_type,
	    .offset = offsetof(ncfg_firewall_t, output) },
	/* Absent where not written (0346). */
	{ .name = "prerouting", .kind = NCFG_F_OPT_STRUCT, .type = &firewall_chain_type,
	    .element_size = sizeof(ncfg_firewall_chain_t),
	    .offset = offsetof(ncfg_firewall_t, prerouting) },
	{ .name = "postrouting", .kind = NCFG_F_OPT_STRUCT, .type = &firewall_chain_type,
	    .element_size = sizeof(ncfg_firewall_chain_t),
	    .offset = offsetof(ncfg_firewall_t, postrouting) },
	{ .name = "presets", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_t, presets),
	    .count_offset = offsetof(ncfg_firewall_t, preset_count) },
	/* 10.1011, omitted where none. */
	{ .name = "chains", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &firewall_user_chain_type, .element_size = sizeof(ncfg_firewall_chain_t),
	    .offset = offsetof(ncfg_firewall_t, chains),
	    .count_offset = offsetof(ncfg_firewall_t, chain_count) },
	/* 10.1017, omitted where none. */
	{ .name = "lists", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &host_list_type, .element_size = sizeof(ncfg_host_list_t),
	    .offset = offsetof(ncfg_firewall_t, lists),
	    .count_offset = offsetof(ncfg_firewall_t, list_count) },
	/* 10.1057, omitted where none. */
	{ .name = "replaces", .kind = NCFG_F_STR_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .offset = offsetof(ncfg_firewall_t, replaces),
	    .count_offset = offsetof(ncfg_firewall_t, replace_count) },
};
static const ncfg_type_t firewall_type = TYPE("firewall", firewall_fields);

static const ncfg_field_t document_fields[] = {
	{ .name = "schema_version", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED,
	    .type = &version_type, .offset = offsetof(ncfg_document_t, schema_version) },
	{ .name = "generated_by", .kind = NCFG_F_STR,
	    .offset = offsetof(ncfg_document_t, generated_by) },
	{ .name = "globals", .kind = NCFG_F_STRUCT, .flags = NCFG_FF_REQUIRED, .type = &globals_type,
	    .offset = offsetof(ncfg_document_t, globals) },
	{ .name = "devices", .kind = NCFG_F_LIST, .flags = NCFG_FF_REQUIRED, .type = &device_type,
	    .element_size = sizeof(ncfg_device_t), .offset = offsetof(ncfg_document_t, devices),
	    .count_offset = offsetof(ncfg_document_t, device_count) },
	{ .name = "interfaces", .kind = NCFG_F_LIST, .flags = NCFG_FF_REQUIRED,
	    .type = &interface_type, .element_size = sizeof(ncfg_interface_t),
	    .offset = offsetof(ncfg_document_t, interfaces),
	    .count_offset = offsetof(ncfg_document_t, interface_count) },
	{ .name = "networks", .kind = NCFG_F_LIST, .flags = NCFG_FF_REQUIRED, .type = &network_type,
	    .element_size = sizeof(ncfg_wifi_network_t),
	    .offset = offsetof(ncfg_document_t, networks),
	    .count_offset = offsetof(ncfg_document_t, network_count) },
	{ .name = "bluetooth", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &bluetooth_type, .element_size = sizeof(ncfg_bluetooth_device_t),
	    .offset = offsetof(ncfg_document_t, bluetooth),
	    .count_offset = offsetof(ncfg_document_t, bluetooth_count) },
	{ .name = "rules", .kind = NCFG_F_LIST, .type = &rule_type,
	    .element_size = sizeof(ncfg_routing_rule_t), .offset = offsetof(ncfg_document_t, rules),
	    .count_offset = offsetof(ncfg_document_t, rule_count) },
	{ .name = "access_points", .kind = NCFG_F_LIST, .type = &access_point_type,
	    .element_size = sizeof(ncfg_access_point_t),
	    .offset = offsetof(ncfg_document_t, access_points),
	    .count_offset = offsetof(ncfg_document_t, access_point_count) },
	{ .name = "linksets", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &linkset_type,
	    .element_size = sizeof(ncfg_linkset_t), .offset = offsetof(ncfg_document_t, linksets),
	    .count_offset = offsetof(ncfg_document_t, linkset_count) },
	/*
	 * Last, and **an optional struct rather than an omitted one**: a
	 * document with no `firewall` block must be byte-identical to the same
	 * document written before layer one existed, which is what keeps the
	 * frozen witness and the `agree` gate's fixtures green. `OMIT_EMPTY` on
	 * an `NCFG_F_STRUCT` does not do that -- it was tried, and the witness
	 * parted from itself at byte 118,077 with an empty firewall written into
	 * every document. `locked` learned the same lesson for a list (10.550).
	 */
	{ .name = "firewall", .kind = NCFG_F_OPT_STRUCT, .type = &firewall_type,
	    .element_size = sizeof(ncfg_firewall_t),
	    .offset = offsetof(ncfg_document_t, firewall) },
	/* Left out when empty, so the witness and every document before 10.588
	 * are unchanged -- an appended list, `firewall`'s reasoning. */
	{ .name = "meshes", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &mesh_type,
	    .element_size = sizeof(ncfg_mesh_t), .offset = offsetof(ncfg_document_t, meshes),
	    .count_offset = offsetof(ncfg_document_t, mesh_count) },
	/* Left out when empty, as `meshes` is (10.591). */
	{ .name = "host_lists", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &host_list_type, .element_size = sizeof(ncfg_host_list_t),
	    .offset = offsetof(ncfg_document_t, host_lists),
	    .count_offset = offsetof(ncfg_document_t, host_list_count) },
	{ .name = "dns_records", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &dns_record_type, .element_size = sizeof(ncfg_dns_record_t),
	    .offset = offsetof(ncfg_document_t, dns_records),
	    .count_offset = offsetof(ncfg_document_t, dns_record_count) },
	{ .name = "block_lists", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &block_list_type, .element_size = sizeof(ncfg_block_list_t),
	    .offset = offsetof(ncfg_document_t, block_lists),
	    .count_offset = offsetof(ncfg_document_t, block_list_count) },
	/* Left out when empty (10.927). */
	{ .name = "zones", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &zone_type,
	    .element_size = sizeof(ncfg_zone_t), .offset = offsetof(ncfg_document_t, zones),
	    .count_offset = offsetof(ncfg_document_t, zone_count) },
	/* Left out when empty (10.1094). */
	{ .name = "swconfig", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &swconfig_type, .element_size = sizeof(ncfg_swconfig_t),
	    .offset = offsetof(ncfg_document_t, swconfigs),
	    .count_offset = offsetof(ncfg_document_t, swconfig_count) },
	/* Left out when empty (10.1117). */
	{ .name = "managed_switches", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY,
	    .type = &managed_switch_type, .element_size = sizeof(ncfg_managed_switch_t),
	    .offset = offsetof(ncfg_document_t, managed_switches),
	    .count_offset = offsetof(ncfg_document_t, managed_switch_count) },
	/* Left out when empty (10.1114). */
	{ .name = "unifi", .kind = NCFG_F_LIST, .flags = NCFG_FF_OMIT_EMPTY, .type = &unifi_type,
	    .element_size = sizeof(ncfg_unifi_t), .offset = offsetof(ncfg_document_t, unifis),
	    .count_offset = offsetof(ncfg_document_t, unifi_count) }
};
static const ncfg_type_t document_type = TYPE("document", document_fields);

/* ------------------------------------------------------------------------ *
 * The four operations
 * ------------------------------------------------------------------------ */

ncfg_document_t *ncfg_document_new(char *err, size_t err_size)
{
	ncfg_document_t *document = calloc(1, sizeof(*document));

	if (!document || !ncfg_type_init(&document_type, document)) {
		ncfg_error_set(err, err_size, "out of memory building an empty document");
		ncfg_document_free(document);
		return NULL;
	}
	document->schema_version.major = NCFG_SCHEMA_MAJOR;
	document->schema_version.minor = NCFG_SCHEMA_MINOR;
	/* Who may ask, where the configuration does not say (10.994): every
	 * document starts there, an empty configuration's included, and a
	 * `control` key replaces its tier. */
	if (!ncfg_control_set_default(&document->globals.control)) {
		ncfg_error_set(err, err_size, "out of memory building an empty document");
		ncfg_document_free(document);
		return NULL;
	}
	return document;
}

int ncfg_on_drift_default(const ncfg_globals_t *globals)
{
	return globals->on_drift_default.has ? (int)globals->on_drift_default.value :
	    NCFG_DRIFT_POLICY_RECONCILE;
}

void ncfg_interface_drop_addressing(struct ncfg_interface *interface)
{
	ncfg_interface_t dropped;

	if (!interface) {
		return;
	}
	/* Through the type's own free, on a struct holding only these, so what an
	 * address source owns is freed by the table that knows its shape. */
	memset(&dropped, 0, sizeof(dropped));
	dropped.addressing = interface->addressing;
	dropped.addressing_count = interface->addressing_count;
	dropped.dns = interface->dns;
	interface->addressing = NULL;
	interface->addressing_count = 0;
	interface->dns = NULL;
	ncfg_type_free(&interface_type, &dropped);
}

void ncfg_managed_switch_free(ncfg_managed_switch_t *sw)
{
	if (sw) {
		ncfg_type_free(&managed_switch_type, sw);
	}
}

void ncfg_document_free(ncfg_document_t *document)
{
	if (!document) {
		return;
	}
	ncfg_type_free(&document_type, document);
	free(document);
}

const ncfg_mesh_t *ncfg_document_mesh(const ncfg_document_t *document, const char *device)
{
	size_t at;

	for (at = 0; document && device && at < document->mesh_count; at++) {
		if (document->meshes[at].device && strcmp(document->meshes[at].device, device) == 0) {
			return &document->meshes[at];
		}
	}
	return NULL;
}

const ncfg_device_t *ncfg_document_device(const ncfg_document_t *document, const char *name)
{
	size_t i;

	if (!document || !name) {
		return NULL;
	}
	for (i = 0; i < document->device_count; i++) {
		if (document->devices[i].name && strcmp(document->devices[i].name, name) == 0) {
			return &document->devices[i];
		}
	}
	return NULL;
}

void ncfg_block_list_free(ncfg_block_list_t *list)
{
	if (list) {
		ncfg_type_free(&block_list_type, list);
	}
}

void ncfg_dns_record_free(ncfg_dns_record_t *record)
{
	if (record) {
		ncfg_type_free(&dns_record_type, record);
	}
}

void ncfg_unifi_free(ncfg_unifi_t *unifi)
{
	if (unifi) {
		ncfg_type_free(&unifi_type, unifi);
	}
}

void ncfg_dhcp_option_free(ncfg_dhcp_option_t *option)
{
	if (option) {
		ncfg_type_free(&dhcp_option_type, option);
	}
}

void ncfg_dhcp_server_free(ncfg_dhcp_server_t *server)
{
	if (!server) {
		return;
	}
	ncfg_type_free(&dhcp_server_type, server);
	free(server);
}

/* nftables' ICMPX codes, in their own order: `NFT_REJECT_ICMPX_NO_ROUTE` is 0
 * (10.998). */
static const char *const reject_words[] = { "no-route", "port-unreachable",
	"host-unreachable", "admin-prohibited" };

const char *ncfg_firewall_reject_word(int code)
{
	return code >= 0 && code < (int)(sizeof(reject_words) / sizeof(reject_words[0]))
	    ? reject_words[code] : NULL;
}

int ncfg_firewall_reject_code(const char *word)
{
	int code;

	for (code = 0; word && code < (int)(sizeof(reject_words) / sizeof(reject_words[0]));
	     code++) {
		if (strcmp(reject_words[code], word) == 0) {
			return code;
		}
	}
	return -1;
}

/* rtnetlink's route types, by number: `RTN_LOCAL`, `RTN_BROADCAST` and
 * `RTN_MULTICAST` (10.1062). */
static const struct {
	const char *word;
	int         code;
} to_types[] = { { "local", 2 }, { "broadcast", 3 }, { "multicast", 5 } };

int ncfg_firewall_to_type_code(const char *word)
{
	size_t at;

	for (at = 0; word && at < sizeof(to_types) / sizeof(to_types[0]); at++) {
		if (strcmp(to_types[at].word, word) == 0) {
			return to_types[at].code;
		}
	}
	return -1;
}

const char *ncfg_firewall_to_type_word(int code)
{
	size_t at;

	for (at = 0; at < sizeof(to_types) / sizeof(to_types[0]); at++) {
		if (to_types[at].code == code) {
			return to_types[at].word;
		}
	}
	return NULL;
}

/* The TCP header's flags, low bit first, as nft names them (10.999). */
static const char *const tcp_flag_words[] = { "fin", "syn", "rst", "psh", "ack", "urg", "ecn",
	"cwr" };

unsigned ncfg_firewall_tcp_flag_bit(const char *word)
{
	unsigned at;

	for (at = 0; word && at < 8u; at++) {
		if (strcmp(tcp_flag_words[at], word) == 0) {
			return 1u << at;
		}
	}
	return 0;
}

const char *ncfg_firewall_tcp_flag_word(unsigned index)
{
	return index < 8u ? tcp_flag_words[index] : NULL;
}

/* The names RFC 4594 and RFC 8622 give DSCPs, as nft spells them (0346). */
static const struct {
	const char *name;
	int         number;
} dscp_names[] = {
	{ "cs0", 0 }, { "cs1", 8 }, { "cs2", 16 }, { "cs3", 24 }, { "cs4", 32 }, { "cs5", 40 },
	{ "cs6", 48 }, { "cs7", 56 }, { "af11", 10 }, { "af12", 12 }, { "af13", 14 },
	{ "af21", 18 }, { "af22", 20 }, { "af23", 22 }, { "af31", 26 }, { "af32", 28 },
	{ "af33", 30 }, { "af41", 34 }, { "af42", 36 }, { "af43", 38 }, { "ef", 46 },
	{ "va", 44 }, { "le", 1 },
};

int ncfg_firewall_dscp_number(const char *text)
{
	size_t at;
	char  *end = NULL;
	long   number;

	if (!text || !text[0]) {
		return -1;
	}
	for (at = 0; at < sizeof(dscp_names) / sizeof(dscp_names[0]); at++) {
		if (strcmp(dscp_names[at].name, text) == 0) {
			return dscp_names[at].number;
		}
	}
	number = strtol(text, &end, 10);
	return end && *end == '\0' && number >= 0 && number <= 63 ? (int)number : -1;
}

const char *ncfg_firewall_dscp_name(int64_t number)
{
	size_t at;

	for (at = 0; at < sizeof(dscp_names) / sizeof(dscp_names[0]); at++) {
		if (dscp_names[at].number == number) {
			return dscp_names[at].name;
		}
	}
	return NULL;
}

int ncfg_firewall_mark_parts(const char *text, uint32_t *value, uint32_t *mask)
{
	unsigned long long v = 0, m = 0xffffffffULL;
	char              *end = NULL;

	if (!text || !text[0]) {
		return 0;
	}
	v = strtoull(text, &end, 0);
	if (!end || end == text || v > 0xffffffffULL) {
		return 0;
	}
	if (*end == '/') {
		const char *mask_text = end + 1;

		m = strtoull(mask_text, &end, 0);
		if (!end || end == mask_text || m > 0xffffffffULL || m == 0u) {
			return 0;
		}
	}
	if (*end != '\0' || (v & ~m) != 0u) {
		return 0;
	}
	*value = (uint32_t)v;
	*mask = (uint32_t)m;
	return 1;
}

int ncfg_firewall_mark_normal(const char *text, char *out, size_t out_size)
{
	uint32_t value = 0, mask = 0;

	if (!ncfg_firewall_mark_parts(text, &value, &mask)) {
		return 0;
	}
	if (mask == 0xffffffffu) {
		(void)snprintf(out, out_size, "0x%x", (unsigned)value);
	} else {
		(void)snprintf(out, out_size, "0x%x/0x%x", (unsigned)value, (unsigned)mask);
	}
	return 1;
}

ncfg_firewall_chain_t *ncfg_firewall_chain_of(ncfg_firewall_t *firewall, size_t index)
{
	if (!firewall) {
		return NULL;
	}
	switch (index) {
	case 0:
		return &firewall->input;
	case 1:
		return &firewall->forward;
	case 2:
		return &firewall->output;
	case 3:
		return firewall->prerouting;
	case 4:
		return firewall->postrouting;
	default:
		return index - NCFG_FIREWALL_CHAIN_COUNT < firewall->chain_count
		    ? &firewall->chains[index - NCFG_FIREWALL_CHAIN_COUNT] : NULL;
	}
}

size_t ncfg_firewall_chain_total(const ncfg_firewall_t *firewall)
{
	return firewall ? NCFG_FIREWALL_CHAIN_COUNT + firewall->chain_count : 0u;
}

const ncfg_firewall_chain_t *ncfg_firewall_chain_at(const ncfg_firewall_t *firewall,
    size_t index)
{
	return ncfg_firewall_chain_of((ncfg_firewall_t *)firewall, index);
}

const char *ncfg_firewall_chain_word(size_t index)
{
	static const char *const words[NCFG_FIREWALL_CHAIN_COUNT] = { "input", "forward",
		"output", "prerouting", "postrouting" };

	return index < NCFG_FIREWALL_CHAIN_COUNT ? words[index] : NULL;
}

int ncfg_host_list_sha256_valid(const char *text)
{
	size_t at;

	if (!text) {
		return 0;
	}
	if (text[0] == '\0') {
		return 1;
	}
	for (at = 0; text[at]; at++) {
		if (!((text[at] >= '0' && text[at] <= '9') || (text[at] >= 'a' && text[at] <= 'f'))) {
			return 0;
		}
	}
	return at == 64u;
}

void ncfg_firewall_free(ncfg_firewall_t *firewall)
{
	if (!firewall) {
		return;
	}
	ncfg_type_free(&firewall_type, firewall);
	free(firewall);
}

ncfg_firewall_t *ncfg_firewall_copy(const ncfg_firewall_t *firewall)
{
	ncfg_json_writer_t writer;
	ncfg_buf_t         text;
	ncfg_json_doc_t   *json = NULL;
	ncfg_firewall_t   *copy;

	if (!firewall) {
		return NULL;
	}
	/* Through the table's own writer and reader, so a copy cannot disagree
	 * with the type about what a firewall holds. */
	ncfg_buf_init(&text, 0);
	ncfg_json_write_init(&writer, &text);
	ncfg_json_write_object_begin(&writer);
	ncfg_type_write(&firewall_type, &writer, firewall);
	ncfg_json_write_object_end(&writer);
	copy = calloc(1, sizeof(*copy));
	if (copy && !ncfg_buf_failed(&text)) {
		json = ncfg_json_parse(ncfg_buf_text(&text), text.length, NULL, 0);
	}
	if (!copy || !json || !ncfg_type_init(&firewall_type, copy) ||
	    !ncfg_type_read(&firewall_type, json, ncfg_json_root(json), copy, NULL, 0)) {
		ncfg_json_free(json);
		ncfg_firewall_free(copy);
		ncfg_buf_free(&text);
		return NULL;
	}
	ncfg_json_free(json);
	ncfg_buf_free(&text);
	return copy;
}

ncfg_document_t *ncfg_document_read(const char *text, size_t length, char *err, size_t err_size)
{
	ncfg_json_doc_t *json = ncfg_json_parse(text, length, err, err_size);
	ncfg_document_t *document;

	if (!json) {
		return NULL;
	}
	document = calloc(1, sizeof(*document));
	if (!document) {
		ncfg_json_free(json);
		ncfg_error_set(err, err_size, "out of memory reading a document");
		return NULL;
	}
	if (!ncfg_type_init(&document_type, document) ||
	    !ncfg_control_set_default(&document->globals.control)) {
		ncfg_error_set(err, err_size, "out of memory reading a document");
		goto refused;
	}
	if (!ncfg_type_read(&document_type, json, ncfg_json_root(json), document, err, err_size)) {
		goto refused;
	}
	ncfg_json_free(json);
	if (!ncfg_document_validate(document, err, err_size)) {
		ncfg_document_free(document);
		return NULL;
	}
	return document;

refused:
	ncfg_json_free(json);
	ncfg_document_free(document);
	return NULL;
}

void ncfg_document_write_members(ncfg_json_writer_t *writer, const ncfg_document_t *document)
{
	if (!writer || !document) {
		return;
	}
	ncfg_type_write(&document_type, writer, document);
}

int ncfg_document_write(const ncfg_document_t *document, ncfg_buf_t *buf, char *err,
    size_t err_size)
{
	ncfg_json_writer_t writer;

	if (!document || !buf) {
		ncfg_error_set(err, err_size, "no document to write");
		return 0;
	}
	ncfg_json_write_init(&writer, buf);
	ncfg_json_write_object_begin(&writer);
	ncfg_document_write_members(&writer, document);
	ncfg_json_write_object_end(&writer);
	if (!ncfg_json_write_done(&writer)) {
		const char *why = ncfg_json_write_failure(&writer);

		ncfg_error_set(err, err_size, "the document could not be written: %s",
		    why ? why : "it did not fit");
		return 0;
	}
	return 1;
}

/*
 * THE CANONICAL ENCODING IS LAID OUT, AND THAT IS NOT A PRESENTATION CHOICE.
 *
 * `ncfg_daemon_document_hash` is a sha256 over exactly these bytes, and the
 * hash is a document's identity -- what `confirm` compares to tell "the same
 * configuration" from "a different one", what a revert names, and what
 * survives in `/run` across a restart. So the layout is part of the wire
 * format rather than a matter of taste, and a program that writes the same
 * document differently computes a different identity for it.
 *
 * The Rust's `to_json_canonical` is `serde_json::to_string_pretty`. This wrote
 * compact, so the two programs disagreed about the identity of every
 * configuration -- measured on the same one-interface config, the same parsed
 * content and the same key order, differing only in whitespace, and therefore
 * in every hash taken over it. A C daemon taking over from the Rust one would
 * have read the confirm window's `document` and found it did not match the
 * configuration it had just compiled from the same file.
 *
 * Written compact and laid out afterwards rather than by a second writer,
 * which is what keeps one encoder authoritative about the content: the layout
 * pass moves whitespace and cannot move a field.
 */
int ncfg_document_write_canonical(ncfg_document_t *document, ncfg_buf_t *buf, char *err,
    size_t err_size)
{
	ncfg_buf_t compact;

	if (!document || !buf) {
		ncfg_error_set(err, err_size, "no document to write");
		return 0;
	}
	ncfg_document_canonicalize(document);
	if (!ncfg_document_validate(document, err, err_size)) {
		return 0;
	}
	ncfg_buf_init(&compact, 0);
	if (!ncfg_document_write(document, &compact, err, err_size)) {
		ncfg_buf_free(&compact);
		return 0;
	}
	if (!ncfg_json_pretty(ncfg_buf_text(&compact), buf)) {
		ncfg_error_set(err, err_size, "the document could not be laid out");
		ncfg_buf_free(&compact);
		return 0;
	}
	ncfg_buf_free(&compact);
	return 1;
}

/* ethtool(8)'s letters, by `WAKE_*` bit. */
static const char wol_letters[] = "pumbag";

int ncfg_wol_modes(const char *text, uint32_t *modes)
{
	const char *letter;

	*modes = 0;
	if (!text || text[0] == '\0') {
		return 0;
	}
	if (strcmp(text, "off") == 0 || strcmp(text, "d") == 0) {
		return 1;
	}
	for (; *text; text++) {
		letter = strchr(wol_letters, *text);
		if (!letter) {
			*modes = 0;
			return 0;
		}
		*modes |= 1u << (unsigned)(letter - wol_letters);
	}
	return 1;
}

void ncfg_wol_text(uint32_t modes, char *out, size_t size)
{
	size_t at;
	size_t used = 0;

	if (size < 4u) {
		if (size) {
			out[0] = '\0';
		}
		return;
	}
	for (at = 0; wol_letters[at] && used + 1u < size; at++) {
		if (modes & (1u << at)) {
			out[used++] = wol_letters[at];
		}
	}
	if (used == 0u) {
		(void)memcpy(out, "off", 4u);
		return;
	}
	out[used] = '\0';
}

int ncfg_principal_set_default(ncfg_principal_t *principal)
{
	char *name = malloc(sizeof(NCFG_DEFAULT_GROUP));

	if (!principal || !name) {
		free(name);
		return 0;
	}
	memcpy(name, NCFG_DEFAULT_GROUP, sizeof(NCFG_DEFAULT_GROUP));
	free(principal->name);
	principal->kind = NCFG_PRINCIPAL_GROUP;
	principal->name = name;
	return 1;
}

int ncfg_principal_is_default(const ncfg_principal_t *principal)
{
	return principal && principal->kind == NCFG_PRINCIPAL_GROUP && principal->name &&
	    strcmp(principal->name, NCFG_DEFAULT_GROUP) == 0;
}

int ncfg_control_set_default(ncfg_control_t *control)
{
	if (!control || !ncfg_principal_set_default(&control->view) ||
	    !ncfg_principal_set_default(&control->laptop)) {
		return 0;
	}
	free(control->root.name);
	control->root.name = NULL;
	control->root.kind = NCFG_PRINCIPAL_ROOT;
	return 1;
}

int ncfg_control_is_default(const ncfg_control_t *control)
{
	return control && ncfg_principal_is_default(&control->view) &&
	    ncfg_principal_is_default(&control->laptop) &&
	    control->root.kind == NCFG_PRINCIPAL_ROOT && control->user_count == 0u;
}

const ncfg_grant_t *ncfg_control_grant(const ncfg_control_t *control, const char *user)
{
	size_t i;

	if (!control || !user) {
		return NULL;
	}
	for (i = 0; i < control->user_count; i++) {
		if (control->users[i].user && strcmp(control->users[i].user, user) == 0) {
			return &control->users[i];
		}
	}
	return NULL;
}

int ncfg_grant_user_valid(const char *name)
{
	size_t i;

	if (!name || name[0] == '\0' || name[0] == '-' || strlen(name) > 32u) {
		return 0;
	}
	for (i = 0; name[i]; i++) {
		const char c = name[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		    c == '.' || c == '_' || c == '-')) {
			return 0;
		}
	}
	return 1;
}

const char *ncfg_grant_tier_word(int tier)
{
	if (tier < 0 || (size_t)tier >= COUNT_OF(grant_tier_words)) {
		return NULL;
	}
	return grant_tier_words[tier];
}

int ncfg_grant_tier_of_word(const char *word)
{
	size_t i;

	if (!word) {
		return -1;
	}
	/* `root` was the top tier's word from 0327 until 0347. */
	if (strcmp(word, "root") == 0) {
		return NCFG_GRANT_ADMIN;
	}
	for (i = 0; i < COUNT_OF(grant_tier_words); i++) {
		if (strcmp(word, grant_tier_words[i]) == 0) {
			return (int)i;
		}
	}
	return -1;
}
