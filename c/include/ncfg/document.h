/*
 * document.h -- the desired-state document, which is what netcfgd is about.
 *
 * This is `crates/netcfgd-model` in C: the one artifact every other part of
 * the program hangs off. A compiler produces it, a planner reads it against
 * what the machine actually looks like, a daemon writes it to `/run`, and a
 * client reads it back. Nothing here does I/O, touches hardware or reads a
 * clock, because the planner's testability depends on the whole path from
 * config text to action list being a function (`project.md` section 5).
 *
 * THREE INVARIANTS, ENFORCED RATHER THAN DOCUMENTED
 *
 *   * **Determinism.** One logical document has exactly one byte sequence.
 *     Every list sorts by a key the schema names, member order is declaration
 *     order, and there are no floats and no unordered maps anywhere in these
 *     types. `ncfg_document_canonicalize` is the sorting half.
 *   * **No silent field-dropping.** A member this build does not know is
 *     **refused, and named**. See below; it is the rule most likely to be
 *     softened by somebody in a hurry, and softening it is the defect.
 *   * **No secret material.** A secret appears only as `ncfg_secret_ref_t`
 *     and a delegated prefix only as `ncfg_prefix_ref_t`. Neither type can
 *     hold a value, which is what makes a document safe to write to `/run`.
 *
 * DENY UNKNOWN FIELDS, AND WHY IT IS NOT MERELY STRICTNESS
 *
 *   `#[serde(deny_unknown_fields)]` is on every struct in the Rust, and
 *   `ncfg_document_read` reproduces it: a document carrying a member this
 *   build does not understand is rejected whole, with the member named and
 *   the block it was in named. `project.md` section 2 has the argument --
 *   **a consumer acting on something it only half read is worse than one that
 *   refuses.** A document is written by a newer netcfgd and read by an older
 *   one all the time, and the older one silently dropping the field that says
 *   "this interface is guarded" would take down the link the operator said
 *   not to touch. Refusing is legible; half-reading is not.
 *
 *   The same rule is why a spelling here is read out of the Rust rather than
 *   remembered. Two document spellings in this file are not what a config
 *   author writes: an interface kind is `wire_guard` and `open_vpn` in JSON,
 *   because serde's `rename_all = "snake_case"` split the Rust variant names
 *   -- and the configuration language spells the same two `wireguard` and
 *   `openvpn`. That mismatch has already cost this project twice, compiling a
 *   block with the feature silently missing, and it is preserved here rather
 *   than tidied because the witness carries it and a document that arrived
 *   from the Rust is the thing being read.
 *
 * OWNERSHIP
 *
 *   **One `ncfg_document_free` frees the tree**, and freeing something never
 *   filled in is nothing. Rust had ownership in the type system; here it is a
 *   rule, so it is written down and tested rather than assumed.
 *
 *   **A list is a counted array**, a `T *` beside a `size_t`, not a linked
 *   list. Every list in this model is built once, sorted, and then walked --
 *   sorting is half of what canonicalisation *is* -- and a linked list makes
 *   the operation the document's determinism rests on into the awkward one.
 *
 *   **A tagged union carries every arm rather than a C union**, and is freed
 *   without consulting its tag. The arms are small, the waste is a few dozen
 *   bytes per entry, and what it buys is that the free walk cannot go wrong
 *   when a variant is added: a union has to be freed by tag, and a tag added
 *   to the enum and missed in the free is a leak nothing reports.
 *
 * TWO REPRESENTATION CHOICES THAT LOOK ODD AND ARE DELIBERATE
 *
 *   * **Every number is `int64_t`,** whatever width the Rust gave it. The
 *     range is checked on the way in, against the Rust's own type -- a `u16`
 *     port refuses 70000 and says so -- so nothing is lost but the storage is
 *     uniform, which is what lets one table-driven reader serve fifty
 *     structs. A `uint8_t` field read through a generic reader is a cast per
 *     field, and a cast per field is where a truncation hides.
 *   * **Every closed-set field is `int`,** holding one of the enum constants
 *     beside it. Same reason: the reader stores through an `int *`, and an
 *     `enum` in C has an implementation-defined underlying type that need not
 *     be `int`. Compare against the constants; they are the values.
 */
#ifndef NCFG_DOCUMENT_H
#define NCFG_DOCUMENT_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/buf.h"
#include "ncfg/json_write.h"
#include "ncfg/value.h"

/* ------------------------------------------------------------------------ *
 * The two optional scalars
 *
 * Rust has `Option<u32>` and `Option<bool>`; C has a value and a flag. Absent
 * and zero are different answers throughout this model -- `suppress_prefixlength
 * = 0` is the whole `ip rule` trick and is not the same as no suppression, and
 * `forwarding = false` is "netcfgd requires this off" while absent is "netcfgd
 * does not manage it".
 * ------------------------------------------------------------------------ */

typedef struct {
	int     has;
	int64_t value;
} ncfg_optint_t;

typedef struct {
	int has;
	int value;
} ncfg_optbool_t;

/* ------------------------------------------------------------------------ *
 * The schema version
 * ------------------------------------------------------------------------ */

/*
 * The schema version this build produces and accepts.
 *
 * **Pinned until netcfgd ships, deliberately** (decision 0038): versioning is
 * a promise to consumers and before a release there are none. A differing
 * `major` is a hard refusal -- see `ncfg_document_validate`. A higher `minor`
 * is left to the unknown-member rule, because a newer minor that happens to
 * use no new member is genuinely readable.
 */
#define NCFG_SCHEMA_MAJOR 1
#define NCFG_SCHEMA_MINOR 1

typedef struct {
	int64_t major;
	int64_t minor;
} ncfg_version_t;

/* ------------------------------------------------------------------------ *
 * Secrets, and the indirection a delegated prefix arrives through
 * ------------------------------------------------------------------------ */

/* Where a secret is stored. `secret.rs`, `SecretProvider`. */
typedef enum {
	NCFG_SECRET_PROVIDER_FILE,
	NCFG_SECRET_PROVIDER_KEYRING,
	NCFG_SECRET_PROVIDER_PASS,
	NCFG_SECRET_PROVIDER_EXEC,
	/* A value the estate holds for this host (10.709): a setting in fuzznet,
	 * sealed to a group's members where it is a group's secret. */
	NCFG_SECRET_PROVIDER_ESTATE
} ncfg_secret_provider_t;

/* A provider's word, "file" or "pass", and back (-1 for none): the one table,
 * document.c's, for an op that carries a reference as "provider:name". */
const char *ncfg_secret_provider_word(int provider);
int         ncfg_secret_provider_from_word(const char *word, size_t length);

/*
 * A reference to secret material, **never the material itself**.
 *
 * The document is written to `/run`, read by adapters and may eventually be
 * transmitted. Making the type incapable of carrying a passphrase closes that
 * door structurally rather than by policy -- the same reasoning that makes a
 * hook a path rather than inline shell.
 */
typedef struct {
	int   provider; /* ncfg_secret_provider_t */
	char *name;     /* provider-scoped */
} ncfg_secret_ref_t;

/*
 * A reference to a prefix another interface obtains by delegation.
 *
 * The prefix is not known until a lease arrives, so the document carries the
 * reference and never the value: a document embedding a runtime value would
 * stop being a pure function of the config files, and two compiles of one
 * config would differ (`doc/decision/0009`).
 */
/*
 * The longest delegation source the configuration language can carry.
 *
 * A buffer size in `lower_address.c` and `lower_interface.c` until it was two
 * buffer sizes and a silent truncation: `@pd:` with 64 characters and `@pd:`
 * with 70 both became the same 63, so two configurations asking for different
 * delegations compiled to one document. Both refuse now, and the renderer needs
 * the same number to know what it cannot write back.
 */
#define NCFG_DELEGATION_SOURCE_MAX 63

typedef struct {
	char   *source; /* interface whose delegation supplies it; its first prefix */
	int64_t subnet; /* sub-prefix selector; u16 */
} ncfg_prefix_ref_t;

/* ------------------------------------------------------------------------ *
 * Addressing sources
 * ------------------------------------------------------------------------ */

/* IPv6 privacy address handling. */
typedef enum {
	NCFG_SLAAC_PRIVACY_NONE,
	NCFG_SLAAC_PRIVACY_PREFER_TEMPORARY
} ncfg_slaac_privacy_t;

/* A statically configured address. */
typedef struct {
	char         *address; /* CIDR, `192.168.1.10/24` */
	char         *peer;    /* point-to-point peer */
	ncfg_optint_t preferred_lifetime;
	ncfg_optint_t valid_lifetime;
} ncfg_static_t;

/* An address derived from a delegated prefix. */
typedef struct {
	ncfg_prefix_ref_t prefix;
	char             *suffix; /* host part and length, `::1/64` */
} ncfg_delegated_t;

/* A request for a delegated prefix. */
typedef struct {
	char         *hint;
	ncfg_optint_t length;
} ncfg_pd_request_t;

/*
 * A DHCPv6 lease, optionally including prefix delegation.
 *
 * A DHCPv4 lease has no struct at all: what a client sends (a hostname, a
 * client id, the options it asks for) is said in the operator's own
 * `dhcpcd.conf`, which the client is started on, and which client runs is
 * what is installed. The fields that once said those things were never read
 * and were removed by 0339; so were this one's `mode` and `rapid_commit`.
 */
typedef struct {
	ncfg_pd_request_t *prefix_delegation; /* NULL where none is asked for */
} ncfg_dhcp6_t;

/* Stateless address autoconfiguration. */
typedef struct {
	int privacy; /* ncfg_slaac_privacy_t */
} ncfg_slaac_t;

/*
 * One way an interface acquires addresses.
 *
 * The list of these is a **composition, not a set of alternatives** -- dual
 * stack alone requires it. Order is significant for exactly two things,
 * default route metrics and DNS merge precedence, and is not an execution
 * sequence (`doc/decision/0006`).
 *
 * `reported` carries no payload here, where the Rust has a field-less struct
 * so that the first thing worth configuring becomes a field rather than a
 * second variant. `link_local` has none either: IPv4 link-local coexists with
 * routable addresses rather than being a fallback, because a timeout-triggered
 * fallback would be state hidden in the reconciler that no config explains.
 */
typedef enum {
	NCFG_ADDRESS_SOURCE_STATIC,
	NCFG_ADDRESS_SOURCE_DELEGATED,
	NCFG_ADDRESS_SOURCE_DHCP4,
	NCFG_ADDRESS_SOURCE_DHCP6,
	NCFG_ADDRESS_SOURCE_SLAAC,
	NCFG_ADDRESS_SOURCE_LINK_LOCAL,
	NCFG_ADDRESS_SOURCE_REPORTED
} ncfg_address_source_kind_t;

typedef struct {
	int              kind; /* ncfg_address_source_kind_t */
	ncfg_static_t    static_address;
	ncfg_delegated_t delegated;
	ncfg_dhcp6_t     dhcp6;
	ncfg_slaac_t     slaac;
} ncfg_address_source_t;

/* The word `AddressSource::kind_name` returns, and what the multiplicity
 * check reports. NULL outside the set. */
const char *ncfg_address_source_kind_name(int kind);

/*
 * Whether at most one of this kind may appear on one interface.
 *
 * Two DHCP clients on one link is always a bug, so it is refused at compile
 * time rather than raced at runtime. Any number of `static` and `delegated`
 * entries is legitimate.
 */
int ncfg_address_source_is_singleton(int kind);

/* ------------------------------------------------------------------------ *
 * Routes and hooks
 * ------------------------------------------------------------------------ */

/* The `rtm_protocol` netcfgd stamps on every route it installs. 110 sits mid
 * gap in the largest unallocated run in `linux/rtnetlink.h`; anything without
 * it is somebody else's object (`doc/decision/0002`). */
#define NCFG_ROUTE_PROTO 110

/* `RT_TABLE_MAIN`: the table a route goes into when the config names none.
 * The kernel always reports a table, so an absent `table` here and a reported
 * 254 are the same table, and anything comparing the two normalises through
 * this or every unqualified route looks absent and is reinstalled. */
#define NCFG_ROUTE_MAIN_TABLE 254

typedef struct {
	char         *destination; /* CIDR, or `default` */
	char         *via;         /* next hop; an address, never a prefix */
	ncfg_optint_t metric;
	ncfg_optint_t table;
	char         *src; /* preferred source address */
	/* Next hop is on-link though no address covers it. Exempts this route
	 * from the ordering rule that puts `addr.add` before `route.add`. */
	int           onlink;
	/* Never in a document: a route netcfgd installs always carries
	 * NCFG_ROUTE_PROTO, which is how it knows the route is its own (0002).
	 * The planner sets it on a route it removes, to the protocol the kernel
	 * reported, so the delete names the route that is there (0339). */
	ncfg_optint_t proto;
} ncfg_route_t;

/*
 * A reference to a hook script on disk.
 *
 * The DSL lets an author write inline shell in a `post_up { ... }` block; the
 * compiler materialises those into files and the document carries only this.
 * **A document that could carry shell would be remote code execution with
 * extra steps**, and this closes that structurally rather than by policy.
 */
typedef struct {
	int           phase; /* ncfg_hook_phase_t, from value.h */
	char         *path;  /* absolute; `validate` refuses anything else */
	char         *sha256; /* content hash, so drift can notice a changed hook */
	/* A hook runs as the daemon's own user, which is root, and is stopped at
	 * NCFG_HOOK_DEFAULT_TIMEOUT_SECONDS. The `run_as` and `timeout` that once
	 * sat here could not be set and were removed by 0339. */
} ncfg_hook_ref_t;

/* ------------------------------------------------------------------------ *
 * DNS
 * ------------------------------------------------------------------------ */

/*
 * A mode. A struct of one member because it once also carried the command of
 * an `exec` mode, which 0339 removed; every supported resolver has its own.
 */
typedef struct {
	int mode; /* ncfg_dns_mode_t, from value.h */
} ncfg_dns_mode_value_t;

typedef struct {
	char         *addr; /* an address, never a prefix */
	ncfg_optint_t port;
	char         *sni; /* name to expect in the certificate, for TLS */
} ncfg_dns_server_t;

/*
 * A suffix whose queries route to this scope's servers.
 *
 * Kept separate from `search`, which is suffix completion. resolved spells
 * both as one list distinguished by a `~`; that is an accident of its config
 * format, a reliable source of confusion, and only one of the two is
 * universally supported.
 */
typedef struct {
	char *suffix; /* or `"."` for the catch-all scope */
	int   exclusive;
} ncfg_routing_domain_t;

typedef enum {
	NCFG_DNSSEC_NO,
	NCFG_DNSSEC_ALLOW,
	NCFG_DNSSEC_YES
} ncfg_dnssec_t;

typedef enum {
	NCFG_DNS_TRANSPORT_PLAIN,
	NCFG_DNS_TRANSPORT_TLS,
	NCFG_DNS_TRANSPORT_HTTPS
} ncfg_dns_transport_t;

/*
 * One DNS scope: an interface's, a network's, or the host-wide fallback.
 *
 * A per-interface policy is a scope in its own right and is never merged into
 * one global server list at compile time, because doing so destroys the
 * per-link structure at the earliest and least recoverable moment
 * (`doc/decision/0007`).
 */
typedef struct {
	ncfg_dns_mode_value_t  mode;
	ncfg_dns_server_t     *servers;
	size_t                 server_count;
	char                 **search; /* author-ordered; see canonicalize */
	size_t                 search_count;
	ncfg_routing_domain_t *domains;
	size_t                 domain_count;
	char                 **options; /* author-ordered */
	size_t                 option_count;
	ncfg_optint_t          dnssec;    /* ncfg_dnssec_t where `has` */
	ncfg_optint_t          transport; /* ncfg_dns_transport_t where `has` */
} ncfg_dns_policy_t;

/* Whether `name` can be a DNS server's TLS name: a host name, letters, digits,
 * dots and hyphens, 1 to 253 of them. The language and the document ask the
 * same question, so a document's name always writes back (0339). */
int ncfg_dns_sni_valid(const char *name);

/* Whether this scope asks for anything a flat mode cannot deliver. */
int ncfg_dns_policy_needs_routing(const ncfg_dns_policy_t *policy);

/* Whether this mode can express per-domain query routing. `resolv.conf`
 * cannot: its `search` line is suffix completion, not routing. A config that
 * asks a flat mode for routing domains is an error rather than something to
 * flatten, because flattening sends internal queries to a public resolver. */
int ncfg_dns_mode_can_route(int mode);

/* ------------------------------------------------------------------------ *
 * Link security
 * ------------------------------------------------------------------------ */

typedef enum {
	NCFG_EAP_METHOD_PEAP,
	NCFG_EAP_METHOD_TTLS,
	NCFG_EAP_METHOD_TLS,
	NCFG_EAP_METHOD_PWD
} ncfg_eap_method_t;

/*
 * Where a certificate or key comes from, and **the difference is who has to
 * be able to read the file.**
 *
 * `path` names a file already on this machine, which is an instruction to open
 * it *as root*; a caller who is not root cannot send one. `stored` names
 * content netcfgd already holds, put there by a client that cannot write
 * system files (0127), so it grants nothing the caller did not already give --
 * which is what makes an enterprise network reachable from a desktop client.
 */
typedef enum {
	NCFG_CERT_SOURCE_PATH,
	NCFG_CERT_SOURCE_STORED
} ncfg_cert_source_kind_t;

typedef struct {
	int               has;
	int               kind; /* ncfg_cert_source_kind_t */
	char             *path;
	ncfg_secret_ref_t stored;
} ncfg_cert_source_t;

/*
 * An 802.1X supplicant configuration.
 *
 * Top-level rather than nested under wifi security, because 802.1X is
 * port-based access control that predates its use on radios and is ordinary on
 * wired campus networks (`doc/decision/0008`). Nesting it under an SSID
 * profile made the wired case inexpressible.
 */
typedef struct {
	int   method; /* ncfg_eap_method_t */
	char *identity;
	char *anonymous_identity;
	/* NULL where the method uses no password. */
	ncfg_secret_ref_t *password;
	/*
	 * Which server name the certificate must carry.
	 *
	 * **`ca_cert` alone answers "who signed this", not "who is this".** It
	 * accepts any certificate the pinned issuer signed, which is right when
	 * the issuer is the organisation's own CA and nearly worthless when it is
	 * a public one -- and a commercial certificate on a RADIUS server is
	 * ordinary. Decision 0206.
	 */
	char              *domain_suffix_match;
	ncfg_cert_source_t ca_cert;
	ncfg_cert_source_t client_cert;
	ncfg_cert_source_t private_key;
	char              *phase2;
} ncfg_eap_config_t;

/* WPA protocol generation for a pre-shared key network. */
typedef enum {
	NCFG_PSK_PROTO_WPA2,
	NCFG_PSK_PROTO_WPA3,
	NCFG_PSK_PROTO_WPA2_WPA3
} ncfg_psk_proto_t;

typedef struct {
	ncfg_secret_ref_t passphrase;
	int               proto; /* ncfg_psk_proto_t */
} ncfg_psk_config_t;

/*
 * How a wifi network is secured. Wifi only: a wired port carries an
 * `ncfg_eap_config_t` directly on its interface, so that `psk` and `owe` are
 * not reachable where they mean nothing -- a type that cannot express the
 * wrong thing beats a rule that rejects it.
 */
typedef enum {
	NCFG_SECURITY_OPEN,
	NCFG_SECURITY_PSK,
	NCFG_SECURITY_EAP,
	NCFG_SECURITY_OWE,
	/* An access point's only: WPA2/WPA3-Enterprise, each station's login
	 * checked by the RADIUS server in `radius`. Never a station's -- a
	 * station's 802.1X is `eap`, the other end of the same exchange. */
	NCFG_SECURITY_RADIUS,
	/* An access point's only, the same exchange as `radius` with the server
	 * on this host: netcfgd runs FreeRADIUS beside hostapd, which ends the
	 * TLS here, and fuzznet's estate logins decide (10.954). */
	NCFG_SECURITY_LOGIN
} ncfg_security_kind_t;

/* RADIUS's standard authentication port (RFC 2865). */
#define NCFG_RADIUS_PORT 1812

/*
 * The RADIUS server an 802.1X access point asks (project.md 10.947): an IP
 * address, since hostapd takes no name, the port, absent for 1812, and the
 * secret the access point and the server share, from the secret store.
 *
 * **Host-private** (`scope.c`): where an access point sends its logins is
 * the machine's own choice -- a site's server, or netcfgd beside it -- so
 * each node's own document says it, and an estate-wide access point that
 * reaches a node with no `radius` of its own names no security there and is
 * refused rather than offered open.
 */
/*
 * A VLAN the RADIUS server may put a station in, and the bridge its traffic
 * goes to (10.949). hostapd, told by `vlan_file`, makes an interface for the
 * VLAN on the radio -- `wlan0.10` -- and adds it to the bridge, so the station
 * is on the bridge's segment: its addressing and its zone are the bridge's
 * `interface` block's. The bridge is one this document declares.
 */
typedef struct {
	int64_t id;     /* 1..4094, the sorting key */
	char   *bridge;
} ncfg_radius_vlan_t;

/* The highest VLAN id, 802.1Q's 4095 being reserved. */
#define NCFG_RADIUS_VLAN_MAX 4094

typedef struct {
	char               *server;
	ncfg_optint_t       port;
	ncfg_secret_ref_t   secret;
	/* Empty is no VLANs: every station on the radio, whatever the server
	 * says. Sorted by id. */
	ncfg_radius_vlan_t *vlans;
	size_t              vlan_count;
	/* `login`'s alone (10.954), where `server`, `port` and `secret` are
	 * netcfgd's own: the PEM FreeRADIUS proves this host with, its private
	 * key and certificate chain in one stored secret. */
	ncfg_secret_ref_t   certificate;
	/* And NULL, or the CA that signs the certificates people's devices log
	 * in with: naming one is what lets a device use one at all. Stored as
	 * well, though nothing in it is secret, so that no path is opened as
	 * root on a document's word. */
	ncfg_secret_ref_t  *client_ca;
} ncfg_radius_config_t;


typedef struct {
	int                  kind; /* ncfg_security_kind_t */
	ncfg_psk_config_t    psk;
	ncfg_eap_config_t    eap;
	ncfg_radius_config_t radius;
} ncfg_security_t;

/* 1 for an access point whose stations each log in by 802.1X, asking a
 * RADIUS server: `radius`'s, or `login`'s on this host. */
int ncfg_security_is_enterprise(const ncfg_security_t *security);

/*
 * The loopback port a `login` access point's FreeRADIUS answers on, from
 * the radio's name alone, so a document, a running hostapd and the plan
 * agree on it without a file between them: 18200 to 19199.
 */
unsigned ncfg_login_port(const char *device);

/*
 * What an *observation* says when it cannot tell which of these it is.
 *
 * **Not a fifth member**, and that is the point of it being a constant: the
 * enum above is the document's, every walk over it is exhaustive, and a value
 * meaning "unknown" would have to be answered in places a document can never
 * carry one. Not knowing belongs to the other side -- a scan row whose flags
 * nothing has parsed, a supplicant that answered without a `key_mgmt` -- and
 * `ncfg_wifi_network_for` takes it to mean *order these candidates by name
 * alone*, which is what it did before it could be told.
 */
#define NCFG_WIFI_SECURITY_UNSTATED (-1)

/* ------------------------------------------------------------------------ *
 * What a device is, and therefore what netcfgd creates
 * ------------------------------------------------------------------------ */

typedef enum {
	NCFG_VLAN_PROTOCOL_DOT1Q,
	NCFG_VLAN_PROTOCOL_DOT1AD
} ncfg_vlan_protocol_t;

/*
 * How a bond distributes traffic.
 *
 * A closed set rather than the string it used to be: a string accepts
 * `active_backup` and `activebackup` and `ActiveBackup`, all of which the
 * kernel rejects at apply time -- so the config compiles, the plan looks
 * right, and the failure arrives with the interface half-built. The spellings
 * are `iproute2`'s, which is why they are the one kebab-and-digits set here.
 */
typedef enum {
	NCFG_BOND_MODE_BALANCE_RR,
	NCFG_BOND_MODE_ACTIVE_BACKUP,
	NCFG_BOND_MODE_BALANCE_XOR,
	NCFG_BOND_MODE_BROADCAST,
	NCFG_BOND_MODE_IEEE_8023AD,
	NCFG_BOND_MODE_BALANCE_TLB,
	NCFG_BOND_MODE_BALANCE_ALB
} ncfg_bond_mode_t;

typedef enum {
	NCFG_MACVLAN_MODE_PRIVATE,
	NCFG_MACVLAN_MODE_VEPA,
	NCFG_MACVLAN_MODE_BRIDGE,
	NCFG_MACVLAN_MODE_PASSTHRU
} ncfg_macvlan_mode_t;

/* One variant per kernel link kind and one model type for all of them: they
 * take the same parameters and differ only in the name sent to the kernel. */
typedef enum {
	NCFG_TUNNEL_KIND_GRE,
	NCFG_TUNNEL_KIND_GRETAP,
	NCFG_TUNNEL_KIND_IP6GRE,
	NCFG_TUNNEL_KIND_IPIP,
	NCFG_TUNNEL_KIND_SIT,
	NCFG_TUNNEL_KIND_IP6TNL,
	NCFG_TUNNEL_KIND_GENEVE
} ncfg_tunnel_kind_t;

typedef enum {
	NCFG_TUN_MODE_TUN,
	NCFG_TUN_MODE_TAP
} ncfg_tun_mode_t;

typedef struct {
	char  **members;
	size_t  member_count;
	int     stp;
	ncfg_optint_t forward_delay;
	ncfg_optint_t hello_time;
	/* How long a port keeps the root's word once it stops coming: classic
	 * spanning tree's wait before it unblocks around a failure a box did
	 * not see itself (10.889). 6 to 40 seconds, as the kernel takes it. */
	ncfg_optint_t max_age;
	ncfg_optint_t ageing_time;
	ncfg_optint_t priority;
	/* Off by default, as in the kernel. Never inferred from the presence of
	 * VLAN interfaces elsewhere: a bridge quietly becoming VLAN-aware would
	 * drop untagged traffic that used to pass. */
	int     vlan_filtering;
} ncfg_bridge_config_t;

typedef struct {
	char        **members;
	size_t        member_count;
	int           mode; /* ncfg_bond_mode_t */
	ncfg_optint_t miimon;
	/* The member used whenever it has link, in the modes that have one in
	 * use (active-backup, balance-tlb, balance-alb): the cable of a laptop
	 * whose wifi is the other member (10.1039). NULL for none. */
	char         *primary;
} ncfg_bond_config_t;

/*
 * The largest 802.1Q VLAN id a device may carry.
 *
 * **Twelve bits, and 4095 of those is reserved.** 802.1Q gives the VID twelve
 * bits; 4095 is reserved for implementation use, and Linux spells that
 * `VLAN_VID_MASK` and refuses anything not below it -- so a vlan device takes
 * 0 through 4094 and nothing above.
 *
 * **Here rather than at either user, because there were two bounds and one of
 * them was not a bound.** `lower_kind.c` narrowed the id to 65535 while its own
 * diagnostic said "between 0 and 4095": the 65535 was a faithful port of the
 * Rust's `u16::try_from`, which is the width of a C short and not a fact about
 * VLANs, so ids from 4095 up compiled and were handed to a kernel that refuses
 * them with an errno rather than a name. The renderer needs the same number to
 * know what it cannot write back, and two copies of a bound is how this one
 * came to disagree with itself.
 *
 * **The per-port bridge VLAN is stricter on purpose and must stay so.** A VLAN
 * on a bridge port is 1 to 4094, because 0 is not a VLAN to put on a port;
 * `ncfg_lower_bridge_vlans` enforces that and says why. A vlan DEVICE of id 0
 * is a different thing, and one the kernel accepts, so this bound is the
 * kernel's and not that one.
 */
#define NCFG_VLAN_ID_MAX 4094

/*
 * The smallest VLAN id a BRIDGE PORT may carry, which is not the smallest a
 * vlan device may: 0 is not a VLAN to put on a port, and the kernel refuses it
 * with an errno rather than a name. `NCFG_VLAN_ID_MAX` above says why the two
 * bounds differ and must stay differing; this is the half that differs.
 */
#define NCFG_BRIDGE_VLAN_ID_MIN 1

typedef struct {
	char   *parent;
	int64_t id;
	int     protocol; /* ncfg_vlan_protocol_t */
} ncfg_vlan_config_t;

typedef struct {
	int64_t       id; /* VNI */
	/* Optional, and the difference matters: without it the kernel routes the
	 * outer packets itself, which is usually what is wanted on a host with one
	 * uplink and never what is wanted on a host with several. */
	char         *parent;
	char         *local;
	char         *remote;
	ncfg_optint_t port;
} ncfg_vxlan_config_t;

/* A Curve25519 key: 32 octets, and the 44 characters of base64 one is written
 * as -- 32 is not a multiple of three, which is where the single `=` comes
 * from. */
#define NCFG_KEY_LEN 32u
#define NCFG_KEY_TEXT_LEN 44u

/*
 * The 32 octets a key's base64 spells, into `out`.
 *
 * The one decoder, public because a private key arrives as *text* from
 * `secrets.h` while a public key arrives as *JSON* from the document, and two
 * base64 readers of one format is how the two halves of one program come to
 * disagree about a key -- which is exactly what `public_key`'s comment below
 * says the octets exist to prevent.
 *
 * `length` is the text's, not counting a terminator. **The refusal never
 * quotes the value**: a private key that failed to parse is still a private
 * key, so the sentence names the offending character or the length and
 * nothing else. `out` is zeroed on a refusal rather than left half decoded.
 */
int ncfg_key_parse(const char *text, size_t length, unsigned char out[NCFG_KEY_LEN], char *err,
    size_t err_size);

/* The 44 characters and a NUL that `ncfg_key_render` writes. */
#define NCFG_KEY_TEXT_SIZE (NCFG_KEY_TEXT_LEN + 1u)

/*
 * The base64 a key's 32 octets spell, into `out`.
 *
 * **`ncfg_key_parse`'s other half, and published for its reason.** That
 * function's comment says two base64 *readers* of one format is how the halves
 * of one program come to disagree about a key; two writers is the same hazard
 * pointed the other way, and there were already two -- `document.c` and
 * `observed.c` each spelled the encoder out, identically, and a third was
 * about to be written for the record an executor leaves under `/run`. A record
 * written in one spelling and read in another is a key that never compares
 * equal to itself.
 *
 * **The low two bits of the last character are cleared**, which is what makes
 * the round trip canonical: a key that sets them is still a valid key and `wg`
 * emits them, so the decoder ignores them and this renders the form that does
 * not. Two spellings in, one spelling out.
 *
 * `out_size` is `NCFG_KEY_TEXT_SIZE` or more. 1 with the text; 0 with a
 * sentence where it would not fit, which **never quotes the key**, and `out`
 * emptied rather than left as it was -- `ncfg_key_parse`'s rule on a refusal,
 * and what lets a caller holding a buffer that cannot be too small discard the
 * status without ever reading an uninitialised one.
 */
int ncfg_key_render(const unsigned char key[NCFG_KEY_LEN], char *out, size_t out_size,
    char *err, size_t err_size);

typedef struct {
	char             *name; /* local label, and the sorting key */
	/*
	 * The peer's public key, as 32 octets.
	 *
	 * Held as octets and re-rendered rather than kept as text, because base64
	 * has more than one spelling of one key -- the final character carries
	 * four significant bits -- and two spellings must compare equal for a plan
	 * to tell "unchanged" from "different".
	 */
	unsigned char     public_key[NCFG_KEY_LEN];
	ncfg_secret_ref_t *preshared_key;
	char             *endpoint;
	char            **allowed_ips;
	size_t            allowed_ip_count;
	ncfg_optint_t     keepalive;
} ncfg_wg_peer_t;

typedef struct {
	ncfg_secret_ref_t private_key;
	ncfg_optint_t     listen_port;
	ncfg_optint_t     fwmark;
	ncfg_wg_peer_t   *peers;
	size_t            peer_count;
} ncfg_wireguard_config_t;

/*
 * An OpenVPN tunnel: **a path to the operator's `.ovpn`, not a rendering of
 * one.** Decision 0046 has the number behind that -- `openvpn --help` lists
 * 253 top-level options -- so netcfgd expressing the surface would be a second
 * OpenVPN configuration language permanently behind the first.
 */
typedef struct {
	/* An absolute path, passed to `openvpn --config` and never read, or
	 * `@secret:NAME` for a file netcfgd keeps itself (10.1157). */
	char             *config;
	char              *username;
	ncfg_secret_ref_t *password;
} ncfg_openvpn_config_t;

/*
 * A workplace's VPN, which openconnect speaks (project.md 10.1215). `protocol` is one of
 * openconnect's names, NULL for AnyConnect's. A login is a name and password, a
 * certificate, or both; `server_pin` is the digest of a server certificate no authority
 * this machine knows has signed. The certificates and the key are paths.
 */
typedef struct {
	char              *server;
	char              *protocol;
	char              *username;
	ncfg_secret_ref_t *password;
	char              *group;
	char              *server_pin;
	char              *ca_cert;
	char              *client_cert;
	char              *private_key;
} ncfg_openconnect_config_t;

/* The protocols, by openconnect's own names, one at a time; NULL past the last. */
const char *ncfg_openconnect_protocol_at(size_t at);

/* What of VPN openconnect could not be started from, as a sentence in OUT: 1 where there is
 * something, 0 where there is not. The language refuses by it and the renderer too, since a
 * document that was read and not compiled may hold what the language never lets in. */
int ncfg_openconnect_fault(const ncfg_openconnect_config_t *vpn, char *out, size_t out_size);

/* Whether a person signs in to VPN each time (10.1217): it names no password and no
 * certificate, so netcfgd has nothing to sign in by. */
int ncfg_openconnect_by_person(const ncfg_openconnect_config_t *vpn);

/* The NAME of a `config` netcfgd keeps among its secrets, or NULL for a path. */
const char *ncfg_openvpn_stored(const char *config);

typedef struct {
	char             *parent;
	char             *username;
	ncfg_secret_ref_t password;
	char             *service;
	char             *ac;
} ncfg_pppoe_config_t;

typedef struct {
	char *peer;
} ncfg_veth_config_t;

/*
 * A VRF: a routing table with an interface in front of it.
 *
 * It exists because the pre-freeze audit found a routing rule with an `l3mdev`
 * flag -- "match packets belonging to a VRF master" -- and nothing that could
 * create the master. A rule that can only ever match something the tool cannot
 * build is a field that reads as supported and is not.
 */
typedef struct {
	int64_t table;
} ncfg_vrf_config_t;

/*
 * An XFRM interface (0323). `if_id` is what binds it to its SAs: an IKE
 * daemon's connection carrying the same id in `if_id_in` and `if_id_out` sends
 * its traffic through this device, and the kernel refuses an id of 0.
 */
typedef struct {
	int64_t if_id;
	/* The account the IKE daemon runs its updown command as, given this
	 * interface's report directory (10.862, 10.863): strongSwan on Alpine
	 * runs it as `ipsec`, which cannot write in netcfgd's root-owned run
	 * directory. NULL where the updown runs as root. */
	char   *report_writer;
	/* strongSwan's names for what `ncfg tunnel up` and `down` drive
	 * (10.864): `swanctl --initiate --child <child> --ike <connection>`,
	 * and `--terminate --ike <connection>`. An IKE-only initiate brings up
	 * no child, measured, so up needs both. NULL where nobody asked. */
	char   *connection;
	char   *child;
} ncfg_xfrm_config_t;

typedef struct {
	char *parent;
	int   mode; /* ncfg_macvlan_mode_t */
} ncfg_macvlan_config_t;

typedef struct {
	/*
	 * Which encapsulation.
	 *
	 * **Named `mode` and not `kind`, which is what it wants to be called.**
	 * The kind is serialised with an internal tag named `kind`, so a variant
	 * whose inner struct also had one would produce JSON with the member twice
	 * -- which serde writes happily and refuses to read back. Found by the
	 * schema witness the moment every variant was serialised in one document.
	 */
	int           mode; /* ncfg_tunnel_kind_t */
	char         *local;
	char         *remote;
	/* Where the far end is not an address (10.1180), one of these stands in for
	 * `remote`, which is then NULL: a host name, or the interface whose DHCPv6
	 * lease names the provider's DS-Lite gateway -- a `ds-lite` tunnel's parent,
	 * where nothing else is written. Looked up when the tunnel is
	 * made and again later; what it answers is never in the document. */
	char         *remote_name;
	char         *remote_from;
	/* `mode = "ds-lite"` (RFC 6333): an `ip6tnl` carrying the provider's IPv4. */
	int           ds_lite;
	/* `map-e` (RFC 7597) or `lw4o6` (RFC 7596), or NULL: an `ip6tnl` to a provider's
	 * relay, with an IPv4 address of which only some ports are ours (10.1210). Both
	 * ends, that address and the ports are worked out of `rule`, the provider's given on
	 * paper, or else of the one the lease of `remote_from` names, and of the IPv6 prefix
	 * this machine was given: `ncfg_observed_shared_address`. */
	char         *shared;
	char         *rule;
	char         *parent;
	ncfg_optint_t ttl; /* zero means inherit from the inner packet */
	ncfg_optint_t key;
} ncfg_tunnel_config_t;

typedef struct {
	int   mode; /* ncfg_tun_mode_t */
	/* `tunnel { mode = "464xlat" }` (10.1181): the uplink whose provider has IPv6 only,
	 * by which IPv4 sent into this device goes translated. NULL for any other. */
	char *clat_uplink;
	char *owner;
	char *group;
} ncfg_tun_config_t;

/* A second interface on a radio, as a mesh point (doc/journal.md 10.687):
 * `parent` the radio's interface whose phy it is made on. What lets one radio
 * mesh and run an access point at once. */
typedef struct {
	char *parent;
} ncfg_mesh_point_config_t;

/* A radio's first interface, made on `phy` (project.md 10.748). OpenWrt patches
 * mac80211 to make none by itself, so a stock router has a phy and no `wlan0`
 * until something asks. */
typedef struct {
	char *phy;
} ncfg_radio_config_t;

/*
 * What kind of thing a device is.
 *
 * **`wire_guard` and `open_vpn` are the document's spellings**, and the
 * configuration language's are `wireguard` and `openvpn`. See the header
 * comment: this is serde's `snake_case` applied to the Rust variant names, it
 * is what the witness carries, and it is the exact pair of words this project
 * has already shipped wrong twice.
 */
typedef enum {
	NCFG_KIND_PHYSICAL,
	NCFG_KIND_BRIDGE,
	NCFG_KIND_BOND,
	NCFG_KIND_VLAN,
	NCFG_KIND_VXLAN,
	NCFG_KIND_WIREGUARD,
	NCFG_KIND_PPPOE,
	NCFG_KIND_OPENVPN,
	NCFG_KIND_DUMMY,
	NCFG_KIND_VETH,
	NCFG_KIND_VRF,
	NCFG_KIND_MACVLAN,
	NCFG_KIND_TUNNEL,
	NCFG_KIND_TUN,
	/* An intermediate functional block, which exists to be redirected to.
	 * Never written by hand: netcfgd synthesises one per interface asking for
	 * `ingress_bandwidth`, so creation, ownership and teardown all work on it
	 * without knowing what it is for. */
	NCFG_KIND_IFB,
	/* A mesh point made on a radio's phy beside its own interface (10.687):
	 * created over nl80211, not rtnetlink, so the planner creates it and
	 * never remakes it by deletion. */
	NCFG_KIND_MESH_POINT,
	/* An interface made on a phy that has none, over nl80211 as a mesh point is
	 * and never remade by deletion for the same reason (10.748). */
	NCFG_KIND_RADIO,
	/* An XFRM interface: the device a route-based IPsec tunnel is, whose
	 * traffic the kernel encrypts by the SAs carrying its `if_id` (0323). */
	NCFG_KIND_XFRM,
	/* A workplace's VPN, whose device openconnect makes as it connects (10.1215). */
	NCFG_KIND_OPENCONNECT
} ncfg_interface_kind_tag_t;

/* The last kind, for a walk over every arm (10.906). A define rather than a
 * count in the enum, which would be a value every exhaustive switch over the
 * kinds -- the check `-Wswitch` makes -- has to handle. Move it with a new
 * kind. */
#define NCFG_KIND_LAST NCFG_KIND_OPENCONNECT

typedef struct {
	int                     kind; /* ncfg_interface_kind_tag_t */
	ncfg_bridge_config_t    bridge;
	ncfg_bond_config_t      bond;
	ncfg_vlan_config_t      vlan;
	ncfg_vxlan_config_t     vxlan;
	ncfg_wireguard_config_t wireguard;
	ncfg_pppoe_config_t     pppoe;
	ncfg_openvpn_config_t   openvpn;
	ncfg_openconnect_config_t openconnect;
	ncfg_veth_config_t      veth;
	ncfg_vrf_config_t       vrf;
	ncfg_macvlan_config_t   macvlan;
	ncfg_tunnel_config_t    tunnel;
	ncfg_tun_config_t       tun;
	ncfg_mesh_point_config_t mesh_point;
	ncfg_radio_config_t     radio;
	ncfg_xfrm_config_t      xfrm;
} ncfg_interface_kind_t;

/* The document's word for a kind, which is not always the language's. NULL
 * outside the set. */
const char *ncfg_interface_kind_name(int kind);

/* A radio's MAC policy as the language spells it, or NULL outside the set. */
const char *ncfg_mac_policy_name(int policy);

/*
 * Whether a `phase2` value pins no inner method at all.
 *
 * wpa_supplicant reads `phase2` as whitespace-separated `key=value` tokens and
 * ignores anything that is not one -- so `phase2 = "mschapv2"`, which reads
 * like an instruction, pins nothing: the server proposes the inner method and
 * the supplicant accepts what it is offered, including one that sends the
 * password in clear inside the tunnel. `auth=MSCHAPV2` is the form that pins
 * it, and `autheap=` where the inner method is itself EAP.
 *
 * **In the model rather than in the planner**, which is where the Rust keeps
 * it: the planner warns about it, the renderer writes it out and a future
 * validator may want the same answer, and three readings of one rule is how
 * they come to disagree about a value nobody can see the effect of.
 *
 * 1 where nothing is pinned, which is the direction that gets warned about. An
 * empty key or an empty value pins nothing either: `=MSCHAPV2` and `auth=` are
 * both tokens the supplicant discards.
 */
int ncfg_phase2_pins_nothing(const char *phase2);

/* What the kernel will hold an interface name in, counting no terminator.
 * Published because three places wanted it and two of them wrote `15` out. */
#define NCFG_INTERFACE_NAME_MAX 15u
/* The most networks one of netcfgd's own programs carries something between (carrier.h). */
#define NCFG_CARRIER_LINKS_MAX 16u

/*
 * Why this is not an interface name, or NULL if it is one.
 *
 * `netcfgd_model::interface::usable_name`, which is the kernel's own
 * `dev_valid_name`, so nothing is refused here that the kernel would have
 * accepted.
 *
 * **In the model because an interface name becomes a path in three modules and
 * the check has to be the same one in all of them.** A name reaches the
 * filesystem all over this tree -- a pid file, a generated configuration, a
 * hook script, a control socket -- and a name that is a path traverses out of
 * the directory it was joined to. Two measurements, from the two modules that
 * each had a copy of this:
 *
 *   * the compiler's: `device "../../etc/evil" { kind = "dummy" }` compiled
 *     and planned `link.create ../../etc/evil`, and a forty-character name did
 *     too. The kernel refuses both at netlink time, so no link appears -- and
 *     the name has already been joined into half a dozen paths by then;
 *   * the supplicant client's (0160): `dir/name` with an absolute name
 *     replaces the base rather than extending it, and the two errors below the
 *     join say different things about what is there, so the pair is an
 *     existence oracle over the whole filesystem answered as root.
 *     `/etc/shadow` gave "Permission denied" and `/etc/nonexistent` gave "no
 *     control socket at ...".
 *
 * The sentence is the caller's to frame: every one of them prefixes
 * "`{name}` is not an interface name: ", so this says only what is wrong.
 * Static, never allocated.
 */
const char *ncfg_usable_name(const char *name);

/* `aa:bb:cc:dd:ee:ff`: seventeen characters, and eighteen with the NUL. */
#define NCFG_STATION_ADDRESS_LEN  17u
#define NCFG_STATION_ADDRESS_SIZE (NCFG_STATION_ADDRESS_LEN + 1u)

/*
 * A station address as an access control list holds it: lowercase, colons.
 *
 * `netcfgd_model::device::normalize_station`, and **in the model because the
 * comparison it exists for crosses two modules**. `document.h` requires the
 * list to be lowercase and colon-separated so that comparing what the document
 * asks for against what hostapd reports is string equality rather than a
 * parse; the compiler writes that list and the hostapd backend reads the
 * reply. Two normalisers is two answers to what `AA-BB-CC-DD-EE-FF` is, and an
 * access point whose two lists never compare equal is one whose access control
 * is rewritten on every pass.
 *
 * Neither of `value.h`'s two hardware-address readers: both of those
 * uppercase, because BlueZ prints uppercase.
 *
 * Accepts `:` or `-` as the separator, exactly six two-digit parts, either
 * case. `out_size` is `NCFG_STATION_ADDRESS_SIZE` or more. 1 with the address;
 * 0 with a sentence, which distinguishes a wrong number of parts from a part
 * that is not hex -- those say different things to whoever wrote the list.
 */
int ncfg_station_address_normalize(const char *text, char *out, size_t out_size, char *err,
    size_t err_size);

/*
 * An OUI prefix, `aa:bb:cc:*`: every station whose address begins with those
 * three octets (doc/journal.md 10.591).
 *
 * **Written with the star, and held with it**, so the one spelling in a
 * document is the one an operator wrote and a reader cannot mistake a prefix
 * for an address. Ten characters and the NUL. `:` or `-` as the separator,
 * either case, exactly three two-digit parts before the star.
 *
 * **Never handed to hostapd.** Measured against hostapd 2.10 in a vm with two
 * hwsim radios: `00:11:22:00:00:00/ff:ff:ff:00:00:00` in an accept file is
 * read as the exact address `00:11:22:00:00:00` and the mask dropped without a
 * word, and `ADD_MAC` over the control socket does the same and answers `OK`.
 * A prefix is therefore expanded into the addresses it matches before
 * anything reaches hostapd -- see `ncfg_access_control_names`.
 */
#define NCFG_STATION_PREFIX_LEN  10u
#define NCFG_STATION_PREFIX_SIZE (NCFG_STATION_PREFIX_LEN + 1u)

/* Whether `text` is written as a prefix -- ends in `*` -- which decides which of
 * the two normalisers says what is wrong with it. */
int ncfg_station_is_prefix(const char *text);
int ncfg_station_prefix_normalize(const char *text, char *out, size_t out_size, char *err,
    size_t err_size);

/* Whether one normalised entry -- an address or a prefix -- covers a normalised
 * address. */
int ncfg_station_entry_matches(const char *entry, const char *address);

/* The language's word for the same kind -- `wireguard` and `openvpn` where the
 * document says `wire_guard` and `open_vpn`, and the same word everywhere
 * else. What an operator reads against the file they wrote uses this one; what
 * is serialised uses the other. NULL outside the set. */
const char *ncfg_interface_kind_language_name(int kind);

/*
 * The word a tunnel encapsulation goes on the wire as, or NULL outside the set.
 *
 * The document's spelling and the kernel's `IFLA_INFO_KIND` are the same word,
 * deliberately -- see the definition. The executor reads this rather than
 * keeping a list of seven names of its own.
 */
const char *ncfg_tunnel_kind_name(int kind);

/*
 * A mode as the kernel numbers it, or -1 outside the set.
 *
 * **The model owns the numbering**, which is the rule `ops.h` states and the
 * reason `src/apply/` may not keep tables of its own: "two lists of four
 * numbers in two places is how a mode comes to mean one thing on the way out
 * and another on the way back in", and the reader that has to agree with the
 * writer is `src/observe/`, which is already here. A bond's number is its own
 * ordinal; a macvlan's is a flag bit, and 16 -- the `source` mode netcfgd
 * cannot express -- is outside the set in both directions.
 */
int ncfg_bond_mode_number(int mode);
int ncfg_macvlan_mode_number(int mode);

/*
 * The ethertype the kernel wants in `IFLA_VLAN_PROTOCOL`, or -1 outside the set.
 *
 * **Published late, and the reason it was not is worth keeping.** 0263 records
 * it as deliberately absent -- `link.set_vlan` is not an op, so nothing needed
 * it. `link.create` for a vlan does, and that is the whole of what changed: a
 * vlan's id and tag protocol are fixed at creation (the kernel's
 * `vlan_changelink` reads neither), so creation is the *only* place either one
 * can be stated, and a vlan netcfgd cannot create is a vlan netcfgd can never
 * have. The alternative was a two-entry table in `src/apply/`, which is what
 * the paragraph above refuses for a mode.
 *
 * An `int` rather than a `uint16_t` for the same reason a mode number is one:
 * -1 is a protocol outside the set, and a plausible ethertype for a protocol
 * that is not one is worse than no ethertype. `src/observe/build.c` reads the
 * same two numbers the other way, which is the reader this writer has to agree
 * with.
 */
/* `dot1q` or `dot1ad`, as the document spells it, or NULL outside the set --
 * `ncfg_tunnel_kind_name`'s convention. Published because the planner compares
 * what a document asks for against the word an observation carries, and a
 * second copy of two words is how two spellings of one tag protocol arrive. */
const char *ncfg_vlan_protocol_name(int protocol);

int ncfg_vlan_protocol_ethertype(int protocol);

/* ------------------------------------------------------------------------ *
 * Per-device policy
 * ------------------------------------------------------------------------ */

/*
 * Which queueing discipline a link drains its transmit queue with.
 *
 * A closed set, not a free string. Decision 0023 keeps netcfgd to the root
 * qdisc and to schedulers that need no classes or filters underneath, and an
 * open string would make that line invisible: `htb` would compile, apply, and
 * produce a class-less shaper that drops everything.
 */
typedef enum {
	NCFG_QDISC_FQ_CODEL,
	NCFG_QDISC_CAKE,
	NCFG_QDISC_FQ,
	NCFG_QDISC_PFIFO_FAST,
	NCFG_QDISC_NOQUEUE,
	/* A class tree (10.1008, under 0283's amendment of 0023): the root
	 * shapes to `bandwidth`, and each class gets a share of it. */
	NCFG_QDISC_HTB
} ncfg_qdisc_kind_t;

/*
 * One class of an `htb` tree (10.1008): a guaranteed `rate`, a `ceil` it may
 * borrow up to, a `priority` for spare capacity, and the scheduler of the
 * queue under it where nothing hangs below. **Sorted by name** in the
 * document, so a class's place -- and the minor it is given, 0x10 on from the
 * first -- does not move when the blocks are written in another order.
 */
typedef struct {
	char         *name;
	/* Another class of the tree, NULL for one directly under the root. */
	char         *parent;
	int64_t       rate_bits;
	/* Absent: the parent's ceiling, the link's at the top. */
	ncfg_optint_t ceil_bits;
	/* 0 to 7, lower first; absent is 0. */
	ncfg_optint_t priority;
	/* A leaf's queue (ncfg_qdisc_kind_t): fq_codel where unwritten, and one
	 * of the schedulers that do not shape. */
	int           queue;
} ncfg_qdisc_class_t;


typedef struct {
	int kind; /* ncfg_qdisc_kind_t */
	/* **Bits**, because that is what an operator writes and what every tool
	 * prints; the kernel wants bytes and the conversion happens once, at the
	 * netlink boundary. */
	ncfg_optint_t bandwidth_bits;
	/* The kernel cannot queue on the way in, so this is not another number on
	 * the same qdisc: it makes netcfgd build an `ifb`, redirect everything
	 * arriving here onto it, and shape it there, where it has become egress. */
	ncfg_optint_t ingress_bandwidth_bits;
	/* Set on the `cake` that sits on the `ifb`, never on an interface the
	 * operator named. */
	int           ingress;
	/* An `htb` tree's classes and its default (10.1008); empty otherwise,
	 * and omitted then, so every policy before them is the document it was. */
	ncfg_qdisc_class_t *classes;
	size_t              class_count;
	char               *default_class;
} ncfg_qdisc_policy_t;

/* The minor `name` has in `policy`'s tree, 0x10 on by its sorted place, or 0
 * where the tree has no such class (10.1008). */
uint32_t ncfg_qdisc_class_minor(const ncfg_qdisc_policy_t *policy, const char *name);

/*
 * One VLAN on a bridge port, or on the bridge device itself.
 *
 * Per-port VLAN membership is how a switch is provisioned on any current
 * kernel: DSA presents switch ports as ordinary interfaces.
 */
typedef struct {
	int64_t vid;
	/* At most one per port, which the compiler checks -- the kernel accepts a
	 * second and silently moves the PVID, so two ports' worth of config merged
	 * from drop-ins could change which VLAN untagged traffic lands in with
	 * nothing reporting it. */
	int     pvid;
	int     untagged;
} ncfg_bridge_vlan_t;

/*
 * Whether a tunable is left alone, turned on, or turned off.
 *
 * Three states rather than a `bool`, because "netcfgd does not manage this"
 * and "netcfgd requires this off" are different instructions and produce
 * different plans.
 */
typedef enum {
	NCFG_TOGGLE_UNMANAGED,
	NCFG_TOGGLE_ON,
	NCFG_TOGGLE_OFF
} ncfg_toggle_t;

/*
 * Driver-level link settings, the `ethtool` surface.
 *
 * **All of it is applied**, each part only once a real driver had taken it
 * and been read back -- the reason the block once sat half unapplied: a veth
 * refuses all but the offloads, and every netlink bug this project shipped
 * was found by writing to a real kernel. The link modes and rings came in
 * against virtio-net (10.877, 10.881), wake-on-LAN against qemu's RTL8139C+
 * (10.917).
 */
/*
 * Wake-on-LAN, in ethtool(8)'s letters: any of `p u m b a g` -- a PHY event,
 * unicast, multicast, broadcast, ARP, the magic packet -- or `d` or `off` for
 * none. The modes are the kernel's `WAKE_*` bits, which are uapi and do not
 * move. `s` and `f` are refused: they need a password or a filter table this
 * language has no word for, so netcfgd leaves them as they are (10.917).
 */
#define NCFG_WOL_MANAGED 0x3fu

/* 1 and the bits where `text` is a wake-on-LAN setting, 0 where not. */
int ncfg_wol_modes(const char *text, uint32_t *modes);

/* The bits back to letters, `off` for none. */
void ncfg_wol_text(uint32_t modes, char *out, size_t size);

typedef struct {
	int           autoneg; /* ncfg_toggle_t */
	ncfg_optint_t speed;
	char         *duplex;
	char         *wol;
	ncfg_optint_t rx_ring;
	ncfg_optint_t tx_ring;
	int           gro;
	int           gso;
	int           tso;
	int           rx_checksum;
	int           tx_checksum;
} ncfg_link_settings_t;

/*
 * The five offloads netcfgd manages, as one closed set.
 *
 * An enumerator rather than five call sites naming five struct members,
 * because two modules have to walk the same five in the same order: the
 * planner turns each into a `link.set_offloads`, and `src/observe/offloads.c`
 * reads the kernel's active features back and keeps the ones this set can
 * express. A loop over an enum is a loop neither of them can write a
 * different length.
 */
typedef enum {
	NCFG_OFFLOAD_GRO,
	NCFG_OFFLOAD_GSO,
	NCFG_OFFLOAD_TSO,
	NCFG_OFFLOAD_RX_CHECKSUM,
	NCFG_OFFLOAD_TX_CHECKSUM
} ncfg_offload_field_t;

/* How many there are, so a caller can walk them without a terminator. */
#define NCFG_OFFLOAD_FIELD_COUNT 5u

/*
 * The kernel's own feature names one offload field covers.
 *
 * **The model owns the numbering**, which is `ncfg_bond_mode_number`'s rule
 * with strings instead of numbers and is the same rule for the same reason:
 * the writer is `src/plan/offload.c`, which turns a field into a features
 * message, and the reader that has to agree with it is
 * `src/observe/offloads.c`, which fills `ncfg_observed_link_t.offloads` with
 * exactly these strings. Two lists of feature names in two places is how a
 * feature comes to be turned on under one spelling and read back under
 * another -- and since a name absent from a device's active set means "off",
 * a disagreement is not a failure anywhere: it is an offload planned on every
 * pass for ever.
 *
 * **One field is several features.** Transmit checksumming is three, because a
 * driver offers whichever of them its hardware has -- so "on" for such a field
 * means *any* of them and "off" means *all* of them, which is what
 * `ethtool -K dev tx on|off` does.
 *
 * The names rather than the kernel's bit indices, which are not stable across
 * versions and are not a wire contract; `ethtool.h` says why at length.
 *
 * `count` is filled in with how many there are, and NULL with a `count` of 0
 * is a field outside the set -- `ncfg_tunnel_kind_name`'s convention.
 */
const char *const *ncfg_offload_field_names(int field, size_t *count);

/*
 * What an `ethtool` block asks of one offload field.
 *
 * `NCFG_TOGGLE_UNMANAGED` for a field the document does not state and for a
 * field outside the set, which are the same instruction: leave it alone. Here
 * rather than in the planner so that the enumerator and the member it names
 * are decided in one place -- a second mapping would be free to disagree about
 * which member `NCFG_OFFLOAD_TSO` reads, and nothing would fail to compile.
 */
int ncfg_link_settings_offload(const ncfg_link_settings_t *settings, int field);

typedef enum {
	NCFG_WIFI_BACKEND_AUTO,
	NCFG_WIFI_BACKEND_IWD,
	NCFG_WIFI_BACKEND_WPA_SUPPLICANT,
	/* netcfgd's own station (0348): open networks, joined over nl80211. */
	NCFG_WIFI_BACKEND_NETCFGD
} ncfg_wifi_backend_t;

typedef enum {
	NCFG_POWERSAVE_DEFAULT,
	NCFG_POWERSAVE_ON,
	NCFG_POWERSAVE_OFF
} ncfg_powersave_t;

/*
 * What hardware address a radio presents.
 *
 * A client that always uses its permanent address is trackable across every
 * network it has ever joined, by anyone who has seen it twice. netcfgd could
 * not express the alternative, which meant the answer was "whatever the
 * supplicant's default happens to be" -- a privacy property nobody chose.
 */
typedef enum {
	NCFG_MAC_POLICY_PERMANENT,
	NCFG_MAC_POLICY_PER_NETWORK,
	NCFG_MAC_POLICY_PER_CONNECTION
} ncfg_mac_policy_t;

#define NCFG_PORTAL_CHECK_NONE "none"

typedef struct {
	int  backend; /* ncfg_wifi_backend_t */
	int  autoconnect;
	/*
	 * The URL to fetch to find out whether something is intercepting traffic.
	 *
	 * **The operator's URL, never netcfgd's** (0061): a network daemon that
	 * reaches a fixed address to decide whether the internet works is a third
	 * party learning when this machine joins a network. Absent probes nothing.
	 * `http://` only, and that is not a limitation -- a check that cannot be
	 * intercepted cannot detect interception (0095).
	 *
	 * Absent, what is asked is the network itself, where its lease says it has a
	 * portal to ask (10.1168); NCFG_PORTAL_CHECK_NONE is for not even that.
	 */
	char *portal_check;
	char *regdom;
	int   powersave;  /* ncfg_powersave_t */
	int   mac_policy; /* ncfg_mac_policy_t */
	/* Separate from `mac_policy` because it is a different exposure: scanning
	 * broadcasts probe requests to everyone in range whether or not anything
	 * is ever joined, so a device that randomises on association and not on
	 * scan is trackable by a passive listener in a cafe it never joined. */
	int   scan_randomization;
	/*
	 * Four-address (WDS) station mode, which is what lets this radio be a
	 * member of a bridge -- a repeater carrying a second LAN through somebody
	 * else's access point. The kernel will not bridge a three-address station
	 * at all, and the access point has to take four-address stations
	 * (`access_point { wds = true }` on netcfgd's). 10.587 item 4.
	 */
	int   wds;
} ncfg_wifi_device_policy_t;

/*
 * Cellular policy, for a modem device (0150).
 *
 * netcfgd says which SIM source is wanted; a `pre_up` hook makes the hardware
 * do it, because driving a mux select line is board enablement and netcfgd has
 * no GPIO anywhere. The names are the board's and netcfgd does not interpret
 * them.
 */
typedef struct {
	char  **sim; /* ordered: "which do you want, and what next" is one statement */
	size_t  sim_count;
	/* Provisioning data, and it cannot be discovered -- nor validated by
	 * connecting, since asking for an APN the subscription does not carry gets
	 * the network's own default rather than an error. */
	char   *apn;
	/*
	 * The SIM's PIN, as a reference to a secret kept on this machine
	 * (`@secret:NAME`), or NULL for a SIM that asks for none. **Never the
	 * value**: the published selection carries the name, and the helper asks
	 * the daemon for the value with `ncfg secret get` only when the SIM is
	 * locked -- `/run` holds no secret material (`secrets.h`).
	 */
	ncfg_secret_ref_t *pin;
	/*
	 * Whose nameservers the interface takes (10.1103): NULL or "lease" for the
	 * module's DHCP's, as before; "context" for those the network put in the
	 * cellular context, which the helper reports to replace the lease's -- on ECM
	 * the lease's are often on the module's own subnet and answer nothing.
	 */
	char *resolvers;
	/*
	 * Whether the modem may carry data on another operator's network (10.1197).
	 * Absent is allowed, as before: many SIMs of machines are at home nowhere.
	 * The helper is what holds it back, and only where this says no.
	 */
	ncfg_optbool_t roaming;
} ncfg_modem_policy_t;

/* What netcfgd does with a device it is about to stop managing. A policy
 * rather than an action, so it can sit in the configuration while the device
 * is still managed and mean "if you ever stop, do this". */
typedef enum {
	/* Walk away and change nothing. The right answer when handing an interface
	 * to another daemon. */
	NCFG_ON_UNMANAGE_LEAVE,
	/* Remove everything netcfgd owns first. The right answer when the hardware
	 * is leaving your hands, because walking away otherwise strands
	 * credentials: a WireGuard key stays loaded in the kernel and a supplicant
	 * keeps its passphrases. */
	NCFG_ON_UNMANAGE_CLEAR
} ncfg_on_unmanage_t;

typedef struct {
	/* Kernel name, and the sorting key. A device is named, never matched by
	 * MAC, path or driver: the `match` that once sat here could not be set
	 * and was removed by 0339. */
	char                *name;
	/* When false, netcfgd never touches this device at all. Enforced at the
	 * planner's action choke point (0035); before that it was honoured only by
	 * the filter deciding which devices are radios, so the flag read as
	 * documentation rather than as a control. */
	int                  managed;
	int                  on_unmanage; /* ncfg_on_unmanage_t */
	ncfg_wifi_device_policy_t *wifi;
	ncfg_modem_policy_t       *modem;
	/* ---- what 0155 pass 1a moved off `Interface`: settings of the hardware
	 * itself, which mean something whether or not anything is connected. ---- */
	ncfg_optint_t         mtu;
	char                 *mac;
	ncfg_link_settings_t *link_settings;
	/* ---- and pass 1b's structural half: what netcfgd creates, what it is a
	 * port of, and how its egress is shaped. Defaulted where `Interface`
	 * required it, because most devices are physical and say nothing. ---- */
	ncfg_interface_kind_t kind;
	char                 *master; /* bridge or bond this is a member of */
	ncfg_qdisc_policy_t  *qdisc;
	/* Synthesised, never written: the `ifb` that `ingress_bandwidth` asks for.
	 * Named in the document rather than derived at apply time so that `ncfg
	 * plan` can say which device the redirect points at. */
	char                 *ingress_redirect;
	/*
	 * **Authoritative where present.** A port whose config lists VLANs has
	 * exactly those, and anything else the kernel holds for it is removed --
	 * including the VLAN 1 the kernel adds by itself the moment a port joins a
	 * filtering bridge. Every real trunk setup begins by deleting that one. A
	 * port the document says nothing about keeps whatever it has.
	 */
	ncfg_bridge_vlan_t   *bridge_vlans;
	size_t                bridge_vlan_count;
	/*
	 * Whether a `device` block was WRITTEN, as against synthesised.
	 *
	 * The lowering invents a device for every interface, for every bridge or
	 * bond member, and for every `ingress_bandwidth`, and an invented
	 * all-default one is byte-identical to a deliberately-written empty one.
	 * The renderer has to tell them apart: writing the invented ones puts
	 * `override device eth0 { }` into a profile for a block the base never
	 * had, which does not compile, and skipping the written ones loses an
	 * operator's block.
	 *
	 * **In the wire form, and excluded from equality** -- the same treatment
	 * `generated_by` gets, and for the same reason. It began outside the
	 * serialisation, on the argument that provenance is not desired state;
	 * that left it surviving only inside the process that lowered it, and a
	 * save taken after a commit-confirm revert reads its document off disk and
	 * so saw nothing declared. Serialising closed that. No version bump: 0038
	 * holds the schema version until the first release, and the witness moving
	 * under a deliberate `make schema-bless` is what makes the change visible.
	 *
	 * **It cannot be round-trip stable**, which is why equality leaves it out.
	 * A synthesised member device carries a `master`, so the renderer writes
	 * it and the recompile reads a block somebody wrote. The fact is about the
	 * text and rendering is what produces the text; there is no syntax for
	 * "this block was invented" to preserve it with. Two documents differing
	 * only here describe the same machine and plan identically.
	 */
	int                   declared;
	/*
	 * A bridge port kept from the bridge's other isolated ports (10.912):
	 * the kernel's `IFLA_BRPORT_ISOLATED`, so a guest segment's ports --
	 * each radio, each wired port -- reach the uplink and not each other.
	 * Only with a `master` that is a bridge. Enforced either way on a port
	 * whose master the document names, so taking the key out undoes it.
	 * Omitted when false, so every document before it is the one it was.
	 */
	int                   isolated;
} ncfg_device_t;

/* ------------------------------------------------------------------------ *
 * Interfaces
 * ------------------------------------------------------------------------ */

/* Which daemon sends router advertisements. netcfgd does not send them
 * itself, because it configures and does not serve (`doc/decision/0009`). */
typedef enum {
	NCFG_RA_BACKEND_AUTO,
	NCFG_RA_BACKEND_ODHCPD,
	NCFG_RA_BACKEND_RADVD,
	/* OpenWrt 25.12 carries no radvd in any feed; uradvd is its packages
	 * feed's (project.md 10.817). */
	NCFG_RA_BACKEND_URADVD
} ncfg_ra_backend_kind_t;

/* One member: the `exec` backend and its command went with 0339. */
typedef struct {
	int kind; /* ncfg_ra_backend_kind_t */
} ncfg_ra_backend_t;

typedef struct {
	ncfg_ra_backend_t  backend;
	ncfg_prefix_ref_t *prefixes;
	size_t             prefix_count;
	/* Prefixes the configuration knows (0304): a ULA or a static global
	 * /64, on the interface, as written. Resolved by nothing, so always
	 * advertised; the delegated `prefixes` above are unchanged. */
	char             **static_prefixes;
	size_t             static_prefix_count;
	int                managed;
	int                other_config;
	int                dns; /* defaults to true */
	ncfg_optint_t      lifetime;
} ncfg_ra_policy_t;

/*
 * What an interface offers the hosts behind it by DHCPv4 (decision 0297):
 * policy, handed to dnsmasq, as `ncfg_ra_policy_t` is handed to radvd.
 *
 * The network served is the interface's own static IPv4 address, which is
 * also the router offered; `ncfg_dhcp_server_range` says what is handed out.
 * `range_start`/`range_end` are absent for the default, the 100th to the
 * 249th host. `lease` is seconds, absent for 12 hours. `dns` is the servers
 * offered and is never guessed: empty offers none (measured, dnsmasq with its
 * DNS side off offers no server unless one is named). `hosts` are the
 * reservations (doc/journal.md 10.605), a set sorted by name.
 */
/*
 * One reservation: the host with this MAC is always given this address, and
 * this name. `mac` is uppercase, as every hardware address in the document
 * is; `address` is a bare IPv4 address inside the network served.
 */
typedef struct {
	char *name; /* the label, and the sorting key */
	char *mac;
	char *address;
} ncfg_dhcp_host_t;

/*
 * A custom DHCP option (0303): a code and a typed value, never raw text. The
 * type says how netcfgd encodes it, since dnsmasq guesses an unknown option's
 * width from the digits. Exactly one value member is set, by `kind`: `ip`
 * for `ip`, `text` for `text` and `hex` (colon-separated octets, lowercase),
 * `number` for `u8`, `u16`, `u32` and `bool` (0 or 1).
 */
typedef enum {
	NCFG_DHCP_OPTION_IP,
	NCFG_DHCP_OPTION_TEXT,
	NCFG_DHCP_OPTION_U8,
	NCFG_DHCP_OPTION_U16,
	NCFG_DHCP_OPTION_U32,
	NCFG_DHCP_OPTION_BOOL,
	NCFG_DHCP_OPTION_HEX
} ncfg_dhcp_option_kind_t;

typedef struct {
	char         *name; /* the label, and the sorting key */
	int64_t       code;
	int           kind; /* ncfg_dhcp_option_kind_t */
	char        **ip;
	size_t        ip_count;
	char         *text;
	ncfg_optint_t number;
} ncfg_dhcp_option_t;

typedef struct {
	char             *range_start;
	char             *range_end;
	ncfg_optint_t     lease;
	char            **dns;
	size_t            dns_count;
	ncfg_dhcp_host_t *hosts;
	size_t            host_count;
	/* The same dnsmasq answers DNS on this interface, forwarding to the
	 * router's own resolution (0301); with no `dns`, the hosts are offered
	 * the router. */
	int               dns_forward;
	/*
	 * The standard options (0303), each NULL or empty where unset. `gateway`
	 * is option 3, absent offering the interface's own address; `domain` is
	 * option 15 and, with `dns_forward`, the LAN's local domain; `ntp` is
	 * option 42; `boot_file` and `boot_server` are the BOOTP file and
	 * next-server fields, a server only with a file; `tftp_server` option
	 * 66; `wpad` option 252. `ncfg_dhcp_server_range` checks them all.
	 */
	char             *gateway;
	char             *domain;
	char            **ntp;
	size_t            ntp_count;
	char             *boot_file;
	char             *boot_server;
	char             *tftp_server;
	char             *wpad;
	/* The custom options (0303), a set sorted by name. */
	ncfg_dhcp_option_t *options;
	size_t              option_count;
	/* DHCPv6 (0303): the range as suffixes of whatever prefix the interface
	 * holds, "::100" to "::1ff", so it follows a delegated prefix as the
	 * prefix moves. NULL where the server answers DHCPv4 alone. */
	char               *range6_start;
	char               *range6_end;
	/* Relay (0303): the DHCP servers this interface's requests are passed to,
	 * as IPv4 addresses. A relaying server hands out nothing itself, so every
	 * key above but `dns_forward` is refused beside it -- UniFi's "DHCP mode",
	 * server or relay, as one block. */
	char              **relay;
	size_t              relay_count;
	/* The block lists this server's forwarder applies (0305), by name: a
	 * name on one answers NXDOMAIN, with everything under it. Only with
	 * `dns_forward`, since the router answers only what it is asked. */
	char              **block;
	size_t              block_count;
	/* DNS sent anywhere from this interface is answered here (0305): a
	 * device with a server built in asks this forwarder whatever it names.
	 * Only with `dns_forward`; each family to the interface's own static
	 * address of it, so IPv6 needs a global one. */
	int                 dns_intercept;
} ncfg_dhcp_server_t;

/*
 * One inbound port translated to a host behind the router (decision 0298):
 * traffic arriving on the interface that carries it, for `port`, is sent to
 * `to`, at `to_port` where it is set and at `port` otherwise.
 *
 * Address translation, so it is the interface's, beside `nat` -- not a
 * firewall rule. IPv4 only; `to` is a bare address.
 */
typedef enum {
	NCFG_PORT_FORWARD_TCP,
	NCFG_PORT_FORWARD_UDP
} ncfg_port_forward_protocol_t;

typedef struct {
	char         *name; /* the label, and the sorting key */
	int           protocol; /* ncfg_port_forward_protocol_t */
	int64_t       port;
	/* The last port of a range, `port = "6000-6010"`, the host's ports the
	 * same (10.1006); 0 for a single port, and omitted then. */
	int64_t       port_last;
	/* The host's IPv4 address: what every rule uses. */
	char         *to;
	/* Where `to` named a reservation rather than an address -- `to = "nas"`
	 * -- that reservation's name, and `to` is its address, resolved by the
	 * compiler across every interface's `dhcp_server` (10.618). NULL for a
	 * forward written to an address. Kept beside the address so a profile
	 * save and the GUI write the name back, not the address it stood for. */
	char         *to_host;
	ncfg_optint_t to_port;
	/* Reachable from inside too (0299): absent is on, and only `false` is
	 * ever written. */
	ncfg_optbool_t hairpin;
	/* The one source allowed to use it (0336), an IPv4 address or network
	 * as the compiler wrote it back -- the network, `/N` only where N is
	 * short of 32 -- or NULL for anyone. */
	char         *from;
} ncfg_port_forward_t;

/*
 * One kernel rule a port forward becomes, resolved for the table (0298,
 * 0299): which interface it arrives on, and `to_port` never 0 -- "the same
 * port" already worked out. What the planner hands the `nftables.replace` op
 * and what `nft.c` writes; borrowed strings.
 *
 * A forward is one `FORWARD` rule, a `REFLECT` per address of its uplink --
 * `address`, matched for traffic arriving anywhere else -- and a `HAIRPIN`
 * return path masquerading `network` leaving on `via` towards the host.
 */
typedef enum {
	NCFG_FORWARD_RULE_FORWARD,
	NCFG_FORWARD_RULE_REFLECT,
	NCFG_FORWARD_RULE_HAIRPIN,
	/* `to = "@self"` (10.1006): to a port of this host, `redirect`. */
	NCFG_FORWARD_RULE_REDIRECT
} ncfg_forward_rule_kind_t;

/* What `to` holds for a forward to this host (10.1006). */
#define NCFG_PORT_FORWARD_SELF "@self"
/* The longest forward name (10.1006): it is carried in each kernel rule's
 * comment beside the interface, the role and the digest, as a slot's name
 * is in a set's. */
#define NCFG_PORT_FORWARD_NAME_MAX 32u

typedef struct {
	int         kind; /* ncfg_forward_rule_kind_t */
	const char *interface;
	const char *name;
	int         protocol; /* ncfg_port_forward_protocol_t */
	uint16_t    port;
	const char *to;
	uint16_t    to_port;
	const char *address; /* REFLECT: the uplink address, bare */
	const char *network; /* HAIRPIN: the host's network, as a CIDR */
	const char *via;     /* HAIRPIN: the interface towards the host */
	const char *from;    /* FORWARD, REFLECT: the source allowed, or NULL (0336) */
	/* A range's last port, or 0 (10.1006); last, so a rule written out
	 * field by field before it still reads as one port. */
	uint16_t    port_last;
} ncfg_forward_rule_t;

#define NCFG_DHCP_SERVER_LEASE_DEFAULT 43200
#define NCFG_DHCP_SERVER_LEASE_MIN 120

/*
 * Why an interface must not be disrupted.
 *
 * The reason is a string rather than a flag because the refusal text is the
 * whole value: "eth0 is critical" sends the reader looking for what is
 * critical about it, and "eth0: nfs root" tells them what to go and stop.
 */
typedef struct {
	char *reason;
} ncfg_guard_t;

/*
 * What to run to find out whether an uplink carries traffic.
 *
 * **The exit status is the answer**, which is why an arbitrary program is the
 * interface rather than a lowered ambition: `ping`, `curl -f` and a script
 * somebody wrote all agree that zero means it worked, and on a captive-portal
 * network the operator's definition of reachable is the one that matters. A
 * path with a timeout and never inline shell, the shape a hook already has.
 *
 * **Every tuning value is optional, and absent means "follow the default"**
 * (10.767). A person who writes `down_after = 3` has chosen 3, and one who
 * writes nothing has chosen whatever this build thinks best; the two read
 * the same today and part company the day the default moves. Held as values
 * filled in by the compiler, they could not be told apart, so a profile saved
 * from the document dropped the written one -- against the rule that a
 * configuration records a choice and not a value. So each is a `has` and a
 * value, the document writes a field only where it was given, and what the
 * daemon acts on comes from the `ncfg_probe_*` accessors below.
 */
typedef struct {
	char         *command; /* absolute */
	char        **args;
	size_t        arg_count;
	ncfg_optint_t interval;
	ncfg_optint_t timeout;
	/* Asymmetric with `up_after` on purpose: symmetric counts make a marginal
	 * link oscillate at whatever period `interval` sets. One lost packet is
	 * not an outage, so this is larger. Named `down_after` and not `down`
	 * because the config language reserves `up` and `down` as hook phases. */
	ncfg_optint_t down_after;
	/* Only where the interface asked for DHCP, and default on: an interface
	 * configured for DHCP with no lease has nothing a probe could succeed
	 * over. It is a precondition, not a verdict -- a lease says a DHCP server
	 * answered, which a local server on a network with a dead uplink does
	 * happily (0191). */
	ncfg_optbool_t require_lease;
	ncfg_optint_t  up_after;
	/* Seconds a verdict must stand before it may change again; 0 for none.
	 * The counts are the first brake and not the whole one: a link that
	 * alternates in runs -- three bad, two good, three bad -- satisfies both
	 * and moves the default route on every cycle, just at a longer period. */
	ncfg_optint_t hold_down;
} ncfg_probe_policy_t;

/* What a probe value is when it was not written: this build's defaults. */
#define NCFG_PROBE_INTERVAL_DEFAULT      30
#define NCFG_PROBE_TIMEOUT_DEFAULT       5
#define NCFG_PROBE_DOWN_AFTER_DEFAULT    3
#define NCFG_PROBE_UP_AFTER_DEFAULT      2
#define NCFG_PROBE_HOLD_DOWN_DEFAULT     0
#define NCFG_PROBE_REQUIRE_LEASE_DEFAULT 1

/* The value a probe acts on: the one written, or the default where none was. */
int64_t ncfg_probe_interval(const ncfg_probe_policy_t *probe);
int64_t ncfg_probe_timeout(const ncfg_probe_policy_t *probe);
int64_t ncfg_probe_down_after(const ncfg_probe_policy_t *probe);
int64_t ncfg_probe_up_after(const ncfg_probe_policy_t *probe);
int64_t ncfg_probe_hold_down(const ncfg_probe_policy_t *probe);
int     ncfg_probe_require_lease(const ncfg_probe_policy_t *probe);

typedef struct ncfg_interface {
	char                  *name; /* the sorting key */
	int                    enabled;
	ncfg_address_source_t *addressing;
	size_t                 addressing_count;
	ncfg_route_t          *routes;
	size_t                 route_count;
	ncfg_dns_policy_t     *dns;
	ncfg_hook_ref_t       *hooks;
	size_t                 hook_count;
	ncfg_optint_t          on_drift; /* ncfg_drift_policy_t where `has` */
	ncfg_eap_config_t     *dot1x;    /* wired 802.1X */
	ncfg_ra_policy_t      *advertise;
	/* A DHCPv4 server on this interface (0297), or NULL. */
	ncfg_dhcp_server_t    *dhcp_server;
	/* The ports translated to hosts behind it (0298), sorted by name. */
	ncfg_port_forward_t   *port_forwards;
	size_t                 port_forward_count;
	/*
	 * IP forwarding sysctl, and only that. Never a filter rule: decision 0022
	 * lets netcfgd own one nftables table for NAT, on the grounds that
	 * translating addresses is addressing -- deciding which packets may pass
	 * is security policy, which this project has no model of.
	 *
	 * IPv4 forwards a packet by the setting of the interface it *arrives*
	 * on, so a router sets it on both sides: the LAN, where its hosts'
	 * traffic arrives, and the uplink, where the replies do. With it on the
	 * LAN alone, masqueraded traffic leaves and no reply comes back
	 * (measured in namespaces, 2026-12-24). IPv6 has one switch for the whole
	 * machine before Linux 6.17 (apply/sysctl.c).
	 */
	ncfg_optbool_t         forwarding;
	/* The other half of `forwarding`, and neither works alone: forwarding
	 * without NAT sends private addresses at the internet, NAT without
	 * forwarding translates packets the kernel already dropped. */
	ncfg_optbool_t         nat;
	/* `nat_address = "A"` (10.1007): traffic of A's family leaving here is
	 * translated to A rather than masqueraded to whatever the interface
	 * holds -- a fixed address, or one of several. Canonical, as the kernel
	 * prints it; NULL for a masquerade. Implies `nat`. */
	char                  *nat_address;
	/* `nat = "ipv4"` (10.1071): `nat` with IPv6 left as it is, for a machine whose
	 * hosts have addresses of their own there. "ipv4", or NULL for both. */
	char                  *nat_family;
	/* `clamp_mss = true` (0334): a forwarded TCP connection's SYN, either way
	 * across this interface, has its MSS lowered to what the route's MTU
	 * carries -- what keeps a site whose path drops ICMP from hanging behind
	 * a PPPoE uplink. Set on the uplink. */
	int                    clamp_mss;
	ncfg_guard_t          *guard;
	/* `ip token set ::5 dev eth0`: the prefix still comes from the router, the
	 * host part is chosen. The reason to want it is a server that must be
	 * reachable at a predictable address on a prefix that may change. */
	char                  *ipv6_token;
	/*
	 * How this interface ranks against others that can reach the same place.
	 * Lower wins, as in a route metric -- which is what it becomes.
	 *
	 * Setting it also ties the interface's routes to its carrier, which is the
	 * half that makes a laptop work: a default route down a cable that is not
	 * plugged in is a black hole, and a lower metric makes the kernel prefer
	 * it over the wifi that does work.
	 */
	ncfg_optint_t          preference;
	ncfg_probe_policy_t   *probe;
	/* The estate's zone this interface is in (0284's layer three, project.md
	 * 10.927), or NULL. Last, so a document with none is the one it was. */
	char                  *zone;
	/* `away_from = ["Home", "eth0"]` (10.1186): a tunnel that is up everywhere but
	 * where the machine goes out by one of these, a network or an interface. What
	 * it comes to now is the observation's `held_off`. Turned off, by `enabled` or
	 * a `switch` (0329), it is off everywhere. */
	char                 **away_from;
	size_t                 away_from_count;
	/* `data_limit = "50GB"` (10.1190): what the plan behind this uplink lets it carry a month, in
	 * bytes, and the day of the month it starts over, absent for the first. */
	ncfg_optint_t          data_limit;
	ncfg_optint_t          data_limit_day;
} ncfg_interface_t;

/* ------------------------------------------------------------------------ *
 * Wifi networks and access points
 * ------------------------------------------------------------------------ */

#define NCFG_SSID_MAX_LEN 32

/*
 * An SSID: 0 to 32 arbitrary octets.
 *
 * **Not a string.** 802.11 places no encoding requirement on an SSID and real
 * networks ship ones that are not valid UTF-8, so this is bytes and the JSON
 * encoding is lowercase hex rather than a string that would have to lie about
 * what it holds or fail to round-trip. Uppercase hex is refused on the way in,
 * because two spellings of one SSID would break the byte-identical guarantee.
 */
typedef struct {
	int           has;
	unsigned char bytes[NCFG_SSID_MAX_LEN];
	size_t        length;
} ncfg_ssid_t;

/*
 * The octets a lowercase-hex SSID spells.
 *
 * The one decoder, and published for `ncfg_key_parse`'s reason: the document
 * reads an SSID out of JSON and the observer reads one back out of a generated
 * `hostapd.conf`'s `ssid2=` line, which is the same hex in another file. Two
 * readers of one encoding is how the two halves of one program come to
 * disagree about a network's name -- and the comparison they feed decides
 * whether an access point is restarted.
 *
 * **Lowercase only, and uppercase is refused rather than accepted**: two
 * spellings of one SSID would break the byte-identical guarantee the whole
 * document rests on.
 *
 * `length` is the text's, not counting a terminator. 1 with `out` filled; 0
 * with a sentence naming the offending digit or the length.
 */
int ncfg_ssid_parse_hex(const char *text, size_t length, ncfg_ssid_t *out, char *err,
    size_t err_size);

/*
 * When a client should look for a better access point on the same network.
 *
 * Stated as an intent rather than as `wpa_supplicant`'s string: a
 * `bgscan="simple:30:-70:300"` in a config file would be netcfgd asking the
 * operator to know which supplicant is underneath.
 *
 * **Each value is optional, and absent means "follow the default"** (10.769,
 * as 10.767 for a probe): a roam block that says only `signal = -60` has not
 * chosen 30 and 300, and a profile saved from it must not pin them. What the
 * supplicant is given comes from the `ncfg_roam_*` accessors.
 */
typedef struct {
	ncfg_optint_t signal;   /* dBm; below this the radio is weak enough to look */
	ncfg_optint_t interval; /* seconds between scans while below `signal` */
	/* Not zero and not absent: a station that stops looking once it is
	 * comfortable never notices the access point it walked past, which is the
	 * failure this whole policy exists to avoid. */
	ncfg_optint_t slow_interval;
} ncfg_roam_policy_t;

/* `wpa_supplicant`'s own documented example, rounded: -70 dBm is where a link
 * is usually called poor, 30 s catches a walk down a corridor, 300 s is quiet
 * enough not to cost airtime while sitting still. */
#define NCFG_ROAM_SIGNAL_DEFAULT        (-70)
#define NCFG_ROAM_INTERVAL_DEFAULT      30
#define NCFG_ROAM_SLOW_INTERVAL_DEFAULT 300

/* The value roaming acts on: the one written, or the default. */
int64_t ncfg_roam_signal(const ncfg_roam_policy_t *roam);
int64_t ncfg_roam_interval(const ncfg_roam_policy_t *roam);
int64_t ncfg_roam_slow_interval(const ncfg_roam_policy_t *roam);

typedef struct {
	char       *id; /* the sorting key */
	/* Absent means "whatever the access points in `bssid` call themselves".
	 * Not a convenience: WPA derives its key from the passphrase *and* the
	 * SSID, so a secured network cannot be joined without one. */
	ncfg_ssid_t ssid;
	int         hidden;
	ncfg_security_t security;
	/* Lower wins, and it is a route metric -- the same scale as an interface's
	 * `preference`, because it becomes the same thing. It is also the only way
	 * to rank a wired link against a *network*, and it decides which network
	 * to join (0154). */
	ncfg_optint_t metric;
	int           autoconnect;
	int           metered;
	/* **One entry pins; several choose.** A single entry is the opposite of a
	 * roam policy and refused alongside it: a network pinned to one access
	 * point has nowhere to roam. */
	char        **bssid;
	size_t        bssid_count;
	ncfg_roam_policy_t    *roam;
	ncfg_address_source_t *addressing;
	size_t                 addressing_count;
	ncfg_route_t          *routes;
	size_t                 route_count;
	ncfg_dns_policy_t     *dns;
	ncfg_hook_ref_t       *hooks;
	size_t                 hook_count;
} ncfg_wifi_network_t;

/*
 * Which way an access control list reads. One list rather than two, because
 * hostapd has one: `macaddr_acl` selects *either* `accept_mac_file` or
 * `deny_mac_file`, and a configuration naming both would have half of it
 * silently ignored.
 */
typedef enum {
	NCFG_ACL_POLICY_DENY,
	NCFG_ACL_POLICY_ALLOW
} ncfg_acl_policy_t;

typedef struct {
	int     policy; /* ncfg_acl_policy_t */
	/* Lowercase `aa:bb:cc:dd:ee:ff`, sorted and deduplicated, so two documents
	 * meaning the same thing hash the same and a comparison against what
	 * hostapd reports is a string comparison rather than a parse. */
	char  **stations;
	size_t  station_count;
	/*
	 * OUI prefixes, `aa:bb:cc:*`, resolved from the block and its lists as
	 * `stations` is (10.591). **On a deny list only**: hostapd cannot hold
	 * one (`ncfg_station_prefix_normalize` has the measurement), so the
	 * planner expands each into the stations it matches among those seen --
	 * associated now, or already on hostapd's list -- and a station refused
	 * by an allow list is never seen to expand against. Omitted when empty.
	 */
	char  **prefixes;
	size_t  prefix_count;
	/*
	 * The `host_list`s this block names, by name, sorted (doc/journal.md 10.591).
	 *
	 * **`stations` above is still the whole answer**: the lowerer resolves
	 * every list into it, so the planner, hostapd's list file and `ap_stations`
	 * read one field and none of them learns that lists exist. These two are
	 * what was *written*, kept so that `ncfg profile save` renders the
	 * reference rather than the addresses it stood for.
	 *
	 * `written` is the addresses spelled in the block itself, and is filled
	 * only where `lists` is not empty: without a list the two would be the same
	 * set, and a document that never names one stays the document it was.
	 */
	char  **lists;
	size_t  list_count;
	char  **written;
	size_t  written_count;
} ncfg_access_control_t;

/*
 * Whether an access control list names a station: one of its `stations`, or
 * covered by one of its `prefixes`. NULL names nothing.
 *
 * **One answer for every reader of the list** -- the planner deciding what
 * hostapd should hold and `ap_stations` saying whether a connected station is
 * one the document lists -- because a prefix gave the question a second half,
 * and a reader that compared `stations` alone would call a prefix-denied
 * station unlisted.
 */
int ncfg_access_control_names(const ncfg_access_control_t *acl, const char *address);

/*
 * A named list of hosts that other blocks refer to (doc/journal.md 10.591).
 *
 * `mac` holds lowercase `aa:bb:cc:dd:ee:ff` addresses and `aa:bb:cc:*` OUI
 * prefixes, sorted and deduplicated as an access point's station list is.
 * Hosts that were seen rather than written are the later half 10.591
 * describes; a list is configuration, and what has been observed is not
 * stored here.
 */
typedef struct {
	char   *name; /* the label, and the sorting key */
	char  **mac;
	size_t  mac_count;
	/* The hosts' addresses and networks, either family, in the kernel's
	 * spelling and the order written (10.1005): what a firewall rule's
	 * `from` or `to` naming the list matches. Omitted when empty. */
	char  **addresses;
	size_t  address_count;
	/* Files holding more of them (10.1017), absolute paths, read when the
	 * firewall is planned and applied and never held here: a list of a
	 * million networks is not a document. A list with a file is a pair of
	 * named sets in the kernel, which a rule looks in, rather than addresses
	 * copied into each rule. `sha256` pins the file at the same position,
	 * lowercase hex, "" for none; a file that does not match is left out with
	 * a warning, as a missing one is. Both omitted when empty. */
	char  **file;
	size_t  file_count;
	char  **file_sha256;
	size_t  file_sha256_count;
} ncfg_host_list_t;

/* How a rule names a host list in `from` or `to`, `@host_list:NAME` (10.1005). */
#define NCFG_HOST_LIST_PREFIX "@host_list:"

/*
 * A zone (0284's layer three, project.md 10.927): a purpose the estate names --
 * "guest", "iot", "trusted" -- and the other zones its traffic may reach. It is
 * the estate's, declared once and carried to every host as configuration is;
 * each host puts its own interfaces in zones and compiles what they reach into
 * forward rules after its written ones and before its presets (0339).
 */
typedef struct {
	char   *name; /* the label, and the sorting key */
	char  **reach;
	size_t  reach_count;
	/* Each client's cap, as written -- `5mbit` -- or NULL (10.928): every
	 * address on one of the zone's links held to it, each way. */
	char   *client_limit;
	/* Addresses and prefixes in the zone wherever they are (10.930): hosts
	 * the estate names by address rather than by the link they are on. */
	char  **hosts;
	size_t  host_count;
	/* Devices in the zone by hardware address, lowercase (10.934): the
	 * zone's own slot, named after it, holds what each one leases from
	 * this host's DHCP servers, kept current by the daemon. */
	char  **clients;
	size_t  client_count;
} ncfg_zone_t;

/*
 * A router's switch, where its driver is swconfig's -- a `swconfig` block
 * (project.md 10.1094): its
 * name as the kernel and OpenWrt's file give it, `switch0`, and the VLANs it
 * is to carry, each its canonical text "VID: PORTS" -- "1: 0 2 3 4 6t", ports
 * as OpenWrt writes them, `t` after a tagged one -- sorted by VID and each VID
 * once. Declared, the switch's VLANs are on and are these, the whole table,
 * as OpenWrt's own `swconfig load` resets the switch before its sections.
 */
typedef struct {
	char   *name;
	char  **vlans;
	size_t  vlan_count;
} ncfg_swconfig_t;

/* One port's settings on a managed switch, by the switch's ifName; each
 * absent one is left as the switch has it. */
typedef struct {
	char          *name;
	char          *alias;   /* ifAlias; NULL: left alone */
	ncfg_optbool_t enabled; /* ifAdminStatus */
	ncfg_optbool_t poe;     /* pethPsePortAdminEnable */
} ncfg_managed_switch_port_t;

/*
 * A managed Ethernet switch that cannot run netcfgd, set over SNMP by the
 * host whose document holds the block -- a `managed_switch` block (project.md
 * 10.1117). Its VLANs are swconfig's text (10.1094) with ports by the
 * switch's ifName, "10: 1 2 24t", canonical and in VID order; **only the
 * VLANs named are managed**, and within one its list is the whole truth.
 * `uplinks` are the ports this host reaches the switch through, which no
 * change may cut off from `management_vlan`. The credentials are secret
 * references and never values.
 */
typedef struct {
	char                       *name;
	char                       *address;
	ncfg_optint_t               port;          /* UDP; absent: 161 */
	char                       *snmp_version;  /* "3" or "2c"; NULL: 3 */
	char                       *snmp_user;
	char                       *snmp_auth;     /* NULL: sha256 */
	char                       *snmp_privacy;  /* NULL: aes128 */
	ncfg_secret_ref_t          *auth_secret;
	ncfg_secret_ref_t          *privacy_secret;
	ncfg_secret_ref_t          *community_secret;
	char                       *system_name;
	char                       *location;
	char                       *contact;
	char                      **vlans;         /* "VID: PORTS", by VID */
	size_t                      vlan_count;
	char                      **vlan_names;    /* "VID: NAME", by VID */
	size_t                      vlan_name_count;
	ncfg_optint_t               management_vlan; /* absent: 1 */
	char                      **uplinks;
	size_t                      uplink_count;
	ncfg_managed_switch_port_t *ports;         /* by name */
	size_t                      port_count;
	int                         save;
} ncfg_managed_switch_t;

/*
 * A UniFi Network controller this host configures (project.md 10.1114), over
 * the Integration API Ubiquiti documents and versions: a `unifi` block. The
 * host whose document holds the block applies it; netcfgd has no controller
 * of its own (0339), and the UniFi controller is a device the block
 * describes, as a `swconfig` block describes a switch.
 *
 * **Only what the block names is netcfgd's.** Objects are matched by name,
 * every other object on the controller is left alone, and one is deleted
 * only where netcfgd created it -- the ownership record says which -- so a
 * network somebody made in the controller's own pages is never taken away by
 * a document that never mentioned it.
 */
/* A UniFi "network": a VLAN the controller's switches and access points
 * carry. Unmanaged, in the controller's word -- no gateway of the
 * controller's routes it; this host's own interfaces may. */
typedef struct {
	char         *name;    /* the controller's name for it, and the sorting key */
	int64_t       id;      /* the VLAN, 2..4009, the controller's own range */
	ncfg_optbool_t enabled; /* absent: on where created, left as it is after */
} ncfg_unifi_vlan_t;

/*
 * A WiFi network the controller's access points broadcast. The label is the
 * SSID, which is also the controller's name for it, as an `access_point`
 * block's label is its SSID. The keys are an access point's where the
 * concept is one: `hidden`, `fast_roaming`, `isolate_stations`, `wifi {}`.
 *
 * **Each optional key is a choice or nothing** (working-practice, *A config
 * file records choices*): absent, the controller's value is left as it is,
 * and a new network takes the controller's usual default. So a document that
 * says only the SSID and the key does not fight somebody who turned band
 * steering on in the controller's pages.
 */
typedef struct {
	char           *name;
	/* A `vlan` of the same block by name, or NULL for the controller's
	 * native network. Managed: absent is the native network. */
	char           *vlan;
	/* "2.4", "5", "6", sorted, each once; empty leaves the controller's
	 * bands, and a new network gets 2.4 and 5. */
	char          **bands;
	size_t          band_count;
	ncfg_optbool_t  enabled;
	ncfg_optbool_t  hidden;
	ncfg_optbool_t  fast_roaming;
	/* 802.11v's BSS transition: an access point may ask a station to move. */
	ncfg_optbool_t  steering;
	ncfg_optbool_t  isolate_stations;
	/* Open, OWE (an open network encrypted), or a passphrase: what the
	 * Integration API calls personal security. Never EAP or RADIUS here. */
	ncfg_security_t security;
} ncfg_unifi_access_point_t;

typedef struct {
	char                      *name; /* the block's label, and the sorting key */
	/* "https://HOST" or "https://HOST:PORT": a UniFi OS console or a UniFi
	 * OS Server. The Integration API is under /proxy/network/integration. */
	char                      *url;
	ncfg_secret_ref_t          api_key;
	/* "sha256:" and the lowercase hex of the SHA-256 of the controller's
	 * leaf certificate, DER: what it is checked against, since a controller
	 * presents a certificate it signed itself. Required: nothing is sent to
	 * a controller that has not been recognised. */
	char                      *certificate;
	/* The site's name, "default" where the block says none. */
	char                      *site;
	ncfg_unifi_vlan_t         *vlans; /* sorted by name */
	size_t                     vlan_count;
	ncfg_unifi_access_point_t *access_points; /* sorted by name */
	size_t                     access_point_count;
} ncfg_unifi_t;

/* The site a `unifi` block names where it names none. */
#define NCFG_UNIFI_SITE_DEFAULT "default"

/*
 * A local DNS record (decision 0303): a name the router's forwarders answer
 * themselves. The router's, not one LAN's, so a top-level block, answered by
 * every `dhcp_server` with `dns_forward`.
 *
 * One block per name, and a name may carry several kinds -- `address`
 * (A and AAAA, either family), `mx` with its `preference`, `txt`, and `srv`
 * with `port`, `priority` and `weight`. `cname` stands alone, as DNS says an
 * alias must; so does `forward`, which sends the name's queries, and its
 * subdomains', to other servers instead. `ncfg_dns_record_check` holds all
 * of it, for the compiler, the renderer and the backend alike.
 */
typedef struct {
	char         *name; /* the label, and the sorting key */
	char        **address;
	size_t        address_count;
	char         *cname;
	char         *mx;
	ncfg_optint_t preference;
	char         *txt;
	char         *srv;
	ncfg_optint_t port;
	ncfg_optint_t priority;
	ncfg_optint_t weight;
	char        **forward;
	size_t        forward_count;
} ncfg_dns_record_t;

/*
 * A list of names the router's forwarders refuse to resolve (decision 0305):
 * ad and tracker domains, answered NXDOMAIN with everything under them. The
 * router's, not one LAN's, so a top-level block, applied by each
 * `dhcp_server` that names it in `block`.
 *
 * `domain` is names written in the configuration; `file` is files holding
 * more, one name to a line in any of the formats lists are published in,
 * read at apply time and never handed to dnsmasq as they are, and fetched
 * from `url` by `ncfg block fetch` and never by the daemon; `allow` takes
 * names back out, and subdomains of a blocked name back to the upstream.
 * `ncfg_block_list_check` holds it.
 */
typedef struct {
	char  *name; /* the label, and the sorting key */
	char **domain;
	size_t domain_count;
	char **file;
	size_t file_count;
	/* Where each `file` is fetched from, by position, for `ncfg block
	 * fetch`; empty for files the operator fills some other way. */
	char **url;
	size_t url_count;
	char **allow;
	size_t allow_count;
} ncfg_block_list_t;

/*
 * One of an access point's own passwords (10.935): a name, a passphrase from
 * the secret store, and the zone a station that joins with it is put in.
 * Written to hostapd's per-key file as `keyid=NAME`, which hostapd reports
 * back per station, so the daemon can tell which password each device used.
 * Sorted by name.
 */
typedef struct ncfg_access_point_key {
	char              *name;
	ncfg_secret_ref_t  passphrase;
	char              *zone; /* NULL for none */
} ncfg_access_point_key_t;

/*
 * An access point netcfgd runs, rather than joins.
 *
 * Bound to a device, unlike a wifi network which deliberately is not: a
 * station profile describes a network that may be in range of any radio, while
 * an access point is a thing one specific radio is doing. Unimplemented, and
 * in the schema for a milestone before anything implemented it, because the
 * model freezes and adding it afterwards is a major version bump.
 */
typedef struct {
	char                  *id; /* the sorting key */
	ncfg_ssid_t            ssid;
	char                  *device;
	ncfg_security_t        security;
	ncfg_optint_t          channel; /* absent means the implementation chooses */
	char                  *band;
	/* Not a security measure and not documented as one: it stops the network
	 * appearing in a list and makes every client that knows it broadcast the
	 * name while probing, which is worse than the problem. */
	int                    hidden;
	char                  *regdom;
	/* Absent means everyone. */
	ncfg_access_control_t *access_control;
	/*
	 * 802.11r: a station moves to another access point of this network
	 * without a full handshake, so a call or a copy carries on through it.
	 * WPA2 clients by FT-PSK, with each access point deriving the keys from
	 * the passphrase itself, so two machines need nothing shared -- and
	 * 802.11v's transition management is advertised beside it. WPA3's SAE
	 * has no local derivation: its clients roam fast only with a
	 * `roaming_key` below (10.587).
	 */
	int                    fast_roaming;
	/* The four hex digits every access point of the network must agree on,
	 * or NULL for the one derived from the SSID
	 * (`ncfg_access_point_mobility_domain`). Stated only to join access
	 * points that netcfgd does not run. */
	char                  *mobility_domain;
	/*
	 * Accept four-address (WDS) stations, which is what lets a repeater
	 * bridge through this access point: hostapd gives each such station an
	 * interface of its own and puts it in the bridge this radio is in, so a
	 * bridged frame from behind the station reaches the LAN with its own
	 * address (10.587 item 4). Needs the radio in a bridge, which the planner
	 * says when it is not.
	 */
	int                    wds;
	/*
	 * The key the access points of one network share to hand each other an
	 * SAE station's keys over the LAN (hostapd's RRB), which is what lets a
	 * WPA3 client roam fast: FT-SAE. NULL for none, and then only WPA2
	 * clients roam fast. **Its own secret, not derived from the passphrase**:
	 * whoever holds it can pull any station's keys off the LAN, and SAE's
	 * point is that knowing the passphrase does not get you those.
	 */
	ncfg_secret_ref_t     *roaming_key;
	/*
	 * 802.11k neighbour reports (doc/journal.md 10.595): hostapd's
	 * `rrm_neighbor_report`, so a station can ask which other access points
	 * of the network it may move to. Off unless asked for, because changing
	 * the file restarts the access point. Omitted when off.
	 */
	int                    neighbour_reports;
	/*
	 * Whether its stations are kept from reaching one another (project.md
	 * 10.648): hostapd's `ap_isolate`, so frames from one station to another
	 * on this access point are not relayed. What a guest network needs and a
	 * firewall cannot give, since such a frame never leaves the radio. Off
	 * unless asked for, and omitted when off.
	 */
	int                    isolate_stations;
	/*
	 * Whether a device without a keyboard may join by its button (10.1183): Wi-Fi Protected
	 * Setup, the button only and never the PIN, which is found by trying. Off unless asked
	 * for, and omitted when off; the button is pressed by `wifi_button`.
	 */
	int                    join_button;
	/*
	 * Access points on other machines, declared until fuzznet can carry each
	 * host's own entry (10.594): a BSSID and its channel. The access points
	 * of the same network on this machine are neighbours without being
	 * declared, from what their own hostapd says about itself. An entry
	 * naming this access point's own radio is skipped, so one list can be
	 * written for the whole network. Sorted by BSSID; omitted when empty.
	 */
	struct ncfg_access_point_key *keys;
	size_t                 key_count;
	struct ncfg_neighbour *neighbours;
	size_t                 neighbour_count;
	/*
	 * Moving stations to a better access point (doc/journal.md 10.595 item 2),
	 * by BSS transition request, which the daemon sends. NULL is off, which
	 * is the default: moving people's devices is a choice to make.
	 */
	struct ncfg_steering  *steering;
	/*
	 * The channel width in MHz, 20, 40 or 80 (doc/journal.md 10.597, 10.598).
	 * Absent is netcfgd's choice: on 5 GHz the widest the radio can do, and
	 * 20 on 2.4, where three channels do not overlap and a 40 MHz one takes
	 * two of them. Each is given only where the radio can do it and the
	 * channel allows; see `ncfg_access_point_channel_plan`.
	 */
	ncfg_optint_t          width;
} ncfg_access_point_t;

/*
 * `signal`: a station heard more weakly than this many dBm is asked, without
 * being disconnected, to move to a neighbour of its own choosing. `band`: a
 * station on 2.4 GHz heard at `NCFG_STEER_BAND_SIGNAL` or better is moved to
 * this machine's 5 GHz access point of the network, with disassociation
 * imminent -- the one case a station ignores an advisory request for.
 */
typedef struct ncfg_steering {
	ncfg_optint_t signal;
	int           band;
} ncfg_steering_t;

#define NCFG_STEER_BAND_SIGNAL (-60)

/*
 * The operating class a neighbour report names for a channel (IEEE 802.11
 * Annex E, global table): 81 for 2.4 GHz channels 1 to 13, 82 for 14, and
 * the 20 MHz 5 GHz classes -- 115, 118, 121, 124 and 125. 0 for anything
 * else. One answer for the compiler that refuses a channel and the planner
 * that writes the report.
 */
int ncfg_neighbour_class(int64_t channel);

/* One declared neighbour: lowercase `aa:bb:cc:dd:ee:ff`, and its channel. */
typedef struct ncfg_neighbour {
	char         *bssid;
	ncfg_optint_t channel;
} ncfg_neighbour_t;

/*
 * An 802.11s mesh one radio joins (doc/journal.md 10.588).
 *
 * **Bound to a device, as an access point is**: a mesh is a thing one radio
 * does, and that radio does nothing else -- it neither joins `network`s nor
 * runs an access point while it meshes. Every node of a mesh names the same
 * mesh ID (the label), the same channel and the same security, and peers with
 * any other that does; there is no controller and no master.
 *
 * **The channel is required.** A station finds an access point by scanning;
 * mesh points do not search for each other, they meet on the channel they
 * were given, so a mesh with no channel is one that may never form.
 *
 * Security is SAE or none -- 802.11s authenticates peers with SAE alone, so a
 * `psk` here is a SAE password and no WPA generation applies.
 */
typedef struct {
	char         *id; /* the mesh ID, and the sorting key */
	ncfg_ssid_t   mesh_id;
	char         *device;
	ncfg_security_t security;
	ncfg_optint_t channel;
	char         *band;
} ncfg_mesh_t;

/*
 * Which band an access point will actually be brought up in, as the document
 * spells it -- `"2.4"`, `"5"`, `"6"`, or NULL for what is no band.
 *
 * **Stated once, here, because three modules need it and two of them may not
 * ask the third** (0222). The hostapd renderer picks a `hw_mode` from it; the
 * planner decides from it whether a running access point is still in the band
 * the document asks for; the compiler refuses from it a channel that is in no
 * band, before the interface is up rather than after. An access point whose
 * document and running configuration disagree about the band gets restarted,
 * so two copies of this rule is an access point that restarts for ever --
 * which is why it is in the model rather than in the backend that uses it
 * most, and why `src/model/device.c` opens with the history of it having been
 * in the backend and copied into the compiler.
 *
 * `band` decides when it is stated. When it is not, the channel decides, and
 * the split is at 14: 1..=14 is 2.4 GHz and nothing else, while the numbers
 * above belong to 5 GHz. An access point that states neither is 2.4 GHz, which
 * every radio has and which automatic channel selection can then choose
 * within. 6 GHz is only ever stated: its numbers are the other bands' too.
 */
const char *ncfg_access_point_effective_band(const char *band, const ncfg_optint_t *channel);

/*
 * Whether a channel number exists in a band at all.
 *
 * The 5 GHz list is a range rather than the exact set because which of those
 * channels are usable is a regulatory question the kernel answers, not a
 * spelling question this can answer -- 149 is legal in one country and not in
 * the next. What this rejects is a number that is in no band, which is a typo
 * rather than a regulatory refusal. Channel 0 is in no band: it is hostapd's
 * spelling of "survey and choose", which netcfgd writes from an *absent*
 * channel, so an operator who writes it out by hand is asking for something
 * the document already has a way to say and gets told rather than agreed with.
 */
int ncfg_channel_in_band(const char *band, int64_t channel);

/*
 * The channel an access point is given, 0 for hostapd to survey the band and
 * choose. Never 0 on 6 GHz: measured, hostapd 2.10 asked to choose there chose
 * a 5 GHz channel, so with none written it is 5, the first a station scans.
 */
int64_t ncfg_access_point_channel(const ncfg_access_point_t *access_point);

/*
 * The range a DHCP server on `interface` hands out (0297), as two dotted
 * quads in `start` and `end` (each `NCFG_ADDRESS_MAX`), and the network and
 * router it serves in `router` (the interface's first static IPv4 address,
 * with its prefix). One answer for the compiler that refuses a server, the
 * renderer that writes dnsmasq's file, and the planner that compares it.
 *
 * The default is the 100th to the 249th host of the network, OpenWrt's,
 * cut at the last host before the broadcast. 0 with `why` set where there is
 * no static IPv4 address to serve from, the network is too small for the
 * default, or a stated range is reversed, outside the network or takes in
 * the router's own address.
 *
 * **And the reservations**, which are the same question -- what this server
 * may hand out -- so the four callers refuse a bad one alike: a name that is
 * not a plain host name, a MAC that is not one, an address outside the
 * network or the router's own, and two hosts sharing a name, a MAC or an
 * address. An address inside the range is allowed: dnsmasq never gives it
 * to anybody else.
 */
/* A name dnsmasq may carry and a lease file may hold: letters, digits,
 * hyphens and dots, starting with a letter or digit, shorter than 64. The
 * rule 10.602 applies to a client's own name, and a reservation's. */
int ncfg_dhcp_server_plain_name(const char *name);

/* A DNS name: labels of letters, digits and hyphens, at most 63 each, not
 * starting or ending with a hyphen, joined by single dots; 253 at most. A
 * dotted IPv4 address is one. `domain`, `tftp_server` and records (0303). */
int ncfg_dhcp_server_dns_name(const char *name);

/* A code a custom option may not use (0303): one a `dhcp_server` key sets,
 * or one the protocol itself carries. */
int ncfg_dhcp_option_code_taken(int64_t code);

/* Colon-separated lowercase octets, "01:a2", one to 255 of them. */
int ncfg_dhcp_option_hex(const char *text);

/* Whether a DNS record is one the forwarder can serve (0303), and why not. */
int ncfg_dns_record_check(const ncfg_dns_record_t *record, const char **why);

/* A block list's label: letters, digits, `-`, `_` and `.` (0305). */
int ncfg_block_list_label(const char *name);

/* A name a block list may hold (0305): a DNS name, lowercase, whose labels
 * may carry an underscore as published lists' do. Nothing dnsmasq would read
 * as more than a name -- no `/`, `#`, space or comma. */
int ncfg_block_list_name(const char *name);

/* Whether a block list is one the forwarder can apply (0305), and why not. */
int ncfg_block_list_check(const ncfg_block_list_t *list, const char **why);

/*
 * The one name a line of a published list carries, lowercased into `out`
 * (0305): a hosts line ("0.0.0.0 ads.example"), a bare name, an adblock
 * rule ("||ads.example^"), or a dnsmasq `address=`, `local=` or `server=`
 * line. 0 for a comment, a blank line, anything else, and a name
 * `ncfg_block_list_name` refuses -- a list's author is not trusted to write
 * anything but names.
 */
int ncfg_block_list_name_of_line(const char *line, size_t length, char *out, size_t out_size);


int ncfg_dhcp_server_range(const struct ncfg_interface *interface, char *start, char *end,
    char *router, const char **why);

/* What a radio can do, as the observation read it: 40 MHz per band, and
 * 802.11ac on 5 GHz (10.597, 10.598). */
typedef struct {
	int forty_mhz_24;
	int forty_mhz_5;
	int vht_5;
	int vht160_5;
	/* 802.11ax for an access point, per band, and only where the hostapd
	 * that will run it was built with it (10.600). */
	int he_24;
	int he_5;
	/* And on 6 GHz (10.959), which has nothing older: to 80 MHz, and to 160. */
	int he_6;
	int he160_6;
} ncfg_radio_widths_t;

/* What an access point is given: its width in MHz, the 40 MHz secondary (1
 * for `[HT40+]`, -1 for `[HT40-]`, 0 for none), the 80 MHz block's centre
 * channel (0 where there is none, or automatic selection fills it in), and
 * whether it runs 802.11ac. */
typedef struct {
	int width;
	int secondary;
	int centre;
	int vht;
	/* And 802.11ax: on 2.4 GHz where the radio has it, on 5 GHz only beside
	 * 802.11ac -- measured, HE without VHT under it ran as Wi-Fi 4. */
	int he;
	/* 6 GHz's operating class, which is what says both the band and the width
	 * to hostapd there; 0 on the others. */
	int op_class;
} ncfg_channel_plan_t;

/*
 * The channel plan an access point is given (doc/journal.md 10.597, 10.598). One
 * answer for the file and for the planner that compares it with what hostapd
 * was started with.
 *
 * `width` decides, or by default the widest the radio can do on 5 GHz -- 80
 * with 802.11ac, 40 without -- and 20 on 2.4. Then the radio, per band; then
 * the channel, whose partner and 80 MHz block are fixed by the band plan.
 * Measured: hostapd refuses to start with the wrong 40 MHz direction or with
 * a secondary the domain forbids, rather than running narrower -- so a width
 * is given only where it is certain, and a wider one that is not falls back
 * one step. `why`, where given, says why the width asked for is not the one
 * given.
 */
void ncfg_access_point_channel_plan(const ncfg_access_point_t *access_point,
    const ncfg_radio_widths_t *radio, ncfg_channel_plan_t *out, const char **why);

/*
 * Whether a channel is one the radio must listen on before it may beacon.
 *
 * DFS: the 5 GHz channels shared with weather and military radar. A radio has
 * to watch one for a clear-channel assessment period before transmitting, so
 * an access point on it is **silent for a minute or so after the apply
 * returns** -- longer on some channels -- and an operator who does not know
 * that sees a configured access point nobody can find and goes looking for a
 * fault that is not there (0232).
 *
 * **The kernel is the authority and this is not it**, which is
 * `ncfg_channel_in_band`'s argument and holds here with one difference that
 * makes the approximation safe: this drives a warning rather than a refusal,
 * so being wrong about a channel costs a sentence rather than an access point.
 * The range is the one that is DFS in every regulatory domain netcfgd is
 * likely to meet; 36 to 48 and 149 upwards need no wait anywhere.
 */
int ncfg_channel_needs_radar_detection(int64_t channel);

/*
 * The `wpa_key_mgmt` a generation is spelled with, and the same for a whole
 * security block -- NULL where it has none.
 *
 * **In the model for a sharper version of the band rule's reason.** hostapd
 * does not report its key management back over the control socket, so the only
 * account of what a running access point is offering is netcfgd's record of
 * what it started -- and the planner restarts one whose document and record
 * disagree. A second spelling of "WPA2" is therefore not a cosmetic difference
 * but an access point stopped and started on every reconcile, for a document
 * nobody has touched.
 *
 * An open network has none, and so does an access point using EAP, which is
 * refused before anything is rendered because the document has no RADIUS
 * server to point it at. Neither has a spelling to compare.
 */
const char *ncfg_psk_proto_key_mgmt(int proto);
const char *ncfg_security_key_mgmt(const ncfg_security_t *security);

/*
 * The `wpa_key_mgmt` an access point runs: its security's, with fast
 * roaming's FT-PSK added beside WPA-PSK where it asks for it, and FT-SAE beside
 * SAE where a `roaming_key` carries SAE's keys. Stated here for
 * `ncfg_security_key_mgmt`'s reason -- the renderer writes it and the planner
 * compares a running access point against it, and two copies is an access
 * point restarted on every pass.
 */
const char *ncfg_access_point_key_mgmt(const ncfg_access_point_t *point);

/* Whether it hands the keys of a login to the network's other access points, so that a
 * station roams without its RADIUS server being asked again (FT-EAP, 10.1211). */
int ncfg_access_point_roams_logins(const ncfg_access_point_t *point);

/*
 * hostapd's `vlan_file` for an access point whose RADIUS server may send a
 * VLAN (10.949): `ID RADIO.ID BRIDGE` a line, "" where there are none. In
 * the model for `ncfg_access_point_key_mgmt`'s reason -- the renderer writes
 * it and the planner compares a running access point's file against it, and
 * two copies is an access point restarted on every pass. Allocated; NULL
 * only when memory ran out.
 */
char *ncfg_access_point_vlans_text(const ncfg_access_point_t *point);

/* `4f2a`: four lower-case hex digits and a NUL. */
#define NCFG_MOBILITY_DOMAIN_TEXT_MAX 5

/*
 * The mobility domain an access point with fast roaming advertises: the one
 * the document states, lower-cased, or the first two octets of SHA-256 over
 * the SSID's bytes. **Derived so that two machines agree without being told
 * to**: every access point of a network has to name the same domain, and
 * netcfgd runs one machine at a time. The derivation is a wire fact once
 * shipped -- changing it splits every network between versions.
 */
void ncfg_access_point_mobility_domain(const ncfg_access_point_t *point,
    char out[NCFG_MOBILITY_DOMAIN_TEXT_MAX]);

/* ------------------------------------------------------------------------ *
 * Policy routing rules
 * ------------------------------------------------------------------------ */

/*
 * One policy routing rule.
 *
 * A route says where a packet goes; a rule says which set of routes is
 * consulted in the first place. Host-wide rather than per-interface: rules are
 * selected by priority across the whole system and two interfaces' rules
 * interleave by number, so attaching them to an interface would make the
 * ordering something you had to reconstruct by reading every block.
 *
 * The field set is deliberately the one `ip rule` exposes and no more.
 */
typedef struct {
	/* A handle from the block label. Rules are the one thing here the kernel
	 * identifies purely by number, and "rule 100 conflicts with rule 200"
	 * tells an operator nothing they did not already see. */
	char         *id;
	/* Required, not defaulted. The kernel will assign one, but an unnumbered
	 * rule lands wherever the kernel puts it and two applies can produce
	 * different orders -- which makes the document stop describing the
	 * system. */
	int64_t       priority;
	int           family; /* ncfg_rule_family_t, from value.h */
	char         *from;
	char         *to;
	char         *iif;
	char         *oif;
	/* netcfgd never sets a mark; routing on one somebody else set is exactly
	 * what this is for. Marking a packet is classification, which would be the
	 * first step across the line 0022 draws. */
	ncfg_optint_t fwmark;
	ncfg_optint_t fwmask;
	ncfg_optint_t table;
	int           action; /* ncfg_rule_action_t, from value.h */
	/* The `suppress_prefixlength 0` trick: consult the main table but skip its
	 * default route, so a more specific rule below can catch it. */
	ncfg_optint_t suppress_prefixlength;
	int           l3mdev;
	int           invert;
} ncfg_routing_rule_t;

/* ------------------------------------------------------------------------ *
 * Bluetooth devices and linksets
 * ------------------------------------------------------------------------ */

/*
 * One Bluetooth device the configuration describes (0149).
 *
 * A device is a block like a network -- labelled by a handle the operator
 * chose, carrying the address as a fact. **No pairing state and no codec**:
 * whether a device is paired is a fact about the adapter's key store,
 * established interactively, and writing it here would be a second source of
 * truth for something netcfgd does not own.
 *
 * **And nothing acts on it, by decision rather than by omission** -- 0272,
 * taken 2026-10-15. netcfgd observes Bluetooth adapters and reports them:
 * `ncfg_observe_bluetooth` names each one and resolves its rfkill switch, and
 * `tests/live/bluetooth.sh` checks that against a virtual controller. It does
 * not pair, connect, or bring a `pan` link up, and it is not waiting for a
 * pass that would. The reason is the paragraph above carried to its
 * conclusion: a daemon reconciling unattended has nobody to ask for the
 * consent pairing requires, so the half netcfgd could automate is the half it
 * has no business owning.
 *
 * The block therefore labels facts rather than requesting actions, and
 * `plan/build.c` says so to anyone who writes one.
 */
typedef struct {
	char *id;      /* the operator's handle, and the sorting key */
	char *address; /* uppercase and colon-separated, which is the fact */
	int   profile; /* ncfg_bluetooth_profile_t, from value.h */
	int   autoconnect;
} ncfg_bluetooth_device_t;

/* The set that carries the default route, by name. A name rather than an
 * `uplink = true` field, because a flag would need a rule saying what two of
 * them mean and a name cannot be ambiguous. */
#define NCFG_LINKSET_UPLINK "uplink"

/*
 * A radio's rank after a cable: dhcpcd's own number for a radio, 3000 +
 * ifindex against a wired lease's 1000 + ifindex (10.1038). Activation writes
 * it, and `cable_and_wifi = "switch"` gives it to a radio that has none.
 */
#define NCFG_RADIO_PREFERENCE 3000

/* Free an interface's addressing and its `dns`, leaving it with neither: a
 * member of a bond the compiler made takes no address of its own (10.1040). */
void ncfg_interface_drop_addressing(struct ncfg_interface *interface);

/*
 * A named set of links, one of which is used at a time.
 *
 * Failover said once, for links of any kind: a laptop with a cable and two
 * saved networks, a router with fibre and an LTE modem behind it. **A linkset
 * is itself a link**, so a set composes into another set.
 */
typedef struct {
	char  *name; /* the sorting key */
	/* **A ranked list, not a set**, which is why nothing sorts it: a bond's
	 * members are interchangeable and get sorted into canonical order, and
	 * these are not -- the order is the operator saying which of two equally
	 * ranked links they would rather be on. */
	char **members;
	size_t member_count;
} ncfg_linkset_t;

/* ------------------------------------------------------------------------ *
 * Host-wide policy
 * ------------------------------------------------------------------------ */

/*
 * Who a tier is open to.
 *
 * Four shapes, deliberately, and no expression language: every authorisation
 * system that grew one did so a reasonable extension at a time and ended up as
 * something operators copy from forums without understanding.
 */
typedef enum {
	NCFG_PRINCIPAL_ROOT, /* the default for every tier */
	NCFG_PRINCIPAL_ANY,
	NCFG_PRINCIPAL_USER,
	NCFG_PRINCIPAL_GROUP
} ncfg_principal_kind_t;

typedef struct {
	int   kind; /* ncfg_principal_kind_t */
	char *name; /* for USER and GROUP */
} ncfg_principal_t;

/*
 * One user's grant (0347): what a local user may do through netcfgd, and
 * whether through this machine they reach the rest of the estate.
 *
 * **Being in the `netcfgd` group is only the way to the socket.** What a user
 * may do there is this, set by an administrator for that user and this app --
 * raidcfgd keeps its own -- from this machine or any other in the estate.
 * `none` shuts a member of the group out without taking them out of it.
 */
typedef enum {
	NCFG_GRANT_NONE = 0,
	NCFG_GRANT_VIEW,
	NCFG_GRANT_LAPTOP,
	NCFG_GRANT_ADMIN
} ncfg_grant_tier_t;

typedef struct {
	char *user;   /* the sorting key: a local user name */
	int   tier;   /* ncfg_grant_tier_t */
	int   estate; /* through this machine's daemon, the estate's other hosts too */
} ncfg_grant_t;

/* The three tiers of 0327, one principal each; a higher grant includes the
 * lower ones. A user named in `users` is judged by that grant alone; anybody
 * else by the principals (0347). */
typedef struct {
	ncfg_principal_t view;
	ncfg_principal_t laptop;
	ncfg_principal_t root;
	ncfg_grant_t    *users;
	size_t           user_count;
} ncfg_control_t;

/* The grant written for `user`, or NULL. */
const ncfg_grant_t *ncfg_control_grant(const ncfg_control_t *control, const char *user);
/* `none`, `view`, `laptop`, `admin`, or NULL. */
const char         *ncfg_grant_tier_word(int tier);
/* A name a grant may hold: as useradd takes one -- letters, digits, `.`, `_`
 * and `-`, not first, at most 32 bytes. */
int                 ncfg_grant_user_valid(const char *name);
/* The tier a word names, `root` read as `admin`; -1 for none of them. */
int                 ncfg_grant_tier_of_word(const char *word);

/*
 * What the tiers are open to where no configuration says (project.md 10.994):
 * `view` and `laptop` -- reading, joining and leaving networks, a radio or a
 * tunnel up and down -- to the `netcfgd` group the package makes, empty until
 * somebody is put in it, so joining it is the act that grants; `root` stays
 * root's, which a member reaches through the window's administrator mode
 * (0118). The holder, 2026-12-12: a user in that group can do it all on a new
 * installation, with no step after it, and the default is the wifi tier. A
 * machine with no such group grants nobody but root by it. A document's tiers
 * start here and a written key replaces one; a daemon that has no document at
 * all stays root-only, its policy zeroed.
 */
#define NCFG_DEFAULT_GROUP "netcfgd"
int  ncfg_principal_set_default(ncfg_principal_t *principal);
int  ncfg_principal_is_default(const ncfg_principal_t *principal);
int  ncfg_control_set_default(ncfg_control_t *control);
int  ncfg_control_is_default(const ncfg_control_t *control);

/*
 * Which tiers a caller that arrived on the remote socket may use at all.
 *
 * **Booleans and not principals**, which is 0128's substance: the local policy
 * names `user:alice` and checks it against `SO_PEERCRED`, and none of that can
 * mean anything for a connection the agent terminated, because every remote
 * caller arrives as the agent. Everything is false by default.
 */
typedef struct {
	int              view;
	int              laptop;
	int              root;
	/* A principal where the tiers are booleans, and not the asymmetry 0128
	 * rejected: this describes the process on *this* machine holding the other
	 * end of the unix socket, which is exactly what `SO_PEERCRED` answers.
	 * Root by default, so a machine that opens remote access without saying
	 * who runs the agent has a socket only root can reach (0159). */
	ncfg_principal_t agent;
	/* **How far a visitor may go** (10.1047): somebody let in by fuzznet's
	 * `visit/` settings -- a login, or a contact who is no member -- is none of
	 * this machine's users nor of its estate. An `ncfg_visitors_t` where
	 * `has`; nobody where unwritten, and a visitor's own grant from fuzznet
	 * caps it again. */
	ncfg_optint_t    visitors;
} ncfg_remote_policy_t;

/* The highest tier a visitor reaches (10.1047), in tier order. */
typedef enum {
	NCFG_VISITORS_NONE,
	NCFG_VISITORS_VIEW,
	NCFG_VISITORS_LAPTOP,
	NCFG_VISITORS_ADMIN,
} ncfg_visitors_t;

/*
 * UPnP IGD and NAT-PMP/PCP on a router (0310): miniupnpd, started by netcfgd,
 * listening on `lan` and mapping ports on `uplink`.
 *
 * **Absent is off, and the pointer is what says so**, as the firewall's is: a
 * document that never mentions it is the document it was. `secure_mode` is not
 * a field because it is always on -- a client maps ports only to itself -- and
 * NAT-PMP is not one either: the holder asked for both, on one switch.
 */
typedef struct {
	char  **lan;
	size_t  lan_count;
	char   *uplink;
} ncfg_upnp_t;

/*
 * What counts as using a link, so the planner will not cut it, and as using
 * the machine, so it is held up (project.md 10.1041, 10.1042):
 *
 *     global { in_use { nfs = false; ssh = false; estate = false } }
 *
 * **Each a choice, absent meaning the default** (on, all three today), so a
 * document that never wrote one follows the build: `nfs` an NFS client of
 * this machine or a share it mounts, which also holds the server up; `ssh` a
 * session to this machine's sshd, which guards its link and holds nothing;
 * `estate` an operator of the estate acting on this machine now, likewise.
 */
typedef struct {
	ncfg_optbool_t nfs;
	ncfg_optbool_t ssh;
	ncfg_optbool_t estate;
} ncfg_in_use_policy_t;

/* What the document says should count as connected. */
typedef enum {
	NCFG_REQUIRES_ROUTE, /* a default route; what a machine with no probe can know */
	NCFG_REQUIRES_PROBE, /* for a machine behind a captive portal, where a route proves nothing */
	NCFG_REQUIRES_ADDRESS /* for a machine whose job is its own subnet */
} ncfg_requires_t;

/*
 * Which links count, and what counts as connected.
 *
 * **`docker0` is why `ignore` exists.** It is down and holds `172.17.0.1/16`
 * on any machine with docker installed, and both trays counted any addressed
 * interface that was not `lo` -- so a wired-only machine with no network at
 * all reported itself locally connected, naming a bridge to nowhere. Writing
 * `ignore` **replaces** the default list rather than adding to it.
 */
typedef struct {
	int     requires_; /* ncfg_requires_t; `requires` is C++'s and reads worse */
	char  **ignore;
	size_t  ignore_count;
} ncfg_connectivity_policy_t;

/* The patterns a document that says nothing gets. A trailing `*` is a prefix,
 * and there is no other wildcard: this is a short list of families, not a
 * matching language. */
extern const char *const ncfg_connectivity_default_ignore[];
extern const size_t      ncfg_connectivity_default_ignore_count;

/* Where the system hostname comes from. */
typedef enum {
	NCFG_HOSTNAME_POLICY_NONE, /* netcfgd does not manage it */
	NCFG_HOSTNAME_POLICY_FROM_DHCP,
	NCFG_HOSTNAME_POLICY_STATIC
} ncfg_hostname_policy_kind_t;

typedef struct {
	int   kind; /* ncfg_hostname_policy_kind_t */
	char *name; /* for STATIC */
} ncfg_hostname_policy_t;

/*
 * Whether this host does networking at all.
 *
 * The switch a "no networking" profile needs: a profile is a set of drop-ins
 * and the config language has no wildcard, so a profile cannot say "every
 * interface on this machine, down" -- it would have to name them, and the
 * names differ per machine. It is not `managed = false`: unmanaged means
 * netcfgd does not touch the interface and the machine keeps talking, off
 * means the links go down and the addresses are withdrawn.
 */
typedef enum {
	NCFG_NETWORKING_ON,
	NCFG_NETWORKING_OFF
} ncfg_networking_t;

/*
 * Flow offload (0319): established TCP and UDP flows moved to a flowtable in
 * netcfgd's own nftables table, forwarded past the stack in software or handed
 * to the switch silicon. **Absent is off**, as firewall4's is, and is the
 * `has` of the `ncfg_optint_t` that carries this.
 */
typedef enum {
	NCFG_FLOW_OFFLOAD_SOFTWARE,
	NCFG_FLOW_OFFLOAD_HARDWARE
} ncfg_flow_offload_t;

typedef struct {
	/* The fallback DNS scope. Per-interface policies are scopes in their own
	 * right rather than overlays on this one (`doc/decision/0007`). */
	ncfg_dns_policy_t          dns;
	/* ncfg_drift_policy_t where `has`. **Absent means "follow the default"**,
	 * which is reconcile today (10.770, as 10.767 for a probe): a profile
	 * saved from `on_drift = "reconcile"` must keep it if the default moves.
	 * What the daemon acts on is `ncfg_on_drift_default`. */
	ncfg_optint_t              on_drift_default;
	ncfg_optint_t              confirm_default;  /* seconds */
	int                        networking;       /* ncfg_networking_t */
	ncfg_optint_t              flow_offload;     /* ncfg_flow_offload_t; absent is off */
	/* **Absent is the default and is not a profile called "none"** (0151): a
	 * machine with hand-written configuration and no selection is not running
	 * a profile, and spelling that state as one would make it permanently
	 * confusable with the shipped `offline` profile in every diagnostic. */
	char                      *profile;
	/*
	 * `global { regdom = "DE" }`: the wireless regulatory domain this machine
	 * is held to when no access point says otherwise, uppercased. NULL where
	 * the configuration leaves it to the kernel.
	 *
	 * **In `global` because the domain is one setting per kernel** (0296,
	 * doc/journal.md 10.585): a radio's own `regdom` was a per-device key for a
	 * per-machine fact. Measured there too, and it decides how this is set:
	 * while a radio is associated the kernel follows the access point's
	 * country, and on going idle it returns to the one set here by itself.
	 * So the planner sets it only with no radio associated, and never fights
	 * an access point. The cost is the one 10.585 measured: a country set
	 * here strands the machine in that country's gaps elsewhere -- and the
	 * gain is 6 GHz on a machine that stays put, which the world domain
	 * switches off.
	 */
	char                      *regdom;
	ncfg_hostname_policy_t     hostname_policy;
	ncfg_control_t             control;
	/* Separate from `control` because the two cannot be one sentence: the
	 * local policy is principals checked against peer credentials, and a
	 * remote caller has none the daemon can see (0128). */
	ncfg_remote_policy_t       remote;
	/* Host-wide rather than per-interface, because the question is about the
	 * machine: a tray icon says whether *this computer* is on the network, and
	 * an answer assembled per interface is the thing four clients were each
	 * assembling differently. */
	/*
	 * **Values netcfgd may not set, by subject key** (0290).
	 *
	 * Each entry is an `ncfg_op_subject` key -- `mtu:eth0`,
	 * `addr:eth0/192.0.2.10/24`, `nat:host` -- naming a value something
	 * outside netcfgd configured. The planner refuses any action against a
	 * listed subject and says so in the plan, which is 0010's rule that a
	 * plan must not lie, applied to a value rather than to a link.
	 *
	 * **There is no per-apply override**, unlike a guard's
	 * `--allow-disruption`: the only route is to remove the entry, which is a
	 * second deliberate change. That is what stops a document written
	 * elsewhere from stomping a locked value in one sweep (0285, 0289).
	 *
	 * **Keys are strings and a typo names nothing**, which is the cost of
	 * reusing the subject vocabulary rather than inventing a typed one. A lock
	 * that matched no action in a plan is reported for that reason -- the
	 * alternative is a lock an operator believes in and that protects nothing.
	 */
	char                     **locked;
	size_t                     locked_count;
	ncfg_connectivity_policy_t connectivity;
	/* UPnP and NAT-PMP, or NULL for off (0310). */
	ncfg_upnp_t               *upnp;
	/* A provider's television carried from `uplink` to `lan` (10.1178), or NULL for off. */
	ncfg_upnp_t               *iptv;
	/* The /64 on `uplink` shared by the hosts on `lan` (10.1179), or NULL for off. */
	ncfg_upnp_t               *ipv6_relay;
	/* The interfaces mDNS is carried between (10.1176); none is off. */
	char                     **mdns_between;
	size_t                     mdns_between_count;
	/* What counts as using a link (10.1042), or NULL for every default. */
	ncfg_in_use_policy_t      *in_use;
} ncfg_globals_t;

/* ------------------------------------------------------------------------ *
 * The document
 * ------------------------------------------------------------------------ */

/*
 * Layer one's firewall: named rules in netcfgd's own table (0294).
 *
 * **The action is the keyword and the name is the identity**, which is 0294's
 * grammar and both halves are deliberate. `rule` is already policy routing's
 * word in this language -- `ncfg_routing_rule_t` above -- and `code-style.md`
 * asks for one word per concept; and 0287 needs a rule to carry its own
 * standing, which a position in a list cannot be, because inserting a rule
 * above it renames everything below.
 *
 * **The vocabulary is enumerated and small, and widening it is a decision**,
 * which is the discipline 0293 puts on the optional-action list for the same
 * reason: a match that goes in cannot come out. Absent from version one and
 * listed there rather than here: rate limits, marks, logging, sets and maps
 * (layer four's), and raw nftables text.
 */
typedef enum {
	NCFG_FIREWALL_ACCEPT,
	NCFG_FIREWALL_DROP,
	NCFG_FIREWALL_REJECT,
	/* A slot's only (10.933): its members counted and no verdict, so the
	 * packet goes on -- a set other rules name, `@slot:NAME`. No rule takes
	 * it: a rule with no verdict would only count. */
	NCFG_FIREWALL_NONE,
	/* Into a chain of the firewall's own (10.1011), named by the rule's
	 * `jump`: back here at its end, or, for `goto`, to what called this one. */
	NCFG_FIREWALL_JUMP,
	NCFG_FIREWALL_GOTO,
	/* Back to the rule that jumped, and from a base chain to its policy
	 * (10.1058). */
	NCFG_FIREWALL_RETURN
} ncfg_firewall_action_t;

/* A chain's policy, which is what happens to a packet no rule matched. Only
 * two of the actions make sense here: a policy cannot reject, nftables having
 * no `policy reject`, and a document that asks for one is refused by the
 * lowerer rather than rendered into something else. */
typedef enum {
	NCFG_FIREWALL_POLICY_ACCEPT,
	NCFG_FIREWALL_POLICY_DROP
} ncfg_firewall_policy_t;

typedef enum {
	NCFG_FIREWALL_PROTO_ANY,
	NCFG_FIREWALL_PROTO_TCP,
	NCFG_FIREWALL_PROTO_UDP,
	NCFG_FIREWALL_PROTO_ICMP,
	NCFG_FIREWALL_PROTO_ICMPV6,
	/* The protocols netcfgd's own tunnels and IPsec carry (0335), after the
	 * first five so that no stored value moves. */
	NCFG_FIREWALL_PROTO_GRE,
	NCFG_FIREWALL_PROTO_ESP,
	NCFG_FIREWALL_PROTO_AH,
	NCFG_FIREWALL_PROTO_SCTP,
	NCFG_FIREWALL_PROTO_IPIP,
	NCFG_FIREWALL_PROTO_SIT,
	/* The rest an operator names (10.1004), after the earlier ones so that
	 * no stored value moves; and any other by its number, `protocol_number`. */
	NCFG_FIREWALL_PROTO_IGMP,
	NCFG_FIREWALL_PROTO_DCCP,
	NCFG_FIREWALL_PROTO_OSPF,
	NCFG_FIREWALL_PROTO_PIM,
	NCFG_FIREWALL_PROTO_VRRP,
	NCFG_FIREWALL_PROTO_L2TP,
	NCFG_FIREWALL_PROTO_UDPLITE,
	NCFG_FIREWALL_PROTO_NUMBER
} ncfg_firewall_protocol_t;

typedef enum {
	NCFG_FIREWALL_STATE_NEW,
	NCFG_FIREWALL_STATE_ESTABLISHED,
	NCFG_FIREWALL_STATE_RELATED,
	NCFG_FIREWALL_STATE_INVALID
} ncfg_firewall_state_t;

typedef struct {
	/* Unique within its chain, and what a red row names (0287). */
	char    *name;
	int      action;   /* ncfg_firewall_action_t */
	int      protocol; /* ncfg_firewall_protocol_t */
	/* The IP protocol's number where `protocol` is NCFG_FIREWALL_PROTO_NUMBER
	 * (10.1004), 0 otherwise and omitted then. */
	int64_t  protocol_number;
	/* Ports, which only a protocol that has them may carry -- the lowerer
	 * refuses `port` with `icmp`, since a document that compiles and cannot
	 * be rendered is worse than one that is refused. */
	int64_t *ports;
	size_t   port_count;
	/* Ranges of ports, "LOW-HIGH" with LOW below HIGH, written beside the
	 * single ones in `port` as `"1000-2000"` (0331). Omitted when empty, so
	 * every ruleset before it is the document it was. */
	char   **port_ranges;
	size_t   port_range_count;
	/* ICMP or ICMPv6 message types, 0 to 255, for a rule of that protocol
	 * (0333) -- written by name or number, kept as numbers. Omitted when
	 * empty. */
	int64_t *icmp_types;
	size_t   icmp_type_count;
	/* Addresses or CIDRs as the document spells them, either family. Held as
	 * written rather than parsed, for the reason `addressing` is: the renderer
	 * has to put back what the operator wrote. */
	char   **from;
	size_t   from_count;
	char   **to;
	size_t   to_count;
	/* The device, which hook decides the meaning of: an input or forward
	 * chain reads it as the arriving interface and an output chain as the
	 * leaving one. */
	char    *interface;
	/* The interface a forwarded packet leaves by (0302): forward chain only,
	 * where `interface` is the one it arrived on. NULL for any. */
	char    *out_interface;
	/*
	 * Conntrack states as the document spells them -- `new`, `established`,
	 * `related`, `invalid` -- and **the lowerer refuses any other word**, so
	 * a reader may treat this as `ncfg_firewall_state_t` spelled out.
	 *
	 * Words rather than a list of the enum, for two reasons that are the
	 * model's rather than the table's: `ct state` is a SET in nftables, so
	 * the order carries no meaning and canonicalising it would make a
	 * document render differently from how it was written; and the field
	 * table has no list-of-enum kind, so the alternative was four booleans
	 * whose JSON says four things where the operator wrote one.
	 */
	char   **states;
	size_t   state_count;
	/*
	 * Whether the connection's destination was translated -- nftables' `ct
	 * status dnat` (0310). What lets a forward chain that drops by policy
	 * pass the mappings miniupnpd makes, and a port forward's traffic (0298),
	 * in a rule the operator wrote rather than one netcfgd added unseen.
	 * Omitted when false, so every ruleset before it is the document it was.
	 */
	int      translated;
	/*
	 * `log = true`: a matching packet is written to the kernel log as well,
	 * at most ten a minute for the rule, with `netcfgd CHAIN/NAME: ` before
	 * it (0330). Omitted when false, so every ruleset before it is the
	 * document it was.
	 */
	int      log;
	/*
	 * `reset = true` on a `reject` of tcp: the answer is a TCP reset rather
	 * than ICMP port-unreachable (0332) -- what a closed port says, so the
	 * caller stops at once instead of retrying. Omitted when false.
	 */
	int      reset;
	/*
	 * `over`: the rule matches a source address's packets only past this
	 * rate, per source, kept as "COUNT/SECONDSs" -- `"8/900s"` -- however it
	 * was written (project.md 10.885). An nftables meter: a set keyed on the
	 * source address whose entries carry a limit. What an iptables `recent`
	 * brute guard did. NULL where unset, and omitted then, so every ruleset
	 * before it is the document it was.
	 */
	char    *over;
	/*
	 * The sending station's hardware address, nftables' `ether saddr`
	 * (doc/journal.md 10.592): exact addresses and `aa:bb:cc:*` prefixes,
	 * normalised and sorted, since a station match is a set. A prefix is
	 * matched as a mask, which nftables does natively -- unlike hostapd, so
	 * here it works on every action. Resolved from `mac_lists` as an access
	 * point's stations are, and the same two fields beside it keep what was
	 * written for the renderer: `mac_written` is filled only where a list is
	 * named. All three omitted when empty.
	 */
	char   **mac;
	size_t   mac_count;
	char   **mac_lists;
	size_t   mac_list_count;
	char   **mac_written;
	size_t   mac_written_count;
	/*
	 * When the rule applies, in the machine's local time (doc/journal.md 10.663,
	 * `schedule.h`): `hours` normalised as "HH:MM-HH:MM", NULL for the whole
	 * day; `days` as `mon` to `sun` in week order, empty for every day. Both
	 * omitted when unset, so an unscheduled ruleset is the document it was.
	 */
	char    *hours;
	char   **days;
	size_t   day_count;
	/*
	 * The schedule as the kernel holds it, as `schedule.h`'s piece text. Set
	 * only on a rule rebuilt from what is installed -- an undo copy -- where
	 * the local schedule cannot be recovered; the builder then takes these
	 * as they are. A rule the compiler wrote never has them.
	 */
	char   **utc_pieces;
	size_t   utc_piece_count;
	/*
	 * **What the packet must not be**, one list per match (0345): `not_from`,
	 * `not_to`, `not_port`, `not_interface`, `not_out_interface`, `not_mac`,
	 * `not_icmp_type` and `not_protocol`. A packet matching any entry of any
	 * of them is not the rule's -- nftables' `!=`, every entry its own test --
	 * and the rule's positive matches still expand one kernel rule per
	 * combination. All omitted when empty, so every ruleset before 0345 is
	 * the document it was.
	 *
	 * Addresses are kept IPv4 first, then IPv6, then slots, each in the
	 * order written: an exclusion of one family is a test on that family's
	 * kernel rules only, and the undo copy reads them back in that order.
	 * Ports as text, a number or "LOW-HIGH", since both kinds share a list.
	 * Protocols as the words `protocol` takes.
	 */
	char   **not_from;
	size_t   not_from_count;
	char   **not_to;
	size_t   not_to_count;
	char   **not_ports;
	size_t   not_port_count;
	char   **not_interfaces;
	size_t   not_interface_count;
	char   **not_out_interfaces;
	size_t   not_out_interface_count;
	char   **not_mac;
	size_t   not_mac_count;
	int64_t *not_icmp_types;
	size_t   not_icmp_type_count;
	char   **not_protocols;
	size_t   not_protocol_count;
	/*
	 * The source port (10.997): numbers and "LOW-HIGH" ranges as text, as
	 * `not_ports` keeps them, for a protocol that has ports -- one kernel rule
	 * per entry, as `port` is; and the ones it must not be. Both omitted when
	 * empty.
	 */
	char   **source_ports;
	size_t   source_port_count;
	char   **not_source_ports;
	size_t   not_source_port_count;
	/*
	 * What a `reject` answers with, where it is not ICMP port-unreachable
	 * (10.998): `host-unreachable`, `no-route` or `admin-prohibited`, the
	 * codes nftables' `icmpx` has for both families. NULL for the default,
	 * and omitted then.
	 */
	char    *reject_with;
	/*
	 * TCP flags (10.999): those that must be set, and those that must be
	 * clear -- the rest not looked at -- as their words, `fin` to `cwr`, in
	 * the header's order. One test, `tcp flags & (both) == (set)`. Both
	 * omitted when empty.
	 */
	char   **tcp_flags;
	size_t   tcp_flag_count;
	char   **not_tcp_flags;
	size_t   not_tcp_flag_count;
	/*
	 * A rate for the whole rule, not per source (10.1000): `limit` matches
	 * packets while the rule is within it, `limit_over` those past it --
	 * nftables' `limit rate` and `limit rate over`. Kept as `over` is,
	 * "COUNT/SECONDSs", the count also the burst. At most one; NULL where
	 * unset, and omitted then.
	 */
	char    *limit;
	char    *limit_over;
	/*
	 * `connections_over = N` (10.1001): the rule matches a source address
	 * that has more than N connections open -- nftables' `ct count over N`
	 * in a set keyed on the source, as `over` keys its meter. 0 for none,
	 * and omitted then.
	 */
	int64_t  connections_over;
	/*
	 * Who sent it (10.1002), in `output` only, where a packet has a socket
	 * and the socket an owner: a user and a group, each a name or a number,
	 * kept as written and looked up when the rule is built; and the ones it
	 * must not be. NULL and empty where unset, and omitted then.
	 */
	char    *user;
	char    *group;
	char   **not_users;
	size_t   not_user_count;
	char   **not_groups;
	size_t   not_group_count;
	/*
	 * What the rule sets (0346), before its verdict, in this order:
	 * `restore_mark` (the connection's mark onto the packet), `set_mark`,
	 * `save_mark` (the packet's onto the connection), `set_ct_mark`,
	 * `set_dscp`. Marks as "0xVALUE" or "0xVALUE/0xMASK", lowercase hex;
	 * DSCP as its number, 0 to 63. And `notrack`, which writes the rule into
	 * the raw chain of its hook. Each omitted where unset.
	 */
	char         *set_mark;
	char         *set_ct_mark;
	int           restore_mark;
	int           save_mark;
	ncfg_optint_t set_dscp;
	int           notrack;
	/* `set_class = "DEVICE:CLASS"` (10.1008): the class of that device's
	 * htb tree a packet is queued in, as written. `class_id` is its handle,
	 * `0x6e0000 | minor`, resolved from the tree once every block is read:
	 * what the kernel's `meta priority` is set to, and what htb reads. */
	char         *set_class;
	int64_t       class_id;
	/* The chain of the firewall's own a `jump` or `goto` goes to (10.1011),
	 * NULL for any other action. */
	char         *jump;
	/* `spoofed = true` (10.1013): a packet whose source this host would not
	 * route back out of the interface it came in by -- the reverse-path
	 * check, nft's `fib saddr . iif oif missing`. */
	int           spoofed;
	/* `to_type` (10.1062): what kind of address the packet is for, as the
	 * routing table has it -- `local`, `broadcast` or `multicast` -- nft's
	 * `fib daddr type`. NULL for any. */
	char         *to_type;
	/* What it matches of the same (0346): marks as `set_mark` keeps them,
	 * DSCP as a number. Each omitted where unset. */
	char         *mark;
	char         *ct_mark;
	ncfg_optint_t dscp;
	/*
	 * Where `from`, `to`, `not_from` or `not_to` named a host list,
	 * `"@host_list:NAME"` (10.1005): what was written, lists and addresses
	 * in the order written, kept for the renderer; the list itself holds the
	 * addresses the names resolved to. Filled only where a list is named, so
	 * a rule naming none is the document it was.
	 */
	char        **from_written;
	size_t        from_written_count;
	char        **to_written;
	size_t        to_written_count;
	char        **not_from_written;
	size_t        not_from_written_count;
	char        **not_to_written;
	size_t        not_to_written_count;
} ncfg_firewall_rule_t;

/* A DSCP's number for a name -- `ef`, `cs0` to `cs7`, `af11` to `af43`, `le`
 * -- or for a decimal number 0 to 63, or -1; and the name for a number, or
 * NULL (0346). */
int         ncfg_firewall_dscp_number(const char *text);
const char *ncfg_firewall_dscp_name(int64_t number);

/* A mark as written, "0x20", "32", "0x20/0xf0", normalised to "0xVALUE" or
 * "0xVALUE/0xMASK" lowercase, into `out`: 1, or 0 for text that is not one
 * (0346). The value must lie inside the mask. */
int ncfg_firewall_mark_normal(const char *text, char *out, size_t out_size);
/* The value and mask of a normalised mark; the mask is all ones without one. */
int ncfg_firewall_mark_parts(const char *text, uint32_t *value, uint32_t *mask);

/* The word for an ICMPX code a reject may answer with (10.998), or NULL; and
 * the code for a word, or -1. Port-unreachable, the default, is a word too. */
const char *ncfg_firewall_reject_word(int code);
int         ncfg_firewall_reject_code(const char *word);

/* The kernel's route type for a `to_type` word, `RTN_LOCAL` and the like, or -1;
 * and the word for one, or NULL (10.1062). */
int         ncfg_firewall_to_type_code(const char *word);
const char *ncfg_firewall_to_type_word(int code);

/* A TCP flag's bit for its word, `fin` 0x01 to `cwr` 0x80, or 0; and the word
 * for bit `index`, 0 to 7, or NULL (10.999). */
unsigned    ncfg_firewall_tcp_flag_bit(const char *word);
const char *ncfg_firewall_tcp_flag_word(unsigned index);

/* At most this many entries in each of a rule's exclusion lists (0345): each
 * is a test in every kernel rule the rule becomes, and the reader holds them
 * in fixed room. */
#define NCFG_FIREWALL_NOT_MAX 16u

/*
 * The packet mark's bit netcfgd reserves (0338): a logged `over` rule's log
 * sets it where the meter is over, for its verdict's rule to match, and both
 * clear it again. A routing rule's `fwmark` or `fwmask` and a WireGuard
 * `fwmark` may not use it.
 */
#define NCFG_FIREWALL_MARK_BIT 0x80000000u

/* Which address of a packet a slot's members are matched against (0340). */
typedef enum {
	NCFG_FIREWALL_SLOT_FROM,
	NCFG_FIREWALL_SLOT_TO
} ncfg_firewall_slot_match_t;

/*
 * A slot (0340): a named set the chain opens for live updates, whose members
 * get `action` ahead of every rule in the chain (0339's precedence). The
 * document holds the slot and never its members -- membership is written
 * live, and is nobody's desired state.
 */
typedef struct {
	/* Unique across the whole firewall, since a live write names a slot and
	 * nothing else. */
	char   *name;
	int     action;  /* ncfg_firewall_action_t */
	int     match;   /* ncfg_firewall_slot_match_t */
	/* Seconds a member written with no lifetime of its own stays; 0 for
	 * until it is removed. */
	int64_t timeout;
	/* Opened by a zone naming it, `hosts = ["@slot:NAME"]`, not written
	 * (10.933): the renderer leaves it out, as it does a zone's rules. */
	int     zone;
} ncfg_firewall_slot_t;

/* At most this many slots in one firewall: each is two sets and two kernel
 * rules, and a live write searches them by name. */
#define NCFG_FIREWALL_SLOT_MAX 64u

/* The longest slot name: the set it becomes, `slot-NAME-4`, keeps within
 * nftables' set name and leaves the rule comment room. */
#define NCFG_FIREWALL_SLOT_NAME_MAX 48u

/*
 * A slot member's lifetime as written: a count and one of s, m, h or d --
 * "90s", "30m", "1h", "2d" -- at least a second and at most a week. The
 * language, `ncfg slot add --for` and the daemon read it the same way. 1 and
 * the seconds, or 0 for anything else.
 */
int ncfg_firewall_duration(const char *text, int64_t *seconds);

/* `seconds` written back in the largest unit that holds it exactly, so
 * "3600s" reads as "1h". */
void ncfg_firewall_duration_text(int64_t seconds, char *out, size_t out_size);

/* Whether `name` can name a slot: letters, digits, `-` and `_`, starting with
 * a letter, at most NCFG_FIREWALL_SLOT_NAME_MAX. Narrow because it becomes a
 * set name and travels in a live write. */
int ncfg_firewall_slot_name_valid(const char *name);

typedef struct {
	/* A chain of the firewall's own (10.1011): its name, NULL for the base
	 * chains, which have a hook and a policy instead. */
	char                 *name;
	int                   policy; /* ncfg_firewall_policy_t */
	ncfg_firewall_rule_t *rules;  /* in the document's order, never sorted */
	size_t                rule_count;
	/* After the rules so that a chain without slots is the document it was;
	 * in the order written, which is the order they are evaluated in. */
	ncfg_firewall_slot_t *slots;
	size_t                slot_count;
} ncfg_firewall_chain_t;

/*
 * The three base chains, hooked at filter priority 0 in the one table 0022
 * allows netcfgd -- which 0294 widens from "NAT and nothing else" to these
 * chains beside the NAT one, and widens in no other way.
 *
 * **Absent is not empty, and the pointer is what says so.** A document with
 * no `firewall` block has none of this and netcfgd writes no filter chains at
 * all; one with `firewall { input { policy = "accept" } }` writes an input
 * chain that accepts everything, which is a different machine. A flag beside
 * a zeroed struct was the first attempt and the witness caught it: an
 * `OMIT_EMPTY` struct is still written, so every document grew an empty
 * firewall and the frozen witness stopped matching itself byte for byte.
 */
typedef struct {
	ncfg_firewall_chain_t input;
	ncfg_firewall_chain_t forward;
	ncfg_firewall_chain_t output;
	/* The mangle-priority chains (0346), NULL where not written, so a
	 * firewall without them is the document it was. */
	ncfg_firewall_chain_t *prerouting;
	ncfg_firewall_chain_t *postrouting;
	/* The presets this firewall uses, in the order named (0341). Their rules
	 * are already in the chains, after the written ones, each named
	 * `PRESET/RULE`; the names are kept so the firewall renders as written.
	 * Omitted when empty, so a firewall with none is the document it was. */
	char                **presets;
	size_t                preset_count;
	/* The firewall's own chains (10.1011), sorted by name, reached only by
	 * a rule's `jump` or `goto`; omitted when empty. */
	ncfg_firewall_chain_t *chains;
	size_t                 chain_count;
	/* The host lists with a `file` that the rules name (10.1017), copied
	 * from the document whole, sorted by name: each is two kernel sets the
	 * transaction fills from the files. Omitted when empty. */
	ncfg_host_list_t      *lists;
	size_t                 list_count;
	/* The chains and tables this firewall took the place of (10.1057), as
	 * `iptables:filter/INPUT` and `nftables:inet/filter`: kept out of force
	 * while it stands, since the stricter of two firewalls wins. In the order
	 * written; omitted when empty. No part of the table itself. */
	char                 **replaces;
	size_t                 replace_count;
} ncfg_firewall_t;

/*
 * The whole-host desired state.
 *
 * This is the canonical form; the per-interface files under
 * `/run/netcfgd/desired/` are projections of it for convenience, not separate
 * documents.
 */
typedef struct {
	/* The document's own format, and **excluded from equality** for the reason
	 * `generated_by` is: the renderer cannot write it, so a document recompiled
	 * from a rendering carries this build's version rather than the original's,
	 * and a minor this build reads describes the same machine. `canonical.c`
	 * refuses a major it does not speak; a minor is accepted by design. */
	ncfg_version_t           schema_version;
	/* Informational provenance, and **excluded from equality**: two documents
	 * that differ only here describe the same desired state, and a plan
	 * computed from either must be identical. */
	char                    *generated_by;
	ncfg_globals_t           globals;
	ncfg_device_t           *devices; /* sorted by name */
	size_t                   device_count;
	ncfg_interface_t        *interfaces; /* sorted by name */
	size_t                   interface_count;
	ncfg_wifi_network_t     *networks; /* sorted by id */
	size_t                   network_count;
	/* Sorted by id, and not bound to an adapter for the reason a network is
	 * not bound to a radio: a device is a thing the machine uses, and which
	 * adapter reaches it is the machine's business. */
	ncfg_bluetooth_device_t *bluetooth;
	size_t                   bluetooth_count;
	ncfg_routing_rule_t     *rules; /* sorted by priority */
	size_t                   rule_count;
	ncfg_access_point_t     *access_points; /* sorted by id */
	size_t                   access_point_count;
	ncfg_linkset_t          *linksets; /* sorted by name */
	size_t                   linkset_count;
	/* Layer one's rules, last for the reason `bridge_vlans` is last on a
	 * device: the witness compares members in order, and a field appended
	 * leaves every document written before it unchanged. NULL where the
	 * document has no `firewall` block, which is not the same as one whose
	 * chains are empty. */
	ncfg_firewall_t         *firewall;
	/* After the firewall, for the same reason: a document with no `mesh` is
	 * the document it was. */
	ncfg_mesh_t             *meshes; /* sorted by id */
	size_t                   mesh_count;
	/* After the meshes, and omitted when empty, for the same reason. */
	ncfg_host_list_t        *host_lists; /* sorted by name */
	size_t                   host_list_count;
	/* After the host lists, and omitted when empty, for the same reason. */
	ncfg_dns_record_t       *dns_records; /* sorted by name */
	size_t                   dns_record_count;
	/* After the DNS records, and omitted when empty, for the same reason. */
	ncfg_block_list_t       *block_lists; /* sorted by name */
	size_t                   block_list_count;
	/* After everything else, and omitted when empty (10.927). */
	ncfg_zone_t             *zones; /* sorted by name */
	size_t                   zone_count;
	/* After the zones, and omitted when empty (10.1094). */
	ncfg_swconfig_t         *swconfigs; /* sorted by name */
	size_t                   swconfig_count;
	/* After the swconfig switches, and omitted when empty (10.1117). */
	ncfg_managed_switch_t   *managed_switches; /* sorted by name */
	size_t                   managed_switch_count;
	/* After the switches, and omitted when empty (10.1114). */
	ncfg_unifi_t            *unifis; /* sorted by name */
	size_t                   unifi_count;
} ncfg_document_t;

/* Whether uses of `kind` (`nfs`, `ssh`, `estate`) count here, the default
 * where the document says nothing. An unknown kind does not. */
int ncfg_in_use_counts(const ncfg_document_t *document, const char *kind);

/*
 * An empty document with every default in place.
 *
 * Worth having rather than a `calloc`, because a default is not the zero
 * value: `connectivity.ignore` is five strings that have to be allocated,
 * which is why this can fail. `on_drift_default` used to be the other, and
 * the one that mattered -- a zeroed document meant `report`, a daemon that
 * watches its configuration go unimplemented -- until it became optional
 * with its default in `ncfg_on_drift_default` (10.770), where a zero is
 * "not written" and so cannot mean `report` by accident.
 *
 * Allocated rather than filled in for a caller, so that there is one way to
 * free a document however it was made.
 */
ncfg_document_t *ncfg_document_new(char *err, size_t err_size);

/* The host-wide drift policy the daemon acts on: the one written, or
 * `reconcile`, the default the copyright holder chose (0132). An
 * `ncfg_drift_policy_t`. */
int ncfg_on_drift_default(const ncfg_globals_t *globals);

/*
 * Parse a document, **refusing anything this build cannot fully represent**,
 * and validate it.
 *
 * This is `Document::from_json`: an unknown member is refused rather than
 * ignored, because silently dropping one would mean acting on a subset of what
 * the author wrote. `text` need not be NUL-terminated.
 *
 * Returns NULL with a sentence in `err` naming the member, the block it was
 * in, or the invariant that failed.
 */
/* A firewall of the caller's own, and its release (10.592): what an op that
 * carries one holds, since a plan outlives the document it was made from.
 * NULL in, NULL out; NULL out otherwise means out of memory. */
ncfg_firewall_t *ncfg_firewall_copy(const ncfg_firewall_t *firewall);
void ncfg_firewall_free(ncfg_firewall_t *firewall);

/* Whether `text` can pin a host list's file (10.1017): 64 lowercase hex
 * digits, or "" for a file not pinned. */
int ncfg_host_list_sha256_valid(const char *text);

/* A rule's `protocol` as the language writes it, from the model's own word
 * table, which nft.c's agrees with; NULL out of range. */
const char *ncfg_firewall_protocol_word(int protocol);

/* The reverse, -1 for a word the language does not have. */
int ncfg_firewall_protocol_from_word(const char *word);

/* A protocol's IANA number, 0 for `any` and `number`. */
unsigned char ncfg_firewall_protocol_number(int protocol);

/* The protocol an IANA number is, NCFG_FIREWALL_PROTO_NUMBER where the
 * language has no word for it. */
int ncfg_firewall_protocol_of_number(unsigned char number);

/* Every chain a firewall may have, in one fixed order -- input, forward,
 * output, prerouting, postrouting -- by index below
 * NCFG_FIREWALL_CHAIN_COUNT: the chain, NULL where this firewall has none,
 * and its name in the language (0346). Past it, to
 * `ncfg_firewall_chain_total`, the firewall's own chains (10.1011), whose
 * name is their own. */
#define NCFG_FIREWALL_CHAIN_COUNT 5u
size_t                       ncfg_firewall_chain_total(const ncfg_firewall_t *firewall);
ncfg_firewall_chain_t       *ncfg_firewall_chain_of(ncfg_firewall_t *firewall, size_t index);
const ncfg_firewall_chain_t *ncfg_firewall_chain_at(const ncfg_firewall_t *firewall,
    size_t index);
const char                  *ncfg_firewall_chain_word(size_t index);
/* A DHCP server and every member its field table declares, then the struct:
 * one free that cannot fall behind a field added later (0303). */
void ncfg_dhcp_server_free(ncfg_dhcp_server_t *server);
/* One custom option's members, not the struct, which a list holds. */
void ncfg_dhcp_option_free(ncfg_dhcp_option_t *option);
/* One DNS record's members, not the struct, which a list holds (0303). */
void ncfg_dns_record_free(ncfg_dns_record_t *record);
void ncfg_unifi_free(ncfg_unifi_t *unifi);
/* One block list's members, not the struct (0305). */
void ncfg_block_list_free(ncfg_block_list_t *list);

ncfg_document_t *ncfg_document_read(const char *text, size_t length, char *err, size_t err_size);

/* Free the tree. A NULL document, and one never filled in, are nothing. */
void ncfg_document_free(ncfg_document_t *document);
/* One `managed_switch` block's members, not the block itself (10.1117). */
void ncfg_managed_switch_free(ncfg_managed_switch_t *sw);

/*
 * Release what one kind owns -- every arm, as the document's own free does --
 * and leave it zeroed. For the compiler, where a second kind block replaces
 * the first: assigning over it leaked a bridge's member list.
 */
void ncfg_interface_kind_release(ncfg_interface_kind_t *kind);

/*
 * The device block of that name, or NULL where the document has none.
 *
 * A linear scan, and here rather than in whichever module wanted it first:
 * "is this device managed" is asked by the planner, by the DNS scope rule and
 * by the daemon, and a lookup spelled once per asker is three places to get
 * the NULL handling wrong. The document's own lists are this header's to walk.
 *
 * **A device and an interface of one name are two blocks**, and a document may
 * have either without the other. An interface with no device block is the
 * ordinary case and it is managed, so a NULL answer here must not be read as
 * "unmanaged" -- every caller asks `device && !device->managed`.
 */
const ncfg_device_t *ncfg_document_device(const ncfg_document_t *document, const char *name);
/* The mesh a radio is given to, or NULL (10.588). One per radio, which the
 * compiler holds to. */
const ncfg_mesh_t *ncfg_document_mesh(const ncfg_document_t *document, const char *device);

/*
 * Put every list in its declared order.
 *
 * Sorting is by the key the schema names -- interfaces by name, networks by
 * id, WireGuard peers by name -- never by insertion order, which depends on
 * which drop-in file happened to be read first.
 */
void ncfg_document_canonicalize(ncfg_document_t *document);

/*
 * Check every invariant that makes a document meaningful.
 *
 * Returns the first violation, named specifically enough to fix: "invalid
 * document" is not a diagnostic.
 */
int ncfg_document_validate(const ncfg_document_t *document, char *err, size_t err_size);

/*
 * Write the document into `buf`.
 *
 * Member order is declaration order and a member that is at its default is
 * omitted exactly where the Rust omits it, so a document read and written back
 * is the document that arrived.
 */
/*
 * The members alone, into an object somebody else opened.
 *
 * `ncfg_observed_write_members`' reason, for the protocol's `document`
 * response: `{"response":"document",<the members>}`. One list of this model's
 * members, in the module that owns it.
 */
void ncfg_document_write_members(ncfg_json_writer_t *writer, const ncfg_document_t *document);

int ncfg_document_write(const ncfg_document_t *document, ncfg_buf_t *buf, char *err,
    size_t err_size);

/*
 * Canonicalise, validate and write, which is `to_json_canonical`.
 *
 * **Canonicalises in place**, where the Rust clones first. A clone of this
 * tree is a second full traversal for the benefit of a caller who wanted the
 * unsorted order back, and there is no such caller: sorting is what makes two
 * documents comparable.
 */
int ncfg_document_write_canonical(ncfg_document_t *document, ncfg_buf_t *buf, char *err,
    size_t err_size);

#endif /* NCFG_DOCUMENT_H */
