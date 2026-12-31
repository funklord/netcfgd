/*
 * scope.c -- the block defaults, the keys that depart from them, and the wire
 * numbers the travelling ones are carried under.
 *
 * `scope.h` carries why there are scopes, why a key is identified by its PATH
 * rather than by its name, and the rules the kind registry is kept under. This
 * carries the judgements, which is the part to disagree with in specifics.
 *
 * **In `compile/` because a key is the language's, not the document's.** The
 * model holds what a configuration means; this holds how far one of its
 * spellings travels, which is a fact about the file somebody writes.
 */
#include "ncfg/scope.h"

#include <string.h>

static const char *const BLOCK_NAMES[NCFG_BLOCK_COUNT] = { "global", "device", "interface",
	"network", "access_point", "bluetooth", "rule", "linkset", "firewall", "mesh",
	"host_list", "dns_record", "block_list", "switch", "preset", "zone", "translation",
	"swconfig", "managed_switch", "unifi" };

const char *ncfg_block_name(int block)
{
	if ((int)block < 0 || (int)block >= (int)NCFG_BLOCK_COUNT) {
		return "";
	}
	return BLOCK_NAMES[block];
}

int ncfg_block_from_name(const char *name, ncfg_block_t *out)
{
	int at;

	if (!name || !out) {
		return 0;
	}
	for (at = 0; at < (int)NCFG_BLOCK_COUNT; at++) {
		if (strcmp(name, BLOCK_NAMES[at]) == 0) {
			*out = (ncfg_block_t)at;
			return 1;
		}
	}
	return 0;
}

/*
 * THE BLOCK DEFAULTS
 *
 *   global        host-private. `hostname`, `networking`, `profile`,
 *                 `confirm`, `control` and `remote` are this machine's policy
 *                 about itself, and 0128 already settles who may ask it what.
 *   device        host-private, entire. A NIC's name, its MAC, its offloads:
 *                 nothing here is true of another box, and no exception is
 *                 plausible.
 *   interface     host. It describes THIS machine's participation, which the
 *                 estate should see -- and it carries most of the exceptions
 *                 in both directions, being the only genuinely mixed block.
 *   network       estate. An `ssid`, its security, its EAP identity: every
 *                 machine joining holds the same value and is correct.
 *   access_point  estate. Describing a network being offered is describing the
 *                 network.
 *   bluetooth     host-private. A paired device belongs to the machine it was
 *                 paired with, and pairing is not estate business.
 *   rule          group. Routing policy is a property of a zone rather than of
 *                 one machine, and rarely of every machine at once.
 *   linkset       host. Which of this machine's links are bonded is about this
 *                 machine, and an estate managing it wants to see it.
 *   firewall      host-private, and deliberately the narrowest for now. Layer
 *                 one is the operator's own rules for the host in front of
 *                 them (0294), and this header's rule decides it: widening a
 *                 scope publishes configuration the author never offered to
 *                 anyone, and narrowing one only fails to share something. A
 *                 host's security posture is the last thing to publish by
 *                 default. Layers two and three -- presets from a library,
 *                 zones from a controller -- are where group and estate
 *                 scopes belong, and 0284 has not decided their shape, so
 *                 nothing here pre-empts them.
 */
static const ncfg_scope_t BLOCK_DEFAULT[NCFG_BLOCK_COUNT] = {
	[NCFG_BLOCK_GLOBAL] = NCFG_SCOPE_HOST_PRIVATE,
	[NCFG_BLOCK_DEVICE] = NCFG_SCOPE_HOST_PRIVATE,
	[NCFG_BLOCK_INTERFACE] = NCFG_SCOPE_HOST,
	[NCFG_BLOCK_NETWORK] = NCFG_SCOPE_ESTATE,
	[NCFG_BLOCK_ACCESS_POINT] = NCFG_SCOPE_ESTATE,
	[NCFG_BLOCK_BLUETOOTH] = NCFG_SCOPE_HOST_PRIVATE,
	[NCFG_BLOCK_RULE] = NCFG_SCOPE_GROUP,
	[NCFG_BLOCK_LINKSET] = NCFG_SCOPE_HOST,
	[NCFG_BLOCK_FIREWALL] = NCFG_SCOPE_HOST_PRIVATE,
	/* The mesh is the estate's, as a network is: every node of it names the
	 * same one. Which radio joins it is this host's, below. */
	[NCFG_BLOCK_MESH] = NCFG_SCOPE_ESTATE,
	/* **The estate's, because the reference to it is** (10.591). An access
	 * point's `access_control` travels, and it may name a list: a list that
	 * stayed behind would arrive on the next host as a reference to nothing,
	 * which that host refuses. */
	[NCFG_BLOCK_HOST_LIST] = NCFG_SCOPE_ESTATE,
	/* A site's names: what one router's LANs answer, shared by the machines
	 * of that site rather than by the estate (0303). */
	[NCFG_BLOCK_DNS_RECORD] = NCFG_SCOPE_GROUP,
	/* What a site's LANs refuse to resolve, a site's as its names are
	 * (0305). */
	[NCFG_BLOCK_BLOCK_LIST] = NCFG_SCOPE_GROUP,
	/* Whether this machine's tunnel is up is this machine's, and the person
	 * at it is who flips it (0329). */
	[NCFG_BLOCK_SWITCH] = NCFG_SCOPE_HOST_PRIVATE,
	/* A firewall preset (0341) is a library's, and a library is what a group
	 * shares -- but its keys are a chain's and a rule's, nested, and the kind
	 * registry has no numbers for those. Host-private until it does, which
	 * is the narrow direction this header argues for. */
	[NCFG_BLOCK_PRESET] = NCFG_SCOPE_HOST_PRIVATE,
	/* A zone is the estate's by what it is (0284: the distributed,
	 * purpose-driven layer, 10.927): "guest" means one thing on every host,
	 * and which of a host's interfaces are in it is that host's, below. */
	[NCFG_BLOCK_ZONE] = NCFG_SCOPE_ESTATE,
	/* This machine's own, as the firewall it stands beside is. */
	[NCFG_BLOCK_TRANSLATION] = NCFG_SCOPE_HOST_PRIVATE,
	/* A switch is this machine's hardware, and its keys have no kind numbers
	 * to travel by: host-private, the narrow direction (10.1094). */
	[NCFG_BLOCK_SWCONFIG] = NCFG_SCOPE_HOST_PRIVATE,
	/* The host that reaches the switch sets it; another host's block for the
	 * same switch would be two setters of one table (10.1117). */
	[NCFG_BLOCK_MANAGED_SWITCH] = NCFG_SCOPE_HOST_PRIVATE,
	/* One host speaks to a controller, the one whose document holds its key
	 * reference and pin: host-private, so a block reaching every host does
	 * not have each of them writing the same networks (10.1114). */
	[NCFG_BLOCK_UNIFI] = NCFG_SCOPE_HOST_PRIVATE
};

ncfg_scope_t ncfg_block_default_scope(ncfg_block_t block)
{
	if ((int)block < 0 || (int)block >= (int)NCFG_BLOCK_COUNT) {
		return NCFG_SCOPE_HOST_PRIVATE;
	}
	return BLOCK_DEFAULT[block];
}

/*
 * THE SPELLINGS THAT MEAN ONE THING
 *
 * The language accepts a second spelling in two places, and a record carries a
 * meaning rather than a spelling -- so an alias resolves to its canonical path
 * before either table is consulted, and does not get a number of its own.
 *
 * **The canonical spelling is the unambiguous one**: the `dns`/`dns_*` family,
 * at the shallowest nesting its block offers. Inside a `dns { }` block the
 * prefix is redundant and the language lets it be dropped; outside one it is
 * the whole name.
 */
static const struct {
	ncfg_block_t block;
	const char  *alias;
	const char  *canonical;
} ALIASES[] = {
	/* `global` and `interface` both offer the seven dns keys at the top level
	 * and inside a `dns` block; the top-level spelling is canonical. */
	{ NCFG_BLOCK_GLOBAL, "dns.dns", "dns" },
	{ NCFG_BLOCK_GLOBAL, "dns.servers", "dns" },
	{ NCFG_BLOCK_GLOBAL, "dns.dns_search", "dns_search" },
	{ NCFG_BLOCK_GLOBAL, "dns.search", "dns_search" },
	{ NCFG_BLOCK_GLOBAL, "dns.dns_mode", "dns_mode" },
	{ NCFG_BLOCK_GLOBAL, "dns.mode", "dns_mode" },
	{ NCFG_BLOCK_GLOBAL, "dns.dns_domains", "dns_domains" },
	{ NCFG_BLOCK_GLOBAL, "dns.domains", "dns_domains" },
	{ NCFG_BLOCK_GLOBAL, "dns.dns_options", "dns_options" },
	{ NCFG_BLOCK_GLOBAL, "dns.options", "dns_options" },
	{ NCFG_BLOCK_GLOBAL, "dns.dns_transport", "dns_transport" },
	{ NCFG_BLOCK_GLOBAL, "dns.transport", "dns_transport" },
	{ NCFG_BLOCK_GLOBAL, "dns.dns_dnssec", "dns_dnssec" },
	{ NCFG_BLOCK_GLOBAL, "dns.dnssec", "dns_dnssec" },
	{ NCFG_BLOCK_INTERFACE, "dns.dns", "dns" },
	{ NCFG_BLOCK_INTERFACE, "dns.servers", "dns" },
	{ NCFG_BLOCK_INTERFACE, "dns.dns_search", "dns_search" },
	{ NCFG_BLOCK_INTERFACE, "dns.search", "dns_search" },
	{ NCFG_BLOCK_INTERFACE, "dns.dns_mode", "dns_mode" },
	{ NCFG_BLOCK_INTERFACE, "dns.mode", "dns_mode" },
	{ NCFG_BLOCK_INTERFACE, "dns.dns_domains", "dns_domains" },
	{ NCFG_BLOCK_INTERFACE, "dns.domains", "dns_domains" },
	{ NCFG_BLOCK_INTERFACE, "dns.dns_options", "dns_options" },
	{ NCFG_BLOCK_INTERFACE, "dns.options", "dns_options" },
	{ NCFG_BLOCK_INTERFACE, "dns.dns_transport", "dns_transport" },
	{ NCFG_BLOCK_INTERFACE, "dns.transport", "dns_transport" },
	{ NCFG_BLOCK_INTERFACE, "dns.dns_dnssec", "dns_dnssec" },
	{ NCFG_BLOCK_INTERFACE, "dns.dnssec", "dns_dnssec" },
	/* A `network` has the sub-block and no top-level spelling, so the
	 * canonical path keeps the prefix. */
	{ NCFG_BLOCK_NETWORK, "dns.servers", "dns.dns" },
	{ NCFG_BLOCK_NETWORK, "dns.search", "dns.dns_search" },
	{ NCFG_BLOCK_NETWORK, "dns.mode", "dns.dns_mode" },
	{ NCFG_BLOCK_NETWORK, "dns.domains", "dns.dns_domains" },
	{ NCFG_BLOCK_NETWORK, "dns.options", "dns.dns_options" },
	{ NCFG_BLOCK_NETWORK, "dns.transport", "dns.dns_transport" },
	{ NCFG_BLOCK_NETWORK, "dns.dnssec", "dns.dns_dnssec" },
	/* `lookup` and `table` are one field in `ncfg_lower_rule`. */
	{ NCFG_BLOCK_RULE, "lookup", "table" }
};

#define ALIAS_COUNT (sizeof(ALIASES) / sizeof(ALIASES[0]))

const char *ncfg_key_canonical(ncfg_block_t block, const char *path)
{
	size_t at;

	if (!path) {
		return NULL;
	}
	for (at = 0u; at < ALIAS_COUNT; at++) {
		if (ALIASES[at].block == block && strcmp(ALIASES[at].alias, path) == 0) {
			return ALIASES[at].canonical;
		}
	}
	return path;
}

/*
 * THE EXCEPTIONS, WHICH ARE THE DESIGN
 *
 * Read as: within this block, this path departs from the default. Everything
 * not named here takes its block's answer, which is what keeps the list short
 * enough to argue with.
 *
 * **A path covers what is under it**, so naming a sub-block host-private
 * settles every key inside it without listing them. Inheritance runs in the
 * narrow direction by construction: a key is looked up, then its parent, then
 * the block -- so widening something requires naming it, and nothing widens by
 * accident.
 */
static const struct {
	ncfg_block_t block;
	const char  *path;
	ncfg_scope_t scope;
} EXCEPTIONS[] = {
	/*
	 * `global`'s resolver and reachability answers are the estate's. What
	 * counts as being online, and which resolvers to ask, are the same
	 * question for every machine in a deployment and a different one per
	 * deployment -- which is the test in `scope.h` exactly.
	 */
	{ NCFG_BLOCK_GLOBAL, "dns", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_GLOBAL, "dns_mode", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_GLOBAL, "dns_search", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_GLOBAL, "dns_domains", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_GLOBAL, "dns_options", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_GLOBAL, "dns_transport", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_GLOBAL, "dns_dnssec", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_GLOBAL, "connectivity", NCFG_SCOPE_ESTATE },

	/*
	 * **`interface`'s hardware, program and topology keys go the other way**,
	 * down to host-private from the block's host.
	 *
	 * `mac`, `kind` and `master` name this machine's own hardware and
	 * topology -- and `kind` covers the whole sub-tree under it, which is
	 * where a bridge's members and a tunnel's endpoints live.
	 *
	 * `probe.command` and `probe.args` are a program and its argument vector,
	 * and those are host-private **by the brief's rule rather than by
	 * preference**: a non-local document may reference only paths that
	 * already exist on the device, because "a document that can carry shell
	 * is remote code execution with extra steps".
	 *
	 * `advertise.backend` names which router-advertisement daemon is
	 * installed here, `ethtool` this NIC's offloads and `qdisc` its queueing
	 * discipline. None of the three is true of another box.
	 */
	{ NCFG_BLOCK_INTERFACE, "mac", NCFG_SCOPE_HOST_PRIVATE },
	{ NCFG_BLOCK_INTERFACE, "kind", NCFG_SCOPE_HOST_PRIVATE },
	{ NCFG_BLOCK_INTERFACE, "master", NCFG_SCOPE_HOST_PRIVATE },
	{ NCFG_BLOCK_INTERFACE, "qdisc", NCFG_SCOPE_HOST_PRIVATE },
	{ NCFG_BLOCK_INTERFACE, "ethtool", NCFG_SCOPE_HOST_PRIVATE },
	{ NCFG_BLOCK_INTERFACE, "probe.command", NCFG_SCOPE_HOST_PRIVATE },
	{ NCFG_BLOCK_INTERFACE, "probe.args", NCFG_SCOPE_HOST_PRIVATE },
	{ NCFG_BLOCK_INTERFACE, "advertise.backend", NCFG_SCOPE_HOST_PRIVATE },

	/*
	 * And its network-describing keys go up.
	 *
	 * **`advertise.prefix` and `config` are the pair 10.353 turned on**, once
	 * the keys were read rather than remembered -- 10.326. A prefix this link
	 * ANNOUNCES is a fact about the segment that every router on it must
	 * agree about, while `config` is which address this machine takes within
	 * it, and stays at the block's `host`: about this machine, and replicated
	 * so the estate can see and manage it. Those two being different scopes
	 * is what a local/network boolean could not express.
	 */
	{ NCFG_BLOCK_INTERFACE, "vlans", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "nat", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "nat_address", NCFG_SCOPE_GROUP },
	/* The clamp goes with the NAT it usually sits beside (0334). */
	{ NCFG_BLOCK_INTERFACE, "clamp_mss", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "advertise.prefix", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "advertise.prefixes", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "advertise.lifetime", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "advertise.managed", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "advertise.other", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "advertise.other_config", NCFG_SCOPE_GROUP },
	{ NCFG_BLOCK_INTERFACE, "dns", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_INTERFACE, "dns_mode", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_INTERFACE, "dns_search", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_INTERFACE, "dns_domains", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_INTERFACE, "dns_options", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_INTERFACE, "dns_transport", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_INTERFACE, "dns_dnssec", NCFG_SCOPE_ESTATE },
	{ NCFG_BLOCK_INTERFACE, "advertise.dns", NCFG_SCOPE_ESTATE },

	/*
	 * A hook is a path on the machine that runs them, so it cannot travel
	 * even though the block around it does. Same rule as `probe.command`, and
	 * these are the exceptions that go downward out of an estate-wide block.
	 *
	 * **`hooks` is not an assignment key**: it is its own item in the
	 * grammar, which is why the registry gate exempts it by name rather than
	 * failing to find it among the key strings.
	 */
	{ NCFG_BLOCK_NETWORK, "hooks", NCFG_SCOPE_HOST_PRIVATE },

	/*
	 * An `access_point`'s `device` names which of THIS machine's radios
	 * offers the network. The network being offered is the estate's; which
	 * box offers it is not, and an estate holding this would tell every host
	 * to use one radio name.
	 */
	{ NCFG_BLOCK_ACCESS_POINT, "device", NCFG_SCOPE_HOST_PRIVATE },

	/*
	 * And the RADIUS server its stations' logins go to (10.947), with the
	 * secret this machine shares with it. The network is the estate's; where
	 * each machine offering it asks is that machine's own choice -- a site's
	 * server, or the netcfgd beside it -- so it is said in each node's own
	 * document and never replicated. A node that receives the network and
	 * has no `radius` of its own then names no security, and is refused
	 * rather than offering it open.
	 */
	{ NCFG_BLOCK_ACCESS_POINT, "wifi.radius", NCFG_SCOPE_HOST_PRIVATE },
	/* A `login` (10.954) for the same reason, and its certificate is this
	 * host's, which no other host should present. */
	{ NCFG_BLOCK_ACCESS_POINT, "wifi.login", NCFG_SCOPE_HOST_PRIVATE },

	/* A `mesh`'s `device`, for the access point's reason. */
	{ NCFG_BLOCK_MESH, "device", NCFG_SCOPE_HOST_PRIVATE }
};

#define EXCEPTION_COUNT (sizeof(EXCEPTIONS) / sizeof(EXCEPTIONS[0]))

/*
 * THE KIND REGISTRY -- see `scope.h` for the rules this table is kept under.
 *
 * **Numbers are grouped by block for a reader's sake and are not computed from
 * one.** A structured number would make the block taxonomy part of the wire
 * format, so renaming or splitting a block later would move every key under
 * it. The grouping is a convention for whoever allocates the next number; the
 * number itself is written out.
 *
 *     0x0001xxxx  global        0x0004xxxx  access_point
 *     0x0002xxxx  interface     0x0005xxxx  rule
 *     0x0003xxxx  network       0x0006xxxx  linkset
 *                               0x0007xxxx  mesh
 *                               0x0008xxxx  host_list
 *                               0x0009xxxx  zone
 *
 * `device` and `bluetooth` have no range because they are host-private
 * entire: nothing in them travels, so nothing in them has a number.
 */
static const struct {
	ncfg_block_t block;
	const char  *path;
	unsigned     kind;
} KINDS[] = {
	/* global -- only the keys that travel, which are the resolver and
	 * reachability answers. The rest of the block is this machine's policy
	 * about itself. */
	{ NCFG_BLOCK_GLOBAL, "dns", 0x00010001u },
	{ NCFG_BLOCK_GLOBAL, "dns_mode", 0x00010002u },
	{ NCFG_BLOCK_GLOBAL, "dns_search", 0x00010003u },
	{ NCFG_BLOCK_GLOBAL, "dns_domains", 0x00010004u },
	{ NCFG_BLOCK_GLOBAL, "connectivity.requires", 0x00010005u },
	{ NCFG_BLOCK_GLOBAL, "connectivity.ignore", 0x00010006u },
	{ NCFG_BLOCK_GLOBAL, "dns_options", 0x00010007u },
	{ NCFG_BLOCK_GLOBAL, "dns_transport", 0x00010008u },
	{ NCFG_BLOCK_GLOBAL, "dns_dnssec", 0x00010009u },

	/* interface -- the block travels by default, so this is everything
	 * except the host-private exceptions above. `config` and
	 * `advertise.prefix` are the pair the whole design turns on. */
	{ NCFG_BLOCK_INTERFACE, "config", 0x00020001u },
	{ NCFG_BLOCK_INTERFACE, "routes", 0x00020002u },
	{ NCFG_BLOCK_INTERFACE, "mtu", 0x00020003u },
	{ NCFG_BLOCK_INTERFACE, "vlans", 0x00020004u },
	{ NCFG_BLOCK_INTERFACE, "nat", 0x00020005u },
	{ NCFG_BLOCK_INTERFACE, "guard", 0x00020006u },
	{ NCFG_BLOCK_INTERFACE, "preference", 0x00020007u },
	{ NCFG_BLOCK_INTERFACE, "ipv6_token", 0x00020008u },
	{ NCFG_BLOCK_INTERFACE, "enabled", 0x00020009u },
	{ NCFG_BLOCK_INTERFACE, "forwarding", 0x0002000au },
	{ NCFG_BLOCK_INTERFACE, "on_drift", 0x0002000bu },
	{ NCFG_BLOCK_INTERFACE, "dns", 0x0002000cu },
	{ NCFG_BLOCK_INTERFACE, "dns_mode", 0x0002000du },
	{ NCFG_BLOCK_INTERFACE, "dns_search", 0x0002000eu },
	{ NCFG_BLOCK_INTERFACE, "dns_domains", 0x0002000fu },
	{ NCFG_BLOCK_INTERFACE, "advertise.prefix", 0x00020010u },
	{ NCFG_BLOCK_INTERFACE, "advertise.prefixes", 0x00020011u },
	{ NCFG_BLOCK_INTERFACE, "advertise.lifetime", 0x00020012u },
	{ NCFG_BLOCK_INTERFACE, "advertise.managed", 0x00020013u },
	{ NCFG_BLOCK_INTERFACE, "advertise.other", 0x00020014u },
	{ NCFG_BLOCK_INTERFACE, "advertise.other_config", 0x00020015u },
	{ NCFG_BLOCK_INTERFACE, "advertise.dns", 0x00020016u },
	{ NCFG_BLOCK_INTERFACE, "probe.interval", 0x00020017u },
	{ NCFG_BLOCK_INTERFACE, "probe.timeout", 0x00020018u },
	{ NCFG_BLOCK_INTERFACE, "probe.up_after", 0x00020019u },
	{ NCFG_BLOCK_INTERFACE, "probe.down_after", 0x0002001au },
	{ NCFG_BLOCK_INTERFACE, "probe.hold_down", 0x0002001bu },
	{ NCFG_BLOCK_INTERFACE, "probe.require_lease", 0x0002001cu },
	/* Wired 802.1X. `ca_cert`, `client_cert` and `private_key` are absent on
	 * purpose -- see THE THREE KEYS THAT HAVE NO NUMBER YET, below. */
	{ NCFG_BLOCK_INTERFACE, "dot1x.eap", 0x0002001du },
	{ NCFG_BLOCK_INTERFACE, "dot1x.identity", 0x0002001eu },
	{ NCFG_BLOCK_INTERFACE, "dot1x.anonymous_identity", 0x0002001fu },
	{ NCFG_BLOCK_INTERFACE, "dot1x.password", 0x00020020u },
	{ NCFG_BLOCK_INTERFACE, "dot1x.phase2", 0x00020021u },
	{ NCFG_BLOCK_INTERFACE, "dot1x.domain_suffix_match", 0x00020022u },
	/* A DHCP server (0297): what a network hands out, so the interface's,
	 * which travels with the block. */
	{ NCFG_BLOCK_INTERFACE, "dhcp_server.range", 0x00020023u },
	{ NCFG_BLOCK_INTERFACE, "dhcp_server.lease", 0x00020024u },
	{ NCFG_BLOCK_INTERFACE, "dhcp_server.dns", 0x00020025u },
	/* A reservation (10.605), the interface's as the range is. */
	{ NCFG_BLOCK_INTERFACE, "dhcp_server.host.mac", 0x00020026u },
	{ NCFG_BLOCK_INTERFACE, "dhcp_server.host.address", 0x00020027u },
	/* A port forward (0298), the interface's as `nat` is. */
	{ NCFG_BLOCK_INTERFACE, "port_forward.protocol", 0x00020028u },
	{ NCFG_BLOCK_INTERFACE, "port_forward.port", 0x00020029u },
	{ NCFG_BLOCK_INTERFACE, "port_forward.to", 0x0002002au },
	{ NCFG_BLOCK_INTERFACE, "port_forward.to_port", 0x0002002bu },
	{ NCFG_BLOCK_INTERFACE, "port_forward.hairpin", 0x0002002cu },
	{ NCFG_BLOCK_INTERFACE, "clamp_mss", 0x0002002du },
	{ NCFG_BLOCK_INTERFACE, "port_forward.from", 0x0002002eu },
	{ NCFG_BLOCK_INTERFACE, "dns_options", 0x0002002fu },
	{ NCFG_BLOCK_INTERFACE, "dns_transport", 0x00020030u },
	{ NCFG_BLOCK_INTERFACE, "dns_dnssec", 0x00020031u },
	/* Which zone a link is in travels as its address does: the estate sees
	 * and manages it, and it means the same on any host (10.927). */
	{ NCFG_BLOCK_INTERFACE, "zone", 0x00020032u },
	/* Source NAT to a fixed address, beside `nat` (10.1007). */
	{ NCFG_BLOCK_INTERFACE, "nat_address", 0x00020033u },
	/* Where a tunnel is not wanted (10.1186). */
	{ NCFG_BLOCK_INTERFACE, "away_from", 0x00020034u },
	/* What an uplink's plan lets it carry a month (10.1190): this host's own. */
	{ NCFG_BLOCK_INTERFACE, "data_limit", 0x00020035u },
	{ NCFG_BLOCK_INTERFACE, "data_limit_day", 0x00020036u },

	/*
	 * network -- estate-wide entire but for its hooks, so everything the
	 * grammar accepts has a number.
	 *
	 * **A credential travels as a reference and never as a value.**
	 * `ncfg_as_secret` refuses a bare string and takes only `@secret:NAME`,
	 * whose value lives in /etc/netcfgd/secrets/NAME at 0600 on each machine.
	 * So `wifi.psk` carries a name the estate agrees on and the passphrase
	 * stays where it was put -- which is what makes an estate-wide `network`
	 * block safe to replicate at all.
	 */
	{ NCFG_BLOCK_NETWORK, "ssid", 0x00030001u },
	{ NCFG_BLOCK_NETWORK, "bssid", 0x00030002u },
	{ NCFG_BLOCK_NETWORK, "hidden", 0x00030003u },
	{ NCFG_BLOCK_NETWORK, "metered", 0x00030004u },
	{ NCFG_BLOCK_NETWORK, "metric", 0x00030005u },
	{ NCFG_BLOCK_NETWORK, "config", 0x00030006u },
	{ NCFG_BLOCK_NETWORK, "routes", 0x00030007u },
	{ NCFG_BLOCK_NETWORK, "dns.dns", 0x00030008u },
	{ NCFG_BLOCK_NETWORK, "dns.dns_mode", 0x00030009u },
	{ NCFG_BLOCK_NETWORK, "dns.dns_search", 0x0003000au },
	{ NCFG_BLOCK_NETWORK, "dns.dns_domains", 0x0003000bu },
	{ NCFG_BLOCK_NETWORK, "wifi.proto", 0x0003000cu },
	{ NCFG_BLOCK_NETWORK, "wifi.open", 0x0003000du },
	{ NCFG_BLOCK_NETWORK, "wifi.owe", 0x0003000eu },
	{ NCFG_BLOCK_NETWORK, "wifi.psk", 0x0003000fu },
	{ NCFG_BLOCK_NETWORK, "wifi.eap", 0x00030010u },
	{ NCFG_BLOCK_NETWORK, "wifi.identity", 0x00030011u },
	{ NCFG_BLOCK_NETWORK, "wifi.anonymous_identity", 0x00030012u },
	{ NCFG_BLOCK_NETWORK, "wifi.password", 0x00030013u },
	{ NCFG_BLOCK_NETWORK, "wifi.phase2", 0x00030014u },
	{ NCFG_BLOCK_NETWORK, "wifi.domain_suffix_match", 0x00030015u },
	{ NCFG_BLOCK_NETWORK, "wifi.autoconnect", 0x00030016u },
	{ NCFG_BLOCK_NETWORK, "wifi.roam.signal", 0x00030017u },
	{ NCFG_BLOCK_NETWORK, "wifi.roam.interval", 0x00030018u },
	{ NCFG_BLOCK_NETWORK, "wifi.roam.slow_interval", 0x00030019u },
	{ NCFG_BLOCK_NETWORK, "dns.dns_options", 0x0003001au },
	{ NCFG_BLOCK_NETWORK, "dns.dns_transport", 0x0003001bu },
	{ NCFG_BLOCK_NETWORK, "dns.dns_dnssec", 0x0003001cu },

	/*
	 * access_point -- what is offered, not who offers it. `device` is
	 * host-private above and has no number.
	 *
	 * **Only the security keys an AP actually configures get one.**
	 * `ncfg_build_security` is shared with `network`, so the grammar accepts
	 * an `identity` here and it means nothing on the offering side. A number
	 * for it would be wire surface for a key with no behaviour behind it.
	 */
	{ NCFG_BLOCK_ACCESS_POINT, "ssid", 0x00040001u },
	{ NCFG_BLOCK_ACCESS_POINT, "hidden", 0x00040002u },
	{ NCFG_BLOCK_ACCESS_POINT, "channel", 0x00040003u },
	{ NCFG_BLOCK_ACCESS_POINT, "band", 0x00040004u },
	{ NCFG_BLOCK_ACCESS_POINT, "regdom", 0x00040005u },
	{ NCFG_BLOCK_ACCESS_POINT, "wifi.proto", 0x00040006u },
	{ NCFG_BLOCK_ACCESS_POINT, "wifi.open", 0x00040007u },
	{ NCFG_BLOCK_ACCESS_POINT, "wifi.owe", 0x00040008u },
	{ NCFG_BLOCK_ACCESS_POINT, "wifi.psk", 0x00040009u },
	{ NCFG_BLOCK_ACCESS_POINT, "access_control.allow", 0x0004000au },
	{ NCFG_BLOCK_ACCESS_POINT, "access_control.deny", 0x0004000bu },
	/* What the network offers a moving station, so the estate's: every
	 * access point of it has to agree, which is why both travel. */
	{ NCFG_BLOCK_ACCESS_POINT, "fast_roaming", 0x0004000cu },
	{ NCFG_BLOCK_ACCESS_POINT, "mobility_domain", 0x0004000du },
	/* Whether the network takes repeaters: the estate's, as the network is. */
	{ NCFG_BLOCK_ACCESS_POINT, "wds", 0x0004000eu },
	/* A reference, as `wifi.psk` is: the name the estate's access points
	 * agree on, with the key in each machine's store. */
	{ NCFG_BLOCK_ACCESS_POINT, "roaming_key", 0x0004000fu },
	/* Neighbour reports, and the neighbours declared for them (10.595): the
	 * network's, so one list serves every access point of it -- each skips
	 * its own radio. */
	{ NCFG_BLOCK_ACCESS_POINT, "neighbour_reports", 0x00040010u },
	{ NCFG_BLOCK_ACCESS_POINT, "neighbour.channel", 0x00040011u },
	/* Steering (10.595 item 2): how the network moves its stations, so the
	 * estate's, as fast roaming is. */
	{ NCFG_BLOCK_ACCESS_POINT, "steering.signal", 0x00040012u },
	{ NCFG_BLOCK_ACCESS_POINT, "steering.band", 0x00040013u },
	/* The channel width (10.597): how much spectrum the network takes,
	 * which a site agrees on, as it does the channel plan. */
	{ NCFG_BLOCK_ACCESS_POINT, "width", 0x00040014u },
	/* Whether its stations may reach one another (10.648): what a guest
	 * network is, so the estate's, as `hidden` is. */
	{ NCFG_BLOCK_ACCESS_POINT, "isolate_stations", 0x00040015u },
	/* Whether a device may join by its button (10.1183): the network's, as `hidden` is. */
	{ NCFG_BLOCK_ACCESS_POINT, "join_button", 0x00040018u },
	/* The network's own passwords and the zone each puts a station in
	 * (10.935): the network's, so every access point of it offers the same
	 * ones. The passphrase a reference, as `wifi.psk` is. */
	{ NCFG_BLOCK_ACCESS_POINT, "key.passphrase", 0x00040016u },
	{ NCFG_BLOCK_ACCESS_POINT, "key.zone", 0x00040017u },

	/* mesh -- what every node of it has to agree on to peer at all. */
	{ NCFG_BLOCK_MESH, "channel", 0x00070001u },
	{ NCFG_BLOCK_MESH, "band", 0x00070002u },
	{ NCFG_BLOCK_MESH, "wifi.open", 0x00070003u },
	{ NCFG_BLOCK_MESH, "wifi.psk", 0x00070004u },

	/* host_list -- its addresses, which travel with the access points that
	 * name the list (10.591). */
	{ NCFG_BLOCK_HOST_LIST, "mac", 0x00080001u },

	/* zone -- what it may reach, the whole of it (10.927). */
	{ NCFG_BLOCK_ZONE, "reach", 0x00090001u },
	{ NCFG_BLOCK_ZONE, "client_limit", 0x00090002u },
	{ NCFG_BLOCK_ZONE, "hosts", 0x00090003u },
	{ NCFG_BLOCK_ZONE, "clients", 0x00090004u },

	/*
	 * rule -- a policy expression, group-wide entire.
	 *
	 * **`iif` and `oif` name links and still travel**, which is the line
	 * `scope.h` draws rather than a lapse: two machines in a zone can hold
	 * `iif wan0` identically and mean the same thing, where `interface.master`
	 * says that THIS link is enslaved to THAT one and cannot be held by two
	 * machines at once.
	 */
	{ NCFG_BLOCK_RULE, "family", 0x00050001u },
	{ NCFG_BLOCK_RULE, "priority", 0x00050002u },
	{ NCFG_BLOCK_RULE, "from", 0x00050003u },
	{ NCFG_BLOCK_RULE, "to", 0x00050004u },
	{ NCFG_BLOCK_RULE, "iif", 0x00050005u },
	{ NCFG_BLOCK_RULE, "oif", 0x00050006u },
	{ NCFG_BLOCK_RULE, "fwmark", 0x00050007u },
	{ NCFG_BLOCK_RULE, "fwmask", 0x00050008u },
	{ NCFG_BLOCK_RULE, "table", 0x00050009u },
	{ NCFG_BLOCK_RULE, "suppress_prefixlength", 0x0005000au },
	{ NCFG_BLOCK_RULE, "l3mdev", 0x0005000bu },
	{ NCFG_BLOCK_RULE, "action", 0x0005000cu },

	/* linkset -- `members` and nothing else, which the lowering says in as
	 * many words when it refuses anything else. */
	{ NCFG_BLOCK_LINKSET, "members", 0x00060001u }
};

#define KIND_COUNT (sizeof(KINDS) / sizeof(KINDS[0]))

/*
 * THE THREE KEYS THAT HAVE NO NUMBER YET, AND WHY THAT IS THE ANSWER
 *
 * `dot1x.ca_cert`, `dot1x.client_cert` and `dot1x.private_key` are estate-wide
 * by scope and deliberately unregistered, which is the zero rule doing its job
 * rather than an omission.
 *
 * `ncfg_as_cert_source` accepts EITHER form under one spelling: `@secret:NAME`
 * is content netcfgd already holds and grants nothing, while a bare string is
 * a PATH -- "an instruction to open it *as root*; a caller who is not root
 * cannot send one" (`document.h`). A scope is a property of a key and cannot
 * say "this key may travel in one of its two forms", so a number here would
 * let a replicated record carry the privileged form under a key the table
 * calls safe.
 *
 * What closes it is a record encoder that refuses `NCFG_CERT_SOURCE_PATH`,
 * at which point the three get numbers in the interface range. Until then
 * they answer `NCFG_KIND_NONE`, which is exactly true: they cannot be carried
 * yet.
 */

/*
 * **Numbers that have been used and must never be used again.**
 *
 * Empty today and kept anyway, because the moment it is needed is the moment
 * somebody is removing a key and is least likely to invent the list. A record
 * signed under a retired number outlives the key it described, so reissuing
 * that number gives an old record a new meaning -- with a valid signature.
 *
 * **The numbering was rewritten once, on 2026-09-29, and nothing is retired
 * from it.** The first table was keyed on a bare name rather than a path and
 * carried six entries that were not keys at all (10.357). Nothing had written
 * a record under any of those numbers, on this machine or anywhere else, so
 * they were corrected rather than retired -- which was the last moment that
 * was free, and is why the rule binds from here.
 */
static const unsigned RETIRED[] = { 0u };
#define RETIRED_COUNT (sizeof(RETIRED) / sizeof(RETIRED[0]))

unsigned ncfg_kind_of(ncfg_block_t block, const char *path)
{
	size_t at;

	if (!path || (int)block < 0 || (int)block >= (int)NCFG_BLOCK_COUNT) {
		return NCFG_KIND_NONE;
	}
	path = ncfg_key_canonical(block, path);
	for (at = 0u; at < KIND_COUNT; at++) {
		if (KINDS[at].block == block && strcmp(KINDS[at].path, path) == 0) {
			return KINDS[at].kind;
		}
	}
	/* Not registered. Zero means "cannot be a record yet", which fails at the
	 * point of writing rather than acquiring a neighbour's meaning. **No
	 * inheritance here**, unlike a scope: a parent's number is the parent's,
	 * and handing it to a child would put two meanings under one number. */
	return NCFG_KIND_NONE;
}

int ncfg_kind_is_taken(unsigned kind)
{
	size_t at;

	if (kind == NCFG_KIND_NONE) {
		return 1; /* reserved, so never allocatable */
	}
	for (at = 0u; at < KIND_COUNT; at++) {
		if (KINDS[at].kind == kind) {
			return 1;
		}
	}
	for (at = 0u; at < RETIRED_COUNT; at++) {
		if (RETIRED[at] == kind) {
			return 1;
		}
	}
	return 0;
}

/* One exact lookup, with no walking. */
static int exception_for(ncfg_block_t block, const char *path, size_t length, ncfg_scope_t *out)
{
	size_t at;

	for (at = 0u; at < EXCEPTION_COUNT; at++) {
		if (EXCEPTIONS[at].block != block) {
			continue;
		}
		if (strncmp(EXCEPTIONS[at].path, path, length) != 0) {
			continue;
		}
		if (EXCEPTIONS[at].path[length] != '\0') {
			continue;
		}
		*out = EXCEPTIONS[at].scope;
		return 1;
	}
	return 0;
}

ncfg_scope_t ncfg_scope_of(ncfg_block_t block, const char *path)
{
	ncfg_scope_t found;
	size_t       length;

	if ((int)block < 0 || (int)block >= (int)NCFG_BLOCK_COUNT) {
		/* Not a block this build knows, so nothing about it may be
		 * published. The narrow direction, as `scope.h` argues. */
		return NCFG_SCOPE_HOST_PRIVATE;
	}
	if (!path) {
		return BLOCK_DEFAULT[block];
	}
	path = ncfg_key_canonical(block, path);

	/*
	 * The key, then each enclosing sub-block, then the block. A parent's
	 * answer covers what is under it, so `interface.kind` settles every key
	 * of every link type without thirteen more rows -- and a sub-block that
	 * nobody classified takes the block's answer rather than inventing one.
	 */
	length = strlen(path);
	while (length > 0u) {
		if (exception_for(block, path, length, &found)) {
			return found;
		}
		/* Step back to the enclosing sub-block, or stop at the block itself. */
		while (length > 0u && path[length - 1u] != '.') {
			length--;
		}
		if (length > 0u) {
			length--; /* drop the separator, leaving the parent's path */
		}
	}
	return BLOCK_DEFAULT[block];
}
